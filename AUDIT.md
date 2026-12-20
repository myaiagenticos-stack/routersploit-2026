# RouterSploit 2026 — Deep Audit: why the upstream code fails in 2026

> Scope: copy at `~/workspace/routersploit-2026`, baseline = original
> `/tmp/routersploit-audit` HEAD `723b574`, version 3.4.7, BSD-3-Clause
> (Threat9) — **do not relicense**; keep `LICENSE` and attribution intact.
> Audit date: 2026-12-20. Method: read-only grep/AST counts + import sweep
> on the audit VM (Python 3.12.3, requests 2.31.0, urllib3 2.0.7;
> paramiko / pysnmp / pycryptodome / telnetlib3 / pytest **not installed**).
> No target was scanned; no module `check()`/`run()` was executed.
>
> ⚠️ **Moving tree:** parallel upgrade agents were editing this copy during
> the audit (e.g. `setup.py`→`pyproject.toml`, new `Dockerfile`,
> `routersploit/cli.py` appeared mid-audit). Evidence `file:line` below is
> the **baseline as first read** unless marked *(in-flight)*. Fix status is
> therefore only ever `Planned` or `Fixed-pending-integration` — nothing
> here claims a fix is integrated or verified.

## 1. Measured baseline (real numbers, not estimates)

| Metric | Count |
|---|---|
| Python files in repo | 971 (0 syntax errors under `compile()` on 3.12) |
| Module files (`routersploit/modules/**`, excl. `__init__.py`) | **360** = creds 171, exploits 143, payloads 32, encoders 6, scanners 4, generic 4 |
| Modules defining `check()` | 169 total; **143/143 exploits**, 13/171 creds, 0 scanners/generic/payloads/encoders |
| Modules defining `run()` | 161 (143 exploits, 13 creds, 4 generic, 1 scanner) |
| Test files / `def test` / `parametrize` | 329 `test_*.py` / 360 test functions / 11 parametrizations |
| `http_request(...)` call sites | 268 in 129 module files |
| Explicit `verify=False` in modules | 3, **plus 1 central default** (see F-10) |
| `except Exception` | 58 · bare `except:` 0 · `os.system` 1 · `AutoAddPolicy` 3 |
| Hardcoded core timeouts | HTTP 30 s, Telnet 30 s, SNMP 15 s, SSH/FTP/TCP/UDP 8 s |

### Import sweep (Python 3.12.3, `PYTHONDONTWRITEBYTECODE=1`, deps absent)

Importing all 360 module files: **293 import OK, 67 fail**, every failure a
missing third-party dependency, none a syntax/name error in module code:

| Failure | Modules |
|---|---|
| `ModuleNotFoundError: paramiko` (57 direct + 2 wrapped in `RoutersploitException`) | 59 |
| `ModuleNotFoundError: bluepy` | 3 |
| `ModuleNotFoundError: pysnmp` | 2 |
| `ModuleNotFoundError: Crypto` (pycryptodome) | 2 |
| `ModuleNotFoundError: cryptography` (heartbleed — undeclared in baseline) | 1 |

Reading: the module corpus is syntactically healthy on 3.12; it is the
**dependency/packaging layer** that makes a fresh 2026 install fail before
any module loads. 293/360 importing with *no* deps installed also shows how
much is pure-stdlib HTTP code — and how misleading "it imports" is as a
health signal for the other 67.

## 2. Findings

Severity: Critical = cannot install/run on a current system ·
High = a whole feature class broken or unsafe default ·
Med = degraded/wrong results · Low = hygiene.

| # | Sev | Finding (evidence, baseline) | Why it fails in 2026 | Fix status |
|---|---|---|---|---|
| F-01 | Critical | README install path is `python3 -m pip install -r requirements.txt` system-wide (`README.md` Kali/Ubuntu 20.04/18.04 sections); no venv/pipx guidance | PEP 668: Debian 12+/Ubuntu 23.04+/Kali mark the system Python externally-managed. Reproduced on this VM: `error: externally-managed-environment … See PEP 668`. The documented first command fails verbatim | Fixed-pending-integration *(in-flight: `pyproject.toml` + pipx-oriented requirements header; README rewritten — unverified)* |
| F-02 | Critical | `requirements.txt` (baseline, 4 lines): `requests==2.32.2`, `paramiko`, `pysnmp`, `pycryptodome` — 3 of 4 unpinned, no upper bounds; `setup.py:22-27` duplicates the same list | Unpinned = whatever PyPI serves today: paramiko ≥4 (DSSKey gone, F-05), pysnmp 7.x (API moved, F-04). Two sources of truth drift | Fixed-pending-integration *(in-flight bounded ranges in `pyproject.toml`/`requirements.txt`)* |
| F-03 | Critical | stdlib `telnetlib` used at `routersploit/core/telnet/telnet_client.py:2,43,90` and `routersploit/core/exploit/shell.py:2,365,393` (8 `telnetlib` hits, 2 files). A fallback `import telnetlib3 as telnetlib` exists (`telnet_client.py:4`, `shell.py:4`) but **telnetlib3 was only in `requirements-dev.txt`, not runtime requirements/`setup.py`** | `telnetlib` deprecated 3.11, **removed in Python 3.13** (DeprecationWarning reproduced on 3.12). On 3.13+ the fallback fires and then `ModuleNotFoundError: telnetlib3` for anyone who installed only runtime deps → all Telnet creds + reverse/bind shell interaction dead | Fixed-pending-integration *(in-flight: `telnetlib3>=2.0,<3` in runtime deps; modern telnetlib3 ships a legacy `Telnet` backport, so the shim can work — must be integration-tested on 3.13)* |
| F-04 | Critical | `routersploit/core/snmp/snmp_client.py:2` `from pysnmp.hlapi.v3arch.asyncio import *`, `get_cmd(...)` :61, `await UdpTransportTarget.create(...)` :64, `snmpEngine.close_dispatcher()` :70 — but baseline `requirements-dev.txt:3` pins **`pysnmp==4.4.6`** and runtime `pysnmp` is unpinned | `hlapi.v3arch.asyncio` + awaitable `UdpTransportTarget.create` is the **pysnmp 7.x (lextudio)** API. 4.4.6 has `pysnmp.hlapi.asyncio` with sync-style `getCmd`/non-awaitable transport → dev install = guaranteed `ModuleNotFoundError` on SNMP import; runtime install works only by luck of today's PyPI. **Verified: pysnmp is not installed on this VM at all**, so the import sweep cannot confirm the code against any installed version — the match is by API inspection vs pysnmp 7.1 docs only | Fixed-pending-integration *(in-flight: `pysnmp>=7.1,<8`; still needs a live SNMP-agent test)* |
| F-05 | High | `routersploit/core/ssh/ssh_client.py:86` `paramiko.DSSKey.from_private_key(...)`; only DSA/RSA branches (:85-90), no ECDSA/Ed25519/OpenSSH-format keys; `AutoAddPolicy` :39 (+2 in `fortigate_os_backdoor.py:34,65`) | **Paramiko 4.0.0 (2025-08-03) removed DSA/DSS support entirely**; unpinned `paramiko` now installs ≥4 (5.x in 2026, which also drops SHA-1 kex — old embedded SSH servers may fail handshake). `login_pkey` with a DSA key = `AttributeError`; modern Ed25519 keys = silent `return False` | Fixed-pending-integration *(in-flight: `getattr(paramiko,"DSSKey",None)` guard observed; ECDSA/Ed25519 support still to confirm)* |
| F-06 | High | Undeclared imports (AST sweep of `routersploit/`): `cryptography` ×2 (`modules/exploits/generic/heartbleed.py:5-6`), `bluepy` ×2 (`core/bluetooth/btle/btle_device.py:2`, `btle_scanner.py:3`), `pkg_resources` ×1 (`resources/wordlists/__init__.py:1`); README even says `pycrypto` (dead since 2013) while code needs pycryptodome's `Crypto` | Fresh install per README → heartbleed + 3 bluetooth modules crash on import; `pkg_resources` is deprecated and absent from clean venvs without setuptools. Import sweep confirms exactly these failures | Fixed-pending-integration *(in-flight: `cryptography` declared, `bluepy` as optional extra; `pkg_resources`→`importlib.resources` still Planned)* |
| F-07 | Critical | `requirements-dev.txt` (baseline): `pytest==4.4.0` (2019), `pytest-forked`, `flake8`, `git+git://github.com/threat9/threat9-test-bed`, `telnetlib3` | GitHub **disabled unauthenticated `git://` on 2022-03-15** → the test-bed line can never resolve. pytest 4.4 predates Python 3.9+ support. And `tests/conftest.py:3-8` imports `threat9_test_bed` at collection time, so **the entire 329-file suite fails to collect**, not just some tests | Fixed-pending-integration *(in-flight: git:// line removed, `pytest>=8,<9`, CI runs `--noconftest` subset; full suite still blocked on porting/vendoring the test-bed — Planned)* |
| F-08 | High | `Dockerfile` (baseline): `FROM python:3.9-bookworm`, `pip install --user -r requirements.txt`, copies only `routersploit/` + `rsf.py`; `docker-compose.yaml` needs `stdin_open/tty` | Python 3.9 reached **EOL 2025-10-31** — no security fixes; image also can't run non-interactively (no JSON/agent mode, F-12) | Fixed-pending-integration *(in-flight: `python:3.13-slim`, non-root, entrypoint — build not verified by this audit)* |
| F-09 | Med | `.travis.yml`: Python 3.6 linux + osx 3.6.1, `.travis/install.sh` clones `yyuu/pyenv`; README Travis badge; **no `.github/workflows`** in baseline (only issue/PR templates) | Travis CI free OSS tier and Python 3.6 are long dead; effectively zero CI signal for years, which is how F-03/F-04/F-07 shipped unnoticed | Fixed-pending-integration *(in-flight: `.github/workflows/ci.yml` 3.11–3.13, `.travis.yml` removed; `.travis/` dir cleanup to confirm)* |
| F-10 | High | TLS verification off **centrally**: `core/http/http_client.py:43` `kwargs.setdefault("verify", False)` + `:11` `urllib3.disable_warnings(InsecureRequestWarning)`; only 3 explicit `verify=False` in modules (`cisco/rv320_command_injection.py:87,131,169`) because the default already covers all **268 `http_request` calls in 129 files** | For an exploitation tool against self-signed embedded HTTPS this is a defensible *option*, but as a silent, non-configurable default it (a) hides MITM on the operator's own network, (b) makes "is this really the target?" unanswerable, (c) trains users to ignore it. No per-module/global `verify`/CA option exists | Planned *(still `verify=False` default in-flight; needs explicit opt-in + warning, not silent)* |
| F-11 | Med | HTTP layer limits: `http_client.py:25` default `session=requests` (module, not a `Session` → no cookie/connection reuse unless caller passes one), `:44` `allow_redirects=False` default, `:42` fixed `HTTP_TIMEOUT=30.0`, `http_test_connect` :88 `if response:` (a 401/403 response is falsy → "cannot connect" for a live auth-walled device). No legacy-TLS adapter: modern urllib3 2.x/OpenSSL 3 defaults reject TLS <1.2 / weak ciphers many target devices *only* speak | False negatives against exactly the old embedded HTTPS services RouterSploit targets; 30 s × sequential checks makes `autopwn` crawl (F-14) | Planned |
| F-12 | High | No machine interface: `rsf.py:21-25` only interactive vs `nonInteractive`; `interpreter.py:274-307` `nonInteractive` accepts just `-m/-s` via `getopt`, always calls `command_exploit()` (run, never `check`), prints ANSI-coloured text via `printer.py` queue, exit code always 0, `start()` :115-117 hard-exits if stdin is not a TTY; `command_exec` :618 `os.system(args[0])`. Zero `json` usage in the interpreter path | Cannot be driven by scripts/agents/CI: no `--json`, no list/info/check subcommands, no structured result, no meaningful exit status, no MCP/API. This is the single biggest 2026 usability gap after install | Fixed-pending-integration *(in-flight: `routersploit/cli.py`, `agent_api.py`, `mcp_server.py` appeared during audit — behaviour not verified here)* |
| F-13 | Med | Hardcoded, non-configurable timeouts everywhere: HTTP/Telnet 30 s (`http_client.py:13`, `telnet_client.py:13`), SNMP 15 s (`snmp_client.py:11`), SSH/FTP/TCP/UDP 8 s (`ssh_client.py:17` etc.), plus inline `expect(...,5)` ×3 in `telnet_client.py:64,66,70`; no global/module timeout option | One dead host = 30 s per HTTP check; `autopwn` over 143 exploits even at 8 threads is minutes-to-hours with no way to tune for LAN vs WAN. Conversely 8 s SSH banner timeout is too short for loaded embedded CPUs → false negatives | Planned |
| F-14 | High | `check()` reliability (see §3): boolean-only contract (`core/exploit/exploit.py:82-83`), 32/143 exploit checks key on `status_code == 200`, 31 on a response substring, only 13 return `None` ("could not verify"), 4 have any `except` | See §3 — false positives from catch-all 200s/login pages, false negatives collapsed into "not vulnerable", exceptions propagate and kill scanner threads | Planned |
| F-15 | Med | `modules/scanners/autopwn.py:159` SNMP branch sets `exploit.port = self.ssh_port` (copy-paste bug; should be `snmp_port` :44); `:172` `exploit.check()` with **no try/except** in the thread function; `:135,143` assigns `exploit.ssl = "true"` (string) relying on descriptor coercion | SNMP checks in autopwn always probe the SSH port → guaranteed false negatives; one raising `check()` kills that worker thread silently and can hang `run_threads` (`exploit.py:99-120` joins without timeout) | Planned |
| F-16 | Med | Packaging (baseline): `setup.py` only (no `pyproject.toml`), `python_requires='>=3.9'` unbounded above, classifier still `Python :: 3.6`, `scripts=('rsf.py',)`, `entry_points={}`, `find_packages()` with `include_package_data=True` + `MANIFEST.in` | No console-script, resources (wordlists/OUI/SSH keys under `routersploit/resources/`) ship only if MANIFEST/data-files align — fragile in wheels; `>=3.9` promises 3.13+ support the code didn't have (F-03) | Fixed-pending-integration *(in-flight PEP 621 `pyproject.toml`, `requires-python>=3.11,<3.14`, console scripts; wheel resource inclusion unverified)* |
| F-17 | Med | `tests/test_module_info.py:6` parametrizes `iter_modules("./routersploit/modules/exploit")` — singular `exploit`, directory is `exploits` → yields nothing, so exploit `__info__` is never actually tested; tests are 1:1 module mirrors (329 files) mostly asserting via the dead test-bed (F-07) | Green-looking suite that tests less than it claims; no unit tests for core clients (http/ssh/snmp/telnet), interpreter, or option parsing beyond `tests/core/test_option.py` | Planned |
| F-18 | Low | Legacy/dead code: py2 fallback `import Queue` (`core/exploit/printer.py:9`), `rsf.py:5-7` Python-2 guard that `exit(0)`s, `readline` imported unconditionally (`interpreter.py:36` — absent on Windows/minimal builds → import crash), `Version._compare_versions` (`core/exploit/utils.py`) index-errors on unequal-length versions, telnet `write(data, 5)` (`telnet_client.py:134`) passes a 2nd arg stdlib `Telnet.write(self, buffer)` doesn't accept → that method always raises (caught, returns False) | Death by a thousand cuts; the `write` bug means a public core API has likely never worked | Planned |
| F-19 | Low | `setup.py`/README metadata rot: README badges Python 3.6 + Travis, install sections for Ubuntu 17.10/18.04/20.04, `pycrypto` listed (F-06), version string duplicated (`setup.py` 3.4.7, banner `interpreter.py` "Version: 3.4.7") | Users follow dead instructions, hit F-01, and abandon; duplicated version drifts | Fixed-pending-integration *(in-flight README rewrite; single-source version still to confirm)* |

## 3. `check()` reliability — sampled evidence

Contract: `Exploit.check()` (`core/exploit/exploit.py:82-83`) returns
`True`/`False`/anything-else; `interpreter.py` `command_check` maps
non-bool → "could not be verified", and `autopwn.py:174-184` does the same.
In practice the third state is almost unused (13/143 return `None`), so
"target unreachable / wrong device / timeout" is reported as
**"not vulnerable"** — a false-negative factory, and the inverse errors
exist too:

- **Good pattern (rare):** `exploits/generic/shellshock.py:71-96` — random
  arithmetic challenge, checks the *computed* answer in the response.
  Near-zero false-positive risk. `cameras/cisco/video_surv_path_traversal.py:56`
  requires `200` **and** `detect_file_content(..., "/etc/passwd")`.
- **Weak pattern (common):** 32 checks accept `status_code == 200` as a
  key signal and 31 accept a fixed substring. Embedded web UIs commonly
  return 200 + login page for *every* path, so e.g.
  `cameras/acti/acm_5611_rce.py:44-50` (any truthy response from
  `/cgi-bin/test`, then `'Web Configurator'` on `/`) can flag a patched
  or merely similar device. `detect_file_content` itself
  (`core/exploit/utils.py`, regex `(root|admin):.*?:.*?:.*?:.*?:.*?:`)
  matches any passwd-*like* text, including documentation/error pages.
- **Destructive/expensive checks:** several `check()`s issue the actual
  exploit request (credential disclosure POSTs, path traversals) rather
  than a benign probe — `check` is not side-effect-free, which matters
  for an agent/autopwn running all 143.
- **Exception fragility:** only 4/143 checks contain `except`; the rest
  rely on `http_request` returning `None`. Non-HTTP checks (TCP/SSH/SNMP)
  that raise propagate into `autopwn` threads (F-15) or surface as raw
  tracebacks in `command_run` (`interpreter.py` prints `traceback`).

Recommendation (Planned): tri-state result type
(`vulnerable / not-vulnerable / unknown+reason`), per-check evidence
string, benign-probe requirement, and a negative-control request
(random path) before trusting a 200/substring match.

## 4. What is *not* broken

- 0 syntax errors across 971 files on Python 3.12; no `asyncore`/`imp`/
  `distutils`/`cgi`-module/`lib2to3` usage (the 134 `cgi` grep hits are
  `/cgi-bin/` URL paths, not the removed stdlib module).
- Module metadata discipline is real: 143/143 exploits define both
  `run()` and `check()`; `__info__` structure is uniform.
- SNMP code is already written against the modern pysnmp 7.x API
  (F-04) — the *pin* was wrong, not the code.
- IPv6 is partially handled (`core/tcp/tcp_client.py:35-36` `AF_INET6`,
  `OptIP` validation) — though HTTP URL building
  (`http_client.py:40`) doesn't bracket IPv6 literals.

## 5. Priority order for the upgrade

1. Install path that works under PEP 668 (venv/pipx/`pip install .`) with
   bounded deps — F-01/F-02/F-06/F-16. *(in-flight)*
2. Python 3.13: telnetlib3 in runtime deps + test on 3.13 — F-03.
3. Pin pysnmp ≥7.1 and prove SNMP against a real/simulated agent — F-04.
4. Paramiko ≥4: DSSKey guard + ECDSA/Ed25519 keys — F-05. *(in-flight)*
5. Resurrect tests: replace `git://` test-bed, fix the `exploit`/`exploits`
   typo, core-client unit tests — F-07/F-17.
6. Non-interactive JSON/agent interface with exit codes — F-12. *(in-flight)*
7. `check()` tri-state + evidence + negative controls; autopwn SNMP-port
   and thread-exception fixes — F-14/F-15.
8. Configurable timeouts + explicit TLS-verify option — F-10/F-11/F-13.
9. Docker/CI on supported Python — F-08/F-09. *(in-flight)*

*License note: RouterSploit is BSD-3-Clause © Threat9. This audit and any
2026 upgrade must retain `LICENSE`, copyright and attribution; do not
relicense.*


## Integration status (coordinator, 2026-12-20, after parallel agents)

Fixed + verified in VM (Python 3.12.3): F-01 PEP668 docs/pipx, F-02 bounded
deps, F-03 telnetlib replaced by own socket client `core/telnet/telnet_proto.py`
(no telnetlib3 dep), F-04 pysnmp>=7.1 pin + lazy compat loader, F-05 DSSKey
guard + ECDSA/Ed25519, F-06 cryptography declared / bluepy optional /
`pkg_resources`→`importlib.resources`, F-07 git:// + pytest4 removed
(full legacy suite still blocked, see QA-REPORT.md), F-08 Dockerfile
3.13-slim non-root (build UNTESTED, no docker in VM), F-09 Travis removed,
GitHub Actions 3.11-3.13, F-12 JSON CLI + MCP check/info layer added.
Not fixed / honest limits: check() false-positive patterns in old modules,
central TLS verify=False default, hardcoded timeouts, no new exploits,
no real-hardware proof. See UPGRADE-NOTES.md + QA-REPORT.md.
