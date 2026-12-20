# RouterSploit 2026 — QA / Security Verification Report

Date: 2026-12-20 · Environment: Python 3.12.3, isolated venv in `/tmp`
(pytest 9.2.0; runtime deps installed unpinned-latest unless noted).
Tree was being edited in parallel by core/packaging/CLI agents during
this run — file counts below are the snapshot at measurement time and
may drift by a few files. QA ownership: this report +
`tests/test_security_2026.py` only; no other files were edited.

## 1. Baseline evidence

### Compile
- `python -m compileall -q routersploit tests` → **exit 0, 976/976 files
  compile** (531 in `routersploit/`, 445 in `tests/` at last count).
  No syntax errors anywhere, including the new agent layer.

### Import sweep (every module under `routersploit/`)
| Environment | Result |
|---|---|
| System python (only `requests` present) | 454 OK / 73 FAIL of 527 — **all 73 are missing third-party deps**, zero code errors: `paramiko` ×58 (+2 wrapped in `RoutersploitException`), `bluepy` ×7, `pysnmp` ×3, `Crypto` ×2, `cryptography` ×1 |
| Venv with deps + `setuptools<81` + `pysnmp` 7.1.38 | **531/531 OK, 0 FAIL** (includes new `cli`, `agent_api`, `mcp_server`; `bluepy` now optional-stubbed by core agent) |
| Venv **without** setuptools | 148 OK / 382 FAIL — **379× `ModuleNotFoundError: pkg_resources`** |

⚠️ **Finding P1 (packaging):** `routersploit/resources/wordlists/__init__.py`
imports `pkg_resources`, but `pyproject.toml` does not declare
`setuptools` as a runtime dependency, and modern venvs don't ship it.
A clean `pip install .` therefore breaks ~379 modules at import.
Fix: migrate to `importlib.resources` (preferred) or add `setuptools<81`.
Also note `bluepy` and `cryptography` were imported by modules but absent
from the old `requirements.txt`; `cryptography` is now in `pyproject.toml`,
`bluepy` is an optional extra with a stub — both verified above.

### Existing test suite
- `pytest tests/ --collect-only` on a clean env **fails at conftest**
  (exit 4): `tests/conftest.py` imports `threat9_test_bed`, which is
  not on PyPI, is referenced in `requirements-dev.txt` via the dead
  `git://` protocol, and its sdist/wheel build fails on modern
  `setuptools_scm` (`Version file path must be relative`).
  ⚠️ **Finding P2 (packaging/dev):** `pyproject.toml` `[dev]` extra also
  omits `threat9-test-bed`/`faker`/`pyopenssl`, so `pip install -e .[dev]`
  + `pytest` cannot even collect. This is pre-existing upstream rot, not
  introduced by the 2026 upgrade, but it blocks all CI.
- Workaround used for evidence (nothing in-tree changed): cloned
  `threat9/threat9-test-bed` to `/tmp`, put it on `PYTHONPATH`, installed
  `faker flask pyopenssl gunicorn click telnetlib3` in the venv.
  → **1445 tests collected** (before QA security tests were added;
  858 are `test_exploit_scenarios.py`, 214 `test_module_info.py`).
- ⚠️ **Finding T1 (pre-existing test bug):** `tests/test_module_info.py`
  parametrizes `test_exploit_info` over `./routersploit/modules/exploit`
  (singular — directory does not exist), so it collects as one
  `NOTSET` case and **skips**: exploit metadata is effectively untested
  by that test. `PytestRemovedIn10Warning` also fires for all five
  generator-parametrize cases in that file (will break on pytest 10).
- Fast subset (`test_module_info`, `test_cli_mcp_2026`,
  `test_telnet_proto_2026`, `test_security_2026`, `tests/core`,
  `tests/payloads`, `tests/encoders`):
  **394 passed, 1 skipped (T1), 1 xfailed (S1 below), 0 failed** in 4.2 s.
- Serial full run: only ~19 tests in ~150 s (service-mock timeout
  scenarios dominate; `HTTP_TIMEOUT = 30 s`) — a serial full run is not
  completable in a 600–900 s budget in this environment.
- Parallel full run (`pytest tests/ -n 8 --dist load`, timeout 900 s,
  1556 tests incl. QA security tests): **timed out at ~97%**
  (1512 done: **1390 passed, 121 failed, 1 xfailed**). The 858
  scenario tests themselves overwhelmingly pass; failures concentrate
  in the legacy per-module success tests (below).
- Non-scenario suite to completion (`--ignore=test_exploit_scenarios.py`,
  `-n 8`, 424 s): **575 passed, 121 failed, 1 skipped (T1), 1 xfailed (S1)**
  of 698.
- ⚠️ **Failure categorization — pre-existing test-infra rot, not 2026
  code:** all 121 failures are legacy `test_check_success` /
  `test_exploit_success` cases (97 `tests/exploits/routers`, 15
  `tests/exploits/cameras`, 3 `tests/exploits/misc`, 6 `tests/creds`)
  asserting `check() is True` against threat9's `HttpServiceMock`.
  The mock itself 500s on modern Flask (2.3.3 and 3.1.3 both tried,
  with and without `flask[async]`): `TypeError: object Response can't
  be used in 'await' expression` in the test-bed's Flask app, so
  `check()` correctly returns `False`. Sample re-run serially
  (asmax creds, netgear n300, cisco rv320, zyxel d1000) reproduces
  4/4 with the same mock-side 500. No failure was in `agent_api`,
  `cli`, `mcp_server`, core, payloads, encoders, or module-info.
  Fix belongs with P2: vendor/patch/replace `threat9-test-bed` and
  pin a compatible Flask, or the 121 will keep masking real regressions.
- Suite speed is itself a finding: ~7 min for the non-scenario subset
  on 8 workers, >15 min full — mostly mock timeouts. CI will need
  xdist + a generous timeout, or scenario-test trimming.

## 2. Security review — new agent layer

Files reviewed: `routersploit/agent_api.py`, `routersploit/cli.py`,
`routersploit/mcp_server.py` (all appeared during this QA run and were
reviewed as landed). Verdict: **design is sound** — check-only surface,
allowlist validation, policy gate before import, no shell anywhere.
All items below are covered by `tests/test_security_2026.py`
(**110 passed, 1 xfailed** at last run).

### What was verified ✅
- **Module-name traversal/injection:** validator accepts only
  `^[a-z0-9_/]+$` slash form with ≥1 `/`; rejects `..`, absolute paths,
  `//`, trailing `/`, dotted imports, backslashes, `;`/`$()`/backtick/
  `|`/`&&`/space/newline/NUL, empty, non-str. Imports are constructed
  only under `routersploit.modules.`. Unknown module → `LookupError`.
- **Public-target policy gate:** private/loopback/link-local allowed;
  public IPv4/IPv6 blocked unless `ROUTERSPLOIT_ALLOW_PUBLIC=1`
  (exactly `"1"` — `"true"`/`"yes"`/`"0"` do not opt in).
  `172.32.0.1` (outside RFC1918) correctly blocked; unspecified and
  multicast blocked. **Encoded-IP bypasses fail**: `134744072`,
  `0x08080808`, `010.010.010.010` (all 8.8.8.8) are gated on the
  resolved address. Hostnames: every resolved address must pass
  (mixed private+public DNS answer blocked), and the module receives
  the resolved IP, not the name (no re-resolution/rebinding gap).
  Gate runs **before** module import (proven by test).
- **Shell/argument injection:** targets with `;`, `&&`, `$()`,
  backticks, `|`, leading-dash option injection (`-oProxyCommand=…`),
  URLs, CIDR, `user@host`, `host:port` all rejected. Port must be
  int 1–65535 (`"80;id"`, `True` rejected). Option names must match
  `^[a-z][a-z0-9_]*$` (`__class__` rejected); `target`/`rhost` cannot
  be smuggled via options; `file://` option values rejected;
  non-scalar option values rejected.
- **No exploit/run surface:** MCP exposes exactly
  `rsf_list_modules`, `rsf_module_info`, `rsf_check`; `rsf_run`,
  `rsf_exploit`, `run`, `exploit` → JSON-RPC error. CLI has no
  `run`/`exploit`/`attack`/`exec` subcommand (exit 2). `run_check`
  proven (fake module) to call `check()` only, never `run()`.
  CLI `check` on a public target and `info` on a traversal path both
  exit 2 with a JSON error.
- **Static:** zero `os.system`, `os.popen`, `shell=True`, `subprocess`,
  `eval(`, `exec(`, `__import__(`, `pty` in all three new files
  (asserted by test, not just eyeballed).

### Findings / residual risks ⚠️
- **S1 (functional bug, agent layer):** `list_modules()` advertises
  360 modules, but 3 are unreachable via `info`/`check` because the
  validator rejects them: `exploits/cameras/multi/P2P_wificam_credential_disclosure`,
  `exploits/cameras/multi/P2P_wificam_rce` (uppercase) and
  `exploits/routers/netgear/multi_password_disclosure-2017-5521`
  (hyphen). Fix: widen validator to `[A-Za-z0-9_/-]` (still
  traversal-safe) or rename modules. Tracked as strict-xfail in
  `test_security_2026.py` — it will XPASS-fail when fixed, prompting
  removal of the marker.
- **S2 (by design, document loudly):** `check()` is still active
  probing of a target, and some upstream `check()` implementations
  send crafted payloads. The gate limits *where*, not *what*.
  CGNAT `100.64.0.0/10` and link-local are treated as private
  (`ip.is_global` is False) — correct for LAN use, worth stating.
- **S3 (residual):** known-option *values* are only type/`file://`
  checked. A module option that is a local path (e.g. a wordlist)
  could be pointed at an arbitrary local file by an MCP caller;
  impact depends on the module. Consider rejecting absolute paths
  in option values, or an allowlist per option type.
- **S4 (robustness):** output capture uses process-global
  `redirect_stdout/stderr` and option setting mutates class-level
  descriptors (restored after). Safe for the current single-threaded
  stdio MCP loop; **not** safe if MCP/CLI ever serves requests
  concurrently — add a lock around `run_check` before that.
- **S5 (minor, fail-closed):** trailing-dot FQDNs (`localhost.`,
  `8.8.8.8.`) are rejected. Safe direction; usability only.

### Whole-codebase grep (pre-existing, for the record)
- `verify=False`: **3** literal (all in
  `modules/exploits/routers/cisco/rv320_command_injection.py`) **plus
  the central default** `kwargs.setdefault("verify", False)` in
  `core/http/http_client.py:43` — i.e. TLS verification is off for
  effectively every HTTP module, with `InsecureRequestWarning`
  globally disabled. Expected for an embedded-device framework
  (self-signed certs), but it should be a documented, opt-out-able
  default rather than silent. `libs/apiros/apiros_client.py` also
  sets `check_hostname = False` + `CERT_NONE`.
- `shell=True`: **2** — both are *payload string content*
  (`modules/payloads/python/bind_udp.py` and its test), not executed
  locally. No local `subprocess` use outside payload strings.
- `os.system`: **1** — `interpreter.py:618` `command_exec`, the
  classic interactive `exec` command (operator's own shell, by
  design; must never be reachable from CLI/MCP — verified it isn't).
- `eval(`/`exec(`: 7, all encoder/payload string templates.
  `pickle` / `yaml.load`: **0**.

## 3. Recommendations (priority order)
1. **P1** — remove `pkg_resources` dependency (`importlib.resources`)
   or declare `setuptools<81`; clean-install import sweep must pass.
2. **P2** — make tests collectable from declared dev deps: vendor or
   replace `threat9-test-bed` (dead `git://`, unbuildable sdist), add
   `faker`/`pyopenssl`/`flask` to `[dev]`, or make `conftest.py`
   skip gracefully when the test-bed is absent.
3. **S1** — widen module-name validator / rename 3 modules; remove
   the strict-xfail.
4. **T1** — fix `modules/exploit` → `modules/exploits` in
   `test_module_info.py`; convert generator parametrize to lists
   before pytest 10.
5. **S3/S4** — option-value path restrictions; lock around
   `run_check` if concurrency is ever added.
6. Document the TLS `verify=False` default + CGNAT/link-local policy
   treatment in README/agent docs.

## 4. Reproduce
```bash
python3 -m venv /tmp/rsf-qa-venv
/tmp/rsf-qa-venv/bin/pip install pytest pytest-xdist requests paramiko \
    pysnmp pycryptodome cryptography telnetlib3 'setuptools<81' \
    faker flask pyopenssl gunicorn click
git clone --depth 1 https://github.com/threat9/threat9-test-bed /tmp/threat9-test-bed
cd routersploit-2026
PYTHONPATH=/tmp/threat9-test-bed:. /tmp/rsf-qa-venv/bin/python -m pytest \
    tests/test_security_2026.py -q -p no:cacheprovider   # 110 passed, 1 xfailed
PYTHONPATH=/tmp/threat9-test-bed:. /tmp/rsf-qa-venv/bin/python -m pytest \
    tests/ -q -p no:cacheprovider -n 8 --dist load       # full suite (>900 s here)
```
