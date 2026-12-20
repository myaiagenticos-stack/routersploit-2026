# RouterSploit 2026 — Upgrade Notes (v3.6.0)

Fork/modernization of Threat9 RouterSploit (BSD-3-Clause, see LICENSE +
NOTICE.md). Credit: Threat9 / Marcin Bury. Authorized testing only.

## What was broken (see AUDIT.md F-01..F-19)
PEP 668 install failure, telnetlib removed in Python 3.13, pysnmp 4.4.6 pin
vs 7.x API code, paramiko>=4 DSSKey removal, pytest 4.4 + dead git://
test-bed, Docker python:3.9 EOL, Travis dead, undeclared cryptography/
bluepy/pkg_resources, no JSON/non-interactive/agent interface.

## What changed
- Core: own stdlib socket telnet client (`core/telnet/telnet_proto.py`,
  IAC negotiation, no telnetlib/telnetlib3); lazy pysnmp (v3arch asyncio,
  >=7.1) + paramiko (DSSKey guard, ECDSA/Ed25519/OpenSSH keys) + bluepy
  with clear errors instead of import crashes; `pkg_resources` ->
  `importlib.resources`.
- Packaging: `pyproject.toml` (PEP 621/639), entry points `routersploit`
  + `rsf`, GitHub Actions CI 3.11/3.12/3.13, Dockerfile python:3.13-slim
  non-root, setup.py/Travis removed, bounded deps.
- Agent layer (new): `routersploit list|info|check --json`, `routersploit mcp`
  (stdlib JSON-RPC MCP stdio: rsf_list_modules / rsf_module_info / rsf_check).
  SAFETY LINE: MCP/CLI check-only, exploit `run()` never exposed; private/
  loopback/link-local targets default, public needs
  `ROUTERSPLOIT_ALLOW_PUBLIC=1`; module-name traversal + shell injection
  rejected (security tests).
- 360 modules listed (creds/exploits/payloads/encoders/scanners/generic);
  no new exploits invented.

## Verified (VM Python 3.12.3, coordinator re-run)
- compileall OK; import sweep with deps: 528/528 modules import OK
  (baseline with no deps: 293/360 modules, 67 missing-dep fails).
- New tests: 135 passed (telnet socket server 10, CLI/MCP 14-ish,
  security 110) via pytest --noconftest in QA venv.
- Clean venv `pip install .` OK (paramiko 5.1, pysnmp 7.1.38, requests
  2.34.2, cryptography 51, pycryptodome 4.8), `routersploit list --json`
  count=360, works with NO pkg_resources installed.
- CLI check vs 127.0.0.1:9 clean JSON vulnerable=false; public 8.8.8.8
  blocked exit 2; MCP initialize/tools/list/tools/call E2E OK.
- Legacy suite (QA): 575 pass / 121 fail / 1 skip / 1 xfail non-scenario;
  121 = pre-existing threat9-test-bed HttpServiceMock vs modern Flask,
  not 2026 code. Full suite cannot collect cleanly without test-bed.

## Honest limits
- NO real router/hardware tested; old modules may not work on modern
  firmware; check() can false-positive (status-200/substring patterns).
- Docker build UNTESTED (no docker in VM); Python 3.11/3.13 not run here
  (3.12 only; 3.13 by removal of removed APIs + CI matrix).
- pysnmp/paramiko live-server proof pending (stub/import verified).
- Central HTTP TLS verify=False default retained for embedded devices —
  only use on isolated lab LAN. Hardcoded timeouts retained.
- Bluetooth/bluepy optional, unmaintained upstream.

## Run on Zorin / Ubuntu 24.04+
```bash
sudo apt install pipx python3-venv   # if needed
pipx install ./routersploit-2026     # or: python3 -m venv .venv && .venv/bin/pip install .
routersploit                         # interactive shell
routersploit list --json
routersploit info exploits/routers/dlink/dir_300_600_rce --json
routersploit check exploits/cameras/acti/acm_5611_rce --target 192.168.1.1 --json
routersploit mcp                     # MCP stdio server (check/info only)
```
Docker: `docker build -t routersploit:3.5.0 . && docker run -it --rm routersploit:3.5.0`

## Phase 2 — v3.6.0 (new logic, Mirza Cyber Hub 2026)

- **Fingerprint engine** (`core/fingerprint/`): 32 signatures / 27 vendors
  in extensible `signatures.json`; HTTP(S) header/title/body match, favicon
  md5/sha256, TLS cert (own X.509 DER parser), banner grabs, UPnP SSDP
  (+ description XML only when LOCATION host == target), optional SNMP
  sysDescr; confidence scoring. CLI `fingerprint`, MCP `rsf_fingerprint`.
- **Smart scan** (`core/smartscan/`): fingerprint → vendor/model/service
  module selection (unknown device = small safe set, not all modules),
  baseline-diff catch-all detection, confidence scoring
  (confirmed/likely/possible), concurrent rate-limited check()-only runs
  with overall timeout budget. CLI `scan`, MCP `rsf_scan`.
- **New generic audit modules** (`generic/audit/`): exposed admin
  interface, UPnP exposure (WANIPConnection info only), cleartext
  services, TLS weak config, HTTP security headers. **Creds logic**
  (`core/creds_logic.py`): lockout/captcha detection, stop-on-lockout,
  jitter + token-bucket rate limiting (pure, adoptable by creds modules).
- **11 CVE detection modules** (2023–2024, NVD/vendor-advisory verified,
  see CVE-RESEARCH.md): CVE-2023-1389, CVE-2023-33538, CVE-2023-50224,
  CVE-2023-36187, CVE-2024-3080, CVE-2023-28771, CVE-2024-11667,
  CVE-2023-30799, CVE-2023-20198, CVE-2024-0769, CVE-2024-3273.
  Detection only — version/fingerprint evidence, no exploit payloads.
  Version extraction ignores Server-header noise versions
  (`core/versioning.find_version_match`, regression-tested).
- **Reporting** (`core/reporting/`): self-contained HTML + JSON reports,
  all target data HTML-escaped. **Workspace** (`core/workspace.py`):
  save/load/list/show targets, secrets redacted, traversal-safe filenames.
- Module count 360 → **376**. MCP tools 3 → **5**.
- Verified: 508 tests passed (new + existing 2026 suites + module-info),
  import sweep 554/554, mock-router E2E (fingerprint TP-Link Archer AX21
  confidence 0.87, smart-select puts CVE-2023-1389 check first, check
  True on vulnerable firmware, HTML report + workspace save/list).
- Honest limits: no real router tested; CVE checks are detection, not
  proven exploitation, and return None when firmware is not exposed;
  SSDP transport + SNMP live path + TLS1.0/1.1 acceptance unproven in VM;
  Docker build untested; Python 3.11/3.13 via CI matrix only.
