# RouterSploit — Exploitation Framework for Embedded Devices

[![Release](https://img.shields.io/github/v/release/myaiagenticos-stack/routersploit-2026?color=16A34A&labelColor=07120D)](https://github.com/myaiagenticos-stack/routersploit-2026/releases/latest) [![Stars](https://img.shields.io/github/stars/myaiagenticos-stack/routersploit-2026?color=16A34A&labelColor=07120D)](https://github.com/myaiagenticos-stack/routersploit-2026/stargazers) [![License](https://img.shields.io/github/license/myaiagenticos-stack/routersploit-2026?color=16A34A&labelColor=07120D)](LICENSE) [![CI](https://github.com/myaiagenticos-stack/routersploit-2026/actions/workflows/ci.yml/badge.svg)](https://github.com/myaiagenticos-stack/routersploit-2026/actions/workflows/ci.yml)

![RouterSploit 2026 demo](docs/demo.png)

⬇️ [Download v3.6.0 zip](https://github.com/myaiagenticos-stack/routersploit-2026/releases/latest) → unzip → `pipx install .` (Python 3.11-3.13)


[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: BSD-3-Clause](https://img.shields.io/badge/License-BSD--3--Clause-green.svg)](LICENSE)

> ## ⚠️ AUTHORIZED USE ONLY
>
> RouterSploit is a penetration-testing framework for embedded devices.
> **Use it only on systems and networks you own, or that you are explicitly
> authorized in writing to test.** Unauthorized access to other people's
> devices or networks is illegal in most jurisdictions and can cause real
> damage to fragile embedded systems. The authors and contributors accept
> no liability for misuse. If you are not sure you are authorized, stop.

RouterSploit, originally created by [Threat9](https://github.com/threat9/routersploit),
is an open-source exploitation framework dedicated to embedded devices. This
tree is the **2026 modernization** (v3.6.0, Python 3.11–3.13): modern
packaging, a non-interactive JSON CLI, an MCP server for agent tooling,
a fingerprint engine, smart scan logic, new audit + CVE detection modules,
HTML/JSON reporting and a target workspace,
on top of the original module collection. See [NOTICE.md](NOTICE.md) for
attribution and exactly what changed, and [LICENSE](LICENSE) (BSD-3-Clause,
preserved verbatim).

It consists of various modules that aid penetration testing operations:

* **exploits** — modules that take advantage of identified vulnerabilities
* **creds** — modules designed to test credentials against network services
* **scanners** — modules that check if a target is vulnerable to any exploit
* **payloads** — modules that generate payloads for various architectures
* **generic** — modules that perform generic attacks

## Phase 2 (v3.6.0) — new logic

**Fingerprint engine** — vendor/model/firmware/services from HTTP(S)
headers+title+body signatures (32 signatures, 27 vendors, extensible
`signatures.json`), favicon hash, TLS certificate, SSH/Telnet/FTP/SMTP
banners, UPnP SSDP, optional SNMP sysDescr, with confidence scoring:

```bash
routersploit fingerprint --target 192.168.1.1 --json
```

**Smart scan** — fingerprint first, auto-select only relevant modules
(vendor/model/service match instead of a blind 376-module blast),
baseline-diff false-positive reduction (random-path catch-all detection),
per-finding confidence (confirmed/likely/possible), concurrent checks
with rate limit + timeout budget. Check-only, never exploits:

```bash
routersploit scan --target 192.168.1.1 --json
routersploit scan --target 192.168.1.1 --report report.html --save
routersploit targets list
routersploit targets show 192.168.1.1
```

**New modules** — 5 generic audit modules (`generic/audit/*`: exposed
admin interface, UPnP exposure, cleartext services, TLS weak config,
HTTP security headers), creds lockout/rate-limit/jitter logic, and 11
detection-only CVE check modules for 2023–2024 router CVEs (TP-Link,
Netgear, ASUS, Zyxel, MikroTik, Cisco, D-Link — see
[CVE-RESEARCH.md](CVE-RESEARCH.md); detection only, no exploit payloads).

**MCP tools** — `rsf_list_modules`, `rsf_module_info`, `rsf_check`,
`rsf_fingerprint`, `rsf_scan` (check/info only; public targets need
`ROUTERSPLOIT_ALLOW_PUBLIC=1`).

Reports are self-contained HTML (no external assets) or JSON; the target
workspace (`~/.routersploit/workspace`, override
`ROUTERSPLOIT_WORKSPACE`) stores fingerprint + findings with secrets
redacted.


## Installation

Requires **Python 3.11, 3.12 or 3.13**.

### Zorin OS / Ubuntu 24.04+ (PEP 668: use pipx or a venv)

Modern Debian-family systems mark the system Python as
*externally managed* (PEP 668), so a bare `pip install .` will be refused.
Do **not** use `--break-system-packages`. Use pipx (recommended for a CLI
tool) or a virtual environment:

```bash
sudo apt update
sudo apt install -y git pipx python3-venv
git clone https://github.com/myaiagenticos-stack/routersploit-2026
cd routersploit-2026
pipx install .
routersploit            # interactive shell
```

Or with a venv:

```bash
git clone https://github.com/myaiagenticos-stack/routersploit-2026
cd routersploit-2026
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
routersploit
```

From a source checkout without installing, the legacy launcher still works
inside an activated venv with dependencies installed
(`python -m pip install -r requirements.txt`):

```bash
python3 rsf.py
```

Bluetooth Low Energy modules are optional and Linux-only
(`pip install ".[bluetooth]"`, needs `libglib2.0-dev`); `bluepy` is
unmaintained upstream and not required for normal use.

### Docker

```bash
git clone https://github.com/myaiagenticos-stack/routersploit-2026
cd routersploit-2026
docker compose run --rm routersploit          # interactive shell
docker compose run --rm routersploit list --json
```

Or plain Docker:

```bash
docker build -t routersploit:3.6.0 .
docker run --rm -it routersploit:3.6.0
docker run --rm routersploit:3.6.0 list --json
```

The image is based on `python:3.13-slim` and runs as a non-root user.

## Usage

### Interactive shell

```bash
routersploit
```

```text
rsf > use exploits/routers/dlink/dsl_2750b_rce
rsf (D-Link DSL-2750B RCE) > set target 192.168.1.1
rsf (D-Link DSL-2750B RCE) > check
rsf (D-Link DSL-2750B RCE) > run
```

(Only ever point this at devices you own or are authorized to test — see the
warning at the top.)

### Non-interactive JSON CLI (for scripts and agents)

```bash
# List all modules as JSON
routersploit list --json

# Show one module's metadata/options as JSON
routersploit info exploits/routers/dlink/dsl_2750b_rce --json

# Run a module's check() against a target, result as JSON
routersploit check exploits/routers/dlink/dsl_2750b_rce --target 192.168.1.1 --json
```

### MCP server (agent tooling)

```bash
routersploit mcp
```

This starts a Model Context Protocol server on stdio, exposing module
listing/info/check operations as MCP tools for compatible agent clients.
Point your MCP client at the `routersploit` executable with the single
argument `mcp`, e.g.:

```json
{
  "mcpServers": {
    "routersploit": {
      "command": "routersploit",
      "args": ["mcp"]
    }
  }
}
```

The same authorized-use rules apply to every tool call.

## Development

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m compileall -q routersploit rsf.py
python -m ruff check routersploit rsf.py
python -m pytest --noconftest -q tests/core/test_option.py tests/test_module_info.py
```

CI (GitHub Actions) runs the above on Python 3.11 / 3.12 / 3.13 plus a
Docker build.

## Honest limits

- **Old modules.** Much of the module collection targets long-EOL firmware
  and has not been re-proven against real hardware in this modernization.
  A module existing — or its `check` returning a result — is not proof it
  works on your device. There is **no real-hardware proof** behind this
  release; validate in a lab you own.
- **Test suite.** The historical suite depended on the now-removed
  `threat9-test-bed` (dead `git://` dependency). CI runs a subset
  (`--noconftest`); the full suite needs that harness ported before it can
  run again. Do not read CI green as "all modules verified".
- **Bluetooth** support depends on unmaintained `bluepy` and is best-effort.
- Embedded devices are fragile: exploit attempts can crash or brick them.
  Lab hardware only.

## License & acknowledgments

BSD-3-Clause — see [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
Original framework by [Threat9](https://www.threat9.com); interactive-shell
lineage via [Riposte](https://github.com/fwkz/riposte). Community:
[Embedded Exploitation Discord](https://discord.gg/UCXARN2vBx).
---
## 🧬 MirzaCyberHub Ecosystem
[GRIM](https://github.com/myaiagenticos-stack/grim) · [GRIM Network](https://github.com/myaiagenticos-stack/grim-network) · [Binary Triage](https://github.com/myaiagenticos-stack/binary-triage) · [RouterSploit 2026](https://github.com/myaiagenticos-stack/routersploit-2026) · [GRIM OSINT Hunter](https://github.com/myaiagenticos-stack/grim-osint-hunter) · [👤 Profile](https://github.com/myaiagenticos-stack)

⭐ If this tool helps you, a star helps other researchers find it.
