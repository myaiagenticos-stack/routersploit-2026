# NOTICE — RouterSploit 2026 modernization

## Attribution

RouterSploit Framework (RSF) was created by **Threat9**
(<https://github.com/threat9/routersploit>, <https://www.threat9.com>).
Original copyright: "Copyright 2018, The RouterSploit Framework (RSF) by
Threat9". The original code, modules, wordlists and resources remain the work
of Threat9 and its contributors. This 2026 tree is a modernization of that
project, not a new framework, and credit for the original work stays with
Threat9.

## License

BSD-3-Clause. The original `LICENSE` file is preserved verbatim and governs
both the original code and these modifications. Neither the name of the
RouterSploit Framework nor the names of its contributors may be used to
endorse or promote products derived from this software without specific prior
written permission (LICENSE, condition 3).

## What changed in the 2026 modernization (packaging/CI/Docker layer)

- Version bumped 3.4.7 -> **3.5.0**; Python support is now **>=3.11,<3.14**
  (was effectively 3.6-era).
- `setup.py` replaced by PEP 621 `pyproject.toml` (setuptools backend);
  console entry points `routersploit` and `rsf` -> `routersploit.cli:main`.
  The legacy `./rsf.py` launcher still works from a source checkout.
- Dependency ranges modernized and bounded: `requests>=2.32,<3`,
  `paramiko>=3.4,<6`, `pysnmp>=7.1,<8` (v3arch asyncio API; replaces the
  `pysnmp==4.4.6` pin), `pycryptodome>=3.20,<5`, telnet via own socket client, no telnetlib3
  (stdlib `telnetlib` was removed in Python 3.13) and `cryptography`
  (imported directly by the heartbleed module).
- `.travis.yml` (Python 3.6) replaced by GitHub Actions CI on
  Python 3.11 / 3.12 / 3.13 (compileall + ruff critical rules + a pytest
  subset + Docker build).
- Dockerfile moved to `python:3.13-slim`, installs the package with
  `pip install .`, and runs as a non-root user with
  `ENTRYPOINT ["routersploit"]`.
- `requirements-dev.txt`: modern `pytest>=8`; the dead
  `git+git://github.com/threat9/threat9-test-bed` dependency was removed
  (GitHub disabled the git:// protocol). Tests depending on that harness
  need porting before the full suite can run again.
- README rewritten: authorized-use warning, PEP 668-safe install
  (venv/pipx) for Zorin OS / Ubuntu 24.04+, Docker, and the non-interactive
  JSON CLI + MCP (`routersploit mcp`) usage.

Other layers of the 2026 upgrade (core/API/CLI/MCP code under
`routersploit/**`) are documented by their own owners; see `AUDIT.md` if
present.

## Honest limits

- Most exploit/creds modules are old (many target long-EOL firmware) and have
  **not** been re-proven against real hardware in this modernization.
- The full historical test suite is not green: it depended on the removed
  threat9-test-bed. CI runs a subset only.
- Bluetooth (`bluepy`) support is optional, Linux-only and unmaintained
  upstream.

## Authorized use only

Use only on systems and networks you own or are explicitly authorized in
writing to test. See README.md.

## Upstream license commentary (moved from LICENSE for SPDX detection)

The above licensing was taken from the BSD licensing and is applied to
RouterSploit Framework as well. Note that the RouterSploit Framework is
provided as is, and is a royalty free open-source application. Feel free to
modify, use, change, market, do whatever you want with it as long as you
give the appropriate credit. (Threat9, original LICENSE trailing note —
moved here verbatim in substance so GitHub detects BSD-3-Clause; the
license text itself is unchanged.)
