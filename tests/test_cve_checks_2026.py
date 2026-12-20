"""Detection-only CVE check modules (2026): version boundaries + info validity.

Pure-function tests via each module's assess(text); no network, no device.
Mock-HTTP tests stub http_request to prove check() wiring and that run()
only reports + remediation.
"""
import importlib
import re

import pytest

from routersploit.core.versioning import compare_versions, parse_version, version_in_range

MODULES = {
    "CVE-2023-1389": "routersploit.modules.exploits.routers.tplink.archer_ax21_cve_2023_1389_check",
    "CVE-2023-33538": "routersploit.modules.exploits.routers.tplink.tl_wr_series_cve_2023_33538_check",
    "CVE-2023-50224": "routersploit.modules.exploits.routers.tplink.tl_wr841n_cve_2023_50224_check",
    "CVE-2023-36187": "routersploit.modules.exploits.routers.netgear.multi_cve_2023_36187_check",
    "CVE-2024-3080": "routersploit.modules.exploits.routers.asus.multi_cve_2024_3080_check",
    "CVE-2023-28771": "routersploit.modules.exploits.routers.zyxel.firewall_cve_2023_28771_check",
    "CVE-2024-11667": "routersploit.modules.exploits.routers.zyxel.firewall_cve_2024_11667_check",
    "CVE-2023-30799": "routersploit.modules.exploits.routers.mikrotik.routeros_cve_2023_30799_check",
    "CVE-2023-20198": "routersploit.modules.exploits.routers.cisco.iosxe_cve_2023_20198_check",
    "CVE-2024-0769": "routersploit.modules.exploits.routers.dlink.dir_859_cve_2024_0769_check",
    "CVE-2024-3273": "routersploit.modules.exploits.routers.dlink.dns_nas_cve_2024_3273_check",
}

# (vulnerable banner, patched/not-model banner, unknown banner)
CASES = {
    "CVE-2023-1389": (
        "TP-Link Archer AX21 firmware 1.1.3 Build 20230101",
        "TP-Link Archer AX21 firmware 1.1.4 Build 20230219",
        "TP-Link Archer AX21",
    ),
    "CVE-2023-33538": (
        "TP-Link TL-WR940N V4",
        "TP-Link TL-WR940N V6",
        "TP-Link TL-WR940N",
    ),
    "CVE-2023-50224": (
        "TP-Link TL-WR841N V11 firmware 11_200101",
        "TP-Link TL-WR841N V11 firmware 11_211209",
        "TP-Link TL-WR841N V11",
    ),
    "CVE-2023-36187": (
        "NETGEAR R6400v2 firmware 1.0.4.100",
        "NETGEAR R6400v2 firmware 1.0.4.118",
        "NETGEAR R6400v2",
    ),
    "CVE-2024-3080": (
        "ASUS RT-AX88U firmware 3.0.0.4.388_24198",
        "ASUS RT-AX88U firmware 3.0.0.4.388_24209",
        "ASUS RT-AX88U",
    ),
    "CVE-2023-28771": (
        "Zyxel USG FLEX ZLD V5.35",
        "Zyxel USG FLEX ZLD V5.36",
        "Zyxel USG FLEX",
    ),
    "CVE-2024-11667": (
        "Zyxel ATP ZLD V5.38",
        "Zyxel ATP ZLD V5.39",
        "Zyxel ATP",
    ),
    "CVE-2023-30799": (
        "MikroTik RouterOS v6.49.6",
        "MikroTik RouterOS v6.49.7",
        "MikroTik RouterOS",
    ),
    "CVE-2023-20198": (
        "Cisco IOS XE 17.9.4",
        "Cisco IOS XE 17.9.4a",
        "Cisco IOS XE",
    ),
    "CVE-2024-0769": (
        "D-Link DIR-859 firmware 1.06B01",
        "D-Link DIR-882 firmware 1.20",
        "",
    ),
    "CVE-2024-3273": (
        "D-Link DNS-320L firmware 1.11",
        "D-Link DNS-320 firmware 2.05",
        "",
    ),
}


def load(cve):
    return importlib.import_module(MODULES[cve])


@pytest.mark.parametrize("cve", sorted(MODULES))
def test_module_info_valid(cve):
    mod = load(cve)
    info = mod.Exploit._Exploit__info__
    assert re.fullmatch(r"CVE-\d{4}-\d{4,}", mod.CVE_ID)
    assert mod.CVE_ID == cve
    assert isinstance(info["name"], str) and cve in info["name"]
    assert "detection only, exploitation not implemented/proven" in info["description"].lower()
    assert any("Mirza Cyber Hub" in a and "2026" in a for a in info["authors"])
    assert isinstance(info["references"], tuple) and info["references"]
    assert any(cve in r for r in info["references"])
    assert all(r.startswith("https://") for r in info["references"])
    assert isinstance(info["devices"], tuple) and info["devices"]
    assert mod.REMEDIATION


@pytest.mark.parametrize("cve", sorted(CASES))
def test_assess_boundaries(cve):
    mod = load(cve)
    vulnerable, patched, unknown = CASES[cve]
    assert mod.assess(vulnerable) is True
    assert mod.assess(patched) is False
    assert mod.assess(unknown) is None
    assert mod.assess("") is None
    assert mod.assess("Some Other Vendor Router 9.9.9") is False


@pytest.mark.parametrize(
    "cve,banner,expected",
    [
        # Extra boundaries beyond the headline case per module.
        ("CVE-2023-1389", "Archer AX21 1.1.4 Build 20230101", True),
        ("CVE-2023-1389", "Archer AX21 1.2.0", False),
        ("CVE-2023-1389", "Archer AX21 1.1.4", None),
        ("CVE-2023-33538", "TL-WR841N V10", True),
        ("CVE-2023-33538", "TL-WR740N V2", True),
        ("CVE-2023-33538", "TL-WR841N V12", False),
        ("CVE-2023-50224", "TL-WR841N V12 12_230316", True),
        ("CVE-2023-50224", "TL-WR841N V12 12_230317", False),
        ("CVE-2023-50224", "TL-WR841N V8", True),
        ("CVE-2023-36187", "RAX80 1.0.4.119", True),
        ("CVE-2023-36187", "R6400 1.0.1.70", False),
        ("CVE-2024-3080", "ZenWiFi XT8 3.0.0.4.388_24609", True),
        ("CVE-2024-3080", "RT-AC68U 3.0.0.4.386_51669", False),
        ("CVE-2023-28771", "Zyxel ZyWALL ZLD V4.73", True),
        ("CVE-2023-28771", "Zyxel ZyWALL ZLD V4.73 Patch 1", False),
        ("CVE-2023-28771", "Zyxel ATP ZLD V4.59", False),
        ("CVE-2024-11667", "Zyxel USG FLEX ZLD V5.00", True),
        ("CVE-2024-11667", "Zyxel USG FLEX ZLD V4.73", False),
        ("CVE-2023-30799", "RouterOS v7.6", True),
        ("CVE-2023-30799", "RouterOS v7.7", False),
        ("CVE-2023-20198", "Cisco IOS XE 16.12.10", True),
        ("CVE-2023-20198", "Cisco IOS XE 17.3.8a", False),
        ("CVE-2023-20198", "Cisco IOS XE 15.2.1", False),
        ("CVE-2023-20198", "Cisco IOS XE 17.12.1", None),
        ("CVE-2024-3273", "D-Link DNS-340L", True),
    ],
)
def test_assess_extra_boundaries(cve, banner, expected):
    assert load(cve).assess(banner) is expected


def test_versioning_helper():
    assert parse_version("17.9.4a") == ((17, 9, 4), 0, "a")
    assert parse_version("garbage") is None
    assert parse_version("") is None
    assert compare_versions("1.1.4", "1.1.10") == -1
    assert compare_versions("4.73 Patch 1", "4.73") == 1
    assert compare_versions("3.0.0.4.388_24609", "3.0.0.4.388_24609") == 0
    assert compare_versions("x", "1.0") is None
    assert version_in_range("5.35", "4.60", "5.35") is True
    assert version_in_range("5.36", "4.60", "5.35") is False
    assert version_in_range("nope", "4.60", "5.35") is None


class _FakeResponse:
    def __init__(self, text):
        self.text = text
        self.headers = {"Server": "test"}


@pytest.mark.parametrize("cve", sorted(CASES))
def test_check_mock_http(cve):
    mod = load(cve)
    exploit = mod.Exploit()
    vulnerable, patched, _unknown = CASES[cve]

    calls = []

    def fake_request(method, path, **kwargs):
        calls.append((method, path))
        return _FakeResponse(vulnerable)

    exploit.http_request = fake_request
    assert exploit.check() is True
    # Detection only: exactly one safe GET of the web root, nothing else.
    assert calls == [("GET", "/")]

    exploit.http_request = lambda method, path, **kw: _FakeResponse(patched)
    assert exploit.check() is False

    exploit.http_request = lambda method, path, **kw: None
    assert exploit.check() is None


def test_run_prints_remediation(monkeypatch):
    # Printer output goes through a queue thread started by the CLI, so
    # capture at the module's print_* functions instead of stdout.
    mod = load("CVE-2023-1389")
    lines = []
    for name in ("print_success", "print_status", "print_error"):
        monkeypatch.setattr(mod, name, lambda *a, **kw: lines.append(" ".join(str(x) for x in a)))
    exploit = mod.Exploit()
    exploit.http_request = lambda method, path, **kw: _FakeResponse(CASES["CVE-2023-1389"][0])
    exploit.run()
    out = "\n".join(lines)
    assert "CVE-2023-1389" in out
    assert "Remediation" in out


def test_assess_ignores_server_header_noise_version():
    """Server: Python/x.y.z before firmware must not decide the verdict."""
    from routersploit.modules.exploits.routers.tplink.archer_ax21_cve_2023_1389_check import assess

    text = ("Server: BaseHTTP/0.6 Python/3.12.3, TP-LINK Router\n"
            "<title>TP-LINK Archer AX21</title> Firmware Version: 1.1.3 Build 20230101")
    assert assess(text) is True
    assert assess(text.replace("1.1.3 Build 20230101", "1.1.4 Build 20230219")) is False
