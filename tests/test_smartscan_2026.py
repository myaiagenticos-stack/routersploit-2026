"""Tests for routersploit.core.smartscan (2026 smart-scan logic).

No network except the policy gate (which rejects before any socket):
selection/scoring are pure, baseline uses an injected fetch, and
scan_target runs against monkeypatched run_check/fingerprint.
"""

import os
import sys
import time
import types

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from routersploit import agent_api  # noqa: E402
from routersploit.core import smartscan  # noqa: E402
from routersploit.core.smartscan import (  # noqa: E402
    baseline_diff,
    scan_target,
    score_finding,
    select_modules,
)

MODULES = [
    {"name": "exploits/routers/tplink/archer_c7_rce",
     "title": "TP-Link Archer C7 RCE", "devices": ["TP-Link Archer C7"]},
    {"name": "exploits/routers/tplink/wr740n_rce",
     "title": "TP-Link WR740N RCE", "devices": ["TP-Link TL-WR740N"]},
    {"name": "exploits/routers/dlink/dir_600_rce",
     "title": "D-Link DIR-600 RCE", "devices": ["D-Link DIR-600"]},
    {"name": "creds/routers/tplink/ssh_default_creds"},
    {"name": "creds/routers/tplink/telnet_default_creds"},
    {"name": "creds/routers/dlink/ssh_default_creds"},
    {"name": "exploits/generic/heartbleed"},
    {"name": "creds/generic/ssh_default"},
    {"name": "creds/generic/ssh_bruteforce"},
    {"name": "scanners/routers/router_scan"},
    {"name": "scanners/autopwn"},
    {"name": "generic/upnp/ssdp_msearch"},
    {"name": "generic/bluetooth/btle_scan"},
    {"name": "payloads/python/reverse_tcp"},
    {"name": "encoders/php/base64"},
]

TPLINK_FP = {
    "vendor": "TP-Link",
    "model": "Archer C7",
    "services": [{"port": 80, "name": "http"}, {"port": 22, "name": "ssh"}],
}


def names(selected):
    return [entry["name"] for entry in selected]


# ---------------------------------------------------------------------------
# select_modules
# ---------------------------------------------------------------------------

def test_exports():
    assert smartscan.__all__ == [
        "select_modules", "baseline_diff", "score_finding", "scan_target"]


def test_select_tplink_picks_tplink_excludes_dlink():
    selected = select_modules(TPLINK_FP, modules=MODULES)
    picked = names(selected)
    assert "exploits/routers/tplink/archer_c7_rce" in picked
    assert "creds/routers/tplink/ssh_default_creds" in picked
    assert not any("dlink" in name for name in picked)
    assert not any(name.startswith(("payloads/", "encoders/")) for name in picked)
    assert "scanners/autopwn" not in picked
    # Model match ranks the exact device first.
    assert picked[0] == "exploits/routers/tplink/archer_c7_rce"
    assert all(0 < e["score"] <= 1 and e["reasons"] for e in selected)
    assert [e["score"] for e in selected] == sorted(
        (e["score"] for e in selected), reverse=True)


def test_select_service_filtering():
    picked = names(select_modules(TPLINK_FP, modules=MODULES))
    # SSH fingerprinted, Telnet not: telnet creds drop out.
    assert "creds/routers/tplink/ssh_default_creds" in picked
    assert "creds/routers/tplink/telnet_default_creds" not in picked
    assert "generic/bluetooth/btle_scan" not in picked


def test_select_unknown_fingerprint_safe_set():
    for fingerprint in ({}, None, {"vendor": "unknown"}):
        # "unknown" vendor matches no module vendor -> still not all modules;
        # empty/None must give the documented safe set.
        selected = select_modules(fingerprint, modules=MODULES)
        picked = names(selected)
        assert len(picked) < len(MODULES)
        assert not any("/tplink/" in n or "/dlink/" in n for n in picked)
        assert "scanners/autopwn" not in picked
        assert "creds/generic/ssh_bruteforce" not in picked
        assert not any(n.startswith(("payloads/", "encoders/")) for n in picked)
    picked = names(select_modules({}, modules=MODULES))
    assert "scanners/routers/router_scan" in picked
    assert "exploits/generic/heartbleed" in picked
    assert "creds/generic/ssh_default" in picked
    assert "generic/upnp/ssdp_msearch" in picked
    assert "generic/bluetooth/btle_scan" not in picked


def test_select_unknown_but_services_known():
    fingerprint = {"services": [{"port": 22, "name": "ssh"},
                                {"port": 1900, "name": "upnp"}]}
    selected = select_modules(fingerprint, modules=MODULES)
    picked = names(selected)
    assert not any("/tplink/" in n or "/dlink/" in n for n in picked)
    ssh = next(e for e in selected if e["name"] == "creds/generic/ssh_default")
    assert any("service match" in r for r in ssh["reasons"])


def test_select_vendor_alias_and_title_sniffing():
    for fingerprint in ({"vendor": "tplink"}, {"vendor": "TP-LINK Technologies"},
                        {"title": "TP-Link Archer login"}):
        picked = names(select_modules(fingerprint, modules=MODULES))
        assert "exploits/routers/tplink/wr740n_rce" in picked
        assert not any("dlink" in n for n in picked)


def test_select_model_only_matches_across_vendors():
    picked = names(select_modules({"model": "DIR-600"}, modules=MODULES))
    assert "exploits/routers/dlink/dir_600_rce" in picked


def test_select_real_module_index_tplink():
    """Integration: real 360-module index, enriched with module_info."""
    selected = select_modules(TPLINK_FP)
    picked = names(selected)
    assert any("/tplink/" in n for n in picked)
    assert not any("/dlink/" in n or "/netgear/" in n for n in picked)
    assert len(picked) < 60  # ranked shortlist, not blind all-360
    unknown = select_modules({})
    assert 0 < len(unknown) < 30
    assert not any("/tplink/" in n for n in names(unknown))


# ---------------------------------------------------------------------------
# baseline_diff
# ---------------------------------------------------------------------------

LOGIN_PAGE = "<html><title>Router Login</title><body>Please log in</body></html>"


def test_baseline_catchall():
    def fetch(url, timeout=None):
        return 200, LOGIN_PAGE
    result = baseline_diff("127.0.0.1", 80, fetch=fetch)
    assert result["is_catchall"] is True
    assert result["similarity"] == 1.0
    assert result["root_status"] == 200
    assert result["baseline_status"] == 200
    assert result["error"] is None


def test_baseline_normal_404():
    def fetch(url, timeout=None):
        if url.endswith(":80/"):
            return 200, LOGIN_PAGE
        return 404, "<html><body>404 Not Found</body></html>"
    result = baseline_diff("127.0.0.1", 80, fetch=fetch)
    assert result["is_catchall"] is False
    assert result["baseline_status"] == 404
    assert result["similarity"] < 0.85


def test_baseline_same_404_is_not_catchall():
    def fetch(url):
        return 404, "not found"
    result = baseline_diff("127.0.0.1", 8080, fetch=fetch)
    assert result["is_catchall"] is False


def test_baseline_dict_fetch_and_volatile_body():
    calls = []

    def fetch(url, timeout=None):
        calls.append(url)
        return {"status": 200,
                "body": LOGIN_PAGE + " session %s" % ("a" * 32)}
    result = baseline_diff("127.0.0.1", 443, use_ssl=True, fetch=fetch)
    assert result["is_catchall"] is True
    assert calls[0] == "https://127.0.0.1:443/"
    assert "rsf-baseline-" in calls[1]


def test_baseline_fetch_failure_and_policy():
    def boom(url, timeout=None):
        raise ConnectionError("refused")
    result = baseline_diff("127.0.0.1", 80, fetch=boom)
    assert result["is_catchall"] is False
    assert result["root_status"] is None
    assert "refused" in result["error"]

    # Real fetch enforces policy before any socket: public target blocked.
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("ROUTERSPLOIT_ALLOW_PUBLIC", raising=False)
        with pytest.raises(agent_api.PolicyError):
            baseline_diff("8.8.8.8", 80)


# ---------------------------------------------------------------------------
# score_finding
# ---------------------------------------------------------------------------

NORMAL_BASELINE = {"is_catchall": False, "similarity": 0.2,
                   "baseline_status": 404, "root_status": 200}
CATCHALL_BASELINE = {"is_catchall": True, "similarity": 0.99,
                     "baseline_status": 200, "root_status": 200}
TPLINK_CHECK = {"module": "exploits/routers/tplink/archer_c7_rce",
                "vulnerable": True, "output": "uid=0(root)"}


def test_score_confirmed_needs_true_vendor_and_clean_baseline():
    scored = score_finding(TPLINK_CHECK, TPLINK_FP, NORMAL_BASELINE)
    assert scored["confidence"] == "confirmed"
    assert scored["score"] >= 0.8


def test_score_catchall_lowers_below_confirmed():
    scored = score_finding(TPLINK_CHECK, TPLINK_FP, CATCHALL_BASELINE)
    assert scored["confidence"] != "confirmed"
    assert scored["score"] < score_finding(
        TPLINK_CHECK, TPLINK_FP, NORMAL_BASELINE)["score"]
    assert any("catch-all" in r for r in scored["reasons"])


def test_score_false_and_inconclusive_never_confirmed():
    for vulnerable in (False, None):
        scored = score_finding(
            dict(TPLINK_CHECK, vulnerable=vulnerable), TPLINK_FP, NORMAL_BASELINE)
        assert scored["confidence"] == "possible"
        assert scored["score"] < 0.55


def test_score_unknown_fingerprint_true_is_likely():
    scored = score_finding(
        {"module": "exploits/generic/heartbleed", "vulnerable": True}, {}, None)
    assert scored["confidence"] == "likely"


def test_score_vendor_mismatch_lowers():
    mismatched = score_finding(
        {"module": "exploits/routers/dlink/dir_600_rce", "vulnerable": True},
        TPLINK_FP, NORMAL_BASELINE)
    matched = score_finding(TPLINK_CHECK, TPLINK_FP, NORMAL_BASELINE)
    assert mismatched["score"] < matched["score"]
    assert mismatched["confidence"] != "confirmed"
    assert any("mismatch" in r for r in mismatched["reasons"])


# ---------------------------------------------------------------------------
# scan_target
# ---------------------------------------------------------------------------

def _fake_run_check_factory(verdicts, calls):
    def fake_run_check(name, target, port=None, options=None):
        calls.append((name, target))
        vulnerable = verdicts.get(name, False)
        return {"module": name, "target": target, "port": port,
                "vulnerable": vulnerable,
                "result": repr(vulnerable),
                "error": None,
                "output": "evidence for %s" % name if vulnerable else ""}
    return fake_run_check


def _normal_fetch(url, timeout=None):
    if url.endswith(":80/"):
        return 200, LOGIN_PAGE
    return 404, "not found"


def test_scan_target_end_to_end(monkeypatch):
    calls = []
    verdicts = {"exploits/routers/tplink/archer_c7_rce": True}
    monkeypatch.setattr(agent_api, "run_check",
                        _fake_run_check_factory(verdicts, calls))
    result = scan_target("127.0.0.1", timeout=10, fingerprint=TPLINK_FP,
                         modules=MODULES, fetch=_normal_fetch)
    assert result["target"] == "127.0.0.1"
    assert result["fingerprint"] == TPLINK_FP
    assert result["baseline"]["is_catchall"] is False
    assert result["duration_s"] >= 0
    assert result["errors"] == []
    # Every selected module was checked exactly once, check-only.
    assert sorted(n for n, _ in calls) == sorted(names(result["selected"]))
    assert all(target == "127.0.0.1" for _, target in calls)
    # Findings cover all completed checks, vulnerable first.
    assert len(result["findings"]) == len(result["selected"])
    top = result["findings"][0]
    assert top["module"] == "exploits/routers/tplink/archer_c7_rce"
    assert top["vulnerable"] is True
    assert top["confidence"] == "confirmed"
    assert "evidence" in top["evidence"]
    assert not any("dlink" in f["module"] for f in result["findings"])


def test_scan_target_catchall_downgrades(monkeypatch):
    calls = []
    verdicts = {"exploits/routers/tplink/archer_c7_rce": True}
    monkeypatch.setattr(agent_api, "run_check",
                        _fake_run_check_factory(verdicts, calls))
    result = scan_target("127.0.0.1", timeout=10, fingerprint=TPLINK_FP,
                         modules=MODULES,
                         fetch=lambda url, timeout=None: (200, LOGIN_PAGE))
    assert result["baseline"]["is_catchall"] is True
    top = result["findings"][0]
    assert top["vulnerable"] is True
    assert top["confidence"] != "confirmed"


def test_scan_target_max_modules_and_errors(monkeypatch):
    def flaky(name, target, port=None, options=None):
        if "heartbleed" in name:
            raise RuntimeError("boom")
        return {"module": name, "vulnerable": None, "result": None,
                "error": "no check", "output": ""}
    monkeypatch.setattr(agent_api, "run_check", flaky)
    result = scan_target("127.0.0.1", timeout=10, max_modules=3,
                         fingerprint={}, modules=MODULES, fetch=_normal_fetch)
    assert len(result["selected"]) == 3
    assert result["errors"]  # exception and/or per-module errors recorded
    assert all("error" in e for e in result["errors"])


def test_scan_target_overall_timeout_budget(monkeypatch):
    def slow(name, target, port=None, options=None):
        time.sleep(2)
        return {"module": name, "vulnerable": True, "error": None, "output": ""}
    monkeypatch.setattr(agent_api, "run_check", slow)
    started = time.monotonic()
    result = scan_target("127.0.0.1", timeout=0.4, concurrency=2,
                         fingerprint={}, modules=MODULES, fetch=_normal_fetch)
    assert time.monotonic() - started < 1.5  # did not wait for slow checks
    assert any("timeout" in e["error"] for e in result["errors"])
    assert result["findings"] == []


def test_scan_target_rate_limit(monkeypatch):
    starts = []

    def instant(name, target, port=None, options=None):
        starts.append(time.monotonic())
        return {"module": name, "vulnerable": False, "error": None, "output": ""}
    monkeypatch.setattr(agent_api, "run_check", instant)
    scan_target("127.0.0.1", timeout=10, max_modules=4, concurrency=4,
                rate_limit=20.0, fingerprint={}, modules=MODULES,
                fetch=_normal_fetch)
    assert len(starts) == 4
    # 4 starts at 20/s => last start >= 3 intervals (0.15s) after first.
    assert max(starts) - min(starts) >= 0.12


def test_scan_target_policy_blocks_public(monkeypatch):
    monkeypatch.delenv("ROUTERSPLOIT_ALLOW_PUBLIC", raising=False)
    with pytest.raises(agent_api.PolicyError):
        scan_target("8.8.8.8", fingerprint={}, modules=MODULES)


def test_scan_target_lazy_fingerprint(monkeypatch):
    calls = []
    monkeypatch.setattr(agent_api, "run_check",
                        _fake_run_check_factory({}, calls))
    fake_module = types.ModuleType("routersploit.core.fingerprint")
    fake_module.fingerprint_target = lambda target, timeout=None: dict(TPLINK_FP)
    monkeypatch.setitem(sys.modules, "routersploit.core.fingerprint", fake_module)
    result = scan_target("127.0.0.1", timeout=10, modules=MODULES,
                         fetch=_normal_fetch)
    assert result["fingerprint"]["vendor"] == "TP-Link"
    assert any("/tplink/" in n for n in names(result["selected"]))


def test_scan_target_fingerprint_unavailable(monkeypatch):
    calls = []
    monkeypatch.setattr(agent_api, "run_check",
                        _fake_run_check_factory({}, calls))
    # None in sys.modules makes the lazy import raise ImportError.
    monkeypatch.setitem(sys.modules, "routersploit.core.fingerprint", None)
    result = scan_target("127.0.0.1", timeout=10, modules=MODULES,
                         fetch=_normal_fetch)
    assert result["fingerprint"] == {}
    assert result["selected"]  # safe generic set, not empty, not all modules
    assert len(result["selected"]) < len(MODULES)
