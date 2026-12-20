"""Tests for reporting + target workspace (RouterSploit 2026 layer).

Covers ``routersploit.core.reporting`` and ``routersploit.core.workspace``:
HTML/JSON rendering, XSS escaping of target-derived strings, workspace
save/load/list/show/delete, path-traversal sanitization, secret redaction.

No network, no real target: everything runs against dicts and tmp dirs.
"""

import json
import os
import pathlib

import pytest

from routersploit.core.reporting import (
    DEFAULT_REMEDIATION,
    render_html_report,
    render_json_report,
    write_report,
)
from routersploit.core.workspace import TargetWorkspace, redact_secrets

XSS = '<script>alert("xss")</script>'


def sample_scan():
    return {
        "target": "192.168.1.1",
        "fingerprint": {
            "vendor": "D-Link",
            "model": "DIR-615",
            "firmware": "1.00",
            "confidence": 0.92,
            "banner": "Boa/0.94.14rc21",
        },
        "findings": [
            {
                "module": "exploits/routers/dlink/dir_615_rce",
                "vulnerable": True,
                "confidence": 0.92,
                "score": 9.8,
                "evidence": "uid=0(root) in response",
                "reasons": ["firmware match", "check() returned True"],
                "remediation": "Upgrade firmware to 2.00 or replace device.",
            },
            {
                "module": "creds/routers/dlink/http_default_creds",
                "vulnerable": False,
                "confidence": 0.40,
                "score": 5.0,
                "evidence": "admin/admin rejected",
                "reasons": "default credentials not accepted",
                # no remediation -> default text expected
            },
        ],
        "selected": ["exploits/routers/dlink/dir_615_rce"],
        "errors": ["one module timed out"],
        "duration_s": 12.34,
        "generated_at": "2026-12-20T10:00:00+00:00",
    }


# ----------------------------------------------------------------------
# HTML report
# ----------------------------------------------------------------------

def test_html_contains_findings_confidence_remediation():
    html = render_html_report(sample_scan())
    assert "192.168.1.1" in html
    assert "D-Link" in html and "DIR-615" in html
    assert "exploits/routers/dlink/dir_615_rce" in html
    assert "0.92" in html and "92%" in html          # confidence shown
    assert "uid=0(root) in response" in html          # evidence
    assert "Upgrade firmware to 2.00" in html         # own remediation
    assert DEFAULT_REMEDIATION in html                # default remediation
    assert "Total findings" in html and "Vulnerable" in html
    assert "Authorized use only" in html              # footer
    assert "Threat9" in html and "BSD-3-Clause" in html


def test_html_is_self_contained_no_external_assets_or_scripts():
    html = render_html_report(sample_scan())
    assert "<style>" in html
    assert "<script" not in html.lower()
    assert "http://" not in html and "https://" not in html
    assert "src=" not in html


def test_html_findings_sorted_by_confidence_desc():
    scan = sample_scan()
    scan["findings"] = list(reversed(scan["findings"]))  # low first in input
    html = render_html_report(scan)
    assert html.index("dir_615_rce") < html.index("http_default_creds")


def test_html_escapes_xss_in_every_target_derived_field():
    scan = sample_scan()
    scan["target"] = XSS
    scan["fingerprint"]["banner"] = XSS
    scan["fingerprint"]["vendor"] = '"><img src=x onerror=alert(1)>'
    scan["findings"][0]["module"] = XSS
    scan["findings"][0]["evidence"] = XSS
    scan["findings"][0]["reasons"] = [XSS]
    scan["findings"][0]["remediation"] = XSS
    scan["selected"] = [XSS]
    scan["errors"] = [XSS]
    html = render_html_report(scan)
    assert "<script>" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html
    assert "&quot;" in html  # attribute-breaking quote escaped


def test_html_handles_empty_and_missing_fields():
    html = render_html_report({"target": "10.0.0.1"})
    assert "10.0.0.1" in html
    assert "No findings" in html
    assert "Threat9" in html


def test_html_does_not_mutate_input():
    scan = sample_scan()
    del scan["generated_at"]
    render_html_report(scan)
    assert "generated_at" not in scan
    assert "remediation" not in scan["findings"][1]


# ----------------------------------------------------------------------
# JSON report + write_report
# ----------------------------------------------------------------------

def test_json_roundtrip():
    scan = sample_scan()
    data = json.loads(render_json_report(scan))
    assert data["target"] == "192.168.1.1"
    assert data["fingerprint"]["vendor"] == "D-Link"
    assert len(data["findings"]) == 2
    assert data["findings"][0]["confidence"] == 0.92  # sorted desc
    assert data["findings"][1]["remediation"] == DEFAULT_REMEDIATION
    assert data["summary"] == {
        "total_findings": 2,
        "vulnerable": 1,
        "not_vulnerable": 1,
        "selected_modules": 1,
        "errors": 1,
        "duration_s": 12.34,
    }
    assert data["generated_at"] == "2026-12-20T10:00:00+00:00"


def test_json_generates_timestamp_when_absent():
    scan = sample_scan()
    del scan["generated_at"]
    data = json.loads(render_json_report(scan))
    assert data["generated_at"]  # ISO timestamp filled in


def test_write_report_html_and_json_by_suffix(tmp_path):
    html_path = write_report(sample_scan(), tmp_path / "sub" / "report.html")
    assert isinstance(html_path, pathlib.Path) and html_path.is_file()
    assert "RouterSploit Scan Report" in html_path.read_text(encoding="utf-8")

    json_path = write_report(sample_scan(), str(tmp_path / "report.json"))
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["target"] == "192.168.1.1"
    # atomic write leaves no temp files behind
    assert not list(tmp_path.rglob("*.tmp"))


def test_write_report_rejects_unknown_suffix(tmp_path):
    with pytest.raises(ValueError):
        write_report(sample_scan(), tmp_path / "report.pdf")


# ----------------------------------------------------------------------
# Workspace
# ----------------------------------------------------------------------

@pytest.fixture
def workspace(tmp_path):
    return TargetWorkspace(base_dir=tmp_path / "ws")


def test_workspace_save_load_show_roundtrip(workspace):
    fingerprint = {"vendor": "D-Link", "model": "DIR-615", "confidence": 0.92}
    findings = [{"module": "exploits/routers/dlink/dir_615_rce",
                 "vulnerable": True, "confidence": 0.92}]
    saved = workspace.save_target("192.168.1.1", fingerprint, findings)
    assert saved["target"] == "192.168.1.1"
    assert saved["created_at"] and saved["updated_at"]

    loaded = workspace.load_target("192.168.1.1")
    assert loaded["fingerprint"] == fingerprint
    assert loaded["findings"] == findings
    assert workspace.show_target("192.168.1.1") == loaded
    assert workspace.load_target("192.168.1.2") is None


def test_workspace_list_and_delete(workspace):
    assert workspace.list_targets() == []
    workspace.save_target("192.168.1.2", {"vendor": "TP-Link"}, [])
    workspace.save_target(
        "192.168.1.1",
        {"vendor": "D-Link", "model": "DIR-615", "firmware": "1.00"},
        [{"module": "m", "vulnerable": True},
         {"module": "n", "vulnerable": False}],
    )
    summaries = workspace.list_targets()
    assert [s["target"] for s in summaries] == ["192.168.1.1", "192.168.1.2"]
    first = summaries[0]
    assert first["vendor"] == "D-Link" and first["model"] == "DIR-615"
    assert first["findings_count"] == 2 and first["vulnerable_count"] == 1
    assert pathlib.Path(first["path"]).is_file()

    assert workspace.delete_target("192.168.1.1") is True
    assert workspace.delete_target("192.168.1.1") is False
    assert [s["target"] for s in workspace.list_targets()] == ["192.168.1.2"]


def test_workspace_resave_preserves_created_at(workspace):
    first = workspace.save_target("10.0.0.1", {"vendor": "A"}, [])
    second = workspace.save_target("10.0.0.1", {"vendor": "B"}, [])
    assert second["created_at"] == first["created_at"]
    assert second["fingerprint"]["vendor"] == "B"
    assert len(workspace.list_targets()) == 1


def test_workspace_traversal_target_is_sanitized(workspace, tmp_path):
    for evil in ("../../etc", "../../etc/passwd", "/etc/passwd",
                 "..\\..\\windows", "a/b/c"):
        record = workspace.save_target(evil, {"vendor": "X"}, [])
        assert record["target"] == evil
        assert workspace.load_target(evil)["target"] == evil
    # every file created lives directly inside the workspace dir
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert files
    for path in files:
        assert path.parent == workspace.base_dir
    assert not (tmp_path / "etc").exists()


def test_workspace_slug_collisions_do_not_overwrite(workspace):
    workspace.save_target("a/b", {"vendor": "slash"}, [])
    workspace.save_target("a_b", {"vendor": "underscore"}, [])
    assert workspace.load_target("a/b")["fingerprint"]["vendor"] == "slash"
    assert workspace.load_target("a_b")["fingerprint"]["vendor"] == "underscore"
    assert len(workspace.list_targets()) == 2


def test_workspace_redacts_secrets_before_save(workspace):
    fingerprint = {
        "vendor": "D-Link",
        "password": "hunter2",
        "snmp_community": "private-string",
        "nested": {"api_token": "tok123", "model": "DIR-615"},
    }
    findings = [{
        "module": "creds/routers/dlink/http_default_creds",
        "vulnerable": True,
        "credentials": {"username": "admin", "password": "admin"},
        "evidence": "login ok",
        "auth_token": "abc",
        "client_secret": "shh",
    }]
    saved = workspace.save_target("192.168.1.1", fingerprint, findings)
    blob = json.dumps(saved)
    for secret in ("hunter2", "private-string", "tok123", "abc", "shh"):
        assert secret not in blob
    # non-secret data survives, on disk too
    loaded = workspace.load_target("192.168.1.1")
    assert loaded["fingerprint"]["vendor"] == "D-Link"
    assert loaded["fingerprint"]["nested"] == {"model": "DIR-615"}
    assert loaded["findings"][0]["evidence"] == "login ok"
    on_disk = pathlib.Path(
        workspace.list_targets()[0]["path"]).read_text(encoding="utf-8")
    assert "hunter2" not in on_disk
    # caller's dicts are not mutated
    assert fingerprint["password"] == "hunter2"


def test_redact_secrets_is_recursive_and_case_insensitive():
    data = {"Password": "x", "keep": [{"TOKEN": "y"}, {"ok": 1}],
            "community_string": "z", "vendor": "V"}
    assert redact_secrets(data) == {"keep": [{}, {"ok": 1}], "vendor": "V"}


def test_workspace_env_override_and_default(tmp_path, monkeypatch):
    monkeypatch.setenv("ROUTERSPLOIT_WORKSPACE", str(tmp_path / "env-ws"))
    assert TargetWorkspace().base_dir == tmp_path / "env-ws"
    # explicit argument wins over env
    assert TargetWorkspace(base_dir=tmp_path / "arg").base_dir == tmp_path / "arg"
    monkeypatch.delenv("ROUTERSPLOIT_WORKSPACE")
    assert TargetWorkspace().base_dir == (
        pathlib.Path.home() / ".routersploit" / "workspace"
    )


def test_workspace_atomic_write_no_tmp_leftovers_and_perms(workspace):
    workspace.save_target("192.168.1.1", {"vendor": "D-Link"}, [])
    names = [p.name for p in workspace.base_dir.iterdir()]
    assert len(names) == 1 and names[0].endswith(".json")
    mode = os.stat(workspace.base_dir / names[0]).st_mode & 0o777
    assert mode == 0o600


def test_workspace_corrupt_file_is_skipped_not_fatal(workspace):
    workspace.save_target("192.168.1.1", {"vendor": "D-Link"}, [])
    (workspace.base_dir / "broken.json").write_text("{not json",
                                                    encoding="utf-8")
    assert [s["target"] for s in workspace.list_targets()] == ["192.168.1.1"]
