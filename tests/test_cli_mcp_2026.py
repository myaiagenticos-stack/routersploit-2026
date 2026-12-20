"""Tests for the 2026 agent layer: agent_api + CLI JSON + MCP stdio.

Written with unittest so they run under both pytest and
``python -m unittest tests.test_cli_mcp_2026``.  No network access:
checks are exercised against a fake module class, and public-target
blocking is tested at the policy gate.
"""

import json
import os
import subprocess
import sys
import unittest
from unittest import mock

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from routersploit import agent_api  # noqa: E402
from routersploit.agent_api import PolicyError  # noqa: E402

SAMPLE = "exploits/cameras/acti/acm_5611_rce"


def run_cli(*args, env_extra=None):
    env = dict(os.environ)
    env.pop("ROUTERSPLOIT_ALLOW_PUBLIC", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "routersploit.cli", *args],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60, env=env,
    )


class FakeExploit:
    exploit_attributes = {
        "target": ["", "Target", False],
        "port": ["8080", "Port", False],
    }
    _Exploit__info__ = {
        "name": "Fake",
        "description": "fake module",
        "authors": ("Tester",),
        "references": ("https://example.invalid/",),
        "devices": ("FakeDevice",),
    }
    ran = False
    seen = {}

    @property
    def options(self):
        return list(self.exploit_attributes.keys())

    def check(self):
        print("noise from module check")  # must not corrupt JSON
        FakeExploit.seen = {"target": self.target, "port": self.port}
        return True

    def run(self):  # must never be called by the agent layer
        FakeExploit.ran = True
        raise AssertionError("run() called by agent layer")


class TestAgentApi(unittest.TestCase):
    def test_list_modules_shape_and_category(self):
        modules = agent_api.list_modules()
        self.assertGreater(len(modules), 100)
        for entry in modules:
            self.assertEqual(set(entry), {"name", "category", "path"})
            self.assertEqual(entry["category"], entry["name"].split("/")[0])
        exploits = agent_api.list_modules(category="exploits")
        self.assertTrue(exploits)
        self.assertTrue(all(m["category"] == "exploits" for m in exploits))
        self.assertIn(SAMPLE, [m["name"] for m in exploits])

    def test_module_info(self):
        info = agent_api.module_info(SAMPLE)
        self.assertEqual(info["name"], SAMPLE)
        self.assertTrue(info["title"])
        self.assertTrue(info["description"])
        self.assertIsInstance(info["authors"], list)
        self.assertIsInstance(info["references"], list)
        opt_names = [o["name"] for o in info["options"]]
        self.assertIn("target", opt_names)
        self.assertIn("port", opt_names)

    def test_traversal_and_bad_names_rejected(self):
        for bad in (
            "../etc/passwd",
            "exploits/../../etc/passwd",
            "/etc/passwd",
            "exploits//routers/x",
            "exploits/routers/x.py",
            "routersploit.modules.exploits.x",
            "exploits/routers/-leading-hyphen",
            "exploits",
            "",
            "exploits/routers/x;rm -rf /",
        ):
            with self.assertRaises(ValueError, msg=bad):
                agent_api.module_info(bad)
            with self.assertRaises(ValueError, msg=bad):
                agent_api.run_check(bad, "127.0.0.1")

    def test_unknown_module(self):
        with self.assertRaises(LookupError):
            agent_api.module_info("exploits/nope/does_not_exist")

    def test_public_target_blocked_by_default(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ROUTERSPLOIT_ALLOW_PUBLIC", None)
            with self.assertRaises(PolicyError):
                agent_api.enforce_target_policy("8.8.8.8")
            with self.assertRaises(PolicyError):
                agent_api.run_check(SAMPLE, "8.8.8.8")

    def test_private_loopback_linklocal_allowed(self):
        for target in ("127.0.0.1", "192.168.1.1", "10.0.0.5",
                       "172.16.0.9", "169.254.1.1", "::1", "fe80::1"):
            self.assertEqual(agent_api.enforce_target_policy(target),
                             agent_api.enforce_target_policy(target))

    def test_public_target_allowed_with_env(self):
        with mock.patch.dict(os.environ, {"ROUTERSPLOIT_ALLOW_PUBLIC": "1"}):
            self.assertEqual(agent_api.enforce_target_policy("8.8.8.8"), "8.8.8.8")

    def test_bad_targets_rejected(self):
        for bad in ("", "http://127.0.0.1/", "file:///etc/passwd",
                    "127.0.0.1;id", "0.0.0.0", "224.0.0.1", "not a host!"):
            with self.assertRaises(PolicyError, msg=bad):
                agent_api.enforce_target_policy(bad)

    def test_run_check_calls_check_only(self):
        FakeExploit.ran = False
        FakeExploit.target = ""
        FakeExploit.port = 8080
        with mock.patch.object(agent_api, "_load_module_class",
                               return_value=FakeExploit):
            result = agent_api.run_check(
                "exploits/fake/test", "127.0.0.1", port=9999)
        self.assertIs(result["vulnerable"], True)
        self.assertEqual(result["result"], "True")
        self.assertIsNone(result["error"])
        self.assertEqual(result["port"], 9999)
        self.assertEqual(FakeExploit.seen, {"target": "127.0.0.1", "port": 9999})
        self.assertFalse(FakeExploit.ran)
        self.assertIn("noise from module check", result["output"])
        json.dumps(result)  # must be JSON-serialisable


class TestCliJson(unittest.TestCase):
    def test_list_json_parseable(self):
        proc = run_cli("list", "--category", "exploits", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["count"], len(payload["modules"]))
        self.assertGreater(payload["count"], 0)

    def test_info_json_parseable(self):
        proc = run_cli("info", SAMPLE, "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["name"], SAMPLE)
        self.assertIn("options", payload)

    def test_info_traversal_rejected_json(self):
        proc = run_cli("info", "../etc/passwd", "--json")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("error", json.loads(proc.stdout))

    def test_check_public_target_blocked_json(self):
        proc = run_cli("check", SAMPLE, "--target", "8.8.8.8", "--json")
        self.assertEqual(proc.returncode, 2)
        payload = json.loads(proc.stdout)
        self.assertIn("ROUTERSPLOIT_ALLOW_PUBLIC", payload["error"])


class TestMcpStdio(unittest.TestCase):
    def test_mcp_e2e(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-03-26",
                        "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "rsf_list_modules",
                        "arguments": {"category": "scanners"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "rsf_check",
                        "arguments": {"module": SAMPLE, "target": "8.8.8.8"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "no/such/method"},
        ]
        stdin = "\n".join(json.dumps(r) for r in requests) + "\nnot json\n"
        env = dict(os.environ)
        env.pop("ROUTERSPLOIT_ALLOW_PUBLIC", None)
        proc = subprocess.run(
            [sys.executable, "-m", "routersploit.mcp_server"],
            input=stdin, cwd=PROJECT_ROOT, capture_output=True, text=True,
            timeout=60, env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        by_id = {r.get("id"): r for r in responses}

        init = by_id[1]["result"]
        self.assertEqual(init["protocolVersion"], "2025-03-26")  # echoed
        self.assertEqual(init["serverInfo"]["name"], "routersploit")

        tools = [t["name"] for t in by_id[2]["result"]["tools"]]
        self.assertEqual(tools, ["rsf_list_modules", "rsf_module_info", "rsf_check", "rsf_fingerprint", "rsf_scan"])

        listed = by_id[3]["result"]["structuredContent"]
        self.assertGreater(listed["count"], 0)
        self.assertTrue(all(m["category"] == "scanners" for m in listed["modules"]))

        # Public target: JSON-RPC error, server stays alive for later ids.
        self.assertIn("error", by_id[4])
        self.assertIn("ROUTERSPLOIT_ALLOW_PUBLIC", by_id[4]["error"]["message"])
        self.assertEqual(by_id[5]["error"]["code"], -32601)
        # Trailing garbage line produced a parse error, not a crash.
        self.assertTrue(any(r.get("error", {}).get("code") == -32700 for r in responses))


if __name__ == "__main__":
    unittest.main()
