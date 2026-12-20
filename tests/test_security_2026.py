"""Security regression tests for the RouterSploit 2026 agent layer.

Covers ``routersploit.agent_api``, ``routersploit.cli`` and
``routersploit.mcp_server``:

* module-name path traversal / shell-metacharacter rejection
* public-target policy gate (incl. encoded-IP and DNS-mix bypasses)
* shell injection via target / module / option / port arguments
* MCP + CLI expose no exploit/run operation; ``run_check`` never
  calls ``run()``
* static guarantee: no shell execution primitives in the new files

No test here touches the network beyond numeric/localhost resolution,
and no test runs a real module's ``check()`` against a real target.
"""

import pathlib
import re
import socket

import pytest

from routersploit import agent_api, cli, mcp_server

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
NEW_FILES = [
    REPO_ROOT / "routersploit" / "agent_api.py",
    REPO_ROOT / "routersploit" / "cli.py",
    REPO_ROOT / "routersploit" / "mcp_server.py",
]
VALID_MODULE = "exploits/routers/dlink/some_module"


@pytest.fixture(autouse=True)
def _no_public_targets(monkeypatch):
    """Policy gate must be in its default (deny-public) state."""
    monkeypatch.delenv(agent_api.ALLOW_PUBLIC_ENV, raising=False)


# ----------------------------------------------------------------------
# Module-name validation: traversal, absolute paths, shell injection
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "name",
    [
        "../core/exploit/utils",
        "exploits/../../core/exploit/utils",
        "exploits/routers/../../../etc/passwd",
        "..",
        "/etc/passwd",
        "/exploits/routers/dlink/some_module",
        "exploits//routers/dlink/some_module",
        "exploits/routers/dlink/some_module/",
        "exploits.routers.dlink.some_module",  # dotted import form
        "routersploit.modules.exploits.routers.dlink.some_module",
        "exploits\\routers\\dlink\\some_module",  # backslash separators
        "exploits/routers/dlink/some_module;id",
        "exploits/routers/dlink/$(id)",
        "exploits/routers/dlink/`id`",
        "exploits/routers/dlink/some_module|id",
        "exploits/routers/dlink/some_module&&id",
        "exploits/routers/dlink/some module",
        "exploits/routers/dlink/some_module\nid",
        "exploits/routers/dlink/some_module\x00",
        "exploits",  # single segment, no category/module split
        "",
        " ",
        None,
        123,
        ["exploits/routers/dlink/some_module"],
    ],
)
def test_validate_module_name_rejects_traversal_and_injection(name):
    with pytest.raises(ValueError):
        agent_api.validate_module_name(name)


def test_validate_module_name_accepts_slash_form():
    assert agent_api.validate_module_name(VALID_MODULE) == VALID_MODULE
    assert agent_api.validate_module_name("creds/generic/ssh_default")


@pytest.mark.parametrize(
    "name",
    ["../../etc/passwd", "exploits/../../core/exploit/utils", "/etc/passwd"],
)
def test_module_info_rejects_traversal(name):
    with pytest.raises(ValueError):
        agent_api.module_info(name)


def test_unknown_module_is_lookup_error_not_import_of_arbitrary_path():
    with pytest.raises(LookupError):
        agent_api.module_info("exploits/routers/dlink/definitely_not_a_module")


@pytest.mark.parametrize("category", ["../core", "exploits;id", "exploits/routers", ""])
def test_list_modules_rejects_bad_category(category):
    with pytest.raises(ValueError):
        agent_api.list_modules(category)


def test_list_modules_names_are_all_safe_slash_form():
    modules = agent_api.list_modules()
    assert modules, "expected at least one discoverable module"
    for module in modules:
        # Every advertised module must be usable via info/check.
        assert agent_api.validate_module_name(module["name"]) == module["name"]
        assert ".." not in module["name"]
        assert module["category"] == module["name"].split("/", 1)[0]


# ----------------------------------------------------------------------
# Target policy gate: private allowed, public blocked by default
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1",
        "192.168.1.1",
        "10.0.0.5",
        "172.16.0.1",
        "172.31.255.254",
        "169.254.1.1",  # link-local
        "::1",
        "fe80::1",
    ],
)
def test_private_and_loopback_targets_allowed(target):
    assert agent_api.enforce_target_policy(target)


@pytest.mark.parametrize(
    "target",
    [
        "8.8.8.8",
        "1.1.1.1",
        "172.32.0.1",  # just outside RFC1918 172.16/12
        "2606:4700:4700::1111",
        # Encoded forms must be gated on the *resolved* address:
        "134744072",  # 8.8.8.8 as a single integer
        "0x08080808",  # 8.8.8.8 as hex
        "010.010.010.010",  # 8.8.8.8 in octal
    ],
)
def test_public_targets_blocked_by_default(target):
    with pytest.raises(agent_api.PolicyError):
        agent_api.enforce_target_policy(target)


@pytest.mark.parametrize("target", ["0.0.0.0", "::", "224.0.0.1", "ff02::1"])
def test_unspecified_and_multicast_targets_blocked(target):
    with pytest.raises(agent_api.PolicyError):
        agent_api.enforce_target_policy(target)


def test_public_target_allowed_only_with_env_opt_in(monkeypatch):
    monkeypatch.setenv(agent_api.ALLOW_PUBLIC_ENV, "1")
    assert agent_api.enforce_target_policy("8.8.8.8") == "8.8.8.8"


@pytest.mark.parametrize("value", ["true", "yes", "0", ""])
def test_public_opt_in_requires_exactly_1(monkeypatch, value):
    monkeypatch.setenv(agent_api.ALLOW_PUBLIC_ENV, value)
    with pytest.raises(agent_api.PolicyError):
        agent_api.enforce_target_policy("8.8.8.8")


def test_hostname_resolving_to_mixed_addresses_is_blocked(monkeypatch):
    """DNS answer mixing private + public must not smuggle a public IP."""

    def fake_getaddrinfo(host, port, proto=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.1", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port)),
        ]

    monkeypatch.setattr(agent_api.socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(agent_api.PolicyError):
        agent_api.enforce_target_policy("mixed.example.invalid")


def test_hostname_resolving_only_private_is_allowed(monkeypatch):
    def fake_getaddrinfo(host, port, proto=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.1", port))]

    monkeypatch.setattr(agent_api.socket, "getaddrinfo", fake_getaddrinfo)
    # Effective target handed to the module is the resolved IP, so the
    # module cannot re-resolve the name to something else (rebinding).
    assert agent_api.enforce_target_policy("router.lan") == "192.168.1.1"


# ----------------------------------------------------------------------
# Shell / argument injection via target, port and options
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1;id",
        "127.0.0.1 && id",
        "$(id)",
        "`id`",
        "127.0.0.1|id",
        "-oProxyCommand=id",  # option injection
        "--help",
        "http://127.0.0.1/",
        "file:///etc/passwd",
        "127.0.0.1/24",
        "user@127.0.0.1",
        "127.0.0.1:80",
        "",
        "   ",
        None,
    ],
)
def test_target_injection_rejected(target):
    with pytest.raises(agent_api.PolicyError):
        agent_api.enforce_target_policy(target)


@pytest.mark.parametrize("port", [0, -1, 65536, 99999, "80;id", "$(id)", True])
def test_port_injection_and_range_rejected(port):
    with pytest.raises(ValueError):
        agent_api.run_check(VALID_MODULE, "127.0.0.1", port=port)


@pytest.mark.parametrize(
    "options",
    [
        {"__class__": "x"},
        {"target;id": "x"},
        {"target": "8.8.8.8"},  # must go through the policy-gated parameter
        {"rhost": "8.8.8.8"},
        {"wordlist": "file:///etc/passwd"},
        {"wordlist": ["file:///etc/passwd"]},  # non-scalar value
    ],
)
def test_option_injection_rejected(options):
    with pytest.raises(ValueError):
        agent_api.run_check(VALID_MODULE, "127.0.0.1", options=options)


def test_policy_gate_runs_before_module_import(monkeypatch):
    """A blocked target must not even import (let alone run) the module."""

    def explode(name):
        raise AssertionError("module imported despite blocked target")

    monkeypatch.setattr(agent_api, "_load_module_class", explode)
    with pytest.raises(agent_api.PolicyError):
        agent_api.run_check(VALID_MODULE, "8.8.8.8")


def test_run_check_calls_check_only_never_run(monkeypatch):
    class FakeExploit:
        options = ["target", "port"]
        exploit_attributes = {}

        def check(self):
            return False

        def run(self):  # pragma: no cover - must never be called
            raise AssertionError("run() must never be called by the agent layer")

    monkeypatch.setattr(agent_api, "_load_module_class", lambda name: FakeExploit)
    result = agent_api.run_check(VALID_MODULE, "127.0.0.1", port=80)
    assert result["vulnerable"] is False
    assert result["error"] is None


# ----------------------------------------------------------------------
# MCP + CLI surface: no exploit/run operation exists
# ----------------------------------------------------------------------

def test_mcp_exposes_exactly_check_info_list_tools():
    names = [tool["name"] for tool in mcp_server.TOOLS]
    assert names == ["rsf_list_modules", "rsf_module_info", "rsf_check", "rsf_fingerprint", "rsf_scan"]
    for name in names:
        assert "run" not in name
        assert "exploit" not in name


@pytest.mark.parametrize(
    "tool", ["rsf_run", "rsf_exploit", "run", "exploit", "rsf_check;id", ""]
)
def test_mcp_unknown_or_exploit_tool_rejected(tool):
    response = mcp_server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": {"module": VALID_MODULE, "target": "127.0.0.1"},
            },
        }
    )
    assert "error" in response
    assert "result" not in response


@pytest.mark.parametrize(
    "arguments",
    [
        {"module": "../../etc/passwd", "target": "127.0.0.1"},
        {"module": VALID_MODULE, "target": "8.8.8.8"},  # public, no opt-in
        {"module": VALID_MODULE, "target": "127.0.0.1;id"},
        {"module": "exploits/routers/dlink/x;id", "target": "127.0.0.1"},
    ],
)
def test_mcp_check_enforces_agent_policy(arguments):
    response = mcp_server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "rsf_check", "arguments": arguments},
        }
    )
    assert "error" in response


@pytest.mark.parametrize("command", ["run", "exploit", "attack", "exec"])
def test_cli_has_no_run_or_exploit_subcommand(command):
    with pytest.raises(SystemExit) as excinfo:
        cli.main([command, VALID_MODULE])
    assert excinfo.value.code == 2


def test_cli_check_public_target_is_policy_error(capsys):
    exit_code = cli.main(
        ["check", VALID_MODULE, "--target", "8.8.8.8", "--json"]
    )
    assert exit_code == 2
    assert "blocked" in capsys.readouterr().out


def test_cli_info_traversal_is_error(capsys):
    exit_code = cli.main(["info", "../../etc/passwd", "--json"])
    assert exit_code == 2
    assert "invalid module name" in capsys.readouterr().out


# ----------------------------------------------------------------------
# Static guarantee: no shell execution primitives in the new layer
# ----------------------------------------------------------------------

@pytest.mark.parametrize("path", NEW_FILES, ids=lambda p: p.name)
def test_new_agent_files_have_no_shell_execution(path):
    assert path.exists(), "expected new agent-layer file: %s" % path
    source = path.read_text(encoding="utf-8")
    for pattern in (
        r"os\.system\s*\(",
        r"os\.popen\s*\(",
        r"shell\s*=\s*True",
        r"\bsubprocess\b",
        r"\beval\s*\(",
        r"\bexec\s*\(",
        r"__import__\s*\(",
        r"\bpty\b",
    ):
        assert not re.search(pattern, source), "%s matches %r" % (path, pattern)
