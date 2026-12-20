"""Tests for routersploit.core.fingerprint (2026 fingerprint engine).

All network fixtures are loopback mock servers on ephemeral ports;
no external network, no credentials, no exploitation.
"""

import hashlib
import http.server
import json
import pathlib
import socket
import ssl
import subprocess
import threading

import pytest

from routersploit import agent_api
from routersploit.core.fingerprint import (
    fingerprint_target,
    match_signatures,
    parse_ssdp_response,
)
from routersploit.core.fingerprint import engine

FAVICON = b"\x00\x00\x01\x00fake-tplink-favicon"
TPLINK_PAGE = (
    b"<html><head><title>TP-Link Archer C7</title></head>"
    b"<body><h1>Archer C7</h1><p>Firmware Version: 1.0.4 Build 20240101</p>"
    b"<p>http://tplinkwifi.net</p></body></html>")


@pytest.fixture(autouse=True)
def _no_public_targets(monkeypatch):
    monkeypatch.delenv(agent_api.ALLOW_PUBLIC_ENV, raising=False)


class _TplinkHandler(http.server.BaseHTTPRequestHandler):
    server_version = "TP-LINK Router"
    sys_version = ""

    def do_GET(self):
        if self.path == "/favicon.ico":
            body, ctype = FAVICON, "image/x-icon"
        else:
            body, ctype = TPLINK_PAGE, "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def http_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TplinkHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture
def banner_server():
    """TCP server that immediately sends a MikroTik-like SSH banner."""
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                conn.sendall(b"SSH-2.0-OpenSSH_8.0 MikroTik RouterOS 7.14\r\n")

    threading.Thread(target=serve, daemon=True).start()
    yield port
    listener.close()


def _closed_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# ---------------------------------------------------------------------------
# End-to-end against loopback mocks
# ---------------------------------------------------------------------------

def test_fingerprint_mock_tplink_http(http_server):
    result = fingerprint_target(
        "127.0.0.1", timeout=2.0, http_ports=(http_server,),
        banner_ports=(), do_ssdp=False)
    json.dumps(result)  # must be JSON-serializable
    assert result["target"] == "127.0.0.1"
    assert result["vendor"] == "TP-Link"
    assert result["model"] == "Archer C7"
    assert result["firmware"] == "1.0.4"
    assert result["confidence"] >= 0.7
    assert result["evidence"]
    assert result["http"]["port"] == http_server
    assert result["http"]["status"] == 200
    assert "TP-LINK" in result["http"]["server"]
    assert result["http"]["title"] == "TP-Link Archer C7"
    assert result["http"]["favicon_md5"] == hashlib.md5(FAVICON).hexdigest()
    assert result["http"]["favicon_sha256"] == \
        hashlib.sha256(FAVICON).hexdigest()
    assert {"port": http_server, "protocol": "http",
            "banner": result["http"]["server"]} in result["services"]
    assert result["tls"]["subject"] is None
    assert result["upnp"] == {}
    assert result["snmp"] == {"sys_descr": None}


def test_fingerprint_banner_server(banner_server):
    result = fingerprint_target(
        "127.0.0.1", timeout=2.0, http_ports=(),
        banner_ports=(banner_server,), do_ssdp=False)
    json.dumps(result)
    assert result["vendor"] == "MikroTik"
    assert result["firmware"] == "7.14"
    assert result["confidence"] > 0.5
    svc = result["services"][0]
    assert svc["port"] == banner_server
    assert "MikroTik RouterOS" in svc["banner"]


def test_fingerprint_unreachable_returns_dict():
    result = fingerprint_target(
        "127.0.0.1", timeout=0.5, http_ports=(_closed_port(),),
        banner_ports=(_closed_port(),), do_ssdp=False, do_snmp=True)
    json.dumps(result)
    assert result["vendor"] is None
    assert result["model"] is None
    assert result["confidence"] == 0.0
    assert result["services"] == []
    assert result["http"]["status"] is None
    assert result["http"]["headers"] == {}
    assert result["tls"] == {"subject": None, "issuer": None,
                             "not_after": None, "self_signed": None,
                             "version": None}
    assert result["snmp"]["sys_descr"] is None  # pysnmp absent or silent


def test_fingerprint_ssdp_enabled_no_reply_returns_dict():
    result = fingerprint_target(
        "127.0.0.1", timeout=0.3, http_ports=(), banner_ports=(),
        do_ssdp=True)
    assert result["upnp"] == {}
    assert result["vendor"] is None


def test_public_target_blocked_by_policy():
    with pytest.raises(agent_api.PolicyError):
        fingerprint_target("8.8.8.8", timeout=0.5, do_ssdp=False)


def test_invalid_port_rejected(http_server):
    with pytest.raises(ValueError):
        fingerprint_target("127.0.0.1", http_ports=(70000,), do_ssdp=False)


def test_fingerprint_https_self_signed(tmp_path):
    openssl = pathlib.Path("/usr/bin/openssl")
    if not openssl.exists():
        pytest.skip("openssl CLI unavailable for cert generation")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    proc = subprocess.run(
        [str(openssl), "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", str(key), "-out", str(cert), "-days", "30",
         "-nodes", "-subj", "/CN=Archer C7/O=TP-Link"],
        capture_output=True, timeout=60)
    if proc.returncode != 0:
        pytest.skip("openssl cert generation failed")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TplinkHandler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        # Port is not 443/8443: engine must fall back to TLS on it.
        result = fingerprint_target(
            "127.0.0.1", timeout=3.0,
            http_ports=(server.server_address[1],),
            banner_ports=(), do_ssdp=False)
    finally:
        server.shutdown()
        server.server_close()
    assert result["vendor"] == "TP-Link"
    assert result["services"][0]["protocol"] == "https"
    assert "CN=Archer C7" in result["tls"]["subject"]
    assert "O=TP-Link" in result["tls"]["subject"]
    assert result["tls"]["issuer"] == result["tls"]["subject"]
    assert result["tls"]["self_signed"] is True
    assert result["tls"]["not_after"].endswith("Z")
    assert result["tls"]["version"].startswith("TLS")


# ---------------------------------------------------------------------------
# Pure functions
# ---------------------------------------------------------------------------

SSDP_FIXTURE = (
    b"HTTP/1.1 200 OK\r\n"
    b"CACHE-CONTROL: max-age=120\r\n"
    b"LOCATION: http://192.168.1.1:1900/rootDesc.xml\r\n"
    b"SERVER: Linux/3.10 UPnP/1.0 NETGEAR R7000/1.0\r\n"
    b"ST: upnp:rootdevice\r\n"
    b"USN: uuid:1234::upnp:rootdevice\r\n"
    b"\r\n")


def test_parse_ssdp_response_fixture():
    parsed = parse_ssdp_response(SSDP_FIXTURE)
    assert parsed["status"] == 200
    assert parsed["location"] == "http://192.168.1.1:1900/rootDesc.xml"
    assert "NETGEAR R7000" in parsed["server"]
    assert parsed["st"] == "upnp:rootdevice"
    assert parsed["cache_control"] == "max-age=120"
    assert parsed["headers"]["usn"].startswith("uuid:")


@pytest.mark.parametrize("data", [b"", b"garbage\r\n\r\n", None, b"\xff\xfe"])
def test_parse_ssdp_response_garbage(data):
    parsed = parse_ssdp_response(data)
    assert parsed["status"] is None
    assert parsed["server"] is None
    assert isinstance(parsed["headers"], dict)


def test_match_signatures_tplink_observations():
    matched = match_signatures({
        "http": {"title": "TP-Link Archer AX55",
                 "server": "TP-LINK Router", "headers": {},
                 "body": "Firmware Version: 1.2.3 tplinkwifi.net"},
        "services": [], "tls": {}, "upnp": {}, "snmp": {}})
    assert matched["vendor"] == "TP-Link"
    assert matched["model"] == "Archer AX55"
    assert matched["firmware"] == "1.2.3"
    assert 0.7 <= matched["confidence"] <= 0.99
    assert matched["evidence"]


def test_match_signatures_confidence_ordering():
    weak = match_signatures({"title": "NETGEAR"})
    strong = match_signatures({
        "title": "NETGEAR Nighthawk RAX50", "server": "NETGEAR",
        "body": "netgear routerlogin.net",
        "upnp": {"server": "NETGEAR RAX50"},
        "snmp": {"sys_descr": "NETGEAR RAX50"}})
    assert weak["vendor"] == strong["vendor"] == "Netgear"
    assert 0 < weak["confidence"] < strong["confidence"] <= 0.99
    assert strong["model"] == "Nighthawk RAX50" or \
        strong["model"] == "RAX50"


def test_match_signatures_no_match_and_garbage():
    for obs in ({}, {"title": "Some Unknown Page"}, None, "nope"):
        matched = match_signatures(obs)
        assert matched["vendor"] is None
        assert matched["confidence"] == 0.0


def test_match_signatures_banner_and_snmp_fields():
    matched = match_signatures({
        "services": [{"port": 22, "protocol": "ssh",
                      "banner": "SSH-2.0-Cisco IOS XR"}],
        "snmp": {"sys_descr": "Cisco IOS Software, Version 15.2(4)M"}})
    assert matched["vendor"] == "Cisco"
    assert matched["confidence"] > 0.5


def test_signatures_file_coverage():
    path = pathlib.Path(engine.__file__).with_name("signatures.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    sigs = data["signatures"]
    assert len(sigs) >= 25
    vendors = {s["vendor"] for s in sigs if s.get("vendor")}
    for required in ("TP-Link", "Netgear", "D-Link", "ASUS", "Zyxel",
                     "MikroTik", "Cisco", "Linksys", "Tenda", "Huawei"):
        assert required in vendors
    assert len(engine._load_signatures()) == len(sigs)  # all regexes valid


def test_clean_banner_strips_telnet_iac():
    raw = b"\xff\xfb\x01\xff\xfd\x03Login: MikroTik RouterOS\r\n"
    assert engine._clean_banner(raw) == "Login: MikroTik RouterOS"
