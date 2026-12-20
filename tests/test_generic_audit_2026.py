"""Tests for generic/audit modules + core.creds_logic (2026).

All network tests use localhost mock servers only.
"""

import random
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from routersploit.core import creds_logic
from routersploit.core.creds_logic import (
    AttemptPlanner, LockoutDetector, RateLimiter, SignalKind,
    jitter_delay, parse_retry_after, plan_attempts, schedule_delays)
from routersploit.core.exploit.utils import index_modules
from routersploit.modules.generic.audit import (
    cleartext_services_audit, exposed_admin_interface,
    http_security_headers, tls_weak_config, upnp_exposure)

MODULES = [exposed_admin_interface, upnp_exposure, cleartext_services_audit,
           tls_weak_config, http_security_headers]
MODULE_NAMES = ["generic/audit/exposed_admin_interface",
                "generic/audit/upnp_exposure",
                "generic/audit/cleartext_services_audit",
                "generic/audit/tls_weak_config",
                "generic/audit/http_security_headers"]

DESC_XML = b"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<friendlyName>TestRouter</friendlyName><manufacturer>ACME</manufacturer>
<modelName>R1</modelName>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<serviceList>
<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType></service>
<service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType></service>
</serviceList></device></root>"""


def make(module, port=None, **options):
    """Fresh module instance with every option reset.

    RouterSploit options are class-level descriptors shared between
    instances, so tests must reset each option explicitly.
    """
    exploit = module.Exploit()
    defaults = {"target": "127.0.0.1", "timeout": 0.5, "ssl": "false",
                "path": "/", "paths": "", "ports": "", "server_name": "",
                "fetch_description": "true", "allow_external_location": "false",
                "check_admin_paths": "true"}
    if port is not None:
        defaults["port"] = port
    defaults.update(options)
    for name, value in defaults.items():
        if name in exploit.options:
            setattr(exploit, name, value)
    return exploit


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response_only(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, b"<title>Router Admin Login</title>"
                            b"<form>Username <input name=u>"
                            b"<input type=\"password\" name=p></form>",
                       [("Server", "TestRouter/1.2.3"),
                        ("Set-Cookie", "session=abc; Path=/")])
        elif self.path in ("/admin", "/admin/"):
            self._send(200, b"<title>Admin</title>Administration dashboard "
                            b"configuration", [("Server", "TestRouter/1.2.3")])
        elif self.path == "/login":
            self._send(200, b"Login <input type='password'>")
        elif self.path == "/secure":
            self._send(401, b"auth required",
                       [("WWW-Authenticate", 'Basic realm="router"')])
        elif self.path == "/good":
            self._send(200, b"hello", [
                ("Server", "nginx"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("Content-Security-Policy",
                 "default-src 'self'; frame-ancestors 'none'"),
                ("X-Frame-Options", "DENY"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Set-Cookie", "s=1; HttpOnly; Secure; SameSite=Lax"),
            ])
        elif self.path == "/desc.xml":
            self._send(200, DESC_XML, [("Content-Type", "text/xml")])
        else:
            self._send(404, b"not found")


@pytest.fixture()
def http_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture()
def closed_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _self_signed_pem(tmp_path):
    """Expired, self-signed cert (also used for the TLS mock server)."""
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import ipaddress

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2))
            .not_valid_after(now - timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    der = cert.public_bytes(serialization.Encoding.DER)
    return str(cert_path), str(key_path), der


@pytest.fixture()
def tls_server(tmp_path):
    cert_path, key_path, _der = _self_signed_pem(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert_path, key_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


class FakeSSDPResponder:
    """Stand-in UDP socket replying to one M-SEARCH.

    The test VM blocks UDP sendto (EPERM), so SSDP transport is faked
    while the device-description fetch still runs over real HTTP.
    """

    def __init__(self, http_port):
        self.response = (
            "HTTP/1.1 200 OK\r\n"
            "LOCATION: http://127.0.0.1:{}/desc.xml\r\n"
            "SERVER: TestUPnP/1.0\r\n"
            "ST: upnp:rootdevice\r\n"
            "USN: uuid:test::upnp:rootdevice\r\n\r\n".format(http_port)
        ).encode()
        self.sent = []
        self._replied = False

    def settimeout(self, _timeout):
        pass

    def sendto(self, data, addr):
        self.sent.append((data, addr))

    def recvfrom(self, _size):
        if self._replied:
            raise socket.timeout()
        self._replied = True
        return self.response, ("127.0.0.1", 1900)

    def close(self):
        pass


# ---------------------------------------------------------------- module info

@pytest.mark.parametrize("module", MODULES)
def test_module_info_valid(module):
    info = module.Exploit._Exploit__info__
    assert isinstance(info["name"], str) and info["name"]
    assert isinstance(info["description"], str) and info["description"]
    assert isinstance(info["authors"], tuple)
    assert any("Mirza Cyber Hub 2026" in a for a in info["authors"])
    assert isinstance(info["devices"], tuple) and info["devices"]
    assert isinstance(info["references"], tuple) and info["references"]


def test_modules_are_indexed_for_cli_listing():
    indexed = {"generic/" + name.split(".", 1)[1].replace(".", "/")
               for name in index_modules("./routersploit/modules/generic")}
    for name in MODULE_NAMES:
        assert name in indexed


# ------------------------------------------------------- exposed admin iface

def test_admin_classify_pure():
    classify = exposed_admin_interface.classify_admin_response
    basic = {"status": 401, "headers": {"www-authenticate": ['Basic realm="r"']},
             "body": b""}
    finding = classify("/", basic)
    assert finding["kind"] == "auth-challenge" and finding["auth"] == "basic"

    redirect = {"status": 302, "headers": {"location": ["/login"]}, "body": b""}
    assert classify("/", redirect)["kind"] == "login-page"

    open_admin = {"status": 200, "headers": {},
                  "body": b"<title>Admin</title>dashboard"}
    finding = classify("/admin", open_admin)
    assert finding["auth"] == "none-detected"

    plain = {"status": 200, "headers": {}, "body": b"hello world"}
    assert classify("/", plain) is None
    assert classify("/", None) is None


def test_admin_check_and_run_against_mock(http_server):
    exploit = make(exposed_admin_interface, http_server)
    assert exploit.check() is True
    kinds = {(f["path"], f["auth"]) for f in exploit.findings}
    assert ("/", "form") in kinds
    assert ("/admin", "none-detected") in kinds
    exploit.run()
    assert exploit.findings


def test_admin_unreachable_is_none(closed_port):
    exploit = make(exposed_admin_interface, closed_port, timeout=0.3)
    assert exploit.check() is None


def test_parse_http_response_chunked_and_garbage():
    raw = (b"HTTP/1.1 200 OK\r\nServer: x/1.0\r\n"
           b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
    parsed = exposed_admin_interface.parse_http_response(raw)
    assert parsed["status"] == 200 and parsed["body"] == b"hello"
    assert exposed_admin_interface.parse_http_response(b"garbage") is None
    assert exposed_admin_interface.parse_http_response(b"") is None


# ------------------------------------------------------------------ UPnP

def test_upnp_parse_pure():
    parsed = upnp_exposure.parse_ssdp_response(
        b"HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.1/d.xml\r\n"
        b"SERVER: S/1\r\nUSN: uuid:x\r\n\r\n")
    assert parsed["location"] == "http://192.0.2.1/d.xml"
    assert upnp_exposure.parse_ssdp_response(b"hello") is None

    desc = upnp_exposure.parse_device_description(DESC_XML)
    assert desc["friendly_name"] == "TestRouter"
    assert desc["wan_services"] == [
        "urn:schemas-upnp-org:service:WANIPConnection:1"]
    assert upnp_exposure.parse_device_description(
        b"<!DOCTYPE x [<!ENTITY e 'x'>]><root/>") is None
    assert upnp_exposure.parse_device_description(b"not xml") is None


def test_upnp_location_safety_pure():
    allowed = upnp_exposure.location_allowed
    assert allowed("http://127.0.0.1:8080/d.xml", "127.0.0.1", False)["port"] == 8080
    # target-controlled LOCATION pointing elsewhere is not fetched by default
    assert allowed("http://192.0.2.9/d.xml", "127.0.0.1", False) is None
    assert allowed("http://192.0.2.9/d.xml", "127.0.0.1", True) is not None
    assert allowed("http://user:pass@127.0.0.1/d.xml", "127.0.0.1", True) is None
    assert allowed("file:///etc/passwd", "127.0.0.1", True) is None


def test_upnp_check_and_run_against_mock(http_server, monkeypatch):
    responder = FakeSSDPResponder(http_server)
    real_socket = socket.socket

    def socket_factory(family=socket.AF_INET, type=socket.SOCK_STREAM, *a, **kw):
        if type == socket.SOCK_DGRAM:
            return responder
        return real_socket(family, type, *a, **kw)

    monkeypatch.setattr(upnp_exposure.socket, "socket", socket_factory)
    exploit = make(upnp_exposure, 1900, timeout=1.0)
    assert exploit.check() is True
    assert responder.sent and b"M-SEARCH" in responder.sent[0][0]
    assert exploit.descriptions[0]["fetched"] is True
    assert exploit.descriptions[0]["wan_services"]
    exploit.run()


def test_upnp_silence_is_none_not_false(closed_port):
    exploit = make(upnp_exposure, closed_port, timeout=0.3)
    assert exploit.check() is None


# ------------------------------------------------------------- cleartext audit

def test_cleartext_pure():
    audit = cleartext_services_audit
    assert audit.parse_ports("23, 80,23,bad,99999") == [23, 80]
    assert audit.parse_ports("") == list(audit.DEFAULT_PORTS)
    assert audit.classify_banner(2222, "SSH-2.0-OpenSSH") == ("ssh", "encrypted")
    assert audit.classify_banner(23, "") == ("telnet", "cleartext")
    assert audit.sanitize_banner(b"SSH-2.0-x\x00\xff\r\n") == "SSH-2.0-x.."

    entries = [
        {"port": 23, "service": "telnet", "security": "cleartext", "state": "open"},
        {"port": 22, "service": "ssh", "security": "encrypted", "state": "open"},
        {"port": 21, "service": "ftp", "security": "cleartext", "state": "closed"},
    ]
    findings = audit.assess_services(entries)
    assert len(findings) == 1 and findings[0]["severity"] == "medium"
    entries[1]["state"] = "closed"
    assert audit.assess_services(entries)[0]["severity"] == "high"


def test_cleartext_check_against_mock(http_server, closed_port):
    exploit = make(cleartext_services_audit,
                   ports="{},{}".format(http_server, closed_port))
    assert exploit.check() is True
    assert exploit.findings[0]["service"] == "http"
    exploit.run()


def test_cleartext_ssh_only_is_false(closed_port):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        conn.sendall(b"SSH-2.0-TestSSH\r\n")
        conn.close()
        listener.close()

    threading.Thread(target=serve, daemon=True).start()
    exploit = make(cleartext_services_audit,
                   ports="{},{}".format(port, closed_port))
    assert exploit.check() is False
    assert exploit.entries[0]["service"] == "ssh"


# ---------------------------------------------------------------------- TLS

def test_tls_assess_certificate_pure():
    now = datetime(2026, 12, 20, tzinfo=timezone.utc)
    weak = {"subject": "CN=x", "issuer": "CN=x",
            "not_before": now - timedelta(days=400),
            "not_after": now - timedelta(days=1),
            "signature_hash": "sha1", "key_type": "RSA", "key_size": 1024}
    details = " ".join(f["detail"] for f in
                       tls_weak_config.assess_certificate(weak, now=now))
    assert "expired" in details and "self-signed" in details
    assert "weak signature" in details and "weak RSA" in details

    good = {"subject": "CN=x", "issuer": "CN=CA",
            "not_before": now - timedelta(days=10),
            "not_after": now + timedelta(days=200),
            "signature_hash": "sha256", "key_type": "EC", "key_size": 256}
    assert tls_weak_config.assess_certificate(good, now=now) == []
    assert tls_weak_config.assess_certificate(None, now=now)

    assert tls_weak_config.assess_negotiated("TLSv1.0", "AES128-SHA")
    assert tls_weak_config.assess_negotiated("TLSv1.3", "TLS_AES_256_GCM_SHA384") == []
    assert tls_weak_config.assess_negotiated("TLSv1.2", "RC4-SHA")


def test_tls_extract_certificate_info(tmp_path):
    _cert, _key, der = _self_signed_pem(tmp_path)
    info = tls_weak_config.extract_certificate_info(der)
    assert info["subject"] == info["issuer"]
    assert info["not_after"] < datetime.now(timezone.utc)
    assert "127.0.0.1" in info["san"]
    # stdlib fallback path (no cryptography) agrees on identity/dates
    fallback = tls_weak_config._info_from_stdlib(der)
    assert fallback["not_after"] is not None
    assert "127.0.0.1" in fallback["san"]
    assert tls_weak_config.extract_certificate_info(b"") is None


def test_tls_check_against_mock(tls_server):
    exploit = make(tls_weak_config, tls_server, timeout=1.0)
    assert exploit.check() is True
    details = " ".join(f["detail"] for f in exploit.findings)
    assert "expired" in details and "self-signed" in details
    assert exploit.negotiated["version"] in ("TLSv1.2", "TLSv1.3")
    # server requires TLS>=1.2: old versions must not be accepted
    assert exploit.old_versions["TLSv1.0"] is not True
    assert exploit.old_versions["TLSv1.1"] is not True
    exploit.run()


def test_tls_unreachable_is_none(closed_port):
    exploit = make(tls_weak_config, closed_port, timeout=0.3)
    assert exploit.check() is None


# ------------------------------------------------------------ security headers

def test_headers_assess_pure():
    assess = http_security_headers.assess_headers
    missing = assess(200, {"server": ["Apache/2.4.1"]}, is_https=True)
    details = " ".join(f["detail"] for f in missing)
    for expected in ("Strict-Transport-Security", "Content-Security-Policy",
                     "X-Frame-Options", "nosniff", "version disclosure"):
        assert expected in details

    good = {"strict-transport-security": ["max-age=31536000"],
            "content-security-policy": ["default-src 'self'; frame-ancestors 'none'"],
            "x-content-type-options": ["nosniff"],
            "referrer-policy": ["no-referrer"], "server": ["nginx"]}
    assert assess(200, good, is_https=True) == []

    cookie = assess(200, dict(good, **{"set-cookie": ["s=1; Path=/"]}),
                    is_https=True)
    assert any("cookie missing" in f["detail"] for f in cookie)


def test_headers_admin_without_auth_pure():
    check = http_security_headers.admin_without_auth
    open_admin = {"status": 200, "headers": {}, "body": b"admin dashboard"}
    login = {"status": 200, "headers": {},
             "body": b"admin <input type=\"password\">"}
    challenged = {"status": 401, "headers": {"www-authenticate": ["Basic"]},
                  "body": b"admin"}
    assert check("/admin", open_admin) is True
    assert check("/admin", login) is False
    assert check("/admin", challenged) is False
    assert check("/admin", None) is False


def test_headers_check_against_mock(http_server):
    exploit = make(http_security_headers, http_server)
    assert exploit.check() is True
    details = " ".join(f["detail"] for f in exploit.findings)
    assert "Content-Security-Policy" in details
    assert "version disclosure" in details
    assert "without authentication" in details  # /admin is open on the mock
    exploit.run()


def test_headers_clean_https_page_is_false(tls_server):
    exploit = make(http_security_headers, tls_server, ssl="true", path="/good",
                   check_admin_paths="false", timeout=1.0)
    assert exploit.check() is False
    assert exploit.findings == []


def test_headers_unreachable_is_none(closed_port):
    exploit = make(http_security_headers, closed_port, timeout=0.3)
    assert exploit.check() is None


# --------------------------------------------------------------- creds logic

def test_lockout_detector_statuses_and_latch():
    detector = LockoutDetector()
    signal = detector.observe(status=401)
    assert signal.kind is SignalKind.FAILURE and not signal.should_stop
    signal = detector.observe(status=429, headers={"Retry-After": "120"})
    assert signal.kind is SignalKind.RATE_LIMITED and signal.should_stop
    assert signal.retry_after == 120.0
    # latched: later observations cannot un-stop it
    assert detector.observe(status=200, success=True).should_stop
    detector.reset()
    assert detector.observe(status=200, success=True).kind is SignalKind.OK

    assert LockoutDetector().observe(status=423).kind is SignalKind.LOCKOUT
    assert LockoutDetector().observe(status=None).kind is SignalKind.ERROR


def test_lockout_detector_body_markers():
    captcha = LockoutDetector().observe(
        status=200, body="<div class='g-recaptcha'></div>")
    assert captcha.kind is SignalKind.CAPTCHA and captcha.should_stop

    relaxed = LockoutDetector(stop_on_captcha=False).observe(
        status=200, body="please complete the captcha")
    assert relaxed.kind is SignalKind.CAPTCHA and not relaxed.should_stop

    locked = LockoutDetector().observe(
        status=403, body="Account locked. Too many attempts.")
    assert locked.kind is SignalKind.LOCKOUT and locked.should_stop


def test_lockout_detector_failure_budget_and_success_reset():
    detector = LockoutDetector(max_consecutive_failures=3)
    detector.observe(status=401)
    detector.observe(status=401)
    detector.observe(status=200, success=True)  # resets the streak
    assert detector.consecutive_failures == 0
    detector.observe(status=401)
    detector.observe(status=None)  # network error does not burn budget
    detector.observe(status=401)
    signal = detector.observe(status=401)
    assert signal.kind is SignalKind.LOCKOUT and signal.should_stop
    with pytest.raises(ValueError):
        LockoutDetector(max_consecutive_failures=0)


def test_parse_retry_after():
    assert parse_retry_after("30") == 30.0
    assert parse_retry_after(5) == 5.0
    assert parse_retry_after(None) is None
    assert parse_retry_after("nonsense") is None
    now = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
    assert parse_retry_after("Sun, 20 Dec 2026 12:02:00 GMT", now=now) == 120.0
    assert parse_retry_after("Sun, 20 Dec 2026 11:00:00 GMT", now=now) == 0.0


def test_jitter_and_schedule_deterministic():
    first = schedule_delays(5, 1.0, seed=42)
    assert first == schedule_delays(5, 1.0, seed=42)
    assert first[0] == 0.0 and len(first) == 5
    assert all(0.75 <= d <= 1.25 for d in first[1:])
    assert schedule_delays(0, 1.0) == []

    rng = random.Random(7)
    assert jitter_delay(2.0, 3, factor=2.0, max_delay=5.0,
                        jitter_fraction=0.0, rng=rng) == 5.0
    assert jitter_delay(1.0, jitter_fraction=0.0) == 1.0
    with pytest.raises(ValueError):
        jitter_delay(-1.0)
    with pytest.raises(ValueError):
        jitter_delay(1.0, jitter_fraction=2.0)


def test_rate_limiter_reservations():
    limiter = RateLimiter(rate_per_second=2.0, burst=2)
    assert limiter.acquire(now=100.0) == 0.0
    assert limiter.acquire(now=100.0) == 0.0
    assert limiter.acquire(now=100.0) == pytest.approx(0.5)
    assert limiter.acquire(now=100.0) == pytest.approx(1.0)
    # reservations above occupy slots at t=100.5 and t=101.0
    assert limiter.wait_time(now=100.0) == pytest.approx(1.5)
    assert limiter.allow(now=101.5) is True
    with pytest.raises(ValueError):
        RateLimiter(0)


def test_planner_stops_after_lockout():
    creds = [("admin", "a"), ("admin", "b"), ("admin", "c"), ("admin", "d")]
    issued = plan_attempts(creds, [{"status": 401}, {"status": 429},
                                   {"status": 401}, {"status": 401}], seed=1)
    assert [a.username for a in issued] == ["admin", "admin"]
    assert issued[0].delay_before == 0.0 and issued[1].delay_before > 0

    issued = plan_attempts(creds, [{"status": 401, "body": "captcha"}])
    assert len(issued) == 1


def test_planner_success_max_attempts_and_string_creds():
    issued = plan_attempts(["u1:p:1", "u2:p2", "u3:p3"],
                           [False, True, False], seed=3)
    assert len(issued) == 2
    assert issued[0].password == "p:1"  # split on first colon only
    assert "p:1" not in repr(issued[0])  # passwords never repr'd

    issued = plan_attempts([("u", str(i)) for i in range(10)],
                           [{"status": 401}] * 10, max_attempts=3, seed=3)
    assert len(issued) == 3


def test_planner_manual_record_loop():
    planner = AttemptPlanner([("a", "1"), ("b", "2"), ("c", "3")],
                             detector=LockoutDetector(), seed=5)
    seen = []
    for attempt in planner:
        seen.append(attempt.username)
        signal = planner.record(status=401 if attempt.index == 0 else 423)
        if signal.should_stop:
            break
    assert seen == ["a", "b"]
    assert planner.stopped_reason
    assert creds_logic.__all__  # documented public API exists
