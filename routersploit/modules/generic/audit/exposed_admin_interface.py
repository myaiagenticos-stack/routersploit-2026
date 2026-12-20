"""Exposed admin / login interface audit (authorized lab use only).

Detects HTTP(S) administration or login pages on a target you own or
are authorized to audit, and reports whether any authentication gate
(Basic/Digest challenge or a login form) is present. Read-only: it
issues plain GET requests to a fixed list of well-known paths, sends
no credentials and no payloads.
"""

import re
import socket
import ssl

from routersploit.core.exploit import *

MAX_RESPONSE_BYTES = 65536
DEFAULT_PATHS = ("/", "/admin", "/admin/", "/login", "/login.html",
                 "/setup", "/config", "/management")
CHECK_PATHS = ("/", "/admin", "/login")

_LOGIN_HINTS = ("type=\"password\"", "type='password'", "type=password",
                "login", "log in", "sign in", "username", "user name")
_ADMIN_HINTS = ("admin", "administration", "router", "gateway", "setup",
                "configuration", "management", "control panel", "dashboard")


def clamp_timeout(value):
    """Clamp a user timeout option to a sane 0.1..30 second range."""
    try:
        return min(30.0, max(0.1, float(value)))
    except (TypeError, ValueError):
        return 3.0


def parse_http_response(raw):
    """Parse raw HTTP response bytes into status/headers/body (pure).

    Headers map lower-case names to a list of values. Returns ``None``
    when the bytes are not an HTTP response.
    """
    if not raw:
        return None
    head, _, body = raw.partition(b"\r\n\r\n")
    if not head:
        head, _, body = raw.partition(b"\n\n")
    lines = head.decode("iso-8859-1", "replace").splitlines()
    if not lines:
        return None
    match = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0])
    if not match:
        return None
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers.setdefault(name.strip().lower(), []).append(value.strip())
    if "chunked" in ",".join(headers.get("transfer-encoding", [])).lower():
        body = _dechunk(body)
    return {"status": int(match.group(1)), "headers": headers, "body": body}


def _dechunk(body):
    out = b""
    while body:
        line, sep, rest = body.partition(b"\r\n")
        if not sep:
            break
        try:
            size = int(line.split(b";")[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            break
        out += rest[:size]
        body = rest[size + 2:]
        if len(out) > MAX_RESPONSE_BYTES:
            break
    return out[:MAX_RESPONSE_BYTES]


def extract_title(body_text):
    match = re.search(r"<title[^>]*>(.*?)</title>", body_text,
                      re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:120]


def classify_admin_response(path, response):
    """Classify one response as an admin/login finding or ``None`` (pure).

    ``auth`` is one of ``basic``/``digest`` (challenge present),
    ``form`` (login form present), ``none-detected`` (admin content
    served with no gate) or ``unknown``.
    """
    if not response:
        return None
    status = response["status"]
    headers = response["headers"]
    body = response["body"].decode("utf-8", "replace")[:MAX_RESPONSE_BYTES]
    lowered = body.lower()
    title = extract_title(body)
    challenge = ",".join(headers.get("www-authenticate", []))
    location = ",".join(headers.get("location", []))

    auth = "unknown"
    if "basic" in challenge.lower():
        auth = "basic"
    elif "digest" in challenge.lower():
        auth = "digest"
    elif any(hint in lowered for hint in _LOGIN_HINTS[:3]):
        auth = "form"

    is_login = auth in ("basic", "digest", "form") or (
        status in (301, 302, 303, 307, 308)
        and any(word in location.lower() for word in ("login", "admin", "auth")))
    is_admin = any(hint in lowered or hint in title.lower()
                   for hint in _ADMIN_HINTS) or "admin" in path.lower()

    if status in (401, 403) and challenge:
        kind = "auth-challenge"
    elif status in (301, 302, 303, 307, 308) and is_login:
        kind = "login-page"  # redirect to a login/admin page is exposure
    elif is_login and (is_admin or "login" in path.lower() or auth == "form"):
        kind = "login-page"
    elif status == 200 and is_admin and path != "/":
        kind = "admin-page"
        if auth == "unknown":
            auth = "none-detected"
    elif status == 200 and is_admin and any(
            hint in lowered for hint in _LOGIN_HINTS[3:]):
        kind = "login-page"
    else:
        return None

    return {"path": path, "status": status, "kind": kind, "auth": auth,
            "title": title, "location": location,
            "server": ",".join(headers.get("server", []))}


def http_get(target, port, path, use_ssl, timeout):
    """One capped, timeout-bound GET. Returns parsed response or None."""
    if not path.startswith("/") or "\r" in path or "\n" in path or " " in path:
        return None
    host = "[{}]".format(target) if ":" in target else target
    request = (
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: RouterSploit-Audit\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n".format(path, host)
    ).encode("ascii", "replace")
    try:
        sock = socket.create_connection((target, int(port)), timeout=timeout)
    except OSError:
        return None
    try:
        sock.settimeout(timeout)
        if use_ssl:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=target)
            sock.settimeout(timeout)
        sock.sendall(request)
        chunks = []
        received = 0
        while received < MAX_RESPONSE_BYTES:
            try:
                chunk = sock.recv(min(8192, MAX_RESPONSE_BYTES - received))
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            received += len(chunk)
        return parse_http_response(b"".join(chunks))
    except (OSError, ssl.SSLError):
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


class Exploit(Exploit):
    __info__ = {
        "name": "Exposed Admin Interface Audit",
        "description": "Detects exposed HTTP(S) admin/login pages on an authorized "
                       "target and reports whether an authentication gate "
                       "(Basic/Digest challenge or login form) is present. "
                       "Read-only GET probes, no credentials or payloads.",
        "authors": (
            "Mirza Cyber Hub 2026",
        ),
        "devices": (
            "Multiple devices",
        ),
        "references": (
            "https://owasp.org/www-project-web-security-testing-guide/",
        ),
    }

    target = OptIP("", "Target IPv4 or IPv6")
    port = OptPort(80, "Target HTTP(S) port")
    ssl = OptBool(False, "SSL enabled: true/false")
    timeout = OptFloat(3.0, "Per-request timeout in seconds (0.1-30)")
    paths = OptString("", "Extra comma-separated paths to probe (optional)")

    def _probe(self, paths):
        findings = []
        reachable = False
        timeout = clamp_timeout(self.timeout)
        for path in paths:
            response = http_get(self.target, self.port, path,
                                bool(self.ssl), timeout)
            if response is None:
                continue
            reachable = True
            finding = classify_admin_response(path, response)
            if finding:
                findings.append(finding)
        return findings, reachable

    def check(self):
        """True: admin/login exposed. False: reachable, none found.
        None: target unreachable, exposure cannot be determined."""
        if not self.target:
            return None
        self.findings, reachable = self._probe(CHECK_PATHS)
        if self.findings:
            return True
        return False if reachable else None

    def run(self):
        if not self.target:
            print_error("Set target first")
            return
        paths = list(DEFAULT_PATHS)
        for extra in str(self.paths or "").split(","):
            extra = extra.strip()
            if extra and extra not in paths:
                paths.append(extra if extra.startswith("/") else "/" + extra)
        self.findings, reachable = self._probe(paths)
        scheme = "https" if self.ssl else "http"
        if not reachable:
            print_error("{}://{}:{} unreachable or not HTTP".format(
                scheme, self.target, self.port))
            return
        if not self.findings:
            print_status("No admin/login interface detected on {}://{}:{}".format(
                scheme, self.target, self.port))
            return
        for finding in self.findings:
            line = "{}:{}{} -> HTTP {} {} (auth: {})".format(
                self.target, self.port, finding["path"], finding["status"],
                finding["kind"], finding["auth"])
            if finding["title"]:
                line += " title={!r}".format(finding["title"])
            if finding["location"]:
                line += " location={}".format(finding["location"])
            if finding["auth"] == "none-detected":
                print_error(line + "  <-- admin content without an auth gate")
            else:
                print_success(line)
