"""HTTP security-headers audit (authorized lab use only).

Fetches one page (plus a small fixed set of admin paths) from a target
you own or are authorized to audit and reports missing hardening
headers, server version disclosure, insecure cookies, and admin pages
served without any authentication gate. Read-only GET probes only.
"""

import re

from routersploit.core.exploit import *
from routersploit.modules.generic.audit.exposed_admin_interface import (
    clamp_timeout, http_get)

ADMIN_PATHS = ("/admin", "/admin/", "/config", "/setup", "/management")
_VERSION_RE = re.compile(r"\d+\.\d+")


def _values(headers, name):
    value = (headers or {}).get(name, [])
    if isinstance(value, str):
        return [value]
    return list(value)


def assess_headers(status, headers, is_https):
    """Assess response headers; returns findings list (pure).

    ``headers`` maps lower-case names to a value or list of values.
    Each finding is ``{"severity", "detail"}``.
    """
    findings = []
    headers = {str(k).lower(): v for k, v in (headers or {}).items()}

    def present(name):
        return bool(_values(headers, name))

    if is_https and not present("strict-transport-security"):
        findings.append({"severity": "medium",
                         "detail": "missing Strict-Transport-Security (HSTS) "
                                   "on an HTTPS response"})
    csp = ",".join(_values(headers, "content-security-policy"))
    if not csp:
        findings.append({"severity": "medium",
                         "detail": "missing Content-Security-Policy"})
    if not present("x-frame-options") and "frame-ancestors" not in csp.lower():
        findings.append({"severity": "medium",
                         "detail": "missing X-Frame-Options / CSP frame-ancestors "
                                   "(clickjacking protection)"})
    content_type_options = ",".join(
        _values(headers, "x-content-type-options")).lower()
    if "nosniff" not in content_type_options:
        findings.append({"severity": "low",
                         "detail": "missing X-Content-Type-Options: nosniff"})
    if not present("referrer-policy"):
        findings.append({"severity": "low",
                         "detail": "missing Referrer-Policy"})
    for header in ("server", "x-powered-by"):
        for value in _values(headers, header):
            if _VERSION_RE.search(value):
                findings.append({"severity": "low",
                                 "detail": "version disclosure via {}: {}".format(
                                     header, value[:120])})
    for cookie in _values(headers, "set-cookie"):
        lowered = cookie.lower()
        missing = []
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if is_https and "secure" not in lowered:
            missing.append("Secure")
        if "samesite" not in lowered:
            missing.append("SameSite")
        if missing:
            findings.append({"severity": "low",
                             "detail": "cookie missing {}: {}".format(
                                 "/".join(missing),
                                 cookie.split("=", 1)[0][:60])})
    if not is_https:
        findings.append({"severity": "medium",
                         "detail": "management page served over cleartext HTTP; "
                                   "HSTS cannot protect it -- use HTTPS"})
    return findings


def admin_without_auth(path, response):
    """True when an admin path serves admin content with no auth gate (pure)."""
    if not response or response["status"] != 200:
        return False
    headers = response["headers"]
    if headers.get("www-authenticate"):
        return False
    body = response["body"].decode("utf-8", "replace").lower()
    if "type=\"password\"" in body or "type='password'" in body:
        return False  # a login form is an auth gate
    hints = ("admin", "configuration", "setup", "management",
             "control panel", "dashboard")
    return any(hint in body for hint in hints)


class Exploit(Exploit):
    __info__ = {
        "name": "HTTP Security Headers Audit",
        "description": "Checks an authorized target's HTTP(S) response for "
                       "missing HSTS/X-Frame-Options/CSP and related headers, "
                       "server version disclosure, insecure cookies, and "
                       "admin paths served without authentication.",
        "authors": (
            "Mirza Cyber Hub 2026",
        ),
        "devices": (
            "Multiple devices",
        ),
        "references": (
            "https://owasp.org/www-project-secure-headers/",
        ),
    }

    target = OptIP("", "Target IPv4 or IPv6")
    port = OptPort(80, "Target HTTP(S) port")
    ssl = OptBool(False, "SSL enabled: true/false")
    timeout = OptFloat(3.0, "Per-request timeout in seconds (0.1-30)")
    path = OptString("/", "Path to audit")
    check_admin_paths = OptBool(True, "Also probe admin paths for missing auth: true/false")

    def _audit(self):
        timeout = clamp_timeout(self.timeout)
        path = str(self.path or "/")
        if not path.startswith("/"):
            path = "/" + path
        self.response = http_get(self.target, self.port, path,
                                 bool(self.ssl), timeout)
        self.findings = []
        self.admin_findings = []
        if self.response is None:
            return False
        self.findings = assess_headers(self.response["status"],
                                       self.response["headers"],
                                       bool(self.ssl))
        if self.check_admin_paths:
            for admin_path in ADMIN_PATHS:
                if admin_path == path:
                    response = self.response
                else:
                    response = http_get(self.target, self.port, admin_path,
                                        bool(self.ssl), timeout)
                if admin_without_auth(admin_path, response):
                    finding = {"severity": "high",
                               "detail": "admin path {} served without "
                                         "authentication".format(admin_path),
                               "path": admin_path}
                    self.admin_findings.append(finding)
                    self.findings.append(finding)
        return True

    def check(self):
        """True: header/auth weaknesses found. False: reachable and
        clean. None: target unreachable."""
        if not self.target:
            return None
        if not self._audit():
            return None
        return bool(self.findings)

    def run(self):
        if not self.target:
            print_error("Set target first")
            return
        if not self._audit():
            print_error("{}:{} unreachable or not HTTP".format(
                self.target, self.port))
            return
        scheme = "https" if self.ssl else "http"
        print_status("{}://{}:{}{} -> HTTP {}".format(
            scheme, self.target, self.port, self.path, self.response["status"]))
        if not self.findings:
            print_success("No security-header weaknesses detected")
            return
        for finding in self.findings:
            print_error("[{}] {}".format(finding["severity"], finding["detail"]))
