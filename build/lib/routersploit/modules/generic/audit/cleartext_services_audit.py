"""Cleartext vs encrypted management services audit (authorized lab).

TCP-connect probes a small fixed set of management ports and reports
which cleartext services (Telnet/FTP/HTTP) are exposed alongside (or
instead of) their encrypted counterparts (SSH/HTTPS). Banner grab is
passive and capped; the only bytes ever sent are a single HTTP HEAD
request to ports that look like web servers. No login attempts.
"""

import re
import socket

from routersploit.core.exploit import *
from routersploit.modules.generic.audit.exposed_admin_interface import clamp_timeout

MAX_BANNER_BYTES = 1024

# port -> (service, transport security)
KNOWN_SERVICES = {
    21: ("ftp", "cleartext"),
    22: ("ssh", "encrypted"),
    23: ("telnet", "cleartext"),
    80: ("http", "cleartext"),
    443: ("https", "encrypted"),
    8080: ("http-alt", "cleartext"),
    8443: ("https-alt", "encrypted"),
}
DEFAULT_PORTS = (21, 22, 23, 80, 443, 8080, 8443)
CLEARTEXT_SERVICES = ("telnet", "ftp", "http", "http-alt")


def parse_ports(value):
    """Parse the ports option into a de-duplicated list (pure)."""
    if not value:
        return list(DEFAULT_PORTS)
    ports = []
    for chunk in str(value).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            port = int(chunk)
        except ValueError:
            continue
        if 0 < port <= 65535 and port not in ports:
            ports.append(port)
    return ports[:32] or list(DEFAULT_PORTS)


def sanitize_banner(raw):
    """Printable, single-line, truncated banner text (pure)."""
    if not raw:
        return ""
    text = raw[:MAX_BANNER_BYTES].decode("utf-8", "replace")
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in text)
    return re.sub(r"\s+", " ", text).strip()[:120]


def classify_banner(port, banner):
    """Guess the service from port + banner (pure).

    Returns ``(service, security)`` where security is ``cleartext``,
    ``encrypted`` or ``unknown``. Banner evidence wins over the port
    guess for SSH/FTP/HTTP, which are unambiguous.
    """
    lowered = (banner or "").lower()
    if lowered.startswith("ssh-"):
        return "ssh", "encrypted"
    if "ftp" in lowered:
        return "ftp", "cleartext"
    if lowered.startswith("http/") or "server:" in lowered:
        return "http", "cleartext"
    return KNOWN_SERVICES.get(int(port), ("tcp/{}".format(port), "unknown"))


def assess_services(entries):
    """Turn probe entries into findings (pure).

    ``entries`` are dicts with port/service/security/state. Only open
    cleartext services produce findings; an encrypted alternative being
    present is noted, its absence makes the finding worse.
    """
    open_entries = [e for e in entries if e.get("state") == "open"]
    open_services = {e["service"] for e in open_entries}
    findings = []
    for entry in open_entries:
        if entry["security"] != "cleartext":
            continue
        alternative = {"telnet": "ssh", "ftp": "ssh",
                       "http": "https", "http-alt": "https-alt"}.get(entry["service"])
        has_alternative = alternative in open_services or (
            alternative == "https" and "https-alt" in open_services)
        findings.append({
            "port": entry["port"], "service": entry["service"],
            "severity": "medium" if has_alternative else "high",
            "detail": "{} on port {} sends credentials/data in cleartext{}".format(
                entry["service"], entry["port"],
                "; encrypted alternative ({}) is available, disable the "
                "cleartext service".format(alternative) if has_alternative else
                "; no encrypted alternative detected"),
        })
    return findings


def probe_port(target, port, timeout):
    """Connect to one port; return a probe entry dict.

    State is ``open``, ``closed`` (refused -- host reachable) or
    ``unreachable`` (timeout/other error -- cannot tell).
    """
    service, security = KNOWN_SERVICES.get(int(port), ("tcp/{}".format(port), "unknown"))
    entry = {"port": int(port), "service": service, "security": security,
             "state": "unreachable", "banner": ""}
    try:
        sock = socket.create_connection((target, int(port)), timeout=timeout)
    except ConnectionRefusedError:
        entry["state"] = "closed"
        return entry
    except OSError:
        return entry
    entry["state"] = "open"
    try:
        sock.settimeout(min(timeout, 1.0))
        raw = b""
        try:
            raw = sock.recv(MAX_BANNER_BYTES)
        except OSError:
            raw = b""
        if not raw and (service in ("http", "http-alt")
                        or security == "unknown"):
            # Silent service: one HEAD request distinguishes a web
            # server on a non-standard port from other silent services.
            host = "[{}]".format(target) if ":" in target else target
            try:
                sock.sendall("HEAD / HTTP/1.0\r\nHost: {}\r\n\r\n".format(
                    host).encode("ascii", "replace"))
                raw = sock.recv(MAX_BANNER_BYTES)
            except OSError:
                raw = b""
        entry["banner"] = sanitize_banner(raw)
        entry["service"], entry["security"] = classify_banner(port, entry["banner"])
        # A TLS port that accepted TCP keeps its encrypted label; we do
        # not attempt a handshake here (tls_weak_config covers that).
        if int(port) in (443, 8443):
            entry["service"], entry["security"] = KNOWN_SERVICES[int(port)]
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return entry


class Exploit(Exploit):
    __info__ = {
        "name": "Cleartext Services Audit",
        "description": "Reports cleartext management services (Telnet/FTP/HTTP) "
                       "exposed on an authorized target versus encrypted "
                       "alternatives (SSH/HTTPS). Connect + capped banner "
                       "grab only, no login attempts.",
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
    timeout = OptFloat(2.0, "Per-port connect timeout in seconds (0.1-30)")
    ports = OptString("", "Comma-separated ports (default 21,22,23,80,443,8080,8443)")

    def _audit(self):
        timeout = clamp_timeout(self.timeout)
        self.entries = [probe_port(self.target, port, timeout)
                        for port in parse_ports(self.ports)]
        self.findings = assess_services(self.entries)
        return self.entries, self.findings

    def check(self):
        """True: a cleartext service is open. False: host reachable and
        none open. None: nothing answered at all (host unreachable)."""
        if not self.target:
            return None
        entries, findings = self._audit()
        if findings:
            return True
        if any(e["state"] in ("open", "closed") for e in entries):
            return False
        return None

    def run(self):
        if not self.target:
            print_error("Set target first")
            return
        entries, findings = self._audit()
        for entry in entries:
            line = "{}:{:<5} {:<10} {:<10} {}".format(
                self.target, entry["port"], entry["service"],
                entry["state"], entry["banner"])
            if entry["state"] == "open" and entry["security"] == "cleartext":
                print_error(line)
            elif entry["state"] == "open":
                print_success(line)
            else:
                print_status(line)
        for finding in findings:
            print_error("[{}] {}".format(finding["severity"], finding["detail"]))
        if not findings and any(e["state"] in ("open", "closed") for e in entries):
            print_success("No cleartext management service detected")
