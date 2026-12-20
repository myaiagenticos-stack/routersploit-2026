"""TLS weak-configuration audit (authorized lab use only).

Connects with the stdlib ``ssl`` module and reports expired /
not-yet-valid / likely self-signed certificates, weak keys or
signature hashes, and whether the server still accepts TLS 1.0 / 1.1.
Certificate verification is intentionally disabled for the probe so a
broken certificate can be inspected instead of aborting the handshake;
nothing is sent beyond the TLS handshake itself.
"""

import os
import re
import socket
import ssl
import tempfile
import warnings
from datetime import datetime, timedelta, timezone

from routersploit.core.exploit import *
from routersploit.modules.generic.audit.exposed_admin_interface import clamp_timeout

OLD_VERSIONS = (("TLSv1.0", ssl.TLSVersion.TLSv1),
                ("TLSv1.1", ssl.TLSVersion.TLSv1_1))
WEAK_SIGNATURE_HASHES = ("md5", "sha1")


def _aware(value):
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def assess_certificate(info, now=None):
    """Assess a normalized certificate-info dict (pure).

    ``info`` keys: subject, issuer, not_before, not_after (datetimes),
    signature_hash, key_type, key_size. Returns a list of findings
    ``{"severity", "detail"}``; empty means nothing weak was found in
    the fields supplied.
    """
    findings = []
    if not info:
        return [{"severity": "medium",
                 "detail": "no certificate could be inspected"}]
    moment = _aware(now) or datetime.now(timezone.utc)
    not_before, not_after = _aware(info.get("not_before")), _aware(info.get("not_after"))
    if not_after and moment > not_after:
        findings.append({"severity": "high",
                         "detail": "certificate expired on {}".format(
                             not_after.date().isoformat())})
    elif not_after and not_after - moment < timedelta(days=30):
        findings.append({"severity": "medium",
                         "detail": "certificate expires within 30 days ({})".format(
                             not_after.date().isoformat())})
    if not_before and moment < not_before:
        findings.append({"severity": "high",
                         "detail": "certificate is not valid before {}".format(
                             not_before.date().isoformat())})
    if info.get("subject") and info.get("subject") == info.get("issuer"):
        findings.append({"severity": "medium",
                         "detail": "subject == issuer: likely self-signed "
                                   "certificate (clients cannot verify identity)"})
    sig = str(info.get("signature_hash") or "").lower()
    if sig in WEAK_SIGNATURE_HASHES:
        findings.append({"severity": "high",
                         "detail": "weak signature hash: {}".format(sig)})
    key_type, key_size = info.get("key_type"), info.get("key_size")
    if key_type == "RSA" and key_size and key_size < 2048:
        findings.append({"severity": "high",
                         "detail": "weak RSA key: {} bits (< 2048)".format(key_size)})
    if key_type == "EC" and key_size and key_size < 256:
        findings.append({"severity": "high",
                         "detail": "weak EC key: {} bits (< 256)".format(key_size)})
    if not_before and not_after and (not_after - not_before) > timedelta(days=825):
        findings.append({"severity": "low",
                         "detail": "very long validity period ({} days)".format(
                             (not_after - not_before).days)})
    return findings


def assess_negotiated(version, cipher_name=""):
    """Findings for the negotiated protocol/cipher (pure)."""
    findings = []
    if version in ("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3"):
        findings.append({"severity": "high",
                         "detail": "negotiated obsolete protocol {}".format(version)})
    lowered = (cipher_name or "").upper()
    for weak in ("RC4", "DES-CBC", "3DES", "EXPORT", "NULL", "MD5"):
        if weak in lowered:
            findings.append({"severity": "high",
                             "detail": "weak cipher negotiated: {}".format(cipher_name)})
            break
    return findings


def _info_from_cryptography(der):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    cert = x509.load_der_x509_certificate(der)
    info = {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": _aware(getattr(cert, "not_valid_before_utc", None)
                             or cert.not_valid_before),
        "not_after": _aware(getattr(cert, "not_valid_after_utc", None)
                            or cert.not_valid_after),
        "signature_hash": cert.signature_hash_algorithm.name
        if cert.signature_hash_algorithm else "",
        "serial": format(cert.serial_number, "x"),
        "san": [],
        "key_type": "", "key_size": None,
    }
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        info["san"] = [str(name.value) for name in san.value][:20]
    except Exception:
        pass
    public_key = cert.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        info["key_type"], info["key_size"] = "RSA", public_key.key_size
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        info["key_type"], info["key_size"] = "EC", public_key.key_size
    return info


def _parse_cert_date(text):
    cleaned = re.sub(r"\s+", " ", str(text)).strip()
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _flatten_name(name):
    parts = []
    for rdn in name or ():
        for key, value in rdn:
            parts.append("{}={}".format(key, value))
    return ",".join(parts)


def _info_from_stdlib(der):
    """Fallback when ``cryptography`` is unavailable.

    Uses CPython's private ``ssl._ssl._test_decode_cert`` on a temp
    file; yields identity/dates/SAN but no key or signature details.
    """
    decode = getattr(ssl._ssl, "_test_decode_cert", None)
    if decode is None:
        return None
    path = None
    try:
        # _test_decode_cert expects a PEM file, so armor the DER first.
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False,
                                         mode="w") as handle:
            handle.write(pem)
            path = handle.name
        decoded = decode(path)
    except Exception:
        return None
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
    return {
        "subject": _flatten_name(decoded.get("subject")),
        "issuer": _flatten_name(decoded.get("issuer")),
        "not_before": _parse_cert_date(decoded.get("notBefore", "")),
        "not_after": _parse_cert_date(decoded.get("notAfter", "")),
        "signature_hash": "", "serial": decoded.get("serialNumber", ""),
        "san": [value for _kind, value in decoded.get("subjectAltName", ())][:20],
        "key_type": "", "key_size": None,
    }


def extract_certificate_info(der):
    """Normalize DER certificate bytes into an info dict or None."""
    if not der:
        return None
    try:
        return _info_from_cryptography(der)
    except Exception:
        return _info_from_stdlib(der)


def _connect_tls(target, port, timeout, server_name,
                 min_version=None, max_version=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    # Probing TLS 1.0/1.1 is the point of this module; silence the
    # deprecation warning Python emits for naming those versions.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        if min_version is not None:
            context.minimum_version = min_version
        if max_version is not None:
            context.maximum_version = max_version
            # Old protocols need the OpenSSL security level lowered, or
            # the *client* refuses before the server can answer.
            try:
                context.set_ciphers("DEFAULT@SECLEVEL=0")
            except ssl.SSLError:
                pass
    raw = socket.create_connection((target, int(port)), timeout=timeout)
    try:
        raw.settimeout(timeout)
        return context.wrap_socket(raw, server_hostname=server_name or target)
    except Exception:
        raw.close()
        raise


def probe_tls_version(target, port, timeout, server_name, version):
    """True if the server accepts ``version``, False if it refuses,
    None if the local client cannot even offer it (inconclusive)."""
    try:
        sock = _connect_tls(target, port, timeout, server_name,
                            min_version=version, max_version=version)
    except (ValueError, ssl.SSLError, OSError) as error:
        text = str(error).lower()
        if "no protocols available" in text or "unsupported" in text \
                and "alert" not in text:
            return None
        return False
    try:
        return sock.version() is not None
    finally:
        sock.close()


class Exploit(Exploit):
    __info__ = {
        "name": "TLS Weak Configuration Audit",
        "description": "Inspects the TLS certificate and protocol support of an "
                       "authorized target: expired/self-signed/weak-key "
                       "certificates and TLS 1.0/1.1 acceptance. Handshake "
                       "only, no application data sent.",
        "authors": (
            "Mirza Cyber Hub 2026",
        ),
        "devices": (
            "Multiple devices",
        ),
        "references": (
            "https://datatracker.ietf.org/doc/html/rfc8996",
        ),
    }

    target = OptIP("", "Target IPv4 or IPv6")
    port = OptPort(443, "Target TLS port")
    timeout = OptFloat(3.0, "Per-handshake timeout in seconds (0.1-30)")
    server_name = OptString("", "SNI server name (default: target)")

    def _server_name(self):
        name = str(self.server_name or "").strip()
        if name and not re.fullmatch(r"[A-Za-z0-9._-]+", name):
            return None
        return name or self.target

    def _audit(self):
        timeout = clamp_timeout(self.timeout)
        server_name = self._server_name()
        self.certificate = None
        self.negotiated = {}
        self.old_versions = {}
        self.findings = []
        if server_name is None:
            return False
        try:
            sock = _connect_tls(self.target, self.port, timeout, server_name,
                                 min_version=ssl.TLSVersion.TLSv1_2)
        except (OSError, ssl.SSLError):
            return False
        try:
            cipher = sock.cipher() or ("", "", 0)
            self.negotiated = {"version": sock.version() or "",
                               "cipher": cipher[0]}
            self.certificate = extract_certificate_info(
                sock.getpeercert(binary_form=True))
        finally:
            sock.close()
        self.findings.extend(assess_certificate(self.certificate))
        self.findings.extend(assess_negotiated(self.negotiated["version"],
                                               self.negotiated["cipher"]))
        for label, version in OLD_VERSIONS:
            accepted = probe_tls_version(self.target, self.port, timeout,
                                         server_name, version)
            self.old_versions[label] = accepted
            if accepted:
                self.findings.append({
                    "severity": "high",
                    "detail": "server accepts obsolete {} (RFC 8996: must not "
                              "be used)".format(label)})
        return True

    def check(self):
        """True: weak TLS found. False: TLS reachable, nothing weak.
        None: no TLS handshake possible / invalid options."""
        if not self.target or self._server_name() is None:
            return None
        if not self._audit():
            return None
        return bool(self.findings)

    def run(self):
        if not self.target:
            print_error("Set target first")
            return
        if self._server_name() is None:
            print_error("Invalid server_name")
            return
        if not self._audit():
            print_error("{}:{} TLS handshake failed (unreachable or not TLS)".format(
                self.target, self.port))
            return
        print_status("{}:{} negotiated {} {}".format(
            self.target, self.port, self.negotiated["version"],
            self.negotiated["cipher"]))
        cert = self.certificate or {}
        if cert:
            print_status("subject={} issuer={} not_after={} san={}".format(
                cert.get("subject", ""), cert.get("issuer", ""),
                cert.get("not_after"), ",".join(cert.get("san", []))))
        for label, accepted in self.old_versions.items():
            state = {True: "ACCEPTED", False: "rejected",
                     None: "inconclusive (client cannot offer it)"}[accepted]
            print_status("{}: {}".format(label, state))
        if self.findings:
            for finding in self.findings:
                print_error("[{}] {}".format(finding["severity"], finding["detail"]))
        else:
            print_success("No weak TLS configuration detected")
