"""Read-only device fingerprinting engine (RouterSploit 2026).

Identification only: one HTTP(S) ``GET /`` (+ ``/favicon.ico``) per web
port, a passive banner read per banner port, one SSDP M-SEARCH, an
optional UPnP device-description fetch (only from the target itself)
and an optional SNMP sysDescr read.  Nothing is sent to banner ports,
no credentials are tried, no shell is used, stdlib only.

Safety: :func:`fingerprint_target` first calls
``routersploit.agent_api.enforce_target_policy`` (private/loopback/
link-local allowed by default; public targets need
``ROUTERSPLOIT_ALLOW_PUBLIC=1``) and lets its ``PolicyError`` propagate.
Unreachable/filtered ports never raise -- they yield ``None``/empty
fields.  Every socket has a timeout and every read is size-capped.

Favicon hashing: SHA-256 and MD5 of the raw favicon bytes via
``hashlib``.  This is deliberately *not* the Shodan/MurmurHash3
favicon hash -- mmh3 is not stdlib and no new dependency is
taken for it; hashes here are for local signature matching only.

Confidence scoring (see :func:`match_signatures`): each matched
signature pattern adds the signature's ``weight`` points to its
vendor (each pattern counted at most once).  With best-vendor score
``S`` and runner-up vendor score ``R``::

    base       = S / (S + 1.5)                  # saturating, < 1
    confidence = base * (1 - 0.5 * R / (S + R)) # ambiguity penalty
    confidence = min(confidence, 0.99)

So one weak pattern (0.5) ~= 0.25, one strong title hit (2.0) ~= 0.57,
title+header+body (6.0) ~= 0.80, and corroboration across independent
fields (HTTP + banner + UPnP/SNMP) pushes towards 0.99.  A close
runner-up vendor halves confidence at most.
"""

import concurrent.futures
import hashlib
import http.client
import json
import pathlib
import re
import socket
import ssl
import time
import urllib.parse

__all__ = ["fingerprint_target", "parse_ssdp_response", "match_signatures"]

_MAX_HTTP_BODY = 256 * 1024
_MAX_FAVICON = 512 * 1024
_MAX_BANNER = 4096
_MAX_SSDP = 8192
_MAX_UPNP_XML = 128 * 1024
_MAX_HEADERS = 64
_MAX_HEADER_VALUE = 512
_USER_AGENT = "RouterSploit-Fingerprint/1.0 (read-only identification)"
_TLS_PORTS = {443, 8443}
_BANNER_PROTOCOLS = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
                     110: "pop3", 143: "imap", 993: "imaps", 995: "pop3s"}
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_GENERIC_FIRMWARE_RE = re.compile(
    r"firmware(?:\s+version)?\s*[:=]?\s*v?([0-9]+(?:\.[0-9]+){1,3}[\w.-]*)", re.I)

# ---------------------------------------------------------------------------
# Signature loading / matching (pure)
# ---------------------------------------------------------------------------

_signatures_cache = None


def _load_signatures():
    """Load + compile signatures.json (cached). Bad entries are skipped."""
    global _signatures_cache
    if _signatures_cache is not None:
        return _signatures_cache
    path = pathlib.Path(__file__).with_name("signatures.json")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        entries = raw.get("signatures", []) if isinstance(raw, dict) else raw
    except Exception:
        entries = []
    compiled = []
    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("id"):
            continue
        patterns = {}
        for field, regexes in (entry.get("patterns") or {}).items():
            ok = []
            for regex in regexes or []:
                try:
                    ok.append((regex, re.compile(regex, re.I)))
                except (re.error, TypeError):
                    continue
            if ok:
                patterns[str(field).lower()] = ok
        if not patterns:
            continue

        def _compile(value):
            try:
                return re.compile(value, re.I) if value else None
            except (re.error, TypeError):
                return None

        try:
            weight = float(entry.get("weight", 1.0))
        except (TypeError, ValueError):
            weight = 1.0
        compiled.append({
            "id": str(entry["id"]),
            "vendor": entry.get("vendor"),
            "weight": max(0.0, weight),
            "model_re": _compile(entry.get("model_pattern")),
            "firmware_re": _compile(entry.get("firmware_pattern")),
            "patterns": patterns,
        })
    _signatures_cache = compiled
    return compiled


def _flatten_observations(observations):
    """Normalise an observations dict into {field: text} for matching.

    Accepts the shape :func:`fingerprint_target` builds, plus loose
    top-level keys (``title``, ``server``, ``headers``, ``body``,
    ``banner``/``banners``, ``favicon_md5``/``favicon_sha256``) so the
    function is easy to call standalone.  Never raises on odd input.
    """
    obs = observations if isinstance(observations, dict) else {}
    http = obs.get("http") if isinstance(obs.get("http"), dict) else {}
    tls = obs.get("tls") if isinstance(obs.get("tls"), dict) else {}
    upnp = obs.get("upnp") if isinstance(obs.get("upnp"), dict) else {}
    snmp = obs.get("snmp") if isinstance(obs.get("snmp"), dict) else {}

    def _headers_text(headers):
        if isinstance(headers, dict):
            return "\n".join("%s: %s" % (k, v) for k, v in headers.items()
                             if v is not None)
        return str(headers or "")

    banners = []
    for svc in obs.get("services") or []:
        if isinstance(svc, dict) and svc.get("banner"):
            banners.append(str(svc["banner"]))
    for key in ("banner", "banners"):
        value = obs.get(key)
        if isinstance(value, (list, tuple)):
            banners.extend(str(v) for v in value if v)
        elif value:
            banners.append(str(value))

    favicon = obs.get("favicon") if isinstance(obs.get("favicon"), dict) else {}
    fields = {
        "header": "\n".join(filter(None, [
            _headers_text(http.get("headers") or obs.get("headers")),
            str(http.get("server") or obs.get("server") or ""),
            str(obs.get("header") or ""),
        ])),
        "title": str(http.get("title") or obs.get("title") or ""),
        "body": str(http.get("body") or obs.get("body") or "")[:_MAX_HTTP_BODY],
        "banner": "\n".join(banners),
        "tls": " ".join(str(tls.get(k) or "") for k in ("subject", "issuer")),
        "upnp": " ".join(str(v) for v in upnp.values()
                         if isinstance(v, (str, int, float))),
        "snmp": str(snmp.get("sys_descr") or obs.get("sys_descr") or ""),
        "favicon": " ".join(str(v) for v in (
            favicon.get("md5"), favicon.get("sha256"),
            http.get("favicon_md5"), http.get("favicon_sha256"),
            obs.get("favicon_md5"), obs.get("favicon_sha256")) if v),
    }
    return fields


def match_signatures(observations, signatures=None):
    """Match observations against vendor signatures (pure function).

    ``observations``: dict as described in :func:`_flatten_observations`.
    ``signatures``: optional pre-loaded signature list (internal/testing);
    by default ``signatures.json`` in this package is used.

    Returns ``{vendor, model, firmware, confidence, evidence}`` where
    unknown values are ``None``, ``confidence`` is in ``[0, 0.99]``
    (scoring documented in the module docstring) and ``evidence`` is a
    list of human-readable match strings.  Vendor-less signatures
    (e.g. a generic embedded httpd) contribute evidence only.
    """
    fields = _flatten_observations(observations)
    all_text = "\n".join(v for v in fields.values() if v)
    sigs = signatures if signatures is not None else _load_signatures()

    vendor_scores = {}
    evidence = []
    matched = []  # (score, signature) for vendor signatures that matched
    for sig in sigs:
        score = 0.0
        for field, regexes in sig["patterns"].items():
            text = fields.get(field, "")
            if not text:
                continue
            for raw, regex in regexes:
                if regex.search(text):
                    score += sig["weight"]
                    evidence.append(
                        "%s: %s matched /%s/ (+%.1f)"
                        % (sig["id"], field, raw, sig["weight"]))
        if score <= 0:
            continue
        if sig["vendor"]:
            vendor_scores[sig["vendor"]] = \
                vendor_scores.get(sig["vendor"], 0.0) + score
            matched.append((score, sig))

    if not vendor_scores:
        return {"vendor": None, "model": None, "firmware": None,
                "confidence": 0.0, "evidence": evidence}

    ranked = sorted(vendor_scores.items(), key=lambda kv: (-kv[1], kv[0]))
    vendor, best = ranked[0]
    runner_up = ranked[1][1] if len(ranked) > 1 else 0.0
    confidence = best / (best + 1.5)
    if runner_up:
        confidence *= 1.0 - 0.5 * runner_up / (best + runner_up)
    confidence = round(min(confidence, 0.99), 3)

    model = firmware = None
    winners = sorted((m for m in matched if m[1]["vendor"] == vendor),
                     key=lambda m: -m[0])
    for _score, sig in winners:
        if model is None and sig["model_re"] is not None:
            hit = sig["model_re"].search(all_text)
            if hit:
                model = re.sub(r"\s+", " ", hit.group(1)).strip()[:64] or None
        if firmware is None and sig["firmware_re"] is not None:
            hit = sig["firmware_re"].search(all_text)
            if hit:
                firmware = hit.group(1).strip()[:64] or None
        if model and firmware:
            break
    if firmware is None:
        hit = _GENERIC_FIRMWARE_RE.search(all_text)
        if hit:
            firmware = hit.group(1).strip()[:64] or None

    return {"vendor": vendor, "model": model, "firmware": firmware,
            "confidence": confidence, "evidence": evidence}


# ---------------------------------------------------------------------------
# SSDP parsing (pure)
# ---------------------------------------------------------------------------

def parse_ssdp_response(data):
    """Parse one SSDP response datagram into a dict (pure function).

    Returns ``{status, server, location, st, usn, cache_control,
    headers}``; missing fields are ``None`` and ``headers`` maps
    lower-cased header names to values.  Garbage/empty input yields
    the same shape with ``None`` fields -- never raises.
    """
    result = {"status": None, "server": None, "location": None, "st": None,
              "usn": None, "cache_control": None, "headers": {}}
    if data is None:
        return result
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data[:65536]).decode("utf-8", "replace")
    else:
        text = str(data)[:65536]
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or not lines[0].strip():
        return result
    first = lines[0].strip()
    if first.upper().startswith("HTTP/"):
        parts = first.split(None, 2)
        if len(parts) >= 2 and parts[1].isdigit():
            result["status"] = int(parts[1])
    headers = {}
    for line in lines[1:]:
        if ":" not in line or len(headers) >= _MAX_HEADERS:
            continue
        name, value = line.split(":", 1)
        name = name.strip().lower()
        if name:
            headers[name] = value.strip()[:_MAX_HEADER_VALUE]
    result["headers"] = headers
    for key, header in (("server", "server"), ("location", "location"),
                        ("st", "st"), ("usn", "usn"),
                        ("cache_control", "cache-control")):
        result[key] = headers.get(header)
    return result


# ---------------------------------------------------------------------------
# Minimal X.509 DER parsing (subject/issuer/validity from getpeercert DER)
# ---------------------------------------------------------------------------

_OID_NAMES = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L",
              "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU"}


def _der_read(data, pos):
    """Read one DER TLV at ``pos``; return (tag, content_start, end)."""
    if pos + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[pos]
    pos += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag (not expected in certs)
        while pos < len(data) and data[pos] & 0x80:
            pos += 1
        pos += 1
    if pos >= len(data):
        raise ValueError("truncated DER length")
    first = data[pos]
    pos += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("bad DER length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    else:
        length = first
    end = pos + length
    if end > len(data):
        raise ValueError("DER length overruns buffer")
    return tag, pos, end


def _der_children(data, start, end):
    children = []
    pos = start
    while pos < end:
        tag, content, child_end = _der_read(data, pos)
        children.append((tag, pos, content, child_end))
        pos = child_end
    return children


def _oid_str(data, start, end):
    if start >= end:
        return ""
    parts = [data[start] // 40, data[start] % 40]
    value = 0
    for byte in data[start + 1:end]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _der_string(data, tag, start, end):
    raw = data[start:end]
    try:
        if tag == 0x1E:  # BMPString
            return raw.decode("utf-16-be", "replace")
        if tag == 0x14:  # TeletexString (approx. latin-1)
            return raw.decode("latin-1", "replace")
        return raw.decode("utf-8", "replace")
    except Exception:
        return ""


def _parse_name(data, start, end):
    rdns = []
    for _tag, _s, content, child_end in _der_children(data, start, end):
        for _t2, _s2, c2, e2 in _der_children(data, content, child_end):
            pair = _der_children(data, c2, e2)
            if len(pair) != 2:
                continue
            oid = _oid_str(data, pair[0][2], pair[0][3])
            value = _der_string(data, pair[1][0], pair[1][2], pair[1][3])
            if value:
                rdns.append("%s=%s" % (_OID_NAMES.get(oid, oid), value))
    return ", ".join(rdns) or None


def _parse_cert_time(data, tag, start, end):
    text = data[start:end].decode("ascii", "replace").strip()
    match = re.match(r"(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})", text)
    if not match:
        return None
    year, mon, day, hh, mm, ss = match.groups()
    if len(year) == 2:  # UTCTime: 50-99 -> 19xx, 00-49 -> 20xx
        year = ("19" if int(year) >= 50 else "20") + year
    return "%s-%s-%sT%s:%s:%sZ" % (year, mon, day, hh, mm, ss)


def _parse_certificate_der(der):
    """Extract {subject, issuer, not_after, self_signed} from cert DER."""
    out = {"subject": None, "issuer": None, "not_after": None,
           "self_signed": None}
    if not der:
        return out
    try:
        _tag, content, end = _der_read(der, 0)
        cert_children = _der_children(der, content, end)
        if not cert_children:
            return out
        _t, _s, tbs_content, tbs_end = cert_children[0]
        fields = _der_children(der, tbs_content, tbs_end)
        idx = 0
        if fields and fields[0][0] == 0xA0:  # [0] explicit version
            idx = 1
        # serial, signature, issuer, validity, subject, ...
        issuer = fields[idx + 2]
        validity = fields[idx + 3]
        subject = fields[idx + 4]
        out["issuer"] = _parse_name(der, issuer[2], issuer[3])
        out["subject"] = _parse_name(der, subject[2], subject[3])
        out["self_signed"] = der[issuer[1]:issuer[3]] == der[subject[1]:subject[3]]
        times = _der_children(der, validity[2], validity[3])
        if len(times) == 2:
            out["not_after"] = _parse_cert_time(
                der, times[1][0], times[1][2], times[1][3])
    except Exception:
        pass
    return out


# ---------------------------------------------------------------------------
# Probes (each: never raises, returns None/empty on failure)
# ---------------------------------------------------------------------------

def _clean_banner(raw):
    """Strip telnet IAC negotiation + control bytes from a banner."""
    out = bytearray()
    i = 0
    while i < len(raw):
        byte = raw[i]
        if byte == 0xFF and i + 1 < len(raw):  # IAC
            cmd = raw[i + 1]
            if cmd == 0xFA:  # SB ... SE
                end = raw.find(b"\xff\xf0", i + 2)
                i = len(raw) if end < 0 else end + 2
            elif cmd in (0xFB, 0xFC, 0xFD, 0xFE):
                i += 3
            else:
                i += 2
            continue
        out.append(byte)
        i += 1
    text = bytes(out).decode("utf-8", "replace")
    text = "".join(c if c in "\r\n\t" or ord(c) >= 0x20 else " " for c in text)
    return re.sub(r"[ \t]+", " ", text).strip()[:512] or None


def _probe_banner(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                raw = sock.recv(_MAX_BANNER)
            except (socket.timeout, TimeoutError, OSError):
                raw = b""
    except OSError:
        return None
    return {"port": port,
            "protocol": _BANNER_PROTOCOLS.get(port, "tcp"),
            "banner": _clean_banner(raw)}


def _tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # routers ship self-signed certs
    return ctx


def _probe_http(host, port, use_tls, timeout):
    """One GET / attempt. Returns dict or None (never raises)."""
    conn = None
    try:
        if use_tls:
            conn = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=_tls_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.connect()
        tls_info = None
        if use_tls and conn.sock is not None:
            # Capture cert now: after reading a Connection: close body
            # the socket may already be closed and getpeercert() fails.
            try:
                der = conn.sock.getpeercert(binary_form=True)
            except Exception:
                der = None
            tls_info = _parse_certificate_der(der)
            try:
                tls_info["version"] = conn.sock.version()
            except Exception:
                tls_info["version"] = None
        conn.request("GET", "/", headers={
            "User-Agent": _USER_AGENT, "Accept": "*/*",
            "Connection": "close"})
        resp = conn.getresponse()
        body_raw = resp.read(_MAX_HTTP_BODY + 1)[:_MAX_HTTP_BODY]
        headers = {}
        for name, value in resp.getheaders()[:_MAX_HEADERS]:
            headers[name] = str(value)[:_MAX_HEADER_VALUE]
        charset = "utf-8"
        match = re.search(r"charset=([\w.-]+)",
                          headers.get("Content-Type", ""), re.I)
        if match:
            charset = match.group(1)
        try:
            body = body_raw.decode(charset, "replace")
        except (LookupError, UnicodeError):
            body = body_raw.decode("utf-8", "replace")
        title = None
        hit = _TITLE_RE.search(body)
        if hit:
            title = re.sub(r"\s+", " ",
                           re.sub(r"<[^>]+>", "", hit.group(1))).strip()[:256] \
                or None
        server = None
        for name, value in headers.items():
            if name.lower() == "server":
                server = value
                break
        return {"port": port, "scheme": "https" if use_tls else "http",
                "status": resp.status, "server": server, "title": title,
                "headers": headers, "body": body, "tls": tls_info}
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _probe_http_port(host, port, timeout):
    """Try the expected scheme for the port, then the other scheme."""
    first_tls = port in _TLS_PORTS
    result = _probe_http(host, port, first_tls, timeout)
    if result is None:
        result = _probe_http(host, port, not first_tls, timeout)
    return result


def _probe_tls_only(host, port, timeout):
    """TLS handshake only (cert capture when HTTP over TLS failed)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with _tls_context().wrap_socket(raw, server_hostname=host) as sock:
                info = _parse_certificate_der(
                    sock.getpeercert(binary_form=True))
                info["version"] = sock.version()
                return info
    except Exception:
        return None


def _fetch_favicon(host, port, use_tls, timeout):
    """Return (md5, sha256) of /favicon.ico bytes, or (None, None)."""
    conn = None
    try:
        if use_tls:
            conn = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=_tls_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("GET", "/favicon.ico", headers={
            "User-Agent": _USER_AGENT, "Connection": "close"})
        resp = conn.getresponse()
        data = resp.read(_MAX_FAVICON + 1)
        if resp.status != 200 or not data or len(data) > _MAX_FAVICON:
            return None, None
        return hashlib.md5(data).hexdigest(), hashlib.sha256(data).hexdigest()
    except Exception:
        return None, None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _probe_ssdp(host, timeout):
    """SSDP M-SEARCH (multicast + unicast to target); first target reply."""
    request = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: upnp:rootdevice\r\n"
        "\r\n").encode("ascii")
    deadline = time.monotonic() + timeout
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        for dest in (("239.255.255.250", 1900), (host, 1900)):
            try:
                sock.sendto(request, dest)
            except OSError:
                pass
        for _ in range(10):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(_MAX_SSDP)
            except (socket.timeout, TimeoutError, OSError):
                break
            if addr[0] != host:
                continue  # multicast answer from some other device
            parsed = parse_ssdp_response(data)
            if parsed["headers"] or parsed["status"] is not None:
                return parsed
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return {}


def _fetch_upnp_description(upnp, host, timeout):
    """Fetch UPnP device XML -- only if LOCATION points at the target."""
    location = (upnp or {}).get("location")
    if not location:
        return upnp
    try:
        parts = urllib.parse.urlsplit(location)
        if parts.scheme not in ("http", "https") or parts.hostname != host:
            return upnp  # never follow LOCATION to a third party
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=_tls_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.request("GET", path, headers={
                "User-Agent": _USER_AGENT, "Connection": "close"})
            resp = conn.getresponse()
            xml = resp.read(_MAX_UPNP_XML).decode("utf-8", "replace")
        finally:
            conn.close()
    except Exception:
        return upnp
    enriched = dict(upnp)
    for tag, key in (("friendlyName", "friendly_name"),
                     ("manufacturer", "manufacturer"),
                     ("modelName", "model_name"),
                     ("modelNumber", "model_number"),
                     ("modelDescription", "model_description"),
                     ("serialNumber", "serial_number")):
        hit = re.search(r"<%s[^>]*>([^<]{1,256})</%s>" % (tag, tag), xml, re.I)
        if hit:
            enriched[key] = hit.group(1).strip()
    return enriched


def _probe_snmp(host, timeout):
    """SNMPv2c sysDescr via pysnmp if available; else None. Read-only."""
    try:
        import asyncio

        from pysnmp.hlapi.v3arch.asyncio import (
            CommunityData, ContextData, ObjectIdentity, ObjectType,
            SnmpEngine, UdpTransportTarget, get_cmd)
    except Exception:
        return None

    async def _get():
        transport = await UdpTransportTarget.create(
            (host, 161), timeout=timeout, retries=0)
        error_indication, error_status, _idx, var_binds = await get_cmd(
            SnmpEngine(), CommunityData("public", mpModel=1), transport,
            ContextData(),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.1.1.0")))
        if error_indication or error_status or not var_binds:
            return None
        return str(var_binds[0][1])[:512] or None

    try:
        return asyncio.run(asyncio.wait_for(_get(), timeout=timeout + 2))
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def _validate_ports(ports, name):
    cleaned = []
    for port in ports or ():
        if isinstance(port, bool) or not isinstance(port, int) \
                or not 1 <= port <= 65535:
            raise ValueError("invalid %s port: %r" % (name, port))
        if port not in cleaned:
            cleaned.append(port)
    return cleaned


def fingerprint_target(target, timeout=3.0, http_ports=(80, 443, 8080, 8443),
                       banner_ports=(21, 22, 23, 25), do_ssdp=True,
                       do_snmp=False):
    """Fingerprint one target (read-only). Returns a JSON-serializable dict::

        {target, vendor, model, firmware, confidence, evidence,
         services: [{port, protocol, banner}],
         http: {port, status, server, title, headers,
                favicon_md5, favicon_sha256},
         tls: {subject, issuer, not_after, self_signed, version},
         upnp: {...}, snmp: {sys_descr}}

    Unknown fields are ``None``/empty; unreachable ports never raise.
    The only raise is the policy gate: public targets are blocked
    unless ``ROUTERSPLOIT_ALLOW_PUBLIC=1`` (see ``agent_api``), and
    ``ValueError`` for malformed port arguments.  ``timeout`` is the
    per-probe timeout in seconds (clamped to 0.1..30); probes run
    concurrently so wall time stays close to one timeout, not the sum.
    """
    from routersploit.agent_api import enforce_target_policy

    host = enforce_target_policy(target)  # FIRST: policy gate, may raise
    timeout = max(0.1, min(30.0, float(timeout)))
    http_ports = _validate_ports(http_ports, "http")
    banner_ports = _validate_ports(banner_ports, "banner")

    result = {
        "target": target, "vendor": None, "model": None, "firmware": None,
        "confidence": 0.0, "evidence": [], "services": [],
        "http": {"port": None, "status": None, "server": None,
                 "title": None, "headers": {},
                 "favicon_md5": None, "favicon_sha256": None},
        "tls": {"subject": None, "issuer": None, "not_after": None,
                "self_signed": None, "version": None},
        "upnp": {}, "snmp": {"sys_descr": None},
    }

    jobs = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for port in http_ports:
            jobs[pool.submit(_probe_http_port, host, port, timeout)] = \
                ("http", port)
        for port in banner_ports:
            jobs[pool.submit(_probe_banner, host, port, timeout)] = \
                ("banner", port)
        if do_ssdp:
            jobs[pool.submit(_probe_ssdp, host, timeout)] = ("ssdp", 1900)
        if do_snmp:
            jobs[pool.submit(_probe_snmp, host, timeout)] = ("snmp", 161)
        outcomes = {}
        for future in concurrent.futures.as_completed(jobs):
            kind, port = jobs[future]
            try:
                outcomes[(kind, port)] = future.result()
            except Exception:
                outcomes[(kind, port)] = None

    http_hits = [outcomes[("http", p)] for p in http_ports
                 if outcomes.get(("http", p))]
    services = []
    for hit in http_hits:
        services.append({
            "port": hit["port"], "protocol": hit["scheme"],
            "banner": hit["server"] or hit["title"]})
        if hit.get("tls") and result["tls"]["subject"] is None:
            result["tls"] = hit["tls"]
    for port in banner_ports:
        svc = outcomes.get(("banner", port))
        if svc is not None:
            services.append(svc)
    services.sort(key=lambda s: s["port"])
    result["services"] = services

    body = ""
    if http_hits:
        primary = http_hits[0]  # first responding port, in caller order
        md5, sha256 = _fetch_favicon(
            host, primary["port"], primary["scheme"] == "https", timeout)
        result["http"] = {
            "port": primary["port"], "status": primary["status"],
            "server": primary["server"], "title": primary["title"],
            "headers": primary["headers"],
            "favicon_md5": md5, "favicon_sha256": sha256}
        body = "\n".join(hit["body"] for hit in http_hits)
    elif any(p in _TLS_PORTS for p in http_ports):
        for port in http_ports:
            if port in _TLS_PORTS:
                info = _probe_tls_only(host, port, timeout)
                if info:
                    result["tls"] = info
                    break

    upnp = outcomes.get(("ssdp", 1900)) or {}
    if upnp:
        upnp = _fetch_upnp_description(upnp, host, timeout)
    result["upnp"] = upnp
    result["snmp"] = {"sys_descr": outcomes.get(("snmp", 161))}

    observations = {
        "http": dict(result["http"], body=body),
        "services": services, "tls": result["tls"],
        "upnp": upnp, "snmp": result["snmp"],
    }
    matched = match_signatures(observations)
    result.update({key: matched[key] for key in
                   ("vendor", "model", "firmware", "confidence", "evidence")})
    return result
