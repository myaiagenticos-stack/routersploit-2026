"""Smart-scan logic for RouterSploit (2026 upgrade).

Turns a device fingerprint into a short, ranked list of modules worth
checking, runs only their ``check()`` (via
:func:`routersploit.agent_api.run_check` -- ``run()`` is never called),
and scores each result so that catch-all web servers and vendor
mismatches do not produce false "confirmed" findings.

Pipeline: :func:`select_modules` -> :func:`baseline_diff` (once, HTTP)
-> concurrent ``run_check`` -> :func:`score_finding` per result.
:func:`scan_target` wires the whole pipeline together.

Safety: every network-touching entry point calls
:func:`routersploit.agent_api.enforce_target_policy` first, so public
targets stay blocked unless ``ROUTERSPLOIT_ALLOW_PUBLIC=1``.
"""

import difflib
import http.client
import inspect
import re
import secrets
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait

from routersploit import agent_api

__all__ = ["select_modules", "baseline_diff", "score_finding", "scan_target"]

# --------------------------------------------------------------------------
# Normalisation helpers
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"[a-z0-9]+")

# Squashed vendor spellings -> canonical vendor segment used in module names.
_VENDOR_ALIASES = {
    "tplink": "tplink",
    "dlink": "dlink",
    "ubnt": "ubiquiti",
    "ubiquiti": "ubiquiti",
    "fritzbox": "avm",
    "fritz": "avm",
    "avm": "avm",
    "americandynamics": "american_dynamics",
    "2wire": "2wire",
    "3com": "3com",
}

# Port -> service keyword, for fingerprints that only report open ports.
_PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http",
    161: "snmp", 443: "https", 445: "smb", 554: "rtsp", 1900: "upnp",
    3389: "rdp", 8000: "http", 8080: "http", 8443: "https", 8888: "http",
}

_SERVICE_KEYWORDS = {
    "http", "https", "ssh", "telnet", "ftp", "snmp", "upnp", "rtsp",
    "dns", "smb", "rdp", "bluetooth", "btle",
}
# Module-name tokens that imply an HTTP web interface.
_HTTP_TOKENS = {"webinterface", "web", "http", "https"}

_MODEL_STOPWORDS = {
    "router", "wireless", "dual", "band", "series", "model", "gateway",
    "camera", "ip", "the", "and", "with", "version", "v",
}


def _tokens(text):
    return _TOKEN_RE.findall(str(text or "").lower())


def _squash(text):
    return "".join(_tokens(text))


def _canonical_vendor(text):
    """Canonical vendor key for a fingerprint vendor string ('' if none)."""
    squashed = _squash(text)
    if not squashed:
        return ""
    if squashed in _VENDOR_ALIASES:
        return _VENDOR_ALIASES[squashed]
    # e.g. "TP-Link Technologies" -> token pair "tp"+"link" is a known
    # alias; otherwise the first token ("Netgear Inc" -> "netgear").
    toks = _tokens(text)
    for i, tok in enumerate(toks):
        if tok in _VENDOR_ALIASES:
            return _VENDOR_ALIASES[tok]
        if i + 1 < len(toks) and tok + toks[i + 1] in _VENDOR_ALIASES:
            return _VENDOR_ALIASES[tok + toks[i + 1]]
    return toks[0] if toks else ""


def _module_vendor(name):
    """Vendor segment of a module name, or '' for generic/scanner modules.

    ``exploits/routers/tplink/x`` -> ``tplink``;
    ``creds/cameras/acti/x`` -> ``acti``; ``exploits/generic/x``,
    ``scanners/routers/router_scan``, ``generic/upnp/x`` -> ``''``.
    """
    parts = str(name).split("/")
    if len(parts) >= 4 and parts[0] in ("exploits", "creds"):
        vendor = parts[2]
        if vendor not in ("generic", "multi"):
            return vendor
    return ""


def _is_generic(name):
    parts = str(name).split("/")
    return (
        parts[0] in ("scanners", "generic")
        or (len(parts) >= 3 and parts[2] in ("generic", "multi"))
    )


def _module_services(name):
    """Service keywords implied by a module name."""
    toks = set(_tokens(str(name).replace("/", " ")))
    services = toks & _SERVICE_KEYWORDS
    if toks & _HTTP_TOKENS:
        services.add("http")
    if "btle" in services:
        services.add("bluetooth")
    return services


def _fingerprint_view(fingerprint):
    """Normalise a fingerprint dict into {vendor, model_tokens, services, type}.

    Tolerates the shapes a fingerprinter plausibly returns: vendor under
    vendor/manufacturer/brand, model under model/device/product, services
    as strings, ``{name|service|port}`` dicts, or bare port numbers under
    services/ports/open_ports.  Vendor is also sniffed from title/server/
    banner text when not given explicitly.
    """
    fp = fingerprint if isinstance(fingerprint, dict) else {}
    vendor_raw = fp.get("vendor") or fp.get("manufacturer") or fp.get("brand") or ""
    vendor = _canonical_vendor(vendor_raw)
    if not vendor:
        for key in ("title", "server", "banner", "device_type", "model"):
            toks = _tokens(fp.get(key) or "")
            for i, tok in enumerate(toks):
                if tok in _VENDOR_ALIASES:
                    vendor = _VENDOR_ALIASES[tok]
                    break
                if i + 1 < len(toks) and tok + toks[i + 1] in _VENDOR_ALIASES:
                    vendor = _VENDOR_ALIASES[tok + toks[i + 1]]
                    break
            if vendor:
                break

    model_raw = fp.get("model") or fp.get("device") or fp.get("product") or ""
    model_tokens = [
        t for t in _tokens(model_raw)
        if len(t) >= 2 and t not in _MODEL_STOPWORDS and t != vendor
    ]

    services = set()
    raw_services = fp.get("services") or fp.get("ports") or fp.get("open_ports") or []
    if isinstance(raw_services, (str, int)):
        raw_services = [raw_services]
    for item in raw_services or []:
        if isinstance(item, dict):
            name = item.get("name") or item.get("service") or item.get("protocol") or ""
            for tok in _tokens(name):
                if tok in _SERVICE_KEYWORDS:
                    services.add(tok)
            port = item.get("port")
            if isinstance(port, int) and port in _PORT_SERVICES:
                services.add(_PORT_SERVICES[port])
        elif isinstance(item, int):
            if item in _PORT_SERVICES:
                services.add(_PORT_SERVICES[item])
        else:
            for tok in _tokens(item):
                if tok in _SERVICE_KEYWORDS:
                    services.add(tok)
    if "https" in services:
        services.add("http")
    if "btle" in services:
        services.add("bluetooth")

    device_type = str(fp.get("device_type") or fp.get("type") or "").lower()
    return {
        "vendor": vendor,
        "model_tokens": model_tokens,
        "services": services,
        "device_type": device_type,
        "known": bool(vendor or model_tokens),
    }


def _module_text(module):
    """Searchable text (name + info) for one module dict."""
    parts = [str(module.get("name", ""))]
    for key in ("title", "description"):
        if module.get(key):
            parts.append(str(module[key]))
    devices = module.get("devices") or []
    if isinstance(devices, str):
        devices = [devices]
    parts.extend(str(d) for d in devices)
    info = module.get("info")
    if isinstance(info, dict):
        for key in ("name", "title", "description"):
            if info.get(key):
                parts.append(str(info[key]))
        dev = info.get("devices") or []
        if isinstance(dev, str):
            dev = [dev]
        parts.extend(str(d) for d in dev)
    elif info:
        parts.append(str(info))
    return " ".join(parts)


_MODULE_CACHE = None


def _all_modules_enriched():
    """All modules with info metadata (cached; ~360 imports, <1s)."""
    global _MODULE_CACHE
    if _MODULE_CACHE is None:
        enriched = []
        for entry in agent_api.list_modules():
            merged = dict(entry)
            try:
                merged.update(agent_api.module_info(entry["name"]))
            except Exception:
                pass  # name-only matching still works for this module
            enriched.append(merged)
        _MODULE_CACHE = enriched
    return _MODULE_CACHE


# --------------------------------------------------------------------------
# Module selection
# --------------------------------------------------------------------------

def _safe_generic_set(modules, view):
    """Small safe set for an unknown fingerprint -- never blind all-360.

    Scanners (except ``scanners/autopwn``, which chains exploits),
    generic exploits, UPnP discovery, and generic *default*-credential
    checks (never bruteforce).  Bluetooth modules only when a Bluetooth
    service was fingerprinted.  Service matches rank higher.
    """
    selected = []
    for module in modules:
        name = str(module.get("name", ""))
        parts = name.split("/")
        if name == "scanners/autopwn" or parts[0] in ("payloads", "encoders"):
            continue
        if parts[0] == "scanners":
            score, reason = 0.30, "unknown fingerprint: scanner in safe set"
        elif parts[:2] == ["exploits", "generic"]:
            score, reason = 0.28, "unknown fingerprint: generic exploit check"
        elif parts[:2] == ["generic", "upnp"]:
            score, reason = 0.26, "unknown fingerprint: UPnP discovery"
        elif parts[:2] == ["generic", "bluetooth"]:
            if "bluetooth" not in view["services"]:
                continue
            score, reason = 0.26, "bluetooth service fingerprinted"
        elif parts[:2] == ["creds", "generic"] and name.endswith("_default"):
            score, reason = 0.22, "unknown fingerprint: generic default-creds check"
        else:
            continue
        reasons = [reason]
        module_services = _module_services(name)
        matched = module_services & view["services"]
        if matched:
            score += 0.15
            reasons.append("service match: %s" % ", ".join(sorted(matched)))
        elif view["services"] and module_services:
            score -= 0.10
            reasons.append("service not fingerprinted: %s"
                           % ", ".join(sorted(module_services)))
        if score > 0:
            selected.append({"name": name, "score": round(min(score, 1.0), 3),
                             "reasons": reasons})
    selected.sort(key=lambda m: (-m["score"], m["name"]))
    return selected


def select_modules(fingerprint, modules=None):
    """Rank modules worth checking for ``fingerprint``.

    ``fingerprint`` is a dict (vendor/model/services; see
    :func:`_fingerprint_view` for tolerated shapes).  ``modules`` is a
    list of module dicts (``name`` plus optional title/description/
    devices/info); when ``None`` all modules are loaded via
    :func:`routersploit.agent_api.list_modules` enriched with
    :func:`routersploit.agent_api.module_info` (cached).  Passing
    ``modules`` makes this a pure function.

    Returns ``[{name, score (0..1), reasons: [str]}]`` sorted by score
    descending.  Vendor-specific modules for a *different* vendor are
    excluded; payloads/encoders are never selected (not checkable
    targets).  An unknown fingerprint (no vendor, no model) returns the
    small safe generic/scanner set documented in :func:`_safe_generic_set`
    instead of blindly checking all ~360 modules.
    """
    view = _fingerprint_view(fingerprint)
    if modules is None:
        modules = _all_modules_enriched()

    if not view["known"]:
        return _safe_generic_set(modules, view)

    vendor = view["vendor"]
    selected = []
    for module in modules:
        name = str(module.get("name", ""))
        if not name:
            continue
        parts = name.split("/")
        if parts[0] in ("payloads", "encoders") or name == "scanners/autopwn":
            continue
        mod_vendor = _module_vendor(name)
        text = _module_text(module)
        text_tokens = set(_tokens(text))
        name_tokens = set(_tokens(name.replace("/", " ")))

        score = 0.0
        reasons = []

        model_hits = [t for t in view["model_tokens"]
                      if t in name_tokens or t in text_tokens]
        if vendor and mod_vendor:
            if mod_vendor == vendor:
                score += 0.55
                reasons.append("vendor match: %s" % vendor)
            elif model_hits:
                score += 0.10
                reasons.append(
                    "model match despite vendor segment %s" % mod_vendor)
            else:
                continue  # another vendor's module: not worth checking
        elif vendor and _squash(vendor) in _squash(text) and not _is_generic(name):
            score += 0.35
            reasons.append("vendor %s mentioned in module info" % vendor)

        if model_hits:
            in_name = [t for t in model_hits if t in name_tokens]
            # Scale by fraction of model tokens matched, so "Archer"
            # alone does not score like an exact "Archer C7" match.
            fraction = len(set(model_hits)) / len(set(view["model_tokens"]))
            bonus = (0.30 if in_name else 0.22) * fraction
            score += bonus
            reasons.append("model match: %s" % ", ".join(sorted(set(model_hits))))

        if _is_generic(name):
            if parts[0] == "scanners":
                score += 0.18
                reasons.append("generic scanner")
            elif parts[:2] == ["generic", "bluetooth"]:
                if "bluetooth" not in view["services"]:
                    continue
                score += 0.20
                reasons.append("bluetooth service fingerprinted")
            elif name.endswith("_bruteforce"):
                score += 0.05
                reasons.append("generic bruteforce (low priority)")
            else:
                score += 0.15
                reasons.append("generic module")

        module_services = _module_services(name)
        matched = module_services & view["services"]
        if matched:
            score += 0.15
            reasons.append("service match: %s" % ", ".join(sorted(matched)))
        elif view["services"] and module_services:
            # e.g. telnet default-creds but no Telnet service fingerprinted:
            # creds modules for an absent service can never succeed, drop
            # them; exploits only take a penalty (service may be implicit).
            if parts[0] == "creds" and not model_hits:
                continue
            score -= 0.25
            reasons.append("service not fingerprinted: %s"
                           % ", ".join(sorted(module_services)))

        if view["device_type"] and len(parts) >= 2:
            if parts[1] in view["device_type"]:
                score += 0.05
                reasons.append("device type match: %s" % parts[1])
            elif parts[1] in ("routers", "cameras"):
                score -= 0.10

        if parts[0] == "exploits" and score > 0:
            score += 0.05

        if score > 0:
            selected.append({"name": name,
                             "score": round(min(score, 1.0), 3),
                             "reasons": reasons})
    selected.sort(key=lambda m: (-m["score"], m["name"]))
    return selected


# --------------------------------------------------------------------------
# Catch-all baseline diff
# --------------------------------------------------------------------------

def _normalise_body(body, strip_path=""):
    text = body.decode("utf-8", "ignore") if isinstance(body, (bytes, bytearray)) \
        else str(body or "")
    if strip_path:
        text = text.replace(strip_path, " ")
    # Drop volatile bits (timestamps, session ids) that differ per request.
    text = re.sub(r"[0-9a-f]{16,}", " ", text.lower())
    text = re.sub(r"\d+", " ", text)
    return re.sub(r"\s+", " ", text).strip()[:20000]


def _real_fetch(url, timeout, effective_host, port, use_ssl, path):
    conn_cls = http.client.HTTPSConnection if use_ssl else http.client.HTTPConnection
    kwargs = {"timeout": timeout}
    if use_ssl:
        # Router web UIs are typically self-signed; this fetch only reads
        # status/body for catch-all detection, it sends no credentials.
        kwargs["context"] = ssl._create_unverified_context()
    conn = conn_cls(effective_host, port, **kwargs)
    try:
        conn.request("GET", path, headers={
            "User-Agent": "RouterSploit-smartscan",
            "Connection": "close",
        })
        response = conn.getresponse()
        body = response.read(65536)
        return response.status, body
    finally:
        conn.close()


def _coerce_fetch_result(result):
    """Accept (status, body), {status, body|text}, or object with attrs."""
    if isinstance(result, dict):
        return result.get("status"), result.get("body", result.get("text", ""))
    if isinstance(result, (tuple, list)) and len(result) >= 2:
        return result[0], result[1]
    return getattr(result, "status", None), getattr(
        result, "body", getattr(result, "text", ""))


def baseline_diff(target, port, use_ssl=False, timeout=3.0, fetch=None):
    """Detect a catch-all web server (same page for every path).

    Fetches ``/`` and a random nonexistent path and compares status and
    body similarity.  Returns ``{is_catchall, similarity (0..1),
    baseline_status, root_status, error}``.  ``is_catchall`` is true
    when the nonexistent path returns the same non-404/410 status as
    ``/`` with >= 0.85 body similarity -- the classic setup that makes
    naive ``check()`` implementations report false positives.

    ``fetch(url, timeout=...) -> (status, body)`` is injectable for
    tests (dict/object results also accepted); with the real fetch the
    target policy gate is enforced first and redirects are not followed.
    Fetch failures return ``is_catchall=False`` with ``error`` set
    instead of raising (policy violations still raise).
    """
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ValueError("invalid port: %r" % (port,))
    if not 1 <= port <= 65535:
        raise ValueError("invalid port: %r (expected 1-65535)" % (port,))

    random_path = "/rsf-baseline-" + secrets.token_hex(8)
    scheme = "https" if use_ssl else "http"
    host_for_url = "[%s]" % target if ":" in str(target) else str(target)

    effective_host = None
    if fetch is None:
        effective_host = agent_api.enforce_target_policy(target, port)

    def do_fetch(path):
        url = "%s://%s:%d%s" % (scheme, host_for_url, port, path)
        if fetch is not None:
            try:
                params = inspect.signature(fetch).parameters
                accepts_timeout = "timeout" in params or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD
                    for p in params.values())
            except (TypeError, ValueError):
                accepts_timeout = True
            result = fetch(url, timeout=timeout) if accepts_timeout else fetch(url)
            return _coerce_fetch_result(result)
        return _real_fetch(url, timeout, effective_host, port, use_ssl, path)

    try:
        root_status, root_body = do_fetch("/")
        base_status, base_body = do_fetch(random_path)
    except Exception as err:
        return {"is_catchall": False, "similarity": 0.0,
                "baseline_status": None, "root_status": None,
                "error": "%s: %s" % (type(err).__name__, err)}

    root_norm = _normalise_body(root_body)
    base_norm = _normalise_body(base_body, strip_path=random_path)
    if not root_norm and not base_norm:
        similarity = 1.0 if root_status == base_status else 0.0
    elif not root_norm or not base_norm:
        similarity = 0.0
    else:
        similarity = difflib.SequenceMatcher(None, root_norm, base_norm).ratio()

    is_catchall = bool(
        base_status is not None
        and base_status == root_status
        and base_status not in (404, 410)
        and similarity >= 0.85
    )
    return {"is_catchall": is_catchall,
            "similarity": round(similarity, 3),
            "baseline_status": base_status,
            "root_status": root_status,
            "error": None}


# --------------------------------------------------------------------------
# Finding scoring
# --------------------------------------------------------------------------

def score_finding(check_result, fingerprint, baseline):
    """Score one check result: ``{confidence, score, reasons}``.

    ``check_result`` is an :func:`routersploit.agent_api.run_check`
    dict (or a bare bool).  ``confidence`` is ``confirmed`` only when
    ``check()`` explicitly returned ``True``, the score reaches 0.8,
    and the baseline is not catch-all.  Vendor/model agreement raises
    the score; a catch-all baseline or a vendor mismatch lowers it.
    """
    if isinstance(check_result, bool):
        result = {"vulnerable": check_result}
    elif isinstance(check_result, dict):
        result = check_result
    else:
        result = {"vulnerable": None}
    vulnerable = result.get("vulnerable")
    module = str(result.get("module") or "")
    view = _fingerprint_view(fingerprint)
    baseline = baseline if isinstance(baseline, dict) else {}

    reasons = []
    if vulnerable is True:
        score = 0.55
        reasons.append("check() returned True")
    elif vulnerable is False:
        score = 0.05
        reasons.append("check() returned False")
    else:
        score = 0.10
        reasons.append("check() inconclusive"
                       + (": %s" % result["error"] if result.get("error") else ""))

    mod_vendor = _module_vendor(module) if module else ""
    if view["vendor"] and mod_vendor:
        if mod_vendor == view["vendor"]:
            score += 0.20
            reasons.append("vendor match: %s" % view["vendor"])
        else:
            score -= 0.25
            reasons.append("vendor mismatch: module is %s, fingerprint is %s"
                           % (mod_vendor, view["vendor"]))
    elif module and _is_generic(module):
        score += 0.05
        reasons.append("generic module")

    if module and view["model_tokens"]:
        name_tokens = set(_tokens(module.replace("/", " ")))
        hits = [t for t in view["model_tokens"] if t in name_tokens]
        if hits:
            score += 0.15 * len(set(hits)) / len(set(view["model_tokens"]))
            reasons.append("model match: %s" % ", ".join(sorted(set(hits))))

    if baseline.get("is_catchall"):
        score -= 0.35
        reasons.append("catch-all baseline (similarity %s): likely false positive"
                       % baseline.get("similarity"))
    elif baseline.get("root_status") is not None:
        score += 0.10
        reasons.append("baseline is not catch-all")

    if vulnerable is True and str(result.get("output") or "").strip():
        score += 0.05
        reasons.append("check produced evidence output")

    # Agreement bonuses must never promote a non-True check to "likely".
    if vulnerable is False:
        score = min(score, 0.20)
    elif vulnerable is not True:
        score = min(score, 0.49)
    score = round(max(0.0, min(1.0, score)), 3)
    if vulnerable is True and score >= 0.8 and not baseline.get("is_catchall"):
        confidence = "confirmed"
    elif score >= 0.55:
        confidence = "likely"
    else:
        confidence = "possible"
    return {"confidence": confidence, "score": score, "reasons": reasons}


# --------------------------------------------------------------------------
# Full scan
# --------------------------------------------------------------------------

def _http_endpoint(fingerprint):
    """(port, use_ssl) for the baseline diff, or None to skip it."""
    fp = fingerprint if isinstance(fingerprint, dict) else {}
    raw = fp.get("services") or fp.get("ports") or fp.get("open_ports") or []
    if isinstance(raw, (str, int)):
        raw = [raw]
    ports = []
    for item in raw or []:
        if isinstance(item, dict) and isinstance(item.get("port"), int):
            ports.append(item["port"])
        elif isinstance(item, int):
            ports.append(item)
    for port in (443, 8443):
        if port in ports:
            return port, True
    for port in (80, 8080, 8000, 8888):
        if port in ports:
            return port, False
    if ports:
        return None  # services known, none HTTP: no baseline to take
    return 80, False  # nothing known: try the usual router UI port


def scan_target(target, timeout=5.0, max_modules=40, concurrency=8,
                rate_limit=20.0, fingerprint=None, *, modules=None, fetch=None):
    """Fingerprint (if needed), select, and check modules on ``target``.

    Check-only: modules run through
    :func:`routersploit.agent_api.run_check`; ``run()`` is never called.
    The target policy gate is enforced before anything else and
    :class:`routersploit.agent_api.PolicyError` propagates.

    ``timeout`` is the *overall* budget in seconds for the whole scan
    (fingerprint + baseline + checks); checks still running when it
    expires are reported in ``errors`` as timeouts (their threads are
    abandoned, not killed -- a Python limitation).  Callers wanting a
    deep scan should pass a larger value than the 5s default.
    ``rate_limit`` is the maximum check starts per second (``None`` or
    ``<= 0`` disables it).  ``modules``/``fetch`` are injectable for
    tests and forwarded to :func:`select_modules`/:func:`baseline_diff`.

    When ``fingerprint`` is ``None`` it is obtained lazily from
    ``routersploit.core.fingerprint.fingerprint_target`` if available;
    otherwise ``{}`` (unknown -> safe generic set).

    Returns ``{target, fingerprint, selected, baseline, findings,
    errors, duration_s}`` where ``findings`` covers every completed
    check (``{module, vulnerable, confidence, score, evidence,
    reasons}``, vulnerable first, then score descending) and ``errors``
    lists per-module failures/timeouts plus fingerprint/baseline stage
    errors.  Note: concurrent ``run_check`` calls share the agent
    layer's stdout capture, so captured ``evidence`` text may interleave
    between modules; verdicts are unaffected.
    """
    started = time.monotonic()
    deadline = started + max(float(timeout), 0.0)
    agent_api.enforce_target_policy(target)

    errors = []
    if fingerprint is None:
        fingerprint = {}
        try:
            from routersploit.core.fingerprint import fingerprint_target
        except Exception:
            fingerprint_target = None
        if fingerprint_target is not None:
            try:
                remaining = max(deadline - time.monotonic(), 0.1)
                try:
                    result = fingerprint_target(target, timeout=remaining)
                except TypeError:
                    result = fingerprint_target(target)
                if isinstance(result, dict):
                    fingerprint = result
            except Exception as err:
                errors.append({"module": None, "stage": "fingerprint",
                               "error": "%s: %s" % (type(err).__name__, err)})
    if not isinstance(fingerprint, dict):
        fingerprint = {}

    selected = select_modules(fingerprint, modules=modules)
    if max_modules is not None:
        selected = selected[:max(int(max_modules), 0)]

    baseline = None
    endpoint = _http_endpoint(fingerprint)
    if endpoint is not None:
        port, use_ssl = endpoint
        remaining = deadline - time.monotonic()
        if remaining > 0:
            baseline = baseline_diff(
                target, port, use_ssl=use_ssl,
                timeout=min(3.0, remaining), fetch=fetch)
            if baseline.get("error"):
                errors.append({"module": None, "stage": "baseline",
                               "error": baseline["error"]})

    # Rate gate: minimum interval between check starts.
    min_interval = 1.0 / rate_limit if rate_limit and rate_limit > 0 else 0.0
    gate_lock = threading.Lock()
    next_start = [0.0]

    def run_one(name):
        if min_interval:
            with gate_lock:
                now = time.monotonic()
                wait_for = max(0.0, next_start[0] - now)
                next_start[0] = max(now, next_start[0]) + min_interval
            if wait_for:
                time.sleep(wait_for)
        return agent_api.run_check(name, target)

    findings = []
    if selected:
        executor = ThreadPoolExecutor(max_workers=max(int(concurrency), 1))
        try:
            futures = {executor.submit(run_one, entry["name"]): entry["name"]
                       for entry in selected}
            remaining = max(deadline - time.monotonic(), 0.0)
            done, not_done = wait(futures, timeout=remaining)
            for future in not_done:
                errors.append({"module": futures[future],
                               "error": "timeout: exceeded overall budget "
                                        "of %ss" % timeout})
            for future in done:
                name = futures[future]
                try:
                    check_result = future.result()
                except Exception as err:
                    errors.append({"module": name,
                                   "error": "%s: %s" % (type(err).__name__, err)})
                    continue
                if not isinstance(check_result, dict):
                    check_result = {"module": name, "vulnerable": None,
                                    "error": "unexpected run_check result"}
                check_result.setdefault("module", name)
                if check_result.get("error"):
                    errors.append({"module": name,
                                   "error": str(check_result["error"])})
                scored = score_finding(check_result, fingerprint, baseline)
                evidence = str(check_result.get("output")
                               or check_result.get("result") or "")[:500]
                findings.append({
                    "module": name,
                    "vulnerable": check_result.get("vulnerable"),
                    "confidence": scored["confidence"],
                    "score": scored["score"],
                    "evidence": evidence,
                    "reasons": scored["reasons"],
                })
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    findings.sort(key=lambda f: (f["vulnerable"] is not True,
                                 -f["score"], f["module"]))
    return {
        "target": target,
        "fingerprint": fingerprint,
        "selected": selected,
        "baseline": baseline,
        "findings": findings,
        "errors": errors,
        "duration_s": round(time.monotonic() - started, 3),
    }
