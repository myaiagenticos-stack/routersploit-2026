"""Agent-facing, check-only API for RouterSploit (2026 upgrade).

Shared logic behind ``routersploit.cli`` and ``routersploit.mcp_server``.

Safety contract
---------------
* Only module discovery, module metadata and ``check()`` are exposed.
  ``run()`` / exploitation is *never* invoked from this layer.
* Module names are validated against ``^[A-Za-z0-9_/-]+$`` and imports are
  restricted to the ``routersploit.modules`` package (no traversal, no
  absolute paths, no dotted imports supplied by the caller).
* Targets must be an IP address or a resolvable hostname.  Private,
  loopback and link-local targets are allowed by default; a public
  (globally routable) target requires ``ROUTERSPLOIT_ALLOW_PUBLIC=1``
  in the environment, otherwise :class:`PolicyError` is raised.
* No shell is used anywhere in this module.
"""

import contextlib
import io
import ipaddress
import os
import re
import socket
import threading

from routersploit.core.exploit.utils import import_exploit, index_modules

__all__ = [
    "PolicyError",
    "list_modules",
    "module_info",
    "run_check",
    "validate_module_name",
    "enforce_target_policy",
]

_MODULE_NAME_RE = re.compile(r"^[A-Za-z0-9_/-]+$")
_CATEGORY_RE = re.compile(r"^[a-z0-9_]+$")
_OPTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)

ALLOW_PUBLIC_ENV = "ROUTERSPLOIT_ALLOW_PUBLIC"
_MAX_OUTPUT_CHARS = 4000
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


class PolicyError(ValueError):
    """Raised when a target is rejected by the agent-layer policy gate."""


# --------------------------------------------------------------------------
# Module discovery / loading
# --------------------------------------------------------------------------

def validate_module_name(name):
    """Validate a caller-supplied module name, returning it unchanged.

    Accepts slash form only, e.g. ``exploits/routers/dlink/some_module``.
    Raises :class:`ValueError` for anything else (traversal, absolute
    paths, dots, empty segments, ...).
    """
    if not isinstance(name, str) or not name:
        raise ValueError("module name must be a non-empty string")
    if ".." in name or name.startswith("/") or name.endswith("/") or "//" in name:
        raise ValueError("invalid module name: %r" % (name,))
    if not _MODULE_NAME_RE.match(name) or any(
        not seg or not seg[0].isalnum() for seg in name.split("/")
    ):
        raise ValueError(
            "invalid module name: %r (allowed: letters, digits, '_', '-' and '/')"
            % (name,)
        )
    if "/" not in name:
        raise ValueError(
            "invalid module name: %r (expected e.g. 'exploits/<vendor>/<module>')"
            % (name,)
        )
    return name


def list_modules(category=None):
    """Return ``[{name, category, path}, ...]`` for all known modules.

    ``name`` and ``path`` are the slash form accepted by
    :func:`module_info` / :func:`run_check`; ``category`` is the first
    path segment (``exploits``, ``creds``, ``scanners``, ...).
    """
    if category is not None:
        if not isinstance(category, str) or not _CATEGORY_RE.match(category):
            raise ValueError("invalid category: %r" % (category,))
    modules = []
    for dotted in index_modules():
        name = dotted.replace(".", "/")
        cat = name.split("/", 1)[0]
        if category is not None and cat != category:
            continue
        modules.append({"name": name, "category": cat, "path": name})
    modules.sort(key=lambda m: m["name"])
    return modules


def _load_module_class(name):
    """Import and return the Exploit/Payload/Encoder class for ``name``.

    The import path is constructed here, under ``routersploit.modules``
    only; the caller never supplies a dotted path.
    """
    validate_module_name(name)
    dotted = "routersploit.modules." + name.replace("/", ".")
    # Defence in depth: the constructed path must stay in the package.
    if not dotted.startswith("routersploit.modules."):
        raise ValueError("invalid module name: %r" % (name,))
    try:
        return import_exploit(dotted)
    except Exception as err:  # RoutersploitException, ImportError, ...
        raise LookupError("unknown or unloadable module: %s (%s)" % (name, err)) from err


def _module_metadata(cls):
    """Extract the ``__info__`` dict (name-mangled per base class)."""
    for klass in cls.__mro__:
        for attr, value in vars(klass).items():
            if attr.endswith("__info__") and isinstance(value, dict):
                return value
    return {}


def _as_str_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    try:
        return [str(item) for item in value]
    except TypeError:
        return [str(value)]


def _options_list(cls):
    attrs = getattr(cls, "exploit_attributes", {}) or {}
    options = []
    for opt_name, spec in attrs.items():
        default, description, advanced = "", "", False
        if isinstance(spec, (list, tuple)):
            if len(spec) > 0:
                default = spec[0]
            if len(spec) > 1:
                description = spec[1]
            if len(spec) > 2:
                advanced = bool(spec[2])
        options.append(
            {
                "name": opt_name,
                "default": "" if default is None else str(default),
                "description": str(description),
                "advanced": advanced,
            }
        )
    return options


def module_info(name):
    """Return metadata for one module.

    ``{name, title, description, authors, references, devices, options}``
    where ``name`` is the slash-form module name and ``options`` is a list
    of ``{name, default, description, advanced}``.
    """
    validate_module_name(name)
    with _captured_output():
        cls = _load_module_class(name)
    info = _module_metadata(cls)
    return {
        "name": name,
        "title": str(info.get("name", "")),
        "description": str(info.get("description", "")),
        "authors": _as_str_list(info.get("authors")),
        "references": _as_str_list(info.get("references")),
        "devices": _as_str_list(info.get("devices")),
        "options": _options_list(cls),
    }


# --------------------------------------------------------------------------
# Target policy gate
# --------------------------------------------------------------------------

def _allow_public():
    return os.environ.get(ALLOW_PUBLIC_ENV, "").strip() == "1"


def _check_ip_policy(ip, target):
    # Note: ::1 reports is_reserved, so exempt loopback/private/link-local.
    if ip.is_unspecified or ip.is_multicast or (
        ip.is_reserved and not (ip.is_loopback or ip.is_private or ip.is_link_local)
    ):
        raise PolicyError("target %r is not a usable host address" % (target,))
    # is_global is False for private / loopback / link-local / CGNAT.
    if ip.is_global and not _allow_public():
        raise PolicyError(
            "public target %r blocked: set %s=1 to allow public targets"
            % (target, ALLOW_PUBLIC_ENV)
        )


def enforce_target_policy(target, port=None):
    """Validate ``target`` against the policy gate.

    Returns the address that should be handed to the module (the IP
    itself, or the first resolved IP for a hostname -- several modules
    use ``OptIP`` which rejects hostnames).  Raises :class:`PolicyError`
    for malformed targets, unresolvable hostnames, and public targets
    without ``ROUTERSPLOIT_ALLOW_PUBLIC=1``.  If a hostname resolves to
    a mix of addresses, *every* resolved address must pass the gate.
    """
    if not isinstance(target, str) or not target.strip():
        raise PolicyError("target must be a non-empty IP address or hostname")
    target = target.strip()
    if any(c in target for c in " \t\r\n/@\\:") and ":" not in target:
        raise PolicyError("invalid target: %r" % (target,))
    if "://" in target or target.lower().startswith("file:"):
        raise PolicyError("invalid target: %r (URLs are not targets)" % (target,))

    # IP literal (v4 or v6)?
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        ip = None
    if ip is not None:
        _check_ip_policy(ip, target)
        return str(ip)

    if ":" in target or not _HOSTNAME_RE.match(target):
        raise PolicyError("invalid target: %r (expected IP address or hostname)" % (target,))

    try:
        infos = socket.getaddrinfo(target, port or 80, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OverflowError) as err:
        raise PolicyError("target %r does not resolve: %s" % (target, err)) from err
    resolved = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in resolved:
            resolved.append(sockaddr[0])
    if not resolved:
        raise PolicyError("target %r does not resolve" % (target,))
    for addr in resolved:
        _check_ip_policy(ipaddress.ip_address(addr), target)
    # Prefer IPv4: many modules' OptIP validation handles it best.
    resolved.sort(key=lambda a: ipaddress.ip_address(a).version)
    return resolved[0]


def _validate_port(port):
    if port is None:
        return None
    if isinstance(port, bool):
        raise ValueError("invalid port: %r" % (port,))
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ValueError("invalid port: %r" % (port,))
    if not 1 <= port <= 65535:
        raise ValueError("invalid port: %r (expected 1-65535)" % (port,))
    return port


# --------------------------------------------------------------------------
# Output capture (module print()s must never corrupt JSON / MCP stdout)
# --------------------------------------------------------------------------

@contextlib.contextmanager
def _captured_output():
    """Capture stdout/stderr plus queued printer output into a buffer.

    Yields a list; after the block, ``list[0]`` holds the captured text
    (ANSI stripped, truncated).  RouterSploit's ``print_*`` helpers queue
    onto ``printer_queue``; when no PrinterThread is consuming it we
    drain it ourselves so a long-lived MCP server does not leak queue
    entries.
    """
    buffer = io.StringIO()
    holder = [""]
    try:
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
            yield holder
    finally:
        text = buffer.getvalue()
        try:
            from routersploit.core.exploit.printer import printer_queue

            printer_alive = any(
                t.__class__.__name__ == "PrinterThread" and t.is_alive()
                for t in threading.enumerate()
            )
            if not printer_alive:
                drained = []
                while True:
                    try:
                        item = printer_queue.get_nowait()
                    except Exception:
                        break
                    try:
                        drained.append(
                            item.sep.join(str(c) for c in item.content) + item.end
                        )
                    except Exception:
                        pass
                    finally:
                        printer_queue.task_done()
                text += "".join(drained)
        except Exception:
            pass
        holder[0] = _ANSI_RE.sub("", text).strip()[:_MAX_OUTPUT_CHARS]


# --------------------------------------------------------------------------
# check() execution -- the only active operation exposed
# --------------------------------------------------------------------------

def _set_option(instance, key, value):
    """Set one option the way the interpreter does, returning undo info."""
    descriptor = None
    for klass in type(instance).__mro__:
        if key in vars(klass):
            descriptor = vars(klass)[key]
            break
    saved = None
    if descriptor is not None and hasattr(descriptor, "value"):
        saved = (descriptor, descriptor.value, getattr(descriptor, "display_value", ""))
    setattr(instance, key, value)
    attrs = getattr(instance, "exploit_attributes", None)
    old_display = None
    if isinstance(attrs, dict) and key in attrs and attrs[key]:
        old_display = attrs[key][0]
        attrs[key][0] = str(value)
    return (key, saved, old_display)


def _restore_option(instance, undo):
    key, saved, old_display = undo
    if saved is not None:
        descriptor, value, display_value = saved
        descriptor.value = value
        descriptor.display_value = display_value
    attrs = getattr(instance, "exploit_attributes", None)
    if isinstance(attrs, dict) and key in attrs and attrs[key] and old_display is not None:
        attrs[key][0] = old_display


def run_check(name, target, port=None, options=None):
    """Run only ``check()`` of module ``name`` against ``target``.

    Returns ``{module, target, port, vulnerable, result, error, output}``
    where ``vulnerable`` is ``True``/``False`` exactly when ``check()``
    returns ``True``/``False`` (the interpreter's convention), and
    ``None`` when it returns anything else or raises.  ``result`` is the
    ``repr`` of the return value; ``error`` is ``None`` or a message.

    Raises :class:`ValueError` for an invalid module name / port /
    option, :class:`LookupError` for an unknown module, and
    :class:`PolicyError` when the target policy gate rejects the target.
    ``run()`` is never called.
    """
    validate_module_name(name)
    port = _validate_port(port)
    options = dict(options or {})

    for key, value in options.items():
        if not isinstance(key, str) or not _OPTION_NAME_RE.match(key):
            raise ValueError("invalid option name: %r" % (key,))
        if key in ("target", "rhost"):
            raise ValueError("option %r must be passed via the target parameter" % (key,))
        if not isinstance(value, (str, int, float, bool)):
            raise ValueError("invalid value for option %r: %r" % (key, value))
        if isinstance(value, str) and value.lower().startswith("file://"):
            raise ValueError("option %r: file:// values are not allowed" % (key,))

    # Policy gate first: never import/run anything for a blocked target.
    effective_target = enforce_target_policy(target, port)

    result = {
        "module": name,
        "target": target.strip() if isinstance(target, str) else target,
        "port": port,
        "vulnerable": None,
        "result": None,
        "error": None,
        "output": "",
    }

    undos = []
    instance = None
    with _captured_output() as captured:
        try:
            cls = _load_module_class(name)
            instance = cls()
            check = getattr(instance, "check", None)
            if not callable(check):
                result["error"] = "module %s does not support check()" % (name,)
            else:
                known = list(getattr(instance, "options", []) or [])
                unknown = [k for k in options if k not in known]
                if unknown:
                    raise ValueError(
                        "unknown option(s) for %s: %s (available: %s)"
                        % (name, ", ".join(sorted(unknown)), ", ".join(known))
                    )
                for key, value in options.items():
                    if isinstance(value, bool):
                        value = "true" if value else "false"
                    undos.append(_set_option(instance, key, value))
                if "target" in known:
                    undos.append(_set_option(instance, "target", effective_target))
                elif "rhost" in known:
                    undos.append(_set_option(instance, "rhost", effective_target))
                else:
                    result["error"] = "module %s has no target option" % (name,)
                if result["error"] is None:
                    if port is not None:
                        if "port" in known:
                            undos.append(_set_option(instance, "port", port))
                        elif "rport" in known:
                            undos.append(_set_option(instance, "rport", port))
                    # Report the module's effective port when not overridden.
                    if result["port"] is None:
                        for opt in ("port", "rport"):
                            if opt in known:
                                try:
                                    result["port"] = int(getattr(instance, opt))
                                except (TypeError, ValueError):
                                    pass
                                break
                    value = check()  # check() only -- never run()
                    result["result"] = repr(value)
                    if value is True:
                        result["vulnerable"] = True
                    elif value is False:
                        result["vulnerable"] = False
                    else:
                        result["vulnerable"] = None
        except (ValueError, LookupError):
            raise
        except NotImplementedError:
            result["error"] = "module %s does not implement check()" % (name,)
        except Exception as err:  # module/network failure: report, don't crash
            result["error"] = "%s: %s" % (type(err).__name__, err)
        finally:
            if instance is not None:
                for undo in reversed(undos):
                    try:
                        _restore_option(instance, undo)
                    except Exception:
                        pass
    result["output"] = captured[0]
    return result
