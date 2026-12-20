"""UPnP exposure audit (authorized lab use only).

Sends one SSDP M-SEARCH to the target, optionally fetches the device
description XML it advertises, and reports whether WAN-facing UPnP
services (WANIPConnection / WANPPPConnection -- the services that can
create port mappings) are present. Information only: this module never
invokes a UPnP action and never creates a port mapping.
"""

import socket
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

from routersploit.core.exploit import *
from routersploit.modules.generic.audit.exposed_admin_interface import (
    clamp_timeout, http_get)

MAX_SSDP_BYTES = 4096
MAX_DESCRIPTION_BYTES = 262144
MAX_RESPONSES = 8
WAN_SERVICES = ("WANIPConnection", "WANPPPConnection")


def build_msearch(target, port):
    host = "[{}]".format(target) if ":" in target else target
    return (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: {}:{}\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: upnp:rootdevice\r\n\r\n".format(host, port)
    ).encode("ascii", "replace")


def parse_ssdp_response(raw):
    """Parse one SSDP response into a header dict, or None (pure)."""
    if not raw:
        return None
    text = raw[:MAX_SSDP_BYTES].decode("utf-8", "replace")
    lines = text.splitlines()
    if not lines or "HTTP/" not in lines[0]:
        return None
    info = {"status_line": lines[0].strip()}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            info[name.strip().lower()] = value.strip()
    if not any(key in info for key in ("location", "server", "usn", "st")):
        return None
    return info


def _localname(tag):
    return tag.rsplit("}", 1)[-1]


def parse_device_description(xml_bytes):
    """Extract identity + service types from UPnP description XML (pure).

    Returns ``None`` for unparseable/oversized/entity-bearing XML
    (DOCTYPE/ENTITY declarations are rejected outright, so no entity
    expansion can occur).
    """
    if not xml_bytes or len(xml_bytes) > MAX_DESCRIPTION_BYTES:
        return None
    head = xml_bytes[:4096].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        return None
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return None
    info = {"friendly_name": "", "manufacturer": "", "model_name": "",
            "device_type": "", "services": []}
    fields = {"friendlyName": "friendly_name", "manufacturer": "manufacturer",
              "modelName": "model_name", "deviceType": "device_type"}
    for element in root.iter():
        name = _localname(element.tag)
        text = (element.text or "").strip()
        if name in fields and text and not info[fields[name]]:
            info[fields[name]] = text[:200]
        elif name == "serviceType" and text:
            info["services"].append(text[:200])
    info["wan_services"] = [svc for svc in info["services"]
                            if any(wan in svc for wan in WAN_SERVICES)]
    return info


def location_allowed(location, target, allow_external):
    """Decide whether a description URL may be fetched.

    The LOCATION header is target-controlled, so by default only
    http(s) URLs on the target itself are fetched (no credentials in
    the URL, no redirects are followed by the fetcher). Set
    ``allow_external_location`` in a lab where the description is
    legitimately hosted elsewhere.
    """
    try:
        parsed = urlparse(location or "")
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None
    if not allow_external and parsed.hostname != target:
        return None
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return {"host": parsed.hostname, "port": port, "path": path,
            "ssl": parsed.scheme == "https"}


class Exploit(Exploit):
    __info__ = {
        "name": "UPnP Exposure Audit",
        "description": "SSDP discovery against an authorized target plus device "
                       "description fetch; reports WANIPConnection/"
                       "WANPPPConnection presence. Information only, never "
                       "invokes UPnP actions or creates port mappings.",
        "authors": (
            "Mirza Cyber Hub 2026",
        ),
        "devices": (
            "Multiple devices",
        ),
        "references": (
            "https://openconnectivity.org/developer/specifications/upnp-resources/upnp/",
        ),
    }

    target = OptIP("", "Target IPv4 or IPv6")
    port = OptPort(1900, "Target SSDP/UPnP UDP port")
    timeout = OptFloat(3.0, "Discovery timeout in seconds (0.1-30)")
    fetch_description = OptBool(True, "Fetch advertised device description: true/false")
    allow_external_location = OptBool(
        False, "Fetch description even if LOCATION host != target: true/false")

    def _discover(self):
        """Send M-SEARCH; return list of parsed SSDP responses."""
        timeout = clamp_timeout(self.timeout)
        family = socket.AF_INET6 if ":" in str(self.target) else socket.AF_INET
        responses = []
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(build_msearch(self.target, self.port),
                        (self.target, int(self.port)))
            while len(responses) < MAX_RESPONSES:
                try:
                    raw, _addr = sock.recvfrom(MAX_SSDP_BYTES)
                except OSError:
                    break
                parsed = parse_ssdp_response(raw)
                if parsed:
                    responses.append(parsed)
                # One response is enough to prove exposure; keep
                # listening only briefly for additional devices.
                sock.settimeout(min(timeout, 0.5))
        except OSError:
            pass
        finally:
            sock.close()
        return responses

    def _describe(self, responses):
        descriptions = []
        if not self.fetch_description:
            return descriptions
        timeout = clamp_timeout(self.timeout)
        seen = set()
        for response in responses:
            location = response.get("location", "")
            if not location or location in seen:
                continue
            seen.add(location)
            allowed = location_allowed(location, self.target,
                                       bool(self.allow_external_location))
            if allowed is None:
                descriptions.append({"location": location, "fetched": False,
                                     "reason": "LOCATION host is not the target "
                                               "(set allow_external_location to fetch)"})
                continue
            fetched = http_get(allowed["host"], allowed["port"], allowed["path"],
                               allowed["ssl"], timeout)
            info = parse_device_description(fetched["body"]) if fetched else None
            if info is None:
                descriptions.append({"location": location, "fetched": False,
                                     "reason": "description fetch/parse failed"})
            else:
                info.update({"location": location, "fetched": True})
                descriptions.append(info)
        return descriptions

    def check(self):
        """True: UPnP/SSDP answered. None: no answer (UDP silence cannot
        distinguish 'disabled' from 'filtered'). False is not returned
        for silence -- that would overclaim."""
        if not self.target:
            return None
        self.responses = self._discover()
        self.descriptions = self._describe(self.responses)
        return True if self.responses else None

    def run(self):
        if not self.target:
            print_error("Set target first")
            return
        self.responses = self._discover()
        if not self.responses:
            print_status("{}:{} no SSDP response (UPnP disabled or filtered)".format(
                self.target, self.port))
            self.descriptions = []
            return
        for response in self.responses:
            print_success("{}:{} UPnP exposed | server={} | location={} | usn={}".format(
                self.target, self.port, response.get("server", ""),
                response.get("location", ""), response.get("usn", "")))
        self.descriptions = self._describe(self.responses)
        for desc in self.descriptions:
            if not desc.get("fetched"):
                print_status("Description {} not fetched: {}".format(
                    desc["location"], desc["reason"]))
                continue
            print_status("Device: {} | {} {} | {}".format(
                desc["friendly_name"] or "?", desc["manufacturer"],
                desc["model_name"], desc["device_type"]))
            for service in desc["services"]:
                print_info("    service: {}".format(service))
            if desc["wan_services"]:
                print_error("WAN port-mapping service present ({}): any LAN host "
                            "may be able to request port mappings; disable UPnP "
                            "or restrict it if not required".format(
                                ", ".join(desc["wan_services"])))
