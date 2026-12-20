"""Read-only device fingerprinting (RouterSploit 2026).

Public API:
    fingerprint_target(target, ...) -> dict   (policy-gated, never
                                               raises on unreachable)
    parse_ssdp_response(data: bytes) -> dict  (pure)
    match_signatures(observations: dict) -> dict  (pure)

See ``engine`` module docstring for the result shape, confidence
scoring and favicon-hash notes.  Vendor patterns live in the
extensible ``signatures.json`` data file in this package.
"""

from routersploit.core.fingerprint.engine import (
    fingerprint_target,
    match_signatures,
    parse_ssdp_response,
)

__all__ = ["fingerprint_target", "parse_ssdp_response", "match_signatures"]
