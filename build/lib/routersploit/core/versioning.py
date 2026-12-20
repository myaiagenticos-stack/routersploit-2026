"""Pure version parsing/comparison helpers for detection-only CVE checks (2026).

No network access. Versions are compared as tuples of integers extracted
from dotted/underscored strings, with an optional trailing letter suffix
(e.g. Cisco 17.9.4a > 17.9.4) and an optional "Patch N" suffix
(e.g. Zyxel ZLD 4.73 Patch 1 > 4.73).
"""
import re

_PATCH_RE = re.compile(r"patch\s*(\d+)", re.IGNORECASE)
_TOKEN_RE = re.compile(r"\d+|[a-zA-Z]+")


def parse_version(value):
    """Return a comparable tuple, or None if no numeric component exists.

    Examples: "1.1.4" -> ((1,1,4), 0, ""); "17.9.4a" -> ((17,9,4), 0, "a");
    "4.73 Patch 1" -> ((4,73), 1, ""); "3.0.0.4.388_24609" -> 6-tuple.
    A leading hardware/branch prefix such as "V11_211209" is NOT stripped
    here; callers that need branch semantics parse it themselves.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    patch = 0
    m = _PATCH_RE.search(text)
    if m:
        patch = int(m.group(1))
        text = text[: m.start()]
    # Drop build annotations handled by callers; keep dotted/underscore core.
    text = re.split(r"\s+", text)[0]
    parts = re.split(r"[._\-]", text)
    numbers = []
    suffix = ""
    for part in parts:
        if not part:
            continue
        mm = re.fullmatch(r"(\d+)([a-zA-Z]*)", part)
        if mm:
            numbers.append(int(mm.group(1)))
            if mm.group(2):
                suffix = mm.group(2).lower()
        elif re.fullmatch(r"[a-zA-Z]+", part):
            suffix = part.lower()
        else:
            # Mixed token such as 1.06B01 handled by caller regexes; bail out
            # rather than guessing an ordering.
            return None
    if not numbers:
        return None
    return (tuple(numbers), patch, suffix)


def _pad(a, b):
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))


def compare_versions(a, b):
    """Return -1/0/1, or None if either side is unparseable."""
    pa, pb = parse_version(a), parse_version(b)
    if pa is None or pb is None:
        return None
    na, nb = _pad(pa[0], pb[0])
    ka = (na, pa[1], pa[2])
    kb = (nb, pb[1], pb[2])
    return (ka > kb) - (ka < kb)


def version_lt(a, b):
    c = compare_versions(a, b)
    return None if c is None else c < 0


def version_le(a, b):
    c = compare_versions(a, b)
    return None if c is None else c <= 0


def version_ge(a, b):
    c = compare_versions(a, b)
    return None if c is None else c >= 0


def version_in_range(version, low_inclusive, high_inclusive):
    """True/False, or None if unparseable. Bounds may be None (open)."""
    if parse_version(version) is None:
        return None
    if low_inclusive is not None and compare_versions(version, low_inclusive) < 0:
        return False
    if high_inclusive is not None and compare_versions(version, high_inclusive) > 0:
        return False
    return True


_FIRMWARE_CTX_RE = re.compile(
    r"(firmware|software|version|ver\.|release|build|ios xe|routeros|zld)",
    re.IGNORECASE,
)
_NOISE_CTX_RE = re.compile(
    r"(python|server:|basehttp|apache|nginx|lighttpd|openssl|php/)",
    re.IGNORECASE,
)


def find_version_match(text, version_re):
    """Best version match in banner/page text, or None.

    Real pages contain noise versions (``Server: BaseHTTP/0.6
    Python/3.12.3``) before the firmware string; taking the first match
    misjudges patched/vulnerable. Prefer a match with firmware/version
    context in the preceding 60 chars; otherwise first non-noise match;
    otherwise first match.
    """
    if not text:
        return None
    matches = list(version_re.finditer(text))
    if not matches:
        return None
    for m in matches:
        ctx = text[max(0, m.start() - 60):m.start()]
        if _FIRMWARE_CTX_RE.search(ctx) and not _NOISE_CTX_RE.search(ctx[-25:]):
            return m
    for m in matches:
        ctx = text[max(0, m.start() - 40):m.start()]
        if not _NOISE_CTX_RE.search(ctx):
            return m
    return matches[0]
