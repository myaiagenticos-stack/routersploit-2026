"""Persistent target workspace for RouterSploit (2026 layer).

Stores one JSON record per scanned target so later runs (CLI
``targets list/show``, reports, re-scans) can recall fingerprint and
findings without re-probing the device.

Location, in priority order:

1. ``TargetWorkspace(base_dir=...)`` argument
2. ``$ROUTERSPLOIT_WORKSPACE``
3. ``~/.routersploit/workspace``

Safety properties:

* Filenames are derived from a sanitized slug of the target plus a short
  hash of the exact target string — a target like ``../../etc/passwd``
  can never traverse out of the workspace directory, and distinct targets
  that slugify alike (``a/b`` vs ``a_b``) do not collide.
* Writes are atomic (temp file in the same directory + ``os.replace``)
  and created with ``0600`` permissions.
* Secrets are redacted before saving: any dict key (at any depth) whose
  name matches ``pass|cred|token|secret|community`` (case-insensitive,
  plus ``api_key``/``private_key``/``authorization``) is stripped, so
  credentials discovered during a scan are never persisted here.

RouterSploit is Copyright Threat9, BSD-3-Clause. See LICENSE.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

__all__ = ["TargetWorkspace", "WORKSPACE_ENV", "redact_secrets"]

WORKSPACE_ENV = "ROUTERSPLOIT_WORKSPACE"
_DEFAULT_DIR = Path.home() / ".routersploit" / "workspace"

_SECRET_KEY_RE = re.compile(
    r"pass|cred|token|secret|community"
    r"|api[_-]?key|private[_-]?key|authorization",
    re.IGNORECASE,
)
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def redact_secrets(value: Any) -> Any:
    """Return a copy of *value* with secret-looking dict keys stripped.

    Recurses through dicts and lists/tuples. Non-container values are
    returned unchanged. The input is never mutated.
    """
    if isinstance(value, dict):
        return {
            key: redact_secrets(val)
            for key, val in value.items()
            if not _SECRET_KEY_RE.search(str(key))
        }
    if isinstance(value, (list, tuple)):
        return [redact_secrets(item) for item in value]
    return value


class TargetWorkspace:
    """JSON-per-target store for fingerprints and findings."""

    def __init__(self, base_dir: str | os.PathLike | None = None) -> None:
        if base_dir is not None:
            chosen: str | os.PathLike = base_dir
        elif os.environ.get(WORKSPACE_ENV):
            chosen = os.environ[WORKSPACE_ENV]
        else:
            chosen = _DEFAULT_DIR
        self.base_dir = Path(chosen).expanduser()

    # -- filename handling -------------------------------------------------

    def _path_for(self, target: str) -> Path:
        """Deterministic, traversal-proof path for *target*."""
        target_str = str(target)
        slug = _UNSAFE_FILENAME_RE.sub("_", target_str).strip("._-")
        slug = slug.replace("..", "_")[:80].strip("._-") or "target"
        digest = hashlib.sha256(target_str.encode("utf-8")).hexdigest()[:8]
        path = self.base_dir / f"{slug}-{digest}.json"
        # Defense in depth: the resolved file must sit directly in base_dir.
        if path.resolve().parent != self.base_dir.resolve():
            raise ValueError(f"unsafe target name: {target_str!r}")
        return path

    # -- CRUD ---------------------------------------------------------------

    def save_target(
        self,
        target: str,
        fingerprint: dict | None = None,
        findings: list | None = None,
        **extra: Any,
    ) -> dict:
        """Save (or update) a target record; returns the stored dict.

        ``created_at`` is preserved across re-saves; ``updated_at`` is
        refreshed. Secrets are stripped from fingerprint/findings/extra
        before anything touches disk.
        """
        target_str = str(target)
        existing = self.load_target(target_str)
        now = _now_iso()
        record: dict[str, Any] = {
            "target": target_str,
            "fingerprint": redact_secrets(fingerprint or {}),
            "findings": redact_secrets(findings or []),
            "created_at": (existing or {}).get("created_at") or now,
            "updated_at": now,
        }
        for key, value in extra.items():
            if key not in record:
                record[key] = redact_secrets(value)

        self.base_dir.mkdir(parents=True, exist_ok=True)
        destination = self._path_for(target_str)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.base_dir), prefix=".tmp-", suffix=".json"
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(record, handle, indent=2, ensure_ascii=False,
                          default=str)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, destination)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return record

    def load_target(self, target: str) -> dict | None:
        """Return the stored record for *target*, or ``None``."""
        path = self._path_for(str(target))
        try:
            with path.open(encoding="utf-8") as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            return None
        return record if isinstance(record, dict) else None

    def show_target(self, target: str) -> dict | None:
        """Alias of :meth:`load_target` (full record for ``targets show``)."""
        return self.load_target(target)

    def list_targets(self) -> list[dict]:
        """Summaries of all stored targets, sorted by target string.

        Each summary: ``target``, ``vendor``, ``model``, ``firmware``,
        ``findings_count``, ``vulnerable_count``, ``created_at``,
        ``updated_at``, ``path``. Corrupt/unreadable files are skipped.
        """
        if not self.base_dir.is_dir():
            return []
        summaries: list[dict] = []
        for path in sorted(self.base_dir.glob("*.json")):
            if path.name.startswith(".tmp-"):
                continue
            try:
                with path.open(encoding="utf-8") as handle:
                    record = json.load(handle)
            except (OSError, ValueError):
                continue
            if not isinstance(record, dict) or "target" not in record:
                continue
            fingerprint = record.get("fingerprint") or {}
            findings = record.get("findings") or []
            summaries.append({
                "target": record.get("target"),
                "vendor": fingerprint.get("vendor"),
                "model": fingerprint.get("model"),
                "firmware": fingerprint.get("firmware"),
                "findings_count": len(findings),
                "vulnerable_count": sum(
                    1 for f in findings
                    if isinstance(f, dict) and f.get("vulnerable")
                ),
                "created_at": record.get("created_at"),
                "updated_at": record.get("updated_at"),
                "path": str(path),
            })
        summaries.sort(key=lambda item: str(item["target"]))
        return summaries

    def delete_target(self, target: str) -> bool:
        """Delete *target*'s record. ``True`` if a file was removed."""
        try:
            self._path_for(str(target)).unlink()
        except FileNotFoundError:
            return False
        return True
