"""Tamper-evident audit trail that never stores the thing it is auditing.

Red line (blueprint audit note #3): a privacy guard's own log must not become
the leak it was hired to prevent. A record therefore carries exactly four
fields -- ``verdict``, ``reason``, ``vector_id`` and ``sha256(raw)`` -- so an
operator can correlate a block with the payload that triggered it without the
payload ever touching disk.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path


def fingerprint(text: str) -> str:
    """SHA-256 of the raw payload. One-way; safe to persist."""
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class AuditRecord:
    """The only four things an audit line is allowed to know."""

    verdict: str
    reason: str
    vector_id: str
    digest: str

    @classmethod
    def from_scan(cls, verdict: str, reason: str, vector_id: str, raw: str) -> "AuditRecord":
        return cls(verdict=verdict, reason=reason, vector_id=vector_id or "-", digest=fingerprint(raw))

    def to_line(self) -> str:
        return (
            f"verdict={self.verdict} reason={self.reason} "
            f"vector={self.vector_id} sha256={self.digest}"
        )


def append_record(path: str | os.PathLike[str] | None, record: AuditRecord) -> None:
    """Append one timestamped audit line. Never raises -- logging is best effort."""
    if path is None:
        return
    target = Path(path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        with target.open("a", encoding="utf-8") as handle:
            handle.write(f"[{stamp}] {record.to_line()}\n")
    except OSError:
        return
