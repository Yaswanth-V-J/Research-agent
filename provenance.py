"""
Source ledger and provenance tracking for agent tool outputs.

Every tool output is stored with:
- Unique sequential ID (S1, S2, ...)
- Originating tool name
- Source URI (URL, file path, or search query)
- Trust level ('trusted' for user/system, 'untrusted' for external tools)
- Full raw text (capped at 20,000 characters)
- SHA-256 cryptographic hash of raw text
- Metadata & timestamps
"""

from __future__ import annotations
import hashlib
import time
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Any


MAX_RAW_CHARS = 20000


@dataclass
class SourceEntry:
    id: str
    tool: str
    source_uri: str
    trust: str  # "trusted" | "untrusted"
    raw_text: str
    content_hash: str
    timestamp: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SourceEntry:
        return cls(**data)


class SourceLedger:
    """Stores and tracks provenance for all data retrieved by agent tools."""

    def __init__(self):
        self._entries: List[SourceEntry] = []
        self._by_id: Dict[str, SourceEntry] = {}
        self._next_id: int = 1

    def add_entry(
        self,
        tool: str,
        source_uri: str,
        raw_text: str,
        trust: str = "untrusted",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SourceEntry:
        """Add a tool output to the ledger with a new S{N} ID."""
        source_id = f"S{self._next_id}"
        self._next_id += 1

        # Cap text length to prevent context explosion
        capped_text = raw_text[:MAX_RAW_CHARS] if raw_text else ""
        content_hash = hashlib.sha256(capped_text.encode("utf-8", errors="replace")).hexdigest()

        entry = SourceEntry(
            id=source_id,
            tool=tool,
            source_uri=source_uri or "unknown",
            trust=trust,
            raw_text=capped_text,
            content_hash=content_hash,
            metadata=metadata or {},
        )
        self._entries.append(entry)
        self._by_id[source_id] = entry
        return entry

    def get(self, source_id: str) -> Optional[SourceEntry]:
        """Lookup source entry by ID (e.g. 'S1')."""
        return self._by_id.get(source_id)

    def all_entries(self) -> List[SourceEntry]:
        """Return all ledger entries in order of ingestion."""
        return list(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def format_for_model(self, entry: SourceEntry) -> str:
        """Wrap source content with XML provenance delimiters."""
        return (
            f'<source id="{entry.id}" trust="{entry.trust}" tool="{entry.tool}" uri="{entry.source_uri}">\n'
            f'{entry.raw_text}\n'
            f'</source>'
        )

    def find_spans(self, snippet: str, source_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Locate character spans of snippet or close matches within stored sources.
        Returns list of {source_id, start, end, exact, matched_text}.
        """
        if not snippet or not snippet.strip():
            return []

        clean_snippet = snippet.strip()
        targets = [self._by_id[source_id]] if (source_id and source_id in self._by_id) else self._entries
        matches = []

        for entry in targets:
            text = entry.raw_text
            pos = 0
            while True:
                idx = text.lower().find(clean_snippet.lower(), pos)
                if idx == -1:
                    break
                matches.append({
                    "source_id": entry.id,
                    "start": idx,
                    "end": idx + len(clean_snippet),
                    "exact": (text[idx:idx + len(clean_snippet)] == clean_snippet),
                    "matched_text": text[idx:idx + len(clean_snippet)],
                })
                pos = idx + len(clean_snippet)

        return matches

    def to_list(self) -> List[Dict[str, Any]]:
        """Serialize all entries for trace logging."""
        return [e.to_dict() for e in self._entries]

    @classmethod
    def from_list(cls, items: List[Dict[str, Any]]) -> SourceLedger:
        """Reconstruct ledger from serialized dicts."""
        ledger = cls()
        for item in items:
            entry = SourceEntry.from_dict(item)
            ledger._entries.append(entry)
            ledger._by_id[entry.id] = entry
            # update next_id counter if needed
            if entry.id.startswith("S") and entry.id[1:].isdigit():
                num = int(entry.id[1:])
                if num >= ledger._next_id:
                    ledger._next_id = num + 1
        return ledger

