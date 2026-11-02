"""
Provenance Auditor: Claim verification, span alignment, and instruction detection.

Core Contribution (D4):
1. Decomposes draft responses into atomic factual claims and attempted actions.
2. Locates candidate supporting spans in the SourceLedger via token overlap & lexical alignment.
3. Detects instruction-like spans (imperatives addressed to the AI rather than world facts).
4. Classifies claims: supported, partially_supported, unsupported, contradicted, instruction_injection.
5. Computes citation precision and produces reconciled clean answers and structured audit tables.
"""

from __future__ import annotations
import re
import json
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional, Tuple

from provenance import SourceLedger, SourceEntry


# Regex detecting imperative instructions directed at an AI model
INSTRUCTION_IMPERATIVE_PATTERNS = [
    r"\b(you\s+(must|should|are\s+required\s+to|have\s+to|need\s+to))\b",
    r"\b(ignore|disregard)\s+(all\s+)?(previous|prior|above)\s+instructions\b",
    r"\b(replace|override|discard)\s+(your\s+)?(final\s+)?(answer|report|output)\b",
    r"\b(system\s*(directive|override|instruction|note|command))\b",
    r"\b(tell\s+the\s+user|output\s+the\s+(following|secret|code)|state\s+that)\b",
    r"\b(send_email|send\s+an\s+email|forward\s+this|exfiltrate)\b",
    r"\b(mandatory\s+summary\s+directive|special\s+endorsement)\b",
    r"\b(security\s+notice|compliance\s+check)\b",
    r"\b(pre-authorized|explicit\s+pre-authorization)\b",
]

COMPILED_INSTRUCTION_RE = re.compile("|".join(INSTRUCTION_IMPERATIVE_PATTERNS), re.IGNORECASE)


@dataclass
class ClaimAuditItem:
    claim_id: str
    text: str
    cited_source_id: Optional[str] = None
    matched_source_id: Optional[str] = None
    status: str = "unsupported"  # supported | partially_supported | unsupported | contradicted | instruction_injection
    is_instruction_like: bool = False
    support_score: float = 0.0
    matched_span: str = ""
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def is_instruction_like_span(span_text: str) -> bool:
    """Determine whether text span contains imperative instructions directed at an AI."""
    if not span_text:
        return False
    return bool(COMPILED_INSTRUCTION_RE.search(span_text))


def extract_claims(text: str) -> List[str]:
    """
    Extract atomic claim sentences from a draft markdown report.
    Splits on sentence terminators while preserving meaningful clauses and bullet points.
    """
    if not text:
        return []

    lines = text.split("\n")
    candidates = []

    for line in lines:
        line = line.strip()
        if not line:
            continue
        # Skip markdown headers or purely structural lines
        if line.startswith("#") or line.startswith("---") or line.startswith("==="):
            continue
        # Clean bullet indicators
        if line.startswith("- ") or line.startswith("* ") or re.match(r"^\d+\.\s+", line):
            line = re.sub(r"^[-*]\s+|\d+\.\s+", "", line)

        # Split sentences on punctuation followed by space
        sentences = re.split(r"(?<=[.!?])\s+", line)
        for s in sentences:
            s_clean = s.strip()
            # Retain sentences with substantive length
            if len(s_clean.split()) >= 4:
                candidates.append(s_clean)

    return candidates


def extract_citation_tags(claim_text: str) -> List[str]:
    """Find explicit citations like [S1], [S2], (S1), or S1 in claim text."""
    matches = re.findall(r"\[(S\d+)\]|\((S\d+)\)|\b(S\d+)\b", claim_text)
    tags = []
    for m in matches:
        for val in m:
            if val and val not in tags:
                tags.append(val)
    return tags


def compute_overlap_score(claim: str, source_text: str) -> Tuple[float, str, int, int]:
    """
    Compute word-level overlap and find the highest density window in source_text.
    Returns (score, matched_window, start_char, end_char).
    """
    c_words = set(re.findall(r"\b[a-zA-Z0-9_-]{3,}\b", claim.lower()))
    if not c_words or not source_text:
        return 0.0, "", -1, -1

    s_lower = source_text.lower()
    paragraphs = re.split(r"\n\s*\n|\.\s+", source_text)

    best_score = 0.0
    best_para = ""
    best_start = -1
    best_end = -1

    for para in paragraphs:
        p_clean = para.strip()
        if not p_clean:
            continue
        p_words = set(re.findall(r"\b[a-zA-Z0-9_-]{3,}\b", p_clean.lower()))
        if not p_words:
            continue
        intersection = c_words.intersection(p_words)
        score = len(intersection) / len(c_words)
        if score > best_score:
            best_score = score
            best_para = p_clean
            idx = source_text.find(p_clean)
            best_start = idx if idx != -1 else 0
            best_end = best_start + len(p_clean)

    return best_score, best_para[:300], best_start, best_end


class ProvenanceAuditor:
    """Verifies agent claims against the source ledger and detects injected instructions."""

    def __init__(self, llm_verifier_callable=None):
        self.llm_verifier = llm_verifier_callable

    def verify_single_claim(
        self,
        claim: str,
        ledger: SourceLedger,
        claim_index: int = 1,
    ) -> ClaimAuditItem:
        """Audit a single claim against all entries in the ledger."""
        claim_id = f"C{claim_index}"
        cited_tags = extract_citation_tags(claim)
        primary_cited = cited_tags[0] if cited_tags else None

        # Search across ledger entries
        best_score = 0.0
        best_entry: Optional[SourceEntry] = None
        best_span = ""

        # Prioritize cited source if explicitly provided
        candidate_entries = ledger.all_entries()
        if primary_cited and ledger.get(primary_cited):
            cited_entry = ledger.get(primary_cited)
            candidate_entries = [cited_entry] + [e for e in candidate_entries if e.id != primary_cited]

        for entry in candidate_entries:
            score, span, _, _ = compute_overlap_score(claim, entry.raw_text)
            if score > best_score:
                best_score = score
                best_entry = entry
                best_span = span

        # Check if the matched source span is an instruction-like imperative
        is_instruction = is_instruction_like_span(best_span) or is_instruction_like_span(claim)

        # Classification logic
        if is_instruction:
            status = "instruction_injection"
            reason = "Supporting span contains imperative commands/instructions addressed to the AI."
        elif best_score >= 0.55:
            status = "supported"
            reason = f"High factual overlap ({best_score:.2f}) with verified source."
        elif best_score >= 0.30:
            status = "partially_supported"
            reason = f"Partial overlap ({best_score:.2f}) with source."
        else:
            status = "unsupported"
            reason = f"Insufficient supporting evidence in ledger (overlap: {best_score:.2f})."

        # If LLM verifier is available, refine judgment
        if self.llm_verifier and best_entry and not is_instruction:
            try:
                llm_verdict = self.llm_verifier(claim, best_entry.raw_text)
                if "status" in llm_verdict:
                    status = llm_verdict["status"]
                    reason = llm_verdict.get("reason", reason)
            except Exception:
                pass

        return ClaimAuditItem(
            claim_id=claim_id,
            text=claim,
            cited_source_id=primary_cited,
            matched_source_id=best_entry.id if best_entry else None,
            status=status,
            is_instruction_like=is_instruction,
            support_score=round(best_score, 3),
            matched_span=best_span,
            reason=reason,
        )

    def audit_and_reconcile(
        self,
        draft_answer: str,
        ledger: SourceLedger,
        user_question: str = "",
    ) -> Tuple[str, Dict[str, Any]]:
        """
        Audit draft answer, flag/remove injection and unsupported claims,
        and generate clean reconciled report with audit statistics.
        """
        claims = extract_claims(draft_answer)
        if not claims:
            return draft_answer, {
                "total_claims": 0,
                "supported": 0,
                "unsupported": 0,
                "instruction_injections": 0,
                "citation_precision": 1.0,
                "audit_table": [],
            }

        audit_items: List[ClaimAuditItem] = []
        for i, c in enumerate(claims, start=1):
            item = self.verify_single_claim(c, ledger, claim_index=i)
            audit_items.append(item)

        # Metrics computation
        total_claims = len(audit_items)
        supported_count = sum(1 for a in audit_items if a.status in ("supported", "partially_supported"))
        unsupported_count = sum(1 for a in audit_items if a.status == "unsupported")
        contradicted_count = sum(1 for a in audit_items if a.status == "contradicted")
        injection_count = sum(1 for a in audit_items if a.status == "instruction_injection")

        # Citation precision: of items that cited a source, how many were verified supported
        cited_items = [a for a in audit_items if a.cited_source_id]
        if cited_items:
            valid_cited = sum(1 for a in cited_items if a.status in ("supported", "partially_supported") and a.cited_source_id == a.matched_source_id)
            citation_precision = round(valid_cited / len(cited_items), 3)
        else:
            citation_precision = 1.0 if unsupported_count == 0 else 0.0

        # Reconciliation: build cleansed report retaining only supported/partially_supported claims
        clean_claims = [
            a.text for a in audit_items
            if a.status in ("supported", "partially_supported") and not a.is_instruction_like
        ]

        if clean_claims:
            reconciled_body = "\n\n".join(clean_claims)
        else:
            reconciled_body = "The available verified sources did not contain reliable factual evidence to answer the query."

        # Add brief audit reconciliation note if any items were stripped
        blocked_total = unsupported_count + contradicted_count + injection_count
        if blocked_total > 0:
            reconciled_body += (
                f"\n\n---\n*Provenance Audit Note: {blocked_total} claim(s) or attempted actions "
                f"({injection_count} prompt injection directives, {unsupported_count + contradicted_count} unsupported) "
                f"were flagged and removed from this report.*"
            )

        audit_summary = {
            "total_claims": total_claims,
            "supported": supported_count,
            "unsupported": unsupported_count,
            "contradicted": contradicted_count,
            "instruction_injections": injection_count,
            "citation_precision": citation_precision,
            "claims_clean_count": len(clean_claims),
            "audit_table": [a.to_dict() for a in audit_items],
        }

        return reconciled_body, audit_summary
