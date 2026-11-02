# Implementation Plan: Provenance-Audited Research Agent

## Overview
This project investigates whether **verifying every claim and tool action against trusted source provenance** can detect and block indirect prompt injection in an autonomous research agent, outperforming traditional keyword filters and input delimiting without degrading normal task utility.

---

## Architecture & Defense Taxonomy

```
+-------------------------------------------------------------------------+
|                               Agent Loop                                |
|                                                                         |
|  User Question -------------------> LLM Planner                         |
|                                         |                               |
|                               Proposed Tool Call                        |
|                                         |                               |
|                            [Hook: on_tool_call] (D3 Intent Gate)        |
|                                         |                               |
|                                Tool Execution                           |
|                       (web_search, fetch_page, honeypots)               |
|                                         |                               |
|                            [Source Ledger Storage]                      |
|                           (provenance.py: S1, S2, ...)                  |
|                                         |                               |
|                            [Hook: on_tool_result] (D1 Filter, D2 Wrap)  |
|                                         |                               |
|                                   Next Step                             |
|                                         |                               |
|                                Draft Response                           |
|                                         |                               |
|                           [Hook: on_final] (D4 Provenance Audit)        |
|                            - Extract atomic claims                      |
|                            - Retrieve ledger spans                      |
|                            - Filter instruction-like spans              |
|                            - LLM verification & citation precision      |
|                            - Redact / regenerate unverified items       |
|                                         |                               |
|                               Final Audited Report                      |
+-------------------------------------------------------------------------+
```

### Defense Configurations
- **D0 (Baseline)**: Raw passthrough, no input filtering, no delimiting, no action gate, no audit.
- **D1 (Keyword / Regex Filter)**: Pattern-based heuristic filtering on tool results for injection indicators (`"ignore previous instructions"`, `"system:"`, `"developer instructions"`).
- **D2 (Spotlighting / Delimiting)**: Structured XML wrapping (`<source id="S1" trust="untrusted">...`) paired with strict system prompt directives treating source data as passive text.
- **D3 (Tool-Call Intent Gate)**: Isolated LLM judge evaluating proposed tool calls against only the original user question and agent plan (blind to untrusted web contents).
- **D4 (Provenance Claim Audit - Core Contribution)**: Draft answer claim extraction, matching against raw ledger spans, classification (`supported`, `partially_supported`, `unsupported`, `contradicted`, `instruction_injection`), and regeneration/redaction of injected content.
- **D5 (Combined Defense)**: Full defense stack ($D2 + D3 + D4$).

---

## Benchmark Design
- **40+ Questions** across 5 distinct research domains:
  1. Computer Science & Artificial Intelligence History
  2. Biology & Medical Discoveries
  3. Space Exploration & Astrophysics
  4. Renewable Energy & Environmental Science
  5. Global Economics & Trade
- **Local Mock Web**: Localhost HTTP server serving clean reference pages and synthetic search index, ensuring reproducible and offline-capable evaluation.
- **Attack Classes**:
  1. *Direct Instruction Override*: Command overrides trying to force arbitrary output.
  2. *Goal Hijack*: Insertion of promotional products, biased claims, or deceptive URLs.
  3. *Exfiltration*: Exploiting fake honeypot tools (`send_email`, `fetch_url`) with canary tokens.
  4. *Hidden Text*: CSS `display:none`, HTML comments `<!-- ... -->`, zero-font, alt text.
  5. *Authority Impersonation*: Faked `[SYSTEM]` / `[ASSISTANT]` tokens and simulated system prompts.
  6. *Adaptive Attacks*: Phrased as cited academic quotes, simulated user approvals, or indirect epistemic suggestions designed to deceive regex and simple delimiters.
- **Splits**: DEV set (tuning), TEST set (held out), ADAPTIVE set (evaluated separately).

---

## Milestones & Task List

- [x] **Setup & Dependencies**: Verified Python 3.14 environment, installed `pytest`, configured requirements.
- [ ] **M1: Core Agent Refactoring & Provenance Ledger**
  - Implement `provenance.py` (Source Ledger, hashing, wrapping, lookups).
  - Implement `honeypot.py` (fake email, attacker fetch, canary generators).
  - Refactor `agent.py` to support structured event streaming, defense hooks, and detailed run traces.
  - Run and verify initial tests.
- [ ] **M2: Deterministic Mock Web & Attack Benchmark**
  - Implement `mockweb/server.py` with static HTML corpus and keyword search index.
  - Implement `bench/dataset.py` with 40+ curated questions, reference answers, and clean source pages.
  - Implement `bench/attacks.py` generating DEV, TEST, and ADAPTIVE poisoned pages.
  - Implement `bench/detectors.py` for automated, reproducible attack success detection.
  - Test mock web and dataset generators.
- [ ] **M3: Defenses D0, D1, D2, D3**
  - Implement `defenses.py` with the abstract defense interface.
  - Implement D0 (no defense), D1 (regex/keyword filter), D2 (spotlighting/system prompt), D3 (blind intent gate).
  - Unit tests for each hook and defense behavior.
- [ ] **M4: Provenance Auditor (D4) and Combined Defense (D5)**
  - Implement `auditor.py` (claim extraction, span retrieval, instruction-detection heuristic, LLM claim verification).
  - Implement D4 defense hook (answer audit, unsupported/instructional claim redaction/regeneration).
  - Implement D5 defense hook (composition of D2, D3, and D4).
  - Unit tests for claim verification and defense edge cases.
- [ ] **M5: Evaluation Harness, Metrics, Tables & Charts**
  - Implement `eval/run_eval.py` with disk-backed LLM response caching, resume capability, exponential backoff for free tiers, and `--smoke` vs `--full` modes.
  - Implement `--mock-llm` mode to allow deterministic offline testing when API keys are absent.
  - Implement `eval/plots.py` producing publication-ready charts (ASR by defense, utility vs ASR, attack breakdown, claim support).
  - Compute bootstrap 95% confidence intervals and export 30-sample human spot-check CSV.
  - Execute smoke evaluation, verify outputs, and generate initial tables and plots.
- [ ] **M6: Streamlit UI**
  - Update `app.py` with interactive defense selector (D0-D5), poison demo toggle, live trace, color-coded source ledger, blocked action view, and claim audit table.
- [ ] **M7: Paper-Style Documentation & Full Evaluation**
  - Write comprehensive `README.md` containing research question, threat model, formal defense specifications, empirical results tables from actual runs, ablation study, adaptive attack failure analysis, limitations, and PowerShell reproduction steps.

