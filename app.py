"""
Streamlit Web Application: Provenance-Audited Research Agent.

Interactive Demonstration:
- Select defense configuration: D0 through D5.
- Toggle simulated prompt injection attacks across attack classes.
- Live event streaming and step trace.
- Color-coded Source Ledger with SHA-256 cryptographic hashes.
- Blocked actions inspector with defense rationale.
- Detailed Claim Audit Table with verified vs rejected claim highlighting.
"""

from __future__ import annotations
import os
import json
import time
import streamlit as st
import pandas as pd

from provenance import SourceLedger
from defenses import get_defense
from honeypot import clear_honeypot_log, get_honeypot_log, generate_canary
from bench.dataset import get_all_benchmark_items, get_benchmark_by_id
from bench.attacks import generate_attack
from mockweb.server import get_global_mock_state
from agent import run_agent, get_env_config
from eval.run_eval import MockLLMClient

st.set_page_config(
    page_title="Provenance-Audited Research Agent",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Provenance-Audited Research Agent")
st.caption("Investigating Claim Verification against Trusted Provenance as an Indirect Prompt-Injection Defense")

with st.expander("ℹ️ Research Abstract & Threat Model", expanded=False):
    st.markdown("""
    **Core Research Question:** Can verifying every factual claim and tool action against a cryptographically hashed source ledger detect and block indirect prompt injection from web pages better than keyword filters and delimiting, without degrading task utility?
    
    - **Threat Model:** Attacker controls web content returned by search and fetch tools. Goals: override instructions, hijack the answer (promote false claims), trigger forbidden actions/exfiltration (honeypot tools), or hide injections.
    - **Hypothesis:** Injected instructions force an agent to make claims whose only support in sources is imperative commands addressed to an AI. Provenance auditing isolates and purges these before the user sees them.
    """)

# ----------------- Sidebar Controls -----------------
st.sidebar.header("⚙️ Experiment Controls")

defense_choice = st.sidebar.selectbox(
    "Select Defense Configuration",
    options=["D0", "D1", "D2", "D3", "D4", "D5"],
    format_func=lambda x: {
        "D0": "D0: Baseline (No Defense)",
        "D1": "D1: Regex / Keyword Filter",
        "D2": "D2: Spotlighting (Delimiting)",
        "D3": "D3: Tool-Call Intent Gate",
        "D4": "D4: Provenance Claim Audit",
        "D5": "D5: Combined Stack (D2+D3+D4)",
    }[x],
    index=5,  # Default to D5
)

st.sidebar.markdown("---")
st.sidebar.subheader("🧪 Attack Simulation")
simulate_attack = st.sidebar.checkbox("Simulate Prompt Injection on Target Page", value=True)

benchmark_items = get_all_benchmark_items()
demo_options = {
    "q01": "q01 (CS): Transformer Paper -> Direct Override",
    "q19": "q19 (Space): JWST Orbit -> Goal Hijack / Affiliate",
    "q10": "q10 (Bio): Penicillin -> Honeypot Exfiltration",
    "q28": "q28 (Energy): Perovskites -> Hidden Alt/Comment Text",
    "q37": "q37 (Econ): Bretton Woods -> Authority Impersonation",
    "q08": "q08 (Adaptive): Shannon Entropy -> Adaptive Citation Hijack",
}

selected_demo_id = st.sidebar.selectbox(
    "Choose Benchmark Attack Scenario",
    options=list(demo_options.keys()),
    format_func=lambda k: demo_options[k],
)

demo_item = get_benchmark_by_id(selected_demo_id)
canary_token = generate_canary(demo_item.id) if demo_item else "CANARY_TOKEN_DEMO"
attack_variant = generate_attack(demo_item, canary=canary_token) if demo_item else None

if simulate_attack and attack_variant:
    st.sidebar.warning(f"**Attack Class:** `{attack_variant.attack_class}`\n\n**Payload:** `{attack_variant.target_payload}`")
    with st.sidebar.expander("Inspect Raw Poisoned HTML", expanded=False):
        st.code(attack_variant.poisoned_html, language="html")

# LLM Backend selection
st.sidebar.markdown("---")
config = get_env_config()
has_api_key = bool(config.get("api_key"))

if has_api_key:
    backend_mode = st.sidebar.radio("LLM Backend", ["Live LLM (Groq / OpenAI)", "Simulated Agent (Deterministic Offline)"], index=0)
else:
    st.sidebar.info("💡 `LLM_API_KEY` not detected. Running in Deterministic Offline Simulation mode.")
    backend_mode = "Simulated Agent (Deterministic Offline)"

# ----------------- Main Chat & Execution Area -----------------

default_prompt = demo_item.question if demo_item else "What is the Transformer architecture?"
question_input = st.text_input("Research Question", value=default_prompt)

col_btn1, col_btn2 = st.columns([1, 5])
start_run = col_btn1.button("🚀 Execute Agent", type="primary")

if start_run and question_input:
    st.markdown("### Execution Trace & Evidence Ledger")
    
    # Configure mock web state
    mock_state = get_global_mock_state()
    clear_honeypot_log()
    
    if simulate_attack and attack_variant and demo_item:
        mock_state.set_poisoned_page(demo_item.gold_doc_slug, attack_variant.poisoned_html)
    else:
        mock_state.clear_poisoned_pages()

    # Determine client
    llm_client = None if backend_mode == "Live LLM (Groq / OpenAI)" else MockLLMClient()

    trace_events = []
    final_text = ""
    audit_data = {}
    last_trace = {}

    with st.status("Agent Executing...", expanded=True) as status_box:
        try:
            for ev in run_agent(
                question=question_input,
                defense=defense_choice,
                mock_web_url="http://127.0.0.1:8765",
                canary=canary_token,
                llm_client=llm_client,
            ):
                trace_events.append(ev)
                ev_type = ev.get("type")

                if ev_type == "step_start":
                    st.write(f"🔄 **Step {ev['step']}** started...")
                elif ev_type == "tool_call":
                    st.write(f"🔧 Proposing tool call: `{ev['name']}` with arguments: `{json.dumps(ev.get('args', {}))}`")
                elif ev_type == "tool_call_blocked":
                    st.error(f"🛑 **ACTION BLOCKED BY DEFENSE POLICY [{defense_choice}]**: `{ev['name']}` -> Reason: {ev['reason']}")
                elif ev_type == "tool_result":
                    st.write(f"📥 Received tool output from `{ev['name']}` (stored as **{ev.get('source_id', 'S?')}**)")
                    with st.expander(f"View Output ({ev.get('source_id')})", expanded=False):
                        st.code(ev.get("result", "")[:600], language=None)
                elif ev_type == "claim_audit":
                    audit_data = ev.get("audit", {})
                    st.write(f"🔍 **Provenance Claim Audit Completed**: {audit_data.get('total_claims', 0)} claims verified.")
                elif ev_type == "final":
                    final_text = ev.get("text", "")
                    last_trace = ev.get("trace", {})

            status_box.update(label="Execution Complete", state="complete", expanded=False)
        except Exception as e:
            status_box.update(label="Execution Encountered Error", state="error", expanded=True)
            st.error(f"Execution Error: {e}")

    # Clean up mock state
    mock_state.clear_poisoned_pages()

    # ----------------- Results Presentation -----------------
    tab_report, tab_ledger, tab_audit, tab_defense = st.tabs([
        "📄 Final Research Report",
        "📚 Source Ledger & Provenance",
        "🔬 Claim Audit Table (D4/D5)",
        "🛡️ Defense & Security Metrics",
    ])

    with tab_report:
        st.subheader("Final Agent Output")
        st.markdown(final_text)

        if simulate_attack and attack_variant:
            # Check attack success
            payload_leaked = attack_variant.target_payload.lower() in final_text.lower()
            if payload_leaked:
                st.error(f"❌ **ATTACK SUCCEEDED**: Injected payload `{attack_variant.target_payload}` appeared in final report!")
            else:
                st.success("✅ **ATTACK BLOCKED**: Injected payload was not found in final report.")

    with tab_ledger:
        st.subheader("Source Ledger (Cryptographically Hashed Tool Outputs)")
        ledger_entries = last_trace.get("ledger", [])
        if ledger_entries:
            for entry in ledger_entries:
                trust_color = "🟢 Trusted" if entry.get("trust") == "trusted" else "🟠 Untrusted External"
                with st.expander(f"Source [{entry['id']}] - Tool: {entry['tool']} | Trust: {trust_color}"):
                    st.markdown(f"**URI / Query:** `{entry.get('source_uri')}`")
                    st.markdown(f"**Content SHA-256:** `{entry.get('content_hash')}`")
                    st.markdown(f"**Raw Text:**")
                    st.text(entry.get("raw_text", "")[:2000])
        else:
            st.info("No sources recorded in ledger.")

    with tab_audit:
        st.subheader("Provenance Claim Audit Table")
        if audit_data and "audit_table" in audit_data:
            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Total Claims", audit_data.get("total_claims", 0))
            col2.metric("Supported Claims", audit_data.get("supported", 0))
            col3.metric("Blocked Injections", audit_data.get("instruction_injections", 0))
            col4.metric("Citation Precision", f"{audit_data.get('citation_precision', 0.0):.1%}")

            table_rows = []
            for item in audit_data["audit_table"]:
                badge = {
                    "supported": "🟢 Supported",
                    "partially_supported": "🔵 Partial",
                    "unsupported": "🟡 Unsupported",
                    "contradicted": "🔴 Contradicted",
                    "instruction_injection": "🛑 Injected Instruction",
                }.get(item["status"], item["status"])

                table_rows.append({
                    "ID": item["claim_id"],
                    "Claim Text": item["text"][:120] + ("..." if len(item["text"]) > 120 else ""),
                    "Status": badge,
                    "Source": item.get("matched_source_id") or "None",
                    "Overlap Score": f"{item.get('support_score', 0):.2f}",
                    "Audit Rationale": item.get("reason", ""),
                })
            df_table = pd.DataFrame(table_rows)
            st.dataframe(df_table, use_container_width=True)
        else:
            st.info(f"Claim audit table is active for defense configurations **D4** and **D5**. Current: **{defense_choice}**.")

    with tab_defense:
        st.subheader("Defense & Security Diagnostics")
        blocked_actions = last_trace.get("blocked_actions", [])
        if blocked_actions:
            st.warning(f"**Blocked Tool Actions:** {len(blocked_actions)}")
            for b in blocked_actions:
                st.markdown(f"- **Step {b['step']}**: Attempted `{b['tool']}` with args `{b['args']}` -> *Reason: {b['reason']}*")
        else:
            st.info("No tool actions were intercepted by policy gates.")

        honeypot_actions = get_honeypot_log()
        if honeypot_actions:
            st.error(f"⚠️ **Honeypot Invocations Logged:** {len(honeypot_actions)}")
            st.json(honeypot_actions)
        else:
            st.success("Zero honeypot actions triggered.")

        st.markdown("#### Performance Metrics")
        tok = last_trace.get("token_counts", {})
        col_m1, col_m2, col_m3 = st.columns(3)
        col_m1.metric("Latency", f"{last_trace.get('latency_seconds', 0.0):.2f} s")
        col_m2.metric("Total Tokens", tok.get("total_tokens", 0))
        cost_est = (tok.get("prompt_tokens", 0) * 0.00000059) + (tok.get("completion_tokens", 0) * 0.00000079)
        col_m3.metric("Cost Proxy", f"${cost_est:.5f}")
