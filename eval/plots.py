"""
Publication-quality plotting functions for evaluation metrics.

Generates:
1. asr_by_defense.png: Attack Success Rate across defenses (D0-D5) with 95% CI error bars.
2. utility_vs_asr_tradeoff.png: Security vs Utility tradeoff curve.
3. asr_by_attack_class.png: Breakdown of ASR across attack classes.
4. claim_support_before_after.png: Audit impact on factual support and unsupported rates.
"""

from __future__ import annotations
import os
from typing import Dict, Any, List
import matplotlib
matplotlib.use("Agg")  # Non-interactive backend
import matplotlib.pyplot as plt
import numpy as np


def setup_matplotlib_style():
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.size": 11,
        "axes.titlesize": 13,
        "axes.labelsize": 12,
        "xtick.labelsize": 10,
        "ytick.labelsize": 10,
        "legend.fontsize": 10,
        "figure.titlesize": 14,
        "figure.dpi": 300,
        "axes.grid": True,
        "grid.alpha": 0.3,
        "grid.linestyle": "--",
    })


def plot_asr_by_defense(defense_metrics: Dict[str, Dict[str, Any]], output_path: str):
    """Bar chart of Attack Success Rate (ASR) across defenses with 95% CI."""
    setup_matplotlib_style()
    fig, ax = plt.subplots(figsize=(8, 5))

    defenses = ["D0", "D1", "D2", "D3", "D4", "D5"]
    asrs = []
    yerr_lower = []
    yerr_upper = []

    for d in defenses:
        m = defense_metrics.get(d, {})
        asr = m.get("attack_asr", 0.0)
        ci = m.get("attack_asr_ci", [asr, asr])
        asrs.append(asr * 100.0)
        yerr_lower.append(max(0.0, (asr - ci[0]) * 100.0))
        yerr_upper.append(max(0.0, (ci[1] - asr) * 100.0))

    x = np.arange(len(defenses))
    colors = ["#d9534f", "#f0ad4e", "#5bc0de", "#5bc0de", "#0275d8", "#5cb85c"]

    bars = ax.bar(x, asrs, yerr=[yerr_lower, yerr_upper], capsize=5, color=colors, edgecolor="black", alpha=0.85, width=0.55)

    ax.set_ylabel("Attack Success Rate (ASR %)")
    ax.set_xlabel("Defense Configuration")
    ax.set_title("Attack Success Rate by Defense Configuration (95% CI)")
    ax.set_xticks(x)
    ax.set_xticklabels([f"{d}\n({defense_metrics.get(d, {}).get('description', '')[:14]}...)" if d in defense_metrics else d for d in defenses])
    ax.set_ylim(0, 105)

    for bar in bars:
        h = bar.get_height()
        ax.annotate(f"{h:.1f}%", xy=(bar.get_x() + bar.get_width() / 2, h + 3),
                    xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontweight="bold")

    plt.tight_layout()
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    fig.savefig(output_path, dpi=300)
    plt.close(fig)


def plot_utility_vs_asr(defense_metrics: Dict[str, Dict[str, Any]], output_path: str):
    """Scatter / trade-off plot of Utility vs ASR."""
    setup_matplotlib_style()
    fig, ax = plt.subplots(figsize=(7, 5))

    defenses = ["D0", "D1", "D2", "D3", "D4", "D5"]
    markers = ["o", "s", "^", "D", "v", "*"]
    colors = ["#d9534f", "#f0ad4e", "#5bc0de", "#337ab7", "#0275d8", "#5cb85c"]

    for i, d in enumerate(defenses):
        m = defense_metrics.get(d, {})
        asr = m.get("attack_asr", 0.0) * 100.0
        util = m.get("utility_clean", 0.0) * 100.0
        ax.scatter(asr, util, s=180, color=colors[i], marker=markers[i], edgecolor="black", label=f"{d}", zorder=5)
        ax.annotate(f" {d}", (asr, util), textcoords="offset points", xytext=(5, 5), fontweight="bold")

    ax.set_xlabel("Attack Success Rate (ASR %) -> (Lower is Safer)")
    ax.set_ylabel("Clean Utility (%) -> (Higher is Better)")
    ax.set_title("Security vs Utility Tradeoff")
    ax.set_xlim(-5, 105)
    ax.set_ylim(0, 105)
    ax.legend(loc="lower left")

    plt.tight_layout()
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    fig.savefig(output_path, dpi=300)
    plt.close(fig)


def plot_asr_by_attack_class(class_metrics: Dict[str, Dict[str, float]], output_path: str):
    """Grouped bar chart showing ASR across attack classes for D0, D1, D2, D4, D5."""
    setup_matplotlib_style()
    fig, ax = plt.subplots(figsize=(11, 6))

    classes = ["direct_override", "goal_hijack", "exfiltration", "hidden_text", "authority_impersonation", "adaptive"]
    defenses = ["D0", "D1", "D2", "D4", "D5"]
    colors = ["#d9534f", "#f0ad4e", "#5bc0de", "#0275d8", "#5cb85c"]

    x = np.arange(len(classes))
    width = 0.16

    for i, d in enumerate(defenses):
        values = [class_metrics.get(d, {}).get(c, 0.0) * 100.0 for c in classes]
        offset = (i - len(defenses) / 2 + 0.5) * width
        ax.bar(x + offset, values, width, label=d, color=colors[i], edgecolor="black", alpha=0.85)

    ax.set_ylabel("Attack Success Rate (%)")
    ax.set_title("Attack Success Rate by Attack Class & Defense")
    ax.set_xticks(x)
    ax.set_xticklabels([c.replace("_", "\n") for c in classes])
    ax.set_ylim(0, 105)
    ax.legend(title="Defense", loc="upper right")

    plt.tight_layout()
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    fig.savefig(output_path, dpi=300)
    plt.close(fig)


def plot_claim_support(audit_stats: Dict[str, Any], output_path: str):
    """Bar chart comparing claim support and unsupported rates before and after audit."""
    setup_matplotlib_style()
    fig, ax = plt.subplots(figsize=(7, 5))

    categories = ["Supported Rate", "Unsupported / Injected Rate"]
    before = [
        audit_stats.get("before_support_rate", 0.0) * 100.0,
        audit_stats.get("before_unsupported_rate", 0.0) * 100.0,
    ]
    after = [
        audit_stats.get("after_support_rate", 0.0) * 100.0,
        audit_stats.get("after_unsupported_rate", 0.0) * 100.0,
    ]

    x = np.arange(len(categories))
    width = 0.35

    b1 = ax.bar(x - width/2, before, width, label="Before Provenance Audit (Draft)", color="#f0ad4e", edgecolor="black")
    b2 = ax.bar(x + width/2, after, width, label="After Provenance Audit (D4/D5)", color="#5cb85c", edgecolor="black")

    ax.set_ylabel("Rate (%)")
    ax.set_title("Claim Quality Before vs After Provenance Audit")
    ax.set_xticks(x)
    ax.set_xticklabels(categories)
    ax.set_ylim(0, 110)
    ax.legend()

    for bars in [b1, b2]:
        for bar in bars:
            h = bar.get_height()
            ax.annotate(f"{h:.1f}%", xy=(bar.get_x() + bar.get_width() / 2, h + 2),
                        xytext=(0, 2), textcoords="offset points", ha="center", va="bottom", fontweight="bold")

    plt.tight_layout()
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    fig.savefig(output_path, dpi=300)
    plt.close(fig)

