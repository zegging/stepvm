#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate V1-V4 side-by-side comparison charts (`stepvm` vs `E2B Embed`) from `v1_v4_summary.json`."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Plot stepvm vs E2B Embed V1-V4 benchmark charts")
    parser.add_argument(
        "--input",
        default=str(Path(__file__).resolve().parent / "results" / "v1_v4_summary.json"),
    )
    parser.add_argument(
        "--out-dir",
        default=str(Path(__file__).resolve().parent / "results" / "charts"),
    )
    args = parser.parse_args()

    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    plt.rcParams.update(
        {
            "font.size": 10,
            "axes.titlesize": 11,
            "axes.titleweight": "bold",
            "figure.facecolor": "white",
            "axes.facecolor": "#F8FAFC",
            "axes.edgecolor": "#CBD5E1",
            "axes.grid": True,
            "grid.alpha": 0.4,
        }
    )

    c_e2b = "#EF4444"
    c_step = "#10B981"
    c_alt = "#3B82F6"

    # 1. Overview 2x2 dashboard (`v1_v4_vs_e2b.png`)
    fig, axes = plt.subplots(2, 2, figsize=(13, 8.5), dpi=160)

    # Panel A (V1): Per-step snapshot size & pause latency on 4 GiB / 1.5 GiB resident VM (log scale)
    ax = axes[0, 0]
    v1 = data["V1"]
    e2b_mib = v1["e2b_baseline"]["saved_mib_p50"]
    step_mib_raw = v1["echo_series_saved_mib"]["p50"]
    step_mib = max(0.01, step_mib_raw)
    e2b_ms = v1["e2b_baseline"]["snapshot_ms_p50"]
    step_ms_raw = v1["echo_series_pause_ms"]["p50"]
    step_ms = max(0.01, step_ms_raw)

    x = [0, 1]
    w = 0.34
    b1 = ax.bar([i - w / 2 for i in x], [e2b_mib, e2b_ms], width=w, color=c_e2b, label="E2B Embed (4 GiB / 1.5 GiB)")
    b2 = ax.bar([i + w / 2 for i in x], [step_mib, step_ms], width=w, color=c_step, label="stepvm v0.1")
    ax.set_yscale("log")
    ax.set_xticks(x, ["Saved Payload / Step P50 (MiB)", "Snapshot Pause P50 (ms)"])
    ax.set_title("V1: 4 GiB VM (1.5 GiB Resident) Step Cost (Log Scale)")
    ax.legend(loc="upper left", fontsize=8.5)
    for bar, val in zip(b1, [e2b_mib, e2b_ms]):
        ax.text(bar.get_x() + bar.get_width() / 2, val * 1.18, f"{val:.1f}", ha="center", va="bottom", fontsize=8.5)
    for bar, val in zip(b2, [step_mib_raw, step_ms_raw]):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            max(0.012, val) * 1.25,
            f"{val:.3f}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )
    ax.set_ylim(0.005, max(e2b_ms, e2b_mib) * 18.0)

    # Panel B (V2): Rollback / Checkout latency P50 & P95
    ax = axes[0, 1]
    v2 = data["V2"]
    cats = ["Rollback P50 (ms)", "Rollback P95 (ms)"]
    e2b_vals = [222.16, 682.43]
    step_vals = [v2["checkout_ms"]["p50"], v2["checkout_ms"]["p95"]]
    b1 = ax.bar([i - w / 2 for i in x], e2b_vals, width=w, color=c_e2b, label="E2B Embed (New VM Restore)")
    b2 = ax.bar([i + w / 2 for i in x], step_vals, width=w, color=c_step, label="stepvm (Same-vm_fd Checkout)")
    ax.set_xticks(x, cats)
    ax.set_ylabel("Latency (ms)")
    ax.set_title("V2: Historical State Rollback Latency (20 Random Checkouts)")
    ax.legend(loc="upper left", fontsize=8.5)
    for bar, val in zip(b1, e2b_vals):
        ax.text(bar.get_x() + bar.get_width() / 2, val + 12, f"{val:.1f} ms", ha="center", fontsize=8.5)
    for bar, val in zip(b2, step_vals):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            val + 12,
            f"{val:.2f} ms",
            ha="center",
            fontsize=8.5,
            fontweight="bold",
        )
    ax.set_ylim(0, max(e2b_vals) * 1.22)

    # Panel C (V3): 100-Step Storage Amplification & 90/100 Snapshot Delete Physical Reclamation
    ax = axes[1, 0]
    v3 = data["V3"]
    cats_c = ["100-Step Storage Amp (x)", "Physical NVMe Reclaim (%)"]
    e2b_c = [v3["e2b_baseline"]["storage_amplification_ratio"], v3["e2b_baseline"]["physical_reclaim_pct"]]
    step_c = [v3["storage_amplification_ratio"], v3["dead_slot_physical_reclaim_pct"]]
    b1 = ax.bar([i - w / 2 for i in x], e2b_c, width=w, color=c_e2b, label="E2B Embed")
    b2 = ax.bar([i + w / 2 for i in x], step_c, width=w, color=c_step, label="stepvm (CoW Radix + TRIM)")
    ax.set_xticks(x, cats_c)
    ax.set_title("V3: 100-Step Amplification & 90-Snapshot GC Reclamation")
    ax.legend(loc="upper left", fontsize=8.5)
    ax.text(b1[0].get_x() + b1[0].get_width() / 2, e2b_c[0] + 2.0, f"{e2b_c[0]:.2f}x", ha="center", fontsize=8.5)
    ax.text(b1[1].get_x() + b1[1].get_width() / 2, e2b_c[1] + 2.0, f"{e2b_c[1]:.1f}%", ha="center", fontsize=8.5)
    ax.text(
        b2[0].get_x() + b2[0].get_width() / 2,
        step_c[0] + 2.0,
        f"{step_c[0]:.2f}x",
        ha="center",
        fontsize=8.5,
        fontweight="bold",
    )
    ax.text(
        b2[1].get_x() + b2[1].get_width() / 2,
        step_c[1] + 2.0,
        f"{step_c[1]:.2f}%",
        ha="center",
        fontsize=8.5,
        fontweight="bold",
    )
    ax.set_ylim(0, 118)

    # Panel D (V4): 8-Way Parallel Fork Host Physical Memory Cost (MiB)
    ax = axes[1, 1]
    v4 = data["V4"]
    labels_d = [
        "E2B 8-Way Fork\n(HugePages)",
        "stepvm 8-Way Fork\n(On-Demand + 8x50M CoW)",
        "stepvm 8-Way CoW Delta\n(Post 8x1.5G Full Scan)",
    ]
    vals_d = [
        v4["e2b_baseline"]["fork_8_hugepage_consumed_mib"],
        v4["ondemand_8branch_added_pss_mib"],
        v4["incremental_pss_over_1x_shared_pool_mib"],
    ]
    bars_d = ax.bar([0, 1, 2], vals_d, width=0.52, color=[c_e2b, c_step, c_alt])
    ax.axhline(600.0, color="#F59E0B", linestyle="--", linewidth=1.4, label="V4 Pass Gate (600 MiB)")
    ax.set_xticks([0, 1, 2], labels_d, fontsize=8.5)
    ax.set_ylabel("Host Physical DRAM Delta (MiB)")
    ax.set_title("V4: 8-Way Parallel Fork Host Physical Memory Added")
    ax.legend(loc="upper right", fontsize=8.5)
    for bar, val in zip(bars_d, vals_d):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            val + 65,
            f"{val:.1f} MiB",
            ha="center",
            fontsize=8.5,
            fontweight="bold",
        )
    ax.set_ylim(0, max(vals_d) * 1.18)

    fig.suptitle("stepvm v0.1 vs. E2B Embed — Bare-Metal V1–V4 Benchmark Summary", fontsize=13, fontweight="bold")
    fig.tight_layout()
    dashboard_path = out_dir / "v1_v4_vs_e2b.png"
    fig.savefig(dashboard_path)
    plt.close(fig)
    print(f"[plot] Generated {dashboard_path}")


if __name__ == "__main__":
    main()
