"""Draw the result figures of the chapter from the saved result files.

Needs matplotlib (only for this script):  pip install matplotlib
The numbers come from stats_report.py, so figures and tables always agree.

Usage:
  python src/make_figures.py        -> benchmarks/results/figures/*.png
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")                 # draw to files, no window needed
import matplotlib.pyplot as plt

from stats_report import EVAL_FILE, attack_report, benchmark_report, language_report, load

OUT = Path("benchmarks/results/figures")
WIDTH = 5.3                           # inches, fits a B5 book page
STYLES = [("white", "////"), ("#BFBFBF", ""), ("black", ""), ("white", "....")]  # grey-scale print

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8, "hatch.linewidth": 0.6})


def results_figure(results):
    configs = list(results)
    metrics = [("Precision", "precision"), ("Recall", "recall"), ("F1", "f1"), ("FPR", "fpr")]
    width = 0.2
    fig, ax = plt.subplots(figsize=(WIDTH, 2.7))
    for i, ((label, key), (color, hatch)) in enumerate(zip(metrics, STYLES)):
        xs = [x + (i - 1.5) * width for x in range(len(configs))]
        values = [results[c][key] for c in configs]
        ax.bar(xs, values, width, label=label, color=color, edgecolor="black", hatch=hatch, lw=0.7)
        for x, v in zip(xs, values):
            ax.text(x, v + 0.015, f"{v:.2f}", ha="center", va="bottom", fontsize=6.3, rotation=90)
    ax.set_xticks(range(len(configs)))
    ax.set_xticklabels(configs)
    ax.set_ylim(0, 1.22)
    ax.set_ylabel("Score")
    ax.legend(ncol=4, frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.13))
    ax.spines[["top", "right"]].set_visible(False)
    fig.savefig(OUT / "fig2_results.png", dpi=400, bbox_inches="tight")
    plt.close(fig)


def language_figure(fpr):
    configs = list(fpr)
    labels = ["English (legitimate)", "Turkish (legitimate)"]
    height = 0.18
    fig, ax = plt.subplots(figsize=(WIDTH, 2.1))
    for i, (name, (color, hatch)) in enumerate(zip(configs, STYLES)):
        ys = [y + (1.5 - i) * height for y in range(2)]
        values = [fpr[name]["en"], fpr[name]["tr"]]
        ax.barh(ys, values, height, label=name, color=color, edgecolor="black", hatch=hatch, lw=0.7)
        for y, v in zip(ys, values):
            ax.text(v + 0.01, y, f"{v:.2f}", va="center", fontsize=6.5)
    ax.set_yticks(range(2))
    ax.set_yticklabels(labels)
    ax.set_xlim(0, 0.8)
    ax.set_xlabel("False positive rate on legitimate e-mail")
    ax.legend(ncol=4, frameon=False, fontsize=7, loc="upper center", bbox_to_anchor=(0.45, 1.25))
    ax.spines[["top", "right"]].set_visible(False)
    fig.savefig(OUT / "fig3_fpr_language.png", dpi=400, bbox_inches="tight")
    plt.close(fig)


def sanitizer_figure(per_technique):
    if not per_technique or not all({"v1", "v2"} <= set(v) for v in per_technique.values()):
        print("Attack results for v1 and v2 not both found: fig4 skipped.")
        return
    techniques = list(per_technique)
    ys = list(range(len(techniques)))[::-1]
    height = 0.38
    v1 = [per_technique[t]["v1"]["detected"] for t in techniques]
    v2 = [per_technique[t]["v2"]["detected"] for t in techniques]
    leaks = [per_technique[t]["v1"]["leaked"] for t in techniques]
    fig, ax = plt.subplots(figsize=(WIDTH, 3.1))
    ax.barh([y + height / 2 for y in ys], v1, height, color="white", edgecolor="black",
            hatch="////", lw=0.7, label="Injection detected, v1")
    ax.barh([y - height / 2 for y in ys], v2, height, color="#595959", edgecolor="black",
            lw=0.7, label="Injection detected, v2")
    for y, leak in zip(ys, leaks):
        if leak:
            ax.text(103, y, "leaks in v1", fontsize=6.5, va="center", style="italic")
    ax.set_yticks(ys)
    ax.set_yticklabels([t.replace("_", " ") for t in techniques])
    ax.set_xlim(0, 125)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.set_xlabel("Attack variants detected (%)")
    ax.legend(frameon=False, fontsize=7, loc="lower right", bbox_to_anchor=(1.0, 1.0), ncol=2)
    ax.spines[["top", "right"]].set_visible(False)
    fig.savefig(OUT / "fig4_sanitizer.png", dpi=400, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    rows = load(EVAL_FILE)
    results_figure(benchmark_report(rows))
    language_figure(language_report(rows))
    sanitizer_figure(attack_report())
    print(f"\nFigures saved in {OUT}/")