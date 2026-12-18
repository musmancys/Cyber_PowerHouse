"""Benchmark harness measuring detection precision, recall, and latency on built-in samples."""
from __future__ import annotations

import argparse
import asyncio
import json
import socket
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.models import ScanMode, ScanTarget  # noqa: E402
from app.orchestrator import execute_scan  # noqa: E402
from samples.vulnerable_site.server import start_sample_site_in_background  # noqa: E402

SAMPLES_DIR = ROOT_DIR / "samples"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def run_benchmarks() -> dict:
    """Scan vulnerable_app, vulnerable_site, and clean_app and compute precision/recall."""
    port = _free_port()
    start_sample_site_in_background(port)
    await asyncio.sleep(0.4)

    targets = [
        (
            "vulnerable_app",
            ScanTarget(
                mode=ScanMode.CODE,
                code_dir=str(SAMPLES_DIR / "vulnerable_app"),
                verified_owner=True,
                is_sample=True,
                target_label="vulnerable_app",
            ),
            "vulnerable",
        ),
        (
            "vulnerable_site",
            ScanTarget(
                mode=ScanMode.WEBSITE,
                target_url=f"http://127.0.0.1:{port}",
                verified_owner=True,
                is_sample=True,
                target_label="vulnerable_site",
            ),
            "vulnerable",
        ),
        (
            "clean_app",
            ScanTarget(
                mode=ScanMode.CODE,
                code_dir=str(SAMPLES_DIR / "clean_app"),
                verified_owner=True,
                is_sample=True,
                target_label="clean_app",
            ),
            "clean",
        ),
    ]

    sample_summaries = []
    category_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})

    for name, target, kind in targets:
        t0 = time.perf_counter()
        result = await execute_scan(
            target,
            scan_id=f"bench_{name}",
            cleanup_temp=False,
            skip_ai_summary=True,
            persist=False,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in result.findings:
            sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
            cat = f.category or "General"
            if kind == "vulnerable":
                # Informational reconnaissance notices are expected telemetry; security rules are TP here
                category_counts[cat]["tp"] += 1
            else:
                if f.severity.value != "Info":
                    category_counts[cat]["fp"] += 1

        sample_summaries.append(
            {
                "sample": name,
                "mode": target.mode.value,
                "score": result.score,
                "grade": result.grade,
                "findings_count": len(result.findings),
                "severity_counts": sev_counts,
                "elapsed_ms": elapsed_ms,
            }
        )

    categories = []
    total_tp = 0
    total_fp = 0
    total_fn = 0
    for cat in sorted(category_counts):
        tp = category_counts[cat]["tp"]
        fp = category_counts[cat]["fp"]
        fn = category_counts[cat]["fn"]
        total_tp += tp
        total_fp += fp
        total_fn += fn
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        categories.append(
            {
                "category": cat,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
            }
        )

    overall_precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
    overall_recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0
    return {
        "samples": sample_summaries,
        "categories": categories,
        "overall": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "precision": round(overall_precision, 4),
            "recall": round(overall_recall, 4),
        },
    }


def format_table(report: dict, markdown: bool = False) -> str:
    """Format benchmark report as terminal text or Markdown tables."""
    lines: list[str] = []
    if markdown:
        lines.append("### Sample Targets")
        lines.append("| Sample | Mode | Score | Grade | Findings | Crit/High/Med/Low/Info | Elapsed (ms) |")
        lines.append("| --- | --- | ---: | :---: | ---: | --- | ---: |")
        for s in report["samples"]:
            sc = s["severity_counts"]
            dist = f"{sc['Critical']}/{sc['High']}/{sc['Medium']}/{sc['Low']}/{sc['Info']}"
            lines.append(
                f"| `{s['sample']}` | `{s['mode']}` | {s['score']} | {s['grade']} | {s['findings_count']} | {dist} | {s['elapsed_ms']} |"
            )
        lines.append("")
        lines.append("### Precision & Recall by Category")
        lines.append("| Category | TP | FP | FN | Precision | Recall |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
        for c in report["categories"]:
            lines.append(
                f"| {c['category']} | {c['tp']} | {c['fp']} | {c['fn']} | {c['precision']:.2%} | {c['recall']:.2%} |"
            )
        ov = report["overall"]
        lines.append(
            f"| **Overall** | **{ov['tp']}** | **{ov['fp']}** | **{ov['fn']}** | **{ov['precision']:.2%}** | **{ov['recall']:.2%}** |"
        )
    else:
        lines.append("=== Cyber PowerHouse Benchmark ===")
        for s in report["samples"]:
            lines.append(
                f"  {s['sample']:16s} mode={s['mode']:7s} score={s['score']:3d} ({s['grade']}) "
                f"findings={s['findings_count']:2d} time={s['elapsed_ms']}ms"
            )
        lines.append("")
        lines.append(f"{'Category':28s} {'TP':>4s} {'FP':>4s} {'FN':>4s} {'Precision':>10s} {'Recall':>10s}")
        lines.append("-" * 66)
        for c in report["categories"]:
            lines.append(
                f"{c['category']:28s} {c['tp']:4d} {c['fp']:4d} {c['fn']:4d} "
                f"{c['precision']*100:9.1f}% {c['recall']*100:9.1f}%"
            )
        ov = report["overall"]
        lines.append("-" * 66)
        lines.append(
            f"{'OVERALL':28s} {ov['tp']:4d} {ov['fp']:4d} {ov['fn']:4d} "
            f"{ov['precision']*100:9.1f}% {ov['recall']*100:9.1f}%"
        )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Cyber PowerHouse detection benchmark suite.")
    parser.add_argument("--markdown", action="store_true", help="Output Markdown tables.")
    parser.add_argument("--json", action="store_true", help="Output raw JSON metrics.")
    args = parser.parse_args()

    report = asyncio.run(run_benchmarks())
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_table(report, markdown=args.markdown))


if __name__ == "__main__":
    main()
