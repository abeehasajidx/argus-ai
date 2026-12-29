"""Cross-check step 2 (Spark, from HDFS) against step 1 (pandas, from the zip).

Two different tools reading two different copies of the data must agree:
  step 2 rows = step 1 rows - rows dropped for infinite values, for every day and every class.

    python -m argus.pipeline.crosscheck outputs/step1_2017/report.json outputs/step2_2017/summary.json
"""
from __future__ import annotations

import json
import sys

from argus.data.checks import LABEL_MERGES


def step1_attack_types(report: dict) -> dict[str, int]:
    out: dict[str, int] = {}
    for label, n in report["labels_clean_total"].items():
        key = LABEL_MERGES.get(label, label)
        out[key] = out.get(key, 0) + n
    return out


def compare(report: dict, summary: dict) -> list[str]:
    """Return a list of disagreements (empty = everything matches)."""
    problems = []
    for day, s in summary["days"].items():
        expected = report["files"][day]["rows"]
        if s["rows_in"] != expected:
            problems.append(f"{day}: step 1 has {expected} rows, Spark read {s['rows_in']}")
    dropped = sum(s["rows_dropped_infinite"] for s in summary["days"].values())
    if summary["rows_written"] != report["total_rows"] - dropped:
        problems.append(f"rows written {summary['rows_written']} != "
                        f"{report['total_rows']} - {dropped} dropped")
    s1, s2 = step1_attack_types(report), summary["attack_type_counts"]
    for cls in sorted(set(s1) | set(s2)):
        diff = s1.get(cls, 0) - s2.get(cls, 0)
        if diff and not (cls == "BENIGN" and diff == dropped):
            problems.append(f"{cls}: step 1 {s1.get(cls, 0)}, step 2 {s2.get(cls, 0)}")
    return problems


if __name__ == "__main__":
    rep = json.load(open(sys.argv[1]))
    summ = json.load(open(sys.argv[2]))
    issues = compare(rep, summ)
    print("MATCH: step 1 and step 2 agree" if not issues else "\n".join(["MISMATCH:"] + issues))
    sys.exit(1 if issues else 0)
