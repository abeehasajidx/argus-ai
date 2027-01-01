"""Evaluation metrics for Argus. Accuracy is never reported on its own.

Reported for every model:
  PR-AUC                       area under the precision-recall curve (threshold-free)
  precision, recall, F1        at the chosen alert threshold
  false alarms per 10,000      normal flows wrongly flagged, per 10,000 normal flows
  per attack type              detected / total, recall; rare types as counts only

Alert threshold criterion (proposed, see docs/step5_models_validation.md):
  the LOWEST threshold that keeps false alarms at or below a budget of
  FA_BUDGET_PER_10K normal flows on the VALIDATION set. This catches as many attacks as
  possible while keeping the number of false alerts a person must look at under control.
"""
from __future__ import annotations

import numpy as np
from sklearn.metrics import average_precision_score, precision_recall_fscore_support

FA_BUDGET_PER_10K = 10   # at most 10 false alarms per 10,000 normal flows (0.1%)
RARE = 30                # fewer flows than this in a split -> report counts, not percentages
SUSPICIOUS = 0.99        # any score above this is checked for leakage before it is reported


def pr_auc(y, score) -> float:
    return float(average_precision_score(y, score))


def threshold_for_budget(benign_scores, budget_per_10k: float = FA_BUDGET_PER_10K) -> float:
    """Threshold t such that flagging `score > t` flags at most budget/10,000 of benign flows."""
    s = np.sort(np.asarray(benign_scores, dtype=float))[::-1]
    allowed = int(np.floor(budget_per_10k * len(s) / 10_000))
    if allowed >= len(s):
        return -np.inf
    return float(s[allowed])          # the (allowed+1)-th highest benign score; ties are not flagged


def false_alarms_per_10k(y, flagged) -> float:
    y, flagged = np.asarray(y), np.asarray(flagged)
    benign = y == 0
    return float(10_000 * flagged[benign].sum() / max(benign.sum(), 1))


def binary_report(y, score, threshold: float) -> dict:
    y, score = np.asarray(y), np.asarray(score)
    flagged = score > threshold
    p, r, f, _ = precision_recall_fscore_support(y, flagged, average="binary", zero_division=0)
    return {"threshold": float(threshold), "precision": float(p), "recall": float(r), "f1": float(f),
            "false_alarms_per_10k": false_alarms_per_10k(y, flagged),
            "false_alarms": int(flagged[y == 0].sum()), "normal_flows": int((y == 0).sum()),
            "missed_attacks": int((~flagged)[y == 1].sum()), "attacks": int((y == 1).sum())}


def per_type_detection(attack_type, flagged) -> dict:
    """For each attack type: how many of its flows were flagged as attacks."""
    attack_type, flagged = np.asarray(attack_type), np.asarray(flagged)
    out = {}
    for t in sorted(set(attack_type) - {"BENIGN"}):
        m = attack_type == t
        n, hit = int(m.sum()), int(flagged[m].sum())
        out[t] = {"flows": n, "detected": hit, "recall": None if n < RARE else hit / n, "rare": n < RARE}
    return out


def multiclass_report(y_true, y_pred) -> dict:
    """Per attack type precision / recall / F1 (stage 2). Rare types: counts, percentages None."""
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    labels = sorted(set(y_true))
    p, r, f, n = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    out = {}
    for i, t in enumerate(labels):
        rare = int(n[i]) < RARE
        correct = int(((y_true == t) & (y_pred == t)).sum())
        out[t] = {"flows": int(n[i]), "correct": correct, "rare": rare,
                  "precision": None if rare else float(p[i]),
                  "recall": None if rare else float(r[i]),
                  "f1": None if rare else float(f[i])}
    common = [t for t in labels if not out[t]["rare"]]
    macro = float(np.mean([out[t]["f1"] for t in common])) if common else None
    return {"per_type": out, "macro_f1_common_types": macro}


def suspicious(report: dict, path: str = "") -> list[str]:
    """Every number above SUSPICIOUS in a (nested) report, except counts and thresholds."""
    skip = {"threshold", "flows", "detected", "correct", "false_alarms", "normal_flows",
            "missed_attacks", "attacks", "false_alarms_per_10k"}
    hits = []
    for k, v in report.items():
        p = f"{path}.{k}" if path else str(k)
        if isinstance(v, dict):
            hits += suspicious(v, p)
        elif isinstance(v, float) and k not in skip and v > SUSPICIOUS:
            hits.append(f"{p} = {v:.4f}")
    return hits


def wilson(hits: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    """95 % Wilson interval for a rate hits / n (None if n == 0).

    Treats flows as independent. Flows of one attack session are not, so the true
    uncertainty is somewhat larger; the interval is a lower bound on it.
    """
    if n == 0:
        return None
    p = hits / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return float(max(0.0, c - h)), float(min(1.0, c + h))


def intervals(report: dict) -> dict:
    """Recall and false alarms per 10k with 95 % intervals, from a detection report."""
    det = report["attacks"] - report["missed_attacks"]
    fa, normal = report.get("false_alarms_in_sample", report.get("false_alarms")), \
        report.get("normal_in_sample", report.get("normal_flows"))
    r, f = wilson(det, report["attacks"]), wilson(fa, normal)
    return {"recall_95": r, "false_alarms_per_10k_95": None if f is None else (f[0] * 1e4, f[1] * 1e4)}
