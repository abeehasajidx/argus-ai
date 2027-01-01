import pytest
import numpy as np
import pandas as pd

from argus.ml import metrics as M
from argus.ml.rule import SingleColumnRule


def test_threshold_respects_false_alarm_budget():
    rng = np.random.default_rng(0)
    benign = rng.random(100_000)
    t = M.threshold_for_budget(benign, budget_per_10k=10)
    assert (benign > t).sum() <= 100          # at most 10 per 10,000
    assert (benign > t).sum() >= 99           # and not much stricter than needed


def test_threshold_with_ties_never_exceeds_budget():
    benign = np.array([0.9] * 50 + [0.1] * 9950)      # 50 identical high scores
    t = M.threshold_for_budget(benign, budget_per_10k=10)
    assert (benign > t).sum() <= 10


def test_binary_report_counts():
    y = np.array([0, 0, 0, 0, 1, 1])
    s = np.array([0.1, 0.2, 0.3, 0.9, 0.8, 0.95])
    r = M.binary_report(y, s, threshold=0.5)
    assert r["false_alarms"] == 1 and r["missed_attacks"] == 0
    assert r["false_alarms_per_10k"] == 2500.0
    assert r["precision"] == 2 / 3 and r["recall"] == 1.0


def test_rare_types_get_counts_not_percentages():
    types = np.array(["Heartbleed"] * 2 + ["DDoS"] * 40 + ["BENIGN"] * 5)
    flagged = np.array([True, False] + [True] * 30 + [False] * 10 + [False] * 5)
    r = M.per_type_detection(types, flagged)
    assert r["Heartbleed"] == {"flows": 2, "detected": 1, "recall": None, "rare": True}
    assert r["DDoS"]["recall"] == 0.75 and "BENIGN" not in r


def test_suspicious_scores_are_found():
    rep = {"xgb": {"pr_auc": 0.995, "at_budget": {"recall": 0.97, "flows": 5000}}}
    assert M.suspicious(rep) == ["xgb.pr_auc = 0.9950"]


def test_rule_picks_the_separating_column_and_direction():
    X = pd.DataFrame({"noise": [5, 1, 4, 2, 3, 6], "low_is_attack": [9, 8, 7, 1, 2, 0]})
    y = np.array([0, 0, 0, 1, 1, 1])
    r = SingleColumnRule().fit(X, y)
    assert r.column_ == "low_is_attack" and r.sign_ == -1
    assert (r.score(X)[y == 1] > r.score(X)[y == 0].max()).all()


def test_type_balanced_weights_keep_attack_total_and_equalise_types():
    from argus.ml.tune import type_balanced_weights
    w = type_balanced_weights(["BENIGN", "BENIGN", "A", "A", "A", "B"])
    assert list(w[:2]) == [1.0, 1.0]                 # normal flows unchanged
    assert abs(w[2:].sum() - 4) < 1e-9               # attack class keeps its total weight
    assert abs(w[2:5].sum() - w[5]) < 1e-9           # type A (3 flows) counts as much as B (1 flow)


def test_wilson_interval():
    lo, hi = M.wilson(50, 100)
    assert lo == pytest.approx(0.4038, abs=1e-3) and hi == pytest.approx(0.5962, abs=1e-3)
    lo, hi = M.wilson(0, 10000)
    assert lo == 0.0 and 0 < hi < 0.0005            # zero false alarms still has an upper bound
    assert M.wilson(0, 0) is None


def test_intervals_from_report():
    r = {"attacks": 100, "missed_attacks": 10, "false_alarms_in_sample": 5, "normal_in_sample": 10000}
    out = M.intervals(r)
    assert out["recall_95"][0] < 0.9 < out["recall_95"][1]
    assert out["false_alarms_per_10k_95"][0] < 5 < out["false_alarms_per_10k_95"][1]
