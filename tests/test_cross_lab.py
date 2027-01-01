import numpy as np
import pandas as pd
import pytest

cl = pytest.importorskip("argus.ml.cross_lab")


def test_weight_is_never_a_model_input():
    cols = ["flow_duration", "dst_port", "weight", "attack_type", "is_attack", "src_ip"]
    assert cl.model_columns(cols) == ["flow_duration"]


def test_fractions_cap_each_type():
    f = cl.fractions({"BENIGN": 4_000_000, "DDoS": 600_000, "XSS": 100}, 2_000_000, 300_000)
    assert f == {"BENIGN": 0.5, "DDoS": 0.5, "XSS": 1.0}
    assert cl.fractions({"BENIGN": 10, "DDoS": 10}, 5, None)["DDoS"] == 1.0   # attacks kept whole


def test_weights_give_full_population_precision():
    # full population: 10 attacks (all flagged), 1000 normal of which 10 flagged -> precision 0.5
    # sample: every 10th normal flow (100, 1 flagged) with weight 10
    y = np.r_[np.ones(10), np.zeros(100)]
    score = np.r_[np.ones(10), [1.0], np.zeros(99)]
    w = np.r_[np.ones(10), np.full(100, 10.0)]
    types = np.r_[["DDoS"] * 10, ["BENIGN"] * 100]
    r = cl.weighted_report(y, types, score, 0.5, w)
    assert r["precision"] == pytest.approx(0.5)          # unweighted would say 10/11 = 0.91
    assert r["false_alarms_per_10k"] == pytest.approx(100.0)
    assert r["recall"] == 1.0
    r2 = cl.weighted_report(y, types, score, 0.5, w, source_types=["Botnet"])
    assert r2["types_not_in_training"] == ["DDoS"]


def test_strict_limit_holds_on_every_day():
    rng = np.random.default_rng(0)
    # day "b" normal traffic scores higher than day "a": a pooled limit lets day b exceed 10/10k
    s = np.r_[rng.uniform(0, 0.5, 50_000), rng.uniform(0, 0.9, 50_000)]
    day = np.r_[["a"] * 50_000, ["b"] * 50_000]
    y = np.zeros(100_000, int)
    pooled = cl.M.threshold_for_budget(s)
    strict = cl.strict_limit(s, y, day)
    fa_b = lambda t: 1e4 * (s[day == "b"] > t).mean()
    assert fa_b(pooled) > 10 and fa_b(strict) <= 10
    assert set(cl.per_day_limits(s, y, day)) == {"a", "b"}


def test_day_is_never_a_model_input():
    assert "day" not in cl.model_columns(["flow_duration", "day", "attack_type"])
