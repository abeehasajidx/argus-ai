import numpy as np
import pandas as pd
import pytest

xgb = pytest.importorskip("xgboost")
E = pytest.importorskip("argus.ml.explain")


def test_every_attack_type_has_an_impact_weight():
    types = ["Botnet", "DDoS", "DoS GoldenEye", "DoS Hulk", "DoS Slowhttptest", "DoS Slowloris", "FTP-Patator",
             "Heartbleed", "Infiltration", "Portscan", "SSH-Patator", "Web Attack - Brute Force",
             "Web Attack - SQL Injection", "Web Attack - XSS"]
    assert set(E.IMPACT) == set(types)
    assert all(0 < v <= 1 for v in E.IMPACT.values())


def test_confidence_range():
    c = E.confidence([0.5, 0.75, 1.0], 0.5)
    assert np.allclose(c, [0.5, 0.75, 1.0])


def test_severity_examples_and_not_flagged():
    classes = ["Infiltration", "Portscan"]
    probs = np.array([[1.0, 0.0], [0.0, 1.0], [0.5, 0.5], [1.0, 0.0]])
    s = E.severity([1.0, 1.0, 1.0, 0.3], 0.5, probs, classes)
    assert list(s) == [100, 40, 70, -1]        # certain infiltration, certain scan, unsure mix, not flagged
    assert [E.band(v) for v in (100, 40, 34)] == ["High", "Medium", "Low"]


def test_severity_grows_with_confidence():
    s = E.severity([0.6, 0.8, 0.99], 0.5, np.ones((3, 1)), ["Botnet"])
    assert s[0] < s[1] < s[2]


def test_contributions_add_up_to_model_score():
    rng = np.random.default_rng(0)
    X = pd.DataFrame(rng.normal(size=(300, 4)), columns=list("abcd"))
    y = (X["a"] + 0.5 * X["b"] > 0).astype(int)
    m = xgb.XGBClassifier(n_estimators=20, max_depth=3).fit(X, y)
    contrib, bias = E.contributions(m, X)
    margin = m.get_booster().predict(xgb.DMatrix(X), output_margin=True)
    assert np.allclose(contrib.sum(1) + bias, margin, atol=1e-4)
    assert np.abs(contrib[:, 0]).mean() > np.abs(contrib[:, 3]).mean()   # the real signal column matters most


def test_normal_reference_uses_same_protocol():
    train = pd.DataFrame({"protocol": [6, 6, 17, 17, 6], "x": [10.0, 30.0, 1.0, 3.0, 999.0],
                          "is_attack": [0, 0, 0, 0, 1]})
    med = E.normal_medians(train, ["x"])
    assert E.normal_reference(med, 6, "x") == 20.0       # TCP normal flows only (the attack is ignored)
    assert E.normal_reference(med, 17, "x") == 2.0
    assert E.normal_reference(med, 1, "x") == 6.5        # unknown protocol -> all normal flows


def test_reasons_prefer_values_that_differ_from_normal():
    contrib = np.array([5.0, 3.0, 1.0, -2.0])
    values = np.array([0.0, 7.0, 9.0, 1.0])
    normal = np.array([0.0, 2.0, 1.0, 1.0])
    assert E.pick_reasons(contrib, values, normal, 2) == [1, 2]       # column 0 equals normal -> skipped
    assert E.pick_reasons(contrib, values, normal, 3) == [1, 2, 0]    # filled up when needed; negatives never
