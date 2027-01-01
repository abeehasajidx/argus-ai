import numpy as np
import pandas as pd
import pytest

tf = pytest.importorskip("argus.ml.transfer")


def _df(x, attack=0):
    return pd.DataFrame({"a": x, "attack_type": "BENIGN", "is_attack": attack, "weight": 1.0})


def test_rank_is_position_among_normal_flows():
    r = tf.NormalRank().fit(_df(np.arange(100.0)), ["a"])
    out = r.transform(_df(np.array([-5.0, 49.5, 1000.0])))["a"].to_numpy()
    assert out[0] == 0.0 and out[2] == 1.0 and out[1] == pytest.approx(0.5)


def test_same_pattern_in_two_networks_gets_the_same_rank():
    # network 2 measures everything 10x smaller: raw values differ, ranks agree
    net1, net2 = np.arange(1, 1001.0), np.arange(1, 1001.0) / 10
    r1, r2 = tf.NormalRank().fit(_df(net1), ["a"]), tf.NormalRank().fit(_df(net2), ["a"])
    a1 = r1.transform(_df(np.array([900.0])))["a"].iloc[0]
    a2 = r2.transform(_df(np.array([90.0])))["a"].iloc[0]
    assert a1 == pytest.approx(a2)


def test_ties_get_the_mid_rank_and_labels_are_kept():
    r = tf.NormalRank().fit(_df(np.r_[np.zeros(50), np.ones(50)]), ["a"])
    out = r.transform(_df(np.array([0.0, 1.0]), attack=1))
    assert out["a"].tolist() == [0.25, 0.75] and out["is_attack"].tolist() == [1, 1]
