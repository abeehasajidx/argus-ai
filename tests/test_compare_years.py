import numpy as np
import pytest

cy = pytest.importorskip("argus.ml.compare_years")


def test_year_auc_no_difference_and_full_difference():
    rng = np.random.default_rng(0)
    same = cy.year_auc(rng.normal(size=5000), rng.normal(size=5000))
    assert abs(same - 0.5) < 0.03
    assert cy.year_auc(np.zeros(100), np.ones(100)) == 1.0
    assert cy.year_auc(np.ones(100), np.zeros(100)) == 1.0   # direction ignored
    assert cy.year_auc(np.ones(50), np.ones(50)) == 0.5       # constant column


def test_fingerprint_needs_most_attack_types():
    def ft(aucs):
        return {"features": {"x": {"auc": aucs[0]}, "y": {"auc": aucs[1]}}}
    per_type = {"A": ft([0.99, 0.95]), "B": ft([0.98, 0.6]), "C": ft([0.97, 0.55]),
                "D": ft([0.95, 0.5]), "BENIGN": ft([0.99, 0.99])}
    rows = {r["feature"]: r for r in cy.fingerprints(per_type, ["x", "y"])}
    assert rows["x"]["fingerprint"] and rows["x"]["share_of_types_auc_ge_0.9"] == 1.0
    assert not rows["y"]["fingerprint"]                  # only 1 of 4 attack types
    assert rows["y"]["benign_auc"] == 0.99               # BENIGN reported, not counted
