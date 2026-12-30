"""Step 5, versions 2 and 3: retrain the chosen settings after fixing the data.

v1  outputs/step5_2017/test.json is the OFFICIAL, one-time 2017 test score.
v2  "Botnet - Attempted" relabelled as Botnet (clean.py): 2,593 of v1's 2,934 test false
    alarms were bot check-ins to the botnet's command server.
v3  normal traffic split by time inside each day (split.py): in v1/v2 the alert limit was set
    on Wednesday-Thursday normal traffic and tested on Friday's, and did not hold.

  validate()  retrain the SAME chosen settings (no new search), set the alert limit on validation
  test()      score the 2017 test set again. This is a SECOND score on a test set we have already
              seen, so it is NOT an independent result; the independent check is step 6 (2018).

Reference rows: Random Forest (100 trees) and the one-line rule, retrained the same way.
Outputs go to models/step5_<version>/ and outputs/step5_2017_<version>/; older versions are kept.

    python -m argus.ml.retrain validate v3
    python -m argus.ml.retrain test v3
"""
from __future__ import annotations

import json
import pathlib
import sys
import time

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

from argus.ml import metrics as M
from argus.ml.data import load_splits
from argus.ml.rule import SingleColumnRule
from argus.ml.test_eval import stage1_block
from argus.ml.tune import CANDIDATES, SEEDS, type_balanced_weights
from argus.pipeline.features import feature_columns

VARIANT = "without_dst_port"
MODELS = OUT = None   # set by use_version()


def use_version(v: str):
    global MODELS, OUT
    MODELS, OUT = pathlib.Path(f"models/step5_{v}"), pathlib.Path(f"outputs/step5_2017_{v}")


def _stage2_model(n):
    return XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1, tree_method="hist", n_jobs=-1,
                         random_state=SEEDS[0], objective="multi:softprob", num_class=n)


def validate() -> dict:
    d = load_splits(["train", "validation", "dup_validation"])
    train, val, dup = d["train"], d["validation"], d["dup_validation"]
    cols = feature_columns(train.columns, VARIANT)
    Xtr, ytr = train[cols], train["is_attack"].to_numpy()
    y, types = val["is_attack"].to_numpy(), val["attack_type"].to_numpy()
    MODELS.mkdir(parents=True, exist_ok=True)
    res = {"rows": {k: len(v) for k, v in d.items()}, "attacks": int(y.sum()), "normal": int((y == 0).sum()),
           "thresholds": {}, "stage1": {}, "reference": {}}

    def fit_score(name, model, sample_weight=None):
        t0 = time.time()
        model.fit(Xtr, ytr, sample_weight=sample_weight)
        joblib.dump(model, MODELS / f"stage1_{name}.joblib")
        s = model.predict_proba(val[cols])[:, 1]
        t = M.threshold_for_budget(s[y == 0])
        res["thresholds"][name] = float(t)
        r = stage1_block(y, types, s, t, model.predict_proba(dup[cols])[:, 1], dup)
        r["train_seconds"] = round(time.time() - t0, 1)
        return r

    make, _ = CANDIDATES["xgb_d8_balanced"]
    res["stage1"] = fit_score("xgb_d8_balanced", make(SEEDS[0]), type_balanced_weights(train["attack_type"]))
    make, _ = CANDIDATES["rf_100"]
    res["reference"]["random_forest_100"] = fit_score("rf_100", make(SEEDS[0]))

    rule = SingleColumnRule().fit(Xtr, ytr)
    joblib.dump(rule, MODELS / "stage1_rule.joblib")
    s = rule.score(val[cols])
    t = M.threshold_for_budget(s[y == 0])
    res["thresholds"]["rule"] = float(t)
    res["reference"]["rule"] = {**stage1_block(y, types, s, t), "rule": rule.describe(t)}

    atk_tr, atk_va = train[ytr == 1], val[y == 1]
    enc = LabelEncoder().fit(atk_tr["attack_type"])
    m2 = _stage2_model(len(enc.classes_)).fit(atk_tr[cols], enc.transform(atk_tr["attack_type"]))
    joblib.dump((m2, enc), MODELS / "stage2_xgb_d8.joblib")
    res["stage2_true_attacks"] = M.multiclass_report(atk_va["attack_type"].to_numpy(),
                                                     enc.inverse_transform(m2.predict(atk_va[cols])))
    res["above_99_percent"] = M.suspicious({"stage1": res["stage1"], "stage2": res["stage2_true_attacks"]})
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "validation.json").write_text(json.dumps(res, indent=2, default=float))
    return res


def test() -> dict:
    p = OUT / "test_second_score.json"
    if p.exists():
        sys.exit(f"{p} exists: already scored. Not running again.")
    th = json.loads((OUT / "validation.json").read_text())["thresholds"]
    d = load_splits(["test", "dup_test"])
    test, dup = d["test"], d["dup_test"]
    cols = feature_columns(test.columns, VARIANT)
    y, types = test["is_attack"].to_numpy(), test["attack_type"].to_numpy()
    res = {"NOTE": "Second score on an already-seen test set after relabelling; not independent. "
                   "Official 2017 test score: outputs/step5_2017/test.json.",
           "rows": {k: len(v) for k, v in d.items()}, "attacks": int(y.sum()), "normal": int((y == 0).sum()),
           "reference": {}}
    m1 = joblib.load(MODELS / "stage1_xgb_d8_balanced.joblib")
    s = m1.predict_proba(test[cols])[:, 1]
    res["stage1"] = stage1_block(y, types, s, th["xgb_d8_balanced"], m1.predict_proba(dup[cols])[:, 1], dup)
    rf = joblib.load(MODELS / "stage1_rf_100.joblib")
    res["reference"]["random_forest_100"] = stage1_block(y, types, rf.predict_proba(test[cols])[:, 1],
                                                         th["rf_100"], rf.predict_proba(dup[cols])[:, 1], dup)
    rule = joblib.load(MODELS / "stage1_rule.joblib")
    res["reference"]["rule"] = stage1_block(y, types, rule.score(test[cols]), th["rule"])

    m2, enc = joblib.load(MODELS / "stage2_xgb_d8.joblib")
    atk = test[y == 1]
    res["stage2_true_attacks"] = M.multiclass_report(atk["attack_type"].to_numpy(),
                                                     enc.inverse_transform(m2.predict(atk[cols])))
    caught = (y == 1) & (s > th["xgb_d8_balanced"])
    pred_c = enc.inverse_transform(m2.predict(test.loc[caught, cols]))
    res["end_to_end"] = {"attacks": int(y.sum()), "detected": int(caught.sum()),
                         "detected_and_named_correctly": int((pred_c == types[caught]).sum())}
    res["above_99_percent"] = M.suspicious({"stage1": res["stage1"], "stage2": res["stage2_true_attacks"]})
    p.write_text(json.dumps(res, indent=2, default=float))
    return res


if __name__ == "__main__":
    use_version(sys.argv[2] if len(sys.argv) > 2 else "v2")
    {"validate": validate, "test": test}[sys.argv[1]]()
