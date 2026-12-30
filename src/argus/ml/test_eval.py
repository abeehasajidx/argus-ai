"""Step 5, final: score the CHOSEN models on the test set, once.

Everything here was fixed on validation before the test set was opened:
  stage 1  XGBoost depth 8, attack types equally weighted, without dst_port
  stage 2  XGBoost depth 8 multiclass, without dst_port
  alert    the validation threshold that kept false alarms <= 10 per 10,000 normal flows
No model is retrained and no threshold is changed here. The rule and Random Forest are scored
too, with their own validation thresholds, only as reference rows; they cannot change the choice.

The script refuses to run twice (the output file is the "test set used" marker).

    python -m argus.ml.test_eval outputs/step5_2017/test.json
"""
from __future__ import annotations

import json
import pathlib
import sys
import time

import joblib
import numpy as np

from argus.ml import metrics as M
from argus.ml.data import load_splits
from argus.ml.validate import MODELS
from argus.pipeline.features import feature_columns

VARIANT = "without_dst_port"
OUT = pathlib.Path("outputs/step5_2017")


def stage1_block(y, types, score, threshold, dup_score=None, dup=None) -> dict:
    flagged = score > threshold
    per = M.per_type_detection(types, flagged)
    r = {"pr_auc": M.pr_auc(y, score), "at_validation_threshold": M.binary_report(y, score, threshold),
         "mean_type_recall": float(np.mean([v["detected"] / v["flows"] for v in per.values()])),
         "per_type": per}
    if dup is not None:
        d_flag, d_atk = dup_score > threshold, dup["is_attack"].to_numpy() == 1
        r["identical_to_training_flows"] = {
            "attack_flows": int(d_atk.sum()), "attack_detected": int(d_flag[d_atk].sum()),
            "attack_types": sorted(set(dup["attack_type"][d_atk])),
            "normal_flows": int((~d_atk).sum()), "normal_false_alarms": int(d_flag[~d_atk].sum())}
    return r


def run(out_path: str) -> dict:
    p = pathlib.Path(out_path)
    if p.exists():
        sys.exit(f"{p} exists: the test set has already been used once. Not running again.")
    val = json.loads((OUT / "validation.json").read_text())["stage1"][VARIANT]
    tun = json.loads((OUT / "tuning.json").read_text())
    assert tun["stage1_best"] == "xgb_d8_balanced"
    assert val["rule"]["rule"] == "flag if rst_flag_count > 5"

    d = load_splits(["test", "dup_test"])
    test, dup = d["test"], d["dup_test"]
    cols = feature_columns(test.columns, VARIANT)
    y, types = test["is_attack"].to_numpy(), test["attack_type"].to_numpy()
    res = {"rows": {k: len(v) for k, v in d.items()}, "attacks": int(y.sum()), "normal": int((y == 0).sum()),
           "fa_budget_per_10k": M.FA_BUDGET_PER_10K, "stage1": {}, "reference": {}}

    # chosen stage 1
    m1 = joblib.load(MODELS / f"stage1_best_{VARIANT}.joblib")
    t1 = tun["stage1"]["xgb_d8_balanced"]["threshold"]
    t0 = time.time()
    s = m1.predict_proba(test[cols])[:, 1]
    res["stage1_scoring_flows_per_second"] = round(len(test) / (time.time() - t0))
    res["stage1"] = stage1_block(y, types, s, t1, m1.predict_proba(dup[cols])[:, 1], dup)

    # reference rows (own validation thresholds)
    rf = joblib.load(MODELS / f"stage1_random_forest_{VARIANT}.joblib")
    res["reference"]["random_forest_100"] = stage1_block(
        y, types, rf.predict_proba(test[cols])[:, 1], val["random_forest"]["at_budget"]["threshold"],
        rf.predict_proba(dup[cols])[:, 1], dup)
    res["reference"]["rule"] = stage1_block(
        y, types, test["rst_flag_count"].to_numpy(float), val["rule"]["at_budget"]["threshold"])

    # chosen stage 2: (a) on all true attack flows, (b) end to end on flows stage 1 flagged
    m2, enc = joblib.load(MODELS / f"stage2_best_{VARIANT}.joblib")
    atk = test[y == 1]
    pred = enc.inverse_transform(m2.predict(atk[cols]))
    res["stage2_true_attacks"] = M.multiclass_report(atk["attack_type"].to_numpy(), pred)
    caught = (y == 1) & (s > t1)
    pred_c = enc.inverse_transform(m2.predict(test.loc[caught, cols]))
    res["end_to_end"] = {"attacks": int(y.sum()), "detected": int(caught.sum()),
                         "detected_and_named_correctly": int((pred_c == types[caught]).sum())}
    if len(dup) and (dup["is_attack"] == 1).any():
        da = dup[dup["is_attack"] == 1]
        res["stage2_identical_to_training"] = {
            "flows": len(da),
            "named_correctly": int((enc.inverse_transform(m2.predict(da[cols])) == da["attack_type"]).sum())}

    res["above_99_percent"] = M.suspicious({"stage1": res["stage1"], "stage2": res["stage2_true_attacks"]})
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(res, indent=2, default=float))
    return res


if __name__ == "__main__":
    r = run(sys.argv[1] if len(sys.argv) > 1 else str(OUT / "test.json"))
    b = r["stage1"]["at_validation_threshold"]
    print("stage1", {k: b[k] for k in ("precision", "recall", "false_alarms_per_10k", "false_alarms", "missed_attacks")},
          "PR-AUC %.4f" % r["stage1"]["pr_auc"])
    print("stage2 macro F1 %.4f" % r["stage2_true_attacks"]["macro_f1_common_types"], r["end_to_end"])
