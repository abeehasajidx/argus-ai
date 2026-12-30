"""Step 5: small tuning round + seed stability. Train + validation only; test is never loaded.

Input version: without dst_port (validation scores equal to with-port, and no port shortcut).

Stage 1 candidates (attack or normal?):
  rf_100            Random Forest, 100 trees (the first run)
  rf_300            Random Forest, 300 trees
  rf_100_balanced   100 trees, every attack TYPE given equal total weight in training
  xgb_d8            XGBoost depth 8, 300 rounds (the first run)
  xgb_d12           XGBoost depth 12, 600 rounds, learning rate 0.05
  xgb_d8_balanced   depth 8, attack types equally weighted

Selection score (validation, at the false-alarm budget): the MEAN RECALL OVER ATTACK TYPES,
each type counted equally. Overall recall is dominated by DoS Hulk, DDoS and Portscan; this
score rewards also catching the small types (web attacks, botnet, infiltration). Ties: fewer
false alarms, then PR-AUC.

Stability: the best stage 1 and stage 2 settings are retrained with 3 random seeds.

    python -m argus.ml.tune outputs/step5_2017/tuning.json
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
from argus.ml.validate import MODELS
from argus.pipeline.features import feature_columns

VARIANT = "without_dst_port"
SEEDS = [42, 7, 2024]


def type_balanced_weights(attack_type) -> np.ndarray:
    """Benign rows weight 1. Attack rows: the attack class keeps its total weight, split equally
    over attack types (a rare type's few flows count as much as a big type's many)."""
    t = np.asarray(attack_type)
    w = np.ones(len(t))
    atk = t != "BENIGN"
    types, counts = np.unique(t[atk], return_counts=True)
    per = atk.sum() / (len(types) * counts)
    for ty, v in zip(types, per):
        w[t == ty] = v
    return w


CANDIDATES = {
    "rf_100": (lambda s: RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=s), False),
    "rf_300": (lambda s: RandomForestClassifier(n_estimators=300, n_jobs=-1, random_state=s), False),
    "rf_100_balanced": (lambda s: RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=s), True),
    "xgb_d8": (lambda s: XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1, tree_method="hist",
                                       n_jobs=-1, random_state=s), False),
    "xgb_d12": (lambda s: XGBClassifier(n_estimators=600, max_depth=12, learning_rate=0.05, tree_method="hist",
                                        n_jobs=-1, random_state=s), False),
    "xgb_d8_balanced": (lambda s: XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1,
                                                tree_method="hist", n_jobs=-1, random_state=s), True),
}


def stage1_eval(model, val, cols) -> dict:
    s = model.predict_proba(val[cols])[:, 1]
    y = val["is_attack"].to_numpy()
    t = M.threshold_for_budget(s[y == 0])
    rep = M.binary_report(y, s, t)
    per = M.per_type_detection(val["attack_type"].to_numpy(), s > t)
    mean_type_recall = float(np.mean([v["detected"] / v["flows"] for v in per.values()]))
    return {"mean_type_recall": mean_type_recall, "pr_auc": M.pr_auc(y, s), **rep,
            "per_type_detected": {k: f"{v['detected']}/{v['flows']}" for k, v in per.items()}}


def run(out_path: str) -> dict:
    d = load_splits(["train", "validation"])
    train, val = d["train"], d["validation"]
    cols = feature_columns(train.columns, VARIANT)
    Xtr, ytr = train[cols], train["is_attack"].to_numpy()
    w_bal = type_balanced_weights(train["attack_type"])
    res = {"variant": VARIANT, "stage1": {}, "stage1_seeds": {}, "stage2_seeds": {}}

    for name, (make, balanced) in CANDIDATES.items():
        t0 = time.time()
        m = make(SEEDS[0]).fit(Xtr, ytr, sample_weight=w_bal if balanced else None)
        r = stage1_eval(m, val, cols)
        r["train_seconds"] = round(time.time() - t0, 1)
        res["stage1"][name] = r
        print(f"{name:16s} mean type recall {r['mean_type_recall']:.4f} recall {r['recall']:.4f} "
              f"FA/10k {r['false_alarms_per_10k']:.1f} PR-AUC {r['pr_auc']:.4f} {r['train_seconds']}s", flush=True)

    best = max(res["stage1"], key=lambda k: (round(res["stage1"][k]["mean_type_recall"], 4),
                                             -res["stage1"][k]["false_alarms_per_10k"],
                                             res["stage1"][k]["pr_auc"]))
    res["stage1_best"] = best
    make, balanced = CANDIDATES[best]
    for seed in SEEDS:
        m = make(seed).fit(Xtr, ytr, sample_weight=w_bal if balanced else None)
        r = stage1_eval(m, val, cols)
        res["stage1_seeds"][seed] = {k: r[k] for k in ("mean_type_recall", "recall", "precision",
                                                         "false_alarms_per_10k", "pr_auc")}
        if seed == SEEDS[0]:
            joblib.dump(m, MODELS / f"stage1_best_{VARIANT}.joblib")
        print("stage1 seed", seed, res["stage1_seeds"][seed], flush=True)

    atk_tr, atk_va = train[train["is_attack"] == 1], val[val["is_attack"] == 1]
    enc = LabelEncoder().fit(atk_tr["attack_type"])
    for seed in SEEDS:
        m = XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1, tree_method="hist", n_jobs=-1,
                          random_state=seed, objective="multi:softprob", num_class=len(enc.classes_))
        m.fit(atk_tr[cols], enc.transform(atk_tr["attack_type"]))
        rep = M.multiclass_report(atk_va["attack_type"].to_numpy(), enc.inverse_transform(m.predict(atk_va[cols])))
        res["stage2_seeds"][seed] = {"macro_f1_common_types": rep["macro_f1_common_types"],
                                     "per_type": {k: (round(v["f1"], 4) if v["f1"] is not None
                                                      else f"{v['correct']}/{v['flows']}")
                                                  for k, v in rep["per_type"].items()}}
        if seed == SEEDS[0]:
            joblib.dump((m, enc), MODELS / f"stage2_best_{VARIANT}.joblib")
        print("stage2 seed", seed, "macro F1 %.4f" % rep["macro_f1_common_types"], flush=True)

    p = pathlib.Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(res, indent=2))
    return res


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "outputs/step5_2017/tuning.json")


def bootstrap_stability(out_path: str = "outputs/step5_2017/stability.json", n: int = 3) -> dict:
    """Retrain the chosen settings on n bootstrap resamples of TRAIN (rows drawn with
    replacement). The seed check above cannot show variation for XGBoost without subsampling
    (it is deterministic), so this is the real stability test: does the score depend on
    exactly which training flows we happened to have?"""
    d = load_splits(["train", "validation"])
    train, val = d["train"], d["validation"]
    cols = feature_columns(train.columns, VARIANT)
    make, balanced = CANDIDATES["xgb_d8_balanced"]
    atk_va = val[val["is_attack"] == 1]
    res = {"stage1": {}, "stage2": {}}
    for i in range(n):
        idx = np.random.default_rng(100 + i).integers(0, len(train), len(train))
        tr = train.iloc[idx]
        m = make(SEEDS[0]).fit(tr[cols], tr["is_attack"].to_numpy(),
                               sample_weight=type_balanced_weights(tr["attack_type"]) if balanced else None)
        r = stage1_eval(m, val, cols)
        res["stage1"][i] = {k: r[k] for k in ("mean_type_recall", "recall", "precision", "false_alarms_per_10k",
                                              "pr_auc", "per_type_detected")}
        atk = tr[tr["is_attack"] == 1]
        enc = LabelEncoder().fit(atk["attack_type"])
        m2 = XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1, tree_method="hist", n_jobs=-1,
                           random_state=SEEDS[0], objective="multi:softprob", num_class=len(enc.classes_))
        m2.fit(atk[cols], enc.transform(atk["attack_type"]))
        rep = M.multiclass_report(atk_va["attack_type"].to_numpy(), enc.inverse_transform(m2.predict(atk_va[cols])))
        res["stage2"][i] = rep["macro_f1_common_types"]
        print("resample", i, {k: res["stage1"][i][k] for k in ("mean_type_recall", "recall", "false_alarms_per_10k")},
              "stage2 macro F1 %.4f" % res["stage2"][i], flush=True)
    pathlib.Path(out_path).write_text(json.dumps(res, indent=2))
    return res
