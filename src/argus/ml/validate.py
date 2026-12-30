"""Step 5, phase 1: train on TRAIN, compare on VALIDATION. The test set is never loaded here.

Two stages (team decision):
  stage 1  attack or normal?          rule  vs  Random Forest  vs  XGBoost
  stage 2  which attack type?          Random Forest  vs  XGBoost   (trained on attack flows only)
Both input versions (with / without dst_port) are tried.

Every stage-1 model gets its alert threshold the same way, on validation: the lowest threshold
that keeps false alarms at or below metrics.FA_BUDGET_PER_10K per 10,000 normal flows.

Also reported, clearly separate: the score on the validation flows that were removed in
step 4 because they are identical to training flows (option B).

    python -m argus.ml.validate outputs/step5_2017/validation.json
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
from argus.pipeline.features import VARIANTS, feature_columns

SEED = 42
MODELS = pathlib.Path("models/step5")


def stage1_models():
    return {
        "random_forest": RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=SEED),
        "xgboost": XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1, tree_method="hist",
                                 n_jobs=-1, random_state=SEED, eval_metric="aucpr"),
    }


def stage2_models(n_classes):
    return {
        "random_forest": RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=SEED),
        "xgboost": XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1, tree_method="hist",
                                 n_jobs=-1, random_state=SEED, objective="multi:softprob",
                                 num_class=n_classes),
    }


def evaluate_stage1(score_val, val, score_dup, dup) -> dict:
    y = val["is_attack"].to_numpy()
    t = M.threshold_for_budget(score_val[y == 0])
    at = M.binary_report(y, score_val, t)
    flagged = score_val > t
    best_f1 = max((M.binary_report(y, score_val, q)
                   for q in np.quantile(score_val, np.linspace(0.5, 0.999, 200))), key=lambda r: r["f1"])
    d_flag = score_dup > t
    d_attack = dup["is_attack"].to_numpy() == 1
    return {
        "pr_auc": M.pr_auc(y, score_val),
        "at_budget": at,
        "per_type": M.per_type_detection(val["attack_type"].to_numpy(), flagged),
        "for_comparison_best_f1_threshold": best_f1,
        "identical_to_training_flows": {      # option B: separate, never mixed into the above
            "portscan_flows": int(d_attack.sum()), "portscan_detected": int(d_flag[d_attack].sum()),
            "normal_flows": int((~d_attack).sum()), "normal_false_alarms": int(d_flag[~d_attack].sum()),
        },
    }


def run(out_path: str) -> dict:
    data = load_splits(["train", "validation", "dup_validation"])
    train, val, dup = data["train"], data["validation"], data["dup_validation"]
    result = {"rows": {k: len(v) for k, v in data.items()},
              "fa_budget_per_10k": M.FA_BUDGET_PER_10K, "stage1": {}, "stage2": {}}
    MODELS.mkdir(parents=True, exist_ok=True)

    for variant in VARIANTS:
        cols = feature_columns(train.columns, variant)
        Xtr, Xva, Xdu = train[cols], val[cols], dup[cols]
        ytr = train["is_attack"].to_numpy()
        s1 = result["stage1"][variant] = {}

        rule = SingleColumnRule().fit(Xtr, ytr)
        r = evaluate_stage1(rule.score(Xva), val, rule.score(Xdu), dup)
        r["rule"] = rule.describe(r["at_budget"]["threshold"])
        r["train_auc_of_column"] = rule.train_auc_
        s1["rule"] = r
        print(variant, "rule:", r["rule"], "PR-AUC %.4f" % r["pr_auc"], flush=True)

        for name, model in stage1_models().items():
            t0 = time.time()
            model.fit(Xtr, ytr)
            r = evaluate_stage1(model.predict_proba(Xva)[:, 1], val, model.predict_proba(Xdu)[:, 1], dup)
            r["train_seconds"] = round(time.time() - t0, 1)
            s1[name] = r
            joblib.dump(model, MODELS / f"stage1_{name}_{variant}.joblib")
            print(variant, name, "PR-AUC %.4f" % r["pr_auc"], "recall@budget %.4f" % r["at_budget"]["recall"],
                  f"{r['train_seconds']}s", flush=True)

        # stage 2: attack type, trained and judged on attack flows only
        atk_tr, atk_va = train[train["is_attack"] == 1], val[val["is_attack"] == 1]
        enc = LabelEncoder().fit(atk_tr["attack_type"])
        s2 = result["stage2"][variant] = {}
        for name, model in stage2_models(len(enc.classes_)).items():
            t0 = time.time()
            model.fit(atk_tr[cols], enc.transform(atk_tr["attack_type"]))
            pred = enc.inverse_transform(model.predict(atk_va[cols]))
            r = M.multiclass_report(atk_va["attack_type"].to_numpy(), pred)
            r["train_seconds"] = round(time.time() - t0, 1)
            s2[name] = r
            joblib.dump((model, enc), MODELS / f"stage2_{name}_{variant}.joblib")
            print(variant, "stage2", name, "macro F1 (common types) %.4f" % r["macro_f1_common_types"],
                  f"{r['train_seconds']}s", flush=True)

    result["above_99_percent"] = M.suspicious({"stage1": result["stage1"], "stage2": result["stage2"]})
    p = pathlib.Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "outputs/step5_2017/validation.json")
