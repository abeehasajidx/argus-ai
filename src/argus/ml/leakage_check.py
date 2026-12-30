"""Step 5: are the >99% validation scores real, or a mistake? Uses train + validation only.

Checks (XGBoost stage 1, without dst_port: fast to retrain, ~1 min each):
  1. shuffled labels  train on randomly shuffled labels. Validation PR-AUC must fall to about
                      the attack share (~0.16). If it stays high, the answer is leaking in
                      through the pipeline itself, not through the data.
  2. importance       which columns the trained models lean on.
  3. drop top 5       retrain without the 5 most important columns. If the score collapses,
                      the model depends on a few columns (possible shortcut).
  4. drop TCP window  retrain without fwd/bwd_init_win_bytes. The initial TCP window size is
                      set by the operating system, so it can identify the ATTACKER MACHINE
                      (one Kali box in the lab) instead of attack behaviour: a known CIC-IDS
                      shortcut.
  5. per-type importance gap not needed; per-type recall is printed for every run instead.

    python -m argus.ml.leakage_check outputs/step5_2017/leakage_check.json
"""
from __future__ import annotations

import json
import pathlib
import sys

import joblib
import numpy as np
from xgboost import XGBClassifier

from argus.ml import metrics as M
from argus.ml.data import load_splits
from argus.ml.validate import MODELS, SEED
from argus.pipeline.features import feature_columns

WINDOW = ["fwd_init_win_bytes", "bwd_init_win_bytes"]


def xgb():
    return XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1, tree_method="hist",
                         n_jobs=-1, random_state=SEED, eval_metric="aucpr")


def fit_eval(Xtr, ytr, val, cols) -> dict:
    m = xgb().fit(Xtr[cols], ytr)
    s = m.predict_proba(val[cols])[:, 1]
    y = val["is_attack"].to_numpy()
    t = M.threshold_for_budget(s[y == 0])
    rep = M.binary_report(y, s, t)
    per = M.per_type_detection(val["attack_type"].to_numpy(), s > t)
    return {"n_columns": len(cols), "pr_auc": M.pr_auc(y, s), "recall": rep["recall"],
            "precision": rep["precision"], "false_alarms_per_10k": rep["false_alarms_per_10k"],
            "per_type_detected": {k: f"{v['detected']}/{v['flows']}" for k, v in per.items()}}


def top_importance(model, cols, k=10) -> list:
    imp = model.feature_importances_
    order = np.argsort(imp)[::-1][:k]
    return [[cols[i], round(float(imp[i]), 4)] for i in order]


def run(out_path: str) -> dict:
    d = load_splits(["train", "validation"])
    train, val = d["train"], d["validation"]
    cols = feature_columns(train.columns, "without_dst_port")
    ytr = train["is_attack"].to_numpy()
    res = {"attack_share_validation": float(val["is_attack"].mean())}

    rng = np.random.default_rng(SEED)
    res["1_shuffled_labels"] = fit_eval(train, rng.permutation(ytr), val, cols)
    print("shuffled labels PR-AUC %.4f" % res["1_shuffled_labels"]["pr_auc"], flush=True)

    rf = joblib.load(MODELS / "stage1_random_forest_without_dst_port.joblib")
    xg = joblib.load(MODELS / "stage1_xgboost_without_dst_port.joblib")
    res["2_importance"] = {"random_forest": top_importance(rf, cols), "xgboost": top_importance(xg, cols)}
    print("importance", res["2_importance"], flush=True)

    res["0_all_columns"] = fit_eval(train, ytr, val, cols)
    top5 = [c for c, _ in top_importance(xg, cols, 5)]
    res["3_drop_top5"] = {"dropped": top5, **fit_eval(train, ytr, val, [c for c in cols if c not in top5])}
    print("drop top5 PR-AUC %.4f" % res["3_drop_top5"]["pr_auc"], flush=True)
    res["4_drop_tcp_window"] = {"dropped": WINDOW, **fit_eval(train, ytr, val, [c for c in cols if c not in WINDOW])}
    print("drop window PR-AUC %.4f" % res["4_drop_tcp_window"]["pr_auc"], flush=True)

    p = pathlib.Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(res, indent=2))
    return res


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "outputs/step5_2017/leakage_check.json")
