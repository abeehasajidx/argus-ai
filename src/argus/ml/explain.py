"""Step 5: "why flagged" explanations and the severity score.

WHY FLAGGED
XGBoost can split each flow's score exactly into one contribution per input column (TreeSHAP,
`pred_contribs=True`). Contributions are in log-odds; they plus a constant ("bias") add up to the
model's raw score for that flow, so nothing is approximated or invented. We show the columns that
pushed the score most towards "attack", with the flow's value and the median value of NORMAL
training flows OF THE SAME PROTOCOL for comparison, e.g. "fwd_psh_flags = 16 (normal TCP flows: 0)".
(Same protocol, because most normal flows are short UDP/DNS; comparing a TCP attack with them
would make almost every TCP value look unusual.) Columns whose value equals the normal median
are skipped when others are available (see pick_reasons).
Caveat for the report: this explains what the MODEL used, not proof of what the attacker did.

SEVERITY (0-100), see docs/severity_score.md
    confidence  = 0.5 + 0.5 * (p - t) / (1 - t)          p = attack probability, t = alert limit
                  (0.5 just above the limit, 1.0 when the model is certain)
    impact      = sum over types of P(type) * IMPACT[type] (stage 2 probabilities; an uncertain
                  name pulls the impact towards the mix of likely types)
    severity    = round(100 * impact * confidence)
    band        = Low < 35 <= Medium < 65 <= High
Only flagged flows get a severity. It is a ranking rule we chose, not something learned or
measured against ground truth; reasons for the weights are in docs/severity_score.md.
"""
from __future__ import annotations

import json
import pathlib

import joblib
import numpy as np
import pandas as pd
import xgboost as xgb

# What a successful attack of this type can do (see docs/severity_score.md).
IMPACT = {
    "Infiltration": 1.0, "Botnet": 1.0, "Heartbleed": 1.0, "Web Attack - SQL Injection": 1.0,  # compromise / data theft
    "SSH-Patator": 0.8, "FTP-Patator": 0.8, "Web Attack - Brute Force": 0.8, "Web Attack - XSS": 0.8,  # account takeover
    "DDoS": 0.7,                                                                                # outage, many sources
    "DoS Hulk": 0.6, "DoS GoldenEye": 0.6, "DoS Slowloris": 0.6, "DoS Slowhttptest": 0.6,        # outage
    "Portscan": 0.4,                                                                            # reconnaissance only
}
BANDS = ((65, "High"), (35, "Medium"), (0, "Low"))


def confidence(p: np.ndarray, t: float) -> np.ndarray:
    return np.clip(0.5 + 0.5 * (np.asarray(p, float) - t) / (1 - t), 0.5, 1.0)


def expected_impact(type_probs: np.ndarray, classes) -> np.ndarray:
    w = np.array([IMPACT[c] for c in classes])
    return np.asarray(type_probs) @ w


def severity(p, t: float, type_probs, classes) -> np.ndarray:
    """0-100 for flagged flows (p > t); -1 for flows that are not flagged."""
    p = np.asarray(p, float)
    s = np.rint(100 * expected_impact(type_probs, classes) * confidence(p, t)).astype(int)
    return np.where(p > t, s, -1)


def band(score: int) -> str:
    return next(name for lim, name in BANDS if score >= lim)


PROTOCOL_NAMES = {6: "TCP", 17: "UDP", 0: "other"}


def normal_medians(train: pd.DataFrame, cols) -> dict:
    """Median of every column over NORMAL training flows, per protocol and overall ("all")."""
    normal = train[train["is_attack"] == 0]
    out = {"all": normal[cols].median().to_dict()}
    for proto, g in normal.groupby("protocol"):
        out[str(int(proto))] = g[cols].median().to_dict()
    return out


def normal_reference(medians: dict, protocol: int, column: str) -> float:
    """Same-protocol median if we have one, else the overall median."""
    return float(medians.get(str(int(protocol)), medians["all"])[column])


def pick_reasons(contrib: np.ndarray, values: np.ndarray, normal: np.ndarray, top: int = 3) -> list[int]:
    """Columns to show: the largest positive contributions whose value DIFFERS from the normal
    median (a value equal to normal only matters together with other columns, and reads as
    nonsense: "flagged because x = 0 (normal: 0)"). If fewer than `top` differ, fill up with the
    largest remaining positive ones, so every alert gets a reason."""
    pos = [j for j in np.argsort(-contrib) if contrib[j] > 0]
    differ = [j for j in pos if not np.isclose(values[j], normal[j])]
    rest = [j for j in pos if j not in differ]
    return [int(j) for j in (differ + rest)[:top]]


def contributions(model, X: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    """Per-flow, per-column contributions (log-odds) and the bias column."""
    c = model.get_booster().predict(xgb.DMatrix(X), pred_contribs=True)
    return c[:, :-1], c[:, -1]


class Explainer:
    def __init__(self, models_dir="models/step5_v3", threshold_file="outputs/step5_2017_v3/validation.json"):
        d = pathlib.Path(models_dir)
        self.m1 = joblib.load(d / "stage1_xgb_d8_balanced.joblib")
        self.m2, self.enc = joblib.load(d / "stage2_xgb_d8.joblib")
        self.t = json.loads(pathlib.Path(threshold_file).read_text())["thresholds"]["xgb_d8_balanced"]
        self.cols = list(self.m1.get_booster().feature_names)
        self.normal = json.loads((d / "normal_medians.json").read_text())

    @staticmethod
    def save_normal_medians(train: pd.DataFrame, cols, models_dir="models/step5_v3"):
        (pathlib.Path(models_dir) / "normal_medians.json").write_text(
            json.dumps(normal_medians(train, cols), indent=1))

    def explain(self, X: pd.DataFrame, top: int = 3) -> list[dict]:
        X = X[self.cols]
        p = self.m1.predict_proba(X)[:, 1]
        tp = self.m2.predict_proba(X)
        sev = severity(p, self.t, tp, self.enc.classes_)
        contrib, _ = contributions(self.m1, X)
        out = []
        for i in range(len(X)):
            if p[i] <= self.t:
                out.append({"flagged": False, "attack_probability": float(p[i])})
                continue
            k = int(tp[i].argmax())
            proto = int(X["protocol"].iat[i])
            ref = [normal_reference(self.normal, proto, c) for c in self.cols]
            order = pick_reasons(contrib[i], X.iloc[i].to_numpy(float), np.array(ref), top)
            out.append({
                "flagged": True, "attack_probability": float(p[i]),
                "attack_type": str(self.enc.classes_[k]), "type_probability": float(tp[i, k]),
                "severity": int(sev[i]), "band": band(int(sev[i])),
                "why": [{"column": self.cols[j], "value": float(X.iat[i, j]),
                         "normal_median": ref[j],
                         "compared_with": PROTOCOL_NAMES.get(proto, "all"),
                         "contribution": float(contrib[i, j])}
                        for j in order],
            })
        return out


def why_text(e: dict) -> str:
    """One line for the dashboard."""
    if not e["flagged"]:
        return "not flagged"
    parts = [f"{w['column']} = {w['value']:g} (normal {w['compared_with']} flows: {w['normal_median']:g})"
             for w in e["why"]]
    return (f"{e['attack_type']} ({e['type_probability']:.0%} sure), severity {e['severity']} {e['band']}. "
            f"Flagged mainly because: " + "; ".join(parts))
