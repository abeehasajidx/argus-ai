# Severity score: definition

Code: `src/argus/ml/explain.py` (`severity`, `IMPACT`, `band`). Tests: `tests/test_explain.py`.

## What it is

A number from 0 to 100 attached to every **flagged** flow, so an analyst can look at the most
dangerous alerts first. Flows that are not flagged get no severity.

It is a **ranking rule we chose**, not something the model learned, and it has not been
measured against any "true severity" (the dataset has none). It combines two things:

1. **How bad this kind of attack is** (impact), and
2. **How sure the model is that it is an attack at all** (confidence).

## Formula

```
confidence = 0.5 + 0.5 × (p − t) / (1 − t)        clipped to 0.5 … 1.0
impact     = Σ over attack types  P(type) × IMPACT[type]
severity   = round(100 × impact × confidence)
```

- `p` = the detection model's attack probability for the flow; `t` = the alert limit chosen on
  validation (≤ 10 false alarms per 10,000 normal flows). A flow just above the limit gets
  confidence 0.5; a flow the model is certain about gets 1.0.
- `P(type)` = the naming model's probability for each attack type. If the model is unsure
  between, say, Heartbleed (impact 1.0) and DoS (0.6), the impact is the weighted mix, so an
  unsure name gives an in-between severity instead of betting on one guess.

## Impact weights

| Impact | Attack types | Reason |
|---:|---|---|
| 1.0 | Infiltration, Botnet, Heartbleed, Web SQL Injection | attacker inside the network, or data stolen |
| 0.8 | SSH-Patator, FTP-Patator, Web Brute Force, Web XSS | can lead to account takeover |
| 0.7 | DDoS | service outage, from many sources (harder to block) |
| 0.6 | DoS Hulk, GoldenEye, Slowloris, Slowhttptest | service outage |
| 0.4 | Portscan | reconnaissance only; nothing is damaged yet |

## Bands

| Severity | Band |
|---|---|
| 65 – 100 | High |
| 35 – 64 | Medium |
| 0 – 34 | Low |

Examples: a certain Infiltration → 100 (High); a certain SSH brute force → 80 (High); a
certain DoS Hulk → 60 (Medium); a certain port scan → 40 (Medium); a port scan just above the
alert limit → 20 (Low).

## Why these choices

- **Multiply, not add:** an attack type that is dangerous but barely above the alert limit
  should not outrank a certain, moderately dangerous one by much; multiplying lets both parts
  pull the score down.
- **Confidence starts at 0.5, not 0:** every flagged flow already passed a strict alert limit,
  so it should never look harmless only because it is near the limit.
- **Expected impact over the naming probabilities:** the naming model is the weaker stage on
  later traffic (2017 test naming F1 0.84 vs 0.998 on validation), so severity should not bet
  everything on its single top guess.
- **Weights by consequence, in four steps:** compromise / data theft > account takeover >
  outage > reconnaissance, the usual order in incident-response triage. DDoS sits just above
  DoS because many sources are harder to block.

## What it looks like on validation (2017, version 3 models)

- On validation the model is almost always certain (confidence ≈ 1.0), so in practice the
  severity is mostly decided by the attack type it names.
- The 244 false alarms got lower severities than real attacks: median 20; 197 Low, 46 Medium,
  1 High.
- When the name is wrong, the severity follows the wrong name (e.g. a SQL Injection named
  DoS GoldenEye got 76 instead of about 100).

## Limits to say out loud

- The weights are a judgement call; another team could reasonably choose others.
- Severity is per flow. It does not yet consider how many flows the same source sent, or
  whether the target is important; a real system would.
- It can only be as right as the attack type the naming model gives.
