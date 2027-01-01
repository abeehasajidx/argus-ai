# Argus AI: known flaws, what we fixed, what is left

Updated after step 6b. "Fixed" means measured on data the fix was not chosen on.

## Fixed

| Flaw | Found in | Fix | Measured effect |
|---|---|---|---|
| 117 false alarms per 10k on the 2017 test | step 5 v1 | botnet check-ins relabelled as attacks (v2) | 14.1 per 10k |
| Limit set on other days than it is used on | step 5 v2 | normal traffic split inside each day (v3) | 2.3 per 10k (second look at a seen test) |
| "Why flagged" compared with the wrong normal | step 5 | normal values per protocol | reasons match the flow's protocol |
| Sampling weight could become a model input | step 6 (before running) | excluded + unit test | no leak |
| 2018 split ran out of memory | step 6 | slim-table split, identical to 2017 row for row | runs on 63 M rows |
| Model useless on another lab (recall 2 %) | step 6 A | train on both labs (C), or add 0.1-1 % labelled local flows | recall 0.995-0.9998 on 2018 test |
| Limit exceeded on some days (up to 13.4 per 10k) | step 6 C | strictest per-day limit | worst 2018 test day 10.3, 1 day above 10 |
| No error bars | step 6 | 95 % Wilson intervals | in all step 6b tables |

## Tried and did not work

| Idea | Result |
|---|---|
| Remove the two TCP window columns (lab fingerprints) | no better across labs |
| Rescale columns by each network's normal traffic | worse across labs |
| Anomaly detector on normal traffic only | finds almost nothing at 10 false alarms per 10k |

## Left (cannot be fixed with this data, or not worth the risk)

| Limit | Why it stays | What we say |
|---|---|---|
| Unseen network without any local labels | all three label-free ideas failed | the system must be trained or retrained with some labelled traffic from the network it protects |
| Brand-new attack types | every test attack type (except 2017-only ones in cross tests) was seen in training | we cannot claim detection of new attacks |
| 2017 Botnet: 74 of 244 found | missed flows are failed connections with no payload, identical to normal failed connections | per-flow detection cannot see them; it would need "this host contacts the same server every few seconds" (host behaviour over time), which is future work |
| Naming slow DoS tools and botnet vs portscan | the flows look alike | dashboard shows "DoS (slow HTTP)" as one group |
| Web attacks, Infiltration, Heartbleed | 1 to 52 test flows each | counts, not percentages |
| Scores above 99 % inside one lab | part of it is lab artefacts (for example TCP window defaults) | same-lab scores are an upper bound |
| The false-alarm limit | one 2018 test day at 10.3 per 10k | a limit is a target, not a guarantee |
| Official 2017 score is v1 | v2/v3 fixes were chosen after seeing the test | v1 is official; v2/v3 and step 6 are the improvement story |
| Demo is a replay | no live network in the lab | said on the dashboard: replay, judged after the flow ends, alerts only, never blocks |
