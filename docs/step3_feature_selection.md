# Step 3: Remove leaky columns and choose the model's inputs (CIC-IDS-2017)

Owner: Insha Nadeem. Code: `src/argus/pipeline/features.py`, `src/argus/pipeline/leakage_probe.py`.
Tests: `tests/test_features.py`. Input: the clean Parquet from step 2
(`hdfs://namenode:8020/argus/clean/cicids2017`, 2,099,971 rows).

## What "leakage" means here

A column leaks when it tells the model the answer for a reason that will not hold on a real
network. The model then scores very well on this dataset and fails anywhere else. Example:
in this lab almost every attack came from one machine, so "source IP = 172.16.0.1" looks like
a perfect attack detector, but it is just the lab's setup.

## Columns removed

| Column | Why it is removed |
|---|---|
| `id`, `flow_id` | Row number and flow key: identify a row, say nothing about behaviour |
| `src_ip`, `dst_ip` | Lab-specific addresses. Measured: **85.8%** of all attack flows come from `172.16.0.1`, and **98.2%** of flows from that address are attacks |
| `src_port` | Chosen at random by the operating system; can still separate attack runs (alone: 0.60, see below) |
| `timestamp` | Attacks ran at known times; the model would learn the clock. Kept in the data **only** for the time split in step 4 |
| `attempted_category` | Produced by the labelling itself, so it contains the answer |
| `label_raw`, `label`, `attack_type`, `is_attack` | The answers |
| `day` | Storage partition and part of the time, same reason as `timestamp` |

## Two versions, with and without destination port

| Version | Inputs |
|---|---:|
| `with_dst_port` | 83 (dst_port, protocol, 81 flow features) |
| `without_dst_port` | 82 |

`dst_port` is the service being attacked (21 = FTP, 22 = SSH, 80 = web). That is meaningful in
the real world, but it also lets a model shortcut "port 22 means SSH-Patator". Both versions go
to step 5; the choice is made on **validation** data only. There are 5,066 different
destination ports in 2017.

## URG flag columns: kept

Step 1 found that the URG flag columns are non-zero only on Thursday, which could make them a
"day marker". Checked: they are non-zero in **94 flows**, all on Thursday, **93 of them port
scans** and 1 normal. Some nmap scan types set the URG flag, so this is real attack behaviour,
not a day marker. On their own they separate almost nothing (0.50, see below), so they cannot
act as a shortcut. Kept.

## Leakage probe: each column alone

For every input column we measured how well **that column alone** separates attacks from
normal traffic (ROC-AUC, direction-free: 0.5 = useless, 1.0 = perfect). No model is trained;
this only screens columns for suspicious shortcuts. Our warning level was 0.95.

**Result: no input column reaches 0.95.** The strongest:

| Column | Alone |
|---|---:|
| rst_flag_count | 0.901 |
| fwd_seg_size_min | 0.849 |
| packet_length_min | 0.814 |
| fwd_packet_length_min | 0.813 |
| protocol | 0.812 |
| bwd_packet_length_min | 0.811 |
| fwd_init_win_bytes | 0.790 |
| dst_port | 0.786 |
| syn_flag_count | 0.776 |
| fwd_packet_length_mean | 0.768 |

These make sense: port scans and DoS floods get many TCP resets (RST) and send tiny or empty
packets, so reset counts and minimum packet sizes are high-signal, but none is perfect alone.

Six columns separate nothing on their own (0.50): `fwd_urg_flags`, `bwd_urg_flags`,
`urg_flag_count`, `icmp_code`, `icmp_type`, `subflow_bwd_packets`. None is constant over the
whole dataset. **We keep them**: a column can be useless alone and useful in combination, and
choosing columns from statistics on all the data would mean the test set influenced the model.
The tree models in step 5 simply ignore columns that do not help.

**What the probe does not show:** it is not a performance result. It used every row and no
model. Combinations of columns can still leak; the real checks are the time split (step 4),
the duplicate removal across splits (step 4), and the 2018 to 2017 test (step 6).

## Results in short

- 7 identifier/time columns and 4 answer columns are never given to the model; a test fails if
  any of them reaches the inputs.
- 83 inputs with destination port, 82 without.
- No single input column gives away the answer (strongest 0.901).
- One change to step 2's code: Spark's result-size limit was raised to 4 GB so the probe can
  collect the 2017 features (about 1.1 GB) into pandas.

## How to run

Inside the Jupyter container, from `work/argus-ai`:

```
export PYTHONPATH=src:/usr/local/spark/python:/usr/local/spark/python/lib/py4j-0.10.9.7-src.zip
python -m pytest -q tests
python -m argus.pipeline.leakage_probe outputs/step3_2017/leakage_probe.json
```

## What the teacher may ask

- **Why remove IP addresses?** One lab machine sent 85.8% of the attacks. A model using IPs
  learns that machine, not attacks, and would be useless on another network.
- **Why keep the timestamp at all?** Only to split the data by time (step 4). It is never an input.
- **Why test with and without destination port?** It is a useful real-world signal but can be
  a shortcut; we compare both honestly on validation data.
- **Isn't 0.90 for one column suspicious?** Below our 0.95 warning level, and explainable: scans
  and floods cause TCP resets. It is a strong signal, not a leak of the label.
- **Why not drop the useless-looking columns?** Choosing columns from all the data would let the
  test set influence the model; trees ignore unhelpful columns anyway.
