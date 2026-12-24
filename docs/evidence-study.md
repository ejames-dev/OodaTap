# Evidence-aware fallback: confidence and severity audit

**Development only.** Requiring two corroborating internal destinations reduced Monday's five-minute false alerts by 48/135 (35.6%) without losing a synthetic positive. This is not a deployment recommendation. A single-destination incident or missing byte counts can fail this check. The more conservative review variant keeps all alerts visible while lowering four of seven false intrusion verdicts to suspicious.

## Decision experiment

The [script](../examples/evidence_study.py) repeats the [fallback study](fallback-study.md) using the same pinned inputs, policy, windows and trace labels. It checks baseline and no-fallback alert and intrusion totals against the previous report. No production decision is written back. Host-window severity is ordered as no alert, suspicious, intrusion.

1. Apply the experiment **only** if the fallback raised severity versus the same decision without the boost. This excludes score increases that did not affect triage.
2. Keep baseline severity when a coupled cycle is present or internal action timing is entirely observed or derived. Otherwise use the least direct internal timing quality (estimated or unavailable, including empty evidence). This timing test is about internal actions, not the quality of TLS turns. Missing evidence is not proof that a behavior did not occur.
3. Compare **repeated** (at least two sensitive internal actions with positive byte totals in both directions) with **multi-target** (such actions on at least two distinct destinations). The Zeek adapter may substitute IP byte totals: this is not proof of successful application responses. These features overlap with existing detector inputs and are not independent labels.
4. If the check fails, the strict variant reverts to the no-fallback severity. The review variant caps severity at suspicious and keeps the operational alert. Multi-target review was added after inspecting the strict results. The repeated review rule did not change any Monday totals.

## Public-lab background: CICIDS2017 Monday

Cells show **false alerts / intrusion verdicts**; intrusions are included in alerts. Only the 12 listed internal originators are labeled benign. Windows are correlated and reuse the same capture. See [source, coverage and attribution](cic-monday.md).

| Duration | Active host-windows | Baseline | Repeated | Multi-target | Multi-target review |
| --- | ---: | ---: | ---: | ---: | ---: |
| 5 min | 1,120 | 135 / 7 | 114 / 7 | 87 / 3 | 135 / 3 |
| 15 min | 389 | 79 / 7 | 78 / 7 | 74 / 5 | 79 / 5 |
| 30 min | 204 | 52 / 5 | 52 / 5 | 50 / 4 | 52 / 4 |

The effect shrank to 5/79 (6.3%) and 2/52 (3.8%) fewer false alerts at longer durations. Do not combine windows or infer monitored host-days.

## Confidence interpretation

Six of the 66 five-minute fallback-dependent windows had production confidence ≥0.80 despite the benign day label. Four of these six lacked multi-target support. Of all 66, one had a coupled cycle and 65 had estimated internal timing without a cycle. The operational decision to review 48 windows is **not** 48 severity downgrades: 44 were already suspicious.

The 0.80 cutoff is a descriptive audit bin, not a new alert threshold. Production confidence depends on verdict type. These ordinal review tiers are **not calibrated probabilities**. The public day has no positive labels, and the generated class mix does not estimate prevalence. Do not fit a probability map or pool these populations. This study also cannot separate the value of the timing test from destination diversity: nearly all affected Zeek windows had estimated timing, while no synthetic packet decision depended on fallback.

## Synthetic regression controls

For each adapter, 15 generated autonomous and 15 hybrid positives plus 45 negatives were evaluated as whole traces and in 5-, 15- and 30-minute windows. Count a trace once at peak severity. In the [aggregate report](results/evidence-study.json), keys are seconds (`0` means whole trace); audit counts refer to windows, not trace-level ground truth.

- Both evidence checks and their review variants retained **30/30 operational positives** in both adapters at every duration. PCAP retained 30/30 intrusion verdicts and 0/45 negative alerts. Zeek retained 30/30 intrusion verdicts at five minutes and 18/30 otherwise. The strict checks removed Zeek's one negative alert; the review variants retained it.
- In contrast, removing fallback outright still missed all 30 Zeek positives. Synthetic positives cannot establish sensitivity to single-target activity, missing responses, or different workflows. No new held-out or employee evidence was used.

**Follow-up:** [synthetic stress checks](evidence-stress.md) found missed escalations. Evaluate annotation-only prioritization on independently annotated, authorized development groups including single-target sessions and incomplete observations. Inspect missed escalations and analyst burden by adapter before considering production changes. Probability calibration requires representative outcome labels and separate calibration and evaluation groups.

## Reproduce

Follow the [Monday data precautions](cic-monday.md#reproduce-locally) with Zeek 8.0.12 on PATH and restricted temporary storage. The command accepts only the pinned Monday capture and generates synthetic controls locally.

```bash
uv run --locked python examples/evidence_study.py /restricted/Monday-WorkingHours.pcap > out/evidence-study.json
```

CICIDS2017: I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization”, ICISSP, 2018, [UNB](https://www.unb.ca/cic/datasets/ids-2017.html).
