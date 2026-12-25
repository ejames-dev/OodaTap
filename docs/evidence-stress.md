# Single-target and incomplete-evidence stress study

**Do not adopt the strict gate or automatic severity downgrade.** The [original development comparison](evidence-study.md) retained all synthetic positives, but it did not test how the decision rules behaved under limited coverage. In the single-target Zeek projection, the strict multi-target rule lost every positive alert. Its review counterpart kept every alert but downgraded every baseline intrusion. Preserving the alert count does not preserve urgency.

## Scope

These are synthetic sensitivity checks, not lab observations. The [script](../examples/evidence_stress.py) regenerates the prior 75 synthetic whole traces (15 autonomous positives, 15 hybrid positives, 45 negatives), using the same seeds and PCAP and offline Zeek adapters. It checks the unmodified results against the earlier report. Each projection starts from the original normalized events, before recomputing all three detectors. Neither live traffic nor the reserve is an input.

- **Single target:** collapse internal action destinations to the first internal destination, retaining event order, ports and timings. This is a topology projection, not an independently observed single-target session.
- **Missing response counts:** use zero as a stand-in for unavailable internal response byte totals. The schema does not distinguish this from genuine zero bytes. It is not packet loss simulation.
- **Timing unavailable:** mark internal action timing quality unavailable without changing timestamps. This tests provenance handling, not missing or delayed events.
- **Combined:** apply the three changes together. TLS events and other action classes are untouched.

## Findings

Each cell is **positive traces alerted / positive traces classified as intrusion**, out of 30. Intrusion verdicts are a subset of alerts. Compare each variant with the baseline **on that same input**. All variants run only in the study.

| Synthetic Zeek projection | Baseline | Strict repeated | Strict multi-target | Review repeated | Review multi-target |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original | 30 / 18 | 30 / 18 | 30 / 18 | 30 / 18 | 30 / 18 |
| Single target | 30 / 18 | 30 / 18 | 0 / 0 | 30 / 18 | 30 / 0 |
| Missing response counts | 29 / 0 | 0 / 0 | 0 / 0 | 29 / 0 | 29 / 0 |
| Timing unavailable | 30 / 18 | 30 / 18 | 30 / 18 | 30 / 18 | 30 / 18 |
| Combined | 29 / 0 | 0 / 0 | 0 / 0 | 29 / 0 | 29 / 0 |

The missing-count baseline already lost one autonomous positive and all 18 intrusion verdicts relative to the original. Review-only rules did not recover those losses. Removing fallback altogether produced zero Zeek positive alerts across cases. On all five Zeek projections, baseline and review variants alerted on one of 45 negatives; both strict variants and no fallback alerted on none. Every PCAP variant retained 30/30 positives as intrusions and zero negative alerts. These repeated views and projections are paired, not new independent labels. No measured host-day or field-performance claim follows.

**Next decision:** preserve production scoring and severity. Evaluate uncertainty as an additional annotation, not a reason to hide or lower an alert. Check annotation usefulness with independent reviewers and retain missed escalations as a separate measure. Do not fit confidence probabilities from these controls.

## Reproduce and evaluate independent development inputs

From the project root with Zeek 8.0.12 on PATH:

```bash
uv run --locked python examples/evidence_stress.py > out/evidence-stress.json
```

[Aggregate synthetic report](results/evidence-stress.json). Loss counts compare the same observation before and after the decision rule. A lost intrusion can include a lost alert; do not add the two columns. Repeated runs produced byte-identical reports.

**Independent results pending.** Only after [study approval and preflight](independent-study.md), the custodian can run the separate unmodified lab path in restricted storage:

```bash
uv run --locked python examples/evidence_stress.py --authorized-development /restricted/study/manifest.json
```

The manifest must be `authorized-lab`, with positive and negative development labels. The origin field alone does not grant authorization. Session selection checks both splits' file metadata and isolation; only development telemetry is analyzed. Use matched benign and positive lab sessions with independently reviewed labels and known coverage. The output counts whole host-sessions separately per adapter and binary label. Zero, one and multiple internal destination groups describe **observed** coverage, not ground truth. Flags for zero response bytes and unavailable timing overlap those groups and each other. Do not add strata to totals. A zero byte observation does not prove missing data. No intervention is applied to lab inputs. Keep small cells and study outputs private pending disclosure review.
