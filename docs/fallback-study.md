# Fallback and window sensitivity — development study

**Do not remove fallback or require a coupled cycle for every alert.** Both experiments missed every synthetic positive in the Zeek view. The same scenarios looked perfect through the packet adapter. Packet-only testing would have hidden this regression. No policy, detector, or production adapter changed.

## Decision experiments

The [study script](../examples/fallback_study.py) holds detector evidence fixed within each host-window. For each baseline it compares six outcomes:

- **Baseline** uses the unchanged default engine. An alert includes suspicious loops and both intrusion verdicts.
- **No fallback** replays only the final decision with the minimum-turn value set to zero in a private policy copy. Nonnegative turn counts cannot trigger the low-turn boost. The original kinematics score still contributes its usual weight. No feature extraction uses this copy.
- On each of those two decisions, **intrusion cycle** caps severity at suspicious if there is no coupled cycle. **Alert cycle** instead removes the alert in that case. Neither test modifies detector evidence or equates an absent observable cycle with proof of benign activity.

Use non-overlapping UTC windows, assigning each event once by its start timestamp. Reset state at boundaries and include partial windows. Comparisons within a duration are paired. Across durations both the denominator and the available context change. No live notification rate or monitored host-day estimate is implied.

## Monday background

Same [CICIDS2017 Monday](cic-monday.md) capture, twelve listed internal originators, Zeek connection + SSL view, and day-level benign label. The script checks the input hash, policy digest, event counts, originator coverage, and five-minute verdict breakdown. Entries below are **operational false alerts / intrusion verdicts**. Intrusions are a subset of alerts.

| Window | Active host-windows | Baseline | Intrusion cycle | Alert cycle | No fallback | No fallback + intrusion cycle | No fallback + alert cycle |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 5 min | 1120 | 135 / 7 | 135 / 1 | 66 / 1 | 69 / 1 | 69 / 1 | 65 / 1 |
| 15 min | 389 | 79 / 7 | 79 / 2 | 55 / 2 | 65 / 2 | 65 / 2 | 54 / 2 |
| 30 min | 204 | 52 / 5 | 52 / 3 | 41 / 3 | 48 / 3 | 48 / 3 | 41 / 3 |

The baseline alerted on **12.05%, 20.31%, and 25.49%** of active host-windows respectively. Longer windows yielded fewer decisions and fewer alerts in absolute terms but a larger share of those decisions alerted. This does not establish which duration minimizes analyst workload. All three views reuse the same day.

Removing the fallback reduced false alerts by 66/135 (48.9%) at five minutes, 14/79 (17.7%) at fifteen, and 4/52 (7.7%) at thirty. The most restrictive combination still left 65 five-minute false alerts, so fallback is not the only source. An intrusion-only gate kept all operational alerts by design. Its five-minute reduction from seven to one intrusion verdict must be weighed against the severity losses in the synthetic controls below.

## Synthetic regression controls

The same 75 generated traces as the [adapter study](adapter-study.md): 15 per class, base seed 100. Each trace is written to PCAP and read either directly or through offline Zeek. Truth applies to the trace, not each window. Count each trace once at its highest observed severity. In the [aggregate results](results/fallback-study.json) keys are window seconds; `0` means unwindowed. Positive groups identify the **expected** scenario, not the predicted intrusion subtype.

| Synthetic view | Baseline alerts on positives | Baseline intrusion verdicts on positives | Baseline alerts on negatives |
| --- | ---: | ---: | ---: |
| Zeek, whole trace | 30/30 | 18/30 | 1/45 |
| Zeek, 5 minutes | 30/30 | 30/30 | 1/45 |
| Zeek, 15 or 30 minutes | 30/30 | 18/30 | 1/45 |
| PCAP, every duration and whole trace | 30/30 | 30/30 | 0/45 |

- **Zeek:** For every duration, removing fallback or applying the alert-cycle gate yielded zero positive alerts and zero negative alerts. Intrusion-cycle gating alone preserved the baseline operational counts but left **zero** intrusion verdicts. The two combinations without fallback also yielded no alerts.
- **PCAP:** All six variants gave the same aggregate counts at every duration. This was an exploratory control prompted by the Zeek regression, not independent confirmation.
- Across unwindowed positives, all 30 Zeek traces had fewer than four sawtooth turns and no coupled cycle. All 30 packet traces had at least four turns and at least one coupled cycle. Flow summaries do not preserve individual encrypted turns. The simplified generated packets are not evidence of real-world sensor performance.
- Five-minute Zeek windowing changed the hybrid group's peak intrusion count from 3 to 15 of 15. This is not proof of better hybrid recognition or handoff timing. A peak across more windows provides more opportunities for a high score.

## Reproduce

Use the [original Monday access and storage precautions](cic-monday.md#reproduce-locally), Zeek 8.0.12 on PATH and the locked environment. Run from the repository root. Only the digest-pinned public capture and generated controls are inputs. The script does not take an enterprise or reserve manifest.

```bash
uv run --locked python examples/fallback_study.py /restricted/Monday-WorkingHours.pcap > out/fallback-study.json
```

CICIDS2017 attribution: I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization”, ICISSP, 2018, [UNB](https://www.unb.ca/cic/datasets/ids-2017.html).
