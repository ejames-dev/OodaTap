# What changes when one component is removed?

This development study compares the full engine with four **paired** alternatives. Every comparison uses the same classified host events, detector outputs and default policy. No threshold was tuned, and no held-out session was scored. This is an offline sensitivity test, not a proposal to remove a detector.

## Reproduce

From the development checkout, use the [IoT-23](iot23-pilot.md) and [enterprise lab](enterprise-lab.md) preparation instructions for the last two commands. Each report is also printed to stdout. Choose new output filenames for reruns.

```bash
uv run --locked oodatap ablate --seeds 15 -o out/ablate-synthetic.json
uv run --locked oodatap ablate validation-data/iot23-benign-v1/manifest.json -o out/ablate-iot23-benign-v1.json
uv run --locked oodatap ablate validation-data/enterprise-v1/manifest.json -o out/ablate-enterprise-v1.json
```

Without a manifest, `ablate` uses the five generated classes, base seed 100, and 15 seeds per class by default. A manifest selects development data only. Use `--policy` for a specific YAML file. The report separates adapters; it never emits host IDs, raw events, or group names. `alerts_added`, `alerts_removed`, and `verdict_changes` compare each host-session with its own baseline, not the preceding variant.

## Method

The [study](../src/oodatap/benchmark/ablation.py) runs detection once per input and reruns the [decision rules](../src/oodatap/detectors/engine.py) after masking one component. The remaining weights are **not renormalized**. This measures the deployed decision rules' dependence on a component, not how well a retrained or reweighted model might perform.

- **Sawtooth:** remove growth evidence but retain turn count so removing a detector cannot create missing TLS coverage.
- **Coupler:** remove cross-flow evidence from both the composite and verdict conditions.
- **Kinematics:** remove timing, regularity, handoffs and eligibility for the kinematics-only fallback.
- **Developer suppression:** bypass only the final benign-developer decision. Preserve event classification, destination allowlists and all numeric scores.

An operational alert includes `suspicious_loop` and both intrusion verdicts, as in `validate` and the default ECS export. The legacy `benchmark` binary metric counts only intrusions. Review the verdict transitions as well as binary counts.

## Development results

| Component removed | Synthetic positives alerted / 30 | Synthetic false alerts / 45 | IoT false alerts / 25 | Local job false alerts / 15 |
| --- | ---: | ---: | ---: | ---: |
| None (baseline) | 30 | 0 | 1 | 0 |
| Sawtooth | 30 | 0 | 1 | 0 |
| Coupler | 30 | 0 | 1 | 0 |
| Kinematics | 30 | 0 | 0 | 0 |
| Developer suppression | 30 | 15 | 1 | 3 |

- Removing the coupler downgraded **all 30 synthetic intrusion verdicts** to suspicious loops. Operational recall stayed constant, but intrusion-only recall fell to zero.
- Removing kinematics changed all 15 synthetic hybrid verdicts to autonomous intrusions. It also changed 15 synthetic and 12 local scripted-automation verdicts to benign.
- Removing developer suppression raised alerts on the 15 synthetic coding-agent sessions and the three measured coding-agent jobs. It did not change composite scores.
- Removing sawtooth evidence changed no verdicts here, but reduced mean synthetic composite score from 0.56534 to 0.37476. These cohorts cannot establish that the signal is redundant elsewhere.

## IoT false alert review

The flagged session had no TLS turns. Nine of its 15 action timings were estimated and six unavailable. Kinematics scored 0.70, with scanner regularity 0. The default weighted contribution was 0.25 × 0.70 = 0.175, below the 0.40 suspicious threshold. The low-TLS fallback raised the score to 0.72 × 0.70 = **0.504**, producing `suspicious_loop`. Only removing kinematics cleared it.

This identifies the decision path, **not proof that missing timing caused the alert**. Eighteen of 25 IoT source-IP sessions had at least one unavailable action timing. Before changing the fallback, compare paired packet and flow views with independent labels, including genuine positive sessions with limited telemetry. Neither benign cohort establishes recall or provides a host-day denominator. All positives here are synthetic; repeats and source addresses within captures are not independent users. Keep the held-out workload closed during development.
