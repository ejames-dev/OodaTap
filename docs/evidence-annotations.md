# Reading evidence annotations

Use `--annotate-evidence` to see why a host may need closer review without changing its verdict. For example:

```bash
uv run --locked oodatap analyze examples/sample_traces/mixed_enterprise.pcapng \
  --annotate-evidence --html out/annotated.html --ecs-out out/annotated.jsonl
```

The console and HTML show **Evidence context** for each host. ECS adds `oodatap.evidence_annotation` to each exported record, including the JSON embedded in the timeline. The default ECS file still includes only alerts; `--include-benign-ecs` includes all hosts. Existing reports contain network identifiers, so keep them in approved storage. The new note contains counts and explanations, not additional host or destination identifiers.

## What to check

- `fallback_changed_score`, `fallback_changed_verdict`, `fallback_changed_alert`: did the boost change the rounded composite, the verdict label, or whether the host alerted? These are different questions. A suspicious loop promoted to intrusion still counts as an alert in both decisions. `verdict_without_fallback` is explanatory only. The comparison reuses the same detector evidence and a private copy of the analysis policy, disabling the low-turn boost only at the final decision step. It does not change the detector's view of the traffic.
- `internal_timing`: counts by provenance for internal actions, omitting zero-count categories. An empty object means no such actions, not complete coverage. The existing `evidence_quality` summary covers all actions, not just internal ones.
- `internal_zero_response_bytes`: check whether the exporter provided byte totals. A zero can represent a genuine zero or unavailable data. `sensitive_two_way_actions` and `sensitive_two_way_targets` count policy-sensitive internal actions and distinct destinations with positive byte counts in both directions. These are not proof of successful application responses.
- `tls_bursts` and `coupled_cycles`: a zero describes the available input, not the absence of activity. Check sensor coverage before interpreting such an alert. `explanations` contains human-readable context; use the typed fields for automation.

The notes are **not a confidence probability or a new priority**. Do not automatically suppress single-target activity or downgrade alerts for incomplete evidence. The [synthetic stress study](evidence-stress.md) found both strategies could conceal important decisions. This feature does not alter scoring, confidence, alert membership, severity, or `--fail-on-alert` behavior.
