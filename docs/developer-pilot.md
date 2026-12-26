# Phase 2: single-workstation developer pilot

**Proposed, not enrolled.** Test whether an analyst can interpret OodaTap's evidence notes during ordinary development. This is one benign development group, not an employee cohort, an intrusion test, or an independent evaluation. It cannot establish recall, enterprise performance or calibration. Do not create a reserve by splitting one person's sessions.

## Before any observation

Use the [authorization and retention checklist](independent-study.md#before-accepting-data). The responsible owner and participant must agree to the device, applications, time window, third-party exclusions, allowed fields, access, reviewers, withdrawal process and deletion deadline. Stop if any are unclear or the participant withdraws. Keep consent and identity records outside the project. Do not include employer, client or other people's data. **This tool does not record network traffic, inspect a workstation, authorize data use or anonymize input.**

Prefer a pre-approved, purpose-limited offline export from a disposable workspace. The proposed scope is task-only normalized JSONL. Exclude prompts, content, command text, repository paths, credentials and real identities. Use consistent pseudonyms, relative times and policy-equivalent destinations. Do not infer event timings or labels from the detector. If safe exports are unavailable, stop at planning. Do not enable broader monitoring to fill gaps.

## One proposed 30-minute block

Fix the schedule and exclusion rules before viewing any output. Use human-paced tasks, not scripted loops. No production systems or deployment.

| Relative interval | Workload | Task on a disposable project |
| --- | --- | --- |
| 0–10 min | `workstation` | Read the README, edit an example manually and review the diff. |
| 10–20 min | `coding-agent` | Ask an approved coding assistant to make a small local improvement; review it yourself. |
| 20–30 min | `build-install` | Build the example and run its ordinary local tests in an isolated environment. |

Do not generate extra activity to avoid silence. If a task finishes early, preserve the window. Predeclare additional blocks before the study rather than replacing unfavorable results. Keep all repeats in the same group. CI/CD and administration, multiple participants, paired sensors and positive lab exercises are separate future work.

## Metadata-only preparation

Run from the project root. Replace `/restricted/pilot` with an existing private, access-controlled directory outside Git. New outputs never overwrite files. Only the blank template needs no participant data:

```bash
uv run --locked python examples/developer_pilot.py template /restricted/pilot/ledger.json
```

Window IDs are `w` followed by three digits. `start_offset_s` is relative to a common study start. Every window is 600 seconds and overlaps are rejected. Preserve a private copy of the agreed plan; the tool cannot verify prior registration. The default `coverage_scope` is `task-only`: record independently measured coverage of the approved task, **not** time between events. It never contributes host-days. `whole-host` requires separately authorized, independently measured whole-host coverage; it is not part of the proposed desktop pilot.

After an approved session, the custodian enters measured `monitored_seconds` and classifies the window, blind to detector results:

- `active`: fully monitored with eligible normalized events; `silent`: fully monitored without such events. Both require 600 seconds.
- `outage`: less than 600 seconds covered. `excluded`: outside the agreed scope. Do not retain withdrawn inputs; follow the deletion process and invalidate prior reviews and reports.
- `pending`: incomplete; blocks review. Silent, interrupted and excluded windows are counted separately and never treated as true negatives.

Obtain two independent reviews using the approved task record, without detector output. Generate one blank sheet for each reviewer:

```bash
uv run --locked python examples/developer_pilot.py review /restricted/pilot/ledger.json /restricted/pilot/a.json
uv run --locked python examples/developer_pilot.py review /restricted/pilot/ledger.json /restricted/pilot/b.json
```

Each reviewer replaces every `pending` label with `benign`, `uncertain` or `out-of-scope`. Legitimate assistant use can be benign. Leave no free text. A digest binds both sheets to the exact ledger bytes. Reviewers must be distinct people; separate files are not evidence of independence. If only one reviewer is available, stop before producing a manifest. Keep approvals and review history privately.

```bash
uv run --locked python examples/developer_pilot.py check /restricted/pilot/ledger.json /restricted/pilot/a.json /restricted/pilot/b.json
```

The summary contains counts, not identities. Only active windows with two benign labels qualify. No verdicts are computed. Non-active status takes precedence over disagreements in exclusion counts. Missing workload categories block manifest creation. Do not discard or relabel exclusions to meet the target.

## Separate scoring gate

Only after permission for analysis and custodian verification, add `--manifest /restricted/pilot/manifest.json` to the check command. The manifest expects one pre-minimized `wNNN/events.jsonl` per included window relative to its root, and a single approved internal pseudonym `10.0.0.1` for the originating workstation. Verify that this preserves policy classification and does not collide with destinations. The checker neither opens nor creates those exports. The ledger hash does not bind telemetry; separately check export provenance, timestamps, scope and correspondence, then use [lock-study and study](validation-infrastructure.md). Use `validate` for workload breakdowns. Do not submit raw files or private reports in a PR or chat.

After labels are locked, ask an independent analyst to review the same approved sessions with and without [evidence annotations](evidence-annotations.md). Record whether they correctly distinguish missing evidence from negative evidence, whether fallback changed alert status versus severity, and whether the note changed their action. Counterbalance presentation order and document repeated-view bias. Do not treat a single analyst's impressions as an accuracy estimate.

Report included/excluded counts and alerts per workload separately from synthetic and controlled pilots. One participant is one group; expect no bootstrap interval. A silent or otherwise incomplete pilot is a valid feasibility finding, not a reason to collect more data without approval.
