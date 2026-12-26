# Independent evaluation protocol — proposal v1

**Not frozen. No authorization to collect or score data.** The existing pilots remain separate development evidence. Keep the public IoT holdout closed. Use the [manifest v1 guide](validation.md) for field names. The procedure below is stricter than the general validator.

## Before accepting data

1. A responsible custodian must approve scope, purpose, lawful basis, devices, services, participants, review roles, access, retention deadline and deletion procedure in writing. For employee sessions require informed, voluntary opt-in, a stop mechanism and a withdrawal contact. Exclude unconsenting parties. Do not use scores to evaluate employees. If access or retention is unclear, stop.
2. Prefer existing approved metadata exports. No live collection is part of this workflow. Omit content, prompts, command text, keys, cookies and identities. Minimize destinations and timestamps while preserving policy categories and time differences across views. Raw packets may contain payloads: allow them only under separate explicit approval in a restricted offline environment. Otherwise evaluate only approved views and state the limitation.
3. Store inputs and private manifests outside Git in encrypted, access-controlled storage. Separate the identity mapping and consent log from analysts. Keep exports, temporary logs, labels and backups on the deletion schedule. Record deletion and withdrawals privately. Revoke affected manifests and derived reports before reuse; never substitute new sessions into a frozen comparison.

## Study design

| Manifest | Independent evidence | Primary question |
| --- | --- | --- |
| `consented` | Participant-confirmed, human-paced benign sessions, reviewed against an approved task record | How often does each adapter alert during routine work? |
| `authorized-lab` | Independent lab run sheet and timestamped control-state log, including matched benign controls | Does each adapter alert on the labeled sessions, and when does it detect changes of control? |

- Preselect non-overlapping monitoring windows independent of activity or alerts. For the employee cohort cover coding-agent use, builds/installation, administration, CI/CD and workstation background. Record actual monitored seconds per negative host, excluding outages; never infer exposure from first and last events. Log silent windows separately; the current evaluator requires observed hosts. Do not count silence as a true negative or mix its time into the observed rate.
- Two reviewers, blind to detector outputs, must agree on host-session labels. Legitimate agent use is not a positive. Require an independently documented in-scope agent-driven intrusion exercise for a positive. Conventional intrusions alone do not qualify. Resolve discrepancies before scoring; report unresolved/excluded counts. Keep exact transition times, direction, clock alignment and uncertainty in a separate restricted ledger; manifest v1 does not encode transitions.
- Link repeated participants, devices, workload instances, near-duplicates and exports into indivisible groups. Allocate whole groups before inspection to development or held-out, balancing workload coverage. Use separate people or environments for the reserve. A custodian retains the reserve and checks for cross-manifest duplication. Never use different views of one session as independent samples.
- Before enrollment, specify window length, target precision, minimum independent groups and exposure, stopping rule and how to handle missing views. Justify targets from independent pilot variability. Do not stop once a favorable result appears. If the available groups are insufficient, report descriptive results only.

## Metadata-only preflight

For a single-workstation feasibility study use the [developer pilot workflow](developer-pilot.md). It does not create a reserve or replace the multi-group preflight below.

Have the custodian run this in the private environment, once per enterprise manifest:

```bash
uv run --locked python examples/check_study_plan.py /restricted/study/manifest.json
```

It reads only manifest bytes, not referenced telemetry. It checks the schema, disjoint group IDs and lexical source paths, matching adapter and workload sets across splits, negative coverage fields, and the required labels for each cohort. It returns aggregate counts and an exact-byte manifest digest. Keep even this output private. It does **not** verify consent, label truth, sample size, overlap in time, aliases/symlinks, underlying file content, or capture quality. The custodian must review those separately, including implicit Zeek SSL sidecars. A pass is not a freeze or permission to run `--held-out`.

## Freeze and reporting gate

Before any held-out run, require dated sign-off from the custodian and an independent reviewer on:

- Corpus version, private file checksums including sidecars, group allocation, exclusions, exposure accounting and clock audit.
- Exact commit, lockfile, policy and sensor configuration digests, input transformations and commands. Record the primary adapter and fixed enrollment targets. Keep the signed record outside Git.
- Per-cohort, per-adapter outcomes: confusion matrix, precision, recall, F1, and false alerts per 1,000 measured benign host-days. Count suspicious loops and both intrusion verdicts as alerts; report intrusion-only counts separately. Undefined metrics are null. No recall claim from a benign-only cohort. Report missing/extra hosts and exclusions; fail paired validation on mismatches.
- For transitions use one-to-one matching within ±5 seconds, reporting direction, misses, extras and absolute timing error among matches. Exclude uncertain clock intervals by a predeclared rule; report their number. For uncertainty, predefine group-level resampling and treatment of undefined replicates. Do not present a zero-event bootstrap interval as proof of zero risk. Transition scoring and uncertainty analysis need separate verification before freeze.

Run the frozen analysis once. Record failures and deviations; never tune against that reserve. Review small cells and all outputs for disclosure before publishing aggregates. Report nulls, coverage failures and unfavorable outcomes alongside favorable ones.

## Public-source screening

Publisher documentation reviewed; the subsequent Monday study below used a researcher-supplied capture. Recheck terms for the intended use before import.

| Candidate | Rights and evidence | Decision |
| --- | --- | --- |
| [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) | UNB provides research access and requests citation of Sharafaldin, Lashkari & Ghorbani (2018). No redistribution assumed. Monday is documented as benign generated background. | [Public-lab Monday replay](cic-monday.md) completed via Zeek; not employee data. |
| [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) | Citation and [AWS dataset link](https://registry.opendata.aws/cse-cic-ids2018/) required for use or redistribution. Includes generated background, packet captures and system logs. | Alternative public-lab comparison. Generic attack labels do not identify agent control. |
| [LANL Unified Host and Network DataSet](https://csr.lanl.gov/data/2017/) | LANL publishes a copyright waiver to the extent possible. Enterprise host and router records, not paired packet captures. | Possible descriptive coverage study only. No basis to mark all sessions benign or infer agent transitions. |
| [Nebius SWE-agent trajectories](https://huggingface.co/datasets/nebius/SWE-agent-trajectories) | CC BY 4.0 with underlying repository and model conditions noted by the publisher. Task records, not paired network observations. | Context for workload selection only. Do not create artificial network traces and call them independent evidence. |

None of these sources supplies paired network observations and independent agent-control labels for the primary positive evaluation. The next dependency is an authorized lab partner and a separate consented benign cohort.

## Intake checklist and current blockers

- **CICIDS2017 Monday:** the [publisher download form](https://cicresearch.ca/CICDataset/CIC-IDS-2017/) requires personal and institutional details. The researcher must complete it directly. The researcher supplied Monday for the [development replay](cic-monday.md). Use only an authorized original Monday PCAP, not a renamed CSV or unofficial mirror. Record retrieval date, file size and SHA-256 privately, verify any publisher checksum and establish timestamp zone and packet completeness. Check memory headroom before replay: the packet reader now streams frames but retains flow state and events. If necessary use a separately documented offline Zeek conversion and report it as Zeek only. Verify the benign scope against published profiles before assigning labels. Report ambiguous sources rather than treating all observed addresses as benign. No monitored host-day denominator from calendar dates. Cite I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization”, ICISSP, 2018. Do not redistribute the capture.
- **Lab custodian:** provide a scope decision and a count of independent environments, control-only windows, human→agent and agent→human transitions, paired views, clock bounds and excluded sessions. Use a separate development ledger below. Keep signed records, raw traces and reserve labels with the custodian.
- **Employee custodian:** confirm voluntary participation, allowed exports and deletion date before intake. Supply only aggregate feasibility counts by workload, independent group and measured exposure for planning. Do not send participant names, traffic or consent records through the issue tracker or PR. No employee control ledger is requested.

## Development control ledger v1

The following is a fictional example. The custodian replaces the digest with the SHA-256 of the exact manifest bytes. Session keys are **one-based positions in the full manifest**, including any intervening reserve entries. Only development keys may appear. Include every development host exactly once, using the same private pseudonyms as the manifest. Use `changes: []` for verified no-change controls; unknown is not equivalent to no change.

```json
{
  "schema_version": 1,
  "split": "development",
  "manifest_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "sessions": {
    "1": {"192.0.2.10": {
      "start": 1000, "end": 1200, "clock_error_s": 0.25,
      "initial": "human_operator",
      "changes": [{"timestamp": 1080, "to_regime": "autonomous_agent"}]
    }}
  }
}
```

Use independently recorded transfer of control, not the first observed network action. Align clocks from external synchronization records before review. All times are epoch seconds on the same clock as the telemetry. The custodian verifies complete windows and clock bounds. The proposed development rule excludes entire host-sessions with worst-case relative clock error above 1 second across any paired view. Exclude ambiguous ownership or unknown clock bounds before manifest creation and report those counts separately. Do not move timestamps to improve agreement.

```bash
uv run --locked python examples/evaluate_transitions.py /restricted/study/manifest.json /restricted/study/development-ledger.json
```

The script accepts `authorized-lab` and synthetic test fixtures only. It checks manifest identity, complete ledger coverage and chronological state changes. It checks file paths for both splits but analyzes development inputs only with the repository default policy. Observed event starts and predictions must fall in `[start, end)`. This does not prove continuous coverage. Use immutable inputs. Keep the output restricted pending disclosure review.

Per host-session and adapter, maximize chronological one-to-one matches within ±5 seconds inclusive, then minimize total absolute error. Wrong directions count as timing matches but reduce direction accuracy. Extra predictions on no-change controls count against precision. Pool counts within each adapter, never across views; timing MAE and direction accuracy use only matched pairs. Empty denominators yield null. No trace-level alert is required for inclusion. The implementation reuses the benchmark matcher; independence must come from the labels and cohort, not a second implementation.

**Freeze status: blocked.** No eligible independent data or reviewer signatures yet. Before signing, verify sample targets, disjoint groups, clock exclusions, uncertainty implementation and reproducibility on development data. This script has no held-out mode.
