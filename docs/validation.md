# Independent validation: local workflow

This is development work for v0.2.0, not part of the v0.1.1 release. `oodatap validate` reads labeled files through the same adapters and engine as `analyze`. Unlike `benchmark`, it never generates evaluation data. The [bundled manifest](../examples/validation.json) only tests the plumbing.

## Try the synthetic example

```bash
uv sync --locked --dev
uv run oodatap validate examples/validation.json
```

The expected PCAPNG matrix is **2 TP, 3 TN, 0 FP, 0 FN**. The host-day rate is `null`: the fixture has no independently measured exposure. These counts do not estimate field performance.

## Public background corpus

The [IoT-23 pilot](iot23-pilot.md) uses independently labeled benign device traffic. It is a separate `public-lab` cohort, not part of the synthetic suite or a substitute for consented developer sessions. Its offline importer fixes the development and held-out group assignment before scoring.

## Controlled enterprise workloads

The [enterprise lab](enterprise-lab.md) runs five types of real jobs against disposable loopback services. Its `controlled-lab` results are kept separate from public data and consented users. All repetitions stay in the development split.

## Prepare a private corpus

1. Use only data you are authorized to process. Keep the consent record, capture scope, retention deadline, and label review history in a separate controlled location. `origin` records a declaration, not proof of permission.
2. Work outside the checkout or under the git-ignored `validation-data/` directory. A Git ignore rule is not access control. Do not commit raw files, private manifests, or re-identification keys. Pseudonymize consistently across views and labels, preserving the network and policy distinctions needed for evaluation.
3. Before seeing any verdicts, assign each host a binary label using independent records (for example, an approved lab run sheet). Use unbiased monitoring intervals, including benign background activity. Record actual coverage per host, excluding downtime. Avoid overlapping windows. Do not use event span as a substitute for monitored time.
4. Assign all related sessions, alternate exports, and repeats to the same pseudonymous `group` and split. Reserve `held-out` for the final evaluation. Freeze the corpus revision, policy, software commit, and label definitions before opening it. The evaluator does not enforce one-time access or recognize copied or transformed files under new names.

### Manifest v1

Create a JSON file in the private corpus root. For example, this **illustrative** session describes two views of one authorized benign workload; replace all values with reviewed metadata before use.

```json
{
  "schema_version": 1,
  "origin": "consented",
  "sessions": [{
    "group": "cohort-01",
    "split": "development",
    "sources": {
      "pcapng": "run-01/traffic.pcapng",
      "zeek": "run-01/zeek/conn.log"
    },
    "hosts": {
      "192.0.2.10": {"expected_alert": false, "monitored_seconds": 3600}
    }
  }]
}
```

- Use one `origin` per manifest: `synthetic`, `public-lab`, `controlled-lab`, `consented`, or `authorized-lab`. Do not combine these populations.
- `group` accepts letters, digits, underscores and hyphens. `split` is `development` or `held-out`. Both splits are checked for reused group IDs and resolved input paths. All declared files must exist; only selected sessions are analyzed.
- Optional `workload` is one of `coding-agent`, `build-install`, `administration`, `ci-cd` or `workstation`. Assign it to every session in the selected split or none. The `by_workload` section of the report breaks down adapter results by category without counting sessions twice in the totals. It is empty for uncategorized manifests.
- `sources` maps `pcap`, `pcapng`, `zeek`, `suricata`, or `jsonl` to unique paths relative to the manifest directory. A sibling Zeek `ssl.log` is read automatically. Use separate directories per session. Paths must resolve inside the corpus root.
- Each source must represent the same time interval and same hosts within a session. Use the same set of adapters for all sessions in a split. Keep unpaired data in a separate evaluation. A mismatch between labels and observed source IPs stops the run rather than silently dropping hosts. Investigate and record coverage failures before interpreting results.
- `hosts` uses the exact source IP strings emitted by the adapters. `expected_alert` must be a JSON boolean. Optional `monitored_seconds` must be positive. Duplicate JSON keys and unrecognized fields are rejected.

## Evaluate and interpret

```bash
uv run oodatap validate validation-data/manifest.json --policy policies/default_policy.yaml --out out/development.json
# Only after freezing the policy and evaluation plan:
uv run oodatap validate validation-data/manifest.json --policy policies/default_policy.yaml --held-out --out out/held-out.json
```

The CLI prints aggregate JSON and optionally writes a **new** file. It does not overwrite previous results. Save the exact command, commit, policy and corpus revision privately with the report. Results omit paths, host addresses, group IDs, and raw events. Small counts can still be identifying; review before sharing.

Each adapter gets its own matrix. Each host contributes one decision per session. The positive prediction is the engine's `alerting_hosts` decision, including suspicious loops and both intrusion verdicts, consistent with default ECS export. The legacy synthetic benchmark counts only intrusion verdicts. Do not compare the two definitions directly.

- Precision = TP / (TP + FP). Recall = TP / (TP + FN). Empty denominators yield `null`.
- Benign host-days = sum of monitored seconds for **negative labels only** / 86,400.
- False alerts per 1,000 benign host-days = 1,000 × FP / benign host-days. Missing coverage on even one negative host, or no negative hosts, makes both exposure and rate `null` for that adapter. Positive exposure never dilutes the rate.

This is a batch host-session rate, not a count of live notifications. Repeated views of one session never increase another adapter's denominator. See the [development ablation study](ablation.md) for paired detector comparisons. Additional independent cohorts, transition-level labels and a published held-out evaluation are still pending.

For proposed enterprise cohorts, see the [independent evaluation protocol and metadata-only preflight](independent-study.md). The protocol is not frozen.

For development input locks, severity regression gates and group bootstrap intervals, see [reproducible development studies](validation-infrastructure.md).
