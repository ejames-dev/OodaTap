# Reproducible development studies

These tools are for **development**, not authorization to collect data, freeze a final protocol or score a reserve. See [manifest v1](validation.md) and the [independent study proposal](independent-study.md). No held-out option exists for these commands.

## Inspect a large capture before analysis

```bash
uv run --locked oodatap scan-capture examples/sample_traces/mixed_enterprise.pcapng
```

This reports file bytes, supported frame count and captured frame bytes. It reads PCAP or PCAPNG records in file order without building flows, extracting payloads to disk or computing verdicts. PCAPNG supports enhanced and simple packets; other block types are skipped after framing checks. This is not a comprehensive file validator or proof of lossless capture. Use only on approved inputs.

`analyze` and `ingest` use the same incremental frame reader. It rejects truncated records, invalid block lengths or trailers, and classic packet payloads or PCAPNG blocks larger than 16 MiB. Earlier readers could silently accept a prefix. **Full analysis is not constant-memory:** it retains flow state and normalized events. Frame scans retain a buffer, current records and the current section's interface table. For large studies, budget separately for flow reconstruction, detection and reports; do not split captures arbitrarily and assume equivalent decisions.

**Local check:** the `scan-capture` CLI counted all 11,709,971 frames of the [Monday capture](cic-monday.md) (10,822,507,416 file bytes, 10,433,095,588 captured frame bytes), matching the earlier capinfos count. One Linux run took 74.87 seconds with 51,568 KiB peak process RSS under `/usr/bin/time`. This is hardware- and cache-dependent, not a full detector benchmark. No new Monday verdicts were computed.

## Pin inputs and compare two builds

These commands work on the shipped synthetic fixture. Use new names on each run. For private work use restricted storage instead of the example `out/` directory; lock files, fingerprints, aggregate reports and console output are sensitive.

```bash
uv run --locked oodatap lock-study examples/validation.json -o out/inputs.lock.json
uv run --locked oodatap study examples/validation.json --lock out/inputs.lock.json -o out/baseline.json
# Repeat on a candidate checkout, keeping the same inputs, lock and effective policy.
uv run --locked oodatap study examples/validation.json --lock out/inputs.lock.json --allow-version-change -o out/candidate.json
uv run --locked oodatap compare-studies out/baseline.json out/candidate.json
```

Pass the same `--policy` to `lock-study` and both `study` runs if using a custom policy. No scoring occurs at lock creation. SHA-256 fingerprints cover:

- the entire manifest byte-for-byte, including reserve declarations, labels and groups;
- selected **development** file contents and automatic Zeek SSL sidecar presence/content (never reserve telemetry contents);
- the parsed policy including defaults; and
- the baseline package's Python source tree, package and Python versions, and NumPy, Pydantic and PyYAML versions.

`study` checks these before and after evaluation and fails on drift. Only `--allow-version-change` permits a different runtime fingerprint; data, effective policy and method must still match. Paths for both splits are validated as in `validate`. Use immutable snapshots, not files being written. The lock is not a signature, access control, custody record or complete environment image. Save the trusted lock, exact commit, `uv.lock`, operating environment, sensor settings and commands separately. No host addresses, group names, timestamps or record contents are exported in the study report.

## Read the report

One operational alert decision per host-session, separately per adapter. Suspicious loops and intrusion verdicts count as alerts. `positive_intrusions` and `negative_intrusions` are intrusion-only subsets of TP and FP respectively. Precision, recall and F1 (`2 TP / (2 TP + FP + FN)`) are null with empty denominators. The [exposure rules](validation.md) still apply: missing negative monitoring time makes the rate unavailable, even if some resamples could estimate it.

Each interval uses the 2.5th and 97.5th percentiles of a deterministic cluster bootstrap (seed 1729, 2,000 draws). Sample as many **groups** as observed with replacement, carrying all their sessions and labels together. Recompute pooled metrics, not a mean of group rates. Each adapter uses the same sequence of group draws. Only defined replicates contribute. The report gives `valid_draws` and a null interval when:

- the point estimate is undefined (`undefined`);
- fewer than ten groups exist (`too_few_groups`, no resampling);
- fewer than 95% of draws yield a defined metric (`insufficient_draws`); or
- the interval collapses to a point (`degenerate`), including all-zero false-alert rates.

These are exploratory safeguards, not a power calculation. Independence depends on the custodian's grouping. Rare outcomes and small samples may still give unreliable bounds. The shipped fixture and current IoT and loopback pilots do **not** have enough independent groups to report these intervals.

## Regression gate

`compare-studies` requires the same lock, adapters, group and session counts, class totals and exposure. The first report must match the baseline runtime. It prints candidate-minus-baseline count deltas. Exit status:

- `0`: no increase in FP, FN or negative intrusion count, and no decrease in positive intrusion count, for every adapter.
- `1`: at least one of those regressions. A severity downgrade can trigger this even if the number of alerts is unchanged.
- `2`: invalid arguments, inputs or incompatible studies.

This compares aggregate counts, not significance, individual prediction swaps, or handoff localization. It never pools populations. The global `validate` workflow remains available for separate workload breakdowns. Keep the independent evaluation gate closed until the separate approvals and study design are complete.
