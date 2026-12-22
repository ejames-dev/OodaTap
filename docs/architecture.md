# OodaTap architecture

[README](../README.md) · [Roadmap](../README.md#roadmap) · [Event and report models](../src/oodatap/schemas.py)

OodaTap v0.1.0 is an offline Python CLI. One `analyze` invocation reads a saved telemetry file, groups activity by source IP, and produces one verdict per source IP for the entire input. It does not need a running collector, database, or TLS decryption keys.

```mermaid
flowchart TD
    File[Capture, flow logs, or normalized JSONL] --> Loader[load_events]
    Policy[PolicyConfig] --> Loader
    Loader --> Events[TelemetryEvent list]
    Events -->|ingest| Export[Normalized JSONL]
    Events -->|analyze| Host[Group by source IP and classify]
    Policy --> Host
    Host -->|TLS bursts| S[Sawtooth]
    Host -->|Bursts and actions| C[Cross-flow coupling]
    Host -->|Actions| K[Session kinematics]
    S --> V[Host verdict]
    C --> V
    K --> V
    Policy --> V
    V --> R[AnalysisReport]
    R --> CLI[Terminal summary]
    R --> HTML[Offline HTML timeline]
    R --> ECS[ECS JSONL]
```

The three detectors consume different views of the same host activity. They do not pass results to one another. The diagram shows data dependencies, not concurrent execution.

## Follow a capture through the pipeline

From the repository root, after `uv sync --dev`:

```bash
uv run oodatap ingest examples/sample_traces/mixed_enterprise.pcapng -o out/events.jsonl
uv run oodatap analyze out/events.jsonl --html out/timeline.html --ecs-out out/alerts.jsonl
```

The bundled synthetic example produces 214 normalized events, five host verdicts, and two ECS alerts under the default policy. To skip the intermediate file, pass the capture directly to `analyze`.

**The two JSONL files are not interchangeable.** `events.jsonl` contains observations that OodaTap can analyze again. `alerts.jsonl` contains decisions for downstream tools. Keep the original capture and policy alongside results: normalization discards packet-level detail, and replaying JSONL identifies the adapter as `jsonl`, not the original capture format.

## Input and normalization

The [CLI](../src/oodatap/cli.py) loads one policy and passes it to [load_events](../src/oodatap/ingest/base.py). The loader returns an adapter name and an in-memory list of events. Automatic detection checks capture magic bytes, text headers or JSON fields, then filename suffixes. Use `--format` to select the adapter explicitly.

| Adapter | Source and interpretation |
| --- | --- |
| [PCAP / PCAPNG](../src/oodatap/ingest/pcap.py) | Groups packets into flows and derives bursts and actions from direction, timing, and visible framing. A burst is an inferred exchange, not a decoded request. |
| [Zeek](../src/oodatap/ingest/zeek.py) | Reads `conn.log` and enriches connections with SNI from `ssl.log` when available. Use `--ssl-log` to specify its location. |
| [Suricata](../src/oodatap/ingest/suricata.py) | Uses EVE flow and TLS records to associate transfer totals with endpoint metadata. |
| [Normalized JSONL](../src/oodatap/ingest/jsonl.py) | Selects a Pydantic model by `kind`, validates each event, and sorts by timestamp. |

Zeek and Suricata flow summaries do not preserve individual turn boundaries. Their adapters estimate timing from duration and use packet counts as proxies for TLS record counts. A precise timestamp in the report does not imply a directly observed model response or operator change.

### Event contract

Both event types use epoch seconds and describe transfers from the initiating host's perspective. See [schemas.py](../src/oodatap/schemas.py) for required fields, defaults, and validation rules.

| JSON `kind` | Model | Timing and volume |
| --- | --- | --- |
| `tls_burst` | `TlsBurstEvent` | `timestamp`, `uplink_end_ts`, `downlink_start_ts`, `downlink_end_ts`; `uplink_bytes`, `downlink_bytes`, `downlink_record_count` |
| `action` | `ActionEvent` | `timestamp`, `end_ts`; `bytes_out` sent by the initiator and `bytes_in` returned by the destination |

A new producer can emit normalized JSONL without changing the detectors. Preserve client direction and use a common clock for both event types: the coupler compares timestamps across flows.

### Evidence quality

The CLI, HTML timeline, and ECS `oodatap.evidence_quality` object summarize `burst_timing`, `record_count`, and `action_timing` for each host. Each field reports the least direct source across its contributing events, in this order:

| Label | Example |
| --- | --- |
| `observed` | Downlink TLS record headers counted directly in captured segments. This does not imply complete stream reassembly. |
| `derived` | Burst or action boundaries reconstructed by grouping timestamped packets. |
| `estimated` | Timing inferred from a flow summary, or a packet count used in place of a record count. |
| `unavailable` | No matching events, missing measurement inputs, or unknown provenance. A numeric fallback used by the engine is not a measurement. |

Normalized JSONL preserves `timing_quality` on both event types and `record_count_quality` on TLS bursts. The reader accepts older events without these fields and defaults missing labels to `unavailable`. The labels describe provenance supplied by the producer, not the accuracy of the data. They do not change scoring or alert thresholds.

## From events to verdicts

[OodaTapEngine.analyze_events](../src/oodatap/detectors/engine.py) partitions both event types by `src_ip`. `analyze_host` applies [policy classification](../src/oodatap/policy.py) to each group before calling the detectors.

| Detector | Evidence returned to the engine |
| --- | --- |
| [Sawtooth](../src/oodatap/detectors/sawtooth.py) | Uplink growth, abrupt size decreases, and downlink streaming patterns. |
| [Coupler](../src/oodatap/detectors/coupler.py) | Matched action and burst cycles, timing relationships, and statistical associations between byte volumes. |
| [Kinematics](../src/oodatap/detectors/kinematics.py) | Action clusters, regularity, timing segments, and candidate handoffs. |

The engine combines weighted scores and can give more weight to strong timing evidence when there are too few TLS turns. It then evaluates developer suppression, scripted automation, intrusion, suspicious activity, and benign activity in that order. An intrusion verdict with a detected handoff is labeled hybrid. Each `HostVerdict` retains the detector evidence, classified events, and a summary so analysts can inspect the decision.

**Policy affects more than the final threshold.** It also influences how adapters interpret destinations and how the engine classifies activity. Use the same `--policy` for ingestion and analysis when comparing results. For a different policy, start from the raw source. [load_policy](../src/oodatap/policy.py) uses the [repository YAML](../policies/default_policy.yaml) by default and falls back to built-in settings if the selected file is missing.

## Reports and runtime boundaries

- `AnalysisReport` contains source metadata and all host verdicts, ordered by descending composite score. The terminal and [HTML timeline](../src/oodatap/report/html.py) use this report.
- [ECS export](../src/oodatap/report/ecs.py) defaults to `report.alerting_hosts`: autonomous and hybrid intrusion verdicts plus suspicious loops. `--include-benign-ecs` exports every verdict. `--fail-on-alert` uses the same alerting list regardless of export settings and exits with code 2 after writing requested outputs.
- Source IP is a grouping key, not an identity. Shared addresses and concurrent processes can combine unrelated activity. A composite score is not a calibrated probability.
- Analysis retains events in memory. There are no sliding windows or persistent state between runs. Splitting a capture into files can change which events the detectors see together.
- Normalized events and reports can contain internal addresses, hostnames, timestamps, and file paths. Review artifacts before sharing them.

## Verifying changes

The [synthetic benchmark](../src/oodatap/benchmark/evaluate.py) passes generated events directly to the engine. It checks classification, not file parsing. For adapter changes, run the [adapter tests](../tests/test_adapters.py) and [capture tests](../tests/test_pcap.py), then compare direct analysis with the JSONL replay above. Compare event counts, per-host scores, and verdicts rather than entire reports: source paths, adapter names, and analysis times differ.
