# OodaTap

[![CI](https://github.com/ejames-dev/OodaTap/actions/workflows/ci.yml/badge.svg)](https://github.com/ejames-dev/OodaTap/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776ab.svg)](https://github.com/ejames-dev/OodaTap/blob/main/pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-10b981.svg)](LICENSE)

**OodaTap analyzes passive network telemetry for patterns consistent with autonomous AI agents and human–agent collaboration, without decrypting TLS.**

An agent can take an action, observe the result, send context to a model, and act again. This observe–orient–decide–act (OODA) loop can leave a pattern in the timing and size of network transfers, even when their contents are encrypted. OodaTap helps analysts investigate those patterns across internal activity and outbound traffic.

**Current release: [v0.1.1](CHANGELOG.md) · Offline research MVP.** Analyze saved captures or logs, inspect a host's timeline, and export alerts for review. Continuous monitoring is planned. Detection performance on independent real-world traffic has not yet been established.

[Quickstart](#quickstart) · [Architecture](docs/architecture.md) · [Interpreting results](#interpreting-results) · [Synthetic benchmark](#synthetic-benchmark) · [Performance](#performance-benchmark) · [Roadmap](#roadmap)

![OodaTap Dual-Track Encrypted OODA Timeline](docs/timeline_preview.svg)

---

## How It Works

```text
[ .pcap / .pcapng ] / [ Zeek conn.log + ssl.log ] / [ Suricata eve.json ] / [ JSONL ]
                                     │
                                     ▼  (Normalized burst and action events)
                        ┌─────────────────────────┐
                        │  1. Sawtooth Detector   │  Monotonic uplink growth + compaction
                        │     (North-South TLS)   │  cliffs + SSE streaming cadence
                        ├─────────────────────────┤
                        │  2. Cross-Flow Coupler  │  E-W response size <-> N-S uplink delta
                        │     (N-S <-> E-W)       │  lag correlation + OLS Granger F-test
                        ├─────────────────────────┤
                        │  3. Session Kinematics  │  Parallel tool fan-out + BIC optimal-part.
                        │     & Handoff Detector  │  change-points (Agent <-> Human shifts)
                        └─────────────────────────┘
                                     │
                                     ▼
          [ Policy & Dev-Agent Allowlist ] ──▶ [ Rich CLI | ECS JSONL | Offline HTML Timeline ]
```

### Three signals

1. **Context growth:** Looks for increasing outbound TLS burst sizes, abrupt drops consistent with context compaction, and small inbound records consistent with streamed responses.
2. **Cross-flow coupling:** Compares internal response sizes with changes in subsequent outbound burst sizes. Lag matching, correlation, and a Granger F-test assess whether one series helps predict the other. They do not establish causation.
3. **Session timing:** Groups near-simultaneous actions and uses BIC-penalized change-point detection to identify shifts in activity. A shift may suggest a human–agent handoff, but cannot identify the operator or establish the exact time of a takeover.

The engine combines these signals per source host. The [default policy](policies/default_policy.yaml) uses developer allowlists and sensitive internal activity to help distinguish legitimate coding-agent sessions from activity that warrants investigation.

## Interpreting results

Treat a verdict as a lead for investigation. A high composite score indicates a strong pattern match, not a calibrated probability of intrusion. For example, the synthetic developer-agent sessions score **0.85** on average but produce no alerts after policy evaluation. Check the timeline and local policy before acting on a verdict.

| Input | What the analysis can use |
| :--- | :--- |
| PCAP / PCAPNG | Packet timestamps and sizes, plus TLS record boundaries and SNI where visible. Encrypted multiplexed streams cannot reliably be separated from these observations alone. |
| Zeek `conn.log` + `ssl.log` / Suricata `eve.json` | Flow totals and durations. The adapters estimate burst timing and use packet counts as proxies for record counts. These are not direct measurements of individual model turns. |
| Normalized JSONL | Burst and action events supplied by the producer. Timing accuracy depends on how those events were collected. |

---

Reports label burst timing, downlink record counts, and action timing per host as **observed**, **derived**, **estimated**, or **unavailable**. These labels describe the source of the evidence, not confidence in a verdict. See [evidence quality](docs/architecture.md#evidence-quality) for examples and replay behavior.

## Quickstart

Requires **Python 3.11+** and [`uv`](https://docs.astral.sh/uv/).

```bash
# Install dependencies
uv sync --dev

# Analyze a noisy 5-host enterprise .pcapng (isolates 2 intrusions from 3 benign/scanner hosts)
uv run oodatap analyze examples/sample_traces/mixed_enterprise.pcapng

# Analyze the hybrid agent + human takeover .pcap and export interactive HTML + ECS alerts
uv run oodatap analyze examples/sample_traces/hybrid_intrusion.pcap \
  --html out/hybrid_report.html \
  --ecs-out out/hybrid_alerts.jsonl

# See benign developer coding-agent false-positive suppression in action
uv run oodatap analyze examples/sample_traces/benign_dev_agent.pcap

# Inspect fallback and evidence gaps in a Zeek conn.log
uv run oodatap analyze examples/sample_traces/zeek_sample_conn.log --annotate-evidence

# Run the reproducible 5-class benchmark harness
uv run oodatap benchmark --seeds 15
```

### CLI Commands

| Command | Purpose |
| :--- | :--- |
| `oodatap scan-capture <file>` | Count PCAP/PCAPNG frames incrementally without building flows or scoring. |
| `oodatap analyze <file>` | Auto-detect `.pcap`, `.pcapng`, Zeek, Suricata EVE, or JSONL; score hosts; explain [evidence gaps](docs/evidence-annotations.md) with `--annotate-evidence`; emit optional `--html` timeline & `--ecs-out` SIEM alerts (`--fail-on-alert` exits `2` on alerts). |
| `oodatap ingest <file> -o <out.jsonl>` | Normalize raw network telemetry into OodaTap's canonical burst/action JSONL contract. |
| `oodatap benchmark -n 15` | Evaluate Precision, Recall, F1, Benign Dev-Agent FPR, and Handoff Recall across 5 labeled traffic classes. |
| `oodatap prepare-iot23 <folder>` | Development branch: prepare the [public benign background pilot](docs/iot23-pilot.md) from three local Zeek files. |
| `oodatap ablate [manifest]` | Compare four [single-component removals](docs/ablation.md) on development sessions or the synthetic suite. |
| `oodatap validate examples/validation.json` | Development branch: score labeled files by adapter. See the [validation guide](docs/validation.md). |
| `oodatap lock-study <manifest> -o <lock>` | Pin development files, policy and runtime without scoring. |
| `oodatap study <manifest> --lock <lock>` | Produce a [reproducible study](docs/validation-infrastructure.md) with group bootstrap intervals. |
| `oodatap compare-studies <baseline> <candidate>` | Check comparable reports for aggregate alert and severity regressions. |
| `oodatap performance --out out/performance.json` | Measure PCAPNG ingestion and analysis time, throughput, and peak Python allocations. |
| `oodatap generate-corpus -o corpus/` | Generate labeled JSONL + Wireshark-openable binary `.pcap` traces on disk. |

---

## Synthetic benchmark

Run `uv run oodatap benchmark --seeds 15` to reproduce this 75-trace regression suite. The harness feeds generated, normalized events directly into the engine. It tests classification against the generator’s labels, not capture parsing or performance on independent traffic.

| Scenario Class | Traces | Alerts | Exact Match | Mean Composite | Sawtooth | Coupler | Kinematics |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `human_admin` | 15 | 0 | 15/15 | 0.07 | 0.18 | 0.00 | 0.05 |
| `scripted_scanner` | 15 | 0 | 15/15 | 0.03 | 0.00 | 0.00 | 0.11 |
| `benign_dev_agent` *(suppressed)* | 15 | 0 | 15/15 | 0.85 | 1.00 | 0.88 | 0.60 |
| `autonomous_agent_intrusion` | 15 | 15 | 15/15 | 0.96 | 1.00 | 0.94 | 0.95 |
| `hybrid_human_agent_intrusion` | 15 | 15 | 15/15 | 0.93 | 1.00 | 0.97 | 0.77 |

> **Summary:** Precision **100.0%** · Recall **100.0%** · F1 **100.0%** · Benign Dev-Agent FPR **0.0%** · Trace-level handoff recall **100.0%**

### Individual handoffs

```bash
uv run oodatap benchmark --seeds 15 --handoff-tolerance 5 --out out/handoffs.json
```

All 15 hybrid traces contained a detected handoff, but **only 12 of 30 labeled transitions matched within ±5 seconds**. Trace-level recall counts any detection on a positive trace. It does not measure timestamp accuracy.

| Metric | 75-trace synthetic suite |
| --- | ---: |
| Labeled / detected / matched | 30 / 30 / 12 |
| Missed labels / extra detections | 18 / 18 |
| Timing precision / recall | 40.0% / 40.0% |
| Correct direction among matched pairs | 12/12 |
| Mean absolute time error among matched pairs | 1.966 s |

All 12 matches were human-to-agent transitions. **None of the 15 agent-to-human transitions matched**: the detector placed them roughly 16–26 seconds before the first labeled human action. The matched-only direction and timing metrics therefore describe just one direction. The benchmark does not establish when control actually changed during a pause.

The generator labels the first event of each new phase: a human action or the returning agent's first TLS burst. Labels are stored in the corpus manifest, not supplied to the detector. Within each trace, the evaluator pairs detections and labels one-to-one in time order, maximizing matches within the inclusive window and then minimizing total absolute error. Direction is checked after matching. An out-of-window prediction can leave both a missed label and an extra detection. Metrics with no denominator are reported as `n/a` (`null` in JSON).

The JSON report includes aggregate `handoff_metrics` and each trace’s labels, predictions, and scores. The original `handoff_recall` field remains trace-level.

---

## Performance benchmark

```bash
uv run oodatap performance --out out/performance.json
```

The default run builds temporary PCAPNG captures with 1, 3, and 5 groups of five synthetic hosts. Each group uses a distinct set of source IPs and a seed starting at 500. To change the sizes or sample count, use `--groups 2 --groups 4 --repeats 5 --seed 500`.

**Example baseline** on Linux x86-64, Intel Core i5-13400F, Python 3.13.13, using the default settings:

| Hosts | Normalized events | Capture MiB | Median ms | Events/s | Peak Python MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 5 | 229 | 3.15 | 25.4 | 9,024 | 4.06 |
| 15 | 658 | 8.80 | 81.1 | 8,118 | 11.37 |
| 25 | 1,090 | 14.44 | 136.2 | 8,003 | 18.67 |

Each workload gets one warm-up, three timed passes, and a separate memory pass. Timing covers file detection, reading, parsing, normalization, and host analysis through construction of the in-memory report. It excludes capture generation, process startup, and HTML/ECS rendering. Throughput is normalized events divided by median elapsed seconds, not packets per second.

Peak memory is the allocation peak reported by Python's `tracemalloc`, **not total process RSS**. The JSON export includes raw timings and runtime details. Compare runs on the same machine with the same seed, policy, and workload sizes. These workloads increase host count, not session length; they do not establish sustained live traffic capacity.

---

## Pure-Python Zero-Driver `.pcap` / `.pcapng` Engine

`OodaTap` parses and synthesizes both classic **`.pcap`** and Wireshark-default **`.pcapng`** (`SHB`/`IDB`/`EPB`/`SPB`) captures—supporting Ethernet, 802.1Q VLAN, Linux SLL, Raw IP, **IPv4 and IPv6 (`0x86DD`)**, TCP/UDP, TLS ClientHello SNI extension `0x0000`, and TLS Application Data `0x17` record framing—in pure Python using `struct`, running cleanly on **Windows, macOS, and Linux** with zero Npcap/libpcap driver dependencies.

---

## Development & Verification

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

## Roadmap

**The next major milestone is independent validation.** Before expanding collection or deploying a continuous sensor, we want to know how often analysts would receive false alerts, which signals contribute useful evidence, and how results vary by telemetry source.

The versions below are proposed milestones, not release commitments. The project will keep passive collection as the default, explain the evidence behind verdicts, and publish evaluation methods and limitations.

### v0.1.1 — Research hardening

- [x] Mark evidence as observed, derived, estimated, or unavailable in analysis reports.
- [x] Add end-to-end capture-to-report fixtures and extend CI to Windows and macOS.
- [x] Measure processing time and peak memory on reproducible workloads.
- [x] Score individual handoffs against labeled times and directions, including missed and extra transitions.

### v0.2.0 — Independent validation (in progress)

- [x] Add a [local validation harness](docs/validation.md) with a versioned manifest, explicit split selection, paired adapter inputs, and aggregate binary metrics. The bundled fixture is synthetic, not independent validation.
- [x] Add a versioned [IoT-23 background pilot](docs/iot23-pilot.md). Two development captures yielded one suspicious-loop false alert in 25 source-IP sessions. The third capture remains held out.
- [x] Replay [CICIDS2017 Monday](docs/cic-monday.md) via Zeek: 135 false alerts including seven intrusion verdicts in 1,120 active five-minute host-windows. Public-lab background only.
- [x] Exercise five [controlled enterprise workloads](docs/enterprise-lab.md) with a local model, package builds, administration, CI/CD and developer tools. These are scripted development sessions, not employee telemetry.
- [x] Prepare a [single-workstation developer pilot](docs/developer-pilot.md) with metadata-only intake and blind label review. No participant results yet.
- [ ] Build a versioned, privacy-preserving [independent corpus](docs/independent-study.md) of consented developer-agent sessions, routine administration, CI/CD, background traffic, and independently labeled authorized lab captures.
- [x] Complete a [paired development replay](docs/adapter-study.md) across PCAP, PCAPNG, JSONL, Zeek, and Suricata. The public holdout remains unscored.
- [x] Add a [development handoff evaluator](docs/independent-study.md#development-control-ledger-v1) for independent control records. Lab evidence is still pending.
- [x] Add [streaming capture inspection, development locks and regression gates](docs/validation-infrastructure.md). This does not freeze an independent evaluation.
- [ ] Reserve independent enterprise groups and freeze the policy and evaluation plan before held-out scoring.
- [x] Run [paired detector and developer-suppression ablations](docs/ablation.md) on the three development cohorts.
- [x] Test [fallback and window sensitivity](docs/fallback-study.md). Removing fallback reduced five-minute public-lab false alerts but lost all 30 synthetic Zeek positives. No scoring changes adopted.
- [x] Compare [evidence-aware fallback and confidence tiers](docs/evidence-study.md) in development. No probability calibration or production changes.
- [x] Stress-test [single-target and incomplete observations](docs/evidence-stress.md). Synthetic regressions rule out automatic suppression or severity downgrades; independent lab results remain pending.
- [ ] Report independent precision, recall, confusion matrices, false alerts per 1,000 monitored host-days, and handoff timing error.
- [ ] Publish reproducible methods, policy settings, limitations, and results, including negative findings. Share data where consent permits.

### v0.3.0 — Continuous monitoring

- [ ] Stream Zeek and Suricata events using sliding time windows and bounded per-host state.
- [ ] Handle late events, deduplicate alerts, and recover from persistent checkpoints after restarts.
- [ ] Add health metrics, Docker and systemd deployment examples, and a multi-day replay test for resource usage and alert consistency.

### v0.4.0 — Modern telemetry coverage

- [ ] Evaluate observable HTTP/2 and QUIC/HTTP/3 traffic metadata. Document what remains unavailable without decryption or endpoint visibility.
- [ ] Add an optional Linux eBPF collector for process and socket attribution using the normalized JSONL contract.
- [ ] Compare each additional source against the passive baseline on held-out sessions.

### v0.5.0 — SOC integration

- [ ] Provide Elastic and Splunk integration examples, Grafana dashboards, and deployment and tuning guidance.
- [ ] Add analyst review workflows, centralized policy management, and versioned event and alert schemas.

### v1.0.0 — Production readiness

A stable release requires independently measured detection performance, documented resource limits, reliable continuous operation and recovery, repeatable installation, and compatibility guarantees for public interfaces and schemas.

## Security & License
- Security policy: [`SECURITY.md`](SECURITY.md)
- Release history: [`CHANGELOG.md`](CHANGELOG.md)
- License: MIT — see [`LICENSE`](LICENSE).
