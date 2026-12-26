# Changelog

All notable changes to **OodaTap** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- [Developer pilot preparation](docs/developer-pilot.md): check coverage and reconcile two blind review sheets before preparing a development-only manifest.
- [Development study tooling](docs/validation-infrastructure.md): `lock-study`, `study` and `compare-studies` for reproducible input checks, group bootstrap intervals and regression gates.
- `scan-capture` and incremental PCAP/PCAPNG frame reading. Truncated records and oversized frames/blocks now fail instead of silently producing partial results. Full detection still retains flow state and events.
- Opt-in [evidence annotations](docs/evidence-annotations.md) for CLI, HTML and ECS reports, explaining fallback dependence and visibility gaps without changing decisions.
- [Synthetic evidence stress checks](docs/evidence-stress.md) and a separate development-only comparison for approved lab manifests.
- [Evidence-aware fallback study](docs/evidence-study.md) with paired alert and severity controls. No production changes.
- [Development comparison](docs/fallback-study.md) of fallback, coupled-cycle requirements and window length on public-lab and synthetic data. The production policy is unchanged.
- [CICIDS2017 Monday replay](docs/cic-monday.md) with aggregate false-alert results and a connection-only control.
- Development-only [control ledger evaluation](docs/independent-study.md#development-control-ledger-v1) with per-adapter handoff timing, direction and clock exclusions.
- Proposed [independent study protocol](docs/independent-study.md) and manifest-only enterprise study preflight.
- `oodatap validate` for versioned local manifests, separate development and held-out groups, paired adapters, workload breakdowns and aggregate false-alert rates when monitored time is known.
- `oodatap prepare-iot23` for the pinned public benign pilot and a separate [controlled workload runner](docs/enterprise-lab.md) for five development workflows.
- `oodatap ablate` for [paired component comparisons](docs/ablation.md) and an offline [cross-adapter replay study](docs/adapter-study.md) with aggregate results.

### Fixed
- Prevent validation sessions from sharing an implicit Zeek SSL log, including within the same split.

### Validation limits
- Synthetic, controlled and public IoT pilots are not independent enterprise validation. The replay found different detailed verdicts across telemetry sources. Default detection policy and thresholds are unchanged.

## [0.1.1] - 2026-12-22

### Added
- Per-host evidence quality in CLI, HTML, and ECS reports, preserved through normalized JSONL replay.
- Capture-to-report tests and CI coverage for Linux, Windows, and macOS on Python 3.11–3.13.
- `oodatap performance` for seeded PCAPNG timing, throughput, and peak Python allocation measurements.
- Individual handoff labels, timestamp matching, direction accuracy, missed and extra counts, and JSON export via `oodatap benchmark --out`.
- Architecture documentation and a validation-first roadmap.

### Known limitations
- On the published 75-trace synthetic suite, trace-level handoff recall is 100%, but only 12 of 30 labeled transitions fall within ±5 seconds. No agent-to-human transition matches that window.

## [0.1.0] - 2026-11-24

### Added
- **Pure-Python zero-driver capture engine** (`oodatap.ingest.pcap`):
  - Reads and synthesizes both classic **`.pcap`** (LE/BE, microsecond & nanosecond) and Wireshark-default **`.pcapng`** (`SHB`/`IDB`/`EPB`/`SPB` with `if_tsresol`/`if_tsoffset`).
  - Supports Ethernet, 802.1Q VLAN, Linux SLL, Raw IP, **IPv4 and IPv6 (`0x86DD`)** with IPv6 extension-header walking, TCP/UDP, **TLS ClientHello SNI (`0x0000`) extraction**, and **TLS `0x17` Application Data burst framing**.
- **Enterprise log adapters:** Zeek JSON/TSV `conn.log` + auto-discovered `ssl.log`, Suricata `eve.json` (`flow` + `tls`), and OodaTap's canonical normalized JSONL event contract.
- **Three-signal passive OODA detection engine** (`oodatap.detectors`):
  - **Context-Growth Sawtooth:** Kendall's $\tau$ monotonic uplink staircase, compaction-cliff detection, and SSE downlink streaming cadence.
  - **Cross-Flow Causal Coupler:** East-West `bytes_in` ↔ North-South encrypted uplink growth ($\Delta U$) Pearson correlation, observation/dispatch lag matching, and OLS Granger-causality F-test.
  - **Session Kinematics & Handoff Detector:** Parallel tool fan-out clustering + exact BIC-penalized L2 optimal partitioning (dynamic programming) detecting non-monotonic `Agent ↔ Human` takeover transitions while separating classic scripted scanners.
- **Policy & benign dev-agent false-positive suppression** (`policies/default_policy.yaml`): Distinguishes allowlisted developer coding agents (`127.0.0.0/8`, `::1/128`, dev ports/hosts) from lateral movement over sensitive internal protocols.
- **Reporting & CLI (`oodatap`):**
  - Typer + Rich CLI (`analyze`, `ingest`, `benchmark`, `generate-corpus`, `version`).
  - Zero-CDN offline interactive dual-track HTML timeline reports (`--html`) and Elastic Common Schema (ECS) JSONL alert exports (`--ecs-out`).
- **Reproducible 5-class benchmark harness & offline sample traces** (`examples/sample_traces/`), including a 5-host concurrent enterprise capture (`mixed_enterprise.pcapng`).
