# Cross-adapter fidelity: development study

**Question:** For the same packets, how often do OodaTap's operational alerts, detailed verdicts and handoff estimates change with the input format? The detector and default policy are unchanged from `6efc669`. Only existing development workloads were replayed. No holdout was scored.

## Results

### Synthetic captures

The 75 generated traces cover five classes with 15 seeds each, including 30 positives. Each trace was serialized once to PCAP. The other views came from those packets, not separate scenario generations. All views covered all 75 labeled host-sessions.

| View | TLS bursts | Actions | Alerts on positives | False alerts | Exact verdict agreement with PCAP | Mean absolute score change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| PCAP | 1,035 | 2,213 | 30/30 | 0/45 | 75/75 | 0 |
| PCAPNG | 1,035 | 2,213 | 30/30 | 0/45 | 75/75 | 0 |
| PCAP-derived JSONL | 1,035 | 2,213 | 30/30 | 0/45 | 75/75 | 0 |
| Zeek | 219 | 2,213 | 30/30 | 1/45 | 48/75 | 0.26618 |
| Suricata | 210 | 2,213 | 30/30 | 1/45 | 48/75 | 0.26649 |

**Alert recall concealed a change in classification.** Both log views reported 15 autonomous and 3 hybrid intrusion verdicts. Of the 15 hybrid positives, 12 became `suspicious_loop`. Of 15 benign developer cases, 14 became `benign` and one became `suspicious_loop`. Because suspicious loops count as operational alerts, precision was 30/31 (96.8%) and recall 30/30 for both logs. Counting only intrusion verdicts would give 18/30 recall.

Every view matched 12/30 individual handoffs within ±5 seconds, with mean absolute error 1.9659 seconds and zero direction errors **among matches**. The unchanged action count and unchanged timing results do not establish timing fidelity on real workloads. The simplified synthetic packets produced no SNI in either external log view, so the Zeek connection-only control matched the enriched view. Do not infer real encrypted-session behavior from that absence.

### Independent benign development captures

We replayed the public Hue and Echo development captures from the [IoT-23 pilot](iot23-pilot.md), not the reserved Somfy capture. After canonicalizing IP text, 24 of 25 publisher-labeled originator sessions appeared in every view. The first two columns below show coverage against all 25 labels; the remaining columns use **only those 24 common sessions**.

| View | Missing | Extra | TLS bursts | Bursts with SNI | Actions | False alerts / 24 | Mean absolute score change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PCAP | 1 | 1 | 2,046 | 105 | 1,007 | 0 | 0 |
| PCAPNG | 1 | 1 | 2,046 | 105 | 1,007 | 0 | 0 |
| PCAP-derived JSONL | 1 | 1 | 2,046 | 105 | 1,007 | 0 | 0 |
| Zeek conn only | 0 | 0 | 210 | 0 | 1,619 | 1 | 0.02838 |
| Zeek conn + SSL where available | 0 | 0 | 210 | 78 | 1,619 | 2 | 0.03650 |
| Suricata EVE | 0 | 9 | 174 | 78 | 3,548 | 0 | 0.01498 |

The extra addresses were not labeled and none alerted. The one label absent from PCAP was non-alerting in both log adapters. No missing address was silently treated as benign. The public packet views also reported one candidate handoff versus zero in the flow logs. The public dataset has no independent handoff timestamps or positive sessions; neither handoff accuracy nor detection recall can be estimated here.

**Why two Zeek false alerts instead of the pilot's one?** The pilot scored the publisher's historical connection summaries. This study generated new logs from the raw packets. The prior 15-action fallback alert recurred (0.504). The second suspicious loop appeared with SSL enrichment: comparing the exact same new connection log with and without its SSL sidecar, its composite changed from 0.3360 to 0.5435. Its coupling score changed from 0.0410 to 0.5784, sawtooth from 0.7517 to 0.6371 and kinematics stayed at 0.3683. This isolates an enrichment effect on this capture, not a general argument against SNI. Neither case was an intrusion verdict.

## Interpretation and limits

PCAP is a **reference**, not ground truth. Connection summaries and reconstructed turns are different measurement units. The JSONL control checks serialization only, not an independent sensor. JSONL events matched exactly. PCAPNG preserved event order and all non-time fields, with maximum timestamp difference 0.2385 microseconds (rounded up). No scores or verdicts changed. Counts are not pooled across adapters or cohorts.

The [controlled enterprise jobs](enterprise-lab.md) were excluded: they retained endpoint JSONL, not original packets, so synthesizing packets from them would not be an independent replay. All positives here are synthetic. The two IoT captures are clustered observations, not independent users. No host-day rate is available. **Recommendation:** preserve current scoring. Obtain independently labeled paired enterprise captures before testing changes to flow-summary scoring or fallback behavior.

## Reproduce

Aggregate reports: [synthetic](results/adapter-synthetic.json) · [IoT development](results/adapter-iot23.json). `observed_*` counts all present labeled hosts per adapter; `paired_*` uses the intersection per capture. The separate [study script](../examples/adapter_study.py) does not relax `oodatap validate`'s strict coverage checks.

Tested on Linux with CPython 3.13.13, Zeek 8.0.12, Suricata 8.0.3 (Ubuntu stock YAML) and Wireshark editcap 4.6.4. Place those tools on PATH. The reports record SHA-256 digests for the policy and Suricata configuration. Zeek uses `-C` and JSON logs, automatically pairing `ssl.log` by UID when present. Suricata runs offline, single-threaded, with checksum validation off, midstream pickup on and signature detection disabled. These settings allow replay of the simplified synthetic frames. We compare telemetry, not IDS rules. Per-capture files are temporary. No live interface is used.

```bash
set -eu
mkdir -p out
cfg=/etc/suricata/suricata.yaml
uv run --locked python examples/adapter_study.py --config "$cfg" --seeds 15 > out/paired-synthetic.json
# Public sources only; allow about 2 GiB of scratch space.
raw=$(mktemp -d)
base=https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios
for n in 4 5; do
  curl -fsSL "$base/CTU-Honeypot-Capture-$n-1/bro/conn.log.labeled" -o "$raw/$n.log"
done
curl -fsSL "$base/CTU-Honeypot-Capture-4-1/2018-10-25-14-06-32-192.168.1.132.pcap.xz" -o "$raw/hue.pcap.xz"
xz -d "$raw/hue.pcap.xz"
curl -fsSL "$base/CTU-Honeypot-Capture-5-1/2018-09-21-capture.pcap" -o "$raw/echo.pcap"
uv run --locked python examples/adapter_study.py --config "$cfg" --public "$raw" > out/paired-iot23.json
rm "$raw/4.log" "$raw/5.log" "$raw/hue.pcap" "$raw/echo.pcap"
rmdir "$raw"
```

The script checks fixed source digests and reads only the two development scenarios. The publisher's Echo PCAP ends mid-record; the script removes the final 156 bytes in a temporary copy and verifies its digest before **all** replays. This yields 398,312 complete Echo frames and 21,664 Hue frames. No packet content was reconstructed. Original public material: Sebastian Garcia, Agustin Parmisano and Maria Jose Erquiaga, [IoT-23 v1.0.0](https://doi.org/10.5281/zenodo.4743746), Stratosphere Laboratory, CTU, 2020, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Only aggregate measurements are included here.
