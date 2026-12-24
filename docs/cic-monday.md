# CICIDS2017 Monday — public-lab development replay

**135 of 1,120 active five-minute host-windows alerted (12.05%).** Seven reached an intrusion verdict (0.625%). All 12 listed machines alerted at least once. This is a substantial false-alert burden on generated background, not a field estimate or evidence of actual intrusions.

## Scope and provenance

[UNB](https://www.unb.ca/cic/datasets/ids-2017.html) describes Monday, July 3, 2017 as benign and provides a list of twelve inside machines. We used the researcher-supplied `Monday-WorkingHours.pcap` and that day-level label, not independently adjudicated per-flow truth. The user profiles are simulated. The capture predates modern coding-agent workflows.

- Despite the suffix, the file is Ethernet PCAPNG: 10,822,507,416 bytes, 11,709,971 packets. Wireshark capinfos 4.6.4 and Zeek 8.0.12 read to EOF successfully. The [aggregate report](results/cic-monday.json) pins the locally measured SHA-256, not a publisher-verified digest. Parsing cannot establish absence of packet loss.
- Packet times span 11:55:58.598308–20:01:34.472889 UTC, not strictly ordered. Used the entire file, including partial edge windows. Zeek ran offline with `-C` (ignore checksums) and JSON output. This is **not** a direct OodaTap packet-adapter result.
- Before scoring, restricted the study to the publisher's twelve internal addresses as Zeek originators. All were observed. Excluded 76,184 of 375,432 connections from 85 other originator addresses without assigning them labels. The remaining 299,248 produced 197,822 actions and 101,426 estimated TLS bursts. A burst does not establish LLM use.
- Assign each connection once by start time to a non-overlapping UTC five-minute window, retaining its duration. Reset detector state between windows. Score each active listed machine once per window, with exact originator coverage. There were 98 active time windows; absent machines contribute no decision. Repeated windows are correlated and boundary choices can change verdicts.

## Results with unchanged default policy

| View | TN | Suspicious loop | Intrusion | Total FP |
| --- | ---: | ---: | ---: | ---: |
| Primary: Zeek connection + SSL | 985 | 128 | 7 | 135 |
| Exploratory: same connections without SSL sidecar | 979 | 132 | 9 | 141 |

Of the primary TNs, 980 were benign and five scripted automation. No hybrid intrusion verdicts. The engine reported 15 handoffs, with no transition labels to assess them. There are no positive examples or measured monitored host-days, so no recall or exposure rate. Do not pool with the [IoT pilot](iot23-pilot.md), which had one suspicious loop in 25 **capture-level** source sessions, not five-minute windows.

**Fallback warrants investigation.** Recomputing just the weighted score from detector outputs, 66 of 135 alerts were below 0.40 before the kinematic fallback. Six of seven intrusion windows were below 0.58 before fallback. Separately, six of seven had zero coupled cycles. All seven had multiple internal targets and policy-classified sensitive actions; none reached a coupling score of 0.55. The default intrusion rule permits those action characteristics to satisfy its secondary gate. This is a diagnostic decomposition, not a threshold recommendation.

The exploratory control produced six more alerts in aggregate, not necessarily six newly alerting windows. Removing enrichment did not resolve the burden. The [follow-up study](fallback-study.md) tested fallback dependence and window sensitivity with synthetic regression controls. Independent positive evidence is still required before policy changes.

## Reproduce locally

Use the [publisher's access process](https://cicresearch.ca/CICDataset/CIC-IDS-2017/). Keep the capture outside Git. With Zeek 8.0.12 on PATH and private temporary storage:

```bash
TZ=UTC capinfos -M -t -c -s -l -H -a -e -o /restricted/Monday-WorkingHours.pcap
uv run --locked python examples/cic_monday.py /restricted/Monday-WorkingHours.pcap
```

The script checks the digest before invoking Zeek, then uses the normal adapter and engine on the two views. The control omits automatic SSL discovery. No sensor logs or raw traffic are distributed. Allow several GiB of RAM for log normalization. Keep temporary logs restricted; they may contain content.

Source: I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization”, ICISSP, 2018.
