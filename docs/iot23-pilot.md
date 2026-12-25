# IoT-23 benign background pilot

**Corpus revision:** `iot23-benign-v1` · **Manifest:** v1, `public-lab` · **Status:** development results only

This pilot asks whether OodaTap flags ordinary connected-device activity. It uses public Zeek/Bro connection summaries from three physical IoT devices in a controlled lab. These recordings predate modern coding agents. They provide a negative control, not a test of detection recall, attribution, or performance on enterprise developer workstations.

## Source and labels

Sebastian Garcia, Agustin Parmisano, and Maria Jose Erquiaga, [IoT-23: A labeled dataset with malicious and benign IoT network traffic, v1.0.0](https://doi.org/10.5281/zenodo.4743746), Stratosphere Laboratory, Czech Technical University in Prague, 2020. Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See the publisher's [scenario list](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/README.md). The prepared files are modified derivatives, not an endorsement by the authors.

We selected only the three scenarios the publisher designates as benign. The importer also requires **every flow** to carry a benign label. It then assigns a negative alert label to each distinct source address within that scenario. This is a mapping from independently supplied benign labels, not an independent annotation of agent behavior. A source IP is not a verified device or person: several originators appear in a single device capture.

| Original scenario | Workload | Split | Labeled flows | Source-IP sessions |
| --- | --- | --- | ---: | ---: |
| CTU-Honeypot-Capture-4-1 | Philips Hue | Development | 452 | 1 |
| CTU-Honeypot-Capture-5-1 | Amazon Echo | Development | 1,374 | 24 |
| CTU-Honeypot-Capture-7-1 / Somfy-01 | Somfy gateway startup | Held out | 130 | 11 |

Counts refer to the individual `conn.log.labeled` files, not the publisher's summary table. Only inventory, schema and labels were checked for Somfy. Its detection results have not been examined.

## Reproduce from the checkout

Download **only** the three public benign text files. Save the original bytes, not an HTML page or a copy with converted line endings. The following commands use Bash and `curl`; neither the importer nor the evaluator downloads anything.

```bash
set -eu
base=https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios
raw=$(mktemp -d)
curl -fsSL "$base/CTU-Honeypot-Capture-4-1/bro/conn.log.labeled" -o "$raw/4.log"
curl -fsSL "$base/CTU-Honeypot-Capture-5-1/bro/conn.log.labeled" -o "$raw/5.log"
curl -fsSL "$base/CTU-Honeypot-Capture-7-1/Somfy-01/bro/conn.log.labeled" -o "$raw/7.log"
uv run --locked oodatap prepare-iot23 "$raw"
rm "$raw/4.log" "$raw/5.log" "$raw/7.log"
rmdir "$raw"
uv run --locked oodatap validate validation-data/iot23-benign-v1/manifest.json \
  --policy policies/default_policy.yaml --out out/iot23-dev-v1.json
```

Use a new `--out` directory for another import and a new output filename for each report. The importer checks the [pinned SHA-256 digests and split assignments](../src/oodatap/benchmark/iot23.py) before parsing each file. The digests identify this pilot's downloaded inputs, not publisher signatures. If the files change, review the source and assign a new revision rather than bypassing the check.

The importer writes a local `NOTICE.txt`, `manifest.json`, and one Zeek JSON `conn.log` per scenario. It replaces addresses consistently within each scenario, preserving IP family and default-policy internal/external distinctions. It shifts timestamps to a shared reference epoch, keeps relative time, ports, protocol, service, durations and selected counts, and drops UIDs, labels and other fields from detector inputs. The mapping is not strong anonymization. Keep the files local. This importer is specific to these pinned files, not a sanitizer for private telemetry.

## Development results

With the repository [default policy](../policies/default_policy.yaml) and unchanged v0.1.1 detector logic, the two development workloads produced:

| Workload | True negatives | False alerts | Intrusion verdicts |
| --- | ---: | ---: | ---: |
| Philips Hue | 1 | 0 | 0 |
| Amazon Echo | 23 | 1 | 0 |
| Total | 24 | 1 | 0 |

The one false alert was a `suspicious_loop`. It counted because [validation uses the operational alert list](validation.md#evaluate-and-interpret), not just intrusion verdicts. That session had 15 actions, no TLS bursts, unavailable action-timing quality, and a composite score of 0.504 from the timing fallback. This is a case to investigate, not a reason to retune on the held-out workload. The original and transformed development logs produced the same host verdicts and composite scores.

**Limitations:** One false alert in 25 source-IP sessions is a descriptive count, not an estimated field rate. The sessions are clustered in two captures; 24 came from the same workload. There are no positive examples, so recall is undefined. The dataset does not establish uninterrupted per-originator monitoring time. No host-day denominator is assigned and no normalized alert rate is reported. No labels, scores or timing claims from this pilot substitute for the planned consented developer-agent, administration, CI/CD and independent positive lab cohorts.
