# Enterprise workload pilot — enterprise-v1

This **controlled lab** measures real local jobs on disposable fixtures. The labels come from the job definitions, not detector verdicts. It exercises five benign workflow types without recording user activity. It is not an independently labeled enterprise deployment, a user study, or part of the [public IoT cohort](iot23-pilot.md).

## What ran

| Workload | Operation | Sessions | Events | Alerts |
| --- | --- | ---: | ---: | ---: |
| `coding-agent` | A local SmolLM2 model selected Python arithmetic edits, tested them, retried with feedback and checked a completed module. | 3 | 90 | 0 |
| `build-install` | Git clone, Python wheel build, pip installation from a temporary local dependency index and an import check. | 3 | 36 | 0 |
| `administration` | Checked service readiness, backed up four documents and verified the restored bytes. | 3 | 39 | 0 |
| `ci-cd` | Clean checkout, build, isolated target install, tests, status publication and artifact upload/download verification. | 3 | 45 | 0 |
| `workstation` | Git clone, documentation retrieval, local edit, diff check and fetch. | 3 | 48 | 0 |

The first development run produced **258 events**: 45 TLS bursts and 213 HTTP actions. Under the default policy, all three coding sessions were `benign_dev_agent`, and the other twelve were `scripted_automation`. The workstation activity was scripted rather than human-paced. The results describe these jobs only: all destinations are loopback, which the default policy treats as developer-local. No detector settings were changed.

### How to interpret this cohort

- The five job templates share tooling, host and timing conditions. All repetitions belong to one development group, with no held-out claim. They are not 15 independent users. Each job is one negative host-session, regardless of the number of HTTP requests.
- The model is a small local instruction model, not a commercial coding assistant. It ranks a finite set of single-letter patch choices. Failed choices are removed, so task completion does not measure model accuracy. Only predefined operator templates are run. Requests use separate TLS connections, a growing task history, a one-letter response and a known model endpoint. This does not reproduce cloud inference, streaming responses or arbitrary tool calls.
- The jobs model common operations, not production infrastructure. The backup service is temporary; artifact publication does not deploy to production. Git, package and documentation transfers use local HTTP. The exercise does not cover privileged administration, off-host services, actual employee activity or multiplexed traffic.
- No positive sessions or full-host monitoring were included. Recall, precision with zero alerts, and false alerts per host-day are undefined. Do not pool this cohort with independent data or infer a production false-positive rate.

## Reproduce

Run from a trusted checkout on Linux with `uv`, Git and OpenSSL 3. The [job runner](../examples/enterprise_lab/run.py) uses CPython 3.13 and an isolated script environment. It does not add ML dependencies to OodaTap. Setup downloads public model files (about 139 MB) and packages. No model API key, live capture, administrator privileges or corporate accounts are needed.

```bash
set -eu
model_dir=$(mktemp -d)
base=https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct/resolve/12fd25f77366fa6b3b4b768ec3050bf629380bac
curl -fsSL "$base/tokenizer.json" -o "$model_dir/tokenizer.json"
curl -fsSL "$base/onnx/model_quantized.onnx" -o "$model_dir/model_quantized.onnx"
uv run --no-project --python 3.13 --script examples/enterprise_lab/run.py \
  --model-dir "$model_dir" --repeats 3 --out validation-data/enterprise-v1
rm "$model_dir/tokenizer.json" "$model_dir/model_quantized.onnx"
rmdir "$model_dir"
uv run --locked oodatap validate validation-data/enterprise-v1/manifest.json \
  --policy policies/default_policy.yaml --out out/enterprise-dev-v1.json
```

The [model helper](../examples/enterprise_lab/model.py) checks pinned SHA-256 digests before loading [HuggingFaceTB/SmolLM2-135M-Instruct](https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct) (Apache 2.0). Model weights are not redistributed. Use fresh output paths for another run. Timings, request counts and verdicts may vary across runs. The original run used Linux x86-64 and CPython 3.13.13.

## Observation boundary

The runner starts its own short-lived services bound to loopback on ephemeral ports. It does not read network interfaces, existing shell history, repositories or browser profiles. It creates its own fixture repository, packages and TLS certificate. Only its own successful HTTP transfers and model client requests contribute measurements. No third-party traffic is needed during the jobs.

- HTTP timings are server handler times, measured after request headers and through the response write. Volumes are request/response **body bytes**, not wire bytes; GET requests have zero body bytes.
- Model TLS timings and encrypted record lengths come from the CPython client's TLS record-header callback after handshake. The server disables session tickets. Burst boundaries are derived, record counts observed. No TLS keys, prompts, response contents, files, URLs or raw headers are included in the JSONL.
- All timestamps use a common per-session offset preserving relative ordering. Protocol, loopback addresses, ephemeral service ports and known model endpoint status are retained. These are normalized endpoint observations, not packet captures. The model server does not run as part of the OodaTap CLI.
- A successful run publishes a new local manifest and JSONL files only after every job finishes. Keep `validation-data/` and `out/` local. Do not replace the fixture endpoints with production services.
