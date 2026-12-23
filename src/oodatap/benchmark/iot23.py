"""Offline import of the three public, benign IoT-23 Zeek scenarios only."""

from __future__ import annotations

import json
from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
from ipaddress import ip_address, ip_network
from pathlib import Path
from tempfile import TemporaryDirectory

from oodatap.benchmark.validation import CorpusError, HostLabel, Manifest, Session, Split
from oodatap.policy import PolicyConfig, load_policy

REVISION = "iot23-benign-v1"
ATTRIBUTION = (
    "Sebastian Garcia, Agustin Parmisano and Maria Jose Erquiaga, IoT-23 v1.0.0, "
    "https://doi.org/10.5281/zenodo.4743746, CC BY 4.0 "
    "https://creativecommons.org/licenses/by/4.0/. Adapted: selected benign Zeek flows, "
    "remapped addresses, shifted timestamps, removed identifiers and separated labels."
)


@dataclass(frozen=True)
class Scenario:
    number: int
    split: Split
    digest: str


SCENARIOS = (
    Scenario(4, "development", "aebe40ea0e03b120265a5c7bc140dd9b0d3fe2fce65559e84776b7dd5360e71e"),
    Scenario(5, "development", "f36db06e7d6ba7364e932a5b003f75835e004b320d70019e8a2f0ba8685d9262"),
    Scenario(7, "held-out", "fb37fb38393c48b064d3afd373b075ffe31063d4924a2df1c5d13fc490b830cc"),
)

# Keep IP family and default-policy internal/external membership, not original subnets.
_POOLS = {
    (4, True): ip_network("10.240.0.0/16"),
    (4, False): ip_network("198.18.0.0/15"),
    (6, True): ip_network("fd00:240::/64"),
    (6, False): ip_network("2001:db8::/64"),
}
_KEEP = (
    "id.orig_p",
    "id.resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_ip_bytes",
    "resp_ip_bytes",
    "resp_pkts",
)


def _project(data: bytes, policy: PolicyConfig) -> list[dict[str, str | float]]:
    """Keep only Zeek inputs; published logs mix tabs and spaces around the labels."""
    aliases: dict[str, str] = {}

    def alias(value: str) -> str:
        if value not in aliases:
            pool = _POOLS[ip_address(value).version, policy.is_internal_ip(value)]
            replacement = str(pool[len(aliases) + 1])
            original_dev = policy.is_dev_allowlisted_destination(value, 0)
            if policy.is_internal_ip(value) != policy.is_internal_ip(replacement) or (
                original_dev != policy.is_dev_allowlisted_destination(replacement, 0)
            ):
                raise CorpusError("Address remapping would change policy classification")
            aliases[value] = replacement
        return aliases[value]

    fields: list[str] = []
    start: Decimal | None = None
    records = []
    for line in data.decode("utf-8").splitlines():
        if line.startswith("#fields"):
            fields = line.split()[1:]
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split()
        if not fields or len(fields) != len(parts):
            raise CorpusError("Unrecognized IoT-23 row layout")
        row = dict(zip(fields, parts, strict=True))
        if row.get("label", "").lower() != "benign":
            raise CorpusError("Missing or non-benign flow label; refusing the entire scenario")
        ts = Decimal(row["ts"])
        if start is None:
            start = ts
        record: dict[str, str | float] = {k: row[k] for k in _KEEP if row[k] != "-"}
        # Use a nonzero epoch so missing-time sentinels remain distinguishable.
        record["ts"] = float(ts - start + 1_600_000_000)
        for key in ("id.orig_h", "id.resp_h"):
            record[key] = alias(row[key])
        records.append(record)
    if not records:
        raise CorpusError("Empty IoT-23 scenario")
    return records


def prepare_iot23(source: Path, output: Path) -> Manifest:
    """Verify inputs before parsing. Publish only after all three sessions succeed."""
    if output.exists():
        raise CorpusError("Choose a new output directory")
    policy = load_policy()
    sessions = []
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temporary:
        root = Path(temporary) / REVISION
        root.mkdir(mode=0o700)
        for spec in SCENARIOS:
            # All three pinned inputs are below 200 KiB. Avoid reading a capture by mistake.
            with (source / f"{spec.number}.log").open("rb") as stream:
                data = stream.read(256 * 1024)
            if sha256(data).hexdigest() != spec.digest:
                raise CorpusError(f"Scenario {spec.number} does not match the pinned IoT-23 file")
            records = _project(data, policy)
            name = f"scenario-{spec.number}"
            relative = Path(name) / "conn.log"
            (root / name).mkdir()
            with (root / relative).open("w", encoding="utf-8", newline="\n") as stream:
                for record in records:
                    stream.write(json.dumps(record, allow_nan=False) + "\n")
            originators = sorted({str(row["id.orig_h"]) for row in records})
            sessions.append(
                Session(
                    group=name,
                    split=spec.split,
                    sources={"zeek": relative},
                    hosts={ip: HostLabel(expected_alert=False) for ip in originators},
                )
            )
        manifest = Manifest(schema_version=1, origin="public-lab", sessions=sessions)
        (root / "manifest.json").write_text(
            manifest.model_dump_json(indent=2) + "\n", encoding="utf-8"
        )
        (root / "NOTICE.txt").write_text(f"{REVISION}\n{ATTRIBUTION}\n", encoding="utf-8")
        root.rename(output)
    return manifest
