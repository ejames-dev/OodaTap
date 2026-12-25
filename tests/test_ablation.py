"""Paired development studies must not change the baseline or read holdouts."""

import json
from pathlib import Path

from typer.testing import CliRunner

from oodatap.benchmark.ablation import run_ablation, variants
from oodatap.benchmark.generator import generate_scenario
from oodatap.benchmark.validation import run_validation
from oodatap.cli import app
from oodatap.detectors.engine import OodaTapEngine
from oodatap.ingest.jsonl import write_jsonl


def test_development_ablation_agrees_with_validation(tmp_path: Path) -> None:
    scenario = generate_scenario("benign_dev_agent", seed=55)
    write_jsonl(scenario.events, tmp_path / "dev.jsonl")
    (tmp_path / "held.jsonl").write_text("must never parse this", encoding="utf-8")
    data = {
        "origin": "synthetic",
        "schema_version": 1,
        "sessions": [
            {
                "group": name,
                "split": split,
                "sources": {"jsonl": name + ".jsonl"},
                "hosts": {
                    scenario.primary_host: {"expected_alert": False, "monitored_seconds": 86400}
                },
            }
            for name, split in [("dev", "development"), ("held", "held-out")]
        ],
    }
    manifest = tmp_path / "labels.json"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    report = run_ablation(manifest)
    results = report.adapters["jsonl"]
    assert results["baseline"].metrics == run_validation(manifest).adapters["jsonl"]
    assert all(row.metrics.sessions == 1 for row in results.values())
    without = results["without_dev_suppression"]
    assert without.metrics.false_alerts_per_1000_benign_host_days == 1000
    assert without.alerts_added == 1 and without.alerts_removed == 0
    assert without.mean_composite == results["baseline"].mean_composite
    assert scenario.primary_host not in report.model_dump_json()
    assert "dev.jsonl" not in report.model_dump_json()


def test_masks_do_not_mutate_evidence_or_create_missing_tls() -> None:
    engine = OodaTapEngine()
    scenario = generate_scenario("hybrid_human_agent_intrusion", seed=88)
    host = engine.analyze_events(scenario.events).host_verdicts[0]
    before = host.model_dump()
    result = dict(variants(engine, host))
    assert host.model_dump() == before
    assert engine.analyze_events(scenario.events).host_verdicts[0] == host
    assert result["without_kinematics"].scores.kinematics.handoffs == []
    assert host.scores.kinematics.handoffs
    masked = result["without_sawtooth"].scores
    assert masked.sawtooth.turn_count == host.scores.sawtooth.turn_count > 0
    assert masked.sawtooth.score == 0
    weights = engine.policy.scoring.weights
    expected = weights.coupler * masked.coupler.score + weights.kinematics * masked.kinematics.score
    assert masked.composite == round(expected, 4)


def test_cli_distinguishes_downgraded_verdict_from_removed_alert(tmp_path: Path) -> None:
    output = tmp_path / "results.json"
    args = ["ablate", "--seeds", "2", "--out", str(output)]
    runner = CliRunner()
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload == json.loads(result.stdout)
    rows = payload["adapters"]["synthetic"]
    assert len(rows) == 5
    assert rows["baseline"]["metrics"]["sessions"] == 10
    without = rows["without_coupler"]
    assert without["alerts_removed"] == 0
    assert without["verdict_changes"]["hybrid_human_agent_intrusion -> suspicious_loop"] == 2
    assert runner.invoke(app, args).exit_code != 0
    assert runner.invoke(app, ["ablate", "--held-out"]).exit_code != 0
    assert runner.invoke(app, ["ablate", "manifest.json", "--seeds", "2"]).exit_code != 0


def test_kinematic_only_fallback_is_removed_with_its_evidence() -> None:
    from oodatap.schemas import CouplerEvidence, KinematicsEvidence, SawtoothEvidence

    engine = OodaTapEngine()
    host = engine.decide_host(
        "192.0.2.1",
        [],
        [],
        SawtoothEvidence(score=0),
        CouplerEvidence(score=0),
        KinematicsEvidence(score=0.70, scanner_regularity_score=0),
    )
    assert host.scores.composite == 0.504
    assert host.is_alert
    study = dict(variants(engine, host))
    assert {key for key, h in study.items() if not h.is_alert} == {"without_kinematics"}
