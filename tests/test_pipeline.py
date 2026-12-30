"""
End-to-end integration tests for Open-RBA Analytical Pipeline.
Validates the complete 5-stage workflow from raw file ingestion to prioritized entity queues.
"""

import pytest
from pathlib import Path
from src.pipeline import OpenRBAPipeline


def test_full_pipeline_sample_alerts(tmp_path):
    db_file = tmp_path / "pipeline_test.db"
    sample_file = Path(__file__).parent.parent / "data" / "sample_alerts.json"
    weights_file = Path(__file__).parent.parent / "config" / "weights.yaml"

    pipeline = OpenRBAPipeline(
        db_path=str(db_file),
        weights_config=str(weights_file),
        scoring_version="v1",
    )

    results = pipeline.run(file_path=str(sample_file))

    assert results["status"] == "success"
    assert results["raw_alerts_count"] == 8
    assert results["incidents_count"] == 5
    # 8 alerts compressed into 5 incidents
    assert results["reduction_ratio"] == 0.375

    # Check scored incidents
    scored = results["scored_incidents"]
    assert len(scored) == 5

    # Verify descending risk sort order
    risks = [s.incident_risk for s in scored]
    assert risks == sorted(risks, reverse=True)

    # With dynamic weight renormalization, the Level 12 Privilege Escalation (sudoers modification)
    # is ranked #1 (instead of being penalized by missing external CTI)
    assert scored[0].attack.primary_tactic == "Privilege Escalation"
    assert "sudoers" in scored[0].incident.representative_description.lower()
    assert scored[0].score_breakdown["renormalized"] is True

    # Check ranked entities
    entities = results["entities"]
    assert len(entities) == 2  # web01 and db01

    # web01 has 3 distinct tactics (Initial Access, Credential Access, Privilege Escalation)
    # so it should receive the 1.6x multi-stage bonus and be ranked #1
    assert entities[0].agent_name == "web01"
    assert entities[0].tactics_depth_bonus == 1.6
    assert len(entities[0].distinct_tactics) == 3


def test_full_pipeline_empty_db(tmp_path):
    db_file = tmp_path / "empty.db"
    pipeline = OpenRBAPipeline(db_path=str(db_file))
    results = pipeline.run(file_path=None)
    assert results["status"] == "empty"
    assert results["raw_alerts_count"] == 0
    assert results["incidents_count"] == 0


def test_pipeline_since_window(tmp_path):
    db_file = tmp_path / "since_test.db"
    sample_file = Path(__file__).parent.parent / "data" / "sample_alerts.json"
    weights_file = Path(__file__).parent.parent / "config" / "weights.yaml"

    pipeline = OpenRBAPipeline(db_path=str(db_file), weights_config=str(weights_file))
    pipeline.run(file_path=str(sample_file))

    # Only last 2 alerts occurred at >= 10:15:00Z
    windowed = pipeline.run(since="2026-10-05T10:15:00Z")
    assert windowed["raw_alerts_count"] == 2
    assert windowed["incidents_count"] == 2


def test_full_pipeline_v2_default(tmp_path):
    db_file = tmp_path / "pipeline_v2.db"
    sample_file = Path(__file__).parent.parent / "data" / "sample_alerts.json"
    weights_file = Path(__file__).parent.parent / "config" / "weights.yaml"

    pipeline = OpenRBAPipeline(db_path=str(db_file), weights_config=str(weights_file), use_mock_cti=True)
    results = pipeline.run(file_path=str(sample_file))

    assert results["status"] == "success"
    scored = results["scored_incidents"]
    assert scored[0].score_breakdown["version"] == "v2"
    assert scored[0].attack.primary_tactic == "Privilege Escalation"
    assert "top_signals" in scored[0].score_breakdown
    entities = results["entities"]
    assert 0.0 <= entities[0].total_entity_risk <= 100.0
    assert entities[0].agent_name == "web01"
    assert results["stats"]["runtime_ms"] >= 0.0
    assert results["stats"]["scoring_version"] == "v2"


def test_pipeline_exports_and_explainability_table(tmp_path):
    """Pipeline exports JSON/CSV and displays v2 explainability fields in verbose table."""
    import json
    import csv
    from src.pipeline import export_results_json, export_results_csv, format_table

    db_file = tmp_path / "export_test.db"
    sample_file = Path(__file__).parent.parent / "data" / "sample_alerts.json"
    weights_file = Path(__file__).parent.parent / "config" / "weights.yaml"

    pipeline = OpenRBAPipeline(db_path=str(db_file), weights_config=str(weights_file), use_mock_cti=True)
    results = pipeline.run(file_path=str(sample_file))

    table = format_table(results, verbose=True)
    assert "OUTCOME" in table
    assert "signals:" in table
    assert "Runtime / Peak RSS" in table

    jpath = export_results_json(results, str(tmp_path / "out.json"))
    data = json.loads(jpath.read_text(encoding="utf-8"))
    assert data["incidents_count"] == 5
    assert "stats" in data
    assert data["scored_incidents"][0]["score_breakdown"]["version"] == "v2"

    cpath = export_results_csv(results, str(tmp_path / "out.csv"))
    with open(cpath, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 5
    assert rows[0]["outcome"] != ""
    assert rows[0]["top_signals"] != ""


def test_pipeline_agent_inventory_and_indexer_wiring(tmp_path):
    """use_agent_inventory wires fetch_agent_inventory into register_agent_inventory."""
    from unittest.mock import patch

    db_file = tmp_path / "wired.db"
    sample_file = Path(__file__).parent.parent / "data" / "sample_alerts.json"
    weights_file = Path(__file__).parent.parent / "config" / "weights.yaml"

    pipeline = OpenRBAPipeline(db_path=str(db_file), weights_config=str(weights_file), use_mock_cti=True)
    with patch.object(pipeline.wazuh_client, "fetch_agent_inventory", return_value=[{"name": "new-db", "group": ["databases"]}]) as mock_inv:
        results = pipeline.run(file_path=str(sample_file), use_agent_inventory=True)
        assert mock_inv.call_count == 1
        assert results["stats"]["agents_registered"] == 1
        assert pipeline.scoring_engine.get_asset_context("new-db") == ("critical", 3.0)
