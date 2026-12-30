"""
Open-RBA End-to-End Analytical Pipeline & CLI Entry Point.

Executes the complete 5-stage Risk-Based Alerting pipeline:
    1. Ingestion & Normalization (SQLite persistence + deduplication)
    2. Temporal Correlation (Session window burst reduction)
    3. Threat Intelligence Enrichment (AbuseIPDB + exponential decay e^-lambda*t)
    4. MITRE ATT&CK Mapping (Kill-chain depth evaluation)
    5. Dynamic Multi-Factor Risk Scoring (Normalized prioritization & entity ranking)
"""

import sys
import os
import csv
import json
import time
import resource
import argparse
from pathlib import Path
from typing import Dict, List, Optional, Any

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from src.ingestion.wazuh_client import WazuhClient
from src.ingestion.database import AlertDatabase
from src.correlation.engine import correlate_alerts, alert_reduction_ratio, CorrelatedIncident
from src.enrichment.client import ThreatIntelClient
from src.attck.mapper import ATTACKMapper
from src.scoring.engine import RiskScoringEngine, ScoredIncident, EntityIncident


DEFAULT_MOCK_INTEL = {
    "203.0.113.45": {
        "score": 88.0,
        "last_reported_at": "2026-10-01T08:00:00Z"
    },
    "198.51.100.99": {
        "score": 45.0,
        "last_reported_at": "2026-09-20T00:00:00Z"
    }
}


class OpenRBAPipeline:
    """Orchestrates the 5-stage Open-RBA incident prioritization workflow."""

    def __init__(
        self,
        db_path: str = "data/alerts.db",
        weights_config: str = "config/weights.yaml",
        api_key: Optional[str] = None,
        mock_intel: Optional[Dict[str, Any]] = None,
        use_mock_cti: bool = False,
        scoring_version: Optional[str] = None,
        correlation_mode: Optional[str] = None,
    ):
        base_dir = Path(__file__).parent.parent
        resolved_db = db_path if Path(db_path).is_absolute() else str(base_dir / db_path)
        resolved_weights = weights_config if Path(weights_config).is_absolute() else str(base_dir / weights_config)

        self.db_path = resolved_db
        self.wazuh_client = WazuhClient(db_path=resolved_db)
        self.db = self.wazuh_client.db
        self.scoring_engine = RiskScoringEngine(config_path=resolved_weights, scoring_version=scoring_version)
        self.attack_mapper = ATTACKMapper()
        cfg_corr_mode = self.scoring_engine.config.get("correlation", {}).get("mode", "source_ip")
        self.correlation_mode = correlation_mode or cfg_corr_mode

        # Load lambda decay factor and allowlist from config
        decay_cfg = self.scoring_engine.config.get("temporal_decay", {})
        lambda_factor = float(decay_cfg.get("lambda_factor", 0.05))
        max_age_days = int(decay_cfg.get("max_indicator_age_days", 90))
        cti_cfg = self.scoring_engine.config.get("cti", {}) or {}
        allowlist = cti_cfg.get("allowlist", []) or []

        # Configurable mock intelligence for offline testing
        if mock_intel is not None:
            active_mock_intel = mock_intel
        elif use_mock_cti:
            active_mock_intel = DEFAULT_MOCK_INTEL
        else:
            active_mock_intel = {}

        self.cti_client = ThreatIntelClient(
            api_key=api_key or os.getenv("ABUSEIPDB_API_KEY"),
            db_path=resolved_db,
            lambda_factor=lambda_factor,
            max_age_days=max_age_days,
            mock_data=active_mock_intel,
            allowlist=allowlist,
        )

    def run(
        self,
        file_path: Optional[str] = None,
        limit: int = 100,
        since: Optional[str] = None,
        db_limit: Optional[int] = None,
        indexer_url: Optional[str] = None,
        index_pattern: str = "wazuh-alerts-*",
        verify_ssl: Optional[bool] = None,
        use_agent_inventory: bool = False,
        api_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Executes the complete pipeline and returns structured evaluation metrics."""
        t0 = time.perf_counter()

        # Optional dynamic agent inventory enrichment from Wazuh management API (:55000)
        agents_registered = 0
        if use_agent_inventory:
            resolved_api = api_url or os.getenv("WAZUH_API_URL", "https://localhost:55000")
            agents = self.wazuh_client.fetch_agent_inventory(api_url=resolved_api, verify_ssl=verify_ssl)
            agents_registered = self.scoring_engine.register_agent_inventory(agents)

        # --- Stage 1: Ingestion ---
        ingested_count = 0
        dead_letter_count = 0
        if indexer_url:
            ingested_count = self.wazuh_client.ingest_from_indexer(
                indexer_url=indexer_url,
                index_pattern=index_pattern,
                verify_ssl=verify_ssl,
                limit=limit,
            )
            dead_letter_count = self.wazuh_client.last_dead_letter_count
        elif file_path:
            ingested_count = self.wazuh_client.ingest_from_file(file_path, limit=limit)
            dead_letter_count = self.wazuh_client.last_dead_letter_count

        if since:
            raw_alerts = self.db.fetch_since(since, limit=db_limit)
        elif db_limit is not None and db_limit > 0:
            # fetch_recent returns descending; reverse to chronological for correlation
            raw_alerts = list(reversed(self.db.fetch_recent(limit=db_limit)))
        else:
            raw_alerts = self.db.fetch_all()

        if not raw_alerts:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
            return {
                "status": "empty",
                "raw_alerts_count": 0,
                "new_ingested": ingested_count,
                "incidents_count": 0,
                "reduction_ratio": 0.0,
                "scored_incidents": [],
                "entities": [],
                "stats": {
                    "runtime_ms": elapsed_ms,
                    "peak_rss_mb": rss_mb,
                    "alerts_per_sec": 0.0,
                    "dead_letter_count": dead_letter_count,
                    "agents_registered": agents_registered,
                    "scoring_version": self.scoring_engine.scoring_version,
                    "correlation_mode": self.correlation_mode,
                },
            }

        # --- Stage 2: Correlation ---
        corr_cfg = self.scoring_engine.config.get("correlation", {}) or {}
        window_seconds = int(corr_cfg.get("time_window_seconds", 120))
        max_duration = corr_cfg.get("max_duration_seconds", 1800)
        max_duration_seconds = int(max_duration) if max_duration is not None else None
        correlated = correlate_alerts(
            raw_alerts,
            window_seconds=window_seconds,
            mode=self.correlation_mode,
            max_duration_seconds=max_duration_seconds,
        )
        reduction = alert_reduction_ratio(len(raw_alerts), len(correlated))

        # --- Stage 3, 4, 5: Enrichment, ATT&CK, Risk Scoring ---
        scored_incidents = self.scoring_engine.score_all(correlated, self.cti_client, self.attack_mapper)
        ranked_entities = self.scoring_engine.aggregate_by_entity(scored_incidents)

        elapsed_s = max(time.perf_counter() - t0, 1e-6)
        elapsed_ms = round(elapsed_s * 1000.0, 2)
        rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)

        return {
            "status": "success",
            "raw_alerts_count": len(raw_alerts),
            "new_ingested": ingested_count,
            "incidents_count": len(scored_incidents),
            "reduction_ratio": reduction,
            "scored_incidents": scored_incidents,
            "entities": ranked_entities,
            "stats": {
                "runtime_ms": elapsed_ms,
                "peak_rss_mb": rss_mb,
                "alerts_per_sec": round(len(raw_alerts) / elapsed_s, 1),
                "dead_letter_count": dead_letter_count,
                "agents_registered": agents_registered,
                "scoring_version": self.scoring_engine.scoring_version,
                "correlation_mode": self.correlation_mode,
            },
        }


def serialize_results(results: Dict[str, Any]) -> Dict[str, Any]:
    """Converts pipeline output dataclasses into JSON-serializable dicts."""
    incidents = []
    for rank, s in enumerate(results.get("scored_incidents", []), 1):
        inc = s.incident
        incidents.append({
            "rank": rank,
            "incident_risk": s.incident_risk,
            "base_risk": s.base_risk,
            "agent_name": inc.agent_name,
            "asset_tier": s.asset_tier,
            "asset_multiplier": s.asset_multiplier,
            "tactic": s.attack.primary_tactic,
            "technique": s.attack.primary_technique,
            "src_ip": inc.src_ip,
            "src_ips": getattr(inc, "src_ips", []),
            "users": getattr(inc, "users", []),
            "fim_paths": getattr(inc, "fim_paths", []),
            "alert_count": inc.alert_count,
            "max_severity": inc.max_severity,
            "first_seen": inc.first_seen,
            "last_seen": inc.last_seen,
            "representative_rule_id": inc.representative_rule_id,
            "representative_description": inc.representative_description,
            "cti_source": s.cti.source,
            "cti_decayed_score": s.cti.decayed_score,
            "score_breakdown": s.score_breakdown,
        })
    entities = []
    for rank, e in enumerate(results.get("entities", []), 1):
        entities.append({
            "rank": rank,
            "agent_name": e.agent_name,
            "asset_tier": e.asset_tier,
            "asset_multiplier": e.asset_multiplier,
            "total_entity_risk": e.total_entity_risk,
            "incident_count": e.incident_count,
            "distinct_tactics": e.distinct_tactics,
            "tactics_depth_bonus": e.tactics_depth_bonus,
            "raw_incident_risk_sum": e.raw_incident_risk_sum,
        })
    return {
        "status": results.get("status"),
        "raw_alerts_count": results.get("raw_alerts_count", 0),
        "new_ingested": results.get("new_ingested", 0),
        "incidents_count": results.get("incidents_count", 0),
        "reduction_ratio": results.get("reduction_ratio", 0.0),
        "stats": results.get("stats", {}),
        "scored_incidents": incidents,
        "entities": entities,
    }


def export_results_json(results: Dict[str, Any], out_path: str) -> Path:
    """Exports prioritized incidents, entity summaries, and run stats as JSON."""
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(serialize_results(results), indent=2), encoding="utf-8")
    return p


def export_results_csv(results: Dict[str, Any], out_path: str) -> Path:
    """Exports the prioritized incident queue as CSV."""
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = serialize_results(results)
    fieldnames = [
        "rank", "incident_risk", "agent_name", "asset_tier", "tactic", "technique",
        "src_ip", "alert_count", "max_severity", "first_seen", "last_seen",
        "representative_rule_id", "outcome", "confidence", "impact", "top_signals",
        "cti_source", "cti_decayed_score",
    ]
    with open(p, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for inc in payload["scored_incidents"]:
            bd = inc["score_breakdown"]
            writer.writerow({
                "rank": inc["rank"],
                "incident_risk": inc["incident_risk"],
                "agent_name": inc["agent_name"],
                "asset_tier": inc["asset_tier"],
                "tactic": inc["tactic"],
                "technique": inc["technique"],
                "src_ip": inc["src_ip"] or "LOCAL",
                "alert_count": inc["alert_count"],
                "max_severity": inc["max_severity"],
                "first_seen": inc["first_seen"],
                "last_seen": inc["last_seen"],
                "representative_rule_id": inc["representative_rule_id"],
                "outcome": bd.get("outcome", ""),
                "confidence": bd.get("confidence", ""),
                "impact": bd.get("impact", ""),
                "top_signals": "; ".join(bd.get("top_signals", [])),
                "cti_source": inc["cti_source"],
                "cti_decayed_score": inc["cti_decayed_score"],
            })
    return p


def format_table(results: Dict[str, Any], verbose: bool = False) -> str:
    """Formats pipeline output into an executive ASCII summary table."""
    lines = []
    stats = results.get("stats", {})
    scoring_ver = stats.get("scoring_version", "v2")
    corr_mode = stats.get("correlation_mode", "target_aware")
    lines.append("=" * 106)
    lines.append("  🛡️  OPEN-RBA: RISK-BASED INCIDENT PRIORITIZATION PIPELINE")
    lines.append("=" * 106)

    raw_count = results["raw_alerts_count"]
    inc_count = results["incidents_count"]
    ratio = results["reduction_ratio"]

    lines.append(f"  • Total Raw Alerts Ingested : {raw_count} (dead-lettered: {stats.get('dead_letter_count', 0)})")
    lines.append(f"  • Correlated Incident Units : {inc_count} (mode: {corr_mode}, scorer: {scoring_ver})")
    lines.append(f"  • Alert Noise Reduction     : {ratio:.1%}")
    if stats:
        lines.append(
            f"  • Runtime / Peak RSS        : {stats.get('runtime_ms', 0.0):.2f} ms "
            f"({stats.get('alerts_per_sec', 0.0):.1f} alerts/s) | {stats.get('peak_rss_mb', 0.0):.2f} MB"
        )
    lines.append("-" * 106)

    lines.append("\n🏆 PRIORITIZED INCIDENT QUEUE (Ranked by Dynamic Risk Score):")
    lines.append("-" * 106)
    if scoring_ver == "v2":
        header = (
            f"{'RANK':<5} {'RISK':<6} {'HOST':<8} {'ASSET':<9} {'TACTIC':<21} {'TECH':<8} "
            f"{'SRC IP':<15} {'ALERTS':<6} {'CONF':<5} {'IMP':<5} {'OUTCOME'}"
        )
    else:
        header = f"{'RANK':<5} {'RISK':<6} {'HOST':<8} {'ASSET':<9} {'TACTIC':<22} {'TECH':<8} {'SRC IP':<15} {'ALERTS':<7}"
    lines.append(header)
    lines.append("-" * 106)

    for rank, s in enumerate(results["scored_incidents"], 1):
        inc = s.incident
        extra_ips = len(getattr(inc, "src_ips", []) or [])
        src = f"{inc.src_ip} (+{extra_ips - 1})" if (inc.src_ip and extra_ips > 1) else (inc.src_ip or "LOCAL")
        tactic = s.attack.primary_tactic
        tech = s.attack.primary_technique
        if scoring_ver == "v2":
            bd = s.score_breakdown
            lines.append(
                f"#{rank:<4} {s.incident_risk:<6.2f} {inc.agent_name:<8} {s.asset_tier:<9} "
                f"{tactic:<21} {tech:<8} {src:<15} {inc.alert_count:<6} "
                f"{bd.get('confidence', 0.0):<5.2f} {bd.get('impact', 0.0):<5.2f} {bd.get('outcome', '')}"
            )
            if verbose and bd.get("top_signals"):
                lines.append(f"      signals: {', '.join(bd['top_signals'])}")
        else:
            lines.append(
                f"#{rank:<4} {s.incident_risk:<6.2f} {inc.agent_name:<8} {s.asset_tier:<9} "
                f"{tactic:<22} {tech:<8} {src:<15} {inc.alert_count:<7}"
            )
    lines.append("-" * 106)

    lines.append("\n🎯 ENTITY TARGET SUMMARY (Host-Level Multi-Stage Intrusion Rollup):")
    lines.append("-" * 106)
    e_header = f"{'RANK':<5} {'HOST':<8} {'ASSET':<9} {'ENTITY RISK':<12} {'INCIDENTS':<10} {'TACTICS OBSERVED':<35} {'BONUS':<6}"
    lines.append(e_header)
    lines.append("-" * 106)

    for rank, e in enumerate(results["entities"], 1):
        tactics_str = ", ".join(e.distinct_tactics)
        lines.append(
            f"#{rank:<4} {e.agent_name:<8} {e.asset_tier:<9} {e.total_entity_risk:<12.2f} "
            f"{e.incident_count:<10} {tactics_str:<35} {e.tactics_depth_bonus}x"
        )
    lines.append("=" * 106)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Open-RBA Prioritization Pipeline")
    parser.add_argument("--file", type=str, default=None,
                        help="Path to JSON alert file to ingest and prioritize (optional)")
    parser.add_argument("--indexer", nargs="?", const="default", default=None,
                        help="Ingest live alerts from Wazuh OpenSearch Indexer (:9200), optional URL")
    parser.add_argument("--index-pattern", type=str, default="wazuh-alerts-*",
                        help="OpenSearch index pattern for --indexer")
    parser.add_argument("--insecure", action="store_true",
                        help="Disable TLS verification for local self-signed certs")
    parser.add_argument("--use-agent-inventory", action="store_true",
                        help="Fetch agent inventory from Wazuh API (:55000) to enrich asset tiers")
    parser.add_argument("--demo", action="store_true",
                        help="Run in demo mode with bundled sample alerts and mock CTI")
    parser.add_argument("--mock-cti", action="store_true",
                        help="Enable offline mock CTI indicators")
    parser.add_argument("--db", type=str, default="data/alerts.db",
                        help="Target SQLite alerts database")
    parser.add_argument("--weights", type=str, default="config/weights.yaml",
                        help="Path to multi-factor weights configuration")
    parser.add_argument("--limit", type=int, default=500,
                        help="Maximum alerts to ingest from file or indexer")
    parser.add_argument("--since", type=str, default=None,
                        help="Only correlate alerts at or after this ISO-8601 timestamp")
    parser.add_argument("--db-limit", type=int, default=None,
                        help="Maximum recent alerts to pull from the database for scoring")
    parser.add_argument("--no-ingest", action="store_true",
                        help="Skip file/indexer ingestion and score existing alerts in the database")
    parser.add_argument("--scoring-version", type=str, choices=["v1", "v2"], default=None,
                        help="Override scoring engine version (v1 or v2)")
    parser.add_argument("--correlation-mode", type=str, choices=["source_ip", "target_aware"], default=None,
                        help="Override correlation mode (source_ip or target_aware)")
    parser.add_argument("--json", dest="json_out", type=str, default=None,
                        help="Write structured pipeline results to JSON file")
    parser.add_argument("--csv", dest="csv_out", type=str, default=None,
                        help="Write prioritized incident queue to CSV file")
    parser.add_argument("--verbose", action="store_true",
                        help="Show per-incident v2 top explainability signals")

    args = parser.parse_args()
    use_mock = args.mock_cti or args.demo
    verify_ssl = not args.insecure and (os.getenv("WAZUH_VERIFY_SSL", "true").lower() in ("true", "1", "yes"))

    pipeline = OpenRBAPipeline(
        db_path=args.db,
        weights_config=args.weights,
        use_mock_cti=use_mock,
        scoring_version=args.scoring_version,
        correlation_mode=args.correlation_mode,
    )

    target_file = None
    target_indexer = None
    if not args.no_ingest:
        if args.indexer is not None:
            target_indexer = (
                args.indexer if args.indexer != "default"
                else os.getenv("WAZUH_INDEXER_URL", "https://localhost:9200")
            )
        elif args.demo:
            base_dir = Path(__file__).parent.parent
            default_sample = str(base_dir / "data" / "sample_alerts.json")
            if Path(default_sample).exists():
                target_file = default_sample
                print(f"[Notice] Demo mode: Loading bundled sample alerts from {default_sample}...")
        elif args.file:
            target_file = args.file
        elif pipeline.db.count() == 0:
            print("[Notice] Alerts database is empty. Use '--demo', '--file <path>', or '--indexer' to ingest alerts.")

    try:
        results = pipeline.run(
            file_path=target_file,
            limit=args.limit,
            since=args.since,
            db_limit=args.db_limit,
            indexer_url=target_indexer,
            index_pattern=args.index_pattern,
            verify_ssl=verify_ssl,
            use_agent_inventory=args.use_agent_inventory,
        )
    except Exception as e:
        print(f"[Error] Pipeline execution failed: {e}", file=sys.stderr)
        sys.exit(1)

    print(format_table(results, verbose=args.verbose))
    if args.json_out:
        out = export_results_json(results, args.json_out)
        print(f"[Export] JSON written to {out}")
    if args.csv_out:
        out = export_results_csv(results, args.csv_out)
        print(f"[Export] CSV written to {out}")


if __name__ == "__main__":
    main()
