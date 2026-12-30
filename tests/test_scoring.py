"""
Unit tests for Open-RBA Dynamic Multi-Factor Risk Scoring Engine (Module 5).
Tests normalized math, contextual asset multipliers, zero-threat safety,
and entity-centric aggregation with multi-stage attack depth bonuses.
"""

import pytest
from pathlib import Path
from src.correlation.engine import CorrelatedIncident
from src.enrichment.client import CTIReport, ThreatIntelClient
from src.attck.mapper import ATTACKProfile, ATTACKMapper
from src.scoring.engine import RiskScoringEngine, ScoredIncident, EntityIncident

CONFIG_PATH = str(Path(__file__).parent.parent / "config" / "weights.yaml")


def _make_sample_incident(
    agent_name="web01",
    src_ip="203.0.113.45",
    rule_level=10,
    technique_family="T1110",
    techniques=None
):
    return CorrelatedIncident(
        src_ip=src_ip,
        agent_name=agent_name,
        technique_family=technique_family,
        alert_count=4,
        max_severity=rule_level,
        first_seen="2026-10-05T10:14:01Z",
        last_seen="2026-10-05T10:14:07Z",
        alert_ids=[1, 2, 3, 4],
        mitre_techniques=techniques or ["T1110.001"],
        rule_ids=["5710", "5712"],
        representative_description="sshd: brute force attack"
    )


class TestRiskScoringEngine:
    @pytest.fixture
    def engine(self):
        return RiskScoringEngine(config_path=CONFIG_PATH, scoring_version="v1")

    def test_weights_sum_to_one(self, engine):
        total = engine.w_sev + engine.w_cti + engine.w_kc
        assert abs(total - 1.0) < 1e-6

    def test_asset_multiplier_mapping(self, engine):
        tier, mult = engine.get_asset_context("db01")
        assert tier == "critical"
        assert mult == 3.0

        tier, mult = engine.get_asset_context("web01")
        assert tier == "high"
        assert mult == 2.0

        tier, mult = engine.get_asset_context("fedora01")
        assert tier == "medium"
        assert mult == 1.5

        tier, mult = engine.get_asset_context("ephemeral-staging-node")
        assert tier == "low"
        assert mult == 1.0

    def test_score_incident_bounded(self, engine):
        inc = _make_sample_incident(agent_name="web01", rule_level=12)
        cti = CTIReport(
            ip="203.0.113.45", raw_score=90.0, normalized_score=0.9,
            decayed_score=0.8, indicator_age_days=2.0, is_private=False, source="mock"
        )
        attack = ATTACKProfile(
            primary_technique="T1110", primary_tactic="Credential Access",
            tactic_id="TA0006", stage_depth=6, normalized_depth=0.6, inferred=False
        )

        scored = engine.score_incident(inc, cti, attack)
        # Base risk must be bounded in [0.0, 1.0]
        assert 0.0 <= scored.base_risk <= 1.0
        # Incident risk with asset multiplier (2.0 for web01) must be <= 3.0
        assert 0.0 <= scored.incident_risk <= 3.0
        assert scored.asset_tier == "high"
        assert scored.asset_multiplier == 2.0

    def test_zero_threat_on_critical_asset_does_not_inflate(self, engine):
        # Benign or level 0 alert on critical server (db01)
        inc = _make_sample_incident(agent_name="db01", rule_level=0)
        cti = CTIReport(
            ip=None, raw_score=0.0, normalized_score=0.0,
            decayed_score=0.0, indicator_age_days=0.0, is_private=True, source="local"
        )
        # Minimum depth
        attack = ATTACKProfile(
            primary_technique="rule:0", primary_tactic="Initial Access",
            tactic_id="TA0001", stage_depth=1, normalized_depth=0.1, inferred=True
        )

        scored = engine.score_incident(inc, cti, attack)
        # Even with 3.0 asset multiplier, total score remains tiny (below 0.1)
        assert scored.incident_risk < 0.15

    def test_entity_aggregation_multi_stage_bonus(self, engine):
        # web01 targeted by 3 distinct tactics: Initial Access, Credential Access, Privilege Escalation
        inc1 = _make_sample_incident(agent_name="web01", rule_level=10, technique_family="T1110")
        inc2 = _make_sample_incident(agent_name="web01", rule_level=10, technique_family="T1190")
        inc3 = _make_sample_incident(agent_name="web01", rule_level=12, technique_family="T1548")

        mock_cti = CTIReport(ip="203.0.113.45", raw_score=80.0, normalized_score=0.8,
                             decayed_score=0.8, indicator_age_days=1.0, is_private=False, source="mock")

        att1 = ATTACKProfile("T1110", "Credential Access", "TA0006", 6, 0.6, False)
        att2 = ATTACKProfile("T1190", "Initial Access", "TA0001", 2, 0.2, False)
        att3 = ATTACKProfile("T1548", "Privilege Escalation", "TA0004", 5, 0.5, False)

        scored1 = engine.score_incident(inc1, mock_cti, att1)
        scored2 = engine.score_incident(inc2, mock_cti, att2)
        scored3 = engine.score_incident(inc3, mock_cti, att3)

        entities = engine.aggregate_by_entity([scored1, scored2, scored3])
        assert len(entities) == 1
        web_entity = entities[0]
        assert web_entity.agent_name == "web01"
        assert web_entity.incident_count == 3
        assert len(web_entity.distinct_tactics) == 3
        # 3 distinct tactics trigger 1.6x multi-stage bonus
        assert web_entity.tactics_depth_bonus == 1.6

        import math
        sorted_scored = sorted([scored1, scored2, scored3], key=lambda x: x.incident_risk, reverse=True)
        eff_risk = sorted_scored[0].incident_risk + (sorted_scored[1].incident_risk / (1.0 + math.log(2.0))) + (sorted_scored[2].incident_risk / (1.0 + math.log(3.0)))
        assert web_entity.total_entity_risk == round(eff_risk * 1.6, 3)
        raw_sum = round(scored1.incident_risk + scored2.incident_risk + scored3.incident_risk, 3)
        assert web_entity.raw_incident_risk_sum == raw_sum

    def test_dynamic_weight_renormalization_missing_cti(self, engine):
        # Internal host event with no public IP (e.g. /etc/sudoers FIM alert Level 12)
        inc = _make_sample_incident(agent_name="web01", src_ip=None, rule_level=12, technique_family="T1548")
        cti = CTIReport(
            ip="LOCAL", raw_score=0.0, normalized_score=0.0,
            decayed_score=0.0, indicator_age_days=0.0, is_private=True, source="local"
        )
        attack = ATTACKProfile(
            primary_technique="T1548", primary_tactic="Privilege Escalation",
            tactic_id="TA0004", stage_depth=9, normalized_depth=0.9, inferred=False
        )

        scored = engine.score_incident(inc, cti, attack)
        # Should be dynamically renormalized: CTI weight drops to 0, sev and kc re-sum to 1.0
        assert scored.score_breakdown["renormalized"] is True
        assert scored.score_breakdown["effective_weights"]["threat_intel"] == 0.0

        # With renormalization, base risk is (0.5833 * 0.8) + (0.4167 * 0.9) = 0.8417
        # On web01 (high tier, 2.0x), incident risk is ~1.683
        assert scored.base_risk > 0.80
        assert scored.incident_risk > 1.60

    def test_asset_tokenization_prevents_substring_false_positives(self, engine):
        # "capital-kiosk" must not match "api" in "capital" -> low
        tier, mult = engine.get_asset_context("capital-kiosk")
        assert tier == "low"
        assert mult == 1.0

        # "dbadmin-laptop" is an endpoint device, not a database server -> low
        tier, mult = engine.get_asset_context("dbadmin-laptop")
        assert tier == "low"
        assert mult == 1.0

        # "api-gateway-01" has distinct "api" token -> high
        tier, mult = engine.get_asset_context("api-gateway-01")
        assert tier == "high"
        assert mult == 2.0

        # "auth-ldap-server" has distinct "ldap" token -> critical
        tier, mult = engine.get_asset_context("auth-ldap-server")
        assert tier == "critical"
        assert mult == 3.0

    def test_diminishing_returns_bounds_alert_volume_spam(self, engine):
        # Simulate 50 low-level incidents (each risk ~0.5) on a workstation
        mock_cti = CTIReport(ip="203.0.113.45", raw_score=20.0, normalized_score=0.2,
                             decayed_score=0.2, indicator_age_days=1.0, is_private=False, source="mock")
        attack = ATTACKProfile("T1046", "Discovery", "TA0007", 2, 0.2, False)

        scored_list = []
        for i in range(50):
            inc = _make_sample_incident(agent_name="workstation-01", rule_level=5, technique_family="T1046")
            scored_list.append(engine.score_incident(inc, mock_cti, attack))

        entities = engine.aggregate_by_entity(scored_list)
        assert len(entities) == 1
        entity = entities[0]
        assert entity.incident_count == 50

        # Unbounded sum would be 50 * incident_risk (~15.0)
        # Logarithmic diminishing returns curve strictly bounds the volume storm
        assert entity.total_entity_risk < 7.0
        assert entity.total_entity_risk < entity.raw_incident_risk_sum

    def test_strict_weight_validation_negative(self, tmp_path):
        bad_config = tmp_path / "bad_weights.yaml"
        bad_config.write_text("weights:\n  severity: -0.1\n  threat_intel: 0.5\n  kill_chain: 0.6\n")
        with pytest.raises(ValueError, match="Weights must be non-negative"):
            RiskScoringEngine(str(bad_config))

    def test_strict_weight_validation_zero_sum(self, tmp_path):
        zero_config = tmp_path / "zero_weights.yaml"
        zero_config.write_text("weights:\n  severity: 0.0\n  threat_intel: 0.0\n  kill_chain: 0.0\n")
        with pytest.raises(ValueError, match="Sum of weights must be positive"):
            RiskScoringEngine(str(zero_config))

    def test_strict_tier_validation_unknown_tier(self, tmp_path):
        bad_tier = tmp_path / "bad_tier.yaml"
        bad_tier.write_text("assets:\n  hosts:\n    badhost: nonexistent_tier\n")
        with pytest.raises(ValueError, match="unknown asset tier"):
            RiskScoringEngine(str(bad_tier))

    def test_asset_hierarchy_test_tokens_override_critical(self, engine):
        # Ephemeral/testing tokens take precedence over critical/high server tokens
        tier, mult = engine.get_asset_context("test-db01")
        assert tier == "low"
        assert mult == 1.0

        tier, mult = engine.get_asset_context("dev-web01")
        assert tier == "low"
        assert mult == 1.0

        tier, mult = engine.get_asset_context("staging-dc01")
        assert tier == "low"
        assert mult == 1.0

    def test_register_agent_inventory_dynamic_hosts(self, engine):
        agents = [
            {"name": "discovered-db", "group": ["databases"]},
            {"name": "discovered-api", "group": ["web-servers"]},
            {"name": "generic-worker", "group": ["default"]}
        ]
        registered = engine.register_agent_inventory(agents)
        assert registered == 3

        tier, mult = engine.get_asset_context("discovered-db")
        assert tier == "critical"
        assert mult == 3.0

        tier, mult = engine.get_asset_context("discovered-api")
        assert tier == "high"
        assert mult == 2.0

        tier, mult = engine.get_asset_context("generic-worker")
        assert tier == "low"
        assert mult == 1.0

    def test_register_agent_inventory_ignores_debug_substring_and_keeps_test_low(self, engine):
        agents = [
            {"name": "test-db01", "group": ["databases"]},
            {"name": "worker-02", "group": ["debug-group"]},
        ]
        engine.register_agent_inventory(agents)
        assert engine.get_asset_context("test-db01") == ("low", 1.0)
        assert engine.get_asset_context("worker-02") == ("low", 1.0)


class TestRiskScoringEngineV2:
    @pytest.fixture
    def engine_v2(self):
        return RiskScoringEngine(config_path=CONFIG_PATH, scoring_version="v2")

    def test_v2_no_clean_ip_penalty(self, engine_v2):
        """A fresh unreported external IP (score=0) must not score lower than offline/unknown CTI."""
        inc = _make_sample_incident(agent_name="web01", src_ip="203.0.113.55", rule_level=10, technique_family="T1190")
        attack = ATTACKProfile("T1190", "Initial Access", "TA0001", 4, 0.4, False)

        clean_cti = CTIReport("203.0.113.55", 0.0, 0.0, 0.0, 0.0, False, "abuseipdb")
        unknown_cti = CTIReport("203.0.113.55", 0.0, 0.0, 0.0, 0.0, False, "unknown")

        s_clean = engine_v2.score_incident(inc, clean_cti, attack)
        s_unknown = engine_v2.score_incident(inc, unknown_cti, attack)
        assert s_clean.incident_risk == s_unknown.incident_risk
        assert s_clean.score_breakdown["version"] == "v2"

    def test_v2_outcome_differentiates_failed_vs_compromise(self, engine_v2):
        """Active exploitation outranks failed brute-force even at equal Wazuh rule level."""
        cti = CTIReport("LOCAL", 0.0, 0.0, 0.0, 0.0, True, "local")
        failed_inc = CorrelatedIncident(
            src_ip="203.0.113.1", agent_name="web01", technique_family="T1110",
            alert_count=5, max_severity=10, first_seen="2026-10-05T10:00:00Z",
            last_seen="2026-10-05T10:00:10Z", alert_ids=[1], mitre_techniques=["T1110"],
            rule_ids=["5712"], representative_description="sshd: brute force attempt",
            representative_rule_id="5712"
        )
        exploit_inc = CorrelatedIncident(
            src_ip="203.0.113.2", agent_name="web01", technique_family="T1190",
            alert_count=1, max_severity=10, first_seen="2026-10-05T10:00:00Z",
            last_seen="2026-10-05T10:00:00Z", alert_ids=[2], mitre_techniques=["T1190"],
            rule_ids=["100130"], representative_description="Web Application Attack (SQL Injection)",
            representative_rule_id="100130"
        )
        mapper = ATTACKMapper()
        scored = engine_v2.score_all([failed_inc, exploit_inc], type("C", (), {"lookup_ip": lambda *a, **k: cti})(), mapper)
        assert scored[0].incident.technique_family == "T1190"
        assert scored[0].incident_risk > scored[1].incident_risk

    def test_v2_entity_risk_strictly_bounded_and_timed_sequences(self, engine_v2):
        """Entity risk stays in [0, 100) even under flood, and 9-month gaps receive 1.0x bonus."""
        cti = CTIReport("LOCAL", 0.0, 0.0, 0.0, 0.0, True, "local")
        attack = ATTACKProfile("T1110", "Credential Access", "TA0006", 8, 0.8, False)

        flood = [
            engine_v2.score_incident(
                _make_sample_incident(agent_name="web01", rule_level=5, technique_family="T1110"),
                cti, attack
            )
            for _ in range(500)
        ]
        ent_flood = engine_v2.aggregate_by_entity(flood)[0]
        assert 0.0 <= ent_flood.total_entity_risk <= 100.0

        # Two events 9 months apart -> no sequence bonus (1.0x)
        far_a = CorrelatedIncident(
            src_ip=None, agent_name="web01", technique_family="T1595",
            alert_count=1, max_severity=3, first_seen="2026-01-05T10:00:00Z",
            last_seen="2026-01-05T10:00:00Z", alert_ids=[1], mitre_techniques=["T1595"],
            rule_ids=["1"], representative_description="scan", representative_rule_id="1"
        )
        far_b = CorrelatedIncident(
            src_ip=None, agent_name="web01", technique_family="T1486",
            alert_count=1, max_severity=3, first_seen="2026-10-05T10:00:00Z",
            last_seen="2026-10-05T10:00:00Z", alert_ids=[2], mitre_techniques=["T1486"],
            rule_ids=["2"], representative_description="impact", representative_rule_id="2"
        )
        ent_far = engine_v2.aggregate_by_entity([
            engine_v2.score_incident(far_a, cti, ATTACKProfile("T1595", "Reconnaissance", "TA0043", 1, 0.1, False)),
            engine_v2.score_incident(far_b, cti, ATTACKProfile("T1486", "Impact", "TA0040", 10, 1.0, False)),
        ])[0]
        assert ent_far.tactics_depth_bonus == 1.0

        # Ordered chain within 15 min -> sequence bonus > 1.0x
        close_b = CorrelatedIncident(
            src_ip=None, agent_name="web01", technique_family="T1548",
            alert_count=1, max_severity=12, first_seen="2026-01-05T10:05:00Z",
            last_seen="2026-01-05T10:05:00Z", alert_ids=[3], mitre_techniques=["T1548"],
            rule_ids=["100100"], representative_description="sudoers", representative_rule_id="100100"
        )
        ent_close = engine_v2.aggregate_by_entity([
            engine_v2.score_incident(far_a, cti, ATTACKProfile("T1110", "Credential Access", "TA0006", 8, 0.8, False)),
            engine_v2.score_incident(close_b, cti, ATTACKProfile("T1548", "Privilege Escalation", "TA0004", 9, 0.9, False)),
        ])[0]
        assert ent_close.tactics_depth_bonus > 1.0

    def test_v2_convergent_rollup_prevents_flood_outranking_critical_privesc(self, engine_v2):
        """50 level-5 failed logins on web01 must NOT outrank 1 level-15 priv-esc on critical db01."""
        cti = CTIReport("LOCAL", 0.0, 0.0, 0.0, 0.0, True, "local")
        mapper = ATTACKMapper()
        flood_incs = [
            CorrelatedIncident(
                src_ip=f"203.0.113.{i % 250 + 1}", agent_name="web01", technique_family="T1110",
                alert_count=1, max_severity=5, first_seen=f"2026-10-05T10:{i % 60:02d}:00Z",
                last_seen=f"2026-10-05T10:{i % 60:02d}:00Z", alert_ids=[i + 1],
                mitre_techniques=["T1110.001"], rule_ids=["5710"],
                representative_description="sshd: Attempt to login using a non-existent user",
                representative_rule_id="5710",
            )
            for i in range(50)
        ]
        crit_inc = CorrelatedIncident(
            src_ip=None, agent_name="db01", technique_family="T1548",
            alert_count=1, max_severity=15, first_seen="2026-10-05T10:00:00Z",
            last_seen="2026-10-05T10:00:00Z", alert_ids=[999],
            mitre_techniques=["T1548.003"], rule_ids=["100100"],
            representative_description="FIM: Sudoers file was modified",
            representative_rule_id="100100",
        )
        stub_cti = type("C", (), {"lookup_ip": lambda *a, **k: cti})()
        scored_web = engine_v2.score_all(flood_incs, stub_cti, mapper)
        scored_db = engine_v2.score_all([crit_inc], stub_cti, mapper)
        ent_web = engine_v2.aggregate_by_entity(scored_web)[0]
        ent_db = engine_v2.aggregate_by_entity(scored_db)[0]
        assert ent_web.total_entity_risk < 100.0
        assert ent_db.total_entity_risk > ent_web.total_entity_risk

    def test_v2_alert_volume_rarity_and_severity_gating(self, engine_v2):
        """Collapsed high-volume rules must not look rare, and rare lvl-3 noise must not outrank lvl-8 events."""
        cti = CTIReport("LOCAL", 0.0, 0.0, 0.0, 0.0, True, "local")
        mapper = ATTACKMapper()
        stub_cti = type("C", (), {"lookup_ip": lambda *a, **k: cti})()

        noisy_db = CorrelatedIncident(
            src_ip=None, agent_name="db01", technique_family="rule:19007",
            alert_count=98, max_severity=7, first_seen="2026-12-30T07:00:00Z",
            last_seen="2026-12-30T07:01:00Z", alert_ids=list(range(1, 99)),
            mitre_techniques=[], rule_ids=["19007"],
            representative_description="CIS Benchmark: Ensure gpgcheck is activated.",
            representative_rule_id="19007",
        )
        noisy_web = CorrelatedIncident(
            src_ip=None, agent_name="web01", technique_family="rule:19007",
            alert_count=98, max_severity=7, first_seen="2026-12-30T07:00:00Z",
            last_seen="2026-12-30T07:01:00Z", alert_ids=list(range(99, 197)),
            mitre_techniques=[], rule_ids=["19007"],
            representative_description="CIS Benchmark: Ensure gpgcheck is activated.",
            representative_rule_id="19007",
        )
        rare_lvl3 = CorrelatedIncident(
            src_ip=None, agent_name="db01", technique_family="rule:501",
            alert_count=1, max_severity=3, first_seen="2026-12-30T07:02:00Z",
            last_seen="2026-12-30T07:02:00Z", alert_ids=[200],
            mitre_techniques=[], rule_ids=["501"],
            representative_description="New wazuh agent connected.",
            representative_rule_id="501",
        )
        rare_lvl8 = CorrelatedIncident(
            src_ip=None, agent_name="db01", technique_family="rule:5901",
            alert_count=1, max_severity=8, first_seen="2026-12-30T07:02:05Z",
            last_seen="2026-12-30T07:02:05Z", alert_ids=[201],
            mitre_techniques=[], rule_ids=["5901"],
            representative_description="New group added to the system.",
            representative_rule_id="5901",
        )
        scored = engine_v2.score_all([noisy_db, noisy_web, rare_lvl3, rare_lvl8], stub_cti, mapper)
        by_rule = {(s.incident.agent_name, s.incident.representative_rule_id): s for s in scored}
        assert by_rule[("db01", "19007")].score_breakdown["rarity"] < 0.1
        assert by_rule[("db01", "501")].score_breakdown["rarity"] > 0.9
        assert by_rule[("db01", "501")].score_breakdown["rarity_effective"] < by_rule[("db01", "5901")].score_breakdown["rarity_effective"]
        assert by_rule[("db01", "5901")].incident_risk > by_rule[("db01", "501")].incident_risk

    def test_v2_wazuh4_failed_auth_rules_consistent_and_arm_prior_failures(self, engine_v2):
        """Wazuh 4.x brute-force rules (2502/5503/5551/5760/5763) all classify as failed_attempt and arm prior failures."""
        cti = CTIReport("LOCAL", 0.0, 0.0, 0.0, 0.0, True, "local")
        mapper = ATTACKMapper()
        stub_cti = type("C", (), {"lookup_ip": lambda *a, **k: cti})()

        incidents = []
        for idx, (rid, desc) in enumerate([
            ("2502", "syslog: User missed the password more than one time"),
            ("5503", "PAM: User login failed."),
            ("5551", "PAM: Multiple failed logins in a small period of time."),
            ("5760", "sshd: authentication failed."),
            ("5763", "sshd: brute force trying to get access to the system."),
        ], start=1):
            incidents.append(CorrelatedIncident(
                src_ip="203.0.113.10", src_ips=["203.0.113.10"], agent_name="db01",
                technique_family="T1110", alert_count=2, max_severity=10,
                first_seen="2026-12-30T07:12:00Z", last_seen="2026-12-30T07:12:10Z",
                alert_ids=[idx], mitre_techniques=["T1110"], rule_ids=[rid],
                representative_description=desc, representative_rule_id=rid,
            ))

        login = CorrelatedIncident(
            src_ip="203.0.113.10", src_ips=["203.0.113.10"], agent_name="db01",
            technique_family="T1078", alert_count=1, max_severity=3,
            first_seen="2026-12-30T07:13:00Z", last_seen="2026-12-30T07:13:00Z",
            alert_ids=[99], mitre_techniques=["T1078"], rule_ids=["5715"],
            representative_description="sshd: authentication success.", representative_rule_id="5715",
        )
        scored = engine_v2.score_all(incidents + [login], stub_cti, mapper)
        by_rule = {s.incident.representative_rule_id: s for s in scored}
        for rid in ("2502", "5503", "5551", "5760", "5763"):
            assert by_rule[rid].score_breakdown["outcome"] == "failed_attempt"
        assert by_rule["5715"].score_breakdown["outcome"] == "auth_success_after_failure"

        # Single 2502 cluster alone (without 5712/5710) must still arm prior failure detection
        solo_scored = engine_v2.score_all([incidents[0], login], stub_cti, mapper)
        solo_login = next(s for s in solo_scored if s.incident.representative_rule_id == "5715")
        assert solo_login.score_breakdown["outcome"] == "auth_success_after_failure"

    def test_v2_rule_550_sensitive_vs_corroborated_pkg_update(self, engine_v2):
        """Rule 550 on /etc/ssh/sshd_config must NOT be dampened; rule 550 beside 2902 is routine."""
        cti = CTIReport("LOCAL", 0.0, 0.0, 0.0, 0.0, True, "local")
        mapper = ATTACKMapper()
        stub_cti = type("C", (), {"lookup_ip": lambda *a, **k: cti})()

        pkg = CorrelatedIncident(
            src_ip=None, agent_name="web01", technique_family="rule:2902",
            alert_count=1, max_severity=7, first_seen="2026-10-05T10:00:00Z",
            last_seen="2026-10-05T10:00:00Z", alert_ids=[1], mitre_techniques=[],
            rule_ids=["2902"], representative_description="New dpkg package installed.",
            representative_rule_id="2902",
        )
        benign_fim = CorrelatedIncident(
            src_ip=None, agent_name="web01", technique_family="rule:550",
            alert_count=1, max_severity=7, first_seen="2026-10-05T10:00:10Z",
            last_seen="2026-10-05T10:00:10Z", alert_ids=[2], mitre_techniques=[],
            rule_ids=["550"], representative_description="Integrity checksum changed.",
            representative_rule_id="550", fim_paths=["/usr/lib/libssl.so.3"],
        )
        evil_fim = CorrelatedIncident(
            src_ip=None, agent_name="web01", technique_family="rule:550",
            alert_count=1, max_severity=7, first_seen="2026-10-05T10:00:10Z",
            last_seen="2026-10-05T10:00:10Z", alert_ids=[3], mitre_techniques=[],
            rule_ids=["550"], representative_description="Integrity checksum changed.",
            representative_rule_id="550", fim_paths=["/etc/ssh/sshd_config"],
        )
        uncorr_fim = CorrelatedIncident(
            src_ip=None, agent_name="web01", technique_family="rule:550",
            alert_count=1, max_severity=7, first_seen="2026-10-05T10:20:10Z",
            last_seen="2026-10-05T10:20:10Z", alert_ids=[4], mitre_techniques=[],
            rule_ids=["550"], representative_description="Integrity checksum changed.",
            representative_rule_id="550", fim_paths=["/opt/app/config.ini"],
        )

        scored = engine_v2.score_all([pkg, benign_fim, evil_fim, uncorr_fim], stub_cti, mapper)
        by_id = {s.incident.alert_ids[0]: s for s in scored}
        assert by_id[2].score_breakdown["outcome"] == "routine_benign"
        assert by_id[3].score_breakdown["outcome"] == "confirmed_compromise"
        assert by_id[4].score_breakdown["outcome"] == "neutral"
        assert by_id[3].incident_risk > by_id[4].incident_risk > by_id[2].incident_risk

    def test_v2_auth_success_sees_spray_secondary_ips_and_window_excludes_stale_sequences(self, engine_v2):
        """Auth success from a secondary IP in a multi-IP spray is escalated, and stale incidents (>30d) do not trigger sequence bonus."""
        cti = CTIReport("LOCAL", 0.0, 0.0, 0.0, 0.0, True, "local")
        mapper = ATTACKMapper()
        stub_cti = type("C", (), {"lookup_ip": lambda *a, **k: cti})()

        spray = CorrelatedIncident(
            src_ip="203.0.113.1", src_ips=["203.0.113.1", "203.0.113.2", "203.0.113.3"],
            agent_name="db01", technique_family="T1110", alert_count=3, max_severity=6,
            first_seen="2026-10-05T10:00:00Z", last_seen="2026-10-05T10:00:20Z",
            alert_ids=[1, 2, 3], mitre_techniques=["T1110.001"], rule_ids=["5710"],
            representative_description="sshd: Attempt to login using a non-existent user",
            representative_rule_id="5710",
        )
        login = CorrelatedIncident(
            src_ip="203.0.113.3", src_ips=["203.0.113.3"],
            agent_name="db01", technique_family="T1078", alert_count=1, max_severity=3,
            first_seen="2026-10-05T10:01:00Z", last_seen="2026-10-05T10:01:00Z",
            alert_ids=[4], mitre_techniques=["T1078"], rule_ids=["5715"],
            representative_description="sshd: authentication success.",
            representative_rule_id="5715",
        )
        scored = engine_v2.score_all([spray, login], stub_cti, mapper)
        login_scored = next(s for s in scored if s.incident.alert_ids == [4])
        assert login_scored.score_breakdown["outcome"] == "auth_success_after_failure"

        # Old (>30d) incident outside entity window must not inflate sequence bonus
        stale_recon = CorrelatedIncident(
            src_ip=None, agent_name="web01", technique_family="T1595",
            alert_count=1, max_severity=4, first_seen="2026-08-01T10:00:00Z",
            last_seen="2026-08-01T10:00:00Z", alert_ids=[10], mitre_techniques=["T1595"],
            rule_ids=["100"], representative_description="scan", representative_rule_id="100",
        )
        recent = CorrelatedIncident(
            src_ip=None, agent_name="web01", technique_family="T1548",
            alert_count=1, max_severity=12, first_seen="2026-10-05T10:00:00Z",
            last_seen="2026-10-05T10:00:00Z", alert_ids=[11], mitre_techniques=["T1548"],
            rule_ids=["100100"], representative_description="sudoers", representative_rule_id="100100",
        )
        ent = engine_v2.aggregate_by_entity(engine_v2.score_all([stale_recon, recent], stub_cti, mapper))[0]
        assert ent.incident_count == 1
        assert ent.tactics_depth_bonus == 1.0

    def test_v2_cti_checks_beyond_five_ips_and_ignores_allowlist(self, engine_v2):
        """_lookup_best_cti checks past 5 IPs and never treats allowlist/future_report as CTI boost."""
        inc = CorrelatedIncident(
            src_ip="203.0.113.1",
            src_ips=[f"203.0.113.{i}" for i in range(1, 9)],
            agent_name="web01", technique_family="T1110", alert_count=8, max_severity=6,
            first_seen="2026-10-05T10:00:00Z", last_seen="2026-10-05T10:00:20Z",
            alert_ids=list(range(1, 9)), mitre_techniques=["T1110"], rule_ids=["5710"],
            representative_description="sshd: failed", representative_rule_id="5710",
        )
        reports = {
            f"203.0.113.{i}": CTIReport(f"203.0.113.{i}", 0.0, 0.0, 0.0, 0.0, False, "abuseipdb")
            for i in range(1, 9)
        }
        reports["203.0.113.8"] = CTIReport("203.0.113.8", 95.0, 0.95, 0.95, 0.0, False, "abuseipdb")
        stub = type("C", (), {"lookup_ip": lambda self, ip, alert_timestamp=None: reports[ip]})()
        best = engine_v2._lookup_best_cti(inc, stub)
        assert best.ip == "203.0.113.8"
        assert best.decayed_score == 0.95

        future_cti = CTIReport("203.0.113.8", 95.0, 0.95, 0.0, -30.0, False, "future_report")
        scored_future = engine_v2.score_incident(inc, future_cti, ATTACKProfile("T1110", "Credential Access", "TA0006", 8, 0.8, False))
        assert scored_future.score_breakdown["cti_boost"] == 0.0
        assert scored_future.score_breakdown["renormalized"] is True
