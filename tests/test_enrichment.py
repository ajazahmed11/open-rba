"""
Unit tests for Open-RBA Threat Intelligence Enrichment Module (Module 3).
Tests private IP detection, exponential decay calculation, local caching,
and mock lookup mechanisms.
"""

import pytest
import math
from src.enrichment.client import (
    is_private_or_local_ip,
    calculate_temporal_decay,
    CTICache,
    ThreatIntelClient,
    CTIReport,
)


class TestPrivateIPDetection:
    def test_rfc1918_private_ips(self):
        assert is_private_or_local_ip("192.168.1.10") is True
        assert is_private_or_local_ip("10.89.0.8") is True
        assert is_private_or_local_ip("172.16.5.20") is True

    def test_loopback_and_special(self):
        assert is_private_or_local_ip("127.0.0.1") is True
        assert is_private_or_local_ip("::1") is True
        assert is_private_or_local_ip("LOCAL") is True
        assert is_private_or_local_ip("—") is True
        assert is_private_or_local_ip(None) is True

    def test_public_ips(self):
        assert is_private_or_local_ip("203.0.113.45") is False
        assert is_private_or_local_ip("198.51.100.99") is False
        assert is_private_or_local_ip("8.8.8.8") is False


class TestTemporalDecayMath:
    def test_zero_age_no_decay(self):
        score = 0.8
        decayed = calculate_temporal_decay(score, age_days=0.0, lambda_factor=0.05)
        assert decayed == score

    def test_half_life_decay(self):
        # Half life with lambda=0.05 is ln(2)/0.05 = ~13.86 days
        half_life_days = math.log(2) / 0.05
        score = 1.0
        decayed = calculate_temporal_decay(score, age_days=half_life_days, lambda_factor=0.05)
        assert abs(decayed - 0.5) < 0.01

    def test_max_age_cutoff(self):
        # Beyond max_age_days (90), indicator decays to 0.0
        decayed = calculate_temporal_decay(0.9, age_days=95.0, lambda_factor=0.05, max_age_days=90)
        assert decayed == 0.0

    def test_negative_age_handled_gracefully(self):
        # If timestamp clock skew causes negative age, delta_t clamped to 0
        decayed = calculate_temporal_decay(0.7, age_days=-2.0, lambda_factor=0.05)
        assert decayed == 0.7


class TestCTICache:
    def test_cache_put_and_get(self, tmp_path):
        db_file = tmp_path / "test_cti.db"
        cache = CTICache(str(db_file))

        assert cache.get("203.0.113.45") is None

        cache.put(
            ip="203.0.113.45",
            raw_score=85.0,
            normalized_score=0.85,
            last_reported_at="2026-10-01T12:00:00Z",
            source="abuseipdb"
        )

        entry = cache.get("203.0.113.45")
        assert entry is not None
        assert entry["ip"] == "203.0.113.45"
        assert entry["raw_score"] == 85.0
        assert entry["normalized_score"] == 0.85


class TestThreatIntelClient:
    def test_lookup_private_ip_returns_zero(self, tmp_path):
        client = ThreatIntelClient(db_path=str(tmp_path / "cti.db"))
        report = client.lookup_ip("192.168.1.10")
        assert report.is_private is True
        assert report.normalized_score == 0.0
        assert report.decayed_score == 0.0

    def test_lookup_mock_indicator_with_decay(self, tmp_path):
        mock_data = {
            "203.0.113.45": {
                "score": 100.0,
                "last_reported_at": "2026-10-01T00:00:00Z"
            }
        }
        client = ThreatIntelClient(
            db_path=str(tmp_path / "cti.db"),
            mock_data=mock_data,
            lambda_factor=0.05
        )

        # Alert happening ~4 days after indicator report
        report = client.lookup_ip("203.0.113.45", alert_timestamp="2026-10-05T00:00:00Z")
        assert report.raw_score == 100.0
        assert report.normalized_score == 1.0
        assert 0.75 < report.decayed_score < 0.85  # exp(-0.05 * 4) ~= 0.818
        assert report.indicator_age_days == 4.0
        assert report.source == "mock"

    def test_cache_ttl_expiration(self, tmp_path):
        client = ThreatIntelClient(db_path=str(tmp_path / "cti.db"), cache_ttl_days=1)
        # Put an entry with cached_at in the past (> 2 days ago)
        sql = """
        INSERT INTO cti_cache (ip, raw_score, normalized_score, last_reported_at, cached_at, source)
        VALUES ('198.51.100.5', 90.0, 0.9, '2026-09-01T00:00:00Z', '2026-09-02 00:00:00', 'abuseipdb')
        """
        with client.cache._get_connection() as conn:
            conn.cursor().execute(sql)

        # When live lookup is unavailable, expired entry is served as cache-stale
        report = client.lookup_ip("198.51.100.5")
        assert report.source == "cache-stale"
        assert report.raw_score == 90.0

    def test_rate_limit_circuit_breaker(self, tmp_path):
        import urllib.error
        from unittest.mock import patch

        client = ThreatIntelClient(api_key="test-key", db_path=str(tmp_path / "cti.db"))
        err_429 = urllib.error.HTTPError("https://api.abuseipdb.com", 429, "Too Many Requests", {}, None)

        with patch("urllib.request.urlopen", side_effect=err_429) as mock_open:
            r1 = client.lookup_ip("203.0.113.10")
            r2 = client.lookup_ip("203.0.113.11")
            assert r1.source == "error"
            assert r2.source == "error"
            # Circuit breaker stops further HTTP calls after HTTP 429
            assert mock_open.call_count == 1

    def test_future_report_replay_guard(self, tmp_path):
        """A report timestamped well after the alert must not leak freshness during replay."""
        mock_data = {
            "203.0.113.88": {
                "score": 95.0,
                "last_reported_at": "2026-12-20T00:00:00Z"
            }
        }
        client = ThreatIntelClient(db_path=str(tmp_path / "cti_future.db"), mock_data=mock_data)
        report = client.lookup_ip("203.0.113.88", alert_timestamp="2026-10-05T10:00:00Z")
        assert report.source == "future_report"
        assert report.decayed_score == 0.0
        assert report.indicator_age_days < 0

    def test_allowlist_skips_reputation_lookup(self, tmp_path):
        """Allowlisted scanner/NAT IPs return source='allowlist' with zero CTI boost."""
        mock_data = {
            "198.51.100.77": {"score": 99.0, "last_reported_at": "2026-10-04T00:00:00Z"}
        }
        client = ThreatIntelClient(
            db_path=str(tmp_path / "cti_allow.db"),
            mock_data=mock_data,
            allowlist=["198.51.100.64/26"],
        )
        report = client.lookup_ip("198.51.100.77", alert_timestamp="2026-10-05T10:00:00Z")
        assert report.source == "allowlist"
        assert report.decayed_score == 0.0
