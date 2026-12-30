# Open-RBA: Risk-Based Alerting & Incident Prioritization Framework

[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/pytest-130%2F130%20passing-brightgreen.svg)](tests/)
[![SIEM](https://img.shields.io/badge/SIEM-Wazuh%20Compatible-orange.svg)](https://wazuh.com/)

---

## 📌 Overview
`open-rba` is an open-source, deterministic, and explainable Python framework that transforms raw **Wazuh SIEM** alerts into prioritized incident queues and bounded entity risk timelines.

Key capabilities:
1. **Confidence × Impact Risk Scoring (`v2` default, `v1` baseline):** Separates detection likelihood (rule severity prior, severity-gated alert-volume rule IDF rarity, attack outcome distinction, and an upward-only CTI boost) from target impact (asset tier criticality and privileged-account involvement).
2. **No Clean-IP Penalty:** External indicators with `AbuseIPDB = 0` or unavailable CTI do not drag down incident confidence compared to internal alerts (`v2` applies CTI strictly as a bounded upward boost; `v1` preserves legacy weight renormalization).
3. **Target-Aware Correlation (`target_aware` / `source_ip`):** Collapses repetitive bursts and IP-rotating credential sprays targeting the same `(host, technique_family)` within a sliding session window ($\Delta t \le 120\text{s}$).
4. **Bounded Entity Risk Timeline (`[0, 100)`):** Applies rolling 30-day decay ($\lambda_{\text{entity}} = 0.10/\text{day}$), convergent per-`(tactic, rule)` capped geometric decay (`cap = 3`, $\gamma = 0.45$, cross-bucket $\beta = 0.55$), and time-bounded ordered attack chains strictly within the window, mapped via $100 \cdot (1 - e^{-R/k})$.
5. **Reproducible Evaluation Harness (`eval/`):** Benchmarks `v1` and `v2` (with actual `target_aware` correlation) against 7 reference baselines using Precision@5/10/20 (95% bootstrap CIs), nDCG@10, MRR, Recall@10, runtime/memory, expanded factor ablations, and $\pm 20\%$ weight perturbation stability.

---

## 🏗️ 5-Stage Pipeline Architecture

```text
Raw Wazuh Alerts (alerts.json / OpenSearch Indexer :9200)
                              │
                              ▼
┌────────────────────────────────────────────────────────┐
│  Module 1: Ingestion & Normalizer                      │ ── UTC Canonicalization, SHA-256 Dedup & Dead-Letter
└─────────────────────────────┬──────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────┐
│  Module 2: Temporal Correlation Engine                 │ ── Sliding-Window & Target-Aware Spray Compression
└─────────────────────────────┬──────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────┐
│  Module 3: CTI Enrichment & Temporal Decay             │ ── AbuseIPDB, 7-Day Cache, 429 Circuit-Breaker & Decay
└─────────────────────────────┬──────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────┐
│  Module 4: MITRE ATT&CK Mapper                         │ ── Explicit Techniques, rule.mitre.tactic & Negation Guards
└─────────────────────────────┬──────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────┐
│  Module 5: Multi-Factor Risk Scorer (v2 / v1)          │ ── Confidence × Impact, Rarity, Sequences & [0,100] Rollup
└─────────────────────────────┬──────────────────────────┘
                              │
                              ▼
        Prioritized Incident Queue & Bounded Entity Timeline
```

### Module Breakdown

1. **Module 1 — Ingestion & Normalization (`src/ingestion/`):**
   * Streams local JSONL and JSON-array log files (`alerts.json`) incrementally or queries Wazuh OpenSearch Indexer (`:9200`/`wazuh-alerts-*`) with ascending sort, `search_after` pagination, and per-source checkpoints.
   * Extracts Linux/SSH/Snort fields plus Windows Event Log (`data.win.eventdata.*`) fallbacks and FIM metadata (`syscheck.path`, `syscheck.event`), preserves `rule.mitre.tactic`, canonicalizes timestamps to UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`), and enforces SHA-256 deduplication across `(timestamp, rule_id, agent_name, src_ip, dst_ip, user, log_content)`.
   * Isolates malformed records in SQLite `dead_letter` via batched transactions (WAL mode + `busy_timeout`), with automated v1→v2→v3 schema migrations and offset-paginated `/agents` inventory discovery.

2. **Module 2 — Temporal Correlation Engine (`src/correlation/`):**
   * Supports `target_aware` (default, collapses multi-IP sprays/recon by `(scope, agent_name, technique_family)` while keeping distinct `T1078`/exploit sources separate) and `source_ip` (`v1` legacy) within sliding session windows ($\Delta t \le 120\text{s}$, max duration cap `1800s`).
   * Sorts technique arrays deterministically before grouping, scopes `LOCAL` events by user, and preserves `fim_paths` for downstream scoring.
   * Compresses single-source and 50-IP brute-force floods by **99.3%** (`150 → 1` incident), and heterogeneous 8-alert sample telemetry by **37.5%** (`8 → 5` incidents).

3. **Module 3 — Threat Intelligence Enrichment (`src/enrichment/`):**
   * Queries AbuseIPDB REST API v2 with local SQLite caching (7-day TTL, WAL mode, stale-on-error fallback), configurable IP/CIDR allowlist (`cti.allowlist`), per-run memoization, HTTP 429 circuit-breaking, and historical replay look-ahead guards (`source="future_report"` when `lastReportedAt` is strictly after the alert).
   * Applies exponential temporal decay with $\lambda = 0.05$ ($t_{1/2} \approx 13.86$ days):
     $$CTI_{decay} = CTI_{raw} \cdot e^{-\lambda \Delta t}$$

4. **Module 4 — MITRE ATT&CK Mapper (`src/attck/`):**
   * Resolves explicit technique IDs (`TECHNIQUE_MAP`, 46 common Linux/network/AD techniques), falls back case-insensitively to Wazuh's native `rule.mitre.tactic` (including `"Command and Control"`), and finally applies word-boundary regex inference with negation guards (preventing clean scans or routine FIM alerts from inflating Defense Evasion).
   * Tactical stage progression: *Reconnaissance* `0.10`, *Discovery / Resource Dev* `0.20`, *Initial Access* `0.40`, *Execution* `0.50`, *Persistence* `0.60`, *Defense Evasion* `0.70`, *Credential Access / Lateral Movement / Collection / C2* `0.80`, *Privilege Escalation* `0.90`, *Exfiltration / Impact* `1.00`.

5. **Module 5 — Risk Scoring & Entity Aggregation (`src/scoring/`):**
   * **Scoring `v2` (Default):**
     * **Confidence** $\in [0, 1]$: Weighted combination of rule severity prior ($S/15$), kill-chain depth (with failed-only `T1110` capped to `0.30` below active `T1190` exploits), and severity-gated alert-volume corpus rule IDF rarity (`rarity_idf * S/15`, computed over raw alert counts across all hosts so collapsed CIS/SCA floods are not falsely treated as rare and rare level-3 events cannot outrank higher-severity intrusions), scaled by context-aware outcome factors (covering Wazuh 4.x auth-failure rules `2502`/`5503`/`5551`/`5710`/`5712`/`5716`/`5720`/`5760`/`5763`; rule `550` is only dampened when corroborated by a nearby package install `2902`/`2903`, never when sensitive paths like `/etc/ssh/sshd_config` or `/etc/sudoers` are modified), plus a capped upward CTI boost ($0.15 \cdot CTI_{decay}$) across all unique cluster IPs (up to `max_cti_ips_per_cluster`).
     * **Impact** $\in [0, 1]$: Normalized asset tier (`critical: 3.0`, `high: 2.0`, `medium: 1.5`, `low: 1.0`) plus a $+0.15$ boost when privileged accounts are targeted.
     * **Incident Risk:** $R_{incident} = 3.0 \cdot \text{Confidence} \cdot \text{Impact} \in [0.0, 3.0]$.
     * **Bounded Entity Timeline:** Filters to the 30-day rolling window ($\lambda_{\text{entity}} = 0.10/\text{day}$), applies convergent per-`(tactic, rule)` capped geometric decay (`cap=3`, $\gamma=0.45$, cross-bucket $\beta=0.55$) so floods cannot outrank a single critical privilege escalation (`50× lvl-5` on `web01` = `18.64` vs. `1× lvl-15` on `db01` = `69.88`), evaluates deterministic time-bounded sequence chains strictly inside the window, and maps to $[0, 100)$:
       $$R_{entity} = 100 \cdot \left(1 - e^{-R_{\text{effective}} / k}\right)$$
   * **Scoring `v1` (Comparison Baseline):** Selectable via `scoring.version: v1` in `config/weights.yaml` or `--scoring-version v1`.

---

## 📊 Evaluation Harness & Benchmark Results

All metrics below are generated directly by `python -m eval.run --synthetic --queues 20 --seed 42 --versions v1 v2 --out eval_out` on 20 seeded synthetic queues (1,000 bootstrap resamples).

> **Note:** Synthetic queues include hard negatives/positives (benign corroborated rule `550` vs. sensitive `/etc/ssh/sshd_config` rule `550`, benign external admin logins, `db01` failed scanners, malicious cron persistence, and secondary-IP login after a 6-IP spray) and are for CI regression testing only. Baselines and `open_rba:v1` use `source_ip` correlation; `open_rba:v2` uses `target_aware`. For real Wazuh/Kali lab evaluation, pass `--alerts` / `--labels` to `eval.run`.

| System | Mode | Reduction | Runtime (ms) | P@5 (95% CI) | P@10 (95% CI) | P@20 (95% CI) | nDCG@10 | MRR | Recall@10 | 1st True Rank |
|---|---|---|---|---|---|---|---|---|---|---|
| `baseline:random` | `source_ip` | 33.2% | 0.04 | 0.200 [0.130, 0.270] | 0.195 [0.135, 0.255] | 0.205 [0.165, 0.242] | 0.194 | 0.360 | 0.131 | 5.40 |
| `baseline:time_newest` | `source_ip` | 33.2% | 0.04 | 0.220 [0.100, 0.340] | 0.300 [0.170, 0.440] | 0.278 [0.210, 0.347] | 0.255 | 0.254 | 0.202 | 7.40 |
| `baseline:max_rule_level` | `source_ip` | 33.2% | 0.05 | 0.800 [0.800, 0.800] | 0.605 [0.585, 0.625] | 0.370 [0.347, 0.395] | 0.713 | 1.000 | 0.407 | 1.00 |
| `baseline:alert_count` | `source_ip` | 33.2% | 0.03 | 0.190 [0.170, 0.200] | 0.280 [0.240, 0.325] | 0.357 [0.345, 0.370] | 0.295 | 0.739 | 0.189 | 1.95 |
| `baseline:level_x_asset` | `source_ip` | 33.2% | 0.13 | 0.690 [0.640, 0.740] | 0.630 [0.565, 0.700] | 0.667 [0.652, 0.682] | 0.645 | 0.875 | 0.425 | 1.25 |
| `baseline:additive` | `source_ip` | 33.2% | 0.17 | 0.630 [0.550, 0.700] | 0.630 [0.565, 0.700] | 0.562 [0.532, 0.593] | 0.672 | 0.975 | 0.425 | 1.05 |
| `baseline:idf_bm25` | `source_ip` | 33.2% | 0.44 | 0.970 [0.940, 1.000] | 0.635 [0.610, 0.660] | 0.372 [0.352, 0.398] | 0.745 | 1.000 | 0.427 | 1.00 |
| `open_rba:v1` | `source_ip` | 33.2% | 8.00 | 0.770 [0.720, 0.800] | 0.755 [0.690, 0.820] | 0.645 [0.620, 0.670] | 0.729 | 0.825 | 0.510 | 1.35 |
| **`open_rba:v2`** | **`target_aware`** | **38.7%** | **10.31** | **0.910 [0.870, 0.950]** | **0.850 [0.820, 0.875]** | **0.487 [0.477, 0.497]** | **0.896** | **1.000** | **0.864** | **1.00** |

*Why P@20 is 0.487 in `target_aware` vs. 0.708 in `source_ip`:* collapsing each 6-IP spray reduces total distinct attack incidents to ~9.8 per queue, so Recall@10 jumps from `0.596 → 0.864` while fewer than 10 positive rows exist to fill 20 slots.

Key ablation findings on `v2`:
- Dropping **outcome** drops `P@10` from `0.850 → 0.740`, `nDCG@10` from `0.896 → 0.723`, `MRR` from `1.000 → 0.725`, and shifts 1st true rank from `1.00 → 1.55`.
- Switching back to **`source_ip`** correlation drops `Recall@10` from `0.864 → 0.596`.
- Dropping **asset multipliers** shifts rank ordering heavily (Spearman $\rho = 0.4583$).
- Dropping **sequences** has $\rho = 1.0$ on incident-level ranking because sequence rules apply at the entity-rollup stage.
- Weight perturbation sensitivity ($\pm 20\%$ on `v2` weights) preserves Spearman rank correlation $\rho \ge 0.9977$.

### Real Wazuh 4.14.6 + Snort + Kali Lab Capture (RFC 1918, No CTI)

To test beyond synthetic fixtures, we ran `open-rba` live against a fresh single-node Wazuh `4.14.6` lab (`wazuh.manager`, OpenSearch indexer `:9200`, dashboard, `web01`, `db01`, `fedora01`, Snort sensor, and Kali attacker) on a private RFC 1918 network with no external CTI:
- **Live `:9200` ingestion & scoring:** All `1,037` raw alerts (0 dead-lettered) ingested across incremental checkpoints (and end-to-end single-shot in `519.87 ms`, **`1,994.7 alerts/s`**, `40.71 MB` peak RSS), compressed by **`94.2%`** (`1,037 → 60` incidents). Entity rollup ranked `db01` (`97.67`, critical) and `web01` (`96.08`, high) ahead of `wazuh.manager` (`49.79`, forwarded Snort) and benign `fedora01` (`32.78`).
- **Labeled evaluation** (`real_full_soc`: `1,009` alerts — `203` attack across Nmap recon, Hydra SSH brute force on `web01`/`db01`, Snort SQLi/traversal, `sudoers`, backdoor user, and `sshd_config` rule `550`, plus `806` benign incl. CIS/SCA background noise; `28` pre-capture setup alerts excluded):

| Dataset | System (Mode) | Reduction | P@5 | P@10 | P@20 | nDCG@10 | MRR | Recall@10 |
|---|---|---|---|---|---|---|---|---|
| Real full SOC (`1,009`) | `open_rba:v1` (`source_ip`) | 95.4% | 1.000 | 1.000 | 0.650 | 1.000 | 1.000 | 0.556 |
| Real full SOC (`1,009`) | `open_rba:v2` pre-fix (`04c6c0c`) | 95.2% | 1.000 | 0.800 | 0.550 | 0.864 | 1.000 | 0.400 |
| Real full SOC (`1,009`) | **`open_rba:v2` (severity-gated alert IDF + 4.x auth rules)** | **95.2%** | **1.000** | **0.800** | **0.650** | **0.863** | **1.000** | **0.400** |
| Real active window (`209`) | `open_rba:v1` (`source_ip`) | 89.5% | 1.000 | 1.000 | 0.800 | 1.000 | 1.000 | 0.556 |
| Real active window (`209`) | **`open_rba:v2` (`target_aware`)** | **88.5%** | **1.000** | **0.900** | **0.850** | **0.936** | **1.000** | **0.450** |

**What real Wazuh telemetry caught (and before/after impact):**
1. **Incident-level `rarity_idf` inflated noisy CIS/SCA checks:** Collapsing `98` identical rule `19007` alerts (or `85` `19008` / `24` `19009` level-3 alerts) into one incident per host made `df = 1`, giving `rarity = 1.00` and lifting level-3 CIS noise on `db01` to `1.20`. Switching to **severity-gated alert-volume corpus rule IDF** dropped `19007` rarity to `0.17`, sank `19008`/`19009` to the bottom (`0.16`), raised synthetic `P@10` (`0.820 → 0.850`), `nDCG@10` (`0.885 → 0.896`), and `Recall@10` (`0.834 → 0.864`), and raised real `P@20` (`0.550 → 0.650`). *(Pre-fix `04c6c0c` had synthetic `P@5 = 1.000`, `P@10 = 0.820`, `nDCG@10 = 0.885`, `Recall@10 = 0.834`; with severity gating, failed-only `db01` `5712` ties `web01` cron `100150` at `1.36` in some seeds, lowering synthetic `P@5` to `0.910`.)*
2. **Incomplete Wazuh 4.x failed-auth rules:** Adding `2502`, `5503`, `5551`, `5760`, and `5763` alongside `5710`/`5712` eliminated a bug where identical Hydra attacks received contradictory outcome labels (`neutral` vs. `failed_attempt`). Note that intentionally down-ranking failed-only `db01` brute force accounts for `open_rba:v2` scoring `P@10 = 0.800` vs. `v1`'s `1.000` on the single-queue lab capture (where CIS `19004` / package `2902` remain neutral/benign).
3. **Documented lab/integration limitations:** Because this single-queue capture ran attacks both recently and at high rule levels, `baseline:time_newest`, `baseline:max_rule_level`, and `baseline:idf_bm25` also achieve `P@10 = 1.000`. Known Wazuh/Snort integration quirks left untouched for transparency: forwarded Snort syslog alerts carry `agent.name = "wazuh.manager"` (`low` tier `1.0×`, keeping Snort SQLi `100130` lower than `db01` `3.0×` events), Wazuh's built-in Snort decoder truncated the attacker IP on 1 ICMP alert, real Wazuh rule `550` carries `T1565.001`/`Impact` (`1.00`), and the Fedora endpoint image lacked `openssh-clients` (skipping 2 scripted benign SSH checks). Raw lab captures and credentials are intentionally excluded from this repository.

---

## 📁 Repository Structure
```
open-rba/
├── config/             # Configurable weights, correlation mode, asset tiers & sequence rules
├── data/               # Local SQLite database & bundled sample alert dataset
├── eval/               # Evaluation harness, 7 baselines, bootstrap CIs & synthetic generator
├── src/                # Modular Python source code (M1 to M5)
│   ├── ingestion/      # Module 1: Ingestion, schema v3, deduplication & Wazuh client
│   ├── correlation/    # Module 2: Session-window & target-aware correlation engine
│   ├── enrichment/     # Module 3: Threat intelligence client with exponential decay
│   ├── attck/          # Module 4: MITRE ATT&CK tactical progression mapper
│   ├── scoring/        # Module 5: Dynamic risk scoring (v2/v1) & entity timeline rollup
│   └── pipeline.py     # End-to-end analytical pipeline CLI
└── tests/              # Pytest test suite (130 unit and integration tests)
```

---

## 🚀 Quickstart & Usage

### 1. Installation
```bash
git clone https://github.com/ajazahmed11/open-rba.git
cd open-rba
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run the Prioritization Pipeline
```bash
# Run bundled demo alerts with offline mock CTI and explainability signals:
python -m src.pipeline --demo --verbose

# Export prioritized results to JSON / CSV:
python -m src.pipeline --demo --json out.json --csv out.csv

# Ingest live from Wazuh OpenSearch Indexer (:9200) and score with agent tiers:
python -m src.pipeline --indexer https://localhost:9200 --insecure --use-agent-inventory

# Compare against legacy v1 scoring & source_ip correlation:
python -m src.pipeline --demo --scoring-version v1 --correlation-mode source_ip

# Ingest local alerts file with explicit mock CTI or time windowing:
python -m src.pipeline --file data/sample_alerts.json --mock-cti
python -m src.pipeline --no-ingest --since 2026-10-05T10:15:00Z
```

### 3. Run Ingestion Standalone
```bash
# Ingest from local alert JSON/JSONL file:
python -m src.ingestion.wazuh_client --file data/sample_alerts.json

# Ingest live alerts from Wazuh OpenSearch Indexer (:9200):
python -m src.ingestion.wazuh_client --indexer https://localhost:9200 --last 100

# Ingest with TLS verification disabled for local self-signed testing certificates:
python -m src.ingestion.wazuh_client --indexer https://localhost:9200 --insecure
```

### 4. Run the Evaluation Harness & Test Suite
```bash
# Synthetic multi-queue benchmark comparing v1, v2, and all 7 baselines:
python -m eval.run --synthetic --queues 20 --seed 42 --versions v1 v2 --out /tmp/eval_out

# Custom labeled JSONL evaluation:
python -m eval.run --alerts alerts.jsonl --labels labels.jsonl --versions v1 v2 --out /tmp/eval_out

# Run all 130 unit and integration tests:
pytest tests/ -v
```

---

## 📜 License
This project is open-source and licensed under the [MIT License](LICENSE).
