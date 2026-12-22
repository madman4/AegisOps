<p align="center">
  <a href="./README_zh.md">简体中文</a> | English
</p>

# AegisOps — Enterprise SecOps, Attack Surface & SOAR Platform

> AegisOps — Threat Intelligence, Continuous Exposure Governance, AI Defense & Automated Incident Response Platform

AegisOps is an integrated enterprise security operations platform combining full-spectrum vulnerability intelligence (TIP), security media threat radar, host attack surface governance (205-rule runtime asset fingerprinting, port/weak-credential exposure & Ansible one-click remediation), AI defense rule generation, and automated Security Orchestration, Automation, and Response (SOAR).

Built around real-world enterprise SecOps workflows, the platform connects Executive Posture Overview, 01 Threat Monitoring & Alerting, 02 Incident Response & SOAR, 03 Asset Governance, 04 Risk Governance (Exposure Management / EASM), 05 Security Event Center (MITRE ATT&CK), 06 Rule & Defense Capabilities, 07 Data Security Governance, 08 Platform & System Management, and 09 Other (AgenticSOC) into a single risk-driven closed loop, with instant Chinese / English UI switching.

The data layer ingests 7 official open vulnerability feeds plus 8 real-time security media RSS sources into PostgreSQL 16 keyed by standard `CVE-ID`, paired with Redis 7 real-time Pub/Sub, Celery SLA patrol workers, an integrated Attack Surface Governance engine, and a native AgenticSOC event detection backend — zero API key barriers, no rate limits, and ready to run via an 8-container Docker Compose stack.

---

## 1. Core Capabilities

### Overview: Executive Posture & Ops Command (Risk-Driven SecOps Closed Loop)
- Risk-Driven Core Operations Strip & Global AI Security Copilot: Anchors the workspace on unified master data (`unified_assets`, `asset_relations`, `unified_identities`), a differentiated per-type risk scoring engine (`Risk = f(T, A, E, B, C)` with inline formula tooltip, verification-gated closure, and expiring exceptions), 5 core SecOps operational metrics (`Asset Coverage`, `Risk Verification Closure Rate`, `Alert Efficacy`, `MTTR`, `MTTD`), a Core Risk Priority Queue, a Unified Inbox & High-Risk Approval Center (pre-check, human approval, execution verification, retry/rollback/manual compensation, and `platform_audit_logs`), Threat Intel-to-Asset auto-collision, and an evidence-backed AI Security Copilot drawer (`POST /api/copilot/analyze`).
- Real-Time Automatic Emergency Ticker (SSE Push): Continuously scrolls the highest-priority enterprise vulnerabilities blended with live authoritative security media headlines, backed by a scheduled backend RSS engine and instant `/api/hot-intel/stream` Server-Sent Events push so the frontend updates immediately whenever backend feeds refresh.
- Progressive 4-Dimension Decision Loop Across Network Security & Data Security: Organizes the top KPI bar and visual layout along a clear operational sequence — `01 External Threats` (Hot Emergency CVEs TOP 6 with disclosure dates and one-click SOAR escalation + tabbed live security media RSS intelligence), `02 Risk Governance` (Exposure Management prioritized by Asset Criticality x Exploitability alongside Data Security Baseline Compliance issues and L3/L4 sensitive data assets), `03 Detected Events` (SOAR active incidents + MITRE ATT&CK Security Events + Cross-Scenario Unified Risk Event Audit), and `04 Defense & Quality` (clamped smooth recent CVE & high-risk disclosure trend curve without axis/spike clipping, 3-stage AI rule coverage across Discovery / Detection / Protection, column encryption / API dynamic masking coverage, SOAR remediation SLA/MTTR, and 7 official feeds + multi-IM alerting). Powered by route-level code splitting, progressive non-blocking rendering, `sessionStorage` instant hydration, and backend startup/post-sync cache pre-warming.
- Bilingual Interface (`EN / 中文`): One-click header switcher translating all views, modals, drawers, status badges, and ECharts visualizations in real time while preserving code blocks untouched.
- Compact Icon-Rail Navigation with 2nd/3rd-Level Drawer: Uses a narrow 72px primary icon rail on the left to maximize workspace width; clicking any primary module opens a pinnable floating drawer containing all 2nd- and 3rd-level sub-menus across all 9 functional groups.

---

### 01 Threat Monitoring & Alerting

#### 1. Hot Threat Intel Radar
- Enterprise Component Noise Reduction & Fresh High-Risk Recall: Built-in whitelist of 99+ widely deployed enterprise components (including accurate Linux kernel and Node.js vendor/product mapping, Nginx/Tomcat/Spring/WebLogic, MySQL/PostgreSQL/Redis/Kafka/ClickHouse/Elasticsearch, Docker/Kubernetes/Harbor/Jenkins/GitLab, etc.), paired with a dual-path candidate pool ensuring newly disclosed 14/30-day critical enterprise CVEs are never crowded out by older records, plus recency boosting and time decay for stale inactive CVEs.
- Real-Time Media Aggregation & Component Boosting: Ingests RSS feeds from BleepingComputer, The Hacker News, Wiz Blog, Google Cloud Security, Reddit r/netsec, Reddit r/cybersecurity, Ars Technica, and Wired, linking component-focused coverage to recent critical/high CVEs within +/-3 days and computing `hype_score`, `exploit_ease_score`, and `emergency_score`.
- AI Triage & One-Click Escalation: Invokes configured OpenAI-compatible LLMs (DeepSeek, OpenAI, Qwen, Ollama, etc.) to assess practical exploitability and remediation steps, with one-click SOAR incident creation.

#### 2. Vulnerability Trends (Submenu: Trends Dashboard / Vuln Library / Vendors & OSV)
- Trends Dashboard: All-time historical CVE total, current calendar year total, daily actual high/critical additions, daily actual updates, CISA KEV count, and public PoC count; switch between Day, Week, Month, Quarter, and Year to synchronize 1999–2026 trend area charts (with August 2024 NVD backlog spike callout), Three-Ring Overview, Flattened Venn Analysis (`Solvable x Exploit x Remote`), and multi-dimensional distributions.
- Vulnerability Library, PoC/KEV & Global Instant Search: Press `Cmd/Ctrl+K` for instant global search by CVE-ID, vendor, product, CWE, or keyword. Streamlined search bar with quick Day/Week/Month/Year pickers, collapsible Advanced Filters, live backfill from `CVEProject/cvelistV5` / Google OSV / FIRST EPSS, and full-context Detail Drawer linking directly to SOAR response or AI rules.
- Vendors & OSV Ecosystem Risk: Vendor Risk Treemap (7-step diverging risk heat map with All/Day/Week/Month/Quarter/Year ranges, metric switching, Top 40/60/100 toggles, and click-to-drill-down) plus OSV ecosystem breakdowns across `npm`, `PyPI`, `Go`, `Maven`, `NuGet`, `Packagist`, `RubyGems`, and `crates.io`.

#### 3. Alert Subscriptions & Multi-Channel Dispatch
- Supports DingTalk, Feishu (Lark), WeCom, SMS, and Email channels.
- Custom trigger conditions (Critical only, CISA KEV, EPSS threshold, specific vendors/components), one-click test delivery, and full `alert_logs` audit history.

---

### 02 Incident Response & SOAR

#### 4. Security Incident War Room (In-Page Tabs: Security Incident War Room / Work Orders & Archive / Playbook Orchestration / Responders & On-Call)
- Per-Incident One-Click Response Launch & Auto-Routing: Each incident card in the queue provides an inline `Launch Emergency Response` action that automatically references the incident's CVE ID and title (no manual re-entry), selects the matching built-in L1 -> L2 -> L3 tiered playbook (`Vulnerability Standard Response Playbook` or `Security Incident Standard Response Playbook`), executes asset collision and work-order generation, and transitions the incident straight into active remediation.
- Automatic Closure Upon Full Work-Order Verification: Once every work order under an incident is verified closed (either in the War Room or via external ITSM callback), the SOAR engine automatically closes the incident and displays an `Auto-Close After Full Verification` status badge while retaining a secondary `Manual Close` fallback.
- Dual-Track Vulnerability & SOC Incident Response: Unified incident queue with All / Vulnerability / SOC Incident filters, explicit type badges, one-click import from Security Events and Unified Risk Audit open alerts, and a rapid SOC containment bar (Source IP Block, Host Micro-Isolation, Session Revocation, C2/Process Termination) persisted directly to the War Room SSE timeline.
- Focused 3-Tab War Room Layout: Organizes each active incident cleanly into Work Orders & Remediation, Discovery · Detection · Protection (3-stage loop), and Collaboration & Timeline (live SSE timeline + real IM group creation), while linking directly to 03 Asset Governance -> Asset Center and 05 Security Event Center.
- Cross-Incident Work Order Ledger & Historical Archive: Dedicated Work Orders & Archive view (`GET /api/v1/work-orders`) providing cross-incident search by work order ID, CVE, host, owner, business unit, and external ticket ID, with open/closed/SLA-overdue filters, CSV export, and one-click external ticketing dispatch.
- Visual Playbook Orchestration & ITSM Ticketing Integration:
  - Add, enable/disable, and reorder execution steps across 7 real action types: Role-Based Task Assignment (`role_assign` with L1/L2/L3 tiering), Enterprise Asset Collision (`asset_match`), Attack Surface Scan & Auto-Fix (`edr_scan_fix`), 3-Stage AI Rule Binding (`ai_rule_bind`), External ITSM Ticket Dispatch (`itsm_ticket`), IM Group Webhook Notification (`im_webhook`), and External HTTP/REST API Callback (`http_callback`).
  - Native ITSM Connectors & Bi-Directional Sync: Built-in connector management (`/api/v1/ticket-connectors`) with connectivity testing for Jira, ServiceNow, Feishu Approval, DingTalk OA, ZenTao, and Custom REST ticketing systems, plus bi-directional callback webhook (`/soar/api/v1/work-orders/external-callback`) that updates SOAR work orders and auto-closes incidents upon remote completion.
  - Real Incident Chat Group Creation & Member Invite: Official OpenAPI integration for Feishu (`/open-apis/im/v1/chats`), DingTalk (`/chat/create`), and WeCom (`/cgi-bin/appchat/create`) to create dedicated incident war-room groups and invite selected role members directly from the War Room.

---

### 03 Asset Governance

#### 5. Independent Asset Center (Unified Fabric / Hosts / Databases / Containers / Websites / Collectors)
- Compact Single-Row KPI Strip & Unified Asset Fabric (`统一底座`): Streamlined 6-column top KPI bar paired with a unified asset governance fabric implementing UUID + multi-dimensional fingerprint identity (never using IP alone as primary key), 5-stage asset lifecycle (`discovered` -> `registered` -> `active` -> `changed` -> `decommissioned`), asset data quality telemetry (source confidence, last-seen freshness, completeness score), ownership metadata (owner, business unit, system tier, environment), and asset dependency relations (`host -> component -> application -> database`).
- Business Attributes, Multi-Tag Tree Standard & Batch Tagging (`GET/PUT /api/asset-platform/business-profiles`, `POST /api/asset-platform/batch-tag`, `PATCH /api/asset-platform/hosts|databases|websites/:id`, `POST /api/asset-platform/scan-target`): Supports persistent business metadata and multi-tag standard trees (`tags_json`) across hosts, databases, and websites, with row checkboxes and a batch-tagging modal (`append`/`replace` modes plus optional attribute overrides). Host rows expose `SOAR Action` and `More` (`SOAR Action`, `View Details`, `Edit`, `Scan`, `Delete`).
- Host Assets (Auto-Mapping API + Native EDR Client + Scripts + Ansible + Manual): Unified host ledger with source-channel filtering (`API / EDR Client / Script / Ansible / Manual`) and a 5-mode Host Onboarding Modal. API Push/Pull ingestion (`POST /api/asset-platform/hosts/preview-map`, `POST /api/asset-platform/hosts/batch`, and cloud/PAM sync) automatically unwraps nested cloud/CMDB/bastion envelopes, flattens tags/labels, matches 60+ bilingual field aliases, and normalizes criticality, environment, sensitivity, and status values with a live mapping preview table. All agent/script/Ansible paths distribute the native `edr/client/` v1.6.12 205-rule collector (`collect_server_info_v1.6.12_20261211.py`, `services.yaml`, `collect_v1.6.12_20261211.go`) reporting directly to `/edr/api/ingest`.
- Database Assets (API Sync + Manual + TCP/Protocol Probe): Supports manual registration or RDS/API discovery across PostgreSQL, MySQL, Redis, MongoDB, ClickHouse, Oracle, and SQL Server, paired with live TCP/handshake probing (`POST /api/asset-platform/databases/:id/scan`) measuring latency and banners.
- Website Assets (Root-Domain Discovery + Domain/IP HTTP & TLS Probe): Discovers active subdomains from root domains via concurrent DNS resolution (`POST /api/asset-platform/websites/discover-domain`), supports manual domain or IP entry, and extracts HTTP status, HTML titles, `Server`/tech stack headers, and TLS certificate issuers.
- Open-Source Collectors, Cloud/PAM Connectors & Ansible SSH: Integrates native 205-rule read-only fingerprint collectors (`v1.6.12`), an open-source agent onboarding gateway (`osquery`, `Telegraf`, `Node Exporter`, `Wazuh`, `Zabbix`, `Salt Minion` via `/api/asset-platform/agents/heartbeat`), encrypted Cloud/PAM/DB API connectors (`/api/asset-platform/integrations`), and agentless Ansible SSH collection.

---

### 04 Risk Governance

#### 6. Exposure Management (EASM) (Collapsible 4 Sub-Menus: Vulnerabilities / High-Risk Ports / ACL Audit / Weak Passwords & Identity Exposure)
- 5-Pillar Exposure Management Overview: Unifies External Attack Surface, CAASM Asset Correlation, Vulnerability Management, Configuration Risk Assessment, and Identity & Privilege Exposure into a cohesive exposure bar prioritizing risks via Asset Criticality x Exploitability (`0–100` composite score and `P0 / P1 / P2 / P3` tiers).
- Vulnerabilities (`vulns`): Unifies EDR vulnerabilities, scanner tool API results (Nuclei/Trivy/CSV), code audit results (`POST /api/attack-surface/code-audit/ingest` supporting SARIF 2.1.0, Semgrep JSON, SonarQube JSON, and CSV), and manual uploads into the single standardized `attack_surface_findings` table (including `cwe_id`, `rule_id`, `repo_name`, `file_path`, `line_number`, `language`, and `code_snippet`), with Ansible SSH patching and one-click escalation into SOAR.
- High-Risk Ports (`ports`): Dedicated view for EDR-discovered exposed ports and scanner/manual port reports (`JSON / JSONL / CSV / Nmap XML` auto-parsed via `/api/attack-surface/ingest`), classifying internet-facing vs internal lateral exposure with inline host fingerprint context and SOAR escalation.
- ACL Audit (`acl_audit`, `/api/acl-audit/*`): Pure firewall/ACL compliance audit workspace displaying strictly ACL-relevant KPIs and findings — over-permissive CIDRs/ports (`any-to-any`, broad subnets, internet high-risk ports), redundant/shadowed rules (`acl-first-match` vs `application-form`), expired/expiring policies, and orphan policies bound to offline assets or decommissioned business systems. Asset edits/deletions and business-system decommissions automatically trigger re-audits and unread alerts (`acl_audit_alerts`).
- Weak Passwords & Identity Exposure (`weak_pass`): Aggregates EDR weak-credential findings, identity exposure records, scanner report API feeds, and manual CSV/JSON/single-item uploads (supporting English and Chinese column headers), allowing status triage (`open / fixed / ignored`), deletion, and one-click SOAR escalation.

---

### 05 Security Event Center (MITRE ATT&CK)

#### 7. Independent Security Event Center (ATT&CK Closed-Loop Workbench / Event Duty Stream / Unified Risk Audit / API Integration)
- MITRE ATT&CK Detection Knowledge Framework (`GET /api/alerts/attack-coverage`): Maps security events across 8 core ATT&CK tactics and techniques (Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Lateral Movement, Exfiltration) with real-time detection rule coverage heatbars and active alert counts.
- Auto-Correlation & 5-Stage Closed-Loop Workbench (`POST /api/alerts/auto-correlate`): Automatically merges related alerts into unified security incidents and walks responders through `Security Event -> Impacted Assets -> Correlated Risks & Detection Rules -> Controlled Remediation -> Attack-Stop Verification & Evidence Retention`.
- Controlled Automated Remediation, Failure Compensation & Evidence Retention: Supports high-risk human approval gating before executing host isolation, IP blocking, WAF rule push, or account disablement; includes failure compensation (`retry`, `rollback`, `manual handoff`), post-action verification confirming attack cessation and risk closure, and full execution audit logs (operator, timestamp, result).
- API-Driven External Event Stream & Unified Risk Audit (`/api/security-events`, `/api/data-security/audit/ingest`): Receives alerts from SIEM, SOC, NDR, Firewall, WAF, EDR, and cloud security platforms via Webhook Push (`POST /api/security-events/ingest/:sourceId` with `X-Ingest-Token`) or reserved API Pull connectors, unifies 5-scenario risk event auditing (`data_exfiltration`, `privilege_abuse`, `db_risk_op`, `api_security`, `host_intrusion`), and supports one-click SOAR dispatch.

---

### 06 Rule & Defense Capabilities

#### 8. Defense Rules Center (Detection Rules vs Prevention Rules & 7-Stage Policy Lifecycle)
- Clear Separation of Detection Rules vs Prevention Rules: Unified management console that explicitly separates Detection Rules (anomalous login, webshell, malicious behavior, SIEM/IDS detection models) from Prevention Rules (WAF blocking, firewall ACL enforcement, EDR isolation) so execution semantics and efficacy metrics are never conflated.
- 7-Stage Policy Lifecycle Governance (`/api/defense-rules`, `/api/p1/defense-rules/*`): Covers Policy Creation (template / manual / AI-assisted), Policy Review (risk evaluation, conflict check, approval), Policy Testing (simulation & canary dry-run), Policy Publishing (API dispatch & batch release with mandatory secondary risk confirmation modal), Policy Monitoring (active status & live readback verification), Policy Reclamation (expiration tracking & automated expired-rule revocation), and Policy Audit (change history, owner, version `vN`, linked request ticket `ticket_no`, and linked CVEs).
- Reserved API Connectors & Export (`/api/defense-rules/connectors`, `/api/defense-rules/export`): Provides reserved outbound REST API connectors for Firewall, WAF, EDR, and Detection Models, pull-based rule export, one-click sync from AI Studio (`POST /api/defense-rules/sync-ai`), and complete dispatch audit trails.

#### 9. AI Detection & Defense Studio (Integrated inside Defense Rules Center)
- Embedded as a helper tab (`AI Rules Studio`) directly inside Defense Rules Center (`06 Rule & Defense Capabilities`), connecting to DeepSeek, OpenAI, Qwen, Google Gemini, local Ollama, or any OpenAI-compatible endpoint with optional AES-256-GCM API key encryption at rest.
- Per-channel enable/disable switches, unified API URL and key configuration, live connectivity testing with categorized error diagnostics (401/402/404/429/timeout/unreachable).
- Batch sequential task queue supporting ModSecurity WAF virtual patches, Suricata/Snort IDS rules, harmless Nuclei YAML templates, Sigma SIEM log rules, and Python compliance audit scripts, with live `PENDING/RUNNING/OK/REUSED/FAILED` status tracking and local rule deduplication.
- Inline code editing, real syntax validation & dry-run payload simulation (`POST /api/ai/validate-rule`) across all 5 rule types, and one-click publishing to the Defense Rules Center (`POST /api/defense-rules`).

---

### 07 Data Security Governance

#### 10. Data Security Center (6 Collapsible Sidebar Sub-Menus)
- Data Assets (`db_table`, `api_endpoint`, `account_data`): Live PostgreSQL schema/table/column/row discovery (`information_schema` & `pg_class`), REST API sensitivity inventory, and platform/IAM account repositories.
- Data Lineage: Interactive dot-grid canvas supporting Table-Level Lineage (`表级血缘`), Column-Level Lineage (`字段血缘`), and Relational App-Call Lineage (`应用调用血缘`), distinguishing Hive big-data ETL flows from PostgreSQL/API call relationships with zoom/focus controls and an Asset Information side panel.
- Data Catalog: Tree-structured navigation organized by asset type (`db_table`, `api_endpoint`, `account_data`) and data domain on the left, paired with aggregate counts, sensitivity summaries, sortable detail tables, and field/column schema inspection on the right.
- 4-Stage Classification & Grading Workflow:
  - Stage 01 Category Tree & Identification Rules: Multi-level (up to 4 levels) classification category tree (`dsc_classification_categories`), multi-dimensional regex matching (`field` / `content` / `comment`) with `AND / OR` combinators, AI semantic recognition, and 4 built-in compliance template suites (`GB/T 43697`, `JR/T 0197`, `PIPL / GDPR`, and developer secrets).
  - Stage 02 Identification Task Scheduling (`dsc_classification_tasks`): Supports one-time, daily, weekly, and monthly scheduled scans with scope selection and a mandatory secondary risk confirmation modal before execution.
  - Stage 03 Recognition Results & Manual Verification: Displays sensitivity distribution across `L1`–`L4`, supports inline manual level/category revision (`PATCH /api/data-security/assets/:id/classification`), and provides batch AI review/apply (`POST /api/data-security/classification/ai-scan`, `POST /api/data-security/classification/apply`).
  - Stage 04 Online Rule Test Sandbox (`POST /api/data-security/rules/test`): Live dry-run validation of regex and semantic rules against sample fields and values.
- Static Encryption & Dynamic Masking:
  - Column Encryption (`column_encryption` with KMS aliases, key rotation cycles, and apply scenes) and Data & Volume Encryption (`data_encryption` for TDE/backup/TLS policies).
  - 3-Step Static Masking Job Wizard (`dsc_static_masking_jobs`): Guided step-by-step creation (`01 Target Selection -> 02 Algorithm Selection -> 03 Masking Storage Target`) with real-time before/after sample previews and a secondary risk confirmation modal before job launch.
  - Dynamic Masking & Algorithm Testbench (`POST /api/data-security/api-masking/transform`): Supports masking, AES-256-GCM field encryption/decryption, SHA-256 pseudonymization, fixed replacement, truncation/generalization, format-preserving shuffle, and role-whitelist bypass (`whitelist_roles`).
- Data Security Baselines: Multi-domain compliance baseline inspection (`high` / `medium` / `low` risk filtering and on-demand `POST /api/data-security/baselines/scan`) across Identity Auth, Column Key Management, Data/Backup Encryption, Dynamic Masking/DLP, API Access Control, and Audit Retention; risk event auditing routes directly into 05 Security Event Center -> Unified Risk Audit.

---

### 08 Platform & System Management

#### 11. Data Source, Unified Connector Hub & Real-Time Media Broadcast Config
- CVE Vulnerability Feeds: Manage all 7 official feeds and custom data sources with Cron schedules, enable toggles, manual sync triggers, and `sync_logs` audit history.
- Unified Connector Hub (`unified_connectors`): Centralized lifecycle and health-check management for `collector`, `query`, and `actuator` connectors across asset discovery, threat intelligence, ITSM, and defense enforcement.
- Unified 1-Hour Threat Intel Pipeline & Real-Time Broadcast Config: Visually enable/disable the aligned background schedule (`5 / 15 / 30 / 60 / 120 min`, defaulting to every 1 hour and taking effect immediately without restart). Each cycle sequentially executes: 1) Official `CVEProject/cvelistV5` Delta ZIP incremental sync -> 2) CISA KEV & FIRST EPSS sync -> 3) Security Media RSS fetch -> 4) Unified cache invalidation (Trends + Hot Intel) -> 5) Deduplicated high-risk alert subscription dispatch -> 6) Instant `/api/hot-intel/stream` SSE broadcast to all connected browsers.

#### 12. Authentication, Platform Audit & Live System Telemetry
- Mandatory Login Gate & Clean Auth Console: All platform menus and views require authentication first via a clean light centered login/registration page (`src/components/LoginPage.tsx`) backed by server-side SVG CAPTCHA, salted `scrypt` password hashing, SHA-256 session tokens, unified RBAC, and `login_audit_logs`.
- Unified Platform Operation & Automation Audit (`platform_audit_logs`): Dedicated audit tab recording all risk overrides, high-risk approval decisions, automated containment executions, rollbacks, and policy dispatches with actor, timestamp, and payload trace.
- Bottom-left live telemetry widget polling CPU usage, memory usage, database storage size, and active online users every 10 seconds.

---

### 09 Other

#### 13. AgenticSOC Security Detection (Full Autonomous SOC Suite)
- Retained under the `09 · Other` menu group as a standalone full-featured autonomous detection workspace with 5 collapsible sub-menus: Duty Console (`command`), Incidents (`Cases & 6-Agent Investigation` / `Unified Risk Audit` / `4-Layer Noise Reduction`), Asset Threats (`Asset Threat Story & Containment` / `Org Topology & Lateral Paths` / `Exposures & Toxic Combinations`), Detection Rules (`Detection Models (DaC)` / `6-Agent Mesh`), and Integrations (`Data Sources (OCSF)` / `LLM Inference Setup` / `MCP Tools & Guardrails` / `Alerts & Ticketing` / `Token & Cost Quotas`).
- Backed by `/agentic-soc/api/*` and PostgreSQL persistence, supporting SSH brute-force replay validation, 4-layer log noise reduction, unified 5-scenario risk audit (`POST /api/data-security/audit/ingest`), toxic combination ranking, and one-click SOAR escalation.

---

## 2. Official Data Sources & Scale

All data is synced directly from official upstream feeds and public security media with zero mock data, joined via `cve_id`:

| Source | Official Repository / Feed | Coverage | Verified Volume |
| :--- | :--- | :--- | :--- |
| CVEProject/cvelistV5 | `https://github.com/CVEProject/cvelistV5` | Full CVE master records (1999–present), CVSS v3/v2, CWE, vendors & products | 424,661 CVEs (1999–2026) |
| Google OSV | `https://github.com/google/osv.dev` | Exact affected and fixed package version ranges across 8 ecosystems | 65,799 deduplicated ranges |
| CISA KEV | `https://www.cisa.gov/known-exploited-vulnerabilities-catalog` | Confirmed Known Exploited Vulnerabilities catalog | 1,821 KEV records |
| FIRST EPSS | `https://www.first.org/epss/` | 30-day exploitation probability and percentile scoring | 423,977 live scores |
| Exploit-DB | `https://gitlab.com/exploit-database/exploitdb` | Verified public exploit index mapping | 33,237 mappings |
| Nuclei Templates | `https://github.com/projectdiscovery/nuclei-templates` | Official harmless automated detection YAML templates | 4,955 templates |
| PoC-in-GitHub | `https://github.com/nomi-sec/PoC-in-GitHub` | Public GitHub PoC/EXP repository index | 19,133 public PoCs |
| Security Media RSS (8 Feeds) | BleepingComputer / THN / Wiz / Google Cloud / Reddit / Ars / Wired | Real-time media hype signals and automatic CVE extraction | Incremental scheduled sync |

---

## 3. Architecture & Directory Structure

```mermaid
flowchart LR
  User["Browser (React 19 + TypeScript + Tailwind v4 + ECharts 5 + EN/ZH)"] --> Nginx["Nginx 1.27 (:8080 Dynamic DNS Proxy)"]
  Nginx -->|"/api/*"| Backend["TIP Backend (Node.js 22 + Express 5 :3001)"]
  Nginx -->|"/soar/* SSE"| SoarAPI["SOAR API (Python 3.11 + FastAPI :8000)"]
  Nginx -->|"/edr/*"| EdrSvc["Attack Surface / EDR Engine (Python 3.12 + Ansible :8088)"]
  Nginx -->|"/agentic-soc/api/*"| SocSvc["AgenticSOC Engine (Fastify + TypeScript :8787)"]
  Backend --> PG["PostgreSQL 16 (:5432 Unified DB)"]
  SoarAPI --> PG
  SocSvc --> PG
  SoarAPI <-->|Pub/Sub & Broker| Redis["Redis 7 (:6379)"]
  SoarWorker["SOAR Worker (Celery + Beat SLA Checks)"] <--> Redis
  SoarWorker --> PG
  SoarAPI <-->|Host Discovery & Fix| EdrSvc
  EdrSvc -->|Admin Auth Verify| Backend
  Ingest["7-Source Sync Engine (real_ingest.py)"] -->|Full/Incremental Ingest| PG
  Backend -->|AI Rules & Triage| LLM["DeepSeek / OpenAI / Qwen / Gemini / Ollama"]
  Backend -->|Alert Dispatch| AlertCh["DingTalk / Feishu / WeCom / SMS / Email"]
  SoarAPI -->|Group Create / Webhooks / APIs| ExtSys["Feishu / DingTalk / WeCom / Jira / ITSM / WAF"]
```

```text
aegisops/
├── docker-compose.yml           # 8-container stack (PG16 + Redis7 + Backend + SOAR API + Worker + EDR/Ansible + AgenticSOC + Frontend)
├── agentic-soc/                 # AgenticSOC detection engine (Fastify / TypeScript / OCSF & 4-layer noise reduction)
├── .env.example                 # Production security & RBAC environment template
├── deploy/
│   └── nginx-https.conf.example # Production TLS 1.2/1.3 HTTPS edge reverse-proxy template
├── scripts/
│   └── backup_and_sync.sh       # Automated PG + SQLite daily backup & incremental 7-feed sync
├── Dockerfile.backend           # Node.js 22 TIP backend image
├── Dockerfile.frontend          # Vite build + Nginx 1.27 static hosting & dynamic DNS reverse proxy
├── nginx.conf                   # Routing, /api, /soar (SSE) and /edr proxy & security headers
├── edr/                         # Attack Surface Governance Engine (Python 3.12 + Ansible SSH)
│   ├── Dockerfile               # Includes openssh-client, sshpass & ansible-core
│   ├── client/                  # v1.6.12 205-rule read-only Python & Go asset collectors
│   └── server/                  # Host inventory, exposure surface, 5-type vuln scan, Ansible fix & rollback
├── server/                      # TIP Backend (Node.js 22 / Express 5)
│   ├── db.js                    # PostgreSQL pool & schema initialization
│   ├── index.js                 # Express 5 REST API (with dashboard TTL cache & /api/auth/verify-admin)
│   ├── sync/real_ingest.py      # 7-source full/staged ingestion script (Python stdlib only)
│   └── services/                # hotIntelEngine, aiRuleEngine, alertEngine, authService, liveCveLookup, securityGuard (AES-256-GCM)
├── soar/                        # SOAR Engine (Python 3.11 / FastAPI / Celery)
│   └── src/secops_soar/
│       ├── main.py              # Unified Bearer / session RBAC middleware
│       ├── api/                 # Incidents, work orders, assets, responders, playbooks, IM groups, EDR bridge & SSE
│       └── application/         # playbook_executor, im_group_service, edr_client, timeline_service, battle_report_service
└── src/                         # Unified Frontend (React 19 / TypeScript / Tailwind v4 / ECharts 5)
    ├── i18n/                    # Full EN/ZH bilingual context, DOM translator & ECharts option translator
    └── components/              # ExecutiveDashboard, HotIntel, Dashboard, VulnLibrary, SoarCenter, SoarPlaybookManager, EdrGovernance, Vendors, Alerts, AiStudio, SyncCenter, AuthModal, SecurityAudit
```

---

## 4. Quick Start & Production Deployment

### Step 1: Prerequisites
- Docker & Docker Compose v2 (runs all 8 containers; `>= 4 GB` RAM recommended)
- Python 3.9+, `curl`, `git` (only needed if running full historical `real_ingest.py`; uses Python stdlib only)
- Outbound network access to GitHub, CISA, FIRST, and Google OSV static feeds

### Step 2: Clone the Repository & Configure Environment Variables (Required)
> **Important**: The repository only ships `.env.example`. You **must** create `.env` and replace the placeholder secrets before running `docker compose up`, otherwise database authentication or secret encryption will fail on startup.

```bash
git clone https://github.com/madman4/AegisOps.git
cd AegisOps

# 1) Copy environment template
cp .env.example .env

# 2) Generate strong random secrets
openssl rand -hex 16   # Use for POSTGRES_PASSWORD
openssl rand -hex 32   # Use for APP_SECRET_KEY (AES-256-GCM encryption for AI/KMS secrets)
openssl rand -hex 32   # Use for ADMIN_API_TOKEN (optional automation token)

# 3) Edit .env and update all required values:
#    - POSTGRES_PASSWORD=<strong-password>
#    - APP_SECRET_KEY=<32-byte-hex-secret>
#    - WEB_PORT=8080
#    - REQUIRE_AUTH=true / SOAR_REQUIRE_AUTH=true / EDR_REQUIRE_AUTH=true
#    - CORS_ORIGINS=http://<YOUR_SERVER_IP>:8080
vi .env
```

### Step 3: Build & Start the 8-Container Stack
```bash
docker compose up -d --build
docker compose ps
```

Once containers are healthy:
- Web Console: `http://<YOUR_SERVER_IP>:8080`
- Initial admin account: `admin` / `Admin@2026` (change immediately after first login)
- TIP Backend Health: `http://127.0.0.1:3001/api/health`
- SOAR Engine Health: `http://localhost:8080/soar/health/live`
- Attack Surface Engine: `http://127.0.0.1:8088/api/overview`
- Default CVE sources and security media feeds are seeded automatically on boot and synced 10 seconds after startup.

### Step 4: Sync All 7 Official Historical Vulnerability Feeds (Optional)
```bash
python3 server/sync/real_ingest.py --stage all
```
Incremental stage refresh (`kev`, `epss`, `nuclei`, `poc_github`, `osv`, `finalize`) and daily automated backups can be scheduled via `scripts/backup_and_sync.sh`.

### Step 5: Collect Host / Container Asset Fingerprints
Run the read-only v1.6.12 collector on any Linux/macOS/Windows server to populate Attack Surface Governance:
```bash
python3 edr/client/python/collect_server_info_v1.6.12_20261211.py \
  -r edr/client/rules/services.yaml \
  --submit http://<PLATFORM_HOST>:8080/edr/api/ingest
```

---

## 5. Security Design Highlights

- Unified TIP + SOAR + Attack Surface RBAC: When `REQUIRE_AUTH=true` is enabled in `.env`, all mutating APIs across `/api/*`, `/soar/api/v1/*`, and `/edr/api/*` enforce active `user_sessions` admin authentication or static `ADMIN_API_TOKEN`.
- AES-256-GCM Secret Encryption at Rest: Setting `APP_SECRET_KEY` encrypts stored AI API keys with authenticated AES-256-GCM (`enc:v1:...`), while masking secrets on all frontend responses.
- SQL Injection & SSRF Protection: 100% parameterized queries; outbound AI, webhook, and SOAR HTTP callbacks block cloud metadata/link-local IPs and support `SOAR_CALLBACK_ALLOWLIST`.
- Minimal Port Exposure & TLS Ready: PostgreSQL, Redis, TIP API, SOAR API, and Attack Surface API bind internally or to `127.0.0.1`; deploy `deploy/nginx-https.conf.example` at the edge for TLS 1.2/1.3 termination.

---

## 6. Upstream Data Licensing & Disclaimer

This repository does not bundle, host, or redistribute any upstream vulnerability datasets or exploit code (PoC/EXP). All data is synced locally by the operator directly from official public feeds:

| Source | Publisher | License / Terms | Integration Scope |
| :--- | :--- | :--- | :--- |
| CVEProject/cvelistV5 | CVE Program / MITRE | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) | Publicly free for commercial and non-commercial use; retains standard CVE IDs and attribution |
| CISA KEV | U.S. CISA | Public Domain | References official KEV status and due dates |
| Google OSV | Google (`osv.dev`) | CC-BY-4.0 (data) | Attributes affected/fixed version ranges to Google OSV |
| FIRST EPSS | FIRST.org | [EPSS Terms of Use](https://www.first.org/epss/) | Retains attribution; used for risk prioritization |
| Nuclei Templates | ProjectDiscovery | MIT License | Indexes CVE metadata and official links only; does not redistribute template source |
| Exploit-DB | OffSec | GPL v2/v3 (scripts) | Parses `files_exploits.csv` metadata and links only; does not host exploit scripts |
| PoC-in-GitHub | `nomi-sec` & authors | Per-repository licenses | Indexes CVE-ID and GitHub repository links only; does not host third-party PoC code |

1. Authorized Defensive Use Only: This platform is intended strictly for enterprise defensive vulnerability management, attack surface assessment, incident response orchestration, and security rule engineering on authorized systems.
2. Provided As-Is: All vulnerability data, scores, media summaries, and host scan results are provided as-is without warranty of absolute completeness.
3. Mandatory Review Before Production Rollout: AI-generated WAF/IDS/Nuclei/Sigma/Python artifacts and Ansible package remediation jobs must undergo human review and snapshot/canary verification before production execution.
