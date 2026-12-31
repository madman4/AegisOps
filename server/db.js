import pg from 'pg';

const { Pool } = pg;

const DATABASE_URL =
  process.env.DATABASE_URL || 'postgresql://vulnhub:vulnhub123@localhost:5432/vulnhub';

export const pool = new Pool({
  connectionString: DATABASE_URL,
  max: 20,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
});

export async function waitForDatabase(retries = 20, delayMs = 1500) {
  for (let i = 1; i <= retries; i++) {
    try {
      const client = await pool.connect();
      client.release();
      console.log('[PG] Connected to PostgreSQL successfully.');
      return;
    } catch (err) {
      console.log(`[PG] Waiting for PostgreSQL (${i}/${retries}): ${err.message}`);
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
  throw new Error('Failed to connect to PostgreSQL after retries.');
}

export async function initSchema() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS vulnerabilities (
      cve_id TEXT PRIMARY KEY,
      avd_id TEXT,
      title TEXT NOT NULL,
      description TEXT,
      severity TEXT NOT NULL,
      cvss_v3_score REAL,
      cvss_v3_vector TEXT,
      cvss_v2_score REAL,
      cvss_v2_vector TEXT,
      cwe_id TEXT,
      cwe_name TEXT,
      vendor TEXT,
      product TEXT,
      ecosystem TEXT,
      published_date TEXT NOT NULL,
      updated_date TEXT NOT NULL,
      state TEXT DEFAULT 'PUBLISHED',
      is_solvable INTEGER DEFAULT 0,
      is_remotely_exploitable INTEGER DEFAULT 0,
      has_public_exploit INTEGER DEFAULT 0,
      is_kev INTEGER DEFAULT 0,
      kev_date_added TEXT,
      kev_due_date TEXT,
      kev_ransomware TEXT,
      epss_score REAL DEFAULT 0,
      epss_percentile REAL DEFAULT 0,
      exploit_maturity TEXT DEFAULT 'Unproven',
      poc_count INTEGER DEFAULT 0,
      remediation TEXT,
      references_json JSONB DEFAULT '[]'::jsonb,
      sources_json JSONB DEFAULT '[]'::jsonb
    );

    CREATE INDEX IF NOT EXISTS idx_vuln_published ON vulnerabilities(published_date);
    CREATE INDEX IF NOT EXISTS idx_vuln_updated ON vulnerabilities(updated_date);
    CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities(severity);
    CREATE INDEX IF NOT EXISTS idx_vuln_kev ON vulnerabilities(is_kev);
    CREATE INDEX IF NOT EXISTS idx_vuln_vendor ON vulnerabilities(vendor);
    CREATE INDEX IF NOT EXISTS idx_vuln_cvss3 ON vulnerabilities(cvss_v3_score);
    CREATE INDEX IF NOT EXISTS idx_vuln_epss ON vulnerabilities(epss_score);

    CREATE TABLE IF NOT EXISTS osv_affected (
      id SERIAL PRIMARY KEY,
      cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
      osv_id TEXT,
      ecosystem TEXT,
      package_name TEXT,
      introduced_version TEXT,
      fixed_version TEXT,
      affected_range TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_osv_cve ON osv_affected(cve_id);

    CREATE TABLE IF NOT EXISTS poc_evidences (
      id SERIAL PRIMARY KEY,
      cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
      source TEXT NOT NULL,
      tier INTEGER NOT NULL,
      ref_id TEXT,
      title TEXT,
      url TEXT,
      stars INTEGER DEFAULT 0,
      verified INTEGER DEFAULT 0,
      snippet TEXT,
      created_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_poc_cve ON poc_evidences(cve_id);
    CREATE INDEX IF NOT EXISTS idx_poc_source ON poc_evidences(source);

    -- Data Source Configuration & Maintenance
    CREATE TABLE IF NOT EXISTS sync_sources (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT DEFAULT '自定义源',
      sync_method TEXT DEFAULT '静态 JSON 直链',
      source_url TEXT NOT NULL,
      cron_expr TEXT DEFAULT '0 2 * * *',
      enabled BOOLEAN DEFAULT TRUE,
      headers_json JSONB DEFAULT '{}'::jsonb,
      record_count INTEGER DEFAULT 0,
      last_sync_at TIMESTAMPTZ,
      status TEXT DEFAULT 'SYNCED',
      description TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS sync_logs (
      id SERIAL PRIMARY KEY,
      source_id TEXT NOT NULL REFERENCES sync_sources(id) ON DELETE CASCADE,
      status TEXT NOT NULL,
      fetched_count INTEGER DEFAULT 0,
      matched_count INTEGER DEFAULT 0,
      message TEXT,
      duration_ms INTEGER DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_sync_logs_source ON sync_logs(source_id, created_at DESC);

    -- High-Risk Alert Channels & Subscriptions (DingTalk / Feishu / WeCom / SMS / Email)
    CREATE TABLE IF NOT EXISTS alert_channels (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      channel_type TEXT NOT NULL,
      config_json JSONB DEFAULT '{}'::jsonb,
      enabled BOOLEAN DEFAULT TRUE,
      last_test_at TIMESTAMPTZ,
      last_test_status TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS alert_subscriptions (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      enabled BOOLEAN DEFAULT TRUE,
      severities TEXT[] DEFAULT ARRAY['CRITICAL','HIGH']::TEXT[],
      only_kev BOOLEAN DEFAULT FALSE,
      only_public_poc BOOLEAN DEFAULT FALSE,
      min_cvss REAL DEFAULT 7.0,
      min_epss REAL DEFAULT 0.0,
      vendor_keywords TEXT[] DEFAULT ARRAY[]::TEXT[],
      channel_ids TEXT[] DEFAULT ARRAY[]::TEXT[],
      notify_freq TEXT DEFAULT 'realtime',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS alert_logs (
      id SERIAL PRIMARY KEY,
      subscription_id TEXT,
      channel_id TEXT,
      channel_type TEXT,
      cve_id TEXT,
      title TEXT,
      status TEXT NOT NULL,
      response_detail TEXT,
      payload_preview TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_alert_logs_created ON alert_logs(created_at DESC);

    -- AI Channels & Automated Detection/Defense Rules
    CREATE TABLE IF NOT EXISTS ai_channels (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      provider TEXT NOT NULL,
      base_url TEXT NOT NULL,
      api_key TEXT DEFAULT '',
      model_name TEXT NOT NULL,
      temperature REAL DEFAULT 0.2,
      is_default BOOLEAN DEFAULT FALSE,
      enabled BOOLEAN DEFAULT TRUE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ai_generated_rules (
      id TEXT PRIMARY KEY,
      cve_id TEXT,
      ai_channel_id TEXT,
      rule_type TEXT NOT NULL,
      title TEXT NOT NULL,
      input_poc TEXT,
      generated_code TEXT NOT NULL,
      explanation TEXT,
      mode TEXT DEFAULT 'builtin_engine',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_ai_rules_cve ON ai_generated_rules(cve_id, created_at DESC);

    -- User Authentication, MFA, Sessions & Login Audit Logs
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      phone TEXT UNIQUE,
      wechat_openid TEXT UNIQUE,
      wechat_nickname TEXT,
      password_hash TEXT NOT NULL,
      role TEXT DEFAULT 'analyst',
      allowed_modules JSONB DEFAULT '["*"]'::jsonb,
      mfa_sms_enabled BOOLEAN DEFAULT FALSE,
      status TEXT DEFAULT 'ACTIVE',
      last_login_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    ALTER TABLE users ADD COLUMN IF NOT EXISTS allowed_modules JSONB DEFAULT '["*"]'::jsonb;

    CREATE TABLE IF NOT EXISTS user_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ip_address TEXT,
      user_agent TEXT,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id);

    CREATE TABLE IF NOT EXISTS auth_verifications (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      target TEXT,
      code TEXT NOT NULL,
      payload_json JSONB DEFAULT '{}'::jsonb,
      used BOOLEAN DEFAULT FALSE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_verif_expires ON auth_verifications(expires_at);

    CREATE TABLE IF NOT EXISTS login_audit_logs (
      id SERIAL PRIMARY KEY,
      user_id TEXT,
      username TEXT,
      phone TEXT,
      auth_method TEXT NOT NULL,
      status TEXT NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      detail TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_login_audit_created ON login_audit_logs(created_at DESC);

    -- Hot Threat Intelligence Articles (Security Media / Reddit / Vendor Blogs) & Hotspot Scores
    CREATE TABLE IF NOT EXISTS intel_articles (
      id TEXT PRIMARY KEY,
      source_domain TEXT NOT NULL,
      source_name TEXT NOT NULL,
      title TEXT NOT NULL,
      url TEXT UNIQUE NOT NULL,
      summary TEXT DEFAULT '',
      published_at TIMESTAMPTZ DEFAULT NOW(),
      extracted_cves TEXT[] DEFAULT '{}',
      matched_components TEXT[] DEFAULT '{}',
      hype_keywords TEXT[] DEFAULT '{}',
      authority_weight REAL DEFAULT 1.0,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_intel_articles_pub ON intel_articles(published_at DESC);

    CREATE TABLE IF NOT EXISTS intel_hotspots (
      cve_id TEXT PRIMARY KEY,
      click_count INTEGER DEFAULT 0,
      media_mentions INTEGER DEFAULT 0,
      hype_score REAL DEFAULT 0,
      exploit_ease_score REAL DEFAULT 0,
      emergency_score REAL DEFAULT 0,
      matched_components TEXT[] DEFAULT '{}',
      ai_verdict TEXT,
      ai_exploit_difficulty TEXT,
      ai_summary TEXT,
      ai_analyzed_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS intel_media_feeds (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      domain TEXT NOT NULL,
      url TEXT NOT NULL,
      weight REAL DEFAULT 1.2,
      enabled BOOLEAN DEFAULT TRUE,
      last_synced_at TIMESTAMPTZ,
      last_status TEXT DEFAULT 'pending',
      last_count INTEGER DEFAULT 0,
      last_error TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS platform_settings (
      key TEXT PRIMARY KEY,
      value_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_data_assets (
      id TEXT PRIMARY KEY,
      asset_type TEXT NOT NULL,
      name TEXT NOT NULL,
      source_system TEXT NOT NULL,
      schema_name TEXT DEFAULT '',
      record_count BIGINT DEFAULT 0,
      sensitivity_level TEXT DEFAULT 'L2',
      category TEXT DEFAULT '业务数据',
      owner TEXT DEFAULT 'admin',
      encryption_status TEXT DEFAULT 'encrypted',
      masking_policy TEXT DEFAULT '',
      columns_json JSONB DEFAULT '[]'::jsonb,
      last_scanned_at TIMESTAMPTZ DEFAULT NOW(),
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_lineage_edges (
      id TEXT PRIMARY KEY,
      source_asset_id TEXT NOT NULL,
      target_asset_id TEXT NOT NULL,
      transform_type TEXT NOT NULL,
      pipeline_name TEXT NOT NULL,
      sensitivity_propagated TEXT DEFAULT 'L2',
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_classification_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      pattern TEXT NOT NULL,
      target_category TEXT NOT NULL,
      sensitivity_level TEXT NOT NULL,
      enabled BOOLEAN DEFAULT TRUE,
      hit_count INTEGER DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_masking_policies (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      algorithm TEXT NOT NULL,
      scope TEXT NOT NULL,
      sample_before TEXT DEFAULT '',
      sample_after TEXT DEFAULT '',
      enabled BOOLEAN DEFAULT TRUE,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_baselines (
      id TEXT PRIMARY KEY,
      category TEXT NOT NULL,
      title TEXT NOT NULL,
      standard TEXT NOT NULL,
      status TEXT NOT NULL,
      detail TEXT DEFAULT '',
      remediation TEXT DEFAULT '',
      checked_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_risk_events (
      id TEXT PRIMARY KEY,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      asset_name TEXT NOT NULL,
      actor TEXT DEFAULT 'system',
      source_ip TEXT DEFAULT '-',
      detail TEXT DEFAULT '',
      status TEXT DEFAULT 'open',
      occurred_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS policy_mode TEXT DEFAULT 'api_dynamic';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS target_table TEXT DEFAULT '';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS target_column TEXT DEFAULT '';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS kms_key_alias TEXT DEFAULT 'alias/aegisops-master-v1';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS api_endpoint TEXT DEFAULT '';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS algo_type TEXT DEFAULT 'mask';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS algo_params_json JSONB DEFAULT '{}'::jsonb;
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS whitelist_roles TEXT DEFAULT 'super_admin';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS apply_scene TEXT DEFAULT 'api_gateway';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS key_rotation_days INTEGER DEFAULT 90;
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS kms_provider_id TEXT DEFAULT 'kms_local_builtin';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS kms_key_id TEXT DEFAULT 'cmk_aegis_pii_01';

    CREATE TABLE IF NOT EXISTS dsc_kms_providers (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      provider_type TEXT NOT NULL DEFAULT 'local_vault',
      endpoint_url TEXT DEFAULT '',
      region TEXT DEFAULT 'cn-hangzhou',
      namespace TEXT DEFAULT '',
      auth_mode TEXT NOT NULL DEFAULT 'token',
      access_key_id TEXT DEFAULT '',
      secret_ciphertext TEXT DEFAULT '',
      default_key_id TEXT DEFAULT '',
      extra_headers_json JSONB DEFAULT '{}'::jsonb,
      status TEXT NOT NULL DEFAULT 'untested',
      last_test_at TIMESTAMPTZ,
      last_test_message TEXT DEFAULT '',
      enabled BOOLEAN NOT NULL DEFAULT TRUE,
      is_default BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_kms_keys (
      id TEXT PRIMARY KEY,
      provider_id TEXT NOT NULL,
      key_alias TEXT NOT NULL,
      external_key_id TEXT DEFAULT '',
      key_spec TEXT NOT NULL DEFAULT 'AES_256_GCM',
      key_version INTEGER NOT NULL DEFAULT 1,
      rotation_days INTEGER NOT NULL DEFAULT 90,
      last_rotated_at TIMESTAMPTZ DEFAULT NOW(),
      status TEXT NOT NULL DEFAULT 'enabled',
      description TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS recognition_mode TEXT DEFAULT 'regex';
    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS match_scope TEXT DEFAULT 'column_and_content';
    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS content_pattern TEXT DEFAULT '';
    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS ai_prompt TEXT DEFAULT '';
    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS ai_channel_id TEXT DEFAULT '';
    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS confidence_threshold INTEGER DEFAULT 80;
    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS compliance_framework TEXT DEFAULT 'GB/T 43697';
    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS sample_values TEXT DEFAULT '';
    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS category_path TEXT DEFAULT '';
    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS comment_pattern TEXT DEFAULT '';
    ALTER TABLE dsc_classification_rules ADD COLUMN IF NOT EXISTS combine_logic TEXT DEFAULT 'OR';

    CREATE TABLE IF NOT EXISTS dsc_classification_categories (
      id TEXT PRIMARY KEY,
      parent_id TEXT DEFAULT '',
      name TEXT NOT NULL,
      level INTEGER NOT NULL DEFAULT 1,
      default_sensitivity TEXT NOT NULL DEFAULT 'L2',
      description TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_classification_tasks (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      target_engine TEXT NOT NULL DEFAULT 'ALL',
      schedule_type TEXT NOT NULL DEFAULT 'daily',
      recognition_mode TEXT NOT NULL DEFAULT 'hybrid',
      compliance_framework TEXT NOT NULL DEFAULT 'GB/T 43697',
      template_id TEXT DEFAULT 'tpl_gbt43697',
      data_objects JSONB DEFAULT '["db_table","api_endpoint","account_data"]'::jsonb,
      target_scope TEXT DEFAULT '全库全表',
      scan_mode TEXT DEFAULT 'incremental',
      schedule_time TEXT DEFAULT '02:00',
      schedule_cron TEXT DEFAULT '0 2 * * *',
      status TEXT NOT NULL DEFAULT 'ready',
      scanned_assets INTEGER NOT NULL DEFAULT 0,
      hit_fields INTEGER NOT NULL DEFAULT 0,
      last_run_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    ALTER TABLE dsc_classification_tasks ADD COLUMN IF NOT EXISTS template_id TEXT DEFAULT 'tpl_gbt43697';
    ALTER TABLE dsc_classification_tasks ADD COLUMN IF NOT EXISTS data_objects JSONB DEFAULT '["db_table","api_endpoint","account_data"]'::jsonb;
    ALTER TABLE dsc_classification_tasks ADD COLUMN IF NOT EXISTS target_scope TEXT DEFAULT '全库全表';
    ALTER TABLE dsc_classification_tasks ADD COLUMN IF NOT EXISTS scan_mode TEXT DEFAULT 'incremental';
    ALTER TABLE dsc_classification_tasks ADD COLUMN IF NOT EXISTS schedule_time TEXT DEFAULT '02:00';
    ALTER TABLE dsc_classification_tasks ADD COLUMN IF NOT EXISTS schedule_cron TEXT DEFAULT '0 2 * * *';

    CREATE TABLE IF NOT EXISTS dsc_static_masking_jobs (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      source_asset TEXT NOT NULL,
      target_destination TEXT NOT NULL,
      rules_json JSONB DEFAULT '[]'::jsonb,
      status TEXT DEFAULT 'ready',
      masked_rows BIGINT DEFAULT 0,
      preview_json JSONB DEFAULT '[]'::jsonb,
      last_run_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS enabled BOOLEAN DEFAULT TRUE;
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS source_storage_type TEXT DEFAULT 'database';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS source_product TEXT DEFAULT 'PostgreSQL';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS source_db TEXT DEFAULT 'vulnhub';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS source_partition TEXT DEFAULT '';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS sample_sql TEXT DEFAULT '';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS file_delimiter TEXT DEFAULT ',';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS has_header BOOLEAN DEFAULT TRUE;
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS template_id TEXT DEFAULT '';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS target_storage_type TEXT DEFAULT 'database';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS target_product TEXT DEFAULT 'PostgreSQL';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS target_db TEXT DEFAULT 'vulnhub_masked';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS trigger_mode TEXT DEFAULT 'manual_only';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS schedule_time TEXT DEFAULT '02:00';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS incremental_enabled BOOLEAN DEFAULT FALSE;
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS incremental_column TEXT DEFAULT '';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS shard_columns TEXT DEFAULT 'id';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS table_conflict_policy TEXT DEFAULT 'append';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS row_conflict_policy TEXT DEFAULT 'keep_target';
    ALTER TABLE dsc_static_masking_jobs ADD COLUMN IF NOT EXISTS run_count INTEGER DEFAULT 0;

    CREATE TABLE IF NOT EXISTS dsc_masking_templates (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      match_mode TEXT NOT NULL DEFAULT 'field_name',
      description TEXT DEFAULT '',
      rules_json JSONB NOT NULL DEFAULT '[]'::jsonb,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_static_masking_runs (
      id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL,
      job_name TEXT NOT NULL,
      run_seq INTEGER NOT NULL DEFAULT 1,
      trigger_type TEXT NOT NULL DEFAULT 'manual',
      source_product TEXT DEFAULT 'PostgreSQL',
      target_product TEXT DEFAULT 'PostgreSQL',
      status TEXT NOT NULL DEFAULT 'completed',
      progress_pct INTEGER NOT NULL DEFAULT 100,
      rows_masked INTEGER NOT NULL DEFAULT 0,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      output_csv TEXT DEFAULT '',
      error_message TEXT DEFAULT '',
      started_at TIMESTAMPTZ DEFAULT NOW(),
      finished_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_dynamic_masking_logs (
      id TEXT PRIMARY KEY,
      account_name TEXT NOT NULL,
      client_ip TEXT NOT NULL,
      template_id TEXT NOT NULL,
      match_mode TEXT DEFAULT 'field_name',
      call_count INTEGER NOT NULL DEFAULT 1,
      last_rows_masked INTEGER NOT NULL DEFAULT 0,
      last_payload_bytes INTEGER NOT NULL DEFAULT 0,
      last_called_at TIMESTAMPTZ DEFAULT NOW(),
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE (account_name, client_ip)
    );

    ALTER TABLE dsc_baselines ADD COLUMN IF NOT EXISTS risk_level TEXT DEFAULT 'medium';
    ALTER TABLE dsc_baselines ADD COLUMN IF NOT EXISTS affected_asset TEXT DEFAULT '';
    ALTER TABLE dsc_baselines ADD COLUMN IF NOT EXISTS check_domain TEXT DEFAULT '数据安全治理';

    ALTER TABLE dsc_risk_events ADD COLUMN IF NOT EXISTS scenario TEXT DEFAULT 'data_exfiltration';
    ALTER TABLE dsc_risk_events ADD COLUMN IF NOT EXISTS rule_id TEXT DEFAULT '';
    ALTER TABLE dsc_risk_events ADD COLUMN IF NOT EXISTS log_source TEXT DEFAULT 'dsc';
    ALTER TABLE dsc_risk_events ADD COLUMN IF NOT EXISTS raw_log TEXT DEFAULT '';

    ALTER TABLE dsc_data_assets ADD COLUMN IF NOT EXISTS engine TEXT DEFAULT 'PostgreSQL';
    ALTER TABLE dsc_data_assets ADD COLUMN IF NOT EXISTS node_role TEXT DEFAULT 'relational_table';
    ALTER TABLE dsc_data_assets ADD COLUMN IF NOT EXISTS env TEXT DEFAULT 'Prod';

    ALTER TABLE dsc_lineage_edges ADD COLUMN IF NOT EXISTS lineage_kind TEXT DEFAULT 'app_call';
    ALTER TABLE dsc_lineage_edges ADD COLUMN IF NOT EXISTS column_lineage_json JSONB DEFAULT '[]'::jsonb;

    CREATE TABLE IF NOT EXISTS dsc_audit_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      scenario TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'medium',
      log_source TEXT NOT NULL DEFAULT 'all',
      match_pattern TEXT NOT NULL,
      threshold_count INTEGER NOT NULL DEFAULT 1,
      action TEXT NOT NULL DEFAULT 'alert',
      description TEXT DEFAULT '',
      enabled BOOLEAN NOT NULL DEFAULT TRUE,
      hit_count INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS asset_platform_hosts (
      id TEXT PRIMARY KEY,
      hostname TEXT NOT NULL,
      ip_address TEXT DEFAULT '',
      public_ip TEXT DEFAULT '',
      os_name TEXT DEFAULT 'Linux',
      vendor TEXT DEFAULT '',
      region TEXT DEFAULT 'local',
      business_unit TEXT DEFAULT '核心业务线',
      owner TEXT DEFAULT '运维值班',
      source_type TEXT NOT NULL DEFAULT 'manual',
      source_id TEXT DEFAULT '',
      ports TEXT DEFAULT '',
      components_json JSONB DEFAULT '[]'::jsonb,
      status TEXT DEFAULT 'online',
      last_synced_at TIMESTAMPTZ DEFAULT NOW(),
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS asset_platform_databases (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      engine TEXT NOT NULL,
      version TEXT DEFAULT '',
      host TEXT NOT NULL,
      port INTEGER NOT NULL,
      business_unit TEXT DEFAULT '数据中心',
      owner TEXT DEFAULT 'DBA团队',
      source_type TEXT NOT NULL DEFAULT 'manual',
      status TEXT DEFAULT 'pending',
      latency_ms INTEGER,
      detected_banner TEXT DEFAULT '',
      tls_enabled BOOLEAN DEFAULT FALSE,
      last_scanned_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS asset_platform_websites (
      id TEXT PRIMARY KEY,
      target TEXT NOT NULL,
      target_type TEXT NOT NULL DEFAULT 'domain',
      root_domain TEXT DEFAULT '',
      protocol TEXT DEFAULT 'https',
      port INTEGER DEFAULT 443,
      resolved_ip TEXT DEFAULT '',
      http_status INTEGER,
      title TEXT DEFAULT '',
      server_header TEXT DEFAULT '',
      tech_stack TEXT DEFAULT '',
      tls_issuer TEXT DEFAULT '',
      business_unit TEXT DEFAULT 'Web业务线',
      owner TEXT DEFAULT '安全运营',
      source_type TEXT NOT NULL DEFAULT 'manual',
      status TEXT DEFAULT 'pending',
      last_scanned_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE asset_platform_databases ALTER COLUMN port DROP NOT NULL;
    CREATE TABLE IF NOT EXISTS asset_inventory_details (
      host_id TEXT UNIQUE REFERENCES asset_platform_hosts(id) ON DELETE CASCADE,
      database_id TEXT UNIQUE REFERENCES asset_platform_databases(id) ON DELETE CASCADE,
      website_id TEXT UNIQUE REFERENCES asset_platform_websites(id) ON DELETE CASCADE,
      fields JSONB NOT NULL DEFAULT '{}',
      CHECK (num_nonnulls(host_id, database_id, website_id) = 1)
    );

    CREATE TABLE IF NOT EXISTS asset_platform_integrations (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      provider TEXT NOT NULL,
      endpoint TEXT NOT NULL,
      region TEXT DEFAULT '',
      auth_key TEXT DEFAULT '',
      auth_secret_enc TEXT DEFAULT '',
      extra_config_json JSONB DEFAULT '{}'::jsonb,
      enabled BOOLEAN DEFAULT TRUE,
      last_status TEXT DEFAULT 'pending',
      last_message TEXT DEFAULT '',
      synced_count INTEGER DEFAULT 0,
      last_synced_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE asset_platform_hosts ADD COLUMN IF NOT EXISTS business_system TEXT DEFAULT '默认业务系统';
    ALTER TABLE asset_platform_hosts ADD COLUMN IF NOT EXISTS criticality TEXT DEFAULT 'important';
    ALTER TABLE asset_platform_hosts ADD COLUMN IF NOT EXISTS environment TEXT DEFAULT 'prod';
    ALTER TABLE asset_platform_hosts ADD COLUMN IF NOT EXISTS data_sensitivity TEXT DEFAULT 'L2';
    ALTER TABLE asset_platform_hosts ADD COLUMN IF NOT EXISTS tags_json JSONB DEFAULT '[]'::jsonb;

    ALTER TABLE asset_platform_databases ADD COLUMN IF NOT EXISTS business_system TEXT DEFAULT '默认业务系统';
    ALTER TABLE asset_platform_databases ADD COLUMN IF NOT EXISTS criticality TEXT DEFAULT 'important';
    ALTER TABLE asset_platform_databases ADD COLUMN IF NOT EXISTS environment TEXT DEFAULT 'prod';
    ALTER TABLE asset_platform_databases ADD COLUMN IF NOT EXISTS data_sensitivity TEXT DEFAULT 'L3';
    ALTER TABLE asset_platform_databases ADD COLUMN IF NOT EXISTS tags_json JSONB DEFAULT '[]'::jsonb;
    ALTER TABLE asset_platform_databases ADD COLUMN IF NOT EXISTS business_owner TEXT DEFAULT '';

    ALTER TABLE asset_platform_websites ADD COLUMN IF NOT EXISTS business_system TEXT DEFAULT '默认业务系统';
    ALTER TABLE asset_platform_websites ADD COLUMN IF NOT EXISTS criticality TEXT DEFAULT 'important';
    ALTER TABLE asset_platform_websites ADD COLUMN IF NOT EXISTS environment TEXT DEFAULT 'prod';
    ALTER TABLE asset_platform_websites ADD COLUMN IF NOT EXISTS data_sensitivity TEXT DEFAULT 'L2';
    ALTER TABLE asset_platform_websites ADD COLUMN IF NOT EXISTS tags_json JSONB DEFAULT '[]'::jsonb;
    ALTER TABLE asset_platform_websites ADD COLUMN IF NOT EXISTS business_owner TEXT DEFAULT '';

    ALTER TABLE asset_platform_hosts ADD COLUMN IF NOT EXISTS business_owner TEXT DEFAULT '';

    CREATE TABLE IF NOT EXISTS asset_business_profiles (
      asset_key TEXT PRIMARY KEY,
      hostname TEXT DEFAULT '',
      ip_address TEXT DEFAULT '',
      business_unit TEXT DEFAULT '核心业务线',
      business_system TEXT DEFAULT '默认业务系统',
      criticality TEXT NOT NULL DEFAULT 'important',
      environment TEXT NOT NULL DEFAULT 'prod',
      data_sensitivity TEXT NOT NULL DEFAULT 'L2',
      owner TEXT DEFAULT '运维值班',
      business_owner TEXT DEFAULT '',
      tags_json JSONB DEFAULT '[]'::jsonb,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    ALTER TABLE asset_business_profiles ADD COLUMN IF NOT EXISTS tags_json JSONB DEFAULT '[]'::jsonb;
    ALTER TABLE asset_business_profiles ADD COLUMN IF NOT EXISTS business_owner TEXT DEFAULT '';

    CREATE TABLE IF NOT EXISTS attack_surface_findings (
      id TEXT PRIMARY KEY,
      category TEXT NOT NULL,
      source_type TEXT NOT NULL DEFAULT 'scanner_api',
      scanner_name TEXT DEFAULT 'Scanner',
      asset_name TEXT NOT NULL,
      asset_ip TEXT DEFAULT '',
      asset_type TEXT DEFAULT 'host',
      scope TEXT DEFAULT 'internal',
      port TEXT DEFAULT '',
      protocol TEXT DEFAULT 'tcp',
      service_name TEXT DEFAULT '',
      acl_policy TEXT DEFAULT '',
      username TEXT DEFAULT '',
      cve_id TEXT DEFAULT '',
      title TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'high',
      status TEXT NOT NULL DEFAULT 'open',
      detail TEXT DEFAULT '',
      remediation TEXT DEFAULT '',
      raw_json JSONB DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_asf_category_created ON attack_surface_findings (category, created_at DESC);

    ALTER TABLE attack_surface_findings ADD COLUMN IF NOT EXISTS cwe_id TEXT DEFAULT '';
    ALTER TABLE attack_surface_findings ADD COLUMN IF NOT EXISTS rule_id TEXT DEFAULT '';
    ALTER TABLE attack_surface_findings ADD COLUMN IF NOT EXISTS repo_name TEXT DEFAULT '';
    ALTER TABLE attack_surface_findings ADD COLUMN IF NOT EXISTS file_path TEXT DEFAULT '';
    ALTER TABLE attack_surface_findings ADD COLUMN IF NOT EXISTS line_number INTEGER DEFAULT 0;
    ALTER TABLE attack_surface_findings ADD COLUMN IF NOT EXISTS language TEXT DEFAULT '';
    ALTER TABLE attack_surface_findings ADD COLUMN IF NOT EXISTS code_snippet TEXT DEFAULT '';
    ALTER TABLE attack_surface_findings ADD COLUMN IF NOT EXISTS external_key TEXT DEFAULT '';
    CREATE UNIQUE INDEX IF NOT EXISTS idx_asf_external_key ON attack_surface_findings (external_key) WHERE external_key <> '';

    -- External Security Event Sources & API-Driven Security Events
    CREATE TABLE IF NOT EXISTS security_event_sources (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      platform_type TEXT NOT NULL DEFAULT 'siem',
      ingest_mode TEXT NOT NULL DEFAULT 'webhook_push',
      endpoint_url TEXT DEFAULT '',
      auth_type TEXT DEFAULT 'api_key',
      auth_header TEXT DEFAULT 'X-API-Key',
      auth_secret_enc TEXT DEFAULT '',
      ingest_token TEXT NOT NULL,
      field_mapping_json JSONB DEFAULT '{}'::jsonb,
      enabled BOOLEAN DEFAULT TRUE,
      event_count INTEGER DEFAULT 0,
      last_received_at TIMESTAMPTZ,
      last_status TEXT DEFAULT 'ready',
      last_message TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS security_events (
      id TEXT PRIMARY KEY,
      event_no TEXT NOT NULL,
      source_id TEXT DEFAULT '',
      source_platform TEXT NOT NULL DEFAULT '外部安全平台',
      platform_type TEXT NOT NULL DEFAULT 'siem',
      title TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'high',
      category TEXT DEFAULT '入侵检测',
      status TEXT NOT NULL DEFAULT 'open',
      src_ip TEXT DEFAULT '',
      dst_ip TEXT DEFAULT '',
      asset_name TEXT DEFAULT '',
      cve_id TEXT DEFAULT '',
      summary TEXT DEFAULT '',
      soar_incident_id TEXT DEFAULT '',
      soar_incident_no TEXT DEFAULT '',
      occurred_at TIMESTAMPTZ DEFAULT NOW(),
      raw_payload JSONB DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_sec_events_status_time ON security_events (status, occurred_at DESC);
    CREATE INDEX IF NOT EXISTS idx_sec_events_cve ON security_events (cve_id);

    -- Centralized Defense Product Connectors, Rules & Dispatch Logs
    CREATE TABLE IF NOT EXISTS defense_product_connectors (
      id TEXT PRIMARY KEY,
      product_type TEXT NOT NULL,
      name TEXT NOT NULL,
      vendor TEXT DEFAULT '',
      api_url TEXT DEFAULT '',
      http_method TEXT DEFAULT 'POST',
      auth_type TEXT DEFAULT 'bearer',
      auth_header TEXT DEFAULT 'Authorization',
      auth_secret_enc TEXT DEFAULT '',
      extra_headers_json JSONB DEFAULT '{}'::jsonb,
      timeout_ms INTEGER DEFAULT 8000,
      enabled BOOLEAN DEFAULT TRUE,
      last_test_status TEXT DEFAULT 'untested',
      last_test_message TEXT DEFAULT '',
      last_test_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS defense_rules (
      id TEXT PRIMARY KEY,
      rule_code TEXT NOT NULL,
      product_type TEXT NOT NULL,
      name TEXT NOT NULL,
      action TEXT NOT NULL DEFAULT 'block',
      severity TEXT NOT NULL DEFAULT 'high',
      status TEXT NOT NULL DEFAULT 'draft',
      cve_id TEXT DEFAULT '',
      event_id TEXT DEFAULT '',
      event_title TEXT DEFAULT '',
      source_ai_rule_id TEXT DEFAULT '',
      target_scope TEXT DEFAULT '全网默认策略组',
      connector_id TEXT DEFAULT '',
      rule_content TEXT NOT NULL,
      description TEXT DEFAULT '',
      version INTEGER DEFAULT 1,
      last_dispatched_at TIMESTAMPTZ,
      last_dispatch_status TEXT DEFAULT '',
      created_by TEXT DEFAULT 'admin',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_defense_rules_product ON defense_rules (product_type, status);
    CREATE INDEX IF NOT EXISTS idx_defense_rules_cve ON defense_rules (cve_id);

    CREATE TABLE IF NOT EXISTS defense_rule_dispatches (
      id SERIAL PRIMARY KEY,
      rule_id TEXT NOT NULL REFERENCES defense_rules(id) ON DELETE CASCADE,
      connector_id TEXT DEFAULT '',
      connector_name TEXT DEFAULT '',
      product_type TEXT NOT NULL,
      dispatch_mode TEXT NOT NULL DEFAULT 'api_push',
      status TEXT NOT NULL,
      http_status INTEGER,
      latency_ms INTEGER DEFAULT 0,
      response_preview TEXT DEFAULT '',
      operator TEXT DEFAULT 'admin',
      dispatched_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_defense_dispatches_time ON defense_rule_dispatches (dispatched_at DESC);

    -- Lifecycle & Firewall/ACL Audit Columns on defense_rules
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS ticket_no TEXT DEFAULT '';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS applicant TEXT DEFAULT '';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS business_system TEXT DEFAULT '';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS asset_refs TEXT DEFAULT '';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS src_cidr TEXT DEFAULT '';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS dst_cidr TEXT DEFAULT '';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS dst_ports TEXT DEFAULT '';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS protocol TEXT DEFAULT 'tcp';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS policy_direction TEXT DEFAULT 'inbound';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS policy_model TEXT DEFAULT 'acl-first-match';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS risk_level TEXT DEFAULT 'none';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS risk_flags_json JSONB DEFAULT '[]'::jsonb;

    -- Automatic ACL Audit Alerts (triggered by asset / business-system mutations)
    CREATE TABLE IF NOT EXISTS acl_audit_alerts (
      id TEXT PRIMARY KEY,
      trigger_type TEXT NOT NULL,
      asset_name TEXT DEFAULT '',
      asset_ip TEXT DEFAULT '',
      business_system TEXT DEFAULT '',
      affected_rule_ids JSONB DEFAULT '[]'::jsonb,
      affected_rule_count INTEGER DEFAULT 0,
      summary TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'unread',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_acl_audit_alerts_status ON acl_audit_alerts (status, created_at DESC);

    -- Decommissioned Business Systems bound to ACL audit
    CREATE TABLE IF NOT EXISTS decommissioned_business_systems (
      business_system TEXT PRIMARY KEY,
      reason TEXT DEFAULT '',
      decommissioned_by TEXT DEFAULT 'admin',
      decommissioned_at TIMESTAMPTZ DEFAULT NOW()
    );

    -- =====================================================================
    -- P0: Unified Risk-Driven SecOps Core Foundation
    -- =====================================================================

    -- P0-1: Unified Asset & Identity Master Data
    CREATE TABLE IF NOT EXISTS unified_assets (
      asset_uuid TEXT PRIMARY KEY,
      asset_type TEXT NOT NULL DEFAULT 'host',
      display_name TEXT NOT NULL,
      primary_ip TEXT DEFAULT '',
      hostnames_json JSONB DEFAULT '[]'::jsonb,
      fingerprints_json JSONB DEFAULT '{}'::jsonb,
      business_system TEXT DEFAULT '',
      owner_name TEXT DEFAULT '',
      criticality TEXT NOT NULL DEFAULT 'P2',
      env TEXT NOT NULL DEFAULT 'prod',
      internet_exposed BOOLEAN DEFAULT FALSE,
      data_sensitivity_max TEXT DEFAULT 'L1',
      lifecycle_status TEXT NOT NULL DEFAULT 'active',
      source_systems_json JSONB DEFAULT '[]'::jsonb,
      confidence_score INTEGER DEFAULT 75,
      first_seen_at TIMESTAMPTZ DEFAULT NOW(),
      last_seen_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_unified_assets_type_crit ON unified_assets (asset_type, criticality, lifecycle_status);
    CREATE INDEX IF NOT EXISTS idx_unified_assets_ip ON unified_assets (primary_ip);

    CREATE TABLE IF NOT EXISTS asset_relations (
      id TEXT PRIMARY KEY,
      source_uuid TEXT NOT NULL,
      target_uuid TEXT NOT NULL,
      relation_type TEXT NOT NULL,
      source_of_truth TEXT DEFAULT 'aegisops',
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_asset_relations_src ON asset_relations (source_uuid);
    CREATE INDEX IF NOT EXISTS idx_asset_relations_dst ON asset_relations (target_uuid);

    CREATE TABLE IF NOT EXISTS unified_identities (
      identity_uuid TEXT PRIMARY KEY,
      identity_type TEXT NOT NULL DEFAULT 'human',
      account_name TEXT NOT NULL,
      department TEXT DEFAULT '',
      privilege_level TEXT NOT NULL DEFAULT 'standard',
      mfa_enabled BOOLEAN DEFAULT FALSE,
      status TEXT NOT NULL DEFAULT 'active',
      linked_asset_uuids_json JSONB DEFAULT '[]'::jsonb,
      source_system TEXT DEFAULT 'AegisOps IAM',
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    -- Back-reference asset_uuid on existing module tables (non-breaking)
    ALTER TABLE asset_platform_hosts ADD COLUMN IF NOT EXISTS asset_uuid TEXT DEFAULT '';
    ALTER TABLE asset_platform_databases ADD COLUMN IF NOT EXISTS asset_uuid TEXT DEFAULT '';
    ALTER TABLE asset_platform_websites ADD COLUMN IF NOT EXISTS asset_uuid TEXT DEFAULT '';
    ALTER TABLE dsc_data_assets ADD COLUMN IF NOT EXISTS asset_uuid TEXT DEFAULT '';
    ALTER TABLE attack_surface_findings ADD COLUMN IF NOT EXISTS asset_uuid TEXT DEFAULT '';
    ALTER TABLE security_events ADD COLUMN IF NOT EXISTS asset_uuid TEXT DEFAULT '';

    -- P0-2: Unified Risk Engine (Risk = f(T, A, E, B, C))
    CREATE TABLE IF NOT EXISTS unified_risks (
      risk_id TEXT PRIMARY KEY,
      dedup_key TEXT UNIQUE NOT NULL,
      risk_type TEXT NOT NULL,
      title TEXT NOT NULL,
      asset_uuid TEXT DEFAULT '',
      asset_name TEXT DEFAULT '',
      business_system TEXT DEFAULT '',
      source_module TEXT NOT NULL,
      source_ref_id TEXT DEFAULT '',
      cve_id TEXT DEFAULT '',
      score INTEGER NOT NULL DEFAULT 50,
      risk_level TEXT NOT NULL DEFAULT 'medium',
      priority TEXT NOT NULL DEFAULT 'P2',
      factor_t INTEGER NOT NULL DEFAULT 50,
      factor_a INTEGER NOT NULL DEFAULT 50,
      factor_e INTEGER NOT NULL DEFAULT 50,
      factor_b INTEGER NOT NULL DEFAULT 50,
      factor_c INTEGER NOT NULL DEFAULT 0,
      scoring_profile TEXT NOT NULL DEFAULT 'default',
      scoring_explanation_json JSONB DEFAULT '{}'::jsonb,
      evidence_json JSONB DEFAULT '[]'::jsonb,
      existing_controls_json JSONB DEFAULT '[]'::jsonb,
      remediation_advice TEXT DEFAULT '',
      owner_name TEXT DEFAULT '',
      due_at TIMESTAMPTZ,
      status TEXT NOT NULL DEFAULT 'open',
      exception_reason TEXT DEFAULT '',
      exception_expires_at TIMESTAMPTZ,
      verification_evidence_json JSONB DEFAULT '{}'::jsonb,
      closed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_unified_risks_level_status ON unified_risks (risk_level, status, score DESC);
    CREATE INDEX IF NOT EXISTS idx_unified_risks_asset ON unified_risks (asset_uuid);

    -- P0-3: Unified Alerts (Layered above Incidents)
    CREATE TABLE IF NOT EXISTS unified_alerts (
      alert_id TEXT PRIMARY KEY,
      fingerprint TEXT UNIQUE NOT NULL,
      source_type TEXT NOT NULL DEFAULT 'siem',
      source_id TEXT DEFAULT '',
      title TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'medium',
      asset_uuid TEXT DEFAULT '',
      asset_name TEXT DEFAULT '',
      identity_uuid TEXT DEFAULT '',
      src_ip TEXT DEFAULT '',
      dst_ip TEXT DEFAULT '',
      cve_id TEXT DEFAULT '',
      mitre_tactic TEXT DEFAULT '',
      mitre_technique TEXT DEFAULT '',
      rule_id TEXT DEFAULT '',
      raw_payload_json JSONB DEFAULT '{}'::jsonb,
      hit_count INTEGER NOT NULL DEFAULT 1,
      first_seen_at TIMESTAMPTZ DEFAULT NOW(),
      last_seen_at TIMESTAMPTZ DEFAULT NOW(),
      triage_status TEXT NOT NULL DEFAULT 'new',
      suppression_reason TEXT DEFAULT '',
      incident_id TEXT DEFAULT '',
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_unified_alerts_status_sev ON unified_alerts (triage_status, severity, last_seen_at DESC);
    CREATE INDEX IF NOT EXISTS idx_unified_alerts_asset ON unified_alerts (asset_uuid);

    -- P0-4: High-Risk Action Approvals & Controlled Workflow Runs
    CREATE TABLE IF NOT EXISTS approval_records (
      id TEXT PRIMARY KEY,
      target_type TEXT NOT NULL,
      target_id TEXT NOT NULL,
      action_name TEXT NOT NULL,
      action_risk_level TEXT NOT NULL DEFAULT 'high',
      requester TEXT NOT NULL DEFAULT 'admin',
      approver TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      params_snapshot_json JSONB DEFAULT '{}'::jsonb,
      precheck_result_json JSONB DEFAULT '{}'::jsonb,
      comment TEXT DEFAULT '',
      expires_at TIMESTAMPTZ,
      decided_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_approval_records_status ON approval_records (status, created_at DESC);
    ALTER TABLE approval_records ADD COLUMN IF NOT EXISTS external_ticket_id TEXT DEFAULT '';
    ALTER TABLE approval_records ADD COLUMN IF NOT EXISTS external_dispatch_json JSONB DEFAULT '{}'::jsonb;

    CREATE TABLE IF NOT EXISTS workflow_action_runs (
      id TEXT PRIMARY KEY,
      approval_id TEXT DEFAULT '',
      incident_id TEXT DEFAULT '',
      risk_id TEXT DEFAULT '',
      action_name TEXT NOT NULL,
      action_risk_level TEXT NOT NULL DEFAULT 'low',
      executor TEXT NOT NULL DEFAULT 'admin',
      approver TEXT DEFAULT '',
      target_asset_uuid TEXT DEFAULT '',
      input_params_json JSONB DEFAULT '{}'::jsonb,
      precheck_result_json JSONB DEFAULT '{}'::jsonb,
      status TEXT NOT NULL DEFAULT 'pending_approval',
      error_detail TEXT DEFAULT '',
      retry_count INTEGER NOT NULL DEFAULT 0,
      rollback_action_json JSONB DEFAULT '{}'::jsonb,
      verification_result_json JSONB DEFAULT '{}'::jsonb,
      started_at TIMESTAMPTZ,
      finished_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_workflow_runs_status ON workflow_action_runs (status, created_at DESC);

    -- P0-5: Unified Platform Audit Log
    CREATE TABLE IF NOT EXISTS platform_audit_logs (
      id TEXT PRIMARY KEY,
      actor TEXT NOT NULL DEFAULT 'system',
      actor_role TEXT DEFAULT 'admin',
      source_ip TEXT DEFAULT '',
      module TEXT NOT NULL,
      action TEXT NOT NULL,
      target_type TEXT DEFAULT '',
      target_id TEXT DEFAULT '',
      before_json JSONB DEFAULT '{}'::jsonb,
      after_json JSONB DEFAULT '{}'::jsonb,
      result TEXT NOT NULL DEFAULT 'success',
      detail TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_platform_audit_created ON platform_audit_logs (created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_platform_audit_module ON platform_audit_logs (module, action);

    -- =====================================================================
    -- P1 & P2: Unified Connector Hub, Policy Lifecycle & AI Copilot
    -- =====================================================================
    CREATE TABLE IF NOT EXISTS unified_connectors (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      connector_category TEXT NOT NULL DEFAULT 'collector',
      vendor_type TEXT NOT NULL DEFAULT 'generic_rest',
      base_url TEXT DEFAULT '',
      auth_type TEXT NOT NULL DEFAULT 'bearer',
      credentials_enc TEXT DEFAULT '',
      supported_actions_json JSONB DEFAULT '[]'::jsonb,
      risk_level TEXT NOT NULL DEFAULT 'low',
      rate_limit_rpm INTEGER NOT NULL DEFAULT 60,
      retry_max INTEGER NOT NULL DEFAULT 3,
      health_status TEXT NOT NULL DEFAULT 'unknown',
      last_health_at TIMESTAMPTZ,
      last_error TEXT DEFAULT '',
      version TEXT DEFAULT '1.0.0',
      enabled BOOLEAN DEFAULT TRUE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_unified_connectors_cat ON unified_connectors (connector_category, enabled);

    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS rule_class TEXT DEFAULT 'prevention';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS lifecycle_stage TEXT DEFAULT 'draft';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS conflict_flags_json JSONB DEFAULT '[]'::jsonb;
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS readback_status TEXT DEFAULT 'pending';
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS readback_checked_at TIMESTAMPTZ;
    ALTER TABLE defense_rules ADD COLUMN IF NOT EXISTS previous_content_snapshot TEXT DEFAULT '';

    CREATE TABLE IF NOT EXISTS copilot_analyses (
      id TEXT PRIMARY KEY,
      task_type TEXT NOT NULL,
      target_id TEXT DEFAULT '',
      question TEXT DEFAULT '',
      engine TEXT NOT NULL DEFAULT 'deterministic_analyst',
      confidence INTEGER NOT NULL DEFAULT 80,
      summary TEXT NOT NULL,
      evidence_refs_json JSONB DEFAULT '[]'::jsonb,
      recommended_playbooks_json JSONB DEFAULT '[]'::jsonb,
      report_markdown TEXT DEFAULT '',
      actor TEXT DEFAULT 'admin',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_copilot_analyses_created ON copilot_analyses (created_at DESC);

    CREATE TABLE IF NOT EXISTS sec_dept_tickets (
      id TEXT PRIMARY KEY,
      ticket_no TEXT NOT NULL,
      title TEXT NOT NULL,
      department TEXT DEFAULT '',
      business_system TEXT DEFAULT '',
      discovery_method TEXT DEFAULT '',
      vuln_type TEXT DEFAULT '主机漏洞',
      requester TEXT DEFAULT '',
      verifier TEXT DEFAULT '',
      assignees TEXT DEFAULT '',
      cc_list TEXT DEFAULT '',
      issued_at TEXT DEFAULT '',
      remediation_advice TEXT DEFAULT '',
      description TEXT DEFAULT '',
      vuln_count INTEGER NOT NULL DEFAULT 0,
      source_mode TEXT NOT NULL DEFAULT 'manual_upload',
      soar_incident_id TEXT DEFAULT '',
      soar_incident_no TEXT DEFAULT '',
      raw_json JSONB DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_sec_dept_tickets_created ON sec_dept_tickets (created_at DESC);

    -- =====================================================================
    -- Security Orchestration Center (SOC/SOAR V2) Unified Work Item Tables
    -- =====================================================================
    CREATE TABLE IF NOT EXISTS soc_work_items (
      id TEXT PRIMARY KEY,
      item_no TEXT UNIQUE NOT NULL,
      title TEXT NOT NULL,
      summary TEXT DEFAULT '',
      domain TEXT NOT NULL DEFAULT 'risk_governance',
      item_type TEXT NOT NULL DEFAULT 'risk_item',
      severity TEXT NOT NULL DEFAULT 'high',
      risk_score INTEGER NOT NULL DEFAULT 60,
      risk_factors_json JSONB DEFAULT '{}'::jsonb,
      status TEXT NOT NULL DEFAULT 'discovered',
      source_system TEXT DEFAULT '',
      source_ref_type TEXT DEFAULT '',
      source_ref_id TEXT DEFAULT '',
      business_system TEXT DEFAULT '核心业务系统',
      department TEXT DEFAULT '安全运营中心',
      owner TEXT DEFAULT '',
      asset_refs_json JSONB DEFAULT '[]'::jsonb,
      domain_payload_json JSONB DEFAULT '{}'::jsonb,
      linked_soar_incident_id TEXT DEFAULT '',
      sla_due_at TIMESTAMPTZ,
      is_overdue BOOLEAN DEFAULT FALSE,
      verification_status TEXT NOT NULL DEFAULT 'pending',
      discovered_at TIMESTAMPTZ DEFAULT NOW(),
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_soc_work_items_source_ref
      ON soc_work_items (source_ref_type, source_ref_id)
      WHERE source_ref_type <> '' AND source_ref_id <> '';
    CREATE INDEX IF NOT EXISTS idx_soc_work_items_domain_status ON soc_work_items (domain, status);
    CREATE INDEX IF NOT EXISTS idx_soc_work_items_score ON soc_work_items (risk_score DESC, updated_at DESC);

    CREATE TABLE IF NOT EXISTS soc_work_item_links (
      id TEXT PRIMARY KEY,
      source_item_id TEXT NOT NULL,
      target_item_id TEXT NOT NULL,
      relation_type TEXT NOT NULL DEFAULT 'related_to',
      note TEXT DEFAULT '',
      actor TEXT DEFAULT 'admin',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_soc_work_item_links_src ON soc_work_item_links (source_item_id);
    CREATE INDEX IF NOT EXISTS idx_soc_work_item_links_tgt ON soc_work_item_links (target_item_id);

    CREATE TABLE IF NOT EXISTS soc_work_item_evidences (
      id TEXT PRIMARY KEY,
      work_item_id TEXT NOT NULL,
      evidence_type TEXT NOT NULL DEFAULT 'verification',
      title TEXT NOT NULL,
      summary TEXT DEFAULT '',
      verified_passed BOOLEAN,
      actor TEXT DEFAULT 'admin',
      payload_json JSONB DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_soc_work_item_evidences_item ON soc_work_item_evidences (work_item_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS orch_tasks (
      id TEXT PRIMARY KEY,
      task_no TEXT UNIQUE NOT NULL,
      work_item_id TEXT NOT NULL,
      title TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'manual_remediation',
      department TEXT DEFAULT '安全运营中心',
      role_code TEXT DEFAULT 'L2_RESPONDER',
      assignee TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      priority TEXT NOT NULL DEFAULT 'high',
      sla_due_at TIMESTAMPTZ,
      note TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_orch_tasks_item ON orch_tasks (work_item_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_orch_tasks_status ON orch_tasks (status);

    -- Phase 3: Visual DAG Playbooks / Workflows & Execution Instances
    CREATE TABLE IF NOT EXISTS orch_workflows (
      id TEXT PRIMARY KEY,
      code TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'vuln_remediation',
      description TEXT DEFAULT '',
      applicable_domains_json JSONB DEFAULT '["risk_governance"]'::jsonb,
      applicable_item_types_json JSONB DEFAULT '["risk_item"]'::jsonb,
      min_severity TEXT DEFAULT 'medium',
      version INTEGER NOT NULL DEFAULT 1,
      status TEXT NOT NULL DEFAULT 'published',
      approval_policy TEXT DEFAULT 'R3单人审批 / R4双人审批',
      verification_standard TEXT DEFAULT '复测验证通过并留存证据',
      rollback_strategy TEXT DEFAULT '执行失败自动补偿或人工回滚',
      nodes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
      edges_json JSONB NOT NULL DEFAULT '[]'::jsonb,
      run_count INTEGER NOT NULL DEFAULT 0,
      success_count INTEGER NOT NULL DEFAULT 0,
      created_by TEXT DEFAULT 'admin',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS orch_workflow_runs (
      id TEXT PRIMARY KEY,
      run_no TEXT UNIQUE NOT NULL,
      workflow_id TEXT NOT NULL,
      workflow_name TEXT NOT NULL,
      workflow_version INTEGER NOT NULL DEFAULT 1,
      work_item_id TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'running',
      trigger_mode TEXT NOT NULL DEFAULT 'manual',
      current_node_id TEXT DEFAULT '',
      node_logs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
      context_vars_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      started_by TEXT DEFAULT 'admin',
      started_at TIMESTAMPTZ DEFAULT NOW(),
      finished_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS idx_orch_wf_runs_time ON orch_workflow_runs (started_at DESC);
    CREATE INDEX IF NOT EXISTS idx_orch_wf_runs_item ON orch_workflow_runs (work_item_id);

    -- Phase 3: Decoupled Organization / Role / Staff / On-Call Dispatch Model
    CREATE TABLE IF NOT EXISTS orch_org_units (
      id TEXT PRIMARY KEY,
      code TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      business_systems_json JSONB DEFAULT '[]'::jsonb,
      lead_name TEXT DEFAULT '',
      description TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS orch_roles (
      id TEXT PRIMARY KEY,
      code TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      tier TEXT NOT NULL DEFAULT 'L2',
      org_unit_code TEXT DEFAULT '',
      required_skills_json JSONB DEFAULT '[]'::jsonb,
      description TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS orch_staff (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      display_name TEXT NOT NULL,
      org_unit_code TEXT DEFAULT '',
      role_codes_json JSONB DEFAULT '[]'::jsonb,
      skills_json JSONB DEFAULT '[]'::jsonb,
      contact TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'active',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS orch_oncall_schedules (
      id TEXT PRIMARY KEY,
      role_code TEXT NOT NULL,
      org_unit_code TEXT DEFAULT '',
      staff_id TEXT DEFAULT '',
      staff_name TEXT NOT NULL,
      backup_staff_name TEXT DEFAULT '',
      shift_label TEXT DEFAULT '全天值守 (00:00-24:00)',
      escalation_minutes INTEGER NOT NULL DEFAULT 30,
      active BOOLEAN DEFAULT TRUE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    -- Performance indexes for hot queries, dashboards, and audit/detail lookups
    CREATE INDEX IF NOT EXISTS idx_vuln_pub_sev ON vulnerabilities (published_date DESC, severity);
    CREATE INDEX IF NOT EXISTS idx_vuln_state_pub ON vulnerabilities (state, published_date DESC);
    CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions (expires_at);
    CREATE INDEX IF NOT EXISTS idx_platform_audit_target ON platform_audit_logs (target_id);
    CREATE INDEX IF NOT EXISTS idx_wf_action_runs_risk ON workflow_action_runs (risk_id);
    CREATE INDEX IF NOT EXISTS idx_wf_action_runs_incident ON workflow_action_runs (incident_id);
    CREATE INDEX IF NOT EXISTS idx_approval_records_target ON approval_records (target_id);
    CREATE INDEX IF NOT EXISTS idx_sec_events_occurred ON security_events (occurred_at DESC);
    CREATE INDEX IF NOT EXISTS idx_sec_events_source ON security_events (source_id);
    CREATE INDEX IF NOT EXISTS idx_soc_work_items_sla ON soc_work_items (sla_due_at);
    CREATE INDEX IF NOT EXISTS idx_soc_work_items_source_type ON soc_work_items (source_ref_type);
    CREATE INDEX IF NOT EXISTS idx_asf_status_created ON attack_surface_findings (status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_asf_asset_uuid ON attack_surface_findings (asset_uuid);
    CREATE INDEX IF NOT EXISTS idx_dsc_mask_runs_started ON dsc_static_masking_runs (started_at DESC);
  `);

  // Optional pg_trgm GIN indexes for fast leading-wildcard ILIKE search on vulnerabilities
  await pool.query(`
    DO $$
    BEGIN
      CREATE EXTENSION IF NOT EXISTS pg_trgm;
      CREATE INDEX IF NOT EXISTS idx_vuln_title_trgm ON vulnerabilities USING gin (title gin_trgm_ops);
      CREATE INDEX IF NOT EXISTS idx_vuln_product_trgm ON vulnerabilities USING gin (product gin_trgm_ops);
      CREATE INDEX IF NOT EXISTS idx_vuln_vendor_trgm ON vulnerabilities USING gin (vendor gin_trgm_ops);
    EXCEPTION WHEN OTHERS THEN
      NULL;
    END $$;
  `).catch(() => {});
}

export async function query(text, params) {
  return pool.query(text, params);
}
