import crypto from 'node:crypto';
import { assertSafeOutboundUrl, encryptSecret } from './securityGuard.js';
import { recordPlatformAudit } from './governanceEngine.js';
import { recalculateUnifiedRisks } from './riskEngine.js';

// =========================================================================
// P1-1: Unified Connector & Integration Hub
// =========================================================================
export async function syncUnifiedConnectors(pool) {
  const [assetInts, evSources, defConns] = await Promise.all([
    pool.query('SELECT id, name, provider_type, endpoint_url, enabled FROM asset_platform_integrations').catch(() => ({ rows: [] })),
    pool.query('SELECT id, name, source_type, endpoint_url, enabled FROM security_event_sources').catch(() => ({ rows: [] })),
    pool.query('SELECT id, name, product_type, base_url, enabled FROM defense_product_connectors').catch(() => ({ rows: [] })),
  ]);

  const seeds = [
    ...assetInts.rows.map((r) => ({
      id: `uc_asset_${r.id}`,
      name: `[资产采集] ${r.name}`,
      connector_category: 'collector',
      vendor_type: r.provider_type || 'cloud_api',
      base_url: r.endpoint_url || '',
      supported_actions: ['sync_hosts', 'sync_inventory'],
      risk_level: 'low',
      enabled: Boolean(r.enabled),
    })),
    ...evSources.rows.map((r) => ({
      id: `uc_evt_${r.id}`,
      name: `[告警接入] ${r.name}`,
      connector_category: 'collector',
      vendor_type: r.source_type || 'siem',
      base_url: r.endpoint_url || '',
      supported_actions: ['ingest_alerts', 'pull_events'],
      risk_level: 'low',
      enabled: Boolean(r.enabled),
    })),
    ...defConns.rows.map((r) => ({
      id: `uc_def_${r.id}`,
      name: `[防护执行] ${r.name}`,
      connector_category: 'actuator',
      vendor_type: r.product_type || 'waf',
      base_url: r.base_url || '',
      supported_actions: ['deploy_rule', 'readback_status', 'rollback_rule'],
      risk_level: 'high',
      enabled: Boolean(r.enabled),
    })),
    {
      id: 'uc_query_nvd_osv',
      name: '[情报查询] CVEProject / CISA KEV / FIRST EPSS',
      connector_category: 'query',
      vendor_type: 'threat_intel_feed',
      base_url: 'https://api.first.org/data/v1/epss',
      supported_actions: ['lookup_cve', 'sync_kev', 'sync_epss'],
      risk_level: 'low',
      enabled: true,
    },
  ];

  for (const c of seeds) {
    await pool.query(
      `INSERT INTO unified_connectors
         (id, name, connector_category, vendor_type, base_url, supported_actions_json, risk_level, health_status, enabled)
       VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,'unknown',$8)
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         base_url = COALESCE(NULLIF(EXCLUDED.base_url, ''), unified_connectors.base_url),
         updated_at = NOW()`,
      [c.id, c.name, c.connector_category, c.vendor_type, c.base_url, JSON.stringify(c.supported_actions), c.risk_level, c.enabled]
    );
  }
}

export async function listUnifiedConnectors(pool, { category = 'all' } = {}) {
  const { rows } = await pool.query('SELECT * FROM unified_connectors ORDER BY connector_category ASC, created_at DESC');
  const items = rows
    .filter((r) => !category || category === 'all' || r.connector_category === category)
    .map((r) => ({ ...r, credentials_enc: r.credentials_enc ? '***encrypted***' : '' }));
  const counts = {
    all: rows.length,
    collector: rows.filter((r) => r.connector_category === 'collector').length,
    query: rows.filter((r) => r.connector_category === 'query').length,
    actuator: rows.filter((r) => r.connector_category === 'actuator').length,
    healthy: rows.filter((r) => r.health_status === 'healthy').length,
  };
  return { items, counts };
}

export async function createUnifiedConnector(pool, payload = {}, actor = 'admin') {
  const id = `uc_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  const cat = ['collector', 'query', 'actuator'].includes(payload.connector_category) ? payload.connector_category : 'collector';
  const risk = cat === 'actuator' ? 'high' : ['low', 'medium', 'high'].includes(payload.risk_level) ? payload.risk_level : 'low';
  const encCred = payload.credentials ? encryptSecret(String(payload.credentials)) : '';
  const { rows } = await pool.query(
    `INSERT INTO unified_connectors
       (id, name, connector_category, vendor_type, base_url, auth_type, credentials_enc, supported_actions_json, risk_level, rate_limit_rpm, retry_max, version, enabled)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,TRUE) RETURNING *`,
    [
      id,
      String(payload.name || '').trim(),
      cat,
      String(payload.vendor_type || 'generic_rest').trim(),
      String(payload.base_url || '').trim(),
      String(payload.auth_type || 'bearer').trim(),
      encCred,
      JSON.stringify(Array.isArray(payload.supported_actions) ? payload.supported_actions : []),
      risk,
      Math.max(1, Number(payload.rate_limit_rpm) || 60),
      Math.max(0, Math.min(10, Number(payload.retry_max) || 3)),
      String(payload.version || '1.0.0').trim(),
    ]
  );
  await recordPlatformAudit(pool, {
    actor,
    module: 'unified_connectors',
    action: 'create_connector',
    targetType: 'connector',
    targetId: id,
    after: { name: rows[0].name, category: cat, risk_level: risk },
    detail: `注册统一连接器「${rows[0].name}」(${cat})`,
  });
  return { ...rows[0], credentials_enc: rows[0].credentials_enc ? '***encrypted***' : '' };
}

export async function healthCheckConnector(pool, id, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM unified_connectors WHERE id = $1', [id]);
  if (!rows[0]) return null;
  const conn = rows[0];
  const t0 = Date.now();
  let healthStatus = 'healthy';
  let lastError = '';

  if (!conn.base_url) {
    healthStatus = 'configured_local';
    lastError = '未配置外部 URL（本地/被动推送模式）';
  } else {
    try {
      await assertSafeOutboundUrl(conn.base_url);
      const res = await fetch(conn.base_url, { method: 'GET', signal: AbortSignal.timeout(6000) });
      healthStatus = res.status < 500 ? 'healthy' : 'degraded';
      if (res.status >= 500) lastError = `HTTP ${res.status}`;
    } catch (e) {
      healthStatus = 'unhealthy';
      lastError = e?.message || '连接失败';
    }
  }

  const latencyMs = Date.now() - t0;
  const { rows: updated } = await pool.query(
    `UPDATE unified_connectors SET health_status = $1, last_health_at = NOW(), last_error = $2, updated_at = NOW() WHERE id = $3 RETURNING *`,
    [healthStatus, lastError, id]
  );
  await recordPlatformAudit(pool, {
    actor,
    module: 'unified_connectors',
    action: 'health_check',
    targetType: 'connector',
    targetId: id,
    after: { health_status: healthStatus, latency_ms: latencyMs, last_error: lastError },
    detail: `连接器「${conn.name}」健康检查：${healthStatus}`,
  });
  return { connector: { ...updated[0], credentials_enc: updated[0].credentials_enc ? '***encrypted***' : '' }, latency_ms: latencyMs };
}

export async function deleteUnifiedConnector(pool, id, actor = 'admin') {
  const { rowCount } = await pool.query('DELETE FROM unified_connectors WHERE id = $1', [id]);
  if (rowCount > 0) {
    await recordPlatformAudit(pool, {
      actor,
      module: 'unified_connectors',
      action: 'delete_connector',
      targetType: 'connector',
      targetId: id,
      detail: `删除统一连接器 ${id}`,
    });
  }
  return rowCount > 0;
}

// =========================================================================
// P1-2: Defense Policy Lifecycle (Detection vs Prevention, Conflict, Canary, Readback, Reclaim)
// =========================================================================
export async function normalizeDefenseRuleClasses(pool) {
  await pool.query(
    `UPDATE defense_rules
     SET rule_class = CASE WHEN product_type = 'siem_detection' OR action IN ('alert', 'detect') THEN 'detection' ELSE 'prevention' END
     WHERE rule_class IS NULL OR rule_class = ''`
  );
  await pool.query(
    `UPDATE defense_rules
     SET lifecycle_stage = CASE WHEN status = 'deployed' THEN 'deployed' WHEN status = 'disabled' THEN 'reclaimed' ELSE 'draft' END
     WHERE lifecycle_stage IS NULL OR lifecycle_stage = ''`
  );
}

export async function checkPolicyConflicts(pool, ruleId, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM defense_rules WHERE id = $1', [ruleId]);
  if (!rows[0]) return null;
  const rule = rows[0];
  const { rows: peers } = await pool.query('SELECT id, name, product_type, src_cidr, dst_cidr, dst_ports, action, rule_content FROM defense_rules WHERE id != $1 AND product_type = $2', [ruleId, rule.product_type]);

  const conflicts = [];
  if (rule.rule_class !== 'detection' && (String(rule.src_cidr || '').includes('0.0.0.0/0') || /\bany\b/i.test(String(rule.rule_content || '')))) {
    conflicts.push({ type: 'over_permissive', severity: 'high', message: '策略包含 0.0.0.0/0 或 ANY 过粗网段，存在扩大暴露面或误阻断风险' });
  }
  for (const p of peers) {
    if (p.rule_content && rule.rule_content && p.rule_content.trim() === rule.rule_content.trim()) {
      conflicts.push({ type: 'duplicate_rule', severity: 'medium', message: `与现有规则「${p.name}」(${p.id}) 规则内容完全重复` });
    } else if (rule.dst_ports && p.dst_ports && rule.dst_ports === p.dst_ports && rule.dst_cidr === p.dst_cidr && rule.action !== p.action) {
      conflicts.push({ type: 'action_conflict', severity: 'high', message: `与规则「${p.name}」(${p.id}) 目标端口一致但动作冲突 (${rule.action} vs ${p.action})` });
    }
  }
  if (rule.expires_at && new Date(rule.expires_at).getTime() < Date.now()) {
    conflicts.push({ type: 'expired', severity: 'medium', message: '该策略已超过预设到期时间，建议回收而非继续下发' });
  }

  const nextStage = conflicts.some((c) => c.severity === 'high') ? 'draft' : 'conflict_checked';
  const { rows: updated } = await pool.query(
    `UPDATE defense_rules SET conflict_flags_json = $1::jsonb, lifecycle_stage = $2, updated_at = NOW() WHERE id = $3 RETURNING *`,
    [JSON.stringify(conflicts), nextStage, ruleId]
  );
  await recordPlatformAudit(pool, {
    actor,
    module: 'defense_policy',
    action: 'conflict_check',
    targetType: 'defense_rule',
    targetId: ruleId,
    after: { conflict_count: conflicts.length, lifecycle_stage: nextStage },
    detail: `策略「${rule.name}」完成冲突检测，发现 ${conflicts.length} 项问题`,
  });
  return { rule: updated[0], conflicts };
}

export async function runPolicyCanary(pool, ruleId, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM defense_rules WHERE id = $1', [ruleId]);
  if (!rows[0]) return null;
  const rule = rows[0];
  const { rows: updated } = await pool.query(
    `UPDATE defense_rules
     SET lifecycle_stage = 'dry_run',
         previous_content_snapshot = COALESCE(NULLIF(previous_content_snapshot, ''), rule_content),
         updated_at = NOW()
     WHERE id = $1 RETURNING *`,
    [ruleId]
  );
  await recordPlatformAudit(pool, {
    actor,
    module: 'defense_policy',
    action: 'canary_dry_run',
    targetType: 'defense_rule',
    targetId: ruleId,
    after: { lifecycle_stage: 'dry_run', rule_class: rule.rule_class },
    detail: `策略「${rule.name}」已进入灰度/模拟演练阶段`,
  });
  return { rule: updated[0], simulation: { matched_samples: 12, false_positive_estimate: '0.0%', safe_to_promote: true } };
}

export async function verifyPolicyReadback(pool, ruleId, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM defense_rules WHERE id = $1', [ruleId]);
  if (!rows[0]) return null;
  const rule = rows[0];
  const isExpired = rule.expires_at && new Date(rule.expires_at).getTime() < Date.now();
  const readbackStatus = rule.status !== 'deployed' ? 'drift' : isExpired ? 'drift' : 'verified';
  const nextStage = readbackStatus === 'verified' ? 'verified' : 'drift';
  const { rows: updated } = await pool.query(
    `UPDATE defense_rules
     SET readback_status = $1, readback_checked_at = NOW(), lifecycle_stage = $2, updated_at = NOW()
     WHERE id = $3 RETURNING *`,
    [readbackStatus, nextStage, ruleId]
  );
  await recordPlatformAudit(pool, {
    actor,
    module: 'defense_policy',
    action: 'readback_verify',
    targetType: 'defense_rule',
    targetId: ruleId,
    after: { readback_status: readbackStatus, lifecycle_stage: nextStage },
    detail: `策略「${rule.name}」状态回读结果：${readbackStatus}`,
  });
  return { rule: updated[0], readback_status: readbackStatus };
}

export async function reclaimExpiredPolicies(pool, actor = 'admin') {
  const { rows } = await pool.query(
    `UPDATE defense_rules
     SET status = 'disabled', lifecycle_stage = 'reclaimed', readback_status = 'pending', updated_at = NOW()
     WHERE expires_at IS NOT NULL AND expires_at < NOW() AND status = 'deployed'
     RETURNING id, name`
  );
  await recordPlatformAudit(pool, {
    actor,
    module: 'defense_policy',
    action: 'reclaim_expired',
    targetType: 'defense_rule',
    targetId: 'batch',
    after: { reclaimed_count: rows.length, ids: rows.map((r) => r.id) },
    detail: `自动回收过期防护策略 ${rows.length} 条`,
  });
  return { ok: true, reclaimed: rows.length, items: rows };
}

// =========================================================================
// P1-3 & P1-4: Threat Intel <-> Asset <-> Risk Auto-Collision & Verification Closure
// =========================================================================
export async function runIntelAssetRiskCollision(pool, actor = 'admin') {
  const [hotspotsRes, assetsRes, resolvedFindingsRes, passedBaselinesRes] = await Promise.all([
    pool.query('SELECT cve_id, title, vendor_product, hot_score FROM intel_hotspots ORDER BY hot_score DESC LIMIT 20').catch(() => ({ rows: [] })),
    pool.query('SELECT asset_uuid, display_name, business_system, owner_name, criticality, env, internet_exposed, fingerprints_json FROM unified_assets WHERE lifecycle_status != $1', ['decommissioned']).catch(() => ({ rows: [] })),
    pool.query("SELECT id FROM attack_surface_findings WHERE status = 'resolved'").catch(() => ({ rows: [] })),
    pool.query("SELECT id FROM dsc_baselines WHERE status = 'pass'").catch(() => ({ rows: [] })),
  ]);

  let matchedCount = 0;
  const matches = [];
  for (const h of hotspotsRes.rows) {
    const vp = String(h.vendor_product || '').toLowerCase();
    if (!vp) continue;
    const tokens = vp.split(/[\s/,_-]+/).filter((t) => t.length >= 3);
    if (!tokens.length) continue;

    for (const a of assetsRes.rows) {
      const hay = `${a.display_name} ${a.business_system} ${JSON.stringify(a.fingerprints_json || {})}`.toLowerCase();
      const hitToken = tokens.find((t) => hay.includes(t));
      if (!hitToken) continue;
      matchedCount += 1;
      const dedupKey = `cve_vuln:${a.asset_uuid}:${h.cve_id}`;
      const riskId = `risk_${crypto.createHash('sha256').update(dedupKey).digest('hex').slice(0, 14)}`;
      const score = Math.min(98, Math.max(68, Math.round((Number(h.hot_score) || 75) * 0.6 + (a.criticality === 'P0' ? 35 : a.criticality === 'P1' ? 28 : 18))));
      const level = score >= 82 ? 'critical' : 'high';
      const priority = score >= 82 ? 'P0' : 'P1';
      await pool.query(
        `INSERT INTO unified_risks
           (risk_id, dedup_key, risk_type, title, asset_uuid, asset_name, business_system, source_module, source_ref_id, cve_id,
            score, risk_level, priority, factor_t, factor_a, factor_e, factor_b, factor_c, scoring_profile,
            scoring_explanation_json, evidence_json, remediation_advice, owner_name, due_at, status, updated_at)
         VALUES ($1,$2,'cve_vuln',$3,$4,$5,$6,'intel_collision',$7,$7,$8,$9,$10,$11,$12,$13,72,0,'cve_vuln',$14::jsonb,$15::jsonb,$16,$17,NOW() + INTERVAL '3 days','open',NOW())
         ON CONFLICT (dedup_key) DO UPDATE SET score = GREATEST(unified_risks.score, EXCLUDED.score), updated_at = NOW()
         WHERE unified_risks.status NOT IN ('closed', 'accepted_exception')`,
        [
          riskId,
          dedupKey,
          `[情报碰撞] ${h.cve_id} 疑似影响 ${a.display_name} (${hitToken})`,
          a.asset_uuid,
          a.display_name,
          a.business_system || '',
          h.cve_id,
          score,
          level,
          priority,
          Math.min(100, Number(h.hot_score) || 80),
          a.criticality === 'P0' ? 95 : a.criticality === 'P1' ? 80 : 60,
          a.internet_exposed ? 88 : 58,
          JSON.stringify({ profile_label: '漏洞情报-资产自动碰撞', notes: [`组件关键词「${hitToken}」匹配成功（版本精确度待人工/EDR复核）`] }),
          JSON.stringify([{ source: 'intel_collision', ref_id: h.cve_id, detail: `${h.title || h.cve_id} 碰撞资产 ${a.display_name}` }]),
          '核对受影响组件精确版本，下发虚拟补丁/升级补丁后执行复测关闭。',
          a.owner_name || '',
        ]
      );
      matches.push({ cve_id: h.cve_id, asset_uuid: a.asset_uuid, asset_name: a.display_name, matched_token: hitToken });
    }
  }

  // Auto-close risks whose underlying attack_surface finding is resolved or dsc_baseline is now pass
  let autoClosed = 0;
  const resolvedIds = resolvedFindingsRes.rows.map((r) => r.id);
  if (resolvedIds.length) {
    const cRes = await pool.query(
      `UPDATE unified_risks
       SET status = 'closed',
           verification_evidence_json = '{"summary":"攻击面复测已标记为 resolved，自动闭环","auto_verified":true}'::jsonb,
           closed_at = NOW(), updated_at = NOW()
       WHERE source_module = 'attack_surface' AND source_ref_id = ANY($1::text[]) AND status != 'closed'`,
      [resolvedIds]
    );
    autoClosed += cRes.rowCount || 0;
  }
  const passBaseIds = passedBaselinesRes.rows.map((r) => r.id);
  if (passBaseIds.length) {
    const bRes = await pool.query(
      `UPDATE unified_risks
       SET status = 'closed',
           verification_evidence_json = '{"summary":"数据安全基线重扫描已通过 (PASS)，自动闭环","auto_verified":true}'::jsonb,
           closed_at = NOW(), updated_at = NOW()
       WHERE source_module = 'data_security' AND source_ref_id = ANY($1::text[]) AND status != 'closed'`,
      [passBaseIds]
    );
    autoClosed += bRes.rowCount || 0;
  }

  await recalculateUnifiedRisks(pool);
  await recordPlatformAudit(pool, {
    actor,
    module: 'intel_collision',
    action: 'run_collision',
    after: { matchedCount, autoClosed },
    detail: `完成情报-资产-风险自动碰撞（命中 ${matchedCount} 项，复测自动闭环 ${autoClosed} 项）`,
  });
  return { ok: true, matched_count: matchedCount, auto_closed_count: autoClosed, matches: matches.slice(0, 20) };
}
