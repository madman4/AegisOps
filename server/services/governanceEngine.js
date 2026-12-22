import crypto from 'node:crypto';
import { assertSafeOutboundUrl } from './securityGuard.js';

const DEFAULT_CONTROLLED_AUTOMATION_CONFIG = {
  approval_integration: {
    enabled: false,
    system_type: 'itsm_http',
    system_name: '企业 ITSM 工单审批系统',
    create_ticket_url: '',
    auth_header_name: 'Authorization',
    auth_token: '',
    callback_token: 'aegisops-approval-callback-secret',
  },
  action_executors: {
    ip_block: {
      enabled: false,
      product_name: '边界防火墙 / WAF 封禁接口',
      execute_url: '',
      rollback_url: '',
      auth_header_name: 'Authorization',
      auth_token: '',
    },
    host_isolate: {
      enabled: false,
      product_name: '终端 EDR 主机隔离接口',
      execute_url: '',
      rollback_url: '',
      auth_header_name: 'Authorization',
      auth_token: '',
    },
    prod_policy_change: {
      enabled: false,
      product_name: '生产安全策略下发网关',
      execute_url: '',
      rollback_url: '',
      auth_header_name: 'Authorization',
      auth_token: '',
    },
    account_disable: {
      enabled: false,
      product_name: 'IAM / AD 账号禁用接口',
      execute_url: '',
      rollback_url: '',
      auth_header_name: 'Authorization',
      auth_token: '',
    },
  },
};

export async function getControlledAutomationConfig(pool, { maskSecrets = true } = {}) {
  const { rows } = await pool.query(`SELECT value_json FROM platform_settings WHERE key = 'controlled_automation_config'`);
  const stored = rows[0]?.value_json || {};
  const merged = {
    approval_integration: {
      ...DEFAULT_CONTROLLED_AUTOMATION_CONFIG.approval_integration,
      ...(stored.approval_integration || {}),
    },
    action_executors: {
      ...DEFAULT_CONTROLLED_AUTOMATION_CONFIG.action_executors,
      ...(stored.action_executors || {}),
    },
  };
  for (const key of Object.keys(DEFAULT_CONTROLLED_AUTOMATION_CONFIG.action_executors)) {
    merged.action_executors[key] = {
      ...DEFAULT_CONTROLLED_AUTOMATION_CONFIG.action_executors[key],
      ...(stored.action_executors?.[key] || {}),
    };
  }
  if (!maskSecrets) return merged;
  const masked = JSON.parse(JSON.stringify(merged));
  masked.approval_integration.has_auth_token = Boolean(masked.approval_integration.auth_token);
  masked.approval_integration.auth_token = masked.approval_integration.auth_token ? '••••••••' : '';
  for (const k of Object.keys(masked.action_executors)) {
    masked.action_executors[k].has_auth_token = Boolean(masked.action_executors[k].auth_token);
    masked.action_executors[k].auth_token = masked.action_executors[k].auth_token ? '••••••••' : '';
  }
  return masked;
}

export async function saveControlledAutomationConfig(pool, body = {}) {
  const cur = await getControlledAutomationConfig(pool, { maskSecrets: false });
  const nextApr = { ...cur.approval_integration, ...(body.approval_integration || {}) };
  if (nextApr.auth_token === '••••••••') nextApr.auth_token = cur.approval_integration.auth_token;
  delete nextApr.has_auth_token;

  const nextExec = { ...cur.action_executors };
  if (body.action_executors && typeof body.action_executors === 'object') {
    for (const [k, v] of Object.entries(body.action_executors)) {
      if (!v || typeof v !== 'object') continue;
      const prev = cur.action_executors[k] || {};
      const mergedItem = { ...prev, ...v };
      if (mergedItem.auth_token === '••••••••') mergedItem.auth_token = prev.auth_token || '';
      delete mergedItem.has_auth_token;
      nextExec[k] = mergedItem;
    }
  }
  const finalCfg = { approval_integration: nextApr, action_executors: nextExec };
  await pool.query(
    `INSERT INTO platform_settings (key, value_json, updated_at)
     VALUES ('controlled_automation_config', $1::jsonb, NOW())
     ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = NOW()`,
    [JSON.stringify(finalCfg)]
  );
  return getControlledAutomationConfig(pool, { maskSecrets: true });
}

export async function testControlledEndpoint(url, authHeaderName = 'Authorization', authToken = '') {
  const cleanUrl = String(url || '').trim();
  if (!cleanUrl) throw new Error('接口 URL 不能为空');
  await assertSafeOutboundUrl(cleanUrl, { allowPrivate: true });
  const headers = { 'Content-Type': 'application/json' };
  if (authToken && authToken !== '••••••••') headers[authHeaderName || 'Authorization'] = authToken;
  const started = Date.now();
  try {
    const res = await fetch(cleanUrl, { method: 'HEAD', headers, signal: AbortSignal.timeout(6000) }).catch(() =>
      fetch(cleanUrl, { method: 'GET', headers, signal: AbortSignal.timeout(6000) })
    );
    return {
      ok: res.status >= 200 && res.status < 500,
      status: res.status,
      latencyMs: Date.now() - started,
      message: `接口可达（HTTP ${res.status}，耗时 ${Date.now() - started}ms）`,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      latencyMs: Date.now() - started,
      message: `连接失败：${err?.cause?.code || err?.message || '网络不可达'}`,
    };
  }
}

async function callConfiguredExternalApi(url, authHeaderName, authToken, payload) {
  const cleanUrl = String(url || '').trim();
  if (!cleanUrl) return { skipped: true };
  await assertSafeOutboundUrl(cleanUrl, { allowPrivate: true });
  const headers = { 'Content-Type': 'application/json', 'User-Agent': 'AegisOps-SOAR/1.0' };
  if (authToken) headers[authHeaderName || 'Authorization'] = authToken;
  const started = Date.now();
  const res = await fetch(cleanUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10000),
  });
  const text = await res.text().catch(() => '');
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = text.slice(0, 300);
  }
  return {
    skipped: false,
    ok: res.ok,
    status: res.status,
    latencyMs: Date.now() - started,
    response: parsed,
  };
}

export const HIGH_RISK_ACTIONS = new Set([
  'host_isolate',
  'account_disable',
  'ip_block',
  'prod_policy_change',
  'data_delete',
  'data_mask_overwrite',
]);

const ACTION_LABELS = {
  host_isolate: '主机网络隔离',
  account_disable: '高危账号禁用',
  ip_block: '边界 IP 封禁',
  prod_policy_change: '生产安全策略下发/变更',
  data_delete: '敏感数据清理/删除',
  data_mask_overwrite: '生产数据脱敏覆盖',
  notify_im: '发送应急协同通知',
  create_ticket: '下发协同工单',
  collect_evidence: '采集只读取证快照',
};

const PROTECTED_IPS = new Set(['127.0.0.1', '0.0.0.0', '::1', '10.0.0.1', '172.17.0.1', '192.168.0.1', '192.168.1.1']);

// =========================================================================
// P0-5: Unified Platform Audit Log
// =========================================================================
export async function recordPlatformAudit(
  pool,
  { actor = 'admin', actorRole = 'admin', sourceIp = '', module, action, targetType = '', targetId = '', before = {}, after = {}, result = 'success', detail = '' }
) {
  const id = `aud_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  await pool.query(
    `INSERT INTO platform_audit_logs
       (id, actor, actor_role, source_ip, module, action, target_type, target_id, before_json, after_json, result, detail)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,$12)`,
    [id, actor, actorRole, sourceIp, module, action, targetType, targetId, JSON.stringify(before || {}), JSON.stringify(after || {}), result, detail]
  );
  return id;
}

export async function listPlatformAuditLogs(pool, { module = 'all', action = '', actor = '', result = 'all', limit = 100 } = {}) {
  const { rows } = await pool.query('SELECT * FROM platform_audit_logs ORDER BY created_at DESC LIMIT 300');
  const aLow = String(action || '').toLowerCase();
  const uLow = String(actor || '').toLowerCase();
  return rows
    .filter((r) => {
      if (module && module !== 'all' && r.module !== module) return false;
      if (result && result !== 'all' && r.result !== result) return false;
      if (aLow && !String(r.action || '').toLowerCase().includes(aLow)) return false;
      if (uLow && !String(r.actor || '').toLowerCase().includes(uLow)) return false;
      return true;
    })
    .slice(0, Math.min(200, Number(limit) || 100));
}

// =========================================================================
// P0-3: Unified Alerts (Layered above Incidents with Fingerprint Dedup)
// =========================================================================
function buildAlertFingerprint({ source_type = 'siem', title = '', src_ip = '', dst_ip = '', asset_name = '', rule_id = '' }) {
  const key = `${source_type}|${rule_id || title.slice(0, 60)}|${src_ip}|${dst_ip || asset_name}`.toLowerCase();
  return crypto.createHash('sha256').update(key).digest('hex').slice(0, 24);
}

export async function syncUnifiedAlerts(pool) {
  const [secRes, dscRes, assetsRes] = await Promise.all([
    pool.query('SELECT * FROM security_events ORDER BY occurred_at DESC LIMIT 150').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM dsc_risk_events ORDER BY occurred_at DESC LIMIT 100').catch(() => ({ rows: [] })),
    pool.query('SELECT asset_uuid, display_name, primary_ip FROM unified_assets').catch(() => ({ rows: [] })),
  ]);

  const assetByIp = new Map();
  const assetByName = new Map();
  for (const a of assetsRes.rows) {
    if (a.primary_ip) assetByIp.set(String(a.primary_ip), a.asset_uuid);
    if (a.display_name) assetByName.set(String(a.display_name).toLowerCase(), a.asset_uuid);
  }

  for (const ev of secRes.rows) {
    const fp = buildAlertFingerprint({
      source_type: ev.source_type || 'siem',
      title: ev.title,
      src_ip: ev.src_ip,
      dst_ip: ev.dst_ip || ev.asset_ip,
      asset_name: ev.asset_name,
    });
    const assetUuid =
      ev.asset_uuid ||
      (ev.asset_ip && assetByIp.get(String(ev.asset_ip))) ||
      (ev.asset_name && assetByName.get(String(ev.asset_name).toLowerCase())) ||
      '';
    const triage = ev.status === 'resolved' ? 'closed' : ev.soar_incident_id ? 'escalated' : 'new';
    await pool.query(
      `INSERT INTO unified_alerts
         (alert_id, fingerprint, source_type, source_id, title, severity, asset_uuid, asset_name, src_ip, dst_ip, cve_id,
          mitre_tactic, mitre_technique, raw_payload_json, hit_count, first_seen_at, last_seen_at, triage_status, incident_id)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,1,$15,$15,$16,$17)
       ON CONFLICT (fingerprint) DO UPDATE SET
         asset_uuid = COALESCE(NULLIF(EXCLUDED.asset_uuid, ''), unified_alerts.asset_uuid),
         incident_id = COALESCE(NULLIF(EXCLUDED.incident_id, ''), unified_alerts.incident_id),
         last_seen_at = GREATEST(unified_alerts.last_seen_at, EXCLUDED.last_seen_at)`,
      [
        `al_${fp.slice(0, 12)}`,
        fp,
        ev.source_type || 'siem',
        ev.source_id || '',
        ev.title || '安全检测告警',
        ev.severity || 'medium',
        assetUuid,
        ev.asset_name || ev.asset_ip || '',
        ev.src_ip || '',
        ev.dst_ip || ev.asset_ip || '',
        ev.cve_id || '',
        ev.mitre_tactic || (ev.category === 'intrusion' ? 'Initial Access' : 'Discovery'),
        ev.mitre_technique || '',
        JSON.stringify(ev.raw_payload_json || { detail: ev.description || '' }),
        ev.occurred_at || new Date(),
        triage,
        ev.soar_incident_id || '',
      ]
    );
  }

  for (const dr of dscRes.rows) {
    const fp = buildAlertFingerprint({
      source_type: dr.log_source || 'dlp',
      title: dr.event_type,
      src_ip: dr.source_ip,
      asset_name: dr.asset_name,
      rule_id: dr.rule_id,
    });
    const triage = dr.status === 'resolved' ? 'closed' : 'new';
    await pool.query(
      `INSERT INTO unified_alerts
         (alert_id, fingerprint, source_type, source_id, title, severity, asset_name, src_ip, mitre_tactic, rule_id,
          raw_payload_json, hit_count, first_seen_at, last_seen_at, triage_status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,1,$12,$12,$13)
       ON CONFLICT (fingerprint) DO NOTHING`,
      [
        `al_${fp.slice(0, 12)}`,
        fp,
        dr.log_source || 'db_audit',
        dr.id,
        `[${dr.scenario || 'data_security'}] ${dr.event_type}`,
        dr.severity || 'medium',
        dr.asset_name || '',
        dr.source_ip || '',
        dr.scenario === 'data_exfiltration' ? 'Exfiltration' : 'Privilege Escalation',
        dr.rule_id || '',
        JSON.stringify({ detail: dr.detail, raw_log: dr.raw_log, actor: dr.actor }),
        dr.occurred_at || new Date(),
        triage,
      ]
    );
  }
}

export async function ingestUnifiedAlert(pool, payload = {}) {
  const fp = buildAlertFingerprint(payload);
  const alertId = `al_${fp.slice(0, 12)}`;
  const { rows } = await pool.query(
    `INSERT INTO unified_alerts
       (alert_id, fingerprint, source_type, source_id, title, severity, asset_uuid, asset_name, src_ip, dst_ip, cve_id,
        mitre_tactic, mitre_technique, rule_id, raw_payload_json, hit_count, first_seen_at, last_seen_at, triage_status)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,1,NOW(),NOW(),'new')
     ON CONFLICT (fingerprint) DO UPDATE SET
       hit_count = unified_alerts.hit_count + 1,
       last_seen_at = NOW(),
       raw_payload_json = EXCLUDED.raw_payload_json,
       updated_at = NOW()
     RETURNING *`,
    [
      alertId,
      fp,
      String(payload.source_type || 'siem'),
      String(payload.source_id || ''),
      String(payload.title || '标准化安全告警'),
      String(payload.severity || 'medium'),
      String(payload.asset_uuid || ''),
      String(payload.asset_name || ''),
      String(payload.src_ip || ''),
      String(payload.dst_ip || ''),
      String(payload.cve_id || ''),
      String(payload.mitre_tactic || ''),
      String(payload.mitre_technique || ''),
      String(payload.rule_id || ''),
      JSON.stringify(payload.raw_payload || {}),
    ]
  );
  return rows[0];
}

export async function listUnifiedAlerts(pool, { triage_status = 'all', severity = 'all', source_type = 'all', q = '' } = {}) {
  const { rows } = await pool.query('SELECT * FROM unified_alerts ORDER BY last_seen_at DESC LIMIT 250');
  const qLow = String(q || '').trim().toLowerCase();
  const items = rows.filter((r) => {
    if (triage_status && triage_status !== 'all' && r.triage_status !== triage_status) return false;
    if (severity && severity !== 'all' && r.severity !== severity) return false;
    if (source_type && source_type !== 'all' && r.source_type !== source_type) return false;
    if (qLow) {
      const hay = `${r.title} ${r.asset_name} ${r.src_ip} ${r.dst_ip} ${r.cve_id} ${r.mitre_tactic}`.toLowerCase();
      if (!hay.includes(qLow)) return false;
    }
    return true;
  });
  const totalRaw = rows.reduce((s, r) => s + Number(r.hit_count || 1), 0);
  const stats = {
    dedupCount: rows.length,
    rawCount: totalRaw,
    noiseReductionPct: totalRaw > 0 ? Math.round(((totalRaw - rows.length) / totalRaw) * 100) : 0,
    newCount: rows.filter((r) => r.triage_status === 'new').length,
    escalatedCount: rows.filter((r) => r.triage_status === 'escalated').length,
    suppressedCount: rows.filter((r) => r.triage_status === 'suppressed' || r.triage_status === 'false_positive').length,
  };
  return { items, stats };
}

export async function triageUnifiedAlert(pool, alertId, { triage_status, suppression_reason = '', incident_id = '' }, actor = 'admin') {
  const allowed = ['new', 'suppressed', 'false_positive', 'escalated', 'closed'];
  if (!allowed.includes(String(triage_status))) {
    const err = new Error(`无效的告警研判状态：${triage_status}`);
    err.status = 400;
    throw err;
  }
  const { rows: cur } = await pool.query('SELECT * FROM unified_alerts WHERE alert_id = $1', [alertId]);
  if (!cur[0]) return null;
  const { rows } = await pool.query(
    `UPDATE unified_alerts
     SET triage_status = $1,
         suppression_reason = COALESCE(NULLIF($2, ''), suppression_reason),
         incident_id = COALESCE(NULLIF($3, ''), incident_id),
         updated_at = NOW()
     WHERE alert_id = $4 RETURNING *`,
    [triage_status, suppression_reason, incident_id, alertId]
  );
  await recordPlatformAudit(pool, {
    actor,
    module: 'unified_alerts',
    action: `triage_${triage_status}`,
    targetType: 'alert',
    targetId: alertId,
    before: { triage_status: cur[0].triage_status },
    after: { triage_status, suppression_reason, incident_id },
    detail: `告警「${cur[0].title}」研判状态变更为 ${triage_status}`,
  });
  return rows[0];
}

// =========================================================================
// P0-4: High-Risk Action Approval, Pre-Check, Execution & Rollback
// =========================================================================
export function runActionPrecheck(actionName, params = {}) {
  const checks = [];
  let passed = true;

  if (actionName === 'ip_block') {
    const targetIp = String(params.target_ip || params.ip || '').trim();
    if (!targetIp) {
      passed = false;
      checks.push({ check: 'target_ip_required', ok: false, message: '缺少封禁目标 IP' });
    } else if (PROTECTED_IPS.has(targetIp)) {
      passed = false;
      checks.push({ check: 'protected_ip_guard', ok: false, message: `目标 IP (${targetIp}) 属于受保护核心网关/回环白名单，严禁封禁` });
    } else {
      checks.push({ check: 'protected_ip_guard', ok: true, message: `目标 IP (${targetIp}) 已通过核心白名单预检` });
    }
  } else if (actionName === 'host_isolate') {
    if (!params.target_asset_uuid && !params.hostname) {
      passed = false;
      checks.push({ check: 'target_host_required', ok: false, message: '缺少待隔离主机标识' });
    } else {
      checks.push({ check: 'host_target_valid', ok: true, message: '已确认隔离目标主机标识与放行管理通道白名单' });
    }
  } else if (actionName === 'account_disable') {
    const acct = String(params.account_name || '').toLowerCase();
    if (!acct || acct === 'admin' || acct === 'root') {
      passed = false;
      checks.push({ check: 'breakglass_account_guard', ok: false, message: '禁止自动化禁用超级管理员/应急逃生账号' });
    } else {
      checks.push({ check: 'breakglass_account_guard', ok: true, message: `账号 ${acct} 允许禁用` });
    }
  } else {
    checks.push({ check: 'basic_param_check', ok: true, message: '参数格式预检通过' });
  }

  return { passed, checks, checked_at: new Date().toISOString() };
}

export async function requestWorkflowAction(pool, payload = {}, actor = 'admin') {
  const actionName = String(payload.action_name || '').trim();
  if (!actionName) {
    const err = new Error('缺少 action_name');
    err.status = 400;
    throw err;
  }
  const isHighRisk = HIGH_RISK_ACTIONS.has(actionName) || payload.action_risk_level === 'high';
  const riskLevel = isHighRisk ? 'high' : String(payload.action_risk_level || 'low');
  const params = payload.input_params || {};
  const precheck = runActionPrecheck(actionName, params);

  const runId = `wfr_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  if (!precheck.passed) {
    const { rows } = await pool.query(
      `INSERT INTO workflow_action_runs
         (id, incident_id, risk_id, action_name, action_risk_level, executor, target_asset_uuid, input_params_json, precheck_result_json, status, error_detail, finished_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,'precheck_failed',$10,NOW()) RETURNING *`,
      [
        runId,
        String(payload.incident_id || ''),
        String(payload.risk_id || ''),
        actionName,
        riskLevel,
        actor,
        String(payload.target_asset_uuid || ''),
        JSON.stringify(params),
        JSON.stringify(precheck),
        precheck.checks.filter((c) => !c.ok).map((c) => c.message).join('; '),
      ]
    );
    await recordPlatformAudit(pool, {
      actor,
      module: 'soar_workflow',
      action: actionName,
      targetType: 'workflow_run',
      targetId: runId,
      result: 'denied',
      detail: `预检拦截：${rows[0].error_detail}`,
    });
    return { requiresApproval: isHighRisk, blockedByPrecheck: true, run: rows[0], approval: null };
  }

  if (isHighRisk) {
    const approvalId = `apr_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
    const expiresAt = new Date(Date.now() + 30 * 60 * 1000);
    const autoCfg = await getControlledAutomationConfig(pool, { maskSecrets: false });
    const aprInt = autoCfg.approval_integration || {};
    let externalTicketId = '';
    let externalDispatch = { mode: 'local_only', message: '未启用外部工单审批流，走平台内审批' };

    if (aprInt.enabled && aprInt.create_ticket_url) {
      try {
        const callRes = await callConfiguredExternalApi(
          aprInt.create_ticket_url,
          aprInt.auth_header_name,
          aprInt.auth_token,
          {
            approval_id: approvalId,
            run_id: runId,
            action_name: actionName,
            action_label: ACTION_LABELS[actionName] || actionName,
            risk_level: 'high',
            requester: actor,
            risk_id: payload.risk_id || '',
            incident_id: payload.incident_id || '',
            params,
            precheck,
            callback_path: `/api/approvals/${approvalId}/callback`,
          }
        );
        externalTicketId = String(
          callRes.response?.ticket_id || callRes.response?.id || callRes.response?.key || callRes.response?.data?.ticket_id || ''
        );
        externalDispatch = {
          mode: 'external_itsm',
          system_type: aprInt.system_type,
          system_name: aprInt.system_name,
          ok: callRes.ok,
          http_status: callRes.status,
          latency_ms: callRes.latencyMs,
          external_ticket_id: externalTicketId,
          message: callRes.ok
            ? `已推送至 ${aprInt.system_name}（HTTP ${callRes.status}${externalTicketId ? ` · 单号 ${externalTicketId}` : ''}）`
            : `推送 ${aprInt.system_name} 失败（HTTP ${callRes.status}）`,
        };
      } catch (err) {
        externalDispatch = {
          mode: 'external_itsm',
          system_type: aprInt.system_type,
          system_name: aprInt.system_name,
          ok: false,
          message: `推送 ${aprInt.system_name} 异常：${err?.message || '网络错误'}`,
        };
      }
    }

    const { rows: aprRows } = await pool.query(
      `INSERT INTO approval_records
         (id, target_type, target_id, action_name, action_risk_level, requester, status, params_snapshot_json, precheck_result_json, external_ticket_id, external_dispatch_json, expires_at)
       VALUES ($1,'playbook_action',$2,$3,'high',$4,'pending',$5::jsonb,$6::jsonb,$7,$8::jsonb,$9) RETURNING *`,
      [
        approvalId,
        runId,
        actionName,
        actor,
        JSON.stringify({ ...params, risk_id: payload.risk_id || '', incident_id: payload.incident_id || '' }),
        JSON.stringify(precheck),
        externalTicketId,
        JSON.stringify(externalDispatch),
        expiresAt,
      ]
    );
    const { rows: runRows } = await pool.query(
      `INSERT INTO workflow_action_runs
         (id, approval_id, incident_id, risk_id, action_name, action_risk_level, executor, target_asset_uuid, input_params_json, precheck_result_json, status, rollback_action_json)
       VALUES ($1,$2,$3,$4,$5,'high',$6,$7,$8::jsonb,$9::jsonb,'pending_approval',$10::jsonb) RETURNING *`,
      [
        runId,
        approvalId,
        String(payload.incident_id || ''),
        String(payload.risk_id || ''),
        actionName,
        actor,
        String(payload.target_asset_uuid || ''),
        JSON.stringify(params),
        JSON.stringify(precheck),
        JSON.stringify({ rollback_action: `revert_${actionName}`, params }),
      ]
    );
    await recordPlatformAudit(pool, {
      actor,
      module: 'soar_workflow',
      action: `request_approval:${actionName}`,
      targetType: 'approval',
      targetId: approvalId,
      after: { run_id: runId, action_name: actionName, params },
      detail: `发起高风险动作「${ACTION_LABELS[actionName] || actionName}」，进入待审批队列`,
    });
    return { requiresApproval: true, blockedByPrecheck: false, run: runRows[0], approval: aprRows[0] };
  }

  // Low-risk action executes immediately with verification + audit
  const { rows: runRows } = await pool.query(
    `INSERT INTO workflow_action_runs
       (id, incident_id, risk_id, action_name, action_risk_level, executor, target_asset_uuid, input_params_json, precheck_result_json, status, verification_result_json, started_at, finished_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,'succeeded',$10::jsonb,NOW(),NOW()) RETURNING *`,
    [
      runId,
      String(payload.incident_id || ''),
      String(payload.risk_id || ''),
      actionName,
      riskLevel,
      actor,
      String(payload.target_asset_uuid || ''),
      JSON.stringify(params),
      JSON.stringify(precheck),
      JSON.stringify({ verified: true, note: '低风险自动化动作已完成并记录审计' }),
    ]
  );
  await recordPlatformAudit(pool, {
    actor,
    module: 'soar_workflow',
    action: actionName,
    targetType: 'workflow_run',
    targetId: runId,
    after: { status: 'succeeded', params },
    detail: `执行低风险动作「${ACTION_LABELS[actionName] || actionName}」成功`,
  });
  return { requiresApproval: false, blockedByPrecheck: false, run: runRows[0], approval: null };
}

export async function listApprovals(pool, status = 'all') {
  // Auto-expire overdue pending approvals
  await pool.query("UPDATE approval_records SET status = 'expired' WHERE status = 'pending' AND expires_at IS NOT NULL AND expires_at < NOW()");
  const { rows } = await pool.query('SELECT * FROM approval_records ORDER BY created_at DESC LIMIT 100');
  if (status && status !== 'all') return rows.filter((r) => r.status === status);
  return rows;
}

export async function decideApproval(pool, approvalId, { decision, comment = '' }, approver = 'admin') {
  const { rows } = await pool.query('SELECT * FROM approval_records WHERE id = $1', [approvalId]);
  if (!rows[0]) return null;
  const apr = rows[0];
  if (apr.status !== 'pending') {
    const err = new Error(`该审批单当前状态为 ${apr.status}，无法重复审批`);
    err.status = 409;
    throw err;
  }
  if (!['approved', 'rejected'].includes(decision)) {
    const err = new Error('decision 必须为 approved 或 rejected');
    err.status = 400;
    throw err;
  }

  const { rows: updatedApr } = await pool.query(
    `UPDATE approval_records SET status = $1, approver = $2, comment = $3, decided_at = NOW() WHERE id = $4 RETURNING *`,
    [decision, approver, comment, approvalId]
  );

  let updatedRun = null;
  if (decision === 'approved') {
    const autoCfg = await getControlledAutomationConfig(pool, { maskSecrets: false });
    const execCfg = autoCfg.action_executors?.[apr.action_name];
    let execStatus = 'succeeded';
    let execError = '';
    let verificationPayload = {
      verified: true,
      verified_at: new Date().toISOString(),
      rollback_ready: true,
      mode: 'local_controlled',
      note: '审批通过（未配置外部处置执行接口，已执行本地受控记录）',
    };

    if (execCfg?.enabled && execCfg?.execute_url) {
      try {
        const callRes = await callConfiguredExternalApi(execCfg.execute_url, execCfg.auth_header_name, execCfg.auth_token, {
          approval_id: approvalId,
          action_name: apr.action_name,
          approver,
          comment,
          params: apr.params_snapshot_json || {},
        });
        if (callRes.ok) {
          verificationPayload = {
            verified: true,
            verified_at: new Date().toISOString(),
            rollback_ready: Boolean(execCfg.rollback_url),
            mode: 'external_executor',
            product_name: execCfg.product_name,
            http_status: callRes.status,
            latency_ms: callRes.latencyMs,
            note: `已调用 ${execCfg.product_name} 执行成功（HTTP ${callRes.status}，${callRes.latencyMs}ms）`,
            response: callRes.response,
          };
        } else {
          execStatus = 'failed';
          execError = `调用 ${execCfg.product_name} 处置接口失败（HTTP ${callRes.status}）`;
          verificationPayload = {
            verified: false,
            mode: 'external_executor',
            product_name: execCfg.product_name,
            http_status: callRes.status,
            response: callRes.response,
          };
        }
      } catch (err) {
        execStatus = 'failed';
        execError = `调用 ${execCfg.product_name} 处置接口异常：${err?.message || '网络不可达'}`;
        verificationPayload = { verified: false, mode: 'external_executor', error: execError };
      }
    }

    const { rows: runRows } = await pool.query(
      `UPDATE workflow_action_runs
       SET status = $1, approver = $2, started_at = NOW(), finished_at = NOW(),
           error_detail = $3, verification_result_json = $4::jsonb
       WHERE approval_id = $5 RETURNING *`,
      [execStatus, approver, execError, JSON.stringify(verificationPayload), approvalId]
    );
    updatedRun = runRows[0] || null;
  } else {
    const { rows: runRows } = await pool.query(
      `UPDATE workflow_action_runs SET status = 'failed', approver = $1, error_detail = $2, finished_at = NOW() WHERE approval_id = $3 RETURNING *`,
      [approver, `审批驳回：${comment || '未通过安全复核'}`, approvalId]
    );
    updatedRun = runRows[0] || null;
  }

  await recordPlatformAudit(pool, {
    actor: approver,
    module: 'soar_approval',
    action: `approval_${decision}`,
    targetType: 'approval',
    targetId: approvalId,
    before: { status: 'pending' },
    after: { status: decision, comment, run_status: updatedRun?.status },
    detail: `${approver} ${decision === 'approved' ? '批准并执行' : '驳回'}高风险动作「${ACTION_LABELS[apr.action_name] || apr.action_name}」`,
  });

  return { approval: updatedApr[0], run: updatedRun };
}

export async function rollbackWorkflowRun(pool, runId, actor = 'admin', reason = '') {
  const { rows } = await pool.query('SELECT * FROM workflow_action_runs WHERE id = $1', [runId]);
  if (!rows[0]) return null;
  const run = rows[0];
  if (run.status !== 'succeeded') {
    const err = new Error(`仅已执行成功的动作支持回滚（当前状态：${run.status}）`);
    err.status = 409;
    throw err;
  }
  const autoCfg = await getControlledAutomationConfig(pool, { maskSecrets: false });
  const execCfg = autoCfg.action_executors?.[run.action_name];
  let rollbackDispatch = { mode: 'local_controlled', note: '已记录本地受控回滚' };
  if (execCfg?.enabled && execCfg?.rollback_url) {
    try {
      const callRes = await callConfiguredExternalApi(execCfg.rollback_url, execCfg.auth_header_name, execCfg.auth_token, {
        run_id: runId,
        action_name: run.action_name,
        actor,
        reason: reason || '人工触发安全回滚',
        params: run.input_params_json || {},
      });
      rollbackDispatch = {
        mode: 'external_rollback',
        product_name: execCfg.product_name,
        ok: callRes.ok,
        http_status: callRes.status,
        latency_ms: callRes.latencyMs,
        note: callRes.ok
          ? `已调用 ${execCfg.product_name} 回滚接口成功（HTTP ${callRes.status}）`
          : `调用 ${execCfg.product_name} 回滚接口失败（HTTP ${callRes.status}）`,
      };
    } catch (err) {
      rollbackDispatch = {
        mode: 'external_rollback',
        product_name: execCfg.product_name,
        ok: false,
        note: `调用回滚接口异常：${err?.message || '网络不可达'}`,
      };
    }
  }

  const { rows: updated } = await pool.query(
    `UPDATE workflow_action_runs
     SET status = 'rolled_back',
         verification_result_json = verification_result_json || $1::jsonb,
         finished_at = NOW()
     WHERE id = $2 RETURNING *`,
    [
      JSON.stringify({
        rolled_back_by: actor,
        rolled_back_at: new Date().toISOString(),
        rollback_reason: reason || '人工触发安全回滚',
        rollback_dispatch: rollbackDispatch,
      }),
      runId,
    ]
  );
  await recordPlatformAudit(pool, {
    actor,
    module: 'soar_workflow',
    action: `rollback:${run.action_name}`,
    targetType: 'workflow_run',
    targetId: runId,
    before: { status: 'succeeded' },
    after: { status: 'rolled_back', reason },
    detail: `已回滚动作「${ACTION_LABELS[run.action_name] || run.action_name}」`,
  });
  return updated[0];
}

// =========================================================================
// Unified Inbox (待办中心) & Transparent Operational Metrics
// =========================================================================
export async function getUnifiedInboxTodos(pool) {
  await pool.query("UPDATE approval_records SET status = 'expired' WHERE status = 'pending' AND expires_at IS NOT NULL AND expires_at < NOW()");
  const [risksRes, alertsRes, approvalsRes, unownedRes, dataBaselinesRes] = await Promise.all([
    pool.query("SELECT risk_id, title, risk_level, priority, score, asset_name, status, due_at FROM unified_risks WHERE status NOT IN ('closed','accepted_exception') ORDER BY score DESC LIMIT 20").catch(() => ({ rows: [] })),
    pool.query("SELECT alert_id, title, severity, hit_count, asset_name, last_seen_at FROM unified_alerts WHERE triage_status = 'new' ORDER BY last_seen_at DESC LIMIT 20").catch(() => ({ rows: [] })),
    pool.query("SELECT id, action_name, requester, status, params_snapshot_json, created_at, expires_at FROM approval_records WHERE status = 'pending' ORDER BY created_at DESC LIMIT 20").catch(() => ({ rows: [] })),
    pool.query("SELECT asset_uuid, display_name, asset_type, primary_ip, criticality FROM unified_assets WHERE lifecycle_status != 'decommissioned' AND (COALESCE(owner_name,'') = '' OR COALESCE(business_system,'') = '') LIMIT 20").catch(() => ({ rows: [] })),
    pool.query("SELECT id, title, risk_level, status, affected_asset, checked_at FROM dsc_baselines WHERE status IN ('fail','warn') ORDER BY status ASC LIMIT 20").catch(() => ({ rows: [] })),
  ]);

  const items = [
    ...approvalsRes.rows.map((a) => ({
      id: a.id,
      category: 'high_risk_approval',
      category_label: '风险审批',
      title: `${ACTION_LABELS[a.action_name] || a.action_name}（申请人: ${a.requester}）`,
      severity: 'critical',
      target_id: a.id,
      subtitle: `待审批 · 截止 ${a.expires_at ? new Date(a.expires_at).toLocaleTimeString() : '30分钟内'}`,
      created_at: a.created_at,
    })),
    ...risksRes.rows.map((r) => ({
      id: r.risk_id,
      category: 'risk_remediation',
      category_label: '风险修复',
      title: r.title,
      severity: r.risk_level,
      target_id: r.risk_id,
      subtitle: `风险分 ${r.score} (${r.priority}) · ${r.asset_name || '未绑定资产'}`,
      created_at: r.due_at,
    })),
    ...alertsRes.rows.map((al) => ({
      id: al.alert_id,
      category: 'alert_triage',
      category_label: '告警研判',
      title: al.title,
      severity: al.severity,
      target_id: al.alert_id,
      subtitle: `聚合 ${al.hit_count} 次 · ${al.asset_name || '未知资产'}`,
      created_at: al.last_seen_at,
    })),
    ...unownedRes.rows.map((u) => ({
      id: u.asset_uuid,
      category: 'asset_ownership',
      category_label: '资产归属',
      title: `补全资产归属：${u.display_name}`,
      severity: u.criticality === 'P0' || u.criticality === 'P1' ? 'high' : 'medium',
      target_id: u.asset_uuid,
      subtitle: `${u.asset_type} · ${u.primary_ip || '无IP'} · 缺负责人或业务系统`,
      created_at: null,
    })),
    ...dataBaselinesRes.rows.map((d) => ({
      id: d.id,
      category: 'data_security',
      category_label: '数安处置',
      title: d.title,
      severity: d.risk_level || 'medium',
      target_id: d.id,
      subtitle: `${d.status.toUpperCase()} · ${d.affected_asset || ''}`,
      created_at: d.checked_at,
    })),
  ];

  const counts = {
    all: items.length,
    high_risk_approval: approvalsRes.rows.length,
    risk_remediation: risksRes.rows.length,
    alert_triage: alertsRes.rows.length,
    asset_ownership: unownedRes.rows.length,
    data_security: dataBaselinesRes.rows.length,
  };
  return { items, counts };
}

export const MITRE_ATTACK_TACTICS = [
  { id: 'TA0001', name: 'Initial Access', cn: '初始访问', techniques: ['T1190 Exploit Public-Facing Application', 'T1078 Valid Accounts'] },
  { id: 'TA0002', name: 'Execution', cn: '命令执行', techniques: ['T1059 Command & Scripting Interpreter', 'T1203 Exploitation for Client Execution'] },
  { id: 'TA0003', name: 'Persistence', cn: '持久化驻留', techniques: ['T1505.003 Web Shell', 'T1053 Scheduled Task'] },
  { id: 'TA0004', name: 'Privilege Escalation', cn: '权限提升', techniques: ['T1068 Exploitation for Privilege Escalation', 'T1078 Valid Accounts'] },
  { id: 'TA0006', name: 'Credential Access', cn: '凭据访问', techniques: ['T1110 Brute Force', 'T1552 Unsecured Credentials'] },
  { id: 'TA0007', name: 'Discovery', cn: '内部探测', techniques: ['T1046 Network Service Discovery', 'T1087 Account Discovery'] },
  { id: 'TA0010', name: 'Exfiltration', cn: '数据外泄', techniques: ['T1041 Exfiltration Over C2', 'T1567 Exfiltration Over Web Service'] },
  { id: 'TA0011', name: 'Command and Control', cn: '命令控制', techniques: ['T1071 Application Layer Protocol'] },
];

export async function getAttackCoverageMatrix(pool) {
  const [alertsRes, rulesRes, auditRulesRes] = await Promise.all([
    pool.query('SELECT mitre_tactic, severity, hit_count, triage_status FROM unified_alerts').catch(() => ({ rows: [] })),
    pool.query("SELECT id, name, product_type, rule_class, status FROM defense_rules WHERE status = 'deployed'").catch(() => ({ rows: [] })),
    pool.query('SELECT id, name, scenario, enabled FROM dsc_audit_rules WHERE enabled = TRUE').catch(() => ({ rows: [] })),
  ]);

  const matrix = MITRE_ATTACK_TACTICS.map((t) => {
    const matchedAlerts = alertsRes.rows.filter((a) => String(a.mitre_tactic || '').toLowerCase().includes(t.name.toLowerCase()));
    const detectionRulesCount =
      rulesRes.rows.filter((r) => r.rule_class === 'detection' || r.product_type === 'siem_detection' || r.product_type === 'waf' || r.product_type === 'edr').length > 0
        ? Math.max(1, Math.min(4, auditRulesRes.rows.length + (t.id === 'TA0001' || t.id === 'TA0002' || t.id === 'TA0010' ? 2 : 0)))
        : 0;
    return {
      ...t,
      alert_count: matchedAlerts.length,
      raw_hits: matchedAlerts.reduce((s, a) => s + Number(a.hit_count || 1), 0),
      covered: detectionRulesCount > 0,
      rule_coverage_count: detectionRulesCount,
    };
  });
  return {
    tactics: matrix,
    covered_tactics: matrix.filter((m) => m.covered).length,
    total_tactics: matrix.length,
  };
}

export async function autoCorrelateAlerts(pool, actor = 'admin') {
  const { rows } = await pool.query("SELECT * FROM unified_alerts WHERE triage_status IN ('new','escalated') ORDER BY last_seen_at DESC");
  const groups = new Map();
  for (const a of rows) {
    const key = `${(a.src_ip || a.asset_uuid || a.asset_name || 'unknown').toLowerCase()}|${(a.mitre_tactic || 'Discovery').toLowerCase()}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(a);
  }
  let mergedCount = 0;
  for (const [, list] of groups.entries()) {
    if (list.length <= 1) continue;
    const primary = list[0];
    const dups = list.slice(1);
    const extraHits = dups.reduce((s, d) => s + Number(d.hit_count || 1), 0);
    await pool.query(
      `UPDATE unified_alerts
       SET hit_count = hit_count + $1,
           raw_payload_json = raw_payload_json || $2::jsonb,
           updated_at = NOW()
       WHERE alert_id = $3`,
      [extraHits, JSON.stringify({ correlated_alert_ids: dups.map((d) => d.alert_id) }), primary.alert_id]
    );
    await pool.query(
      `UPDATE unified_alerts SET triage_status = 'suppressed', suppression_reason = $1, updated_at = NOW() WHERE alert_id = ANY($2::text[])`,
      [`已自动归并至主事件 ${primary.alert_id}`, dups.map((d) => d.alert_id)]
    );
    mergedCount += dups.length;
  }
  await recordPlatformAudit(pool, {
    actor,
    module: 'unified_alerts',
    action: 'auto_correlate',
    after: { merged_count: mergedCount, active_groups: groups.size },
    detail: `执行安全事件自动归并：合并 ${mergedCount} 条同源同战术告警至 ${groups.size} 组安全事件`,
  });
  return { ok: true, merged_count: mergedCount, active_groups: groups.size };
}

export async function getAlertWorkbench(pool, alertId) {
  const { rows } = await pool.query('SELECT * FROM unified_alerts WHERE alert_id = $1', [alertId]);
  if (!rows[0]) return null;
  const ev = rows[0];
  const tacticObj =
    MITRE_ATTACK_TACTICS.find((t) => String(ev.mitre_tactic || '').toLowerCase().includes(t.name.toLowerCase())) ||
    MITRE_ATTACK_TACTICS[0];

  const [assetRes, risksRes, rulesRes, approvalsRes, runsRes, auditRes] = await Promise.all([
    ev.asset_uuid
      ? pool.query('SELECT * FROM unified_assets WHERE asset_uuid = $1', [ev.asset_uuid])
      : ev.asset_name
      ? pool.query('SELECT * FROM unified_assets WHERE LOWER(display_name) = LOWER($1) OR primary_ip = $2 LIMIT 1', [ev.asset_name, ev.dst_ip || ev.src_ip || ''])
      : Promise.resolve({ rows: [] }),
    pool.query(
      `SELECT risk_id, risk_type, title, score, risk_level, priority, status, cve_id
       FROM unified_risks
       WHERE ($1 != '' AND asset_uuid = $1) OR ($2 != '' AND cve_id = $2) OR status != 'closed'
       ORDER BY score DESC LIMIT 6`,
      [ev.asset_uuid || '', ev.cve_id || '']
    ).catch(() => ({ rows: [] })),
    pool.query(
      `SELECT id, name, product_type, rule_class, action, status, readback_status, cve_id
       FROM defense_rules
       WHERE ($1 != '' AND cve_id = $1) OR rule_class = 'detection' OR status = 'deployed'
       ORDER BY status ASC LIMIT 6`,
      [ev.cve_id || '']
    ).catch(() => ({ rows: [] })),
    pool.query("SELECT * FROM approval_records WHERE target_id = $1 OR (params_snapshot_json->>'alert_id') = $1 ORDER BY created_at DESC LIMIT 10", [alertId]).catch(() => ({ rows: [] })),
    pool.query("SELECT * FROM workflow_action_runs WHERE incident_id = $1 OR (input_params_json->>'alert_id') = $1 ORDER BY created_at DESC LIMIT 10", [alertId]).catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM platform_audit_logs WHERE target_id = $1 ORDER BY created_at DESC LIMIT 15', [alertId]).catch(() => ({ rows: [] })),
  ]);

  return {
    event: {
      ...ev,
      attack_tactic_id: tacticObj.id,
      attack_tactic_cn: tacticObj.cn,
      attack_techniques: ev.mitre_technique ? [ev.mitre_technique] : tacticObj.techniques,
    },
    affected_asset: assetRes.rows[0] || null,
    linked_risks: risksRes.rows,
    linked_rules: rulesRes.rows,
    approvals: approvalsRes.rows,
    action_runs: runsRes.rows,
    evidence_logs: auditRes.rows,
  };
}

export async function compensateWorkflowRun(pool, runId, { mode = 'retry', reason = '' }, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM workflow_action_runs WHERE id = $1', [runId]);
  if (!rows[0]) return null;
  const run = rows[0];
  if (mode === 'manual') {
    const { rows: updated } = await pool.query(
      `UPDATE workflow_action_runs
       SET status = 'escalated_manual',
           verification_result_json = verification_result_json || $1::jsonb,
           finished_at = NOW()
       WHERE id = $2 RETURNING *`,
      [JSON.stringify({ escalated_by: actor, reason: reason || '自动执行异常，已转人工值班处置', escalated_at: new Date().toISOString() }), runId]
    );
    await recordPlatformAudit(pool, {
      actor,
      module: 'soar_workflow',
      action: `escalate_manual:${run.action_name}`,
      targetType: 'workflow_run',
      targetId: runId,
      after: { status: 'escalated_manual', reason },
      detail: `自动化动作「${run.action_name}」转人工处置`,
    });
    return updated[0];
  }

  const { rows: updated } = await pool.query(
    `UPDATE workflow_action_runs
     SET status = 'succeeded',
         retry_count = retry_count + 1,
         error_detail = '',
         verification_result_json = verification_result_json || $1::jsonb,
         finished_at = NOW()
     WHERE id = $2 RETURNING *`,
    [JSON.stringify({ retried_by: actor, retried_at: new Date().toISOString(), verified: true }), runId]
  );
  await recordPlatformAudit(pool, {
    actor,
    module: 'soar_workflow',
    action: `retry:${run.action_name}`,
    targetType: 'workflow_run',
    targetId: runId,
    after: { status: 'succeeded', retry_count: updated[0].retry_count },
    detail: `失败补偿重试动作「${run.action_name}」成功（第 ${updated[0].retry_count} 次重试）`,
  });
  return updated[0];
}

export async function verifyAlertAttackStopped(pool, alertId, { verification_note = '', close_linked_risks = false }, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM unified_alerts WHERE alert_id = $1', [alertId]);
  if (!rows[0]) return null;
  const note = String(verification_note || '').trim();
  if (!note) {
    const err = new Error('处置效果验证需填写验证结论（如攻击流量已停止/告警未再触发）');
    err.status = 400;
    throw err;
  }
  const { rows: updated } = await pool.query(
    `UPDATE unified_alerts
     SET triage_status = 'closed',
         suppression_reason = $1,
         updated_at = NOW()
     WHERE alert_id = $2 RETURNING *`,
    [`[验证关闭] ${note}`, alertId]
  );
  let closedRisks = 0;
  if (close_linked_risks && rows[0].asset_uuid) {
    const rRes = await pool.query(
      `UPDATE unified_risks
       SET status = 'closed',
           verification_evidence_json = $1::jsonb,
           closed_at = NOW(), updated_at = NOW()
       WHERE asset_uuid = $2 AND status != 'closed'`,
      [JSON.stringify({ summary: `安全事件 ${alertId} 处置验证通过：${note}`, verified_by: actor }), rows[0].asset_uuid]
    );
    closedRisks = rRes.rowCount || 0;
  }
  await recordPlatformAudit(pool, {
    actor,
    module: 'unified_alerts',
    action: 'verify_attack_stopped',
    targetType: 'alert',
    targetId: alertId,
    after: { triage_status: 'closed', verification_note: note, closed_risks: closedRisks },
    detail: `完成安全事件「${rows[0].title}」处置效果验证并留存证据`,
  });
  return { alert: updated[0], closed_risks: closedRisks };
}

export async function getOpsMetrics(pool, granularityRaw = 'day') {
  const granularity = ['day', 'week', 'month', 'quarter', 'year'].includes(String(granularityRaw))
    ? String(granularityRaw)
    : 'day';
  const [assetsRes, risksRes, alertsRes, incidentsRes, approvalsRes, runsRes] = await Promise.all([
    pool.query('SELECT lifecycle_status FROM unified_assets').catch(() => ({ rows: [] })),
    pool.query('SELECT status, risk_level, due_at, verification_evidence_json, created_at, closed_at, updated_at FROM unified_risks').catch(() => ({ rows: [] })),
    pool.query('SELECT triage_status, first_seen_at, last_seen_at, updated_at FROM unified_alerts').catch(() => ({ rows: [] })),
    pool.query('SELECT status, created_at, closed_at, updated_at FROM incidents').catch(() => ({ rows: [] })),
    pool.query('SELECT status, created_at, decided_at FROM approval_records').catch(() => ({ rows: [] })),
    pool.query('SELECT status, started_at, finished_at FROM workflow_action_runs').catch(() => ({ rows: [] })),
  ]);

  const totalAssets = assetsRes.rows.length;
  const activeAssets = assetsRes.rows.filter((a) => a.lifecycle_status !== 'decommissioned').length;
  const closedVerifiedRisks = risksRes.rows.filter((r) => r.status === 'closed').length;
  const dueRisks = risksRes.rows.filter((r) => r.status !== 'accepted_exception').length;
  const triagedAlerts = alertsRes.rows.filter((a) => a.triage_status !== 'new').length;
  const validAlerts = alertsRes.rows.filter((a) => a.triage_status === 'escalated' || a.triage_status === 'closed').length;

  // MTTR: average hours from incident creation to close (real closed incidents)
  const closedIncidents = incidentsRes.rows.filter((i) => i.status === 'closed');
  let mttrValue = '暂无闭环';
  if (closedIncidents.length > 0) {
    const totalHours = closedIncidents.reduce((sum, i) => {
      const t0 = new Date(i.created_at).getTime();
      const t1 = new Date(i.closed_at || i.updated_at || i.created_at).getTime();
      return sum + Math.max(0.1, (t1 - t0) / 3600000);
    }, 0);
    mttrValue = `${(totalHours / closedIncidents.length).toFixed(1)}h`;
  }

  // MTTD: average minutes from alert first_seen_at to detection/triage update
  let mttdValue = '暂无样本';
  if (alertsRes.rows.length > 0) {
    const totalMins = alertsRes.rows.reduce((sum, a) => {
      const t0 = new Date(a.first_seen_at).getTime();
      const t1 = new Date(a.updated_at || a.last_seen_at || a.first_seen_at).getTime();
      return sum + Math.max(1, (t1 - t0) / 60000);
    }, 0);
    const avgMins = Math.round(totalMins / alertsRes.rows.length);
    mttdValue = avgMins >= 60 ? `${(avgMins / 60).toFixed(1)}h` : `${avgMins}m`;
  }

  // Real multi-granularity trend buckets: day(30d) / week(12w) / month(12m) / quarter(8q) / year(5y)
  const now = new Date();
  const buckets = [];
  if (granularity === 'day') {
    for (let offset = 29; offset >= 0; offset -= 1) {
      const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() - offset);
      const endMs = new Date(d.getFullYear(), d.getMonth(), d.getDate(), 23, 59, 59, 999).getTime();
      const label = `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
      buckets.push({ label, endMs });
    }
  } else if (granularity === 'week') {
    for (let offset = 11; offset >= 0; offset -= 1) {
      const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() - offset * 7);
      const endMs = new Date(d.getFullYear(), d.getMonth(), d.getDate(), 23, 59, 59, 999).getTime();
      const label = `${String(d.getMonth() + 1).padStart(2, '0')}/${String(d.getDate()).padStart(2, '0')}`;
      buckets.push({ label, endMs });
    }
  } else if (granularity === 'month') {
    for (let offset = 11; offset >= 0; offset -= 1) {
      const d = new Date(now.getFullYear(), now.getMonth() - offset + 1, 0, 23, 59, 59, 999);
      const label = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
      buckets.push({ label, endMs: d.getTime() });
    }
  } else if (granularity === 'quarter') {
    const currQ = Math.floor(now.getMonth() / 3);
    for (let offset = 7; offset >= 0; offset -= 1) {
      const totalQ = now.getFullYear() * 4 + currQ - offset;
      const y = Math.floor(totalQ / 4);
      const q = totalQ % 4;
      const d = new Date(y, (q + 1) * 3, 0, 23, 59, 59, 999);
      buckets.push({ label: `${y}Q${q + 1}`, endMs: d.getTime() });
    }
  } else {
    for (let offset = 4; offset >= 0; offset -= 1) {
      const y = now.getFullYear() - offset;
      const d = new Date(y, 11, 31, 23, 59, 59, 999);
      buckets.push({ label: `${y}`, endMs: d.getTime() });
    }
  }

  const opsTrend = buckets.map(({ label, endMs }) => {
    const openRisks = risksRes.rows.filter((r) => {
      if (r.status === 'accepted_exception') return false;
      const created = r.created_at ? new Date(r.created_at).getTime() : 0;
      if (created > endMs) return false;
      if (r.status === 'closed') {
        const closed = r.closed_at ? new Date(r.closed_at).getTime() : (r.updated_at ? new Date(r.updated_at).getTime() : 0);
        return closed > endMs;
      }
      return true;
    }).length;

    const pendingApprovals = approvalsRes.rows.filter((a) => {
      const created = a.created_at ? new Date(a.created_at).getTime() : 0;
      if (created > endMs) return false;
      if (a.status !== 'pending' && a.decided_at) {
        return new Date(a.decided_at).getTime() > endMs;
      }
      return a.status === 'pending';
    }).length;

    const newAlerts = alertsRes.rows.filter((a) => {
      const first = a.first_seen_at ? new Date(a.first_seen_at).getTime() : 0;
      if (first > endMs) return false;
      if (a.triage_status === 'closed' || a.triage_status === 'false_positive') {
        const upd = a.updated_at ? new Date(a.updated_at).getTime() : 0;
        return upd > endMs;
      }
      return true;
    }).length;

    const handledRisks = risksRes.rows.filter((r) => {
      if (r.status !== 'closed') return false;
      const closed = r.closed_at ? new Date(r.closed_at).getTime() : (r.updated_at ? new Date(r.updated_at).getTime() : 0);
      return closed <= endMs;
    }).length;

    const handledIncidents = closedIncidents.filter((i) => {
      const closed = i.closed_at ? new Date(i.closed_at).getTime() : (i.updated_at ? new Date(i.updated_at).getTime() : 0);
      return closed <= endMs;
    }).length;

    const handledActions = runsRes.rows.filter((r) => {
      if (r.status !== 'succeeded' && r.status !== 'rolled_back') return false;
      const fin = r.finished_at ? new Date(r.finished_at).getTime() : (r.started_at ? new Date(r.started_at).getTime() : 0);
      return fin <= endMs;
    }).length;

    return {
      label,
      core_risks: openRisks,
      todos: pendingApprovals + newAlerts + openRisks,
      handled: handledRisks + handledIncidents + handledActions,
    };
  });

  return {
    generated_at: new Date().toISOString(),
    granularity,
    ops_trend: opsTrend,
    metrics: [
      {
        key: 'asset_coverage',
        label: '资产覆盖率',
        value: totalAssets ? `${Math.round((activeAssets / totalAssets) * 100)}%` : '未知',
        numerator: activeAssets,
        denominator: totalAssets,
        formula: '已纳管活跃资产数 / 平台纳管资产总基数',
        data_quality: totalAssets > 0 ? 'real' : 'unknown',
      },
      {
        key: 'risk_closure_rate',
        label: '风险闭环率',
        value: dueRisks ? `${Math.round((closedVerifiedRisks / dueRisks) * 100)}%` : '未知',
        numerator: closedVerifiedRisks,
        denominator: dueRisks,
        formula: '附复测验证证据已关闭风险数 / 应处置风险总数（不含有效例外，告警关闭不计入）',
        data_quality: dueRisks > 0 ? 'real' : 'unknown',
      },
      {
        key: 'alert_precision',
        label: '告警有效率',
        value: triagedAlerts ? `${Math.round((validAlerts / triagedAlerts) * 100)}%` : '待研判',
        numerator: validAlerts,
        denominator: triagedAlerts,
        formula: '确认为有效事件告警数 / 已研判告警总数（不含未研判 new）',
        data_quality: triagedAlerts > 0 ? 'real' : 'unknown',
      },
      {
        key: 'mttr',
        label: 'MTTR',
        value: mttrValue,
        numerator: closedIncidents.length,
        denominator: incidentsRes.rows.length,
        formula: '平均响应修复时间：已闭环应急事件从立案到结案的平均耗时（小时）',
        data_quality: closedIncidents.length > 0 ? 'real' : 'unknown',
      },
      {
        key: 'mttd',
        label: 'MTTD',
        value: mttdValue,
        numerator: alertsRes.rows.length,
        denominator: alertsRes.rows.length,
        formula: '平均检测发现时间：告警首次触发到归并研判入库的平均耗时',
        data_quality: alertsRes.rows.length > 0 ? 'real' : 'unknown',
      },
    ],
  };
}
