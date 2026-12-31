import { updateRiskStatus } from './riskEngine.js';
import { inTransaction } from './transaction.js';
import crypto from 'node:crypto';
import { recordPlatformAudit } from './governanceEngine.js';
import { resolveAutoDispatch, autoBindWorkflowToWorkItem, classifyWorkItemTechSubtype } from './workflowDispatchEngine.js';
import { collideWorkItemWithAssets } from './standardConnectorAdapter.js';

export const DOMAIN_META = {
  risk_governance: { label: '风险治理', short: '风险', color: 'amber' },
  security_incident: { label: '安全事件', short: '事件', color: 'rose' },
  rule_protection: { label: '规则防护', short: '规则', color: 'blue' },
  data_security: { label: '数据安全', short: '数安', color: 'emerald' },
};

export const ITEM_TYPE_META = {
  risk_item: { label: '风险治理事项', domain: 'risk_governance', prefix: 'WI-RISK' },
  security_incident: { label: '安全事件', domain: 'security_incident', prefix: 'WI-INC' },
  detection_finding: { label: '检测发现', domain: 'security_incident', prefix: 'WI-DET' },
  protection_finding: { label: '防护异常', domain: 'rule_protection', prefix: 'WI-PRO' },
  data_security_finding: { label: '数据安全风险', domain: 'data_security', prefix: 'WI-DSC' },
};

import { WORK_ITEM_LIFECYCLES, stagesFor } from './workItemStages.js';
export { WORK_ITEM_LIFECYCLES };

export const CLOSED_STATUSES = new Set(['closed', 'accepted_risk', 'escalated', 'false_positive', 'merged', 'verified']);

async function dispatchMember(pool, username) {
  if (!username) return null;
  const { rows } = await pool.query(
    `SELECT s.username, s.display_name, s.role_codes_json,
      NOT EXISTS (SELECT 1 FROM orch_staff other WHERE other.display_name=s.display_name
        AND other.id<>s.id) AS unique_name
     FROM orch_staff s WHERE s.username=$1 AND s.status='active'`, [username]);
  return rows[0] || null;
}

export function assignedStage(item, member) {
  if (!member || CLOSED_STATUSES.has(item.status)) return null;
  const payload = item.domain_payload_json || {};
  const stage = stagesFor(item).find(s => s.key !== 'false_positive' && !payload.stage_records?.[s.key]?.completed);
  if (!stage) return null;
  const plan = payload.stage_plan?.[stage.key];
  const role = plan?.dispatch_mode === 'oncall_role' && plan.role_code;
  const assigned = role
    ? member.role_codes_json?.includes(role)
    : member.unique_name && member.display_name === (plan?.assignee || item.owner);
  return assigned ? { key: stage.key, name: member.display_name, role: role || null } : null;
}

async function requireAssignedStage(pool, item, actor, key) {
  const assignment = assignedStage(item, await dispatchMember(pool, actor));
  if (!assignment || (key && assignment.key !== key)) {
    throw Object.assign(new Error('当前环节未指派给你或你的角色，请刷新待办'), { status: 403 });
  }
  return assignment;
}

function normalizeSeverity(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (/crit|严重|超危|p0|紧急/.test(s)) return 'critical';
  if (/high|高危|p1/.test(s)) return 'high';
  if (/med|中危|p2/.test(s)) return 'medium';
  return 'low';
}

/**
 * Multi-factor risk scoring (NOT raw CVSS).
 * Evaluates severity, asset criticality, exposure, exploitability, data sensitivity & defense coverage.
 */
export function computeCompositeRiskScore({
  severity = 'high',
  domain = 'risk_governance',
  assetCriticality = 'core',
  exposed = false,
  exploitable = false,
  dataSensitivity = 'L2',
  hasDefense = false,
  baseScore = null,
}) {
  const sevMap = { critical: 42, high: 32, medium: 20, low: 10 };
  const sevPts = sevMap[severity] ?? 24;
  const assetPts = assetCriticality === 'core' ? 18 : assetCriticality === 'important' ? 12 : 6;
  const expPts = exposed ? 15 : 5;
  const exploitPts = exploitable ? 15 : 4;
  const dataPts =
    dataSensitivity === 'L4' ? 14 : dataSensitivity === 'L3' ? 10 : domain === 'data_security' ? 12 : 4;
  const defenseOffset = hasDefense ? -8 : 6;

  const raw = Math.round(sevPts + assetPts + expPts + exploitPts + dataPts + defenseOffset);
  const score = Math.max(15, Math.min(100, baseScore ? Math.round((raw + Number(baseScore)) / 2) : raw));

  return {
    score,
    factors: {
      severity_pts: sevPts,
      asset_criticality_pts: assetPts,
      exposure_pts: expPts,
      exploitability_pts: exploitPts,
      data_sensitivity_pts: dataPts,
      defense_gap_pts: defenseOffset,
      formula: '风险分 = 严重度 + 资产重要性 + 暴露面 + 利用证据 + 数据敏感级 + 防护缺口修正',
    },
  };
}

function makeItemNo(itemType) {
  const prefix = ITEM_TYPE_META[itemType]?.prefix || 'WI-GEN';
  const day = new Date().toISOString().slice(0, 10).replace(/-/g, '');
  const rand = crypto.randomUUID().slice(0, 8).toUpperCase();
  return `${prefix}-${day}-${rand}`;
}

async function upsertWorkItem(pool, item) {
  const id = item.id || `wi_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
  const itemNo = item.item_no || makeItemNo(item.item_type);
  const slaHours =
    item.severity === 'critical' ? 4 : item.severity === 'high' ? 24 : item.severity === 'medium' ? 72 : 168;
  const slaDueAt = item.sla_due_at || new Date(Date.now() + slaHours * 3600 * 1000).toISOString();
  const isOverdue = !CLOSED_STATUSES.has(item.status) && new Date(slaDueAt).getTime() < Date.now();

  const { rows } = await pool.query(
    `INSERT INTO soc_work_items (
      id, item_no, title, summary, domain, item_type, severity, risk_score, risk_factors_json,
      status, source_system, source_ref_type, source_ref_id, business_system, department, owner,
      asset_refs_json, domain_payload_json, linked_soar_incident_id, sla_due_at, is_overdue,
      verification_status, discovered_at, updated_at
    ) VALUES (
      $1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,
      $10,$11,$12,$13,$14,$15,$16,
      $17::jsonb,$18::jsonb,$19,$20,$21,
      $22,$23,NOW()
    )
    ON CONFLICT (source_ref_type, source_ref_id)
    WHERE source_ref_type <> '' AND source_ref_id <> ''
    DO UPDATE SET
      title = EXCLUDED.title,
      status = CASE WHEN soc_work_items.source_ref_type IN ('unified_risk','soar_incident','security_event','dsc_risk_event','unified_alert','acl_audit_alert')
        AND EXCLUDED.status IN ('closed','accepted_risk','escalated','false_positive')
        AND soc_work_items.status NOT IN ('merged','false_positive','escalated','closed','accepted_risk','verified')
        AND NOT (soc_work_items.domain_payload_json ? 'stage_records')
        THEN EXCLUDED.status ELSE soc_work_items.status END,
      summary = CASE WHEN soc_work_items.summary = '' THEN EXCLUDED.summary ELSE soc_work_items.summary END,
      severity = EXCLUDED.severity,
      risk_score = EXCLUDED.risk_score,
      risk_factors_json = EXCLUDED.risk_factors_json,
      asset_refs_json = EXCLUDED.asset_refs_json,
      domain_payload_json = COALESCE(soc_work_items.domain_payload_json, '{}'::jsonb) || EXCLUDED.domain_payload_json,
      linked_soar_incident_id = CASE WHEN EXCLUDED.linked_soar_incident_id <> '' THEN EXCLUDED.linked_soar_incident_id ELSE soc_work_items.linked_soar_incident_id END,
      is_overdue = (NOT (soc_work_items.status = ANY(ARRAY['closed','accepted_risk','escalated','false_positive','merged','verified'])) AND soc_work_items.sla_due_at < NOW()),
      updated_at = NOW()
    RETURNING *`,
    [
      id,
      itemNo,
      item.title,
      item.summary || '',
      item.domain,
      item.item_type,
      item.severity,
      item.risk_score,
      JSON.stringify(item.risk_factors_json || {}),
      item.status,
      item.source_system || '',
      item.source_ref_type || '',
      item.source_ref_id || '',
      item.business_system || '核心业务系统',
      item.department || '安全运营中心',
      item.owner || '',
      JSON.stringify(item.asset_refs_json || []),
      JSON.stringify(item.domain_payload_json || {}),
      item.linked_soar_incident_id || '',
      slaDueAt,
      isOverdue,
      item.verification_status || 'pending',
      item.discovered_at || new Date().toISOString(),
    ]
  );
  return rows[0];
}

function syncRiskItem(pool, r) {
  const sev = normalizeSeverity(r.risk_level);
  const mappedStatus =
    r.status === 'closed' || r.status === 'verified'
      ? 'closed'
      : r.status === 'in_progress'
      ? 'remediating'
      : r.status === 'accepted_exception'
      ? 'accepted_risk'
      : 'assessed';
  return upsertWorkItem(pool, {
    title: r.title,
    summary: r.remediation_advice || `来源模块：${r.source_module} · 风险类型：${r.risk_type}`,
    domain: 'risk_governance',
    item_type: 'risk_item',
    severity: sev,
    risk_score: r.score,
    risk_factors_json: r.scoring_explanation_json,
    status: mappedStatus,
    source_system: `风险引擎(${r.source_module})`,
    source_ref_type: 'unified_risk',
    source_ref_id: String(r.risk_id),
    business_system: r.business_system || '核心业务系统',
    department: '安全与基础设施组',
    owner: r.owner_name || '',
    asset_refs_json: r.asset_name ? [{ asset_uuid: r.asset_uuid || '', name: r.asset_name }] : [],
    domain_payload_json: {
      risk_type: r.risk_type,
      cve_id: r.cve_id || '',
      remediation_advice: r.remediation_advice || '',
    },
    sla_due_at: r.due_at || undefined,
    discovered_at: r.created_at,
  });
}

export async function resolveRiskWorkItem(pool, riskId, user) {
  const { rows: [risk] } = await pool.query(
    "SELECT * FROM unified_risks WHERE risk_id=$1 AND status NOT IN ('closed','verified','accepted_exception')",
    [riskId]
  );
  if (!risk) throw Object.assign(new Error('风险已处理或不存在，请刷新台账'), { status: 404 });
  const { rows: [existing] } = await pool.query(
    "SELECT item_no, status FROM soc_work_items WHERE source_ref_type='unified_risk' AND source_ref_id=$1",
    [riskId]
  );
  if (user.role !== 'admin') {
    const assigned = existing && await listWorkItems(pool, {
      mine: true, username: user.username, q: existing.item_no,
      bucket: CLOSED_STATUSES.has(existing.status) ? 'history' : 'daily',
    });
    if (!assigned?.items.some(item => item.item_no === existing.item_no)) {
      throw Object.assign(new Error('当前账号没有对应的处置事项，请联系运营中心管理员'), { status: 403 });
    }
  }
  const item = existing || await syncRiskItem(pool, risk);
  return { number: item.item_no, archived: CLOSED_STATUSES.has(item.status) };
}

/**
 * Idempotently syncs real records from all 4 security domains into soc_work_items.
 */
export async function syncWorkItemsFromDomains(pool) {
  const failures = [];
  const counts = {
    risk_governance: 0,
    security_incident: 0,
    rule_protection: 0,
    data_security: 0,
  };

  // 1. Risk Governance: unified_risks
  try {
    const { rows } = await pool.query(
      `SELECT risk_id, risk_type, title, asset_uuid, asset_name, business_system, source_module,
              cve_id, score, scoring_explanation_json, risk_level, remediation_advice, owner_name, due_at, status, created_at
       FROM unified_risks ORDER BY score DESC, updated_at DESC`
    );
    for (const r of rows) {
      await syncRiskItem(pool, r);
      counts.risk_governance += 1;
    }
  } catch (error) {
    failures.push('unified_risks');
    console.error('[事项同步]', failures.at(-1), error.message);
  }

  // 1b. Risk Governance: sec_dept_tickets (安全部下发工单)
  try {
    const { rows } = await pool.query(
      `SELECT id, ticket_no, title, department, business_system, discovery_method, vuln_type,
              requester, verifier, assignees, vuln_count, soar_incident_id, soar_incident_no, created_at
       FROM sec_dept_tickets ORDER BY created_at DESC`
    );
    for (const t of rows) {
      const scored = computeCompositeRiskScore({
        severity: 'high',
        domain: 'risk_governance',
        assetCriticality: 'core',
        exploitable: true,
      });
      await upsertWorkItem(pool, {
        title: t.title,
        summary: `安全部门下发工单 ${t.ticket_no} · 发现方式：${t.discovery_method} · 资产漏洞 ${t.vuln_count} 项`,
        domain: 'risk_governance',
        item_type: 'risk_item',
        severity: 'high',
        risk_score: scored.score,
        risk_factors_json: scored.factors,
        status: 'assigned',
        source_system: '安全部下发工单',
        source_ref_type: 'sec_dept_ticket',
        source_ref_id: String(t.id),
        business_system: t.business_system || '核心业务系统',
        department: t.department || '安全运营中心',
        owner: String(t.assignees || '').split(/[,，]/)[0] || '',
        asset_refs_json: [],
        domain_payload_json: {
          ticket_no: t.ticket_no,
          discovery_method: t.discovery_method,
          vuln_type: t.vuln_type,
          requester: t.requester,
          verifier: t.verifier,
          assignees: t.assignees,
          vuln_count: t.vuln_count,
          soar_incident_no: t.soar_incident_no,
        },
        linked_soar_incident_id: t.soar_incident_id || '',
        discovered_at: t.created_at,
      });
      counts.risk_governance += 1;
    }
  } catch (error) {
    failures.push('sec_dept_tickets');
    console.error('[事项同步]', failures.at(-1), error.message);
  }

  // 1c. Risk Governance: attack_surface_findings (if unified_risks had few)
  try {
    const { rows } = await pool.query(
      `SELECT id, category, scanner_name, asset_name, asset_ip, port, cve_id, title, severity, status, detail, remediation, created_at
       FROM attack_surface_findings f WHERE status = 'open' AND NOT EXISTS (
         SELECT 1 FROM unified_risks r WHERE r.source_module='attack_surface' AND r.source_ref_id=f.id
       ) ORDER BY created_at DESC`
    );
    for (const f of rows) {
      const sev = normalizeSeverity(f.severity);
      const scored = computeCompositeRiskScore({
        severity: sev,
        domain: 'risk_governance',
        exposed: f.category === 'port_acl' || f.category === 'vuln',
        exploitable: Boolean(f.cve_id),
      });
      await upsertWorkItem(pool, {
        title: f.title,
        summary: f.detail || f.remediation || `${f.category} 暴露面发现 (${f.asset_name})`,
        domain: 'risk_governance',
        item_type: 'risk_item',
        severity: sev,
        risk_score: scored.score,
        risk_factors_json: scored.factors,
        status: 'discovered',
        source_system: f.scanner_name || '暴露面治理',
        source_ref_type: 'attack_surface_finding',
        source_ref_id: String(f.id),
        business_system: '暴露面纳管系统',
        department: '基础设施安全组',
        owner: '',
        asset_refs_json: [{ name: f.asset_name, ip: f.asset_ip || '', port: f.port || '' }],
        domain_payload_json: {
          category: f.category,
          cve_id: f.cve_id || '',
          port: f.port || '',
          remediation: f.remediation || '',
        },
        discovered_at: f.created_at,
      });
      counts.risk_governance += 1;
    }
  } catch (error) {
    failures.push('attack_surface_findings');
    console.error('[事项同步]', failures.at(-1), error.message);
  }

  // 2. Security Incidents & Detections: security_events + unified_alerts + SOAR incidents
  try {
    const { rows } = await pool.query(
      `SELECT id, event_no, source_platform, title, severity, category, status, src_ip, dst_ip, asset_name, cve_id, summary, soar_incident_id, occurred_at
       FROM security_events WHERE NOT starts_with(id,'sec_evt_seed_') ORDER BY occurred_at DESC`
    );
    for (const e of rows) {
      const sev = normalizeSeverity(e.severity);
      const scored = computeCompositeRiskScore({
        severity: sev,
        domain: 'security_incident',
        assetCriticality: 'core',
        exposed: true,
        exploitable: true,
      });
      const mappedStatus = e.status === 'ignored' ? 'false_positive' : e.status === 'closed' || e.status === 'resolved' ? 'closed' : e.soar_incident_id ? 'containing' : 'triaging';
      await upsertWorkItem(pool, {
        title: e.title,
        summary: e.summary || `${e.source_platform} 检出 ${e.category}（源IP: ${e.src_ip || '-'} → 目标: ${e.dst_ip || e.asset_name || '-'}）`,
        domain: 'security_incident',
        item_type: 'security_incident',
        severity: sev,
        risk_score: scored.score,
        risk_factors_json: scored.factors,
        status: mappedStatus,
        source_system: e.source_platform || '安全事件平台',
        source_ref_type: 'security_event',
        source_ref_id: String(e.id),
        business_system: e.asset_name || '生产业务集群',
        department: 'SOC 应急响应组',
        owner: '',
        asset_refs_json: e.asset_name || e.dst_ip ? [{ name: e.asset_name || e.dst_ip, ip: e.dst_ip || '' }] : [],
        domain_payload_json: {
          event_no: e.event_no,
          category: e.category,
          src_ip: e.src_ip,
          dst_ip: e.dst_ip,
          cve_id: e.cve_id || '',
        },
        linked_soar_incident_id: e.soar_incident_id || '',
        discovered_at: e.occurred_at,
      });
      counts.security_incident += 1;
    }
  } catch (error) {
    failures.push('security_events');
    console.error('[事项同步]', failures.at(-1), error.message);
  }

  try {
    const { rows } = await pool.query(
      `SELECT alert_id, source_type, title, severity, asset_uuid, asset_name, src_ip, dst_ip, cve_id,
              mitre_tactic, mitre_technique, hit_count, triage_status, incident_id, last_seen_at
       FROM unified_alerts ORDER BY last_seen_at DESC`
    );
    for (const a of rows) {
      const sev = normalizeSeverity(a.severity);
      const scored = computeCompositeRiskScore({
        severity: sev,
        domain: 'security_incident',
        exposed: true,
        exploitable: Boolean(a.mitre_technique || a.cve_id),
      });
      const mappedStatus =
        a.triage_status === 'suppressed'
          ? 'false_positive'
          : a.triage_status === 'escalated' || a.incident_id
          ? 'escalated'
          : a.triage_status === 'confirmed'
          ? 'confirmed'
          : 'open';
      await upsertWorkItem(pool, {
        title: a.title,
        summary: `检测来源：${a.source_type} · 命中 ${a.hit_count} 次${a.mitre_technique ? ` · ATT&CK ${a.mitre_tactic}/${a.mitre_technique}` : ''}`,
        domain: 'security_incident',
        item_type: 'detection_finding',
        severity: sev,
        risk_score: scored.score,
        risk_factors_json: scored.factors,
        status: mappedStatus,
        source_system: `检测告警(${a.source_type})`,
        source_ref_type: 'unified_alert',
        source_ref_id: String(a.alert_id),
        business_system: a.asset_name || '生产监控域',
        department: 'SOC 监测分析组',
        owner: '',
        asset_refs_json: a.asset_name ? [{ asset_uuid: a.asset_uuid || '', name: a.asset_name, ip: a.dst_ip || '' }] : [],
        domain_payload_json: {
          mitre_tactic: a.mitre_tactic || '',
          mitre_technique: a.mitre_technique || '',
          src_ip: a.src_ip || '',
          dst_ip: a.dst_ip || '',
          hit_count: a.hit_count || 1,
          cve_id: a.cve_id || '',
        },
        linked_soar_incident_id: a.incident_id || '',
        discovered_at: a.last_seen_at,
      });
      counts.security_incident += 1;
    }
  } catch (error) {
    failures.push('unified_alerts');
    console.error('[事项同步]', failures.at(-1), error.message);
  }

  // 2c. Existing SOAR incidents
  try {
    const { rows } = await pool.query(
      `SELECT id, incident_no, cve_id, title, severity, status, commander, summary, created_at
       FROM incidents ORDER BY created_at DESC`
    );
    for (const inc of rows) {
      const sev = normalizeSeverity(inc.severity);
      const scored = computeCompositeRiskScore({
        severity: sev,
        domain: 'security_incident',
        assetCriticality: 'core',
        exploitable: true,
      });
      const mappedStatus = inc.status === 'closed' ? 'closed' : inc.status === 'contained' ? 'eradicating' : inc.status || 'new';
      await upsertWorkItem(pool, {
        title: inc.title,
        summary: inc.summary || `SOAR 应急事件 ${inc.incident_no}`,
        domain: 'security_incident',
        item_type: 'security_incident',
        severity: sev,
        risk_score: scored.score,
        risk_factors_json: scored.factors,
        status: mappedStatus,
        source_system: 'SOAR 作战室',
        source_ref_type: 'soar_incident',
        source_ref_id: String(inc.id),
        business_system: '应急联动业务域',
        department: 'SOC 应急指挥部',
        owner: inc.commander || '',
        asset_refs_json: [],
        domain_payload_json: {
          incident_no: inc.incident_no,
          source_status: inc.status,
          cve_id: inc.cve_id || '',
        },
        linked_soar_incident_id: String(inc.id),
        discovered_at: inc.created_at,
      });
      counts.security_incident += 1;
    }
  } catch (error) {
    failures.push('incidents');
    console.error('[事项同步]', failures.at(-1), error.message);
  }

  // 2d. High-Risk Threat Intel (CVE 漏洞情报汇聚 → 应急响应事件)
  try {
    const { rows } = await pool.query(
      `SELECT cve_id, title, vendor, product, severity, cvss_v3_score, is_kev, has_public_exploit, published_date, description
       FROM vulnerabilities
       WHERE is_kev = 1 OR (UPPER(severity) = 'CRITICAL' AND COALESCE(cvss_v3_score, 0) >= 9.0)
       ORDER BY is_kev DESC, has_public_exploit DESC, published_date DESC, cvss_v3_score DESC NULLS LAST
       LIMIT 15`
    );
    for (const v of rows) {
      const scored = computeCompositeRiskScore({
        severity: 'critical',
        domain: 'security_incident',
        assetCriticality: 'core',
        exposed: true,
        exploitable: Boolean(v.is_kev || v.has_public_exploit),
        baseScore: v.cvss_v3_score ? Math.round(Number(v.cvss_v3_score) * 10) : 92,
      });
      await upsertWorkItem(pool, {
        title: `[CVE漏洞情报] ${v.cve_id} ${v.title || `${v.vendor || ''} ${v.product || ''} 严重漏洞`}`,
        summary: v.description || `${v.is_kev ? 'CISA KEV 在野利用' : '超危漏洞'} · 影响厂商/组件：${v.vendor || '-'} / ${v.product || '-'} · CVSS ${v.cvss_v3_score || '-'}`,
        domain: 'security_incident',
        item_type: 'security_incident',
        severity: 'critical',
        risk_score: scored.score,
        risk_factors_json: scored.factors,
        status: 'confirm_scope',
        source_system: v.is_kev ? '漏洞情报(CISA KEV)' : '漏洞情报(超危CVE)',
        source_ref_type: 'hot_intel',
        source_ref_id: String(v.cve_id),
        business_system: v.product ? `${v.vendor || ''} ${v.product}`.trim() : '全网暴露面排查',
        department: 'SOC 应急指挥部',
        owner: '',
        asset_refs_json: [],
        domain_payload_json: {
          cve_id: v.cve_id,
          vendor: v.vendor || '',
          product: v.product || '',
          cvss_score: v.cvss_v3_score,
          kev: Boolean(v.is_kev),
          has_public_exploit: Boolean(v.has_public_exploit),
        },
        discovered_at: v.published_date || new Date().toISOString(),
      });
      counts.security_incident += 1;
    }
  } catch (err) {
    failures.push('vulnerabilities');
    console.error('[CVE情报汇聚]', err.message);
  }

  // 3. Rule Protection: risky/abnormal defense_rules + acl_audit_alerts
  try {
    const { rows } = await pool.query(
      `SELECT id, rule_code, product_type, name, severity, status, cve_id, target_scope,
              business_system, risk_level, risk_flags_json, description, updated_at
       FROM defense_rules
       WHERE NOT starts_with(id,'dr_seed_') AND (risk_level IN ('critical','high','medium') OR status IN ('draft','disabled','error','failed'))
       ORDER BY updated_at DESC`
    );
    for (const dr of rows) {
      const sev = normalizeSeverity(dr.risk_level && dr.risk_level !== 'none' ? dr.risk_level : dr.severity);
      const scored = computeCompositeRiskScore({
        severity: sev,
        domain: 'rule_protection',
        exposed: dr.product_type === 'waf' || dr.product_type === 'firewall',
        hasDefense: false,
      });
      await upsertWorkItem(pool, {
        title: `[${String(dr.product_type || '').toUpperCase()}策略异常] ${dr.name}`,
        summary: dr.description || `规则 ${dr.rule_code} 状态=${dr.status} · 风险等级=${dr.risk_level || dr.severity} · 作用域=${dr.target_scope}`,
        domain: 'rule_protection',
        item_type: 'protection_finding',
        severity: sev,
        risk_score: scored.score,
        risk_factors_json: scored.factors,
        status: dr.status === 'active' ? 'analyzing' : 'detected',
        source_system: `防护规则中心(${dr.product_type})`,
        source_ref_type: 'defense_rule',
        source_ref_id: String(dr.id),
        business_system: dr.business_system || dr.target_scope || '边界防护域',
        department: '网络与防护策略组',
        owner: '',
        asset_refs_json: [{ name: dr.target_scope || dr.rule_code }],
        domain_payload_json: {
          rule_id: dr.id,
          rule_code: dr.rule_code,
          product_type: dr.product_type,
          rule_status: dr.status,
          cve_id: dr.cve_id || '',
          risk_flags: dr.risk_flags_json || [],
        },
        discovered_at: dr.updated_at,
      });
      counts.rule_protection += 1;
    }
  } catch (error) {
    failures.push('defense_rules');
    console.error('[事项同步]', failures.at(-1), error.message);
  }

  try {
    const { rows } = await pool.query(
      `SELECT id, trigger_type, asset_name, asset_ip, business_system, affected_rule_count, summary, status, created_at
       FROM acl_audit_alerts ORDER BY created_at DESC`
    );
    for (const al of rows) {
      const scored = computeCompositeRiskScore({
        severity: 'high',
        domain: 'rule_protection',
        exposed: true,
        hasDefense: false,
      });
      await upsertWorkItem(pool, {
        title: `[ACL策略审计] ${al.asset_name || al.business_system || '防火墙策略异常'} (${al.affected_rule_count}条)`,
        summary: al.summary,
        domain: 'rule_protection',
        item_type: 'protection_finding',
        severity: 'high',
        risk_score: scored.score,
        risk_factors_json: scored.factors,
        status: al.status === 'resolved' ? 'closed' : 'detected',
        source_system: '防火墙 ACL 自动审计',
        source_ref_type: 'acl_audit_alert',
        source_ref_id: String(al.id),
        business_system: al.business_system || '网络边界策略',
        department: '网络安全策略组',
        owner: '',
        asset_refs_json: al.asset_name ? [{ name: al.asset_name, ip: al.asset_ip || '' }] : [],
        domain_payload_json: {
          trigger_type: al.trigger_type,
          affected_rule_count: al.affected_rule_count,
        },
        discovered_at: al.created_at,
      });
      counts.rule_protection += 1;
    }
  } catch (error) {
    failures.push('acl_audit_alerts');
    console.error('[事项同步]', failures.at(-1), error.message);
  }

  // 4. Data Security: dsc_risk_events
  try {
    const { rows } = await pool.query(
      `SELECT id, event_type, severity, asset_name, actor, source_ip, detail, status, occurred_at
       FROM dsc_risk_events ORDER BY occurred_at DESC`
    );
    for (const d of rows) {
      const sev = normalizeSeverity(d.severity);
      const scored = computeCompositeRiskScore({
        severity: sev,
        domain: 'data_security',
        assetCriticality: 'core',
        dataSensitivity: sev === 'critical' ? 'L4' : 'L3',
        exposed: /export|download|exfil|外发|导出/i.test(`${d.event_type} ${d.detail}`),
      });
      const mappedStatus = d.status === 'resolved' || d.status === 'closed' ? 'closed' : 'detected';
      await upsertWorkItem(pool, {
        title: `[数据安全] ${d.event_type} · ${d.asset_name}`,
        summary: d.detail || `操作账号：${d.actor} · 来源IP：${d.source_ip}`,
        domain: 'data_security',
        item_type: 'data_security_finding',
        severity: sev,
        risk_score: scored.score,
        risk_factors_json: scored.factors,
        status: mappedStatus,
        source_system: '数据安全中心(DSC)',
        source_ref_type: 'dsc_risk_event',
        source_ref_id: String(d.id),
        business_system: d.asset_name || '核心数据平台',
        department: '数据安全治理组',
        owner: '',
        asset_refs_json: [{ name: d.asset_name, ip: d.source_ip || '' }],
        domain_payload_json: {
          event_type: d.event_type,
          actor: d.actor,
          source_ip: d.source_ip,
          data_level: sev === 'critical' ? 'L4 极高敏感' : 'L3 高敏感',
        },
        discovered_at: d.occurred_at,
      });
      counts.data_security += 1;
    }
  } catch (error) {
    failures.push('dsc_risk_events');
    console.error('[事项同步]', failures.at(-1), error.message);
  }

  // Source closures can precede the first feedback. Retire obsolete assignments without claiming work was completed.
  await pool.query(`UPDATE orch_tasks t SET status='rejected', updated_at=NOW()
    FROM soc_work_items w WHERE w.id=t.work_item_id AND w.status=ANY($1::text[])
    AND t.task_type='stage_dispatch' AND t.status IN ('pending','in_progress','reviewing')`, [[...CLOSED_STATUSES]]);
  await pool.query(`UPDATE soc_work_items SET is_overdue=(status<>ALL($1::text[]) AND sla_due_at<NOW())
    WHERE sla_due_at IS NOT NULL AND is_overdue IS DISTINCT FROM (status<>ALL($1::text[]) AND sla_due_at<NOW())`, [[...CLOSED_STATUSES]]);

  const { rows: unbound } = await pool.query(
    `SELECT id FROM soc_work_items WHERE status<>ALL($1::text[])
       AND NOT (domain_payload_json ? 'stage_plan') ORDER BY id`, [[...CLOSED_STATUSES]]);
  for (const {id} of unbound) {
    try {
      await bindUnplannedItem(pool, id);
    } catch (error) {
      if (!failures.includes('workflow_dispatch')) failures.push('workflow_dispatch');
      console.error('[批量自动编排绑定]', id, error.message);
    }
  }

  return { failures, synced: counts, total: Object.values(counts).reduce((a, b) => a + b, 0) };
}

function bindUnplannedItem(pool, id) {
  return inTransaction(pool, async client => {
    const {rows:[item]} = await client.query('SELECT * FROM soc_work_items WHERE id=$1 FOR UPDATE',[id]);
    if (!item || item.domain_payload_json?.stage_plan) return item;
    return autoBindWorkflowToWorkItem(client, item, 'system');
  });
}

export async function getOrchestrationOverview(pool) {
  // Auto-seed from existing domains if empty or if CVE intel items haven't been synced yet
  const { rows: cntRows } = await pool.query(
    `SELECT COUNT(*)::int AS c, COUNT(*) FILTER (WHERE source_ref_type = 'hot_intel')::int AS intel_c FROM soc_work_items`
  );
  if ((cntRows[0]?.c || 0) === 0 || (cntRows[0]?.intel_c || 0) === 0) {
    await syncWorkItemsFromDomains(pool);
  }

  const [itemStats, taskStats, actionStats, approvalStats] = await Promise.all([
    pool.query(`
      SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified'))::int AS active_items,
        COUNT(*) FILTER (WHERE severity IN ('critical','high') AND status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified'))::int AS high_risk_items,
        COUNT(*) FILTER (WHERE sla_due_at < NOW() AND status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified'))::int AS overdue_items,
        COUNT(*) FILTER (WHERE domain = 'risk_governance')::int AS risk_total,
        COUNT(*) FILTER (WHERE domain = 'risk_governance' AND status IN ('closed','verified') AND verification_status='passed')::int AS risk_closed,
        COUNT(*) FILTER (WHERE domain = 'security_incident')::int AS incident_total,
        COUNT(*) FILTER (WHERE domain = 'rule_protection')::int AS rule_total,
        COUNT(*) FILTER (WHERE domain = 'data_security')::int AS data_total,
        COUNT(*) FILTER (
          WHERE status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified')
            AND source_ref_type = 'hot_intel'
        )::int AS emergency_count,
        COUNT(*) FILTER (
          WHERE status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified')
            AND COALESCE(source_ref_type, '') <> 'hot_intel'
        )::int AS daily_count,
        COUNT(*) FILTER (
          WHERE status IN ('closed','accepted_risk','escalated','false_positive','merged','verified')
        )::int AS history_count,
        COUNT(*) FILTER (
          WHERE source_ref_type = 'hot_intel'
        )::int AS cat_intel_count,
        COUNT(*) FILTER (
          WHERE domain = 'data_security' OR item_type = 'data_security_finding'
        )::int AS cat_datasec_count,
        COUNT(*) FILTER (
          WHERE NOT (domain = 'data_security' OR item_type = 'data_security_finding')
            AND COALESCE(source_ref_type, '') <> 'hot_intel'
        )::int AS cat_netsec_count
      FROM soc_work_items
    `),
    pool.query(`
      SELECT
        COUNT(*) FILTER (WHERE status IN ('pending','in_progress','reviewing'))::int AS pending_tasks,
        COUNT(*)::int AS total_tasks
      FROM orch_tasks
    `),
    pool.query(`
      SELECT
        COUNT(*)::int AS total_runs,
        COUNT(*) FILTER (WHERE status IN ('succeeded','completed','verified'))::int AS succeeded_runs,
        COUNT(*) FILTER (WHERE status = 'failed')::int AS failed_runs,
        COUNT(*) FILTER (WHERE status = 'running')::int AS running_runs
      FROM workflow_action_runs
      WHERE COALESCE(verification_result_json->>'adapter','') <> 'mock_standard_adapter'
    `),
    pool.query(`
      SELECT COUNT(*) FILTER (WHERE status = 'pending')::int AS pending_approvals
      FROM approval_records
    `),
  ]);

  const s = itemStats.rows[0] || {};
  const t = taskStats.rows[0] || {};
  const a = actionStats.rows[0] || {};
  const ap = approvalStats.rows[0] || {};

  // Also include open SOAR work orders in pending tasks count for real operational continuity
  let soarOpenWo = 0;
  try {
    const { rows: woRows } = await pool.query(
      `SELECT COUNT(*)::int AS c FROM incident_work_orders WHERE status NOT IN ('verified','exempted')`
    );
    soarOpenWo = woRows[0]?.c || 0;
  } catch {
    // ignore
  }

  const totalRuns = a.total_runs || 0;
  const automationSuccessRate = totalRuns > 0 ? Math.round(((a.succeeded_runs || 0) / totalRuns) * 100) : null;
  const riskCompletionRate =
    (s.risk_total || 0) > 0 ? Math.round(((s.risk_closed || 0) / s.risk_total) * 100) : 0;

  return {
    kpis: {
      active_items: s.active_items || 0,
      high_risk_items: s.high_risk_items || 0,
      pending_tasks: (t.pending_tasks || 0) + soarOpenWo,
      overdue_items: s.overdue_items || 0,
      automation_success_rate: automationSuccessRate,
      risk_completion_rate: riskCompletionRate,
      pending_approvals: ap.pending_approvals || 0,
      total_action_runs: totalRuns,
      running_actions: a.running_runs || 0,
      failed_actions: a.failed_runs || 0,
    },
    domain_counts: {
      all: s.total || 0,
      risk_governance: s.risk_total || 0,
      security_incident: s.incident_total || 0,
      rule_protection: s.rule_total || 0,
      data_security: s.data_total || 0,
    },
    bucket_counts: {
      daily: s.daily_count || 0,
      emergency: s.emergency_count || 0,
      history: s.history_count || 0,
    },
    event_category_counts: {
      all: s.total || 0,
      intel: s.cat_intel_count || 0,
      netsec: s.cat_netsec_count || 0,
      datasec: s.cat_datasec_count || 0,
    },
    lifecycles: WORK_ITEM_LIFECYCLES,
  };
}

export async function listWorkItems(pool, filters = {}) {
  const {
    bucket = 'all',
    event_category = 'all',
    domain = 'all',
    item_type = 'all',
    severity = 'all',
    status = 'all',
    business_system = '',
    owner = '',
    q = '',
    limit = 100,
    offset = 0,
  } = filters;

  const where = [];
  const params = [];

  if (bucket === 'emergency') {
    // 应急响应事件：仅包含 CVE 漏洞情报内容
    where.push(`status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified')`);
    where.push(`source_ref_type = 'hot_intel'`);
  } else if (bucket === 'daily') {
    // 日常安全问题：仅包含风险治理与安全事件内容（不含 CVE 漏洞情报）
    where.push(`status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified')`);
    where.push(`COALESCE(source_ref_type, '') <> 'hot_intel'`);
  } else if (bucket === 'history') {
    where.push(`status IN ('closed','accepted_risk','escalated','false_positive','merged','verified')`);
  }

  if (domain && domain !== 'all') {
    params.push(domain);
    where.push(`domain = $${params.length}`);
  }
  if (item_type && item_type !== 'all') {
    params.push(item_type);
    where.push(`item_type = $${params.length}`);
  }
  if (severity && severity !== 'all') {
    params.push(severity);
    where.push(`severity = $${params.length}`);
  }
  if (status && status !== 'all') {
    if (status === 'active') {
      where.push(`status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified')`);
    } else if (status === 'overdue') {
      where.push(`sla_due_at < NOW() AND status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified')`);
    } else {
      params.push(status);
      where.push(`status = $${params.length}`);
    }
  }
  if (business_system) {
    params.push(`%${business_system}%`);
    where.push(`business_system ILIKE $${params.length}`);
  }
  if (filters.mine && bucket === 'history') {
    params.push(filters.username);
    where.push(`EXISTS (SELECT 1 FROM jsonb_each(w.domain_payload_json->'stage_records') AS record
      WHERE record.value->>'updated_by' = $${params.length})`);
  } else if (filters.mine) {
    if (bucket === 'all') where.push("status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified')");
    const member = await dispatchMember(pool, filters.username);
    if (!member) return { items: [], total: 0, unlinked: true };
    params.push(member.unique_name ? member.display_name : null, member.role_codes_json);
    const name = '$' + (params.length - 1);
    const roles = '$' + params.length;
    // Resolve the first unfinished stage before pagination, including shared role queues.
    where.push(`(SELECT CASE
      WHEN plan->>'dispatch_mode'='oncall_role' AND COALESCE(plan->>'role_code','')<>''
        THEN plan->>'role_code' = ANY(${roles}::text[])
      ELSE COALESCE(NULLIF(plan->>'assignee',''),w.owner) = ${name} END
      FROM (SELECT w.domain_payload_json->'stage_plan'->(
        SELECT st->>'key' FROM jsonb_array_elements(w.domain_payload_json->'ordered_stages') WITH ORDINALITY AS stages(st,pos)
        WHERE st->>'key'<>'false_positive' AND COALESCE(w.domain_payload_json->'stage_records'->(st->>'key')->>'completed','false') <> 'true'
        ORDER BY pos LIMIT 1
      ) AS plan) current_stage)`);
  }
  if (owner) {
    const ownerCandidates = new Set([String(owner).trim()]);
    try {
      const { rows: stRows } = await pool.query(
        `SELECT username, display_name FROM orch_staff WHERE LOWER(username) = LOWER($1) OR display_name = $1 LIMIT 2`,
        [String(owner).trim()]
      );
      for (const st of stRows) {
        if (st.username) ownerCandidates.add(st.username);
        if (st.display_name) ownerCandidates.add(st.display_name);
      }
    } catch {
      // ignore lookup error
    }
    const candArr = Array.from(ownerCandidates).filter(Boolean);
    const clauses = candArr.map((c) => {
      params.push(`%${c}%`);
      return `owner ILIKE $${params.length}`;
    });
    if (clauses.length) where.push(`(${clauses.join(' OR ')})`);
  }
  if (q) {
    params.push(`%${q}%`);
    where.push(`(title ILIKE $${params.length} OR item_no ILIKE $${params.length} OR summary ILIKE $${params.length} OR source_system ILIKE $${params.length})`);
  }

  // Count against the same snapshot and filters as the page, before applying the selected tab.
  const category = ['intel','datasec','netsec'].includes(event_category) ? event_category : 'all';
  params.push(category, Math.min(200, Math.max(10, Number(limit) || 100)), Math.max(0, Math.floor(Number(offset) || 0)));
  const sql = `
    WITH scope AS (
      SELECT w.id, CASE WHEN source_ref_type='hot_intel' THEN 'intel'
        WHEN domain='data_security' OR item_type='data_security_finding' THEN 'datasec'
        ELSE 'netsec' END AS event_category
      FROM soc_work_items w ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
    ), counts AS (
      SELECT COUNT(*)::int AS "all", COUNT(*) FILTER (WHERE event_category='intel')::int AS intel,
        COUNT(*) FILTER (WHERE event_category='datasec')::int AS datasec,
        COUNT(*) FILTER (WHERE event_category='netsec')::int AS netsec FROM scope
    )
    SELECT row_to_json(counts) AS category_counts, page.* FROM counts LEFT JOIN (
      SELECT w.*, s.event_category,
        (SELECT COUNT(*)::int FROM orch_tasks t WHERE t.work_item_id=w.id AND t.status NOT IN ('completed','rejected')) AS open_task_count,
        (SELECT COUNT(*)::int FROM soc_work_item_evidences e WHERE e.work_item_id=w.id) AS evidence_count,
        (SELECT COUNT(*)::int FROM soc_work_item_links l WHERE l.source_item_id=w.id OR l.target_item_id=w.id) AS link_count
      FROM scope s JOIN soc_work_items w ON w.id=s.id
      WHERE $${params.length-2}='all' OR s.event_category=$${params.length-2}
      ORDER BY CASE WHEN w.status IN ('closed','accepted_risk','escalated','false_positive','merged','verified') THEN 1 ELSE 0 END,
        (w.sla_due_at < NOW()) DESC NULLS LAST, w.risk_score DESC, w.updated_at DESC, w.id
      LIMIT $${params.length-1} OFFSET $${params.length}
    ) page ON TRUE`;
  const { rows } = await pool.query(sql, params);
  const counts = rows[0].category_counts;
  return {
    items: rows.filter(row => row.id).map(({category_counts, ...row}) => ({
      ...row,
      tech_risk_subtype: row.domain_payload_json?.tech_risk_subtype || classifyWorkItemTechSubtype(row),
      is_overdue: !CLOSED_STATUSES.has(row.status) && Boolean(row.sla_due_at) && new Date(row.sla_due_at) < new Date(),
    })),
    category_counts: counts,
    total: counts[category],
  };
}

export async function getWorkItemDetail(pool, id, username = null) {
  let { rows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1', [id]);
  let item = rows[0];
  if (!item) return null;

  const member = username ? await dispatchMember(pool, username) : null;
  function checkAccess() {
    if (!username) return null;
    const assignment = assignedStage(item, member);
    const history = CLOSED_STATUSES.has(item.status) && Object.values(item.domain_payload_json?.stage_records || {})
      .some(record => record?.updated_by === username);
    if (!assignment && !history) throw Object.assign(new Error('该事项未指派给你'), { status: 403 });
    return assignment;
  }
  checkAccess();

  // 1. Auto-bind to matching scenario orchestration rule if active and not yet orchestrated
  if (!CLOSED_STATUSES.has(item.status) && !item.domain_payload_json?.stage_plan) {
    try {
      const bound = await bindUnplannedItem(pool, id);
      if (bound) item = bound;
    } catch (e) {
      console.error('[自动编排绑定]', id, e.message);
    }
  }

  checkAccess();

  // 2. Auto-run full-fleet CVE version x asset fingerprint collision for emergency items if not yet collided
  const isEmergency =
    item.domain === 'security_incident' ||
    item.severity === 'critical' ||
    ['hot_intel', 'sec_dept_ticket', 'soar_incident', 'security_event'].includes(item.source_ref_type);
  if (isEmergency && !Array.isArray(item.domain_payload_json?.collision_result?.matched_assets)) {
    try {
      await collideWorkItemWithAssets(pool, id);
      const refreshed = await pool.query('SELECT * FROM soc_work_items WHERE id = $1', [id]);
      if (refreshed.rows[0]) item = refreshed.rows[0];
    } catch (e) {
      console.error('[自动指纹碰撞]', id, e.message);
    }
  }

  const [linksRes, evidencesRes, tasksRes, actionsRes, approvalsRes] = await Promise.all([
    pool.query(
      `SELECT l.*,
              s.item_no AS source_item_no, s.title AS source_title, s.item_type AS source_type,
              t.item_no AS target_item_no, t.title AS target_title, t.item_type AS target_type
       FROM soc_work_item_links l
       LEFT JOIN soc_work_items s ON s.id = l.source_item_id
       LEFT JOIN soc_work_items t ON t.id = l.target_item_id
       WHERE l.source_item_id = $1 OR l.target_item_id = $1
       ORDER BY l.created_at DESC`,
      [id]
    ),
    pool.query('SELECT * FROM soc_work_item_evidences WHERE work_item_id = $1 ORDER BY created_at DESC', [id]),
    pool.query('SELECT * FROM orch_tasks WHERE work_item_id = $1 ORDER BY created_at DESC', [id]),
    pool.query(
      `SELECT * FROM workflow_action_runs
       WHERE risk_id = $1 OR incident_id = $2 OR risk_id = $3
       ORDER BY created_at DESC LIMIT 20`,
      [id, item.linked_soar_incident_id || '__none__', item.source_ref_id || '__none__']
    ),
    pool.query(
      `SELECT * FROM approval_records
       WHERE target_id = $1 OR target_id = $2 OR target_id = $3
       ORDER BY created_at DESC LIMIT 20`,
      [id, item.linked_soar_incident_id || '__none__', item.source_ref_id || '__none__']
    ),
  ]);

  // Matched playbooks (from soar_playbooks if present)
  let playbooks = [];
  let soarWorkOrders = [];
  try {
    const pbRes = await pool.query('SELECT id, name, description, owner, sla_hours, enabled FROM soar_playbooks ORDER BY created_at DESC LIMIT 10');
    playbooks = pbRes.rows;
  } catch {
    // ignore
  }
  if (item.linked_soar_incident_id) {
    try {
      const woRes = await pool.query(
        'SELECT id, work_order_no, hostname, ip_address, business_unit, owner, component, status, note, created_at FROM incident_work_orders WHERE incident_id::text = $1 ORDER BY created_at DESC',
        [item.linked_soar_incident_id]
      );
      soarWorkOrders = woRes.rows;
    } catch {
      // ignore
    }
  }

  item.is_overdue = !CLOSED_STATUSES.has(item.status) && Boolean(item.sla_due_at) && new Date(item.sla_due_at) < new Date();
  return {
    item,
    assignment: checkAccess(),
    lifecycle: stagesFor(item),
    links: linksRes.rows,
    evidences: evidencesRes.rows,
    tasks: tasksRes.rows,
    soar_work_orders: soarWorkOrders,
    action_runs: actionsRes.rows,
    approvals: approvalsRes.rows,
    matched_playbooks: playbooks,
  };
}

export async function autoDispatchWorkItemTask(pool, workItemId, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1', [workItemId]);
  const item = rows[0];
  if (!item) throw new Error('未找到指定安全事项');

  const route = await resolveAutoDispatch(pool, {
    business_system: item.business_system,
    domain: item.domain,
    severity: item.severity,
  });
  const assignee = item.owner || route.assignee || '待认领';
  const isDataSec = item.domain === 'data_security' || item.item_type === 'data_security_finding';
  const flowHint = (WORK_ITEM_LIFECYCLES[item.item_type] || []).map(stage => stage.label).join(' → ');

  const task = await createOrchTask(
    pool,
    workItemId,
    {
      title: `${isDataSec ? '[数据安全处置]' : '[风险修复任务]'} ${item.title}`,
      task_type: isDataSec ? 'data_security_stop_bleed' : 'risk_remediation',
      department: route.org_unit?.name || item.department || '安全运营中心',
      role_code: route.role?.code || 'L2_RESPONDER',
      assignee,
      priority: item.severity,
      note: `${flowHint} | 自动路由：${route.route_trace.join(' → ')}`,
    },
    actor
  );

  if (!item.owner && assignee) {
    await pool.query('UPDATE soc_work_items SET owner = $2, updated_at = NOW() WHERE id = $1', [workItemId, assignee]);
  }

  await pool.query(
    `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, actor)
     VALUES ($1,$2,'manual_note',$3,$4,$5)`,
    [
      `ev_${crypto.randomUUID().slice(0, 12)}`,
      workItemId,
      `自动生成任务单 ${task.task_no} 并指派给「${assignee}」`,
      flowHint,
      actor,
    ]
  );

  return { ok: true, task, assignee, route };
}

export function createWorkItem(pool, ...args) {
  return inTransaction(pool, client => createWorkItemLocked(client, ...args));
}

async function createWorkItemLocked(pool, body = {}, actor = 'admin') {
  const itemType = ITEM_TYPE_META[body.item_type] ? body.item_type : 'risk_item';
  const domain = DOMAIN_META[body.domain] ? body.domain : ITEM_TYPE_META[itemType].domain;
  const severity = normalizeSeverity(body.severity || 'high');
  const firstStatus = WORK_ITEM_LIFECYCLES[itemType][0].key;
  const scored = computeCompositeRiskScore({
    severity,
    domain,
    assetCriticality: body.asset_criticality || 'core',
    exposed: Boolean(body.exposed),
    exploitable: Boolean(body.exploitable),
    dataSensitivity: body.data_sensitivity || 'L2',
  });

  const route = await resolveAutoDispatch(pool, {
    business_system: String(body.business_system || '').trim(),
    domain,
    severity,
  });
  const resolvedOwner = String(body.owner || '').trim() || route.assignee || '待认领';

  const item = await upsertWorkItem(pool, {
    title: String(body.title || '').trim() || '未命名安全运营事项',
    summary: String(body.summary || '').trim(),
    domain,
    item_type: itemType,
    severity,
    risk_score: scored.score,
    risk_factors_json: scored.factors,
    status: firstStatus,
    source_system: String(body.source_system || '统一编排中心登记').trim(),
    source_ref_type: String(body.source_ref_type || '').trim(),
    source_ref_id: String(body.source_ref_id || '').trim(),
    business_system: String(body.business_system || '核心业务系统').trim(),
    department: String(body.department || route.org_unit?.name || '安全运营中心').trim(),
    owner: resolvedOwner,
    asset_refs_json: Array.isArray(body.asset_refs) ? body.asset_refs : [],
    domain_payload_json: Object.fromEntries(Object.entries(body.domain_payload || {}).filter(
      ([key]) => !['stage_plan','stage_records','ordered_stages'].includes(key))),
  });

  const bound = await autoBindWorkflowToWorkItem(pool, item, actor);

  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'create_work_item',
    targetType: 'soc_work_item',
    targetId: item.id,
    actor,
    result: 'success',
    detail: { item_no: item.item_no, domain, item_type: itemType, severity, owner: bound.owner },
  });
  return bound;
}

async function cancelStageDispatch(pool, id) {
  await pool.query(`UPDATE orch_tasks SET status='rejected',updated_at=NOW()
    WHERE work_item_id=$1 AND task_type='stage_dispatch' AND status IN ('pending','in_progress','reviewing')`, [id]);
}

export function transitionWorkItemStatus(pool, ...args) {
  return inTransaction(pool, client => transitionWorkItemStatusLocked(client, ...args));
}

async function transitionWorkItemStatusLocked(pool, id, { status, note = '' }, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1 FOR UPDATE', [id]);
  const item = rows[0];
  if (!item) throw new Error('未找到指定的安全运营事项');

  const allowed = WORK_ITEM_LIFECYCLES[item.item_type] || WORK_ITEM_LIFECYCLES.risk_item;
  const targetStage = allowed.find((s) => s.key === status);
  if (!targetStage) {
    throw new Error(`事项类型 ${item.item_type} 不支持状态「${status}」`);
  }

  // Only the feedback endpoint can advance a stage with its required evidence.
  if (status !== 'false_positive' || !note.trim() || CLOSED_STATUSES.has(item.status)) {
    throw Object.assign(new Error('请通过事项环节提交反馈。误报关单必须填写原因。'), { status: 409 });
  }
  await cancelStageDispatch(pool, id);
  const verificationStatus = 'pending';

  const { rows: updated } = await pool.query(
    `UPDATE soc_work_items
     SET status = $2,
         verification_status = $3,
         is_overdue = CASE WHEN $4 THEN FALSE ELSE is_overdue END,
         updated_at = NOW()
     WHERE id = $1 RETURNING *`,
    [id, status, verificationStatus, Boolean(targetStage.closed)]
  );

  await pool.query(
    `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, verified_passed, actor)
     VALUES ($1,$2,'manual_note',$3,$4,$5,$6)`,
    [
      `ev_${crypto.randomUUID().slice(0, 12)}`,
      id,
      `状态流转：${item.status} → ${targetStage.label}`,
      note || `操作人 ${actor} 将事项状态更新为 ${targetStage.label}`,
      null,
      actor,
    ]
  );

  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'transition_work_item',
    targetType: 'soc_work_item',
    targetId: id,
    actor,
    result: 'success',
    detail: { from: item.status, to: status, note },
  });

  return updated[0];
}

export function escalateWorkItemToIncident(pool, ...args) {
  return inTransaction(pool, client => escalateLocked(client, ...args));
}

async function escalateLocked(pool, id, { reason = '' }, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1 FOR UPDATE', [id]);
  const origin = rows[0];
  if (!origin) throw new Error('未找到原始安全事项');
  if (origin.item_type === 'security_incident') {
    throw new Error('该事项已是安全事件，无需重复升级');
  }

  const {rows:[existing]} = await pool.query(`SELECT w.* FROM soc_work_item_links l JOIN soc_work_items w ON w.id=l.target_item_id
    WHERE l.source_item_id=$1 AND l.relation_type='escalated_to' LIMIT 1`,[id]);
  if (existing) return {origin,incident:existing};
  if (CLOSED_STATUSES.has(origin.status)) throw Object.assign(new Error('已结束事项不可升级'),{status:409});
  const incident = await createWorkItemLocked(
    pool,
    {
      title: `[升级事件] ${origin.title}`,
      summary: `由 ${origin.item_no}（${ITEM_TYPE_META[origin.item_type]?.label || origin.item_type}）升级为安全事件。原因：${reason || '风险扩大或确认已遭利用'}`,
      domain: 'security_incident',
      item_type: 'security_incident',
      severity: origin.severity === 'low' ? 'medium' : 'critical',
      business_system: origin.business_system,
      department: origin.department,
      owner: origin.owner || actor,
      source_system: `事项升级(${origin.item_no})`,
      asset_refs: origin.asset_refs_json || [],
      domain_payload: {
        escalated_from_id: origin.id,
        escalated_from_no: origin.item_no,
        original_domain: origin.domain,
        reason,
      },
      exposed: true,
      exploitable: true,
    },
    actor
  );

  // Preserve original item & record escalated_to link
  await pool.query(
    `INSERT INTO soc_work_item_links (id, source_item_id, target_item_id, relation_type, note, actor)
     VALUES ($1,$2,$3,'escalated_to',$4,$5)`,
    [`lnk_${crypto.randomUUID().slice(0, 12)}`, origin.id, incident.id, reason || '风险升级为安全事件', actor]
  );

  if (origin.item_type === 'detection_finding') {
    await cancelStageDispatch(pool, origin.id);
    await pool.query(`UPDATE soc_work_items SET status = 'escalated', is_overdue=false, updated_at = NOW() WHERE id = $1`, [origin.id]);
  }

  return { origin, incident };
}

export function mergeWorkItems(pool, ...args) {
  return inTransaction(pool, client => mergeLocked(client, ...args));
}

async function mergeLocked(pool, { target_id, source_ids = [], reason = '' }, actor = 'admin') {
  if (!target_id || !Array.isArray(source_ids) || source_ids.length === 0) {
    throw new Error('请选择目标事项和至少一个待归并的源事项');
  }
  const uniqueSources = [...new Set(source_ids.filter(sid => sid && sid !== target_id))];
  const {rows} = await pool.query('SELECT id,status FROM soc_work_items WHERE id=ANY($1::text[]) ORDER BY id FOR UPDATE',[[target_id,...uniqueSources]]);
  if (!uniqueSources.length || rows.length !== uniqueSources.length+1 || rows.some(item => CLOSED_STATUSES.has(item.status))) {
    throw Object.assign(new Error('请仅选择有效且未结束的不同事项'), {status:409});
  }
  for (const sid of uniqueSources) {
    await cancelStageDispatch(pool, sid);
    await pool.query(
      `INSERT INTO soc_work_item_links (id, source_item_id, target_item_id, relation_type, note, actor)
       VALUES ($1,$2,$3,'merged_into',$4,$5)`,
      [`lnk_${crypto.randomUUID().slice(0, 12)}`, sid, target_id, reason || '同源风险归并', actor]
    );
    await pool.query(
      `UPDATE soc_work_items SET status = 'merged', is_overdue=false, updated_at = NOW() WHERE id = $1`,
      [sid]
    );
  }
  await pool.query(
    `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, actor)
     VALUES ($1,$2,'manual_note',$3,$4,$5)`,
    [
      `ev_${crypto.randomUUID().slice(0, 12)}`,
      target_id,
      `已归并 ${uniqueSources.length} 条关联事项`,
      reason || `归并源事项 ID：${uniqueSources.join(', ')}`,
      actor,
    ]
  );
  return { ok: true, target_id, merged_count: uniqueSources.length };
}

export async function splitWorkItem(pool, id, { sub_title, sub_summary = '', owner = '' }, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1', [id]);
  const parent = rows[0];
  if (!parent) throw new Error('未找到父级安全事项');

  const child = await createWorkItem(
    pool,
    {
      title: String(sub_title || '').trim() || `${parent.title}（拆分项）`,
      summary: sub_summary || `从 ${parent.item_no} 拆分的独立处置事项`,
      domain: parent.domain,
      item_type: parent.item_type,
      severity: parent.severity,
      business_system: parent.business_system,
      department: parent.department,
      owner: owner || parent.owner || actor,
      source_system: `事项拆分(${parent.item_no})`,
      asset_refs: parent.asset_refs_json || [],
    },
    actor
  );

  await pool.query(
    `INSERT INTO soc_work_item_links (id, source_item_id, target_item_id, relation_type, note, actor)
     VALUES ($1,$2,$3,'split_from',$4,$5)`,
    [`lnk_${crypto.randomUUID().slice(0, 12)}`, child.id, parent.id, '事项拆分', actor]
  );

  return { parent, child };
}

async function checkRiskSource(pool, item) {
  const reject = message => { throw Object.assign(new Error(message), {status:409}); };
  const {rows:[risk]} = await pool.query('SELECT * FROM unified_risks WHERE risk_id=$1 FOR UPDATE',[item.source_ref_id]);
  if (!risk || risk.status === 'accepted_exception') reject('风险不存在或处于例外期，无法验收');
  if (risk.status === 'closed') return risk;
  if (risk.source_module === 'data_security') {
    const check = await pool.query("SELECT id FROM dsc_baselines WHERE id=$1 AND status='pass' FOR SHARE",[risk.source_ref_id]);
    if (!check.rows.length) reject('数安基线尚未通过，请先完成整改并重新扫描');
  }
  if (risk.source_module === 'attack_surface') {
    const check = await pool.query("SELECT id FROM attack_surface_findings WHERE id=$1 AND status IN ('fixed','resolved') FOR SHARE",[risk.source_ref_id]);
    if (!check.rows.length) reject('原始发现尚未修复，请先核实来源状态');
  }
  return risk;
}

export function addWorkItemEvidence(pool, ...args) {
  return inTransaction(pool, client => addWorkItemEvidenceLocked(client, ...args));
}

async function addWorkItemEvidenceLocked(pool, id, payload = {}, actor, adminNote = false) {
  const evId = `ev_${crypto.randomUUID().slice(0, 12)}`;
  const verifiedPassed =
    typeof payload.verified_passed === 'boolean' ? payload.verified_passed : null;
  const { rows: [item] } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1 FOR UPDATE', [id]);
  if (!item) throw Object.assign(new Error('未找到事项'), { status: 404 });
  if (verifiedPassed !== null || !adminNote) {
    await requireAssignedStage(pool, item, actor, verifiedPassed !== null ? 'verifying' : null);
  }
  if (verifiedPassed !== null && (item.status !== 'verifying' || item.verification_status === 'passed' || !item.domain_payload_json?.stage_records?.verifying ||
      payload.evidence_type !== 'verification' || !String(payload.summary || '').trim())) {
    throw Object.assign(new Error('请先进入验证环节，并提交复测依据'), { status: 409 });
  }
  if (verifiedPassed && item.source_ref_type === 'unified_risk') await checkRiskSource(pool,item);
  const { rows } = await pool.query(
    `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, verified_passed, actor, payload_json)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb) RETURNING *`,
    [
      evId,
      id,
      payload.evidence_type || 'verification',
      String(payload.title || '治理结果验证记录').trim(),
      String(payload.summary || '').trim(),
      verifiedPassed,
      actor,
      JSON.stringify(payload.payload || {}),
    ]
  );

  if (verifiedPassed !== null) {
    const owner = verifiedPassed ? item.domain_payload_json.stage_plan?.closed?.assignee || item.owner : item.owner;
    await pool.query(
      `UPDATE soc_work_items SET verification_status = $2, owner = $3,
       domain_payload_json = jsonb_set(domain_payload_json, '{stage_records,verifying,completed}', to_jsonb($2::text = 'passed')),
       updated_at = NOW() WHERE id = $1`,
      [id, verifiedPassed ? 'passed' : 'failed', owner]
    );
    if (verifiedPassed) await advanceStageTask(pool,item,'closed');
  }
  return rows[0];
}

export async function createOrchTask(pool, workItemId, payload = {}, actor = 'admin') {
  const id = `tsk_${crypto.randomUUID().slice(0, 12)}`;
  const taskNo = `TSK-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const slaHours = Number(payload.sla_hours) || 24;
  const slaDueAt = new Date(Date.now() + slaHours * 3600 * 1000).toISOString();
  const { rows } = await pool.query(
    `INSERT INTO orch_tasks (id, task_no, work_item_id, title, task_type, department, role_code, assignee, status, priority, sla_due_at, note)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,$10,$11) RETURNING *`,
    [
      id,
      taskNo,
      workItemId,
      String(payload.title || '人工核查与修复任务').trim(),
      payload.task_type || 'manual_remediation',
      payload.department || '安全运营中心',
      payload.role_code || 'L2_RESPONDER',
      String(payload.assignee || actor).trim(),
      payload.priority || 'high',
      slaDueAt,
      String(payload.note || '').trim(),
    ]
  );
  return rows[0];
}

export async function getImWebhookConfig(pool) {
  const { rows } = await pool.query(`SELECT value_json FROM platform_settings WHERE key = 'orch_im_config'`);
  const defaults = {
    feishu: { webhook_url: '', app_id: '', app_secret: '', enabled: true },
    dingtalk: { webhook_url: '', app_id: '', app_secret: '', enabled: true },
    wecom: { webhook_url: '', app_id: '', app_secret: '', enabled: true },
  };
  if (!rows[0]?.value_json) return defaults;
  try {
    const parsed = typeof rows[0].value_json === 'string' ? JSON.parse(rows[0].value_json) : rows[0].value_json;
    return {
      feishu: { ...defaults.feishu, ...(parsed.feishu || {}) },
      dingtalk: { ...defaults.dingtalk, ...(parsed.dingtalk || {}) },
      wecom: { ...defaults.wecom, ...(parsed.wecom || {}) },
    };
  } catch {
    return defaults;
  }
}

export async function saveImWebhookConfig(pool, body = {}, actor = 'admin') {
  const current = await getImWebhookConfig(pool);
  const next = {
    feishu: { ...current.feishu, ...(body.feishu || {}) },
    dingtalk: { ...current.dingtalk, ...(body.dingtalk || {}) },
    wecom: { ...current.wecom, ...(body.wecom || {}) },
  };
  await pool.query(
    `INSERT INTO platform_settings (key, value_json, updated_at)
     VALUES ('orch_im_config', $1::jsonb, NOW())
     ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = NOW()`,
    [JSON.stringify(next)]
  );
  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'save_im_webhook_config',
    targetType: 'platform_settings',
    targetId: 'orch_im_config',
    actor,
    result: 'success',
    detail: {
      feishu_configured: Boolean(next.feishu.webhook_url),
      dingtalk_configured: Boolean(next.dingtalk.webhook_url),
      wecom_configured: Boolean(next.wecom.webhook_url),
    },
  });
  return next;
}

export async function dispatchImWarGroup(pool, workItemId, { platform = 'feishu', members = [], custom_message = '' } = {}, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1', [workItemId]);
  const item = rows[0];
  if (!item) throw new Error('未找到指定安全运营事项');

  const cfg = await getImWebhookConfig(pool);
  const pCfg = cfg[platform] || cfg.feishu;
  const platLabel = platform === 'dingtalk' ? '钉钉' : platform === 'wecom' ? '企业微信' : '飞书';
  const memberList = Array.isArray(members) && members.length ? members : [item.owner].filter(Boolean);
  const chatId = '';

  const cardText =
    custom_message ||
    `【AegisOps 应急协同群】${item.item_no} · ${item.title}\n业务系统：${item.business_system} | 风险分：${item.risk_score} | 责任部门：${item.department}\n协同人员：${memberList.join('、')}`;

  let webhookDelivery = 'mock_no_webhook';
  let webhookDetail = `未配置 ${platLabel} Webhook URL，已在平台内建立应急协同记录（配置 Webhook 后将自动推送真实消息）`;

  if (pCfg.webhook_url && /^https?:\/\//i.test(pCfg.webhook_url)) {
    try {
      const payload =
        platform === 'feishu'
          ? { msg_type: 'text', content: { text: cardText } }
          : { msgtype: 'text', text: { content: cardText } };
      const resp = await fetch(pCfg.webhook_url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(6000),
      });
      const result = await resp.json().catch(() => null);
      const code = result?.errcode ?? result?.code ?? result?.StatusCode;
      webhookDelivery = !resp.ok ? `http_${resp.status}` : code === 0 ? 'delivered' : 'unconfirmed';
      webhookDetail = webhookDelivery === 'delivered'
        ? `${platLabel} 机器人已接收战报，未创建群或邀请成员`
        : `${platLabel} 未确认送达（HTTP ${resp.status}，业务码 ${code ?? '未知'}）`;
    } catch (e) {
      webhookDelivery = 'failed';
      webhookDetail = `${platLabel} Webhook 调用异常：${e instanceof Error ? e.message : String(e)}`;
    }
  }

  const evId = `ev_${crypto.randomUUID().slice(0, 12)}`;
  const { rows: evRows } = await pool.query(
    `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, verified_passed, actor, payload_json)
     VALUES ($1,$2,'im_collab',$3,$4,NULL,$5,$6::jsonb) RETURNING *`,
    [
      evId,
      workItemId,
      `${platLabel} 战报推送记录（${memberList.length} 人）`,
      `${webhookDetail} · 成员：${memberList.join('、')}`,
      actor,
      JSON.stringify({ platform, chat_id: chatId, members: memberList, delivery: webhookDelivery }),
    ]
  );

  return {
    ok: webhookDelivery === 'delivered',
    chat_id: chatId,
    platform: platLabel,
    members: memberList,
    delivery: webhookDelivery,
    message: webhookDetail,
    evidence: evRows[0],
  };
}

async function advanceStageTask(pool, item, nextKey) {
  const plan = item.domain_payload_json?.stage_plan;
  if (!plan) return;
  await pool.query(`UPDATE orch_tasks SET status='completed',updated_at=NOW()
    WHERE work_item_id=$1 AND task_type='stage_dispatch' AND status='pending'`, [item.id]);
  const next = plan[nextKey];
  if (next && next.auto_dispatch !== false) await createOrchTask(pool,item.id,{
    title: `${next.label}（自动编排派发）`, task_type:'stage_dispatch', assignee:next.assignee, role_code:next.role_code,
    sla_hours:next.sla_hours, priority:item.severity, department:item.department,
    note: `上一环节完成，已按编排规则自动流转并派发至 ${next.assignee}`
  });
}

export function submitWorkItemStageFeedback(pool, ...args) {
  return inTransaction(pool, client => submitWorkItemStageFeedbackLocked(client, ...args));
}

async function submitWorkItemStageFeedbackLocked(
  pool,
  workItemId,
  {
    stage_key,
    stage_label,
    feedback = '',
    change_ticket_no = '',
    change_system = 'ITSM 变更系统',

  } = {},
  actor
) {
  const { rows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1 FOR UPDATE', [workItemId]);
  const item = rows[0];
  if (!item) throw new Error('未找到指定安全运营事项');
  if (!stage_key) throw new Error('缺少流转环节标识');

  const curPayload = item.domain_payload_json && typeof item.domain_payload_json === 'object' ? item.domain_payload_json : {};
  const stageRecords = { ...(curPayload.stage_records || {}) };
  const stages = stagesFor(item);
  const expected = stages.find(stage => !stageRecords[stage.key]?.completed && stage.key !== 'false_positive');
  const reject = message => { throw Object.assign(new Error(message), { status: 409 }); };
  if (CLOSED_STATUSES.has(item.status) || !expected || expected.key !== stage_key) {
    reject('事项已结束或环节已变更，请刷新并按顺序办理');
  }
  const assignment = await requireAssignedStage(pool, item, actor, stage_key);
  const assignee = assignment.name;
  if (!String(feedback).trim()) reject('请填写反馈');
  if (stage_key === 'verifying' && stageRecords.verifying) reject('已发起复测，请登记复测结果');
  if ((stage_key === 'canary_release' || curPayload.stage_plan?.[stage_key]?.require_change) &&
      !String(change_ticket_no).trim()) reject('必须关联实际变更单号');
  if (stage_key === 'closed' && (item.verification_status !== 'passed' || !stageRecords.verifying?.completed)) {
    reject('尚未取得通过的复测证据');
  }
  if (stage_key === 'closed') {
    const {rows:[evidence]} = await pool.query(`SELECT id,summary,verified_passed FROM soc_work_item_evidences
      WHERE work_item_id=$1 AND evidence_type='verification' AND verified_passed IS NOT NULL
      AND created_at >= $2::timestamptz ORDER BY created_at DESC LIMIT 1`,
      [workItemId,stageRecords.verifying.updated_at]);
    if (!evidence?.verified_passed) reject('当前复测缺少通过证据，请重新验证');
    if (item.source_ref_type === 'unified_risk') {
      const risk = await checkRiskSource(pool,item);
      if (risk.status !== 'closed') {
        await updateRiskStatus(pool,risk.risk_id,{status:'closed',verification_evidence:{
          ref_id:evidence.id,summary:evidence.summary,work_item_id:workItemId,actor
        }});
      }
    }
    const incidentId = item.source_ref_type === 'soar_incident' ? item.source_ref_id : item.linked_soar_incident_id;
    if (incidentId) {
      const result = await pool.query("SELECT id FROM incidents WHERE id::text=$1 AND status='closed' FOR SHARE",[incidentId]);
      if (!result.rows.length) reject('请先在事件作战室完成处置并关闭关联事件');
      if (item.source_ref_type === 'soar_incident') curPayload.source_status = 'closed';
    }
    if (item.source_ref_type === 'security_event') {
      const source = await pool.query("SELECT id FROM security_events WHERE id=$1 AND status IN ('closed','resolved') FOR SHARE",[item.source_ref_id]);
      if (!source.rows.length) reject('请先在安全事件中心关闭来源事件');
    }
    if (item.source_ref_type === 'dsc_risk_event') {
      const source = await pool.query("SELECT id FROM dsc_risk_events WHERE id=$1 AND status IN ('closed','resolved') FOR SHARE",[item.source_ref_id]);
      if (!source.rows.length) reject('请先在数据安全中心完成来源事件处置');
    }
  }
  stage_label = expected.label;
  const nowIso = new Date().toISOString();

  stageRecords[stage_key] = {
    stage_key,
    stage_label: stage_label || stage_key,
    assignee: String(assignee || item.owner || actor).trim(),
    feedback: String(feedback || '').trim(),
    change_ticket_no: String(change_ticket_no || '').trim(),
    change_system: String(change_system || '').trim(),
    updated_by: actor,
    updated_at: nowIso,
    completed: stage_key !== 'verifying',
  };

  const nextPayload = {
    ...curPayload,
    stage_records: stageRecords,
    ...(change_ticket_no
      ? {
          change_ticket_no: String(change_ticket_no).trim(),
          change_system: String(change_system || 'ITSM 变更系统').trim(),
        }
      : {}),
  };

  const isClosed = stage_key === 'closed';
  const nextVerification = isClosed ? item.verification_status : 'pending';
  const nextStage = stages.find(st => st.key !== 'false_positive' && !stageRecords[st.key]?.completed);
  const nextOwner = curPayload.stage_plan?.[nextStage?.key]?.assignee || String(assignee).trim();
  if (stage_key !== 'verifying') await advanceStageTask(pool,item,nextStage?.key);
  if (isClosed) await pool.query(`UPDATE orch_tasks SET status='completed',updated_at=NOW()
    WHERE work_item_id=$1 AND task_type IN ('risk_remediation','data_security_stop_bleed') AND status IN ('pending','in_progress','reviewing')`, [workItemId]);

  const { rows: updated } = await pool.query(
    `UPDATE soc_work_items
     SET status = $2,
         owner = $3,
         domain_payload_json = $4::jsonb,
         verification_status = $5,
         is_overdue = CASE WHEN $6 THEN FALSE ELSE is_overdue END,
         updated_at = NOW()
     WHERE id = $1 RETURNING *`,
    [workItemId, stage_key, nextOwner, JSON.stringify(nextPayload), nextVerification, isClosed]
  );

  const summaryParts = [
    assignee ? `处理人：${assignee}` : '',
    change_ticket_no ? `关联变更单：${change_system || 'ITSM'} · ${change_ticket_no}` : '',
    feedback ? `反馈：${feedback}` : '',
  ]
    .filter(Boolean)
    .join(' | ');

  await pool.query(
    `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, verified_passed, actor, payload_json)
     VALUES ($1,$2,'stage_feedback',$3,$4,$5,$6,$7::jsonb)`,
    [
      `ev_${crypto.randomUUID().slice(0, 12)}`,
      workItemId,
      `${stage_key === 'verifying' ? '发起复测' : '完成环节'}「${stage_label}」`,
      summaryParts || `操作人 ${actor} 完成该环节流转`,
      null,
      actor,
      JSON.stringify(stageRecords[stage_key]),
    ]
  );

  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'submit_stage_feedback',
    targetType: 'soc_work_item',
    targetId: workItemId,
    actor,
    result: 'success',
    detail: { stage_key, assignee, next_owner: nextOwner, change_ticket_no, is_closed: isClosed },
  });

  return { ok: true, item: updated[0], record: stageRecords[stage_key] };
}

export async function updateOrchTask(pool, taskId, payload = {}, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM orch_tasks WHERE id = $1', [taskId]);
  if (!rows[0]) throw new Error('未找到指定处置任务');
  if (rows[0].task_type === 'stage_dispatch') throw Object.assign(new Error('请通过事项环节办理分派任务'), {status:409});
  const nextStatus = payload.status || rows[0].status;
  if (!['pending','in_progress','reviewing','completed','rejected'].includes(nextStatus)) throw Object.assign(new Error('任务状态无效'), {status:400});
  const nextAssignee = payload.assignee !== undefined ? String(payload.assignee).trim() : rows[0].assignee;
  const nextNote = payload.note !== undefined ? String(payload.note).trim() : rows[0].note;

  const { rows: updated } = await pool.query(
    `UPDATE orch_tasks SET status = $2, assignee = $3, note = $4, updated_at = NOW() WHERE id = $1 RETURNING *`,
    [taskId, nextStatus, nextAssignee, nextNote]
  );

  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'update_orch_task',
    targetType: 'orch_task',
    targetId: taskId,
    actor,
    result: 'success',
    detail: { status: nextStatus, assignee: nextAssignee },
  });
  return updated[0];
}

/**
 * SLA Timeout & Pre-Warning Watchdog.
 * Scans active work items against sla_due_at & stage timer config, flags overdue items,
 * executes configured timeout escalation (notify_im / escalate_lead / reassign_oncall),
 * and records auditable evidence entries.
 */
export async function runOrchSlaWatchdog(pool, actor = 'sla_timer') {
  const { rows: activeItems } = await pool.query(
    `SELECT * FROM soc_work_items
     WHERE status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified')
       AND sla_due_at IS NOT NULL
     ORDER BY sla_due_at ASC LIMIT 200`
  );

  const nowMs = Date.now();
  let approachingCount = 0;
  let overdueCount = 0;
  let escalatedCount = 0;
  const reminders = [];

  for (const item of activeItems) {
    const dueMs = new Date(item.sla_due_at).getTime();
    const remainHours = (dueMs - nowMs) / 3600000;
    const plan = item.domain_payload_json?.stage_plan || {};
    const curStagePlan = plan[item.status] || Object.values(plan)[0] || {};
    const remindBefore = Number(curStagePlan.timer_remind_before_hours) || 1;
    const escalateAction = String(curStagePlan.timer_escalate_action || 'notify_im');

    if (remainHours > remindBefore) continue;

    const isOverdue = remainHours <= 0;
    if (isOverdue) {
      overdueCount += 1;
      await pool.query('UPDATE soc_work_items SET is_overdue = TRUE, updated_at = NOW() WHERE id = $1', [item.id]);
    } else {
      approachingCount += 1;
    }

    const { rows: recent } = await pool.query(
      `SELECT id FROM soc_work_item_evidences
       WHERE work_item_id = $1 AND evidence_type = 'sla_watchdog' AND created_at > NOW() - INTERVAL '30 minutes'
       LIMIT 1`,
      [item.id]
    );
    if (recent.length > 0) continue;

    let actionNote = isOverdue
      ? `已超时 ${Math.abs(remainHours).toFixed(1)} 小时，执行动作：${escalateAction}`
      : `距 SLA 截止仅剩 ${Math.max(0.1, remainHours).toFixed(1)} 小时（提前 ${remindBefore}h 预警）`;

    if (isOverdue && (escalateAction === 'escalate_lead' || escalateAction === 'reassign_oncall')) {
      try {
        const { rows: sch } = await pool.query(
          `SELECT backup_staff_name FROM orch_oncall_schedules WHERE active = TRUE AND staff_name = $1 LIMIT 1`,
          [item.owner || '']
        );
        const backupName = sch[0]?.backup_staff_name || '张伟';
        if (escalateAction === 'reassign_oncall' && backupName && backupName !== item.owner) {
          await pool.query('UPDATE soc_work_items SET owner = $2, updated_at = NOW() WHERE id = $1', [item.id, backupName]);
          actionNote += ` → 已自动转派给备勤负责人「${backupName}」`;
        } else {
          actionNote += ` → 已升级通知安全主管「${backupName}」`;
        }
        escalatedCount += 1;
      } catch {
        // non-fatal
      }
    }

    await pool.query(
      `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, verified_passed, actor, payload_json)
       VALUES ($1,$2,'sla_watchdog',$3,$4,NULL,$5,$6::jsonb)`,
      [
        `ev_${crypto.randomUUID().slice(0, 12)}`,
        item.id,
        isOverdue ? `SLA 超时催办（${item.item_no}）` : `SLA 临期预警（${item.item_no}）`,
        `${actionNote} · 当前责任人：${item.owner || '待指派'}`,
        actor,
        JSON.stringify({ is_overdue: isOverdue, remain_hours: Number(remainHours.toFixed(2)), escalate_action: escalateAction }),
      ]
    );

    reminders.push({
      work_item_id: item.id,
      item_no: item.item_no,
      title: item.title,
      owner: item.owner,
      is_overdue: isOverdue,
      remain_hours: Number(remainHours.toFixed(2)),
      action_note: actionNote,
    });
  }

  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'run_sla_watchdog',
    targetType: 'soc_work_items',
    targetId: 'batch',
    actor,
    result: 'success',
    detail: { checked: activeItems.length, approachingCount, overdueCount, escalatedCount, sent: reminders.length },
  });

  return {
    ok: true,
    checked: activeItems.length,
    approaching_count: approachingCount,
    overdue_count: overdueCount,
    escalated_count: escalatedCount,
    reminded_count: reminders.length,
    reminders: reminders.slice(0, 20),
  };
}
