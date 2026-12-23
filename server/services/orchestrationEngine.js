import crypto from 'node:crypto';
import { recordPlatformAudit } from './governanceEngine.js';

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

/**
 * Independent business lifecycle per Security Work Item type.
 * Closed states are explicitly flagged so metrics & gates stay accurate.
 */
export const WORK_ITEM_LIFECYCLES = {
  risk_item: [
    { key: 'discovered', label: '已发现' },
    { key: 'assessed', label: '已评估' },
    { key: 'assigned', label: '已派单' },
    { key: 'remediating', label: '整改中' },
    { key: 'verifying', label: '待复测' },
    { key: 'closed', label: '已闭环', closed: true },
    { key: 'accepted_risk', label: '风险豁免', closed: true },
  ],
  security_incident: [
    { key: 'new', label: '新接报' },
    { key: 'triaging', label: '研判分析' },
    { key: 'containing', label: '威胁遏制' },
    { key: 'eradicating', label: '根除清理' },
    { key: 'recovering', label: '业务恢复' },
    { key: 'postmortem', label: '复盘归档' },
    { key: 'closed', label: '已结案', closed: true },
  ],
  detection_finding: [
    { key: 'open', label: '待研判' },
    { key: 'correlating', label: '关联分析中' },
    { key: 'confirmed', label: '已确认威胁' },
    { key: 'escalated', label: '已升级事件', closed: true },
    { key: 'false_positive', label: '误报归档', closed: true },
    { key: 'closed', label: '已关闭', closed: true },
  ],
  protection_finding: [
    { key: 'detected', label: '异常发现' },
    { key: 'analyzing', label: '策略分析' },
    { key: 'policy_tuning', label: '策略调优' },
    { key: 'approving', label: '变更审批' },
    { key: 'canary_testing', label: '灰度验证' },
    { key: 'verified', label: '已生效验证', closed: true },
    { key: 'closed', label: '已关闭', closed: true },
  ],
  data_security_finding: [
    { key: 'detected', label: '风险发现' },
    { key: 'investigating', label: '访问调查' },
    { key: 'restricting', label: '权限阻断' },
    { key: 'remediating', label: '策略整改' },
    { key: 'retesting', label: '访问复测' },
    { key: 'closed', label: '已闭环', closed: true },
  ],
};

export const CLOSED_STATUSES = new Set(['closed', 'accepted_risk', 'escalated', 'false_positive', 'verified']);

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
  const rand = crypto.randomUUID().slice(0, 4).toUpperCase();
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
      summary = CASE WHEN soc_work_items.summary = '' THEN EXCLUDED.summary ELSE soc_work_items.summary END,
      severity = EXCLUDED.severity,
      risk_score = EXCLUDED.risk_score,
      risk_factors_json = EXCLUDED.risk_factors_json,
      asset_refs_json = EXCLUDED.asset_refs_json,
      domain_payload_json = EXCLUDED.domain_payload_json,
      linked_soar_incident_id = CASE WHEN EXCLUDED.linked_soar_incident_id <> '' THEN EXCLUDED.linked_soar_incident_id ELSE soc_work_items.linked_soar_incident_id END,
      is_overdue = (NOT (soc_work_items.status = ANY(ARRAY['closed','accepted_risk','escalated','false_positive','verified'])) AND soc_work_items.sla_due_at < NOW()),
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
      item.verification_status || (CLOSED_STATUSES.has(item.status) ? 'passed' : 'pending'),
      item.discovered_at || new Date().toISOString(),
    ]
  );
  return rows[0];
}

/**
 * Idempotently syncs real records from all 4 security domains into soc_work_items.
 */
export async function syncWorkItemsFromDomains(pool) {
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
              cve_id, score, risk_level, remediation_advice, owner_name, due_at, status, created_at
       FROM unified_risks ORDER BY score DESC, updated_at DESC LIMIT 35`
    );
    for (const r of rows) {
      const sev = normalizeSeverity(r.risk_level);
      const mappedStatus =
        r.status === 'closed' || r.status === 'verified'
          ? 'closed'
          : r.status === 'in_progress'
          ? 'remediating'
          : r.status === 'exception'
          ? 'accepted_risk'
          : 'assessed';
      const scored = computeCompositeRiskScore({
        severity: sev,
        domain: 'risk_governance',
        assetCriticality: r.score >= 80 ? 'core' : 'important',
        exposed: /port|exposure|internet|web/i.test(`${r.risk_type} ${r.title}`),
        exploitable: Boolean(r.cve_id),
        baseScore: r.score,
      });
      await upsertWorkItem(pool, {
        title: r.title,
        summary: r.remediation_advice || `来源模块：${r.source_module} · 风险类型：${r.risk_type}`,
        domain: 'risk_governance',
        item_type: 'risk_item',
        severity: sev,
        risk_score: scored.score,
        risk_factors_json: scored.factors,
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
      counts.risk_governance += 1;
    }
  } catch {
    // non-fatal
  }

  // 1b. Risk Governance: sec_dept_tickets (安全部下发工单)
  try {
    const { rows } = await pool.query(
      `SELECT id, ticket_no, title, department, business_system, discovery_method, vuln_type,
              requester, verifier, assignees, vuln_count, soar_incident_id, soar_incident_no, created_at
       FROM sec_dept_tickets ORDER BY created_at DESC LIMIT 20`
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
  } catch {
    // non-fatal
  }

  // 1c. Risk Governance: attack_surface_findings (if unified_risks had few)
  try {
    const { rows } = await pool.query(
      `SELECT id, category, scanner_name, asset_name, asset_ip, port, cve_id, title, severity, status, detail, remediation, created_at
       FROM attack_surface_findings WHERE status = 'open' ORDER BY created_at DESC LIMIT 20`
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
  } catch {
    // non-fatal
  }

  // 2. Security Incidents & Detections: security_events + unified_alerts + SOAR incidents
  try {
    const { rows } = await pool.query(
      `SELECT id, event_no, source_platform, title, severity, category, status, src_ip, dst_ip, asset_name, cve_id, summary, soar_incident_id, occurred_at
       FROM security_events ORDER BY occurred_at DESC LIMIT 25`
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
      const mappedStatus = e.status === 'closed' || e.status === 'resolved' ? 'closed' : e.soar_incident_id ? 'containing' : 'triaging';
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
  } catch {
    // non-fatal
  }

  try {
    const { rows } = await pool.query(
      `SELECT alert_id, source_type, title, severity, asset_uuid, asset_name, src_ip, dst_ip, cve_id,
              mitre_tactic, mitre_technique, hit_count, triage_status, incident_id, last_seen_at
       FROM unified_alerts ORDER BY last_seen_at DESC LIMIT 20`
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
  } catch {
    // non-fatal
  }

  // 2c. Existing SOAR incidents
  try {
    const { rows } = await pool.query(
      `SELECT id, incident_no, cve_id, title, severity, status, commander, summary, created_at
       FROM incidents ORDER BY created_at DESC LIMIT 20`
    );
    for (const inc of rows) {
      const sev = normalizeSeverity(inc.severity);
      const scored = computeCompositeRiskScore({
        severity: sev,
        domain: 'security_incident',
        assetCriticality: 'core',
        exploitable: true,
      });
      const mappedStatus = inc.status === 'closed' ? 'closed' : inc.status === 'contained' ? 'eradicating' : 'containing';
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
          cve_id: inc.cve_id || '',
        },
        linked_soar_incident_id: String(inc.id),
        discovered_at: inc.created_at,
      });
      counts.security_incident += 1;
    }
  } catch {
    // SOAR table may not exist in minimal setups
  }

  // 3. Rule Protection: risky/abnormal defense_rules + acl_audit_alerts
  try {
    const { rows } = await pool.query(
      `SELECT id, rule_code, product_type, name, severity, status, cve_id, target_scope,
              business_system, risk_level, risk_flags_json, description, updated_at
       FROM defense_rules
       WHERE risk_level IN ('critical','high','medium') OR status IN ('draft','disabled','error')
       ORDER BY updated_at DESC LIMIT 20`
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
  } catch {
    // non-fatal
  }

  try {
    const { rows } = await pool.query(
      `SELECT id, trigger_type, asset_name, asset_ip, business_system, affected_rule_count, summary, status, created_at
       FROM acl_audit_alerts ORDER BY created_at DESC LIMIT 15`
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
  } catch {
    // non-fatal
  }

  // 4. Data Security: dsc_risk_events
  try {
    const { rows } = await pool.query(
      `SELECT id, event_type, severity, asset_name, actor, source_ip, detail, status, occurred_at
       FROM dsc_risk_events ORDER BY occurred_at DESC LIMIT 20`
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
  } catch {
    // non-fatal
  }

  return { synced: counts, total: Object.values(counts).reduce((a, b) => a + b, 0) };
}

export async function getOrchestrationOverview(pool) {
  // Auto-seed from existing 4 domains if empty
  const { rows: cntRows } = await pool.query('SELECT COUNT(*)::int AS c FROM soc_work_items');
  if ((cntRows[0]?.c || 0) === 0) {
    await syncWorkItemsFromDomains(pool);
  }

  const [itemStats, taskStats, actionStats, approvalStats] = await Promise.all([
    pool.query(`
      SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE status NOT IN ('closed','accepted_risk','escalated','false_positive','verified'))::int AS active_items,
        COUNT(*) FILTER (WHERE severity IN ('critical','high') AND status NOT IN ('closed','accepted_risk','escalated','false_positive','verified'))::int AS high_risk_items,
        COUNT(*) FILTER (WHERE is_overdue = TRUE AND status NOT IN ('closed','accepted_risk','escalated','false_positive','verified'))::int AS overdue_items,
        COUNT(*) FILTER (WHERE domain = 'risk_governance')::int AS risk_total,
        COUNT(*) FILTER (WHERE domain = 'risk_governance' AND status IN ('closed','accepted_risk','verified'))::int AS risk_closed,
        COUNT(*) FILTER (WHERE domain = 'security_incident')::int AS incident_total,
        COUNT(*) FILTER (WHERE domain = 'rule_protection')::int AS rule_total,
        COUNT(*) FILTER (WHERE domain = 'data_security')::int AS data_total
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
    lifecycles: WORK_ITEM_LIFECYCLES,
  };
}

export async function listWorkItems(pool, filters = {}) {
  const {
    domain = 'all',
    item_type = 'all',
    severity = 'all',
    status = 'all',
    business_system = '',
    owner = '',
    q = '',
    limit = 100,
  } = filters;

  const where = [];
  const params = [];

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
      where.push(`status NOT IN ('closed','accepted_risk','escalated','false_positive','verified')`);
    } else if (status === 'overdue') {
      where.push(`is_overdue = TRUE AND status NOT IN ('closed','accepted_risk','escalated','false_positive','verified')`);
    } else {
      params.push(status);
      where.push(`status = $${params.length}`);
    }
  }
  if (business_system) {
    params.push(`%${business_system}%`);
    where.push(`business_system ILIKE $${params.length}`);
  }
  if (owner) {
    params.push(`%${owner}%`);
    where.push(`owner ILIKE $${params.length}`);
  }
  if (q) {
    params.push(`%${q}%`);
    where.push(`(title ILIKE $${params.length} OR item_no ILIKE $${params.length} OR summary ILIKE $${params.length} OR source_system ILIKE $${params.length})`);
  }

  params.push(Math.min(200, Math.max(10, Number(limit) || 100)));
  const sql = `
    SELECT w.*,
      (SELECT COUNT(*)::int FROM orch_tasks t WHERE t.work_item_id = w.id AND t.status NOT IN ('completed','rejected')) AS open_task_count,
      (SELECT COUNT(*)::int FROM soc_work_item_evidences e WHERE e.work_item_id = w.id) AS evidence_count,
      (SELECT COUNT(*)::int FROM soc_work_item_links l WHERE l.source_item_id = w.id OR l.target_item_id = w.id) AS link_count
    FROM soc_work_items w
    ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
    ORDER BY
      CASE WHEN w.status IN ('closed','accepted_risk','escalated','false_positive','verified') THEN 1 ELSE 0 END ASC,
      w.is_overdue DESC,
      w.risk_score DESC,
      w.updated_at DESC
    LIMIT $${params.length}
  `;
  const { rows } = await pool.query(sql, params);
  return { items: rows, total: rows.length };
}

export async function getWorkItemDetail(pool, id) {
  const { rows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1', [id]);
  const item = rows[0];
  if (!item) return null;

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

  return {
    item,
    lifecycle: WORK_ITEM_LIFECYCLES[item.item_type] || WORK_ITEM_LIFECYCLES.risk_item,
    links: linksRes.rows,
    evidences: evidencesRes.rows,
    tasks: tasksRes.rows,
    soar_work_orders: soarWorkOrders,
    action_runs: actionsRes.rows,
    approvals: approvalsRes.rows,
    matched_playbooks: playbooks,
  };
}

export async function createWorkItem(pool, body = {}, actor = 'admin') {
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

  const item = await upsertWorkItem(pool, {
    title: String(body.title || '').trim() || '未命名安全运营事项',
    summary: String(body.summary || '').trim(),
    domain,
    item_type: itemType,
    severity,
    risk_score: scored.score,
    risk_factors_json: scored.factors,
    status: firstStatus,
    source_system: String(body.source_system || '统一编排中心人工登记').trim(),
    source_ref_type: body.source_ref_type || '',
    source_ref_id: body.source_ref_id || '',
    business_system: String(body.business_system || '核心业务系统').trim(),
    department: String(body.department || '安全运营中心').trim(),
    owner: String(body.owner || actor).trim(),
    asset_refs_json: Array.isArray(body.asset_refs) ? body.asset_refs : [],
    domain_payload_json: body.domain_payload || {},
  });

  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'create_work_item',
    targetType: 'soc_work_item',
    targetId: item.id,
    actor,
    result: 'success',
    detail: { item_no: item.item_no, domain, item_type: itemType, severity },
  });
  return item;
}

export async function transitionWorkItemStatus(pool, id, { status, note = '' }, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1', [id]);
  const item = rows[0];
  if (!item) throw new Error('未找到指定的安全运营事项');

  const allowed = WORK_ITEM_LIFECYCLES[item.item_type] || WORK_ITEM_LIFECYCLES.risk_item;
  const targetStage = allowed.find((s) => s.key === status);
  if (!targetStage) {
    throw new Error(`事项类型 ${item.item_type} 不支持状态「${status}」`);
  }

  const verificationStatus =
    targetStage.closed && item.verification_status === 'pending' && status !== 'false_positive' && status !== 'accepted_risk'
      ? 'verified_by_operator'
      : item.verification_status;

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
      targetStage.closed ? true : null,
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

export async function escalateWorkItemToIncident(pool, id, { reason = '' }, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1', [id]);
  const origin = rows[0];
  if (!origin) throw new Error('未找到原始安全事项');
  if (origin.item_type === 'security_incident') {
    throw new Error('该事项已是安全事件，无需重复升级');
  }

  const incident = await createWorkItem(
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
    await pool.query(`UPDATE soc_work_items SET status = 'escalated', updated_at = NOW() WHERE id = $1`, [origin.id]);
  }

  return { origin, incident };
}

export async function mergeWorkItems(pool, { target_id, source_ids = [], reason = '' }, actor = 'admin') {
  if (!target_id || !Array.isArray(source_ids) || source_ids.length === 0) {
    throw new Error('请选择目标事项和至少一个待归并的源事项');
  }
  const uniqueSources = source_ids.filter((sid) => sid && sid !== target_id);
  for (const sid of uniqueSources) {
    await pool.query(
      `INSERT INTO soc_work_item_links (id, source_item_id, target_item_id, relation_type, note, actor)
       VALUES ($1,$2,$3,'merged_into',$4,$5)`,
      [`lnk_${crypto.randomUUID().slice(0, 12)}`, sid, target_id, reason || '同源风险归并', actor]
    );
    await pool.query(
      `UPDATE soc_work_items SET status = 'closed', updated_at = NOW() WHERE id = $1`,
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

export async function addWorkItemEvidence(pool, id, payload = {}, actor = 'admin') {
  const evId = `ev_${crypto.randomUUID().slice(0, 12)}`;
  const verifiedPassed =
    typeof payload.verified_passed === 'boolean' ? payload.verified_passed : null;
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
    await pool.query(
      `UPDATE soc_work_items SET verification_status = $2, updated_at = NOW() WHERE id = $1`,
      [id, verifiedPassed ? 'passed' : 'failed']
    );
  }
  return rows[0];
}

export async function createOrchTask(pool, workItemId, payload = {}, actor = 'admin') {
  const id = `tsk_${crypto.randomUUID().slice(0, 12)}`;
  const taskNo = `TSK-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomUUID().slice(0, 4).toUpperCase()}`;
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

export async function updateOrchTask(pool, taskId, payload = {}, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM orch_tasks WHERE id = $1', [taskId]);
  if (!rows[0]) throw new Error('未找到指定处置任务');
  const nextStatus = payload.status || rows[0].status;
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
