import crypto from 'node:crypto';

export const SCORING_MODEL_SPEC = {
  formula: 'Risk = f(T, A, E, B, C)',
  summary:
    '按风险类型差异化加权（非简单连乘）：综合外部威胁活跃度 (T)、资产重要性 (A)、暴露面可达性 (E)、业务与敏感数据影响 (B)，并按已验证生效的防护措施 (C) 适度折减，但未修复高危隐患不可被防护折减清零。',
  variables: [
    { key: 'T', name: '威胁程度 (Threat)', desc: '漏洞利用活跃度、KEV、公开 PoC、EPSS 或攻击置信度' },
    { key: 'A', name: '资产重要性 (Asset)', desc: '资产等级 (P0-P3)、生产环境属性与核心组件权重' },
    { key: 'E', name: '暴露程度 (Exposure)', desc: '互联网可达性、高危端口/ANY ACL 范围或暴露攻击面' },
    { key: 'B', name: '业务影响 (Business Impact)', desc: '业务中断面、关联 L3/L4 敏感数据级别与合规影响' },
    { key: 'C', name: '防护有效性 (Control Effectiveness)', desc: '已部署并验证生效的 WAF/FW/EDR/加密脱敏覆盖度（折减项）' },
  ],
  profiles: {
    cve_vuln: { label: '漏洞风险', weights: { T: 0.38, A: 0.25, E: 0.22, B: 0.15, C_discount: 0.22 } },
    code_vuln: { label: '代码审计漏洞', weights: { T: 0.32, A: 0.28, E: 0.18, B: 0.22, C_discount: 0.15 } },
    port_exposure: { label: '高危端口暴露', weights: { T: 0.20, A: 0.25, E: 0.35, B: 0.20, C_discount: 0.18 } },
    weak_password: { label: '弱口令风险', weights: { T: 0.25, A: 0.25, E: 0.30, B: 0.20, C_discount: 0.15 } },
    acl_risk: { label: '防火墙 ACL 风险', weights: { T: 0.18, A: 0.24, E: 0.38, B: 0.20, C_discount: 0.15 } },
    data_baseline: { label: '数据安全基线风险', weights: { T: 0.15, A: 0.22, E: 0.18, B: 0.45, C_discount: 0.25 } },
    attack_behavior: { label: '攻击行为风险', weights: { T: 0.42, A: 0.23, E: 0.15, B: 0.20, C_discount: 0.15 } },
  },
};

function computeRiskScore(riskType, { T, A, E, B, C, notes = [] }) {
  const profile = SCORING_MODEL_SPEC.profiles[riskType] || SCORING_MODEL_SPEC.profiles.cve_vuln;
  const w = profile.weights;
  const raw = T * w.T + A * w.A + E * w.E + B * w.B;
  const controlDiscount = Math.min(raw * 0.35, C * w.C_discount);
  const score = Math.max(5, Math.min(100, Math.round(raw - controlDiscount)));
  let risk_level = 'low';
  let priority = 'P3';
  if (score >= 82) {
    risk_level = 'critical';
    priority = 'P0';
  } else if (score >= 66) {
    risk_level = 'high';
    priority = 'P1';
  } else if (score >= 45) {
    risk_level = 'medium';
    priority = 'P2';
  }
  return {
    score,
    risk_level,
    priority,
    scoring_profile: riskType in SCORING_MODEL_SPEC.profiles ? riskType : 'cve_vuln',
    scoring_explanation: {
      profile_label: profile.label,
      weights: w,
      raw_score: Math.round(raw),
      control_discount: Math.round(controlDiscount),
      notes,
    },
  };
}

function assetCriticalityToA(crit, env) {
  const base = crit === 'P0' ? 95 : crit === 'P1' ? 80 : crit === 'P2' ? 60 : 40;
  return env === 'dev' ? Math.max(30, base - 15) : base;
}

function sensitivityToB(sens, crit) {
  const sScore = sens === 'L4' ? 95 : sens === 'L3' ? 82 : sens === 'L2' ? 60 : 45;
  const cBonus = crit === 'P0' ? 10 : crit === 'P1' ? 5 : 0;
  return Math.min(100, sScore + cBonus);
}

function severityToT(sev, extra = {}) {
  const s = String(sev || '').toLowerCase();
  let t = s === 'critical' ? 90 : s === 'high' ? 76 : s === 'medium' ? 56 : 35;
  if (extra.in_kev) t = Math.min(100, t + 12);
  if (extra.has_poc) t = Math.min(100, t + 8);
  if (extra.epss && Number(extra.epss) >= 0.5) t = Math.min(100, t + 8);
  return t;
}

function makeRiskId(dedupKey) {
  return `risk_${crypto.createHash('sha256').update(dedupKey).digest('hex').slice(0, 14)}`;
}

export async function recalculateUnifiedRisks(pool) {
  // 1. Auto-reopen expired exceptions
  await pool.query(
    `UPDATE unified_risks
     SET status = 'reopened', updated_at = NOW()
     WHERE status = 'accepted_exception' AND exception_expires_at IS NOT NULL AND exception_expires_at < NOW()`
  );

  const [assetsRes, rulesRes, findingsRes, aclRes, baselinesRes, hotspotsRes] = await Promise.all([
    pool.query('SELECT * FROM unified_assets').catch(() => ({ rows: [] })),
    pool.query("SELECT id, product_type, name, cve_id, status FROM defense_rules WHERE status IN ('active','deployed','enabled')").catch(() => ({ rows: [] })),
    pool.query("SELECT * FROM attack_surface_findings WHERE status NOT IN ('resolved','false_positive') LIMIT 200").catch(() => ({ rows: [] })),
    pool.query("SELECT * FROM acl_audit_alerts WHERE status != 'resolved' LIMIT 100").catch(() => ({ rows: [] })),
    pool.query("SELECT * FROM dsc_baselines WHERE status IN ('fail','warn')").catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM intel_hotspots ORDER BY hot_score DESC LIMIT 12').catch(() => ({ rows: [] })),
  ]);

  const assetByUuid = new Map();
  const assetByIp = new Map();
  const assetByName = new Map();
  for (const a of assetsRes.rows) {
    assetByUuid.set(a.asset_uuid, a);
    if (a.primary_ip) assetByIp.set(String(a.primary_ip), a);
    if (a.display_name) assetByName.set(String(a.display_name).toLowerCase(), a);
  }

  const controlsByCve = new Map();
  for (const r of rulesRes.rows) {
    if (r.cve_id) {
      const k = String(r.cve_id).toUpperCase();
      if (!controlsByCve.has(k)) controlsByCve.set(k, []);
      controlsByCve.get(k).push({ id: r.id, product_type: r.product_type, name: r.name, status: r.status });
    }
  }

  async function upsertRisk(candidate) {
    const riskId = makeRiskId(candidate.dedup_key);
    const dueDays = candidate.priority === 'P0' ? 1 : candidate.priority === 'P1' ? 3 : candidate.priority === 'P2' ? 7 : 30;
    const dueAt = new Date(Date.now() + dueDays * 86400 * 1000);
    await pool.query(
      `INSERT INTO unified_risks
         (risk_id, dedup_key, risk_type, title, asset_uuid, asset_name, business_system, source_module, source_ref_id, cve_id,
          score, risk_level, priority, factor_t, factor_a, factor_e, factor_b, factor_c, scoring_profile,
          scoring_explanation_json, evidence_json, existing_controls_json, remediation_advice, owner_name, due_at, status, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20::jsonb,$21::jsonb,$22::jsonb,$23,$24,$25,'open',NOW())
       ON CONFLICT (dedup_key) DO UPDATE SET
         title = EXCLUDED.title,
         asset_uuid = COALESCE(NULLIF(EXCLUDED.asset_uuid, ''), unified_risks.asset_uuid),
         asset_name = COALESCE(NULLIF(EXCLUDED.asset_name, ''), unified_risks.asset_name),
         business_system = COALESCE(NULLIF(EXCLUDED.business_system, ''), unified_risks.business_system),
         score = EXCLUDED.score,
         risk_level = EXCLUDED.risk_level,
         priority = EXCLUDED.priority,
         factor_t = EXCLUDED.factor_t,
         factor_a = EXCLUDED.factor_a,
         factor_e = EXCLUDED.factor_e,
         factor_b = EXCLUDED.factor_b,
         factor_c = EXCLUDED.factor_c,
         scoring_explanation_json = EXCLUDED.scoring_explanation_json,
         existing_controls_json = EXCLUDED.existing_controls_json,
         evidence_json = CASE
           WHEN jsonb_array_length(unified_risks.evidence_json) < 8 THEN
             (SELECT jsonb_agg(DISTINCT elem) FROM jsonb_array_elements(unified_risks.evidence_json || EXCLUDED.evidence_json) AS elem)
           ELSE unified_risks.evidence_json
         END,
         updated_at = NOW()
       WHERE unified_risks.status NOT IN ('closed', 'accepted_exception')`,
      [
        riskId,
        candidate.dedup_key,
        candidate.risk_type,
        candidate.title,
        candidate.asset_uuid || '',
        candidate.asset_name || '',
        candidate.business_system || '',
        candidate.source_module,
        candidate.source_ref_id || '',
        candidate.cve_id || '',
        candidate.score,
        candidate.risk_level,
        candidate.priority,
        candidate.factor_t,
        candidate.factor_a,
        candidate.factor_e,
        candidate.factor_b,
        candidate.factor_c,
        candidate.scoring_profile,
        JSON.stringify(candidate.scoring_explanation || {}),
        JSON.stringify(candidate.evidence || []),
        JSON.stringify(candidate.existing_controls || []),
        candidate.remediation_advice || '',
        candidate.owner_name || '',
        dueAt,
      ]
    );
  }

  let processed = 0;

  // A. Attack Surface Findings -> unified_risks
  for (const f of findingsRes.rows) {
    const asset =
      (f.asset_uuid && assetByUuid.get(f.asset_uuid)) ||
      (f.asset_ip && assetByIp.get(String(f.asset_ip))) ||
      (f.asset_name && assetByName.get(String(f.asset_name).toLowerCase())) ||
      null;
    const isCode = f.source_tool && /(semgrep|sonarqube|sarif|code_audit)/i.test(String(f.source_tool));
    const rType =
      f.finding_type === 'high_risk_port'
        ? 'port_exposure'
        : f.finding_type === 'weak_password'
        ? 'weak_password'
        : isCode
        ? 'code_vuln'
        : 'cve_vuln';
    const cve = String(f.cve_id || '').toUpperCase();
    const controls = cve ? controlsByCve.get(cve) || [] : [];
    const notes = [];
    if (!asset) notes.push('资产未在统一资产库完成归属，重要性按保守默认值估算（待确认）');
    if (controls.length === 0) notes.push('未检测到已验证生效的对应阻断策略（C=0）');
    else notes.push(`已命中 ${controls.length} 条生效防护策略，适度降低紧迫度但需根治修复`);

    const T = severityToT(f.severity);
    const A = asset ? assetCriticalityToA(asset.criticality, asset.env) : 65;
    const E = f.finding_type === 'high_risk_port' || asset?.internet_exposed ? 88 : 58;
    const B = asset ? sensitivityToB(asset.data_sensitivity_max, asset.criticality) : 60;
    const C = controls.length > 0 ? Math.min(80, 40 + controls.length * 15) : 0;
    const scored = computeRiskScore(rType, { T, A, E, B, C, notes });
    const dedupKey = `${rType}:${asset?.asset_uuid || f.asset_ip || f.asset_name || f.id}:${cve || f.port || f.title.slice(0, 48)}`;

    await upsertRisk({
      dedup_key: dedupKey,
      risk_type: rType,
      title: f.title || `${f.finding_type} @ ${f.asset_name || f.asset_ip}`,
      asset_uuid: asset?.asset_uuid || '',
      asset_name: asset?.display_name || f.asset_name || f.asset_ip || '',
      business_system: asset?.business_system || '',
      source_module: 'attack_surface',
      source_ref_id: f.id,
      cve_id: cve,
      ...scored,
      factor_t: T,
      factor_a: A,
      factor_e: E,
      factor_b: B,
      factor_c: C,
      evidence: [{ source: f.source_tool || 'attack_surface', ref_id: f.id, detail: f.description || f.evidence || f.title }],
      existing_controls: controls,
      remediation_advice: f.remediation || '请根据组件版本或端口暴露面安排补丁升级、访问收敛并执行复测验证。',
      owner_name: asset?.owner_name || '',
    });
    processed += 1;
  }

  // B. ACL Audit Alerts -> unified_risks
  for (const a of aclRes.rows) {
    const asset = (a.asset_ip && assetByIp.get(String(a.asset_ip))) || (a.asset_name && assetByName.get(String(a.asset_name).toLowerCase())) || null;
    const T = 65;
    const A = asset ? assetCriticalityToA(asset.criticality, asset.env) : 70;
    const E = 85;
    const B = asset ? sensitivityToB(asset.data_sensitivity_max, asset.criticality) : 65;
    const C = 0;
    const scored = computeRiskScore('acl_risk', { T, A, E, B, C, notes: ['防火墙 ACL 策略存在过粗/冗余或下线残留，需审计收敛'] });
    await upsertRisk({
      dedup_key: `acl_risk:${a.id}`,
      risk_type: 'acl_risk',
      title: `[ACL审计] ${a.summary}`,
      asset_uuid: asset?.asset_uuid || '',
      asset_name: a.asset_name || a.business_system || '防火墙边界',
      business_system: a.business_system || asset?.business_system || '',
      source_module: 'acl_audit',
      source_ref_id: a.id,
      ...scored,
      factor_t: T,
      factor_a: A,
      factor_e: E,
      factor_b: B,
      factor_c: C,
      evidence: [{ source: 'acl_audit', ref_id: a.id, detail: a.summary, affected_rules: a.affected_rule_count }],
      existing_controls: [],
      remediation_advice: '核对受影响防火墙策略申请单，收敛 ANY 源/目的段或下线过期规则并回读验证。',
      owner_name: asset?.owner_name || '网络安全组',
    });
    processed += 1;
  }

  // C. Data Security Baselines (fail/warn) -> unified_risks
  for (const b of baselinesRes.rows) {
    const T = b.status === 'fail' ? 74 : 58;
    const A = b.risk_level === 'high' ? 85 : 68;
    const E = 65;
    const B = b.risk_level === 'high' ? 90 : 72;
    const C = b.status === 'warn' ? 25 : 0;
    const scored = computeRiskScore('data_baseline', { T, A, E, B, C, notes: [`依据标准：${b.standard}，当前基线状态：${b.status.toUpperCase()}`] });
    await upsertRisk({
      dedup_key: `data_baseline:${b.id}`,
      risk_type: 'data_baseline',
      title: `[数安基线] ${b.title}`,
      asset_uuid: '',
      asset_name: b.affected_asset || b.check_domain,
      business_system: '数据安全治理',
      source_module: 'data_security',
      source_ref_id: b.id,
      ...scored,
      factor_t: T,
      factor_a: A,
      factor_e: E,
      factor_b: B,
      factor_c: C,
      evidence: [{ source: 'dsc_baseline', ref_id: b.id, detail: b.detail, standard: b.standard }],
      existing_controls: [],
      remediation_advice: b.remediation || '请按数据安全合规基线整改并重新执行基线扫描验证。',
      owner_name: '平台数据治理',
    });
    processed += 1;
  }

  // D. Top Critical Hot Intel CVEs -> unified_risks (external threat input)
  for (const h of hotspotsRes.rows.slice(0, 6)) {
    const cve = String(h.cve_id || '').toUpperCase();
    if (!cve) continue;
    const controls = controlsByCve.get(cve) || [];
    const T = Math.min(100, Math.max(70, Number(h.hot_score) || 80));
    const A = 72;
    const E = 70;
    const B = 70;
    const C = controls.length > 0 ? Math.min(75, 35 + controls.length * 15) : 0;
    const notes = ['来自外部高热威胁情报，建议排查统一资产库受影响组件版本（待资产指纹全量确认）'];
    if (controls.length) notes.push(`已有 ${controls.length} 条关联防护规则覆盖该 CVE`);
    const scored = computeRiskScore('cve_vuln', { T, A, E, B, C, notes });
    await upsertRisk({
      dedup_key: `cve_vuln:global:${cve}`,
      risk_type: 'cve_vuln',
      title: `[高热情报] ${cve} ${h.title || ''}`.trim().slice(0, 140),
      asset_uuid: '',
      asset_name: h.vendor_product || '全网核心组件排查',
      business_system: '外部高热威胁排查',
      source_module: 'hot_intel',
      source_ref_id: cve,
      cve_id: cve,
      ...scored,
      factor_t: T,
      factor_a: A,
      factor_e: E,
      factor_b: B,
      factor_c: C,
      evidence: [{ source: 'hot_intel', ref_id: cve, detail: `热点分 ${h.hot_score} · ${h.title || ''}` }],
      existing_controls: controls,
      remediation_advice: '核查资产中心受影响组件版本，下发虚拟补丁/检测规则并触发 SOAR 应急处置。',
      owner_name: '应急响应中心',
    });
    processed += 1;
  }

  return { ok: true, processed };
}

export async function listUnifiedRisks(pool, { risk_type = 'all', risk_level = 'all', status = 'active', asset_uuid = '', q = '', limit = 100 } = {}) {
  const { rows } = await pool.query(
    `SELECT * FROM unified_risks ORDER BY CASE status WHEN 'reopened' THEN 1 WHEN 'open' THEN 2 WHEN 'triaging' THEN 3 WHEN 'assigned' THEN 4 WHEN 'mitigating' THEN 5 WHEN 'pending_verification' THEN 6 WHEN 'accepted_exception' THEN 7 ELSE 8 END, score DESC, updated_at DESC`
  );
  const qLow = String(q || '').trim().toLowerCase();
  const filtered = rows.filter((r) => {
    if (risk_type && risk_type !== 'all' && r.risk_type !== risk_type) return false;
    if (risk_level && risk_level !== 'all' && r.risk_level !== risk_level) return false;
    if (status === 'active' && (r.status === 'closed' || r.status === 'accepted_exception')) return false;
    else if (status && status !== 'all' && status !== 'active' && r.status !== status) return false;
    if (asset_uuid && r.asset_uuid !== asset_uuid) return false;
    if (qLow) {
      const hay = `${r.title} ${r.asset_name} ${r.business_system} ${r.cve_id} ${r.risk_id}`.toLowerCase();
      if (!hay.includes(qLow)) return false;
    }
    return true;
  });

  const stats = {
    total: rows.length,
    open: rows.filter((r) => !['closed', 'accepted_exception'].includes(r.status)).length,
    critical: rows.filter((r) => r.risk_level === 'critical' && !['closed', 'accepted_exception'].includes(r.status)).length,
    high: rows.filter((r) => r.risk_level === 'high' && !['closed', 'accepted_exception'].includes(r.status)).length,
    closedVerified: rows.filter((r) => r.status === 'closed').length,
    exceptions: rows.filter((r) => r.status === 'accepted_exception').length,
  };

  return { items: filtered.slice(0, Math.min(300, Number(limit) || 100)), stats, scoringModel: SCORING_MODEL_SPEC };
}

export async function getUnifiedRiskDetail(pool, riskId) {
  const { rows } = await pool.query('SELECT * FROM unified_risks WHERE risk_id = $1', [riskId]);
  if (!rows[0]) return null;
  const risk = rows[0];
  const [assetRes, approvalsRes, runsRes, auditRes] = await Promise.all([
    risk.asset_uuid
      ? pool.query('SELECT * FROM unified_assets WHERE asset_uuid = $1', [risk.asset_uuid])
      : Promise.resolve({ rows: [] }),
    pool.query("SELECT * FROM approval_records WHERE target_id = $1 OR (params_snapshot_json->>'risk_id') = $1 ORDER BY created_at DESC LIMIT 10", [riskId]).catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM workflow_action_runs WHERE risk_id = $1 ORDER BY created_at DESC LIMIT 10', [riskId]).catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM platform_audit_logs WHERE target_id = $1 ORDER BY created_at DESC LIMIT 15', [riskId]).catch(() => ({ rows: [] })),
  ]);
  return {
    risk,
    asset: assetRes.rows[0] || null,
    approvals: approvalsRes.rows,
    actionRuns: runsRes.rows,
    auditHistory: auditRes.rows,
    scoringModel: SCORING_MODEL_SPEC,
  };
}

export async function updateRiskStatus(pool, riskId, payload = {}) {
  const { rows: curRows } = await pool.query('SELECT * FROM unified_risks WHERE risk_id = $1', [riskId]);
  if (!curRows[0]) return null;
  const cur = curRows[0];
  const nextStatus = String(payload.status || cur.status);
  const allowed = ['open', 'triaging', 'assigned', 'mitigating', 'pending_verification', 'accepted_exception', 'reopened', 'closed'];
  if (!allowed.includes(nextStatus)) {
    const err = new Error(`不支持的风险状态：${nextStatus}`);
    err.status = 400;
    throw err;
  }

  // Enforce verification evidence on closing high/critical risks
  if (nextStatus === 'closed') {
    const ev = payload.verification_evidence || {};
    if (!ev.summary && !ev.ref_id) {
      const err = new Error('关闭风险必须提供复测验证依据（verification_evidence.summary 或 ref_id）');
      err.status = 400;
      throw err;
    }
  }
  if (nextStatus === 'accepted_exception') {
    if (!String(payload.exception_reason || '').trim() || !payload.exception_expires_at) {
      const err = new Error('风险例外接受必须填写审批原因与到期日期');
      err.status = 400;
      throw err;
    }
  }

  const nextLevel = ['critical', 'high', 'medium', 'low'].includes(payload.risk_level) ? payload.risk_level : cur.risk_level;
  const nextPriority = ['P0', 'P1', 'P2', 'P3'].includes(payload.priority) ? payload.priority : cur.priority;
  const { rows } = await pool.query(
    `UPDATE unified_risks
     SET status = $1,
         risk_level = $2,
         priority = $3,
         owner_name = COALESCE(NULLIF($4, ''), owner_name),
         exception_reason = CASE WHEN $1 = 'accepted_exception' THEN $5 ELSE exception_reason END,
         exception_expires_at = CASE WHEN $1 = 'accepted_exception' THEN $6::timestamptz ELSE exception_expires_at END,
         verification_evidence_json = CASE WHEN $1 = 'closed' THEN $7::jsonb ELSE verification_evidence_json END,
         closed_at = CASE WHEN $1 = 'closed' THEN NOW() ELSE closed_at END,
         updated_at = NOW()
     WHERE risk_id = $8 RETURNING *`,
    [
      nextStatus,
      nextLevel,
      nextPriority,
      String(payload.owner_name || ''),
      String(payload.exception_reason || ''),
      payload.exception_expires_at || null,
      JSON.stringify(payload.verification_evidence || {}),
      riskId,
    ]
  );
  return { before: cur, after: rows[0] };
}
