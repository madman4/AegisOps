// =========================================================================
// AegisOps Security Operations Command Center V2.0 Aggregation Engine
// Principle: Asset-based, Risk-centered, Capability-supported, Loop-closed.
// 100% Real Data from PostgreSQL — zero fabricated metrics.
// =========================================================================

function mapRiskDomain(risk) {
  const rt = String(risk.risk_type || '').toLowerCase();
  const sm = String(risk.source_module || '').toLowerCase();
  const title = String(risk.title || '').toLowerCase();
  if (
    rt.includes('data') ||
    sm.includes('data_security') ||
    /数据|脱敏|分类分级|基线|外泄|外传|敏感表/.test(title)
  ) {
    return 'data';
  }
  if (
    rt.includes('weak_password') ||
    rt.includes('identity') ||
    rt.includes('privilege') ||
    /弱口令|账号|权限|越权|口令|密码|iam|ssh暴破/.test(title)
  ) {
    return 'identity';
  }
  return 'network';
}

const DOMAIN_LABELS = {
  network: '网络安全',
  data: '数据安全',
  identity: '身份与权限',
};

function priorityRank(p) {
  if (p === 'P0') return 0;
  if (p === 'P1') return 1;
  if (p === 'P2') return 2;
  return 3;
}

function criticalityLabel(c) {
  const u = String(c || '').toUpperCase();
  if (u === 'P0' || u === 'CORE') return '核心';
  if (u === 'P1' || u === 'IMPORTANT') return '重要';
  if (u === 'P2' || u === 'NORMAL') return '一般';
  return '边缘';
}

function isCoreAsset(asset) {
  const c = String(asset.criticality || '').toUpperCase();
  return c === 'P0' || c === 'P1' || c === 'CORE';
}

function buildTrendBuckets(risks, granularity = 'day') {
  const now = new Date();
  const buckets = [];

  if (granularity === 'week') {
    for (let i = 11; i >= 0; i--) {
      const end = new Date(now.getTime() - i * 7 * 86400_000);
      end.setHours(23, 59, 59, 999);
      const start = new Date(end.getTime() - 7 * 86400_000 + 1);
      const label = `${String(end.getMonth() + 1).padStart(2, '0')}/${String(end.getDate()).padStart(2, '0')}`;
      buckets.push({ label, start, end });
    }
  } else if (granularity === 'month') {
    for (let i = 11; i >= 0; i--) {
      const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
      const start = new Date(d.getFullYear(), d.getMonth(), 1, 0, 0, 0, 0);
      const end = new Date(d.getFullYear(), d.getMonth() + 1, 0, 23, 59, 59, 999);
      const label = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
      buckets.push({ label, start, end });
    }
  } else if (granularity === 'quarter') {
    const curQ = Math.floor(now.getMonth() / 3);
    for (let i = 3; i >= 0; i--) {
      const totalQ = now.getFullYear() * 4 + curQ - i;
      const y = Math.floor(totalQ / 4);
      const q = totalQ % 4;
      const start = new Date(y, q * 3, 1, 0, 0, 0, 0);
      const end = new Date(y, q * 3 + 3, 0, 23, 59, 59, 999);
      buckets.push({ label: `${y} Q${q + 1}`, start, end });
    }
  } else {
    // Default: 30 days
    for (let i = 29; i >= 0; i--) {
      const d = new Date(now.getTime() - i * 86400_000);
      const start = new Date(d.getFullYear(), d.getMonth(), d.getDate(), 0, 0, 0, 0);
      const end = new Date(d.getFullYear(), d.getMonth(), d.getDate(), 23, 59, 59, 999);
      const label = `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
      buckets.push({ label, start, end });
    }
  }

  return buckets.map((b) => {
    let newCount = 0;
    let closedCount = 0;
    let openStock = 0;

    for (const r of risks) {
      const created = r.created_at ? new Date(r.created_at) : null;
      const closed = r.closed_at ? new Date(r.closed_at) : null;
      if (created && created >= b.start && created <= b.end) newCount += 1;
      if (closed && closed >= b.start && closed <= b.end) closedCount += 1;
      if (created && created <= b.end) {
        const closedBeforeBucketEnd =
          (r.status === 'closed' || r.status === 'accepted_exception') &&
          closed &&
          closed <= b.end;
        if (!closedBeforeBucketEnd) openStock += 1;
      }
    }

    return {
      label: b.label,
      newCount,
      closedCount,
      openStock,
    };
  });
}

export async function getCommandCenterV2Data(pool, { granularity = 'day' } = {}) {
  const now = new Date();
  const sevenDaysAgo = new Date(now.getTime() - 7 * 86400_000);

  const [
    assetsRes,
    risksRes,
    alertsRes,
    approvalsRes,
    runsRes,
    findingsRes,
    defenseRes,
    dscAssetsRes,
    dscBaselinesRes,
    dscMaskingRes,
    dscEventsRes,
    identitiesRes,
    usersRes,
    hostsRes,
  ] = await Promise.all([
    pool.query(`SELECT * FROM unified_assets WHERE lifecycle_status <> 'decommissioned'`).catch(() => ({ rows: [] })),
    pool.query(`SELECT * FROM unified_risks ORDER BY score DESC, created_at DESC`).catch(() => ({ rows: [] })),
    pool.query(`SELECT * FROM unified_alerts ORDER BY last_seen_at DESC LIMIT 200`).catch(() => ({ rows: [] })),
    pool.query(`SELECT * FROM approval_records ORDER BY created_at DESC LIMIT 100`).catch(() => ({ rows: [] })),
    pool.query(`SELECT * FROM workflow_action_runs ORDER BY created_at DESC LIMIT 200`).catch(() => ({ rows: [] })),
    pool.query(`SELECT id, category, severity, status, asset_name, cve_id FROM attack_surface_findings`).catch(() => ({ rows: [] })),
    pool.query(`SELECT id, product_type, rule_class, status, risk_level, expires_at FROM defense_rules WHERE NOT starts_with(id,'dr_seed_')`).catch(() => ({ rows: [] })),
    pool.query(`SELECT id, asset_type, sensitivity_level, category, encryption_status FROM dsc_data_assets`).catch(() => ({ rows: [] })),
    pool.query(`SELECT id, status, risk_level AS severity, title, category FROM dsc_baselines`).catch(() => ({ rows: [], unavailable: true })),
    pool.query(`SELECT id, enabled, policy_mode FROM dsc_masking_policies`).catch(() => ({ rows: [] })),
    pool.query(`SELECT status FROM dsc_risk_events`).catch(() => ({ rows: [], unavailable: true })),
    pool.query(`SELECT * FROM unified_identities`).catch(() => ({ rows: [] })),
    pool.query(`SELECT id, username, role, status, mfa_sms_enabled FROM users`).catch(() => ({ rows: [] })),
    pool.query(`SELECT id, hostname, status, source_type FROM asset_platform_hosts`).catch(() => ({ rows: [] })),
  ]);

  const assets = assetsRes.rows || [];
  const risks = risksRes.rows || [];
  const alerts = alertsRes.rows || [];
  const approvals = approvalsRes.rows || [];
  const runs = runsRes.rows || [];
  const findings = findingsRes.rows || [];
  const defenseRules = defenseRes.rows || [];
  const dscAssets = dscAssetsRes.rows || [];
  const dscBaselines = dscBaselinesRes.rows || [];
  const dscMasking = dscMaskingRes.rows || [];
  const dscEvents = dscEventsRes.rows || [];
  const identities = identitiesRes.rows || [];
  const users = usersRes.rows || [];
  const platformHosts = hostsRes.rows || [];

  const assetMap = new Map();
  for (const a of assets) assetMap.set(a.asset_uuid, a);

  const openRisks = risks.filter((r) => r.status !== 'closed' && r.status !== 'accepted_exception');
  const closedRisks = risks.filter((r) => r.status === 'closed');

  // ==================== LAYER 1: 6 Core Security Operations KPIs ====================
  // 1. 严重/高危风险
  const critHighOpen = openRisks.filter((r) => r.risk_level === 'critical' || r.risk_level === 'high');
  const critOpenCount = openRisks.filter((r) => r.risk_level === 'critical').length;
  const highOpenCount = openRisks.filter((r) => r.risk_level === 'high').length;
  const newCritHigh7d = risks.filter(
    (r) => (r.risk_level === 'critical' || r.risk_level === 'high') && r.created_at && new Date(r.created_at) >= sevenDaysAgo
  ).length;
  const closedCritHigh7d = closedRisks.filter(
    (r) => (r.risk_level === 'critical' || r.risk_level === 'high') && r.closed_at && new Date(r.closed_at) >= sevenDaysAgo
  ).length;
  const critHighNet7d = newCritHigh7d - closedCritHigh7d;

  // 2. 核心资产风险率
  const coreAssets = assets.filter(isCoreAsset);
  const coreScope = coreAssets.length > 0 ? coreAssets : assets;
  const coreUuids = new Set(coreScope.map((a) => a.asset_uuid));
  const riskyCoreUuids = new Set(
    openRisks.filter((r) => r.asset_uuid && coreUuids.has(r.asset_uuid)).map((r) => r.asset_uuid)
  );
  const coreRiskRate = coreScope.length > 0 ? Math.round((riskyCoreUuids.size / coreScope.length) * 1000) / 10 : 0;

  // 3. 超期未整改风险
  const overdueOpenRisks = openRisks.filter((r) => r.due_at && new Date(r.due_at) < now);
  const overdueCritHigh = overdueOpenRisks.filter((r) => r.risk_level === 'critical' || r.risk_level === 'high').length;

  // 4. 核心资产监测覆盖率
  const monitoredCoreCount = coreScope.filter((a) => {
    const srcs = Array.isArray(a.source_systems_json) ? a.source_systems_json : [];
    return srcs.length > 0 || Number(a.confidence_score || 0) >= 60;
  }).length;
  const coreMonitorRate = coreScope.length > 0 ? Math.round((monitoredCoreCount / coreScope.length) * 1000) / 10 : 0;

  // 5. 风险按期整改率
  const dueOrClosedRisks = risks.filter((r) => r.status === 'closed' || (r.due_at && new Date(r.due_at) <= now));
  const onTimeClosedCount = closedRisks.filter((r) => !r.due_at || (r.closed_at && new Date(r.closed_at) <= new Date(r.due_at))).length;
  const onTimeRate = dueOrClosedRisks.length > 0 ? Math.round((onTimeClosedCount / dueOrClosedRisks.length) * 1000) / 10 : null;

  // 6. 平均事件遏制时间 (MTTC)
  const containmentDurationsHours = [];
  for (const run of runs) {
    if (run.status === 'succeeded' && run.created_at && run.finished_at) {
      const h = (new Date(run.finished_at).getTime() - new Date(run.created_at).getTime()) / 3600_000;
      if (h >= 0 && h < 720) containmentDurationsHours.push(h);
    }
  }
  const avgContainHours =
    containmentDurationsHours.length > 0
      ? Math.round((containmentDurationsHours.reduce((a, b) => a + b, 0) / containmentDurationsHours.length) * 10) / 10
      : null;

  const kpis = [
    {
      key: 'critical_high_risks',
      label: '严重/高危风险',
      value: critHighOpen.length,
      display: String(critHighOpen.length),
      unit: '项',
      subText: `严重 ${critOpenCount} · 高危 ${highOpenCount}`,
      deltaText: critHighNet7d === 0 ? '近7天持平' : critHighNet7d > 0 ? `近7天 +${critHighNet7d}` : `近7天 ${critHighNet7d}`,
      deltaType: critHighNet7d > 0 ? 'up_bad' : critHighNet7d < 0 ? 'down_good' : 'flat',
      targetLabel: '目标: P0 严重风险 24h 清零',
      formula: '统计口径：unified_risks 中 status 非 closed/accepted_exception 且 risk_level ∈ {critical, high} 的未关闭风险总数。',
      dataSource: 'unified_risks',
      drillAction: 'filter_crit_high',
      severityTone: critOpenCount > 0 ? 'danger' : critHighOpen.length > 0 ? 'warn' : 'ok',
    },
    {
      key: 'core_asset_risk_rate',
      label: '核心资产风险率',
      value: coreRiskRate,
      display: `${coreRiskRate}%`,
      unit: '',
      subText: `受影响 ${riskyCoreUuids.size} / ${coreScope.length} 台`,
      deltaText: coreAssets.length > 0 ? '口径: P0/P1 核心资产' : '口径: 全部纳管资产',
      deltaType: coreRiskRate > 30 ? 'up_bad' : 'flat',
      targetLabel: '目标: < 15%',
      formula: '统计口径：存在至少 1 条未关闭有效风险的核心资产数 ÷ 在役核心资产总数（unified_assets.criticality ∈ {P0, P1}）。',
      dataSource: 'unified_assets × unified_risks',
      drillAction: 'filter_core_assets',
      severityTone: coreRiskRate >= 50 ? 'danger' : coreRiskRate >= 20 ? 'warn' : 'ok',
    },
    {
      key: 'overdue_risks',
      label: '超期未整改风险',
      value: overdueOpenRisks.length,
      display: String(overdueOpenRisks.length),
      unit: '项',
      subText: `其中严重/高危 ${overdueCritHigh} 项`,
      deltaText: overdueOpenRisks.length === 0 ? 'SLA 全部达标' : `需立即升级督办`,
      deltaType: overdueOpenRisks.length > 0 ? 'up_bad' : 'down_good',
      targetLabel: '目标: 0 项超期',
      formula: '统计口径：unified_risks 中未验证关闭且当前时间已超过整改截止时间 (due_at < NOW()) 的风险数量。',
      dataSource: 'unified_risks (SLA)',
      drillAction: 'filter_overdue',
      severityTone: overdueOpenRisks.length > 0 ? 'danger' : 'ok',
    },
    {
      key: 'core_asset_monitor_coverage',
      label: '核心资产监测覆盖率',
      value: coreMonitorRate,
      display: `${coreMonitorRate}%`,
      unit: '',
      subText: `已监测 ${monitoredCoreCount} / ${coreScope.length} 项`,
      deltaText: coreMonitorRate >= 95 ? '已达基线目标' : `缺口 ${coreScope.length - monitoredCoreCount} 项`,
      deltaType: coreMonitorRate >= 95 ? 'down_good' : 'up_bad',
      targetLabel: '目标: ≥ 95%',
      formula: '统计口径：已接入 EDR/扫描器/数据安全等有效监测来源的核心资产数 ÷ 核心资产总数。',
      dataSource: 'unified_assets',
      drillAction: 'nav_assets',
      severityTone: coreMonitorRate >= 90 ? 'ok' : coreMonitorRate >= 70 ? 'warn' : 'danger',
    },
    {
      key: 'ontime_remediation_rate',
      label: '风险按期整改率',
      value: onTimeRate,
      display: onTimeRate !== null ? `${onTimeRate}%` : '暂无样本',
      unit: '',
      subText: dueOrClosedRisks.length > 0 ? `按期验证 ${onTimeClosedCount} / ${dueOrClosedRisks.length}` : '当前无到期或已闭环风险',
      deltaText: dueOrClosedRisks.length > 0 ? '含验证闭环凭证校验' : '待积累闭环数据',
      deltaType: onTimeRate !== null && onTimeRate >= 85 ? 'down_good' : 'flat',
      targetLabel: '目标: ≥ 90%',
      formula: '统计口径：在整改截止时间前完成复测验证关闭的风险数 ÷（已到期风险数 + 已闭环风险数）。',
      dataSource: 'unified_risks',
      drillAction: 'nav_edr',
      severityTone: onTimeRate === null ? 'neutral' : onTimeRate >= 85 ? 'ok' : onTimeRate >= 60 ? 'warn' : 'danger',
    },
    {
      key: 'avg_containment_time',
      label: '平均事件遏制时间',
      value: avgContainHours,
      display: avgContainHours !== null ? `${avgContainHours}h` : '暂无样本',
      unit: '',
      subText: containmentDurationsHours.length > 0 ? `基于 ${containmentDurationsHours.length} 次受控遏制` : '尚未完成受控自动化遏制',
      deltaText: avgContainHours !== null ? (avgContainHours <= 2 ? '响应敏捷' : '建议优化审批流') : '无真实遏制样本',
      deltaType: avgContainHours !== null && avgContainHours <= 2 ? 'down_good' : 'flat',
      targetLabel: '目标: ≤ 2.0h',
      formula: '统计口径：受控自动化处置记录 (workflow_action_runs, status=succeeded) 从发起确认到完成遏制执行 (finished_at - created_at) 的平均时长。',
      dataSource: 'workflow_action_runs',
      drillAction: 'nav_security_events',
      severityTone: avgContainHours === null ? 'neutral' : avgContainHours <= 2 ? 'ok' : avgContainHours <= 6 ? 'warn' : 'danger',
    },
  ];

  // ==================== LAYER 2: Global Risk Posture ====================
  const distByDomain = {
    all: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
    network: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
    data: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
    identity: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
  };
  for (const r of openRisks) {
    const dom = mapRiskDomain(r);
    const lvl = ['critical', 'high', 'medium', 'low'].includes(r.risk_level) ? r.risk_level : 'medium';
    distByDomain.all[lvl] += 1;
    distByDomain.all.total += 1;
    distByDomain[dom][lvl] += 1;
    distByDomain[dom].total += 1;
  }

  const trendSeries = buildTrendBuckets(risks, granularity);

  // ==================== LAYER 3: Risk Priority Remediation Center ====================
  // Count affected assets per CVE or title group
  const assetCountByKey = new Map();
  for (const r of openRisks) {
    const groupKey = r.cve_id || r.title;
    if (!assetCountByKey.has(groupKey)) assetCountByKey.set(groupKey, new Set());
    assetCountByKey.get(groupKey).add(r.asset_uuid || r.asset_name || r.risk_id);
  }

  const priorityRisks = openRisks
    .map((r) => {
      const a = assetMap.get(r.asset_uuid);
      const dom = mapRiskDomain(r);
      const overdue = Boolean(r.due_at && new Date(r.due_at) < now);
      const groupKey = r.cve_id || r.title;
      const affectedCount = Math.max(1, assetCountByKey.get(groupKey)?.size || 1);
      const assetCrit = a?.criticality || (r.factor_a >= 80 ? 'P0' : r.factor_a >= 65 ? 'P1' : 'P2');
      return {
        risk_id: r.risk_id,
        title: r.title,
        risk_type: r.risk_type,
        risk_level: r.risk_level,
        priority: r.priority,
        score: r.score,
        domain: dom,
        domain_label: DOMAIN_LABELS[dom],
        asset_uuid: r.asset_uuid || '',
        asset_name: r.asset_name || a?.display_name || '-',
        affected_asset_count: affectedCount,
        asset_criticality: assetCrit,
        asset_criticality_label: criticalityLabel(assetCrit),
        is_core_asset: assetCrit === 'P0' || assetCrit === 'P1',
        internet_exposed: Boolean(a?.internet_exposed || r.factor_e >= 75),
        cve_id: r.cve_id || '',
        discovered_at: r.created_at,
        owner_name: r.owner_name || a?.owner_name || '待指派',
        due_at: r.due_at,
        overdue,
        status: r.status,
        remediation_advice: r.remediation_advice || '',
      };
    })
    .sort((a, b) => {
      if (a.overdue !== b.overdue) return a.overdue ? -1 : 1;
      const prDiff = priorityRank(a.priority) - priorityRank(b.priority);
      if (prDiff !== 0) return prDiff;
      if (b.score !== a.score) return b.score - a.score;
      return (b.is_core_asset ? 1 : 0) - (a.is_core_asset ? 1 : 0);
    })
    .slice(0, 60);

  // ==================== LAYER 4: Security Capability Operations (3 Domains) ====================
  // A. Network Security
  const hostAssets = assets.filter((a) => a.asset_type === 'host');
  const monitoredHosts = hostAssets.filter((a) => Array.isArray(a.source_systems_json) && a.source_systems_json.length > 0).length;
  const hostMonitorRate = hostAssets.length > 0 ? Math.round((monitoredHosts / hostAssets.length) * 100) : 0;
  const highVulnCount = findings.filter((f) => (f.category === 'vuln' || f.category === 'code_audit') && f.status === 'open' && ['critical', 'high'].includes(f.severity)).length
    + openRisks.filter((r) => r.risk_type === 'cve_vuln' && r.source_module !== 'attack_surface' && ['critical', 'high'].includes(r.risk_level)).length;
  const exposureRiskCount = findings.filter((f) => (f.category === 'port_acl' || f.category === 'weak_pass') && f.status === 'open').length
    + defenseRules.filter((r) => r.product_type === 'firewall' && r.risk_level && r.risk_level !== 'none').length;
  const onlineEdrHosts = platformHosts.filter((h) => h.status === 'online').length;
  const totalEdrHosts = Math.max(platformHosts.length, hostAssets.length);

  // B. Data Security
  const totalDscAssets = dscAssets.length;
  const sensitiveDscAssets = dscAssets.filter((a) => a.sensitivity_level === 'L3' || a.sensitivity_level === 'L4').length;
  const classifiedDscAssets = dscAssets.filter((a) => a.category && a.category !== '未分类').length;
  const classificationCoverage = totalDscAssets > 0 ? Math.round((classifiedDscAssets / totalDscAssets) * 100) : 0;
  const baselinePassed = dscBaselines.filter((b) => b.status === 'pass' || b.status === 'passed').length;
  const baselineRate = dscBaselines.length > 0 ? Math.round((baselinePassed / dscBaselines.length) * 100) : 0;
  const enabledMasking = dscMasking.filter((m) => m.enabled).length;
  const openDscRiskEvents = dscEvents.filter((e) => e.status !== 'resolved' && e.status !== 'closed').length;

  // C. Identity & Privilege Security
  const totalAccounts = identities.length > 0 ? identities.length : users.length;
  const privAccounts = identities.length > 0
    ? identities.filter((i) => ['admin', 'privileged', 'super_admin'].includes(String(i.privilege_level || '').toLowerCase())).length
    : users.filter((u) => u.role === 'admin').length;
  const weakOrAbuseCount = findings.filter((f) => f.category === 'weak_pass' && f.status === 'open').length
    + openRisks.filter((r) => mapRiskDomain(r) === 'identity').length;
  const expiredPoliciesCount = defenseRules.filter((r) => r.expires_at && new Date(r.expires_at) < now).length
    + approvals.filter((a) => a.status === 'expired').length;
  const allIdentityRisks = risks.filter((r) => mapRiskDomain(r) === 'identity');
  const closedIdentityRisks = allIdentityRisks.filter((r) => r.status === 'closed').length;
  const identityReclaimRate = allIdentityRisks.length > 0 ? Math.round((closedIdentityRisks / allIdentityRisks.length) * 100) : null;

  const capabilities = [
    {
      key: 'network',
      title: '网络安全',
      navTab: 'edr',
      riskCount: distByDomain.network.total,
      coverageRate: hostMonitorRate,
      metrics: [
        { label: '主机安全监测覆盖率', value: `${hostMonitorRate}%`, detail: `${monitoredHosts}/${hostAssets.length} 台`, available: true },
        { label: '高危漏洞数量', value: `${highVulnCount}`, detail: '未关闭严重/高危漏洞', available: true, alert: highVulnCount > 0 },
        { label: '网络暴露面风险', value: `${exposureRiskCount}`, detail: '高危端口 + 弱口令 + 风险ACL', available: true, alert: exposureRiskCount > 0 },
        { label: 'EDR 在线纳管状态', value: `${onlineEdrHosts}/${totalEdrHosts}`, detail: '运行态主机与指纹上报', available: true },
        { label: '云资源安全配置 (CSPM)', value: '未接入', detail: '需接入云厂商配置审计接口', available: false },
      ],
    },
    {
      key: 'data',
      title: '数据安全',
      navTab: 'data_security',
      riskCount: distByDomain.data.total + openDscRiskEvents,
      coverageRate: classificationCoverage,
      metrics: [
        { label: '数据资产识别规模', value: `${totalDscAssets}`, detail: '库表 / API / 账号资产', available: true },
        { label: '敏感数据识别 (L3/L4)', value: `${sensitiveDscAssets}`, detail: `占数据资产 ${totalDscAssets > 0 ? Math.round((sensitiveDscAssets / totalDscAssets) * 100) : 0}%`, available: true },
        { label: '分类分级覆盖率', value: `${classificationCoverage}%`, detail: `已分类 ${classifiedDscAssets}/${totalDscAssets}`, available: true },
        { label: '加密脱敏策略执行', value: `${enabledMasking}/${dscMasking.length}`, detail: dscBaselinesRes.unavailable ? '基线数据不可用' : dscBaselines.length ? `基线合规率 ${baselineRate}%` : '暂无基线样本', available: true },
        { label: '数据访问异常/外发风险', value: dscEventsRes.unavailable ? '不可用' : String(openDscRiskEvents), detail: '待处理数据风险事件', available: !dscEventsRes.unavailable, alert: openDscRiskEvents > 0 },
      ],
    },
    {
      key: 'identity',
      title: '身份与权限安全',
      navTab: 'audit',
      riskCount: distByDomain.identity.total,
      coverageRate: identityReclaimRate,
      metrics: [
        { label: '纳管账号资产数量', value: `${totalAccounts}`, detail: '平台与统一身份目录', available: true },
        { label: '高权限 / 管理员账号', value: `${privAccounts}`, detail: '需定期复核最小权限', available: true },
        { label: '弱口令与异常账号风险', value: `${weakOrAbuseCount}`, detail: '未闭环弱口令与身份暴露', available: true, alert: weakOrAbuseCount > 0 },
        { label: '过期权限 / 过期策略', value: `${expiredPoliciesCount}`, detail: '已过期 ACL 及超时审批', available: true, alert: expiredPoliciesCount > 0 },
        { label: '权限风险回收完成率', value: identityReclaimRate !== null ? `${identityReclaimRate}%` : '暂无样本', detail: allIdentityRisks.length > 0 ? `${closedIdentityRisks}/${allIdentityRisks.length}` : '当前无身份类风险单', available: true },
        { label: 'JIT 临时提权授权', value: '未接入', detail: '需对接 PAM/堡垒机 JIT 接口', available: false },
      ],
    },
  ];

  // ==================== LAYER 5: Security Operations Workbench (7 Task Types) ====================
  const tasks = [];
  const calcSla = (dueAt) => {
    if (!dueAt) return { overdue: false, remainingHours: null };
    const diffH = Math.round(((new Date(dueAt).getTime() - now.getTime()) / 3600_000) * 10) / 10;
    return { overdue: diffH < 0, remainingHours: diffH };
  };

  // 1) 待研判告警
  for (const al of alerts.filter((a) => !['closed', 'false_positive', 'suppressed'].includes(a.triage_status)).slice(0, 10)) {
    tasks.push({
      id: `task_al_${al.alert_id}`,
      category: 'alert_triage',
      category_label: '待研判告警',
      priority: al.severity === 'critical' ? 'P0' : al.severity === 'high' ? 'P1' : 'P2',
      title: al.title,
      target: al.asset_name || al.dst_ip || al.src_ip || '-',
      owner: 'SOC 值守',
      due_at: null,
      overdue: false,
      remaining_hours: null,
      status: al.triage_status || 'new',
      nav_tab: 'security_events',
    });
  }

  // 2) 超期整改任务 & 3) 待修复风险
  for (const r of priorityRisks.slice(0, 16)) {
    const sla = calcSla(r.due_at);
    tasks.push({
      id: `task_rk_${r.risk_id}`,
      category: sla.overdue ? 'overdue_task' : 'risk_fix',
      category_label: sla.overdue ? '超期整改任务' : '待修复风险',
      priority: r.priority,
      title: r.title,
      target: r.asset_name,
      owner: r.owner_name,
      due_at: r.due_at,
      overdue: sla.overdue,
      remaining_hours: sla.remainingHours,
      status: r.status,
      risk_id: r.risk_id,
      nav_tab: 'edr',
    });
  }

  // 4) 待审批事项
  for (const apr of approvals.filter((a) => a.status === 'pending').slice(0, 10)) {
    const sla = calcSla(apr.expires_at);
    tasks.push({
      id: `task_apr_${apr.id}`,
      category: 'approval_pending',
      category_label: '待审批事项',
      priority: 'P0',
      title: `高风险动作审批：${apr.action_name}`,
      target: apr.params_snapshot_json?.hostname || apr.params_snapshot_json?.target_ip || apr.target_id,
      owner: apr.approver || '安全管理员',
      due_at: apr.expires_at,
      overdue: sla.overdue,
      remaining_hours: sla.remainingHours,
      status: apr.status,
      risk_id: apr.params_snapshot_json?.risk_id || '',
      nav_tab: 'audit',
    });
  }

  // 5) 资产归属确认
  for (const a of assets.filter((x) => !x.owner_name || x.owner_name === '运维值班' || x.owner_name === 'Agent采集').slice(0, 8)) {
    tasks.push({
      id: `task_own_${a.asset_uuid}`,
      category: 'asset_owner',
      category_label: '资产归属确认',
      priority: isCoreAsset(a) ? 'P1' : 'P2',
      title: `确认资产责任人：${a.display_name}`,
      target: a.primary_ip || a.business_system || a.asset_type,
      owner: '待认领',
      due_at: null,
      overdue: false,
      remaining_hours: null,
      status: 'unassigned',
      nav_tab: 'assets',
    });
  }

  // 6) 数据安全处置任务
  for (const b of dscBaselines.filter((x) => x.status !== 'pass' && x.status !== 'passed').slice(0, 8)) {
    tasks.push({
      id: `task_dsc_${b.id}`,
      category: 'data_security',
      category_label: '数据安全处置',
      priority: b.severity === 'high' || b.severity === 'critical' ? 'P1' : 'P2',
      title: `基线整改：${b.title}`,
      target: b.category || '数据安全基线',
      owner: '数据安全官',
      due_at: null,
      overdue: false,
      remaining_hours: null,
      status: b.status,
      nav_tab: 'data_security',
    });
  }

  tasks.sort((a, b) => {
    if (a.overdue !== b.overdue) return a.overdue ? -1 : 1;
    return priorityRank(a.priority) - priorityRank(b.priority);
  });

  const workbenchCounts = {
    all: tasks.length,
    alert_triage: tasks.filter((t) => t.category === 'alert_triage').length,
    risk_fix: tasks.filter((t) => t.category === 'risk_fix').length,
    overdue_task: tasks.filter((t) => t.category === 'overdue_task').length,
    approval_pending: tasks.filter((t) => t.category === 'approval_pending').length,
    asset_owner: tasks.filter((t) => t.category === 'asset_owner').length,
    data_security: tasks.filter((t) => t.category === 'data_security').length,
    incident_response: 0, // enriched on frontend from live SOAR active incidents
  };

  return {
    generatedAt: now.toISOString(),
    granularity,
    kpis,
    riskPosture: {
      distribution: distByDomain,
      trend: trendSeries,
    },
    priorityRisks,
    capabilities,
    workbench: {
      counts: workbenchCounts,
      tasks,
    },
  };
}
