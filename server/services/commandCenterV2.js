import { dashboardMetrics, hasEdr } from './dashboardMetrics.js';
import { getOrgAssetTree } from './orgAssetTreeEngine.js';
import { getActiveRoleOwnerMap } from './workflowDispatchEngine.js';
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

function buildTrendBuckets(now, granularity) {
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

  buckets[buckets.length - 1].end = now;
  return buckets;
}

function buildTrend(risks, buckets) {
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
  const buckets = buildTrendBuckets(now, granularity);
  const start = buckets[0].start;
  const previous = new Date(start.getTime() - (now - start) - 1);
  const inPeriod = date => new Date(date) >= start && new Date(date) <= now;
  const inPrevious = date => new Date(date) >= previous && new Date(date) < start;

  const [
    assetsRes,
    risksRes,
    alertsRes,
    approvalsRes,
    eventsRes,
    aclRes,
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
    pool.query(`SELECT * FROM unified_alerts WHERE last_seen_at BETWEEN $1 AND $2 ORDER BY last_seen_at DESC LIMIT 200`, [start, now]).catch(() => ({ rows: [] })),
    pool.query(`SELECT * FROM approval_records WHERE created_at BETWEEN $1 AND $2 ORDER BY created_at DESC LIMIT 100`, [start, now]).catch(() => ({ rows: [] })),
    pool.query(`SELECT occurred_at, status FROM security_events WHERE occurred_at BETWEEN $1 AND $2`, [previous, now]),
    pool.query(`SELECT 'acl_audit' AS category, status, created_at FROM acl_audit_alerts WHERE created_at BETWEEN $1 AND $2`, [previous, now]),
    pool.query(`SELECT category, severity, status, created_at FROM attack_surface_findings WHERE created_at BETWEEN $1 AND $2`, [previous, now]),
    pool.query(`SELECT id, product_type, rule_class, status, risk_level, expires_at FROM defense_rules WHERE NOT starts_with(id,'dr_seed_')`).catch(() => ({ rows: [] })),
    pool.query(`SELECT id, asset_type, sensitivity_level, category, encryption_status FROM dsc_data_assets`).catch(() => ({ rows: [] })),
    pool.query(`SELECT id, status, risk_level AS severity, title, category FROM dsc_baselines`).catch(() => ({ rows: [], unavailable: true })),
    pool.query(`SELECT id, enabled, policy_mode FROM dsc_masking_policies`).catch(() => ({ rows: [] })),
    pool.query(`SELECT status FROM dsc_risk_events`).catch(() => ({ rows: [], unavailable: true })),
    pool.query(`SELECT * FROM unified_identities`).catch(() => ({ rows: [] })),
    pool.query(`SELECT id, username, role, status, mfa_sms_enabled FROM users`).catch(() => ({ rows: [] })),
    pool.query(`SELECT status, source_type, created_at FROM asset_platform_hosts WHERE created_at <= $1`, [now]),
  ]);

  const assets = assetsRes.rows || [];
  const risks = risksRes.rows.filter(r => inPeriod(r.created_at));
  const alerts = alertsRes.rows || [];
  const approvals = approvalsRes.rows || [];
  const records = [...findingsRes.rows, ...aclRes.rows];
  const findings = findingsRes.rows.filter(f => inPeriod(f.created_at));
  const defenseRules = defenseRes.rows || [];
  const dscAssets = dscAssetsRes.rows || [];
  const dscBaselines = dscBaselinesRes.rows || [];
  const dscMasking = dscMaskingRes.rows || [];
  const dscEvents = dscEventsRes.rows || [];
  const identities = identitiesRes.rows || [];
  const users = usersRes.rows || [];
  const platformHosts = hostsRes.rows || [];

  const ownerMap = await getActiveRoleOwnerMap(pool);
  const assetMap = new Map();
  for (const a of assets) assetMap.set(a.asset_uuid, a);

  const openRisks = risks.filter((r) => r.status !== 'closed' && r.status !== 'accepted_exception');
  const { kpis, governance } = dashboardMetrics(
    [records.filter(r => inPeriod(r.created_at)), eventsRes.rows.filter(e => inPeriod(e.occurred_at)), platformHosts],
    [records.filter(r => inPrevious(r.created_at)), eventsRes.rows.filter(e => inPrevious(e.occurred_at)),
      platformHosts.filter(h => new Date(h.created_at) < start)],
  );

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

  const trendSeries = buildTrend(risksRes.rows, buckets);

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
        owner_name: ownerMap.resolveOwner(
          r.owner_name || a?.owner_name,
          dom === 'data' ? 'DATA_SEC' : dom === 'network' ? 'NET_POLICY' : 'L2_RESPONDER'
        ),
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
  const onlineEdrHosts = platformHosts.filter((h) => hasEdr(h) && h.status === 'online').length;
  const totalEdrHosts = platformHosts.length;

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
      owner: ownerMap.resolveOwner('', 'L1_TRIAGE'),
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
      owner: ownerMap.resolveOwner(apr.approver, 'L2_RESPONDER'),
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
      owner: ownerMap.resolveOwner('', 'APP_OWNER'),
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
      owner: ownerMap.resolveOwner('', 'DATA_SEC'),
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

  const yoyStart = new Date(start);
  yoyStart.setFullYear(yoyStart.getFullYear() - 1);
  const yoyEnd = new Date(now);
  yoyEnd.setFullYear(yoyEnd.getFullYear() - 1);

  const [orgTreeData, emStatsRes, faultStatsRes, dbCountRes, sysHistRes] = await Promise.all([
    getOrgAssetTree(pool).catch(() => null),
    pool.query(`
      SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE status NOT IN ('closed','accepted_risk','escalated','false_positive','merged','verified'))::int AS open_cnt,
        COUNT(*) FILTER (WHERE created_at >= $1 AND created_at <= $2)::int AS cur_cnt,
        COUNT(*) FILTER (WHERE created_at >= $3 AND created_at < $1)::int AS prev_cnt,
        COUNT(*) FILTER (WHERE created_at >= $4 AND created_at <= $5)::int AS yoy_cnt
      FROM soc_work_items
      WHERE source_ref_type = 'hot_intel' OR domain = 'security_incident'
    `, [start, now, previous, yoyStart, yoyEnd]).catch(() => ({ rows: [{ total: 0, open_cnt: 0, cur_cnt: 0, prev_cnt: 0, yoy_cnt: 0 }] })),
    pool.query(`
      SELECT
        COUNT(*) FILTER (WHERE occurred_at >= $1 AND occurred_at <= $2 AND (severity IN ('critical','high') OR title ~* '故障|中断|宕机|逃逸|勒索|入侵'))::int AS cur_cnt,
        COUNT(*) FILTER (WHERE occurred_at >= $3 AND occurred_at < $1 AND (severity IN ('critical','high') OR title ~* '故障|中断|宕机|逃逸|勒索|入侵'))::int AS prev_cnt,
        COUNT(*) FILTER (WHERE occurred_at >= $4 AND occurred_at <= $5 AND (severity IN ('critical','high') OR title ~* '故障|中断|宕机|逃逸|勒索|入侵'))::int AS yoy_cnt
      FROM security_events
    `, [start, now, previous, yoyStart, yoyEnd]).catch(() => ({ rows: [{ cur_cnt: 0, prev_cnt: 0, yoy_cnt: 0 }] })),
    pool.query(`
      SELECT
        COUNT(*)::int AS c,
        COUNT(*) FILTER (WHERE created_at < $1)::int AS prev_c,
        COUNT(*) FILTER (WHERE created_at <= $2)::int AS yoy_c
      FROM asset_platform_databases
    `, [start, yoyEnd]).catch(() => ({ rows: [{ c: 0, prev_c: 0, yoy_c: 0 }] })),
    pool.query(`
      SELECT
        COUNT(*) FILTER (WHERE created_at < $1)::int AS prev_sys,
        COUNT(*) FILTER (WHERE created_at <= $2)::int AS yoy_sys,
        COUNT(*) FILTER (WHERE djbh_status = 'passed' AND created_at < $1)::int AS prev_passed,
        COUNT(*) FILTER (WHERE djbh_status = 'passed' AND created_at <= $2)::int AS yoy_passed
      FROM org_business_systems
    `, [start, yoyEnd]).catch(() => ({ rows: [{ prev_sys: 0, yoy_sys: 0, prev_passed: 0, yoy_passed: 0 }] })),
  ]);

  const totalSystems = orgTreeData?.compliance_summary?.total_systems || 0;
  const totalHostsCount = platformHosts.length;
  const totalDbsCount = dbCountRes.rows[0]?.c || 0;
  const djbhPassed = orgTreeData?.compliance_summary?.djbh_passed || 0;
  const djbhPending = Math.max(0, totalSystems - djbhPassed);

  const allOrgIssues = orgTreeData?._allIssues || [];
  const netsecOpen = orgTreeData?.tech_summary?.netsec?.open || 0;
  const netsecTotal = orgTreeData?.tech_summary?.netsec?.total || 0;
  const netsecOverdue = allOrgIssues.filter((i) => i.pillar === 'netsec' && !i.is_closed && i.is_overdue).length;

  const datasecOpen = orgTreeData?.tech_summary?.datasec?.open || 0;
  const datasecTotal = orgTreeData?.tech_summary?.datasec?.total || 0;
  const datasecHigh = allOrgIssues.filter((i) => i.pillar === 'datasec' && !i.is_closed && i.is_high).length;

  const emRow = emStatsRes.rows[0] || { total: 0, open_cnt: 0, cur_cnt: 0, prev_cnt: 0, yoy_cnt: 0 };
  const emOpen = emRow.open_cnt || 0;
  const emTotal = emRow.total || 0;

  const edrInstalled = platformHosts.filter((h) => hasEdr(h)).length;
  const edrUninstalled = Math.max(0, totalHostsCount - edrInstalled);
  const edrCurRate = totalHostsCount > 0 ? (edrInstalled / totalHostsCount) * 100 : null;
  const edrRateDisplay = edrCurRate !== null ? `${edrCurRate.toFixed(1)}%` : '—';

  const prevHosts = platformHosts.filter((h) => new Date(h.created_at) < start);
  const yoyHosts = platformHosts.filter((h) => new Date(h.created_at) <= yoyEnd);
  const edrPrevRate = prevHosts.length > 0 ? (prevHosts.filter((h) => hasEdr(h)).length / prevHosts.length) * 100 : null;
  const edrYoyRate = yoyHosts.length > 0 ? (yoyHosts.filter((h) => hasEdr(h)).length / yoyHosts.length) * 100 : null;

  const fRow = faultStatsRes.rows[0] || { cur_cnt: 0, prev_cnt: 0, yoy_cnt: 0 };
  const sysHist = sysHistRes.rows[0] || { prev_sys: 0, yoy_sys: 0, prev_passed: 0, yoy_passed: 0 };
  const dbRow = dbCountRes.rows[0] || { c: 0, prev_c: 0, yoy_c: 0 };

  const buildDelta = (cur, base, isRate = false) => {
    if (isRate) {
      if (cur === null || base === null) return { text: '0%', dir: 'flat' };
      const diff = Number((cur - base).toFixed(1));
      if (diff === 0) return { text: '0%', dir: 'flat' };
      return { text: `${diff > 0 ? '+' : ''}${diff}%`, dir: diff > 0 ? 'up' : 'down' };
    }
    const diff = cur - base;
    if (diff === 0) return { text: '0', dir: 'flat' };
    if (base > 0) {
      const pct = Math.round((diff / base) * 100);
      return { text: `${diff > 0 ? '+' : ''}${diff} (${pct >= 0 ? '+' : ''}${pct}%)`, dir: diff > 0 ? 'up' : 'down' };
    }
    return { text: `${diff > 0 ? '+' : ''}${diff}`, dir: diff > 0 ? 'up' : 'down' };
  };

  const countOpenAt = (pillar, tsMs) =>
    allOrgIssues.filter((i) => {
      if (i.pillar !== pillar) return false;
      const cMs = i.created_at ? new Date(i.created_at).getTime() : 0;
      const uMs = i.updated_at ? new Date(i.updated_at).getTime() : cMs;
      return cMs <= tsMs && !(i.is_closed && uMs <= tsMs);
    }).length;

  const assetsCur = totalSystems + totalHostsCount + totalDbsCount;
  const assetsPrev = (sysHist.prev_sys || 0) + prevHosts.length + (dbRow.prev_c || 0);
  const assetsYoy = (sysHist.yoy_sys || 0) + yoyHosts.length + (dbRow.yoy_c || 0);

  const assetsMom = buildDelta(assetsCur, assetsPrev);
  const assetsYoyD = buildDelta(assetsCur, assetsYoy);

  const compMom = buildDelta(djbhPassed, sysHist.prev_passed || 0);
  const compYoyD = buildDelta(djbhPassed, sysHist.yoy_passed || 0);

  const netsecMom = buildDelta(netsecOpen, countOpenAt('netsec', start.getTime()));
  const netsecYoyD = buildDelta(netsecOpen, countOpenAt('netsec', yoyEnd.getTime()));

  const datasecMom = buildDelta(datasecOpen, countOpenAt('datasec', start.getTime()));
  const datasecYoyD = buildDelta(datasecOpen, countOpenAt('datasec', yoyEnd.getTime()));

  const emMom = buildDelta(emRow.cur_cnt || 0, emRow.prev_cnt || 0);
  const emYoyD = buildDelta(emRow.cur_cnt || 0, emRow.yoy_cnt || 0);

  const edrMom = buildDelta(edrCurRate, edrPrevRate, true);
  const edrYoyD = buildDelta(edrCurRate, edrYoyRate, true);

  const faultMom = buildDelta(fRow.cur_cnt || 0, fRow.prev_cnt || 0);
  const faultYoyD = buildDelta(fRow.cur_cnt || 0, fRow.yoy_cnt || 0);

  const summaryKpis = [
    {
      key: 'assets_managed',
      label: '资产纳管',
      display: `系统 ${totalSystems} / 主机 ${totalHostsCount} / 库 ${totalDbsCount}`,
      badge: '—',
      badgeAlert: false,
      yoy_text: assetsYoyD.text,
      yoy_dir: assetsYoyD.dir,
      mom_text: assetsMom.text,
      mom_dir: assetsMom.dir,
      good_when_up: true,
      formula: '盘清家底（多对多映射自动去重）',
      navTab: 'assets',
    },
    {
      key: 'compliance_systems',
      label: '合规系统数',
      display: `${djbhPassed} / ${totalSystems}`,
      badge: `整改中 ${djbhPending}`,
      badgeAlert: djbhPending > 0,
      yoy_text: compYoyD.text,
      yoy_dir: compYoyD.dir,
      mom_text: compMom.text,
      mom_dir: compMom.dir,
      good_when_up: true,
      formula: '已过等保系统数 / 应过等保总数',
      navTab: 'assets',
    },
    {
      key: 'netsec_risks',
      label: '网安风险',
      display: `${netsecOpen} / ${netsecTotal}`,
      badge: `超期 ${netsecOverdue}`,
      badgeAlert: netsecOverdue > 0,
      yoy_text: netsecYoyD.text,
      yoy_dir: netsecYoyD.dir,
      mom_text: netsecMom.text,
      mom_dir: netsecMom.dir,
      good_when_up: false,
      formula: '当前未闭环 / 周期总数（漏洞·基线·弱口令·高危端口）',
      navTab: 'edr',
    },
    {
      key: 'data_risks',
      label: '数据风险',
      display: `${datasecOpen} / ${datasecTotal}`,
      badge: `高危 ${datasecHigh}`,
      badgeAlert: datasecHigh > 0,
      yoy_text: datasecYoyD.text,
      yoy_dir: datasecYoyD.dir,
      mom_text: datasecMom.text,
      mom_dir: datasecMom.dir,
      good_when_up: false,
      formula: '当前未闭环 / 周期总数（数据风险·审计事件）',
      navTab: 'data_security',
    },
    {
      key: 'emergency_incidents',
      label: '应急事件',
      display: `${emOpen} / ${emTotal}`,
      badge: emOpen > 0 ? '处置中' : '已清零',
      badgeAlert: emOpen > 0,
      yoy_text: emYoyD.text,
      yoy_dir: emYoyD.dir,
      mom_text: emMom.text,
      mom_dir: emMom.dir,
      good_when_up: false,
      formula: '未闭环 / 周期总应急事件数',
      navTab: 'soar',
    },
    {
      key: 'edr_coverage',
      label: 'EDR 覆盖率',
      display: edrRateDisplay,
      badge: `未装 ${edrUninstalled} 台`,
      badgeAlert: edrUninstalled > 0,
      yoy_text: edrYoyD.text,
      yoy_dir: edrYoyD.dir,
      mom_text: edrMom.text,
      mom_dir: edrMom.dir,
      good_when_up: true,
      formula: '已安装 EDR 主机 / 纳管主机总数，点击直达未安装主机清单',
      navTab: 'assets',
    },
    {
      key: 'fault_events',
      label: '故障事件',
      display: `${fRow.cur_cnt} 起`,
      badge: fRow.cur_cnt > 0 ? '需关注' : '平稳',
      badgeAlert: fRow.cur_cnt > 0,
      yoy_text: faultYoyD.text,
      yoy_dir: faultYoyD.dir,
      mom_text: faultMom.text,
      mom_dir: faultMom.dir,
      good_when_up: false,
      formula: '周期故障/安全中断事件数及同环比',
      navTab: 'security_events',
    },
  ];

  // Department & Business System Risk Top Rankings
  const deptRankings = (orgTreeData?.organizations || [])
    .flatMap((o) => o.departments)
    .map((d) => ({
      dept_name: d.dept_name,
      org_name: d.org_name,
      open_issues: d.open_issues,
      resolved_issues: d.resolved_issues,
      total_issues: d.total_issues,
      overdue_count: d.overdue_count || 0,
      system_count: d.system_count,
    }))
    .sort((a, b) => b.open_issues - a.open_issues || b.total_issues - a.total_issues)
    .slice(0, 8);

  const systemRankings = (orgTreeData?.systems || [])
    .map((s) => ({
      system_name: s.system_name,
      dept_name: s.dept_name,
      open_issues: s.open_issues,
      resolved_issues: s.resolved_issues,
      total_issues: s.total_issues,
      overdue_count: s.overdue_count || 0,
      djbh_status: s.djbh_status,
    }))
    .sort((a, b) => b.open_issues - a.open_issues || b.total_issues - a.total_issues)
    .slice(0, 8);

  // Total Risk Trend (Total, Handled, Unhandled) across current granularity buckets
  const totalRiskTrend = buckets.map((b) => {
    const endMs = b.end.getTime();
    let handled = 0;
    let unhandled = 0;
    for (const iss of allOrgIssues) {
      const createdMs = iss.created_at ? new Date(iss.created_at).getTime() : 0;
      const updatedMs = iss.updated_at ? new Date(iss.updated_at).getTime() : createdMs;
      if (createdMs <= endMs) {
        if (iss.is_closed && updatedMs <= endMs) handled += 1;
        else unhandled += 1;
      }
    }
    return {
      label: b.label,
      total: handled + unhandled,
      handled,
      unhandled,
    };
  });

  return {
    generatedAt: now.toISOString(),
    granularity,
    periodStart: start.toISOString(),
    governance,
    kpis,
    summary_kpis: summaryKpis,
    rankings: {
      departments_top: deptRankings,
      systems_top: systemRankings,
    },
    total_risk_trend: totalRiskTrend,
    governance_dimensions: orgTreeData
      ? {
          compliance: orgTreeData.compliance_summary,
          technical: orgTreeData.tech_summary,
          systems_matrix: orgTreeData.systems,
        }
      : null,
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
