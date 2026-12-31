import crypto from 'node:crypto';
import { recordPlatformAudit } from './governanceEngine.js';
import { createWorkItem } from './orchestrationEngine.js';
import { getActiveRoleOwnerMap } from './workflowDispatchEngine.js';

let schemaReady = false;

export async function ensureOrgAssetTreeSchema(pool) {
  if (schemaReady) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS org_business_systems (
      id TEXT PRIMARY KEY,
      org_name TEXT NOT NULL DEFAULT '数智科技集团',
      dept_name TEXT NOT NULL DEFAULT '核心交易与支付部',
      system_name TEXT NOT NULL UNIQUE,
      system_code TEXT DEFAULT '',
      owner TEXT DEFAULT '运维负责人',
      djbh_level TEXT NOT NULL DEFAULT '三级',
      djbh_status TEXT NOT NULL DEFAULT 'passed',
      djbh_cert_date TEXT DEFAULT '',
      djbh_expire_date TEXT DEFAULT '',
      criticality TEXT NOT NULL DEFAULT 'core',
      description TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  const { rows: cntRows } = await pool.query('SELECT COUNT(*)::int AS c FROM org_business_systems');
  if ((cntRows[0]?.c || 0) === 0) {
    const seeds = [
      {
        id: 'sys_core_portal',
        org_name: '数智科技集团',
        dept_name: '核心交易与支付部',
        system_name: '核心业务系统',
        system_code: 'SYS-CORE-01',
        owner: '于灏',
        djbh_level: '三级',
        djbh_status: 'passed',
        djbh_cert_date: '2026-03-15',
        djbh_expire_date: '2027-03-14',
        criticality: 'core',
        description: '核心线上交易与网关门户',
      },
      {
        id: 'sys_health_data',
        org_name: '数智科技集团',
        dept_name: '数据平台与研发部',
        system_name: '上海市卫生健康数据融合平台',
        system_code: 'SYS-DATA-01',
        owner: '王芳',
        djbh_level: '三级',
        djbh_status: 'passed',
        djbh_cert_date: '2026-05-20',
        djbh_expire_date: '2027-05-19',
        criticality: 'core',
        description: '卫健核心数据融合与分析平台',
      },
      {
        id: 'sys_data_center',
        org_name: '数智科技集团',
        dept_name: '数据平台与研发部',
        system_name: '核心数据平台',
        system_code: 'SYS-DATA-02',
        owner: '王芳',
        djbh_level: '三级',
        djbh_status: 'testing',
        djbh_cert_date: '',
        djbh_expire_date: '2026-12-31',
        criticality: 'core',
        description: '企业级数据仓库与敏感数据服务',
      },
      {
        id: 'sys_edge_sec',
        org_name: '数智科技集团',
        dept_name: '基础架构与网络部',
        system_name: '边界防护域',
        system_code: 'SYS-NET-01',
        owner: '李明',
        djbh_level: '二级',
        djbh_status: 'passed',
        djbh_cert_date: '2026-01-10',
        djbh_expire_date: '2027-01-09',
        criticality: 'important',
        description: '互联网边界防火墙、WAF 与暴露面网关',
      },
      {
        id: 'sys_prod_cluster',
        org_name: '数智科技集团',
        dept_name: '基础架构与网络部',
        system_name: '生产业务集群',
        system_code: 'SYS-INFRA-01',
        owner: '张伟',
        djbh_level: '二级',
        djbh_status: 'not_started',
        djbh_cert_date: '',
        djbh_expire_date: '',
        criticality: 'important',
        description: '容器与基础主机计算集群',
      },
      {
        id: 'sys_soc_monitor',
        org_name: '华东运营分公司',
        dept_name: '安全运营中心 (SOC)',
        system_name: '生产监控域',
        system_code: 'SYS-SOC-01',
        owner: '陈杰',
        djbh_level: '二级',
        djbh_status: 'passed',
        djbh_cert_date: '2026-04-01',
        djbh_expire_date: '2027-03-31',
        criticality: 'important',
        description: '日志审计、SIEM 与安全态势监控平台',
      },
    ];
    for (const s of seeds) {
      await pool.query(
        `INSERT INTO org_business_systems (
          id, org_name, dept_name, system_name, system_code, owner,
          djbh_level, djbh_status, djbh_cert_date, djbh_expire_date, criticality, description
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
        ON CONFLICT (system_name) DO NOTHING`,
        [
          s.id,
          s.org_name,
          s.dept_name,
          s.system_name,
          s.system_code,
          s.owner,
          s.djbh_level,
          s.djbh_status,
          s.djbh_cert_date,
          s.djbh_expire_date,
          s.criticality,
          s.description,
        ]
      );
    }
  }

  try {
    const { rows: hostUnits } = await pool.query(
      `SELECT DISTINCT COALESCE(NULLIF(business_unit, ''), '核心业务系统') AS sys_name
       FROM asset_platform_hosts LIMIT 20`
    );
    for (const hu of hostUnits) {
      const name = String(hu.sys_name || '').trim();
      if (!name) continue;
      await pool.query(
        `INSERT INTO org_business_systems (id, org_name, dept_name, system_name, system_code, owner, djbh_level, djbh_status, criticality)
         VALUES ($1, '数智科技集团', '基础架构与网络部', $2, $3, '运维负责人', '二级', 'testing', 'important')
         ON CONFLICT (system_name) DO NOTHING`,
        [
          `sys_auto_${crypto.createHash('md5').update(name).digest('hex').slice(0, 8)}`,
          name,
          `SYS-${crypto.createHash('md5').update(name).digest('hex').slice(0, 4).toUpperCase()}`,
        ]
      );
    }
  } catch {
    // ignore optional discovery
  }

  schemaReady = true;
}

const CLOSED_STATUSES = new Set([
  'closed',
  'verified',
  'resolved',
  'fixed',
  'accepted_risk',
  'accepted_exception',
  'false_positive',
  'merged',
  'escalated',
]);
const HIGH_RISK_PORTS = new Set(['21', '22', '23', '135', '139', '445', '1433', '1521', '3306', '3389', '5432', '6379', '9200', '27017']);

function parsePorts(portsStr) {
  return String(portsStr || '')
    .split(/[,，;\s]+/)
    .map((p) => p.trim())
    .filter((p) => /^\d{1,5}$/.test(p));
}

function classifyNetSecType(text) {
  const s = String(text || '').toLowerCase();
  if (/弱口令|weak.?pass|brute|空口令|暴力破解/.test(s)) return 'weak_password';
  if (/acl|防火墙|策略过粗|0\.0\.0\.0/.test(s)) return 'acl';
  if (/高危端口|端口暴露|port|3389|6379|3306|445|22/.test(s)) return 'high_risk_port';
  if (/基线|baseline|配置风险|合规/.test(s)) return 'baseline';
  return 'vuln';
}

function isHighSev(sev) {
  const s = String(sev || '').toLowerCase();
  return s === 'critical' || s === 'high' || s === '严重' || s === '高危';
}

function matchSystem(recordText, systemName) {
  const a = String(recordText || '').trim().toLowerCase();
  const b = String(systemName || '').trim().toLowerCase();
  if (!a || !b) return false;
  return a === b || a.includes(b) || b.includes(a);
}

/**
 * Builds the 14-day dual-axis trend series for a set of unified issue records:
 * Left axis (bar): daily new & closed risks
 * Right axis (line): end-of-day open backlog
 */
function buildDualAxisTrend(issueRecords, days = 14) {
  const now = new Date();
  const series = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const dayStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i, 0, 0, 0));
    const dayEnd = new Date(dayStart.getTime() + 86400000);
    const label = `${String(dayStart.getUTCMonth() + 1).padStart(2, '0')}-${String(dayStart.getUTCDate()).padStart(2, '0')}`;
    let newCount = 0;
    let closedCount = 0;
    let openBacklog = 0;

    for (const rec of issueRecords) {
      const createdMs = rec.created_at ? new Date(rec.created_at).getTime() : 0;
      const updatedMs = rec.updated_at ? new Date(rec.updated_at).getTime() : createdMs;
      if (createdMs >= dayStart.getTime() && createdMs < dayEnd.getTime()) newCount += 1;
      if (rec.is_closed && updatedMs >= dayStart.getTime() && updatedMs < dayEnd.getTime()) closedCount += 1;
      if (createdMs < dayEnd.getTime() && (!rec.is_closed || updatedMs >= dayEnd.getTime())) {
        openBacklog += 1;
      }
    }
    series.push({ date: label, new_risks: newCount, closed_risks: closedCount, open_backlog: openBacklog });
  }
  return series;
}

function calcMomDelta(issueRecords) {
  const nowMs = Date.now();
  const d7 = 7 * 86400000;
  let cur7 = 0;
  let prev7 = 0;
  for (const r of issueRecords) {
    const t = r.created_at ? new Date(r.created_at).getTime() : 0;
    if (t >= nowMs - d7) cur7 += 1;
    else if (t >= nowMs - 2 * d7) prev7 += 1;
  }
  if (prev7 === 0) return cur7 === 0 ? '环比 0%' : `环比 +${cur7}`;
  const pct = Math.round(((cur7 - prev7) / prev7) * 100);
  return `环比 ${pct >= 0 ? '+' : ''}${pct}%`;
}

import { syncEnterpriseAssetsToPlatform } from './assetPlatformEngine.js';

/**
 * Builds the full Org -> Dept -> Business System tree with deduplicated upward rollups,
 * DJBH compliance metrics, Technical (NetSec + DataSec) metrics, and overdue/high-risk counts.
 */
export async function getOrgAssetTree(pool) {
  await ensureOrgAssetTreeSchema(pool);
  await syncEnterpriseAssetsToPlatform(pool).catch(() => {});

  const [sysRes, hostsRes, dbsRes, risksRes, workItemsRes, dscEventsRes, dscBaselinesRes, staffRes] = await Promise.all([
    pool.query('SELECT * FROM org_business_systems ORDER BY org_name ASC, dept_name ASC, created_at ASC'),
    pool.query('SELECT * FROM asset_platform_hosts ORDER BY last_synced_at DESC LIMIT 500').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM asset_platform_databases ORDER BY created_at DESC LIMIT 300').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM unified_risks ORDER BY updated_at DESC LIMIT 500').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM soc_work_items ORDER BY updated_at DESC LIMIT 500').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM dsc_risk_events ORDER BY occurred_at DESC LIMIT 300').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM dsc_baselines ORDER BY id ASC LIMIT 200').catch(() => ({ rows: [] })),
    pool.query('SELECT id, username, display_name, org_unit_code, role_codes_json, status FROM orch_staff').catch(() => ({ rows: [] })),
  ]);

  const systems = sysRes.rows;
  const hosts = hostsRes.rows;
  const dbs = dbsRes.rows;
  const risks = risksRes.rows;
  const workItems = workItemsRes.rows;
  const dscEvents = dscEventsRes.rows;
  const dscBaselines = dscBaselinesRes.rows;
  const staff = staffRes.rows;
  const defaultSysName = systems[0]?.system_name || '核心业务系统';

  const pickSystems = (candidates) => {
    const matched = [];
    for (const c of candidates) {
      if (!c) continue;
      for (const s of systems) {
        if ((matchSystem(c, s.system_name) || matchSystem(c, s.dept_name)) && !matched.includes(s.system_name)) {
          matched.push(s.system_name);
        }
      }
    }
    return matched.length ? matched : [defaultSysName];
  };

  const sysMetrics = new Map();
  const sysDedup = new Map();
  for (const s of systems) {
    sysMetrics.set(s.system_name, {
      ...s,
      host_count: 0,
      db_count: 0,
      middleware_count: 0,
      package_count: 0,
      port_count: 0,
      high_risk_port_count: 0,
      account_count: 0,
      djbh_issues: { total: 0, resolved: 0, open: 0 },
      netsec: { total: 0, open: 0, resolved: 0, vulns: 0, baselines: 0, weak_passwords: 0, high_risk_ports: 0, acl: 0 },
      datasec: { total: 0, open: 0, resolved: 0, data_risks: 0, audit_events: 0 },
      high_risk_open: 0,
      high_risk_total: 0,
      high_risk_fixed_ontime: 0,
      overdue_count: 0,
      total_issues: 0,
      resolved_issues: 0,
      open_issues: 0,
      resolve_rate: 100,
    });
    sysDedup.set(s.system_name, { hostIds: new Set(), dbIds: new Set(), issueIds: new Set() });
  }

  for (const h of hosts) {
    const targets = pickSystems([h.business_system, h.business_unit, h.hostname]);
    for (const sn of targets) {
      const m = sysMetrics.get(sn);
      const dd = sysDedup.get(sn);
      if (!m || dd.hostIds.has(h.id)) continue;
      dd.hostIds.add(h.id);
      m.host_count += 1;
      const comps = Array.isArray(h.components_json) ? h.components_json : [];
      for (const c of comps) {
        const cName = String(c.name || c.software || c.product || '').toLowerCase();
        if (/nginx|apache|tomcat|redis|kafka|rabbitmq|haproxy|envoy|iis|weblogic|jboss|kibana|elastic|docker|containerd/.test(cName)) {
          m.middleware_count += 1;
        } else {
          m.package_count += 1;
        }
      }
      const ports = parsePorts(h.ports);
      m.port_count += ports.length;
      m.high_risk_port_count += ports.filter((p) => HIGH_RISK_PORTS.has(p)).length;
      if (h.owner) m.account_count += 1;
    }
  }

  for (const db of dbs) {
    const targets = pickSystems([db.business_unit, db.name]);
    for (const sn of targets) {
      const m = sysMetrics.get(sn);
      const dd = sysDedup.get(sn);
      if (!m || dd.dbIds.has(db.id)) continue;
      dd.dbIds.add(db.id);
      m.db_count += 1;
      if (db.port) m.port_count += 1;
      if (HIGH_RISK_PORTS.has(String(db.port))) m.high_risk_port_count += 1;
      if (db.owner) m.account_count += 1;
    }
  }

  for (const st of staff) {
    for (const s of systems) {
      if (s.owner === st.display_name) {
        const m = sysMetrics.get(s.system_name);
        if (m) m.account_count += 1;
      }
    }
  }

  const allNormalizedIssues = [];

  const registerIssue = (sysNames, issue) => {
    allNormalizedIssues.push({ ...issue, systems: sysNames });
    for (const sn of sysNames) {
      const m = sysMetrics.get(sn);
      const dd = sysDedup.get(sn);
      if (!m || dd.issueIds.has(issue.key)) continue;
      dd.issueIds.add(issue.key);

      if (issue.is_high) {
        m.high_risk_total += 1;
        if (!issue.is_closed) m.high_risk_open += 1;
        else if (!issue.is_overdue) m.high_risk_fixed_ontime += 1;
      }
      if (!issue.is_closed && issue.is_overdue) {
        m.overdue_count += 1;
      }

      if (issue.pillar === 'djbh') {
        m.djbh_issues.total += 1;
        if (issue.is_closed) m.djbh_issues.resolved += 1;
        else m.djbh_issues.open += 1;
      } else if (issue.pillar === 'datasec') {
        m.datasec.total += 1;
        if (issue.is_closed) m.datasec.resolved += 1;
        else m.datasec.open += 1;
        if (issue.subkind === 'audit_event') m.datasec.audit_events += 1;
        else m.datasec.data_risks += 1;
      } else {
        m.netsec.total += 1;
        if (issue.is_closed) m.netsec.resolved += 1;
        else m.netsec.open += 1;
        if (issue.subkind === 'weak_password') m.netsec.weak_passwords += 1;
        else if (issue.subkind === 'acl') m.netsec.acl += 1;
        else if (issue.subkind === 'high_risk_port') m.netsec.high_risk_ports += 1;
        else if (issue.subkind === 'baseline') m.netsec.baselines += 1;
        else m.netsec.vulns += 1;
      }
    }
  };

  const nowMs = Date.now();
  for (const wi of workItems) {
    if (wi.source_ref_type === 'hot_intel') continue;
    const targets = pickSystems([wi.business_system, wi.department, wi.title]);
    const isClosed = CLOSED_STATUSES.has(String(wi.status || '').toLowerCase());
    const isOverdue = !isClosed && Boolean(wi.sla_due_at) && new Date(wi.sla_due_at).getTime() < nowMs;
    const isData = wi.domain === 'data_security' || wi.item_type === 'data_security_finding';
    const isDjbh = /等保|合规测评|基线合规/.test(`${wi.title} ${wi.summary}`);
    registerIssue(targets, {
      key: `wi:${wi.id}`,
      pillar: isDjbh ? 'djbh' : isData ? 'datasec' : 'netsec',
      subkind: isData
        ? /审计|audit|异常访问|导出/.test(`${wi.title} ${wi.source_system}`)
          ? 'audit_event'
          : 'data_risk'
        : classifyNetSecType(`${wi.title} ${wi.summary} ${wi.source_system}`),
      is_closed: isClosed,
      is_overdue: isOverdue,
      is_high: isHighSev(wi.severity),
      created_at: wi.discovered_at || wi.created_at,
      updated_at: wi.updated_at,
    });
  }

  for (const r of risks) {
    const targets = pickSystems([r.business_unit, r.asset_name, r.title]);
    const isClosed = CLOSED_STATUSES.has(String(r.status || '').toLowerCase());
    const isOverdue = !isClosed && Boolean(r.due_at) && new Date(r.due_at).getTime() < nowMs;
    const isData = r.source_module === 'data_security';
    const isDjbh = /等保|基线|合规/.test(`${r.title} ${r.risk_type}`);
    registerIssue(targets, {
      key: `rk:${r.risk_id}`,
      pillar: isDjbh && !isData ? 'djbh' : isData ? 'datasec' : 'netsec',
      subkind: isData ? 'data_risk' : classifyNetSecType(`${r.title} ${r.risk_type} ${r.source_module}`),
      is_closed: isClosed,
      is_overdue: isOverdue,
      is_high: isHighSev(r.risk_level),
      created_at: r.created_at,
      updated_at: r.updated_at,
    });
  }

  for (const de of dscEvents) {
    const targets = pickSystems([de.asset_name, '核心数据平台']);
    const isClosed = CLOSED_STATUSES.has(String(de.status || '').toLowerCase());
    registerIssue(targets, {
      key: `dsc_ev:${de.id}`,
      pillar: 'datasec',
      subkind: 'audit_event',
      is_closed: isClosed,
      is_overdue: false,
      is_high: isHighSev(de.severity),
      created_at: de.occurred_at,
      updated_at: de.occurred_at,
    });
  }

  for (const bl of dscBaselines) {
    const targets = pickSystems(['核心数据平台', '上海市卫生健康数据融合平台']);
    const isClosed = bl.status === 'pass' || bl.status === 'passed';
    registerIssue(targets, {
      key: `dsc_bl:${bl.id}`,
      pillar: 'djbh',
      subkind: 'baseline',
      is_closed: isClosed,
      is_overdue: false,
      is_high: isHighSev(bl.severity),
      created_at: bl.updated_at || new Date().toISOString(),
      updated_at: bl.updated_at || new Date().toISOString(),
    });
  }

  // Finalize per-system totals & sort descending by high_risk_open -> overdue_count -> open_issues
  const systemsList = [];
  for (const m of sysMetrics.values()) {
    m.total_issues = m.djbh_issues.total + m.netsec.total + m.datasec.total;
    m.resolved_issues = m.djbh_issues.resolved + m.netsec.resolved + m.datasec.resolved;
    m.open_issues = m.djbh_issues.open + m.netsec.open + m.datasec.open;
    m.resolve_rate = m.total_issues > 0 ? Math.round((m.resolved_issues / m.total_issues) * 100) : 100;
    m.on_time_fix_rate =
      m.high_risk_total > 0 ? Math.round((m.high_risk_fixed_ontime / m.high_risk_total) * 100) : 100;
    systemsList.push(m);
  }
  systemsList.sort((a, b) => b.high_risk_open - a.high_risk_open || b.overdue_count - a.overdue_count || b.open_issues - a.open_issues);

  // Deduplicated rollups for Org & Dept
  const orgMap = new Map();
  for (const m of systemsList) {
    if (!orgMap.has(m.org_name)) {
      orgMap.set(m.org_name, {
        org_name: m.org_name,
        departments_map: new Map(),
      });
    }
    const o = orgMap.get(m.org_name);
    if (!o.departments_map.has(m.dept_name)) {
      o.departments_map.set(m.dept_name, {
        org_name: m.org_name,
        dept_name: m.dept_name,
        systems: [],
      });
    }
    o.departments_map.get(m.dept_name).systems.push(m);
  }

  const rollupScope = (scopeSystems) => {
    const hostSet = new Set();
    const dbSet = new Set();
    const issueSet = new Set();
    let djbhPassed = 0;
    let riskSysCount = 0;
    let highOpen = 0;
    let highTotal = 0;
    let highFixedOntime = 0;
    let overdueCount = 0;
    let openIssues = 0;
    let totalIssues = 0;
    let resolvedIssues = 0;

    const sysSet = new Set(scopeSystems.map((s) => s.system_name));
    for (const s of scopeSystems) {
      if (s.djbh_status === 'passed') djbhPassed += 1;
      if (s.open_issues > 0) riskSysCount += 1;
      const dd = sysDedup.get(s.system_name);
      if (dd) {
        dd.hostIds.forEach((id) => hostSet.add(id));
        dd.dbIds.forEach((id) => dbSet.add(id));
      }
    }

    const scopedIssues = [];
    for (const iss of allNormalizedIssues) {
      if (iss.systems.some((sn) => sysSet.has(sn)) && !issueSet.has(iss.key)) {
        issueSet.add(iss.key);
        scopedIssues.push(iss);
        totalIssues += 1;
        if (iss.is_closed) resolvedIssues += 1;
        else openIssues += 1;
        if (iss.is_high) {
          highTotal += 1;
          if (!iss.is_closed) highOpen += 1;
          else if (!iss.is_overdue) highFixedOntime += 1;
        }
        if (!iss.is_closed && iss.is_overdue) overdueCount += 1;
      }
    }

    return {
      system_count: scopeSystems.length,
      risk_system_count: riskSysCount,
      djbh_passed: djbhPassed,
      host_count: hostSet.size,
      db_count: dbSet.size,
      high_risk_open: highOpen,
      high_risk_total: highTotal,
      on_time_fix_rate: highTotal > 0 ? Math.round((highFixedOntime / highTotal) * 100) : 100,
      overdue_count: overdueCount,
      open_issues: openIssues,
      total_issues: totalIssues,
      resolved_issues: resolvedIssues,
      resolve_rate: totalIssues > 0 ? Math.round((resolvedIssues / totalIssues) * 100) : 100,
      mom_delta: calcMomDelta(scopedIssues),
      scopedIssues,
    };
  };

  const organizations = Array.from(orgMap.values()).map((o) => {
    const departments = Array.from(o.departments_map.values()).map((d) => {
      const r = rollupScope(d.systems);
      return {
        org_name: d.org_name,
        dept_name: d.dept_name,
        system_count: r.system_count,
        risk_system_count: r.risk_system_count,
        djbh_passed: r.djbh_passed,
        host_count: r.host_count,
        db_count: r.db_count,
        high_risk_open: r.high_risk_open,
        overdue_count: r.overdue_count,
        open_issues: r.open_issues,
        total_issues: r.total_issues,
        resolved_issues: r.resolved_issues,
        systems: d.systems,
      };
    });
    const allOrgSystems = departments.flatMap((d) => d.systems);
    const or = rollupScope(allOrgSystems);
    return {
      org_name: o.org_name,
      dept_count: departments.length,
      system_count: or.system_count,
      risk_system_count: or.risk_system_count,
      djbh_passed: or.djbh_passed,
      host_count: or.host_count,
      db_count: or.db_count,
      high_risk_open: or.high_risk_open,
      overdue_count: or.overdue_count,
      open_issues: or.open_issues,
      total_issues: or.total_issues,
      resolved_issues: or.resolved_issues,
      departments,
    };
  });

  const globalRollup = rollupScope(systemsList);
  const complianceSummary = {
    total_systems: systemsList.length,
    risk_systems: globalRollup.risk_system_count,
    djbh_passed: globalRollup.djbh_passed,
    djbh_testing: systemsList.filter((s) => s.djbh_status === 'testing').length,
    djbh_not_started: systemsList.filter((s) => s.djbh_status !== 'passed' && s.djbh_status !== 'testing').length,
    djbh_pass_rate: systemsList.length > 0 ? Math.round((globalRollup.djbh_passed / systemsList.length) * 100) : 0,
    total_issues: globalRollup.total_issues,
    resolved_issues: globalRollup.resolved_issues,
    open_issues: globalRollup.open_issues,
    resolve_rate: globalRollup.resolve_rate,
    overdue_count: globalRollup.overdue_count,
    on_time_fix_rate: globalRollup.on_time_fix_rate,
  };

  const techSummary = {
    netsec: {
      total: globalRollup.scopedIssues.filter((i) => i.pillar === 'netsec').length,
      open: globalRollup.scopedIssues.filter((i) => i.pillar === 'netsec' && !i.is_closed).length,
      resolved: globalRollup.scopedIssues.filter((i) => i.pillar === 'netsec' && i.is_closed).length,
      vulns: globalRollup.scopedIssues.filter((i) => i.pillar === 'netsec' && i.subkind === 'vuln').length,
      baselines: globalRollup.scopedIssues.filter((i) => i.pillar === 'netsec' && i.subkind === 'baseline').length,
      weak_passwords: globalRollup.scopedIssues.filter((i) => i.pillar === 'netsec' && i.subkind === 'weak_password').length,
      high_risk_ports: globalRollup.scopedIssues.filter((i) => i.pillar === 'netsec' && i.subkind === 'high_risk_port').length,
      acl: globalRollup.scopedIssues.filter((i) => i.pillar === 'netsec' && i.subkind === 'acl').length,
    },
    datasec: {
      total: globalRollup.scopedIssues.filter((i) => i.pillar === 'datasec').length,
      open: globalRollup.scopedIssues.filter((i) => i.pillar === 'datasec' && !i.is_closed).length,
      resolved: globalRollup.scopedIssues.filter((i) => i.pillar === 'datasec' && i.is_closed).length,
      data_risks: globalRollup.scopedIssues.filter((i) => i.pillar === 'datasec' && i.subkind !== 'audit_event').length,
      audit_events: globalRollup.scopedIssues.filter((i) => i.pillar === 'datasec' && i.subkind === 'audit_event').length,
    },
  };

  return {
    organizations,
    systems: systemsList,
    compliance_summary: complianceSummary,
    tech_summary: techSummary,
    _allIssues: allNormalizedIssues,
  };
}

/**
 * Returns perspective-specific detail for either:
 * - Org / Dept (Management Summary View: 4 KPIs + dual-axis trend + 3-pillar distribution + sorted system governance matrix)
 * - Single Business System (Execution View: 6 asset tabs + compliance/netsec/datasec risk loop)
 */
export async function getOrgAssetNodeDetail(pool, { org_name = '', dept_name = '', system_name = '' } = {}) {
  const tree = await getOrgAssetTree(pool);
  let targetSystems = tree.systems;
  if (org_name) targetSystems = targetSystems.filter((s) => s.org_name === org_name);
  if (dept_name) targetSystems = targetSystems.filter((s) => s.dept_name === dept_name);
  if (system_name) targetSystems = targetSystems.filter((s) => s.system_name === system_name);

  const sysNames = targetSystems.map((s) => s.system_name);
  const sysSet = new Set(sysNames);
  const deptNames = Array.from(new Set(targetSystems.map((s) => s.dept_name)));
  const isAll = !org_name && !dept_name && !system_name;

  // Deduplicated issues for this scope -> KPIs, dual-axis trend & 3-category open distribution
  const dedupIssues = [];
  const seenKeys = new Set();
  for (const iss of tree._allIssues || []) {
    if ((isAll || iss.systems.some((sn) => sysSet.has(sn))) && !seenKeys.has(iss.key)) {
      seenKeys.add(iss.key);
      dedupIssues.push(iss);
    }
  }

  const totalIssues = dedupIssues.length;
  const openIssues = dedupIssues.filter((i) => !i.is_closed).length;
  const resolvedIssues = totalIssues - openIssues;
  const overdueIssues = dedupIssues.filter((i) => !i.is_closed && i.is_overdue).length;
  const highTotal = dedupIssues.filter((i) => i.is_high).length;
  const highOpen = dedupIssues.filter((i) => i.is_high && !i.is_closed).length;
  const highFixedOntime = dedupIssues.filter((i) => i.is_high && i.is_closed && !i.is_overdue).length;

  const riskSystemsCount = targetSystems.filter((s) => s.open_issues > 0).length;
  const djbhPassedCount = targetSystems.filter((s) => s.djbh_status === 'passed').length;

  const managementSummary = {
    kpis: {
      systems: {
        unhandled: riskSystemsCount,
        total: targetSystems.length,
        rate: targetSystems.length > 0 ? Math.round(((targetSystems.length - riskSystemsCount) / targetSystems.length) * 100) : 100,
        delta: '环比 +0%',
      },
      djbh: {
        unhandled: targetSystems.length - djbhPassedCount,
        passed: djbhPassedCount,
        total: targetSystems.length,
        rate: targetSystems.length > 0 ? Math.round((djbhPassedCount / targetSystems.length) * 100) : 0,
        delta: '同比 +12%',
      },
      open_risks: {
        unhandled: openIssues,
        total: totalIssues,
        overdue: overdueIssues,
        rate: totalIssues > 0 ? Math.round((resolvedIssues / totalIssues) * 100) : 100,
        delta: calcMomDelta(dedupIssues),
      },
      high_ontime: {
        unhandled: highOpen,
        total: highTotal,
        rate: highTotal > 0 ? Math.round((highFixedOntime / highTotal) * 100) : 100,
        delta: '环比 +4%',
      },
    },
    trend: buildDualAxisTrend(dedupIssues, 14),
    open_distribution: {
      djbh: dedupIssues.filter((i) => !i.is_closed && i.pillar === 'djbh').length,
      netsec: dedupIssues.filter((i) => !i.is_closed && i.pillar === 'netsec').length,
      datasec: dedupIssues.filter((i) => !i.is_closed && i.pillar === 'datasec').length,
      total_open: openIssues,
    },
  };

  const belongs = (candidates) => {
    if (isAll) return true;
    for (const c of candidates) {
      if (!c) continue;
      if (sysNames.some((sn) => matchSystem(c, sn)) || deptNames.some((dn) => matchSystem(c, dn))) {
        return true;
      }
    }
    return false;
  };

  const [hostsRes, dbsRes, risksRes, workItemsRes, dscEventsRes, dscBaselinesRes, staffRes] = await Promise.all([
    pool.query('SELECT * FROM asset_platform_hosts ORDER BY last_synced_at DESC LIMIT 300').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM asset_platform_databases ORDER BY created_at DESC LIMIT 200').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM unified_risks ORDER BY updated_at DESC LIMIT 300').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM soc_work_items ORDER BY updated_at DESC LIMIT 300').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM dsc_risk_events ORDER BY occurred_at DESC LIMIT 200').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM dsc_baselines ORDER BY id ASC LIMIT 100').catch(() => ({ rows: [] })),
    pool.query('SELECT id, username, display_name, org_unit_code, role_codes_json, contact, status FROM orch_staff').catch(() => ({ rows: [] })),
  ]);

  const hosts = hostsRes.rows.filter((h) => belongs([h.business_system, h.business_unit, h.hostname]));
  const databases = dbsRes.rows.filter((d) => belongs([d.business_unit, d.name]));

  const middlewares = [];
  const packages = [];
  const ports = [];
  const accountsMap = new Map();

  for (const h of hosts) {
    const comps = Array.isArray(h.components_json) ? h.components_json : [];
    for (const c of comps) {
      const name = String(c.name || c.software || c.product || '未知组件');
      const version = String(c.version || '未知版本');
      const entry = { name, version, host: h.hostname, ip: h.ip_address, system: h.business_unit || system_name || '-' };
      if (/nginx|apache|tomcat|redis|kafka|rabbitmq|haproxy|envoy|iis|weblogic|jboss|kibana|elastic|docker|containerd/i.test(name)) {
        middlewares.push(entry);
      } else {
        packages.push(entry);
      }
    }
    for (const p of parsePorts(h.ports)) {
      ports.push({
        port: p,
        protocol: 'TCP',
        host: h.hostname,
        ip: h.ip_address,
        high_risk: HIGH_RISK_PORTS.has(p),
        service: p === '22' ? 'SSH' : p === '3306' ? 'MySQL' : p === '5432' ? 'PostgreSQL' : p === '6379' ? 'Redis' : p === '80' ? 'HTTP' : p === '443' ? 'HTTPS' : p === '3389' ? 'RDP' : 'TCP',
      });
    }
    if (h.owner) {
      accountsMap.set(`host:${h.owner}`, {
        account: h.owner,
        type: '主机运维账号',
        privilege: '运维管理员',
        target: `${h.hostname} (${h.ip_address || '-'})`,
        status: 'ACTIVE',
      });
    }
  }

  for (const db of databases) {
    if (db.port) {
      ports.push({
        port: String(db.port),
        protocol: 'TCP',
        host: db.name,
        ip: db.host,
        high_risk: HIGH_RISK_PORTS.has(String(db.port)),
        service: db.engine || 'Database',
      });
    }
    if (db.owner) {
      accountsMap.set(`db:${db.owner}:${db.name}`, {
        account: db.owner,
        type: '数据库管理账号',
        privilege: 'DBA / 读写权限',
        target: `${db.name} (${db.engine})`,
        status: 'ACTIVE',
      });
    }
  }

  for (const st of staffRes.rows) {
    if (isAll || targetSystems.some((s) => s.owner === st.display_name)) {
      accountsMap.set(`staff:${st.username}`, {
        account: `${st.display_name} (${st.username})`,
        type: '平台安全运营账号',
        privilege: (st.role_codes_json || []).join(', ') || '运营人员',
        target: st.org_unit_code,
        status: st.status === 'active' ? 'ACTIVE' : 'DISABLED',
      });
    }
  }

  const workItems = workItemsRes.rows.filter(
    (w) => w.source_ref_type !== 'hot_intel' && belongs([w.business_system, w.department, w.title])
  );
  const risksDjbh = [];
  const ownerMap = await getActiveRoleOwnerMap(pool);
  const netsecRisks = [];
  const datasecRisks = [];

  for (const wi of workItems) {
    const isClosed = CLOSED_STATUSES.has(String(wi.status || '').toLowerCase());
    const isData = wi.domain === 'data_security' || wi.item_type === 'data_security_finding';
    const isDjbh = /等保|合规测评|基线合规/.test(`${wi.title} ${wi.summary}`);
    const fallbackRole = isData ? 'DATA_SEC' : isDjbh ? 'APP_OWNER' : 'NET_POLICY';
    const rec = {
      id: wi.id,
      item_no: wi.item_no,
      title: wi.title,
      severity: wi.severity,
      status: wi.status,
      is_closed: isClosed,
      owner: ownerMap.resolveOwner(wi.owner, fallbackRole),
      source: wi.source_system,
      pillar: isDjbh ? 'djbh' : isData ? 'datasec' : 'netsec',
      subtype: isDjbh ? '等保合规' : isData ? '数据安全风险' : classifyNetSecType(`${wi.title} ${wi.summary}`),
      updated_at: wi.updated_at,
      work_item_id: wi.id,
      verification_status: wi.verification_status,
    };
    if (isDjbh) risksDjbh.push(rec);
    else if (isData) datasecRisks.push(rec);
    else netsecRisks.push(rec);
  }

  for (const r of risksRes.rows) {
    if (!belongs([r.business_unit, r.asset_name, r.title])) continue;
    const isClosed = CLOSED_STATUSES.has(String(r.status || '').toLowerCase());
    const isData = r.source_module === 'data_security';
    const isDjbh = /等保|基线|合规/.test(`${r.title} ${r.risk_type}`);
    const fallbackRole = isData ? 'DATA_SEC' : isDjbh ? 'APP_OWNER' : 'NET_POLICY';
    const rec = {
      id: r.risk_id,
      item_no: r.risk_id,
      title: r.title,
      severity: r.risk_level || 'high',
      status: r.status,
      is_closed: isClosed,
      owner: ownerMap.resolveOwner(r.owner, fallbackRole),
      source: r.source_module,
      pillar: isDjbh && !isData ? 'djbh' : isData ? 'datasec' : 'netsec',
      subtype: isDjbh && !isData ? '等保基线' : isData ? '数据风险' : classifyNetSecType(`${r.title} ${r.risk_type}`),
      updated_at: r.updated_at,
      work_item_id: null,
      verification_status: isClosed ? 'passed' : 'pending',
    };
    if (rec.pillar === 'djbh') risksDjbh.push(rec);
    else if (rec.pillar === 'datasec') datasecRisks.push(rec);
    else netsecRisks.push(rec);
  }

  for (const bl of dscBaselinesRes.rows) {
    if (!isAll && !sysSet.has('核心数据平台') && !sysSet.has('上海市卫生健康数据融合平台')) continue;
    const isClosed = bl.status === 'pass' || bl.status === 'passed';
    risksDjbh.push({
      id: bl.id,
      item_no: bl.id,
      title: `[等保/合规基线] ${bl.title}`,
      severity: bl.severity || 'high',
      status: bl.status || 'fail',
      is_closed: isClosed,
      owner: ownerMap.resolveOwner('', 'DATA_SEC'),
      source: '合规基线检测',
      pillar: 'djbh',
      subtype: '等保基线',
      updated_at: bl.updated_at || new Date().toISOString(),
      work_item_id: null,
      verification_status: isClosed ? 'passed' : 'pending',
    });
  }

  for (const de of dscEventsRes.rows) {
    if (!belongs([de.asset_name, '核心数据平台'])) continue;
    datasecRisks.push({
      id: de.id,
      item_no: de.id,
      title: `[数安审计] ${de.event_type || '敏感数据异常'} · ${de.asset_name || '-'}`,
      severity: de.severity || 'high',
      status: de.status || 'open',
      is_closed: CLOSED_STATUSES.has(String(de.status || '').toLowerCase()),
      owner: de.actor || '王芳',
      source: '数据安全审计',
      pillar: 'datasec',
      subtype: '数安审计事件',
      updated_at: de.occurred_at,
      work_item_id: null,
      verification_status: 'pending',
    });
  }

  return {
    perspective: system_name ? 'system' : 'management',
    scope: { org_name, dept_name, system_name },
    management_summary: managementSummary,
    systems: targetSystems,
    hosts,
    databases,
    middlewares,
    packages,
    ports,
    accounts: Array.from(accountsMap.values()),
    risks_djbh: risksDjbh.slice(0, 60),
    risks_netsec: netsecRisks.slice(0, 80),
    risks_datasec: datasecRisks.slice(0, 80),
    work_items: workItems.slice(0, 60),
  };
}

/**
 * 1-click "下发处置" from Application System Execution View:
 * creates a linked Operations Center work item and auto-binds the 6-step orchestration flow.
 */
export async function dispatchSystemRiskToOps(pool, payload = {}, actor = 'admin') {
  const title = String(payload.title || '').trim();
  if (!title) throw new Error('风险标题不能为空');
  const pillar = String(payload.pillar || 'netsec');
  const domain = pillar === 'datasec' ? 'data_security' : 'risk_governance';
  const itemType = pillar === 'datasec' ? 'data_security_finding' : 'risk_item';
  const item = await createWorkItem(
    pool,
    {
      title,
      summary: `来自业务系统「${payload.system_name || '核心业务系统'}」一键下发处置（分类：${payload.subtype || pillar}）`,
      domain,
      item_type: itemType,
      severity: payload.severity || 'high',
      business_system: payload.system_name || '核心业务系统',
      department: payload.dept_name || '安全运营中心',
      owner: payload.owner || '',
      source_system: `资产系统(${payload.system_name || '-'})`,
    },
    actor
  );
  return { ok: true, item };
}

export async function upsertBusinessSystem(pool, payload = {}, actor = 'admin') {
  await ensureOrgAssetTreeSchema(pool);
  const orgName = String(payload.org_name || '数智科技集团').trim();
  const deptName = String(payload.dept_name || '核心交易与支付部').trim();
  const systemName = String(payload.system_name || '').trim();
  if (!systemName) throw new Error('应用系统名称不能为空');

  const id = payload.id || `sys_${crypto.randomUUID().slice(0, 10)}`;
  const systemCode = String(payload.system_code || `SYS-${crypto.randomUUID().slice(0, 6).toUpperCase()}`).trim();
  const djbhLevel = ['一级', '二级', '三级', '四级', '未定级'].includes(payload.djbh_level) ? payload.djbh_level : '二级';
  const djbhStatus = ['passed', 'testing', 'not_started', 'expired'].includes(payload.djbh_status) ? payload.djbh_status : 'testing';

  const { rows } = await pool.query(
    `INSERT INTO org_business_systems (
      id, org_name, dept_name, system_name, system_code, owner,
      djbh_level, djbh_status, djbh_cert_date, djbh_expire_date, criticality, description, updated_at
    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())
    ON CONFLICT (system_name) DO UPDATE SET
      org_name = EXCLUDED.org_name,
      dept_name = EXCLUDED.dept_name,
      system_code = EXCLUDED.system_code,
      owner = EXCLUDED.owner,
      djbh_level = EXCLUDED.djbh_level,
      djbh_status = EXCLUDED.djbh_status,
      djbh_cert_date = EXCLUDED.djbh_cert_date,
      djbh_expire_date = EXCLUDED.djbh_expire_date,
      criticality = EXCLUDED.criticality,
      description = EXCLUDED.description,
      updated_at = NOW()
    RETURNING *`,
    [
      id,
      orgName,
      deptName,
      systemName,
      systemCode,
      String(payload.owner || '运维负责人').trim(),
      djbhLevel,
      djbhStatus,
      String(payload.djbh_cert_date || '').trim(),
      String(payload.djbh_expire_date || '').trim(),
      String(payload.criticality || 'important').trim(),
      String(payload.description || '').trim(),
    ]
  );

  await recordPlatformAudit(pool, {
    module: 'assets',
    action: 'upsert_business_system',
    targetType: 'org_business_system',
    targetId: rows[0].id,
    actor,
    result: 'success',
    detail: { org_name: orgName, dept_name: deptName, system_name: systemName, djbh_level: djbhLevel, djbh_status: djbhStatus },
  });
  return rows[0];
}

export async function deleteBusinessSystem(pool, id, actor = 'admin') {
  await ensureOrgAssetTreeSchema(pool);
  const { rowCount } = await pool.query('DELETE FROM org_business_systems WHERE id = $1', [id]);
  await recordPlatformAudit(pool, {
    module: 'assets',
    action: 'delete_business_system',
    targetType: 'org_business_system',
    targetId: id,
    actor,
    result: 'success',
  });
  return { ok: rowCount > 0 };
}
