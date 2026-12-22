import crypto from 'node:crypto';

const HIGH_RISK_PORTS = [21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5901, 6379, 9200, 27017];
const SEVERITY_ORDER = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };

function httpError(status, message) {
  const err = new Error(message);
  err.status = status;
  return err;
}

function maxSev(a, b) {
  return (SEVERITY_ORDER[b] || 0) > (SEVERITY_ORDER[a] || 0) ? b : a;
}

function ipToUint32(ip) {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = (val << 8) + n;
  }
  return val >>> 0;
}

function isRfc1918Uint(u) {
  if (u === null) return false;
  // 10.0.0.0/8
  if ((u >>> 24) === 10) return true;
  // 172.16.0.0/12
  if ((u >>> 20) === 0xac1) return true;
  // 192.168.0.0/16
  if ((u >>> 16) === 0xc0a8) return true;
  // 100.64.0.0/10 (RFC6598)
  if ((u >>> 22) === 0x191) return true;
  // 127.0.0.0/8
  if ((u >>> 24) === 127) return true;
  return false;
}

export function parseCidr(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s || s === 'any' || s === '*' || s === 'all' || s === '0.0.0.0/0' || s === '::/0' || s === '0.0.0.0') {
    return { raw: raw || 'any', start: 0, end: 0xffffffff, prefix: 0, isAny: true, isInternet: true, isRfc1918: false };
  }
  const [ipPart, prefPart] = s.split('/');
  const u = ipToUint32(ipPart);
  if (u === null) {
    return { raw: s, start: null, end: null, prefix: null, isAny: false, isInternet: false, isRfc1918: false };
  }
  const prefix = prefPart !== undefined ? Math.max(0, Math.min(32, Number(prefPart))) : 32;
  if (Number.isNaN(prefix)) {
    return { raw: s, start: u, end: u, prefix: 32, isAny: false, isInternet: !isRfc1918Uint(u), isRfc1918: isRfc1918Uint(u) };
  }
  if (prefix === 0) {
    return { raw: s, start: 0, end: 0xffffffff, prefix: 0, isAny: true, isInternet: true, isRfc1918: false };
  }
  const mask = prefix === 32 ? 0xffffffff : ((0xffffffff << (32 - prefix)) >>> 0);
  const start = (u & mask) >>> 0;
  const end = (start | (~mask >>> 0)) >>> 0;
  const rfc = isRfc1918Uint(start) && isRfc1918Uint(end);
  return { raw: `${ipPart}/${prefix}`, start, end, prefix, isAny: false, isInternet: !rfc, isRfc1918: rfc };
}

function cidrContains(outer, inner) {
  if (!outer || !inner) return false;
  if (outer.isAny) return true;
  if (inner.isAny) return false;
  if (outer.start === null || inner.start === null) return outer.raw === inner.raw;
  return outer.start <= inner.start && outer.end >= inner.end;
}

export function parsePorts(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s || s === 'any' || s === '*' || s === 'all' || s === '0-65535' || s === '1-65535') {
    return { raw: raw || 'any', ranges: [[1, 65535]], width: 65535, isAny: true, highRiskHits: [...HIGH_RISK_PORTS] };
  }
  const tokens = s.split(/[,\s;/]+/).filter(Boolean);
  const ranges = [];
  for (const tok of tokens) {
    const clean = tok.replace(/^(tcp|udp):/i, '');
    if (clean === 'any' || clean === '*') {
      return { raw: raw, ranges: [[1, 65535]], width: 65535, isAny: true, highRiskHits: [...HIGH_RISK_PORTS] };
    }
    const m = clean.match(/^(\d+)-(\d+)$/);
    if (m) {
      const a = Math.max(1, Math.min(65535, Number(m[1])));
      const b = Math.max(a, Math.min(65535, Number(m[2])));
      ranges.push([a, b]);
    } else if (/^\d+$/.test(clean)) {
      const p = Math.max(1, Math.min(65535, Number(clean)));
      ranges.push([p, p]);
    }
  }
  if (ranges.length === 0) {
    return { raw: raw, ranges: [], width: 0, isAny: false, highRiskHits: [] };
  }
  ranges.sort((a, b) => a[0] - b[0]);
  const merged = [ranges[0]];
  for (let i = 1; i < ranges.length; i++) {
    const prev = merged[merged.length - 1];
    if (ranges[i][0] <= prev[1] + 1) prev[1] = Math.max(prev[1], ranges[i][1]);
    else merged.push(ranges[i]);
  }
  const width = merged.reduce((acc, [a, b]) => acc + (b - a + 1), 0);
  const highRiskHits = HIGH_RISK_PORTS.filter((hp) => merged.some(([a, b]) => hp >= a && hp <= b));
  return { raw, ranges: merged, width, isAny: width >= 65530, highRiskHits };
}

function portsContain(outer, inner) {
  if (!outer || !inner) return false;
  if (outer.isAny) return true;
  if (inner.isAny || !inner.ranges.length) return false;
  return inner.ranges.every(([ia, ib]) => outer.ranges.some(([oa, ob]) => oa <= ia && ob >= ib));
}

function protoContains(outerProto, innerProto) {
  const o = String(outerProto || 'tcp').trim().toLowerCase();
  const i = String(innerProto || 'tcp').trim().toLowerCase();
  if (o === 'any' || o === 'all' || o === '*') return true;
  return o === i;
}

function splitRefs(raw) {
  return String(raw || '')
    .split(/[,;\s]+/)
    .map((x) => x.trim().toLowerCase())
    .filter((x) => x && x !== '-');
}

function normalizeFlag(category, code, severity, message) {
  return { category, code, severity, message };
}

export async function loadAssetLifecycleContext(pool) {
  const [hostsRes, dbsRes, websRes, profRes, decommRes] = await Promise.all([
    pool.query('SELECT hostname, ip_address, public_ip, status, business_system FROM asset_platform_hosts'),
    pool.query('SELECT name, host, status, business_system FROM asset_platform_databases'),
    pool.query('SELECT target, resolved_ip, status, business_system FROM asset_platform_websites'),
    pool.query('SELECT asset_key, hostname, ip_address, business_system FROM asset_business_profiles'),
    pool.query('SELECT business_system FROM decommissioned_business_systems'),
  ]);

  const activeKeys = new Set();
  const offlineKeys = new Set();
  const decommissionedSystems = new Set(decommRes.rows.map((r) => String(r.business_system || '').trim().toLowerCase()).filter(Boolean));

  for (const h of hostsRes.rows) {
    const isOff = ['offline', 'decommissioned', 'retired', '已下线'].includes(String(h.status || '').toLowerCase());
    for (const k of [h.hostname, h.ip_address, h.public_ip]) {
      const ck = String(k || '').trim().toLowerCase();
      if (!ck) continue;
      if (isOff) offlineKeys.add(ck);
      else activeKeys.add(ck);
    }
  }
  for (const d of dbsRes.rows) {
    const isOff = ['offline', 'decommissioned', 'retired'].includes(String(d.status || '').toLowerCase());
    for (const k of [d.name, d.host]) {
      const ck = String(k || '').trim().toLowerCase();
      if (!ck) continue;
      if (isOff) offlineKeys.add(ck);
      else activeKeys.add(ck);
    }
  }
  for (const w of websRes.rows) {
    const isOff = ['offline', 'decommissioned', 'retired'].includes(String(w.status || '').toLowerCase());
    for (const k of [w.target, w.resolved_ip]) {
      const ck = String(k || '').trim().toLowerCase();
      if (!ck) continue;
      if (isOff) offlineKeys.add(ck);
      else activeKeys.add(ck);
    }
  }
  return { activeKeys, offlineKeys, decommissionedSystems };
}

function evaluateCommonLifecycle(rule, ctx, nowMs) {
  const flags = [];
  const DAY = 24 * 3600 * 1000;

  if (rule.status === 'failed') {
    flags.push(normalizeFlag('dispatch_failed', 'rule_failed', 'high', '规则下发失败，需核查连接器状态'));
  }

  if (rule.expires_at) {
    const expMs = new Date(rule.expires_at).getTime();
    if (!Number.isNaN(expMs)) {
      if (expMs < nowMs) {
        flags.push(normalizeFlag('expired', 'policy_expired', 'high', '策略已过期未回收'));
      } else if (expMs - nowMs <= 14 * DAY) {
        flags.push(normalizeFlag('expired', 'expiring_soon', 'medium', '策略14天内即将到期'));
      }
    }
  }

  const bs = String(rule.business_system || '').trim().toLowerCase();
  if (bs && (ctx.decommissionedSystems.has(bs) || bs.includes('已下线') || bs.includes('decommission'))) {
    flags.push(normalizeFlag('asset_offline', 'system_offline', 'high', `关联业务系统「${rule.business_system}」已下线`));
  }

  const refs = splitRefs(rule.asset_refs);
  if (refs.length > 0) {
    const offlineMatched = refs.filter((ref) => ctx.offlineKeys.has(ref) || !ctx.activeKeys.has(ref));
    if (offlineMatched.length > 0) {
      flags.push(
        normalizeFlag(
          'asset_offline',
          'asset_offline_or_missing',
          'high',
          `关联资产已下线或不存在：${offlineMatched.slice(0, 3).join(', ')}`
        )
      );
    }
  }

  return flags;
}

export async function runFullPolicyAudit(pool) {
  const [{ rows: rules }, ctx] = await Promise.all([
    pool.query('SELECT * FROM defense_rules ORDER BY created_at ASC, id ASC'),
    loadAssetLifecycleContext(pool),
  ]);

  const nowMs = Date.now();
  const fwRules = rules.filter((r) => r.product_type === 'firewall');
  const parsedFw = fwRules.map((r) => ({
    rule: r,
    src: r.src_cidr ? parseCidr(r.src_cidr) : null,
    dst: r.dst_cidr ? parseCidr(r.dst_cidr) : null,
    ports: r.dst_ports ? parsePorts(r.dst_ports) : null,
    proto: String(r.protocol || 'tcp').toLowerCase(),
    action: String(r.action || 'block').toLowerCase(),
    isAllow: ['allow', 'permit'].includes(String(r.action || '').toLowerCase()),
  }));

  const flagsById = new Map();
  for (const r of rules) {
    flagsById.set(r.id, evaluateCommonLifecycle(r, ctx, nowMs));
  }

  // Firewall compliance checks (unified thresholds)
  for (let i = 0; i < parsedFw.length; i++) {
    const cur = parsedFw[i];
    const flags = flagsById.get(cur.rule.id);
    if (cur.rule.status === 'disabled') continue;

    const { src, dst, ports } = cur;
    if (cur.isAllow && src && dst && ports) {
      // Any-to-Any
      const anyFields = [src.isAny, dst.isAny, ports.isAny].filter(Boolean).length;
      if (anyFields >= 2) {
        flags.push(normalizeFlag('over_permissive', 'any_to_any', 'critical', 'Any-to-Any 过宽放行'));
      }

      // Source width
      if (src.isAny) {
        flags.push(
          normalizeFlag(
            'over_permissive',
            'src_any',
            src.isInternet ? 'critical' : 'high',
            `源地址过粗 (${src.raw})`
          )
        );
      } else if (src.prefix !== null && src.prefix <= 23) {
        flags.push(normalizeFlag('over_permissive', 'src_broad', 'high', `源网段过宽 (/${src.prefix})`));
      } else if (src.prefix === 24) {
        flags.push(normalizeFlag('over_permissive', 'src_24', 'medium', '源网段为 /24 建议进一步收敛'));
      }

      // Destination width
      if (dst.isAny) {
        flags.push(
          normalizeFlag(
            'over_permissive',
            'dst_any',
            dst.isInternet ? 'critical' : 'high',
            `目的地址过粗 (${dst.raw})`
          )
        );
      } else if (dst.prefix !== null && dst.prefix <= 23) {
        flags.push(normalizeFlag('over_permissive', 'dst_broad', 'high', `目的网段过宽 (/${dst.prefix})`));
      } else if (dst.prefix === 24) {
        flags.push(normalizeFlag('over_permissive', 'dst_24', 'medium', '目的网段为 /24 建议进一步收敛'));
      }

      // Port width
      if (ports.isAny) {
        flags.push(normalizeFlag('over_permissive', 'port_any', 'critical', '放行全端口 (any)'));
      } else if (ports.width > 50) {
        flags.push(normalizeFlag('over_permissive', 'port_broad', 'high', `端口范围过宽 (${ports.width}个)`));
      } else if (ports.width >= 11) {
        flags.push(normalizeFlag('over_permissive', 'port_review', 'medium', `端口范围较宽 (${ports.width}个)`));
      }

      // High-risk ports exposure
      if (ports.highRiskHits.length > 0) {
        const hitStr = ports.highRiskHits.slice(0, 4).join(',');
        if (src.isInternet) {
          flags.push(normalizeFlag('over_permissive', 'internet_high_risk_port', 'critical', `互联网高危端口暴露 (${hitStr})`));
        } else if (src.prefix !== null && src.prefix < 28) {
          flags.push(normalizeFlag('over_permissive', 'internal_high_risk_port_broad', 'high', `内网高危端口源范围过宽 (${hitStr})`));
        }
      }

      // Self-connect / overlap hint
      if (!src.isAny && src.start !== null && src.start === dst.start && src.end === dst.end) {
        if (src.prefix === 32) {
          flags.push(normalizeFlag('redundant', 'self_connect', 'medium', '同主机 /32 自连待复核'));
        } else {
          flags.push(normalizeFlag('redundant', 'same_subnet_overlap', 'low', '源目的网段重叠待复核'));
        }
      }
    }

    // Check dst /32 IP against offline assets if asset_refs empty
    if (dst && dst.prefix === 32 && !splitRefs(cur.rule.asset_refs).length) {
      const dstIp = dst.raw.split('/')[0];
      if (ctx.offlineKeys.has(dstIp) && !flags.some((f) => f.category === 'asset_offline')) {
        flags.push(normalizeFlag('asset_offline', 'dst_asset_offline', 'high', `目的资产 IP (${dstIp}) 已下线`));
      }
    }

    // Redundancy / Duplicate / Shadowing vs earlier firewall rules
    if (src && dst && ports) {
      for (let j = 0; j < i; j++) {
        const prev = parsedFw[j];
        if (prev.rule.status === 'disabled' || !prev.src || !prev.dst || !prev.ports) continue;

        const exactDup =
          prev.src.raw === src.raw &&
          prev.dst.raw === dst.raw &&
          prev.ports.raw === ports.raw &&
          prev.proto === cur.proto &&
          prev.action === cur.action;
        if (exactDup) {
          flags.push(
            normalizeFlag('redundant', 'duplicate_rule', 'medium', `与策略 ${prev.rule.rule_code} 重复冗余`)
          );
          break;
        }

        const isCovered =
          cidrContains(prev.src, src) &&
          cidrContains(prev.dst, dst) &&
          portsContain(prev.ports, ports) &&
          protoContains(prev.proto, cur.proto);
        if (isCovered && prev.isAllow === cur.isAllow) {
          if (cur.rule.policy_model === 'application-form') {
            flags.push(
              normalizeFlag('redundant', 'overlap_merge', 'low', `被申请单策略 ${prev.rule.rule_code} 覆盖，可合并`)
            );
          } else {
            flags.push(
              normalizeFlag('redundant', 'shadowed_rule', 'high', `策略被前序规则 ${prev.rule.rule_code} 遮蔽`)
            );
          }
          break;
        }
      }
    }
  }

  // Persist flags & risk_level back to defense_rules
  const byCategory = { over_permissive: 0, redundant: 0, expired: 0, asset_offline: 0 };
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  let fwRiskPolicyCount = 0;
  let fwFindingCount = 0;

  for (const r of rules) {
    const flags = flagsById.get(r.id) || [];
    let level = 'none';
    for (const f of flags) {
      level = maxSev(level, f.severity);
      if (r.product_type === 'firewall') {
        fwFindingCount += 1;
        if (byCategory[f.category] !== undefined) byCategory[f.category] += 1;
        if (bySeverity[f.severity] !== undefined) bySeverity[f.severity] += 1;
      }
    }
    if (r.product_type === 'firewall' && flags.length > 0) fwRiskPolicyCount += 1;

    await pool.query(
      `UPDATE defense_rules SET risk_level = $1, risk_flags_json = $2::jsonb WHERE id = $3`,
      [level, JSON.stringify(flags), r.id]
    );
  }

  return {
    total_firewall: fwRules.length,
    compliant_count: Math.max(0, fwRules.length - fwRiskPolicyCount),
    risk_policy_count: fwRiskPolicyCount,
    finding_count: fwFindingCount,
    by_category: byCategory,
    by_severity: bySeverity,
  };
}

export async function getAclAuditOverview(pool, { issue_type = 'all', risk_level = 'all', q = '' } = {}) {
  const summary = await runFullPolicyAudit(pool);
  const where = [`product_type = 'firewall'`];
  const params = [];
  let idx = 1;

  if (risk_level && risk_level !== 'all') {
    where.push(`risk_level = $${idx++}`);
    params.push(String(risk_level).toLowerCase());
  }
  if (q && String(q).trim()) {
    const kw = `%${String(q).trim()}%`;
    where.push(
      `(rule_code ILIKE $${idx} OR name ILIKE $${idx} OR ticket_no ILIKE $${idx} OR business_system ILIKE $${idx} OR asset_refs ILIKE $${idx} OR src_cidr ILIKE $${idx} OR dst_cidr ILIKE $${idx})`
    );
    params.push(kw);
    idx++;
  }

  const [{ rows: allPolicies }, { rows: alerts }, { rows: decomm }] = await Promise.all([
    pool.query(`SELECT * FROM defense_rules WHERE ${where.join(' AND ')} ORDER BY updated_at DESC, created_at DESC`, params),
    pool.query('SELECT * FROM acl_audit_alerts ORDER BY created_at DESC LIMIT 40'),
    pool.query('SELECT * FROM decommissioned_business_systems ORDER BY decommissioned_at DESC'),
  ]);

  const policies = issue_type && issue_type !== 'all'
    ? allPolicies.filter((p) => {
        const flags = Array.isArray(p.risk_flags_json) ? p.risk_flags_json : [];
        return flags.some((f) => f.category === issue_type);
      })
    : allPolicies;

  return {
    policies,
    stats: {
      ...summary,
      unread_alerts: alerts.filter((a) => a.status === 'unread').length,
      decommissioned_systems_count: decomm.length,
    },
    alerts,
    decommissioned_systems: decomm,
  };
}

export async function triggerAssetChangeAclAudit(
  pool,
  { trigger_type = 'asset_updated', asset_name = '', asset_ip = '', business_system = '', change_detail = '' } = {}
) {
  await runFullPolicyAudit(pool);
  const { rows: fwRows } = await pool.query(`SELECT id, rule_code, name, asset_refs, business_system, src_cidr, dst_cidr FROM defense_rules WHERE product_type = 'firewall'`);

  const nameLow = String(asset_name || '').trim().toLowerCase();
  const ipLow = String(asset_ip || '').trim().toLowerCase();
  const bsLow = String(business_system || '').trim().toLowerCase();

  const affected = fwRows.filter((r) => {
    const refs = splitRefs(r.asset_refs);
    const rBs = String(r.business_system || '').trim().toLowerCase();
    const rSrc = String(r.src_cidr || '').trim().toLowerCase().split('/')[0];
    const rDst = String(r.dst_cidr || '').trim().toLowerCase().split('/')[0];
    if (nameLow && refs.includes(nameLow)) return true;
    if (ipLow && (refs.includes(ipLow) || rSrc === ipLow || rDst === ipLow)) return true;
    if (bsLow && rBs && (rBs === bsLow || rBs.includes(bsLow) || bsLow.includes(rBs))) return true;
    return false;
  });

  const criticalEvent = ['asset_deleted', 'asset_offline', 'system_offline'].includes(trigger_type);
  if (affected.length === 0 && !criticalEvent) {
    return null;
  }

  const label =
    trigger_type === 'asset_deleted'
      ? '资产删除'
      : trigger_type === 'asset_offline'
      ? '资产下线'
      : trigger_type === 'system_offline'
      ? '业务系统下线'
      : '资产异动';
  const targetLabel = business_system && trigger_type === 'system_offline'
    ? business_system
    : `${asset_name || '-'}${asset_ip ? ` (${asset_ip})` : ''}`;
  const codes = affected.slice(0, 4).map((r) => r.rule_code).join(', ');
  const summary = affected.length > 0
    ? `${label}「${targetLabel}」自动触发 ACL 审计：发现 ${affected.length} 条防火墙策略受影响（${codes}${affected.length > 4 ? ' 等' : ''}）${change_detail ? ` · ${change_detail}` : ''}`
    : `${label}「${targetLabel}」已完成 ACL 自动审计，暂无绑定防火墙策略受影响`;

  const id = `acl_alt_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  const { rows } = await pool.query(
    `INSERT INTO acl_audit_alerts
       (id, trigger_type, asset_name, asset_ip, business_system, affected_rule_ids, affected_rule_count, summary, status)
     VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,'unread')
     RETURNING *`,
    [
      id,
      trigger_type,
      String(asset_name || ''),
      String(asset_ip || ''),
      String(business_system || ''),
      JSON.stringify(affected.map((r) => r.id)),
      affected.length,
      summary,
    ]
  );
  return rows[0];
}

export async function decommissionBusinessSystem(pool, { business_system, reason = '', operator = 'admin' } = {}) {
  const clean = String(business_system || '').trim();
  if (!clean) throw httpError(400, '业务系统名称不能为空');

  await pool.query(
    `INSERT INTO decommissioned_business_systems (business_system, reason, decommissioned_by, decommissioned_at)
     VALUES ($1, $2, $3, NOW())
     ON CONFLICT (business_system) DO UPDATE SET reason = EXCLUDED.reason, decommissioned_by = EXCLUDED.decommissioned_by, decommissioned_at = NOW()`,
    [clean, String(reason || '').trim(), String(operator || 'admin')]
  );

  // Mark matching platform hosts offline when system is explicitly decommissioned
  await pool.query(
    `UPDATE asset_platform_hosts SET status = 'offline' WHERE LOWER(business_system) = LOWER($1)`,
    [clean]
  ).catch(() => {});

  const alert = await triggerAssetChangeAclAudit(pool, {
    trigger_type: 'system_offline',
    business_system: clean,
    change_detail: reason || '管理员标记业务系统下线',
  });
  return { ok: true, business_system: clean, alert };
}

export async function restoreBusinessSystem(pool, businessSystem) {
  const clean = String(businessSystem || '').trim();
  await pool.query(`DELETE FROM decommissioned_business_systems WHERE business_system = $1`, [clean]);
  const summary = await runFullPolicyAudit(pool);
  return { ok: true, audit: summary };
}

export async function updateAclAlertStatus(pool, id, status) {
  const clean = ['unread', 'acknowledged', 'resolved'].includes(String(status || '').toLowerCase())
    ? String(status).toLowerCase()
    : 'acknowledged';
  const { rows } = await pool.query(
    `UPDATE acl_audit_alerts SET status = $1 WHERE id = $2 RETURNING *`,
    [clean, id]
  );
  return rows[0] || null;
}

function parseSimpleCsv(text) {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return [];
  const parseRow = (line) => {
    const out = [];
    let cur = '';
    let inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        inQ = !inQ;
      } else if (ch === ',' && !inQ) {
        out.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  };
  const headers = parseRow(lines[0]);
  return lines.slice(1).map((line) => {
    const vals = parseRow(line);
    const obj = {};
    headers.forEach((h, i) => {
      obj[h] = vals[i] ?? '';
    });
    return obj;
  });
}

function pickField(obj, keys) {
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null && String(obj[k]).trim() !== '') return String(obj[k]).trim();
  }
  return '';
}

export async function importAndAuditFirewallPolicies(pool, { content, policy_model = 'acl-first-match', default_ticket_no = '' } = {}) {
  const raw = String(content || '').trim();
  if (!raw) throw httpError(400, '请提供策略申请单或防火墙导出的 CSV / JSON 内容');

  let records = [];
  if (raw.startsWith('[') || raw.startsWith('{')) {
    const parsed = JSON.parse(raw);
    records = Array.isArray(parsed) ? parsed : (parsed.rules || parsed.items || parsed.policies || [parsed]);
  } else {
    records = parseSimpleCsv(raw);
  }
  if (!records.length) throw httpError(400, '未解析出有效防火墙策略行');

  let imported = 0;
  for (const rec of records.slice(0, 200)) {
    const src = pickField(rec, ['src_cidr', 'src', 'source', '源地址', '源IP', '源网段']) || 'any';
    const dst = pickField(rec, ['dst_cidr', 'dst', 'destination', '目的地址', '目的IP', '目标地址']) || 'any';
    const ports = pickField(rec, ['dst_ports', 'port', 'ports', '端口', '目的端口']) || 'any';
    const proto = (pickField(rec, ['protocol', 'proto', '协议']) || 'tcp').toLowerCase();
    const actionRaw = (pickField(rec, ['action', '动作']) || 'allow').toLowerCase();
    const action = ['deny', 'drop', 'block', '拒绝', '阻断'].includes(actionRaw) ? 'drop' : 'allow';
    const code = pickField(rec, ['rule_code', 'policy_id', 'id', '策略编号', '编号']) || `FW-${new Date().getFullYear()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
    const name = pickField(rec, ['name', 'purpose', 'description', '策略名称', '用途或说明', '用途', '说明']) || `${src} -> ${dst}:${ports}`;
    const ticket = pickField(rec, ['ticket_no', 'ticket', '申请单号', '流程单号']) || default_ticket_no;
    const bs = pickField(rec, ['business_system', 'system', '业务系统']);
    const assets = pickField(rec, ['asset_refs', 'assets', '关联资产', '资产']);
    const expiresRaw = pickField(rec, ['expires_at', 'expire_date', '到期时间', '有效期至']);
    const expiresAt = expiresRaw && !Number.isNaN(new Date(expiresRaw).getTime()) ? new Date(expiresRaw).toISOString() : null;
    const desc = pickField(rec, ['description', 'purpose', '用途或说明', '说明']);
    const ruleContent = `${action} ${proto} ${src} ${dst} eq ${ports}${desc ? ` comment "${desc.slice(0, 80)}"` : ''}`;

    await pool.query(
      `INSERT INTO defense_rules
         (id, rule_code, product_type, name, action, severity, status, ticket_no, business_system, asset_refs, src_cidr, dst_cidr, dst_ports, protocol, policy_model, expires_at, rule_content, description, target_scope, created_by)
       VALUES ($1,$2,'firewall',$3,$4,'medium','deployed',$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'ACL导入审计','acl_import')`,
      [
        `dr_acl_${crypto.randomBytes(4).toString('hex')}`,
        code,
        name.slice(0, 140),
        action,
        ticket,
        bs,
        assets,
        src,
        dst,
        ports,
        proto,
        policy_model,
        expiresAt,
        ruleContent,
        desc,
      ]
    );
    imported += 1;
  }

  const audit = await runFullPolicyAudit(pool);
  return { ok: true, imported, audit };
}
