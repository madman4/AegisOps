import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import { assertSafeOutboundUrl, decryptSecret, encryptSecret, maskSecret } from './securityGuard.js';
import { ingestAttackSurfaceFindings } from './attackSurfaceEngine.js';

const EDR_API_URL = (process.env.EDR_API_URL || 'http://edr:8088').replace(/\/+$/, '');

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EDR_CLIENT_DIR = path.resolve(__dirname, '../../edr/client');

function loadCollectorRelease() {
  try {
    const raw = fs.readFileSync(path.join(EDR_CLIENT_DIR, 'collector_release.json'), 'utf-8');
    return JSON.parse(raw);
  } catch {
    return {
      version: '1.6.12',
      python_source: 'python/collect_server_info_v1.6.12_20261211.py',
      go_source: 'go/collect_v1.6.12_20261211.go',
    };
  }
}

function readEdrClientFile(relPath) {
  const safePath = path.resolve(EDR_CLIENT_DIR, relPath);
  if (!safePath.startsWith(EDR_CLIENT_DIR)) {
    throw new Error('非法采集器文件路径');
  }
  return fs.readFileSync(safePath, 'utf-8');
}

const DEFAULT_SUBDOMAINS = ['www', 'api', 'admin', 'portal', 'app', 'sso', 'm', 'dev', 'docs', 'mail', 'gateway'];

function badRequest(message) {
  const err = new Error(message);
  err.status = 400;
  return err;
}

function normalizeCriticality(val, fallback = 'important') {
  const v = String(val || '').trim().toLowerCase();
  if (['core', 'important', 'normal', 'edge'].includes(v)) return v;
  return fallback;
}

function normalizeEnvironment(val, fallback = 'prod') {
  const v = String(val || '').trim().toLowerCase();
  if (['prod', 'staging', 'test', 'dev'].includes(v)) return v;
  return fallback;
}

function normalizeSensitivity(val, fallback = 'L2') {
  const v = String(val || '').trim().toUpperCase();
  if (['L1', 'L2', 'L3', 'L4'].includes(v)) return v;
  return fallback;
}

export function normalizeTags(val) {
  if (!val) return [];
  const raw = Array.isArray(val) ? val : String(val).split(/[,，;\n]+/);
  const seen = new Set();
  const out = [];
  for (const item of raw) {
    const clean = String(item || '').trim().slice(0, 64);
    if (!clean) continue;
    const key = clean.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(clean);
    if (out.length >= 24) break;
  }
  return out;
}

async function mirrorAssetBusinessProfile(pool, row) {
  const key = String(row.asset_key || row.hostname || row.host || row.target || row.ip_address || '').trim().toLowerCase();
  if (!key) return;
  const hasTags = row.tags_json !== undefined || row.tags !== undefined;
  const tags = hasTags ? normalizeTags(row.tags_json ?? row.tags) : null;
  await pool.query(
    `INSERT INTO asset_business_profiles
       (asset_key, hostname, ip_address, business_unit, business_system, criticality, environment, data_sensitivity, owner, business_owner, tags_json, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, COALESCE($11::jsonb, '[]'::jsonb), NOW())
     ON CONFLICT (asset_key) DO UPDATE SET
       hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), asset_business_profiles.hostname),
       ip_address = COALESCE(NULLIF(EXCLUDED.ip_address, ''), asset_business_profiles.ip_address),
       business_unit = EXCLUDED.business_unit,
       business_system = EXCLUDED.business_system,
       criticality = EXCLUDED.criticality,
       environment = EXCLUDED.environment,
       data_sensitivity = EXCLUDED.data_sensitivity,
       owner = EXCLUDED.owner,
       business_owner = CASE WHEN EXCLUDED.business_owner <> '' THEN EXCLUDED.business_owner ELSE asset_business_profiles.business_owner END,
       tags_json = CASE WHEN $11::jsonb IS NOT NULL THEN $11::jsonb ELSE COALESCE(asset_business_profiles.tags_json, '[]'::jsonb) END,
       updated_at = NOW()`,
    [
      key,
      String(row.hostname || row.name || row.target || '').trim(),
      String(row.ip_address || row.resolved_ip || row.host || '').trim(),
      String(row.business_unit || '核心业务线').trim(),
      String(row.business_system || '默认业务系统').trim(),
      normalizeCriticality(row.criticality),
      normalizeEnvironment(row.environment),
      normalizeSensitivity(row.data_sensitivity),
      String(row.owner || '于灏').trim(),
      String(row.business_owner || '').trim(),
      tags !== null ? JSON.stringify(tags) : null,
    ]
  );
}

export function assertNotMetadataTarget(host) {
  const clean = String(host || '').trim().toLowerCase();
  if (!clean) throw badRequest('目标主机或域名不能为空');
  if (clean === '169.254.169.254' || clean.includes('metadata.google') || clean === '100.100.100.200') {
    throw badRequest('禁止探测云元数据保留地址');
  }
}

export async function seedDefaultPlatformAssets(pool) {
  const { rows: dbCnt } = await pool.query('SELECT COUNT(*)::int AS cnt FROM asset_platform_databases');
  if (dbCnt[0].cnt === 0) {
    const defaults = [
      {
        id: 'db_aegis_pg',
        name: 'AegisOps 核心数据库 (vulnhub)',
        engine: 'PostgreSQL',
        version: '16.x',
        host: process.env.PGHOST || 'postgres',
        port: Number(process.env.PGPORT || 5432),
        business_unit: '安全运营中台',
        business_system: 'AegisOps 核心平台',
        criticality: 'core',
        environment: 'prod',
        data_sensitivity: 'L4',
        owner: '平台DBA',
        source_type: 'platform_builtin',
      },
      {
        id: 'db_aegis_redis',
        name: 'AegisOps 实时消息缓存总线',
        engine: 'Redis',
        version: '7.x',
        host: process.env.REDIS_HOST || 'redis',
        port: Number(process.env.REDIS_PORT || 6379),
        business_unit: '安全运营中台',
        business_system: 'AegisOps 实时队列',
        criticality: 'important',
        environment: 'prod',
        data_sensitivity: 'L3',
        owner: '平台运维',
        source_type: 'platform_builtin',
      },
    ];
    for (const d of defaults) {
      await pool.query(
        `INSERT INTO asset_platform_databases
           (id, name, engine, version, host, port, business_unit, business_system, criticality, environment, data_sensitivity, owner, source_type, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'pending')
         ON CONFLICT (id) DO NOTHING`,
        [
          d.id,
          d.name,
          d.engine,
          d.version,
          d.host,
          d.port,
          d.business_unit,
          d.business_system,
          d.criticality,
          d.environment,
          d.data_sensitivity,
          d.owner,
          d.source_type,
        ]
      );
    }
  } else {
    // Ensure default builtin records retain core/important attributes if untouched
    await pool.query(
      `UPDATE asset_platform_databases
       SET business_system = 'AegisOps 核心平台', criticality = 'core', environment = 'prod', data_sensitivity = 'L4'
       WHERE id = 'db_aegis_pg' AND (business_system IS NULL OR business_system = '默认业务系统')`
    );
    await pool.query(
      `UPDATE asset_platform_databases
       SET business_system = 'AegisOps 实时队列', criticality = 'important', environment = 'prod', data_sensitivity = 'L3'
       WHERE id = 'db_aegis_redis' AND (business_system IS NULL OR business_system = '默认业务系统')`
    );
  }
}

const ENTERPRISE_SYSTEM_MAP = [
  { re: /互联网接入|边界|forti|nginx/i, system: '边界防护域', ports: '80,443,22', criticality: 'core' },
  { re: /支付|订单|pay|order/i, system: '核心业务系统', ports: '443,8080,22', criticality: 'core' },
  { re: /api|网关|会员|云原生|k8s|tomcat|java/i, system: '生产业务集群', ports: '443,8080,6443,22', criticality: 'core' },
  { re: /缓存|redis|数据|db/i, system: '核心数据平台', ports: '6379,5432,22', criticality: 'core' },
  { re: /门户|next|web/i, system: '上海市卫生健康数据融合平台', ports: '80,443,3000', criticality: 'important' },
  { re: /办公|监控|chrome|soc/i, system: '生产监控域', ports: '22,443', criticality: 'important' },
];

/**
 * Bridges CMDB `enterprise_assets` into `asset_platform_hosts` (and web apps into `asset_platform_websites`)
 * whenever `asset_platform_hosts` is empty so Asset Center, Org Tree, and Unified Assets never show 0 hosts.
 */
export async function syncEnterpriseAssetsToPlatform(pool) {
  const [hostCntRes, webCntRes] = await Promise.all([
    pool.query('SELECT COUNT(*)::int AS cnt FROM asset_platform_hosts').catch(() => ({ rows: [{ cnt: 0 }] })),
    pool.query('SELECT COUNT(*)::int AS cnt FROM asset_platform_websites').catch(() => ({ rows: [{ cnt: 0 }] })),
  ]);
  const needHosts = (hostCntRes.rows[0]?.cnt || 0) === 0;
  const needWebs = (webCntRes.rows[0]?.cnt || 0) === 0;
  if (!needHosts && !needWebs) return { syncedHosts: 0, syncedWebsites: 0 };

  const { rows: eaRows } = await pool.query('SELECT * FROM enterprise_assets ORDER BY id ASC').catch(() => ({ rows: [] }));
  if (!eaRows.length) return { syncedHosts: 0, syncedWebsites: 0 };

  let syncedHosts = 0;
  let syncedWebsites = 0;

  for (const ea of eaRows) {
    const hint = `${ea.hostname || ''} ${ea.business_unit || ''} ${ea.vendor || ''} ${ea.product || ''}`;
    const mapped = ENTERPRISE_SYSTEM_MAP.find((m) => m.re.test(hint)) || {
      system: '核心业务系统',
      ports: '22,80,443',
      criticality: 'important',
    };
    const isWin = /windows/i.test(`${ea.product || ''} ${ea.hostname || ''}`);
    const isMac = /mac|chrome/i.test(`${ea.hostname || ''}`);
    const osName = isWin ? 'Windows Server 2022' : isMac ? 'macOS 15' : 'Linux (Ubuntu 22.04)';
    const comps = ea.product
      ? [{ name: ea.product, version: ea.version || '', vendor: ea.vendor || '' }]
      : [];
    const hostId = `ea_${ea.id}`;

    if (needHosts) {
      const ins = await pool
        .query(
          `INSERT INTO asset_platform_hosts
             (id, hostname, ip_address, public_ip, os_name, vendor, region, business_unit, business_system, criticality, environment, data_sensitivity, owner, tags_json, source_type, source_id, ports, components_json, status, last_synced_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15,$16,$17,$18::jsonb,'online',NOW())
           ON CONFLICT (id) DO NOTHING`,
          [
            hostId,
            String(ea.hostname || `host-${ea.id}`).trim(),
            String(ea.ip_address || '').trim(),
            /edge|gw|web/i.test(ea.hostname || '') ? String(ea.ip_address || '').trim() : '',
            osName,
            String(ea.vendor || '自建 / IDC').trim(),
            'cn-east-1',
            String(ea.business_unit || '核心业务线').trim(),
            mapped.system,
            mapped.criticality,
            'prod',
            mapped.criticality === 'core' ? 'L3' : 'L2',
            String(ea.owner || '于灏').trim(),
            JSON.stringify(['CMDB同步', ea.waf_protected ? 'WAF防护' : '生产节点']),
            'cmdb_sync',
            String(ea.id),
            mapped.ports,
            JSON.stringify(comps),
          ]
        )
        .catch(() => ({ rowCount: 0 }));
      if (ins.rowCount > 0) syncedHosts += 1;
    }

    // Seed web-facing services into asset_platform_websites if empty
    if (needWebs && /nginx|tomcat|next\.js|web|gateway|portal/i.test(hint)) {
      const siteId = `ea_web_${ea.id}`;
      const domain = `${String(ea.hostname || `web-${ea.id}`).trim()}.corp.internal`;
      const webIns = await pool
        .query(
          `INSERT INTO asset_platform_websites
             (id, target, target_type, root_domain, protocol, port, resolved_ip, http_status, title, server_header, tech_stack, business_unit, business_system, criticality, environment, owner, source_type, status, last_scanned_at)
           VALUES ($1,$2,'domain',$3,'https',443,$4,200,$5,$6,$7,$8,$9,$10,'prod',$11,'cmdb_sync','online',NOW())
           ON CONFLICT (id) DO NOTHING`,
          [
            siteId,
            domain,
            'corp.internal',
            String(ea.ip_address || '').trim(),
            `${ea.business_unit || ea.hostname} (${ea.product || 'Web'})`,
            String(ea.product || 'nginx'),
            `${ea.product || 'HTTP'} ${ea.version || ''}`.trim(),
            String(ea.business_unit || 'Web业务线').trim(),
            mapped.system,
            mapped.criticality,
            String(ea.owner || '于灏').trim(),
          ]
        )
        .catch(() => ({ rowCount: 0 }));
      if (webIns.rowCount > 0) syncedWebsites += 1;
    }
  }

  return { syncedHosts, syncedWebsites };
}

// =========================================================================
// 1. Hosts (Cloud API / PAM Bastion / Open Agent / Manual)
// =========================================================================
export async function listPlatformHosts(pool) {
  await syncEnterpriseAssetsToPlatform(pool);
  const { rows } = await pool.query('SELECT * FROM asset_platform_hosts ORDER BY last_synced_at DESC, created_at DESC');
  return rows;
}

export async function createPlatformHost(pool, payload) {
  const hostname = String(payload.hostname || '').trim();
  if (!hostname) throw badRequest('主机名不能为空');
  const id = payload.id ? String(payload.id) : `phost_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const components = Array.isArray(payload.components) ? payload.components : [];
  const businessSystem = String(payload.business_system || '默认业务系统').trim();
  const criticality = normalizeCriticality(payload.criticality);
  const environment = normalizeEnvironment(payload.environment);
  const dataSensitivity = normalizeSensitivity(payload.data_sensitivity);
  const tags = normalizeTags(payload.tags_json ?? payload.tags);
  const { rows } = await pool.query(
    `INSERT INTO asset_platform_hosts
       (id, hostname, ip_address, public_ip, os_name, vendor, region, business_unit, business_system, criticality, environment, data_sensitivity, owner, tags_json, source_type, source_id, ports, components_json, status, last_synced_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::jsonb, $15, $16, $17, $18::jsonb, $19, NOW())
     ON CONFLICT (id) DO UPDATE SET
       hostname = EXCLUDED.hostname,
       ip_address = EXCLUDED.ip_address,
       public_ip = EXCLUDED.public_ip,
       os_name = EXCLUDED.os_name,
       vendor = EXCLUDED.vendor,
       region = EXCLUDED.region,
       business_unit = EXCLUDED.business_unit,
       business_system = EXCLUDED.business_system,
       criticality = EXCLUDED.criticality,
       environment = EXCLUDED.environment,
       data_sensitivity = EXCLUDED.data_sensitivity,
       owner = EXCLUDED.owner,
       tags_json = EXCLUDED.tags_json,
       ports = EXCLUDED.ports,
       components_json = EXCLUDED.components_json,
       status = EXCLUDED.status,
       last_synced_at = NOW()
     RETURNING *`,
    [
      id,
      hostname,
      String(payload.ip_address || '').trim(),
      String(payload.public_ip || '').trim(),
      String(payload.os_name || 'Linux').trim(),
      String(payload.vendor || '自建 / IDC').trim(),
      String(payload.region || 'default').trim(),
      String(payload.business_unit || '核心业务线').trim(),
      businessSystem,
      criticality,
      environment,
      dataSensitivity,
      String(payload.owner || '于灏').trim(),
      JSON.stringify(tags),
      String(payload.source_type || 'manual').trim(),
      String(payload.source_id || '').trim(),
      String(payload.ports || '').trim(),
      JSON.stringify(components),
      String(payload.status || 'online').trim(),
    ]
  );
  await mirrorAssetBusinessProfile(pool, rows[0]);
  return rows[0];
}

export async function updatePlatformHost(pool, id, payload) {
  const { rows: existing } = await pool.query('SELECT * FROM asset_platform_hosts WHERE id = $1', [id]);
  if (!existing.length) return null;
  const cur = existing[0];
  const tags = payload.tags_json !== undefined || payload.tags !== undefined
    ? normalizeTags(payload.tags_json ?? payload.tags)
    : normalizeTags(cur.tags_json);
  const { rows } = await pool.query(
    `UPDATE asset_platform_hosts
     SET hostname = $1,
         ip_address = $2,
         public_ip = $3,
         os_name = $4,
         vendor = $5,
         region = $6,
         ports = $7,
         status = $8,
         business_unit = $9,
         business_system = $10,
         criticality = $11,
         environment = $12,
         data_sensitivity = $13,
         owner = $14,
         business_owner = $15,
         tags_json = $16::jsonb
     WHERE id = $17
     RETURNING *`,
    [
      String(payload.hostname ?? cur.hostname ?? '').trim() || cur.hostname,
      String(payload.ip_address ?? cur.ip_address ?? '').trim(),
      String(payload.public_ip ?? cur.public_ip ?? '').trim(),
      String(payload.os_name ?? cur.os_name ?? 'Linux').trim(),
      String(payload.vendor ?? cur.vendor ?? '').trim(),
      String(payload.region ?? cur.region ?? 'local').trim(),
      String(payload.ports ?? cur.ports ?? '').trim(),
      String(payload.status ?? cur.status ?? 'online').trim(),
      String(payload.business_unit ?? cur.business_unit ?? '核心业务线').trim(),
      String(payload.business_system ?? cur.business_system ?? '默认业务系统').trim(),
      normalizeCriticality(payload.criticality, cur.criticality || 'important'),
      normalizeEnvironment(payload.environment, cur.environment || 'prod'),
      normalizeSensitivity(payload.data_sensitivity, cur.data_sensitivity || 'L2'),
      String(payload.owner ?? cur.owner ?? '于灏').trim(),
      String(payload.business_owner ?? cur.business_owner ?? '').trim(),
      JSON.stringify(tags),
      id,
    ]
  );
  await mirrorAssetBusinessProfile(pool, rows[0]);
  return rows[0];
}

export async function deletePlatformHost(pool, id) {
  const { rows } = await pool.query('SELECT hostname, ip_address FROM asset_platform_hosts WHERE id = $1', [id]);
  const { rowCount } = await pool.query('DELETE FROM asset_platform_hosts WHERE id = $1', [id]);
  if (rows[0]) {
    const hn = String(rows[0].hostname || '').trim().toLowerCase();
    const ip = String(rows[0].ip_address || '').trim().toLowerCase();
    await pool
      .query(
        `DELETE FROM asset_business_profiles WHERE asset_key = $1 OR ($2 <> '' AND asset_key = $2)`,
        [hn || ip, ip]
      )
      .catch(() => {});
  }
  return rowCount > 0;
}

// =========================================================================
// 2. Databases (Manual / API Sync + Live TCP/Protocol Probe Scan)
// =========================================================================
export async function listPlatformDatabases(pool) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_databases ORDER BY created_at DESC');
  return rows;
}

export async function createPlatformDatabase(pool, payload) {
  const name = String(payload.name || '').trim();
  const engine = String(payload.engine || 'PostgreSQL').trim();
  const host = String(payload.host || '').trim();
  const port = Number(payload.port || 5432);
  if (!name || !host) throw badRequest('数据库实例名称与主机地址不能为空');
  assertNotMetadataTarget(host);

  const id = `pdb_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const { rows } = await pool.query(
    `INSERT INTO asset_platform_databases
       (id, name, engine, version, host, port, business_unit, business_system, criticality, environment, data_sensitivity, owner, business_owner, source_type, status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'pending')
     RETURNING *`,
    [
      id,
      name,
      engine,
      String(payload.version || '').trim(),
      host,
      Number.isFinite(port) && port > 0 ? port : 5432,
      String(payload.business_unit || '数据中心').trim(),
      String(payload.business_system || '核心数据服务').trim(),
      normalizeCriticality(payload.criticality, 'important'),
      normalizeEnvironment(payload.environment, 'prod'),
      normalizeSensitivity(payload.data_sensitivity, 'L3'),
      String(payload.owner || 'DBA团队').trim(),
      String(payload.business_owner || '').trim(),
      String(payload.source_type || 'manual').trim(),
    ]
  );
  await mirrorAssetBusinessProfile(pool, { ...rows[0], asset_key: host, hostname: name, ip_address: host });
  return rows[0];
}

export async function updatePlatformDatabase(pool, id, payload) {
  const { rows: existing } = await pool.query('SELECT * FROM asset_platform_databases WHERE id = $1', [id]);
  if (!existing.length) return null;
  const cur = existing[0];
  const tags = payload.tags_json !== undefined || payload.tags !== undefined
    ? normalizeTags(payload.tags_json ?? payload.tags)
    : normalizeTags(cur.tags_json);
  const { rows } = await pool.query(
    `UPDATE asset_platform_databases
     SET business_unit = $1,
         business_system = $2,
         criticality = $3,
         environment = $4,
         data_sensitivity = $5,
         owner = $6,
         business_owner = $7,
         tags_json = $8::jsonb
     WHERE id = $9
     RETURNING *`,
    [
      String(payload.business_unit ?? cur.business_unit ?? '数据中心').trim(),
      String(payload.business_system ?? cur.business_system ?? '核心数据服务').trim(),
      normalizeCriticality(payload.criticality, cur.criticality || 'important'),
      normalizeEnvironment(payload.environment, cur.environment || 'prod'),
      normalizeSensitivity(payload.data_sensitivity, cur.data_sensitivity || 'L3'),
      String(payload.owner ?? cur.owner ?? 'DBA团队').trim(),
      String(payload.business_owner ?? cur.business_owner ?? '').trim(),
      JSON.stringify(tags),
      id,
    ]
  );
  await mirrorAssetBusinessProfile(pool, { ...rows[0], asset_key: rows[0].host, hostname: rows[0].name, ip_address: rows[0].host });
  return rows[0];
}

function tcpProbeDatabase(host, port, engine) {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const engLow = String(engine || '').toLowerCase();
    let settled = false;
    const finish = (status, banner = '') => {
      if (settled) return;
      settled = true;
      resolve({ status, latencyMs: Math.max(1, Date.now() - startedAt), banner });
    };

    const socket = net.createConnection({ host, port });
    socket.setTimeout(3500);

    socket.on('connect', () => {
      if (engLow.includes('redis')) {
        socket.write('PING\r\n');
      } else if (engLow.includes('postgres')) {
        // Send PostgreSQL SSLRequest packet (len=8, code=80877103) to safely inspect SSL response byte ('S' or 'N')
        const sslReq = Buffer.from([0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]);
        socket.write(sslReq);
      } else {
        setTimeout(() => {
          socket.destroy();
          finish('online', `${engine} TCP/${port} 端口可达`);
        }, 250);
      }
    });

    socket.on('data', (buf) => {
      const text = buf.toString('utf8').replace(/[^\x20-\x7E]/g, '').trim();
      let banner = text.slice(0, 80);
      if (engLow.includes('postgres') && buf.length === 1) {
        const ch = buf.toString('ascii');
        banner = ch === 'S' ? 'PostgreSQL SSL Supported' : ch === 'N' ? 'PostgreSQL Handshake OK (Plaintext/SCRAM)' : `PostgreSQL Response (${ch})`;
      } else if (engLow.includes('redis')) {
        banner = text.includes('PONG') ? 'Redis PONG (No Auth)' : text.includes('NOAUTH') ? 'Redis Auth Required (NOAUTH)' : `Redis: ${banner}`;
      }
      socket.destroy();
      finish('online', banner || `${engine} Handshake OK`);
    });

    socket.on('timeout', () => {
      socket.destroy();
      finish('offline', `连接 ${host}:${port} 超时 (3.5s)`);
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish('offline', err?.message || `无法连接 ${host}:${port}`);
    });
  });
}

export async function scanPlatformDatabase(pool, id) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_databases WHERE id = $1', [id]);
  if (!rows.length) return null;
  const db = rows[0];
  if (!db.host || !db.port) throw badRequest('请先补全数据库地址和端口');
  assertNotMetadataTarget(db.host);
  const probe = await tcpProbeDatabase(db.host, Number(db.port), db.engine);
  const tlsEnabled = probe.banner.includes('SSL Supported') || probe.banner.includes('TLS');

  const { rows: updated } = await pool.query(
    `UPDATE asset_platform_databases
     SET status = $1, latency_ms = $2, detected_banner = $3, tls_enabled = $4, last_scanned_at = NOW()
     WHERE id = $5
     RETURNING *`,
    [probe.status, probe.latencyMs, probe.banner, tlsEnabled, id]
  );
  return updated[0];
}

export async function deletePlatformDatabase(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM asset_platform_databases WHERE id = $1', [id]);
  return rowCount > 0;
}

// =========================================================================
// 3. Websites (Domain / IP Manual + Root-Domain Subdomain Discovery + Probe)
// =========================================================================
export function parseWebTargetInput(rawTarget, explicitProtocol, explicitPort) {
  let raw = String(rawTarget || '').trim();
  if (!raw) throw badRequest('网站域名或 IP 不能为空');
  let protocol = explicitProtocol || 'https';
  let port = explicitPort ? Number(explicitPort) : 0;

  if (/^https?:\/\//i.test(raw)) {
    const u = new URL(raw);
    protocol = u.protocol.replace(':', '');
    raw = u.hostname;
    if (!port && u.port) port = Number(u.port);
  } else if (raw.includes('/') || raw.includes(':')) {
    const cleanHostPort = raw.split('/')[0];
    const [h, p] = cleanHostPort.split(':');
    raw = h;
    if (!port && p) port = Number(p);
  }

  assertNotMetadataTarget(raw);
  const isIp = net.isIP(raw) !== 0;
  if (!port) port = protocol === 'http' ? 80 : 443;

  let rootDomain = '';
  if (!isIp) {
    const parts = raw.split('.').filter(Boolean);
    rootDomain = parts.length >= 2 ? parts.slice(-2).join('.') : raw;
  }

  return {
    target: raw,
    target_type: isIp ? 'ip' : 'domain',
    root_domain: rootDomain,
    protocol,
    port,
  };
}

function getTlsIssuer(host, port) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: 3000 },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const issuer = cert?.issuer?.O || cert?.issuer?.CN || 'TLS Certificate Valid';
          socket.end();
          resolve(String(issuer));
        } catch {
          socket.end();
          resolve('');
        }
      }
    );
    socket.on('error', () => {
      socket.destroy();
      resolve('');
    });
    socket.on('timeout', () => {
      socket.destroy();
      resolve('');
    });
  });
}

async function probeHttpTarget(target, protocol, port) {
  let resolvedIp = net.isIP(target) ? target : '';
  if (!resolvedIp) {
    try {
      const rec = await dns.lookup(target);
      resolvedIp = rec.address || '';
    } catch {
      resolvedIp = '';
    }
  }

  const defaultPort = (protocol === 'https' && port === 443) || (protocol === 'http' && port === 80);
  const url = `${protocol}://${target}${defaultPort ? '' : `:${port}`}/`;

  let httpStatus = null;
  let title = '';
  let serverHeader = '';
  let techStack = '';
  let tlsIssuer = '';
  let status = 'unreachable';

  try {
    const resp = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(4500),
      headers: { 'User-Agent': 'AegisOps-AssetScanner/1.0' },
    });
    httpStatus = resp.status;
    status = resp.status < 500 ? 'online' : 'warn';
    serverHeader = resp.headers.get('server') || '';
    const poweredBy = resp.headers.get('x-powered-by') || '';
    const body = await resp.text();
    const titleMatch = body.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
    title = titleMatch ? titleMatch[1].trim().replace(/\s+/g, ' ') : '';
    const stackHints = [serverHeader, poweredBy];
    if (/react|__next/i.test(body)) stackHints.push('React/Next.js');
    if (/nginx/i.test(serverHeader)) stackHints.push('Nginx');
    techStack = [...new Set(stackHints.filter(Boolean))].join(' · ');
  } catch {
    status = 'unreachable';
  }

  if (protocol === 'https' && status !== 'unreachable') {
    tlsIssuer = await getTlsIssuer(target, port);
  }

  return { resolvedIp, httpStatus, title, serverHeader, techStack, tlsIssuer, status };
}

export async function listPlatformWebsites(pool) {
  await syncEnterpriseAssetsToPlatform(pool);
  const { rows } = await pool.query('SELECT * FROM asset_platform_websites ORDER BY last_scanned_at DESC NULLS LAST, created_at DESC');
  return rows;
}

export async function createPlatformWebsite(pool, payload) {
  const parsed = parseWebTargetInput(payload.target, payload.protocol, payload.port);
  const id = `pweb_${parsed.target.replace(/[^a-zA-Z0-9]/g, '_')}_${parsed.port}`;
  const { rows } = await pool.query(
    `INSERT INTO asset_platform_websites
       (id, target, target_type, root_domain, protocol, port, business_unit, business_system, criticality, environment, data_sensitivity, owner, business_owner, source_type, status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'pending')
     ON CONFLICT (id) DO UPDATE SET
       business_unit = EXCLUDED.business_unit,
       business_system = EXCLUDED.business_system,
       criticality = EXCLUDED.criticality,
       environment = EXCLUDED.environment,
       data_sensitivity = EXCLUDED.data_sensitivity,
       owner = EXCLUDED.owner,
       business_owner = CASE WHEN EXCLUDED.business_owner <> '' THEN EXCLUDED.business_owner ELSE asset_platform_websites.business_owner END
     RETURNING *`,
    [
      id,
      parsed.target,
      parsed.target_type,
      String(payload.root_domain || parsed.root_domain).trim(),
      parsed.protocol,
      parsed.port,
      String(payload.business_unit || 'Web业务线').trim(),
      String(payload.business_system || '门户与Web应用').trim(),
      normalizeCriticality(payload.criticality, 'important'),
      normalizeEnvironment(payload.environment, 'prod'),
      normalizeSensitivity(payload.data_sensitivity, 'L2'),
      String(payload.owner || '安全运营').trim(),
      String(payload.business_owner || '').trim(),
      String(payload.source_type || 'manual').trim(),
    ]
  );
  await mirrorAssetBusinessProfile(pool, { ...rows[0], asset_key: parsed.target, hostname: parsed.target });
  return rows[0];
}

export async function updatePlatformWebsite(pool, id, payload) {
  const { rows: existing } = await pool.query('SELECT * FROM asset_platform_websites WHERE id = $1', [id]);
  if (!existing.length) return null;
  const cur = existing[0];
  const tags = payload.tags_json !== undefined || payload.tags !== undefined
    ? normalizeTags(payload.tags_json ?? payload.tags)
    : normalizeTags(cur.tags_json);
  const { rows } = await pool.query(
    `UPDATE asset_platform_websites
     SET business_unit = $1,
         business_system = $2,
         criticality = $3,
         environment = $4,
         data_sensitivity = $5,
         owner = $6,
         business_owner = $7,
         tags_json = $8::jsonb
     WHERE id = $9
     RETURNING *`,
    [
      String(payload.business_unit ?? cur.business_unit ?? 'Web业务线').trim(),
      String(payload.business_system ?? cur.business_system ?? '门户与Web应用').trim(),
      normalizeCriticality(payload.criticality, cur.criticality || 'important'),
      normalizeEnvironment(payload.environment, cur.environment || 'prod'),
      normalizeSensitivity(payload.data_sensitivity, cur.data_sensitivity || 'L2'),
      String(payload.owner ?? cur.owner ?? '安全运营').trim(),
      String(payload.business_owner ?? cur.business_owner ?? '').trim(),
      JSON.stringify(tags),
      id,
    ]
  );
  await mirrorAssetBusinessProfile(pool, { ...rows[0], asset_key: rows[0].target, hostname: rows[0].target, ip_address: rows[0].resolved_ip || '' });
  return rows[0];
}

export async function scanPlatformWebsite(pool, id) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_websites WHERE id = $1', [id]);
  if (!rows.length) return null;
  const site = rows[0];
  if (!site.target || !site.port || !['http','https'].includes(site.protocol)) throw badRequest('请先补全应用地址、HTTP(S) 协议和端口');
  assertNotMetadataTarget(site.target);

  let probe = await probeHttpTarget(site.target, site.protocol || 'https', Number(site.port || 443));
  let finalProtocol = site.protocol || 'https';
  let finalPort = Number(site.port || 443);
  if (probe.status === 'unreachable' && finalProtocol === 'https' && finalPort === 443) {
    const httpFallback = await probeHttpTarget(site.target, 'http', 80);
    if (httpFallback.status !== 'unreachable') {
      probe = httpFallback;
      finalProtocol = 'http';
      finalPort = 80;
    }
  }

  const { rows: updated } = await pool.query(
    `UPDATE asset_platform_websites
     SET protocol = $1, port = $2, resolved_ip = $3, http_status = $4, title = $5,
         server_header = $6, tech_stack = $7, tls_issuer = $8, status = $9, last_scanned_at = NOW()
     WHERE id = $10
     RETURNING *`,
    [
      finalProtocol,
      finalPort,
      probe.resolvedIp,
      probe.httpStatus,
      probe.title,
      probe.serverHeader,
      probe.techStack,
      probe.tlsIssuer,
      probe.status,
      id,
    ]
  );
  return updated[0];
}

export async function discoverRootDomainWebsites(pool, { root_domain, custom_subdomains = '', business_unit = 'Web业务线', owner = '安全运营' }) {
  const cleanRoot = String(root_domain || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .toLowerCase();
  if (!cleanRoot || !cleanRoot.includes('.')) throw badRequest('请输入有效的一级域名，例如 example.com');
  assertNotMetadataTarget(cleanRoot);

  const customList = String(custom_subdomains || '')
    .split(/[\s,;]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const candidates = [cleanRoot, ...[...new Set([...DEFAULT_SUBDOMAINS, ...customList])].map((sub) => `${sub}.${cleanRoot}`)];

  const resolvedHosts = [];
  await Promise.all(
    candidates.map(async (domain) => {
      try {
        const ips = await dns.resolve4(domain);
        if (ips.length > 0) {
          resolvedHosts.push({ domain, ip: ips[0] });
        }
      } catch {
        // unresolved subdomain skipped
      }
    })
  );

  const discovered = [];
  for (const item of resolvedHosts) {
    let probe = await probeHttpTarget(item.domain, 'https', 443);
    let protocol = 'https';
    let port = 443;
    if (probe.status === 'unreachable') {
      const fallback = await probeHttpTarget(item.domain, 'http', 80);
      if (fallback.status !== 'unreachable') {
        probe = fallback;
        protocol = 'http';
        port = 80;
      }
    }
    const id = `pweb_${item.domain.replace(/[^a-zA-Z0-9]/g, '_')}_${port}`;
    const { rows } = await pool.query(
      `INSERT INTO asset_platform_websites
         (id, target, target_type, root_domain, protocol, port, resolved_ip, http_status, title, server_header, tech_stack, tls_issuer, business_unit, owner, source_type, status, last_scanned_at)
       VALUES ($1, $2, 'domain', $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'root_domain_discovery', $14, NOW())
       ON CONFLICT (id) DO UPDATE SET
         resolved_ip = EXCLUDED.resolved_ip,
         http_status = EXCLUDED.http_status,
         title = EXCLUDED.title,
         server_header = EXCLUDED.server_header,
         tech_stack = EXCLUDED.tech_stack,
         tls_issuer = EXCLUDED.tls_issuer,
         status = EXCLUDED.status,
         last_scanned_at = NOW()
       RETURNING *`,
      [
        id,
        item.domain,
        cleanRoot,
        protocol,
        port,
        probe.resolvedIp || item.ip,
        probe.httpStatus,
        probe.title,
        probe.serverHeader,
        probe.techStack,
        probe.tlsIssuer,
        business_unit,
        owner,
        probe.status === 'unreachable' ? 'dns_only' : probe.status,
      ]
    );
    discovered.push(rows[0]);
  }

  return {
    ok: true,
    root_domain: cleanRoot,
    checkedCount: candidates.length,
    resolvedCount: resolvedHosts.length,
    discovered,
  };
}

export async function deletePlatformWebsite(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM asset_platform_websites WHERE id = $1', [id]);
  return rowCount > 0;
}

// =========================================================================
// 4. External Integrations (Cloud APIs / PAM Bastion / DB API) & Open Agents
// =========================================================================
export async function listAssetIntegrations(pool) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_integrations ORDER BY created_at DESC');
  return rows.map((r) => ({
    id: r.id,
    name: r.name,
    category: r.category,
    provider: r.provider,
    endpoint: r.endpoint,
    region: r.region,
    auth_key: r.auth_key,
    has_secret: Boolean(r.auth_secret_enc),
    secret_masked: r.auth_secret_enc ? maskSecret(r.auth_secret_enc) : '',
    extra_config_json: r.extra_config_json,
    enabled: r.enabled,
    last_status: r.last_status,
    last_message: r.last_message,
    synced_count: r.synced_count,
    last_synced_at: r.last_synced_at,
  }));
}

export async function createAssetIntegration(pool, payload) {
  const name = String(payload.name || '').trim();
  const endpoint = String(payload.endpoint || '').trim();
  if (!name || !endpoint) throw badRequest('对接名称与 API 地址不能为空');
  const parsed = new URL(endpoint);
  assertNotMetadataTarget(parsed.hostname);

  const id = `aint_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const secretEnc = payload.auth_secret ? encryptSecret(String(payload.auth_secret)) : '';
  const { rows } = await pool.query(
    `INSERT INTO asset_platform_integrations
       (id, name, category, provider, endpoint, region, auth_key, auth_secret_enc, extra_config_json, enabled, last_status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, TRUE, 'configured')
     RETURNING *`,
    [
      id,
      name,
      String(payload.category || 'cloud_api'),
      String(payload.provider || 'custom_api'),
      endpoint,
      String(payload.region || '').trim(),
      String(payload.auth_key || '').trim(),
      secretEnc,
      JSON.stringify(payload.extra_config_json || {}),
    ]
  );
  return {
    ...rows[0],
    auth_secret_enc: undefined,
    has_secret: Boolean(secretEnc),
  };
}

export async function syncAssetIntegration(pool, id) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_integrations WHERE id = $1', [id]);
  if (!rows.length) return null;
  const cfg = rows[0];
  const secret = cfg.auth_secret_enc ? decryptSecret(cfg.auth_secret_enc) : '';

  const headers = { Accept: 'application/json' };
  if (secret) {
    headers.Authorization = `Bearer ${secret}`;
  }
  if (cfg.auth_key) {
    headers['X-Access-Key'] = cfg.auth_key;
  }

  let synced = 0;
  let status = 'ok';
  let message = '';

  try {
    const resp = await fetch(cfg.endpoint, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(8000),
    });
    if (!resp.ok) {
      throw new Error(`上游接口返回 HTTP ${resp.status}`);
    }
    const json = await resp.json();
    const { items: list, detectedSchema } = extractRecordArray(json);

    for (const item of list) {
      if (cfg.category === 'db_api') {
        const flat = flattenCandidateFields(item);
        const dbHost = flat.host || flat.endpoint || flat.ip || flat.ip_address || flat.address || flat['主机'] || flat['地址'];
        const dbName = flat.name || flat.instance_id || flat.instancename || flat['实例名称'] || dbHost;
        if (!dbHost) continue;
        await pool.query(
          `INSERT INTO asset_platform_databases (id, name, engine, version, host, port, business_unit, business_system, criticality, environment, data_sensitivity, owner, source_type, status)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'db_api', 'pending')
           ON CONFLICT (id) DO UPDATE SET
             version = EXCLUDED.version,
             port = EXCLUDED.port,
             business_system = EXCLUDED.business_system,
             criticality = EXCLUDED.criticality,
             environment = EXCLUDED.environment,
             data_sensitivity = EXCLUDED.data_sensitivity`,
          [
            `pdb_${cfg.id}_${String(dbName).replace(/[^a-zA-Z0-9_-]/g, '_')}`,
            String(dbName),
            String(flat.engine || flat.type || flat['引擎'] || 'PostgreSQL'),
            String(flat.version || flat['版本'] || ''),
            String(dbHost),
            Number(flat.port || flat['端口'] || 5432),
            String(flat.business_unit || flat['业务线'] || cfg.name),
            String(flat.business_system || flat['业务系统'] || '默认业务系统'),
            inferCriticalityValue(flat.criticality || flat['重要程度'] || flat['重要性']),
            inferEnvironmentValue(flat.environment || flat.env || flat['部署环境'] || flat['环境']),
            inferSensitivityValue(flat.data_sensitivity || flat['数据密级'] || 'L3'),
            String(flat.owner || flat['负责人'] || 'API同步'),
          ]
        );
        synced += 1;
      } else {
        const { mapped } = autoMapHostRecord(
          item,
          cfg.category === 'pam_bastion' ? 'pam_bastion' : 'cloud_api',
          null,
          { vendor: cfg.provider, region: cfg.region || 'cloud', business_unit: cfg.name, owner: '平台同步' }
        );
        if (!mapped.hostname) continue;
        await createPlatformHost(pool, {
          ...mapped,
          id: `phost_${cfg.id}_${String(mapped.hostname).replace(/[^a-zA-Z0-9_-]/g, '_')}`,
          source_type: cfg.category === 'pam_bastion' ? 'pam_bastion' : 'cloud_api',
          source_id: cfg.id,
        });
        synced += 1;
      }
    }
    message = `成功同步 ${synced} 条资产记录（自动识别格式：${detectedSchema}）`;
  } catch (err) {
    status = 'failed';
    message = err?.message || '同步失败';
  }

  await pool.query(
    `UPDATE asset_platform_integrations
     SET last_status = $1, last_message = $2, synced_count = $3, last_synced_at = NOW()
     WHERE id = $4`,
    [status, message, synced, id]
  );

  return { ok: status === 'ok', status, message, synced };
}

export async function deleteAssetIntegration(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM asset_platform_integrations WHERE id = $1', [id]);
  return rowCount > 0;
}

const HOST_INGEST_SOURCE_SET = new Set([
  'api',
  'cloud_api',
  'pam_bastion',
  'edr_client',
  'script',
  'ansible',
  'open_agent',
  'manual',
]);

function resolveAgentSourceType(rawSource, agentType) {
  const src = String(rawSource || '').trim().toLowerCase();
  if (HOST_INGEST_SOURCE_SET.has(src)) return src;
  const ag = String(agentType || '').trim().toLowerCase();
  if (/edr|wazuh|ossec|crowdstrike|sangfor|qax|sentinelone/.test(ag)) return 'edr_client';
  if (/script|shell|bash|python|powershell|ps1/.test(ag)) return 'script';
  if (/ansible/.test(ag)) return 'ansible';
  if (/api|rest|cmdb|webhook/.test(ag)) return 'api';
  return 'open_agent';
}

function defaultVendorForSource(sourceType, agentType) {
  switch (sourceType) {
    case 'edr_client':
      return `EDR 客户端 (${agentType})`;
    case 'script':
      return `脚本采集 (${agentType})`;
    case 'ansible':
      return `Ansible (${agentType})`;
    case 'api':
      return `REST API (${agentType})`;
    default:
      return `OpenAgent (${agentType})`;
  }
}

export async function ingestOpenAgentHeartbeat(pool, payload) {
  const agentType = String(payload.agent_type || 'osquery').trim();
  const hostname = String(payload.hostname || payload.node || '').trim();
  if (!hostname) throw badRequest('Agent / 脚本 / 客户端上报必须提供 hostname');

  const sourceType = resolveAgentSourceType(payload.source_type, agentType);
  const idPrefix = sourceType === 'open_agent' ? 'agent' : sourceType;

  return createPlatformHost(pool, {
    id: `${idPrefix}_${agentType.replace(/[^a-zA-Z0-9_-]/g, '_')}_${hostname.replace(/[^a-zA-Z0-9_-]/g, '_')}`,
    hostname,
    ip_address: payload.ip || payload.ip_address || '',
    public_ip: payload.public_ip || '',
    os_name: payload.os || payload.os_name || 'Linux',
    vendor: String(payload.vendor || defaultVendorForSource(sourceType, agentType)).trim(),
    region: payload.region || (sourceType === 'edr_client' ? 'edr-mesh' : 'agent-mesh'),
    business_unit: payload.business_unit || '自动化采集池',
    business_system: payload.business_system || '默认业务系统',
    criticality: payload.criticality || 'important',
    environment: payload.environment || 'prod',
    data_sensitivity: payload.data_sensitivity || 'L2',
    owner: payload.owner || agentType,
    source_type: sourceType,
    source_id: agentType,
    ports: Array.isArray(payload.ports) ? payload.ports.join(',') : String(payload.ports || ''),
    components: Array.isArray(payload.components) ? payload.components : [],
    status: 'online',
  });
}

const HOST_TARGET_LABELS = {
  hostname: '主机名',
  ip_address: '内网 IP',
  public_ip: '公网 IP',
  os_name: '操作系统',
  vendor: '厂商 / 云平台',
  region: '区域 / VPC',
  business_unit: '业务线',
  business_system: '业务系统',
  criticality: '业务重要性',
  environment: '部署环境',
  data_sensitivity: '数据密级',
  owner: '负责人',
  ports: '开放端口',
  status: '运行状态',
};

const HOST_FIELD_ALIASES = {
  hostname: ['hostname', 'host_name', 'instancename', 'instance_name', 'server_name', 'servername', 'node_name', 'nodename', 'computername', 'fqdn', 'name', 'host', 'instanceid', 'instance_id', '主机名', '实例名称', '实例名', '服务器名', '资产名称', '名称'],
  ip_address: ['ip_address', 'ipaddress', 'private_ip', 'privateip', 'inner_ip', 'innerip', 'privateipaddress', 'inneripaddress', 'local_ip', 'lan_ip', 'address', 'ip', '内网ip', '私网ip', 'ip地址', '主ip', '地址'],
  public_ip: ['public_ip', 'publicip', 'publicipaddress', 'eip', 'eip_address', 'eipaddress', 'elastic_ip', 'external_ip', 'wan_ip', 'float_ip', '公网ip', '弹性ip', '外网ip'],
  os_name: ['os_name', 'osname', 'os', 'operating_system', 'operatingsystem', 'platform', 'distro', 'os_version', 'system_version', 'image_name', '操作系统', '系统版本', '系统'],
  vendor: ['vendor', 'provider', 'cloud_provider', 'cloud', 'manufacturer', 'idc', '厂商', '云厂商', '云平台', '机房', '来源厂商'],
  region: ['region', 'region_id', 'regionid', 'zone', 'availability_zone', 'placement_zone', 'vpc', 'vpc_id', 'datacenter', 'dc', '区域', '地域', '可用区', '机房区域'],
  business_unit: ['business_unit', 'businessunit', 'bu', 'dept', 'department', 'org', 'org_name', 'group', 'asset_group', 'nodes_display', 'team', '业务线', '部门', '所属部门', '资产组', '组织'],
  business_system: ['business_system', 'businesssystem', 'biz_system', 'system', 'system_name', 'app', 'app_name', 'application', 'service', 'service_name', 'project', '业务系统', '所属业务系统', '应用系统', '系统名称', '应用名', '项目'],
  criticality: ['criticality', 'importance', 'priority', 'tier', 'level', 'biz_level', 'asset_level', 'grade', '重要程度', '重要性', '业务重要性', '资产等级', '等级', '优先级'],
  environment: ['environment', 'env', 'stage', 'deploy_env', 'runtime_env', 'deployment_env', '部署环境', '环境', '运行环境'],
  data_sensitivity: ['data_sensitivity', 'sensitivity', 'data_level', 'classification', 'sec_level', 'confidentiality', '数据密级', '密级', '敏感等级', '数据等级'],
  owner: ['owner', 'owner_name', 'manager', 'maintainer', 'admin', 'responsible', 'assignee', 'contact', 'principal', '负责人', '责任人', '维护人', '管理员', '运维人员'],
  ports: ['ports', 'open_ports', 'listening_ports', 'listen_ports', 'tcp_ports', 'port', '开放端口', '监听端口', '端口'],
  status: ['status', 'state', 'instance_status', 'run_state', 'power_state', '状态', '运行状态', '实例状态'],
};

function normKey(k) {
  return String(k || '').trim().toLowerCase().replace(/[\s_.-]+/g, '');
}

function inferCriticalityValue(val) {
  if (val === undefined || val === null || val === '') return 'important';
  const s = String(val).trim().toLowerCase();
  if (/^(core|critical|p0|t0|t1|s|s级|1|1级)$/.test(s) || /核心|极高|超危|critical/.test(s)) return 'core';
  if (/^(important|high|p1|t2|a|a级|2|2级)$/.test(s) || /重要|高危|高优|important/.test(s)) return 'important';
  if (/^(edge|low|p3|t4|c|c级|4|4级)$/.test(s) || /边缘|非核心|测试|开发|低/.test(s)) return 'edge';
  if (/^(normal|medium|general|p2|t3|b|b级|3|3级)$/.test(s) || /一般|普通|常规|中/.test(s)) return 'normal';
  return 'important';
}

function inferEnvironmentValue(val) {
  if (val === undefined || val === null || val === '') return 'prod';
  const s = String(val).trim().toLowerCase();
  if (/staging|stage|pre|uat|预发|灰度/.test(s)) return 'staging';
  if (/test|qa|sit|测试/.test(s)) return 'test';
  if (/dev|develop|development|local|开发|本地/.test(s)) return 'dev';
  if (/prod|production|prd|online|生产|线上|正式/.test(s)) return 'prod';
  return 'prod';
}

function inferSensitivityValue(val) {
  if (val === undefined || val === null || val === '') return 'L2';
  const s = String(val).trim().toUpperCase();
  if (/L4|绝密|核心数据|4级|S4/.test(s)) return 'L4';
  if (/L3|高敏|重要数据|敏感|3级|S3/.test(s)) return 'L3';
  if (/L1|公开|非敏感|1级|S1/.test(s)) return 'L1';
  if (/L2|内部|一般数据|2级|S2/.test(s)) return 'L2';
  return 'L2';
}

function inferStatusValue(val) {
  if (val === undefined || val === null || val === '') return 'online';
  const s = String(val).trim().toLowerCase();
  if (/stopped|down|offline|terminated|inactive|离线|停止|关机|异常/.test(s)) return 'offline';
  return 'online';
}

function extractRecordArray(rawPayload) {
  if (Array.isArray(rawPayload)) {
    const isZh = rawPayload.some((r) => r && typeof r === 'object' && Object.keys(r).some((k) => /[\u4e00-\u9fff]/.test(k)));
    return { items: rawPayload, detectedSchema: isZh ? '中文 CMDB / JSON 数组' : 'Standard JSON Array' };
  }
  if (!rawPayload || typeof rawPayload !== 'object') {
    return { items: [], detectedSchema: 'Empty' };
  }
  // Aliyun ECS: { Instances: { Instance: [...] } }
  if (Array.isArray(rawPayload?.Instances?.Instance)) {
    return { items: rawPayload.Instances.Instance, detectedSchema: 'Aliyun ECS OpenAPI' };
  }
  // Tencent CVM: { Response: { InstanceSet: [...] } }
  if (Array.isArray(rawPayload?.Response?.InstanceSet)) {
    return { items: rawPayload.Response.InstanceSet, detectedSchema: 'Tencent CVM OpenAPI' };
  }
  // AWS EC2: { Reservations: [{ Instances: [...] }] }
  if (Array.isArray(rawPayload?.Reservations)) {
    const flat = [];
    for (const r of rawPayload.Reservations) {
      if (Array.isArray(r?.Instances)) flat.push(...r.Instances);
    }
    if (flat.length > 0) return { items: flat, detectedSchema: 'AWS EC2 OpenAPI' };
  }
  // Nested CMDB wrappers
  for (const [pathArr, label] of [
    [['data', 'list'], 'Nested CMDB (data.list)'],
    [['data', 'items'], 'Nested CMDB (data.items)'],
    [['data', 'records'], 'Nested CMDB (data.records)'],
    [['result', 'data'], 'Nested API (result.data)'],
    [['result', 'items'], 'Nested API (result.items)'],
  ]) {
    let cur = rawPayload;
    for (const seg of pathArr) cur = cur?.[seg];
    if (Array.isArray(cur)) return { items: cur, detectedSchema: label };
  }
  // JumpServer / PAM paginated wrapper
  if (Array.isArray(rawPayload.results)) {
    return { items: rawPayload.results, detectedSchema: 'JumpServer / PAM API (results)' };
  }
  for (const key of ['items', 'data', 'list', 'records', 'hosts', 'assets', 'servers', 'nodes', 'instances', 'InstanceSet']) {
    if (Array.isArray(rawPayload[key])) {
      const arr = rawPayload[key];
      const isZh = arr.some((r) => r && typeof r === 'object' && Object.keys(r).some((k) => /[\u4e00-\u9fff]/.test(k)));
      return { items: arr, detectedSchema: isZh ? `中文 CMDB (${key})` : `REST API (${key})` };
    }
  }
  // Single host object fallback
  const isZh = Object.keys(rawPayload).some((k) => /[\u4e00-\u9fff]/.test(k));
  return { items: [rawPayload], detectedSchema: isZh ? '中文单条资产对象' : 'Single Host Object' };
}

function flattenCandidateFields(raw) {
  const out = {};
  if (!raw || typeof raw !== 'object') return out;

  const setIf = (k, v) => {
    if (v === undefined || v === null || v === '') return;
    if (typeof v === 'object' && !Array.isArray(v)) return;
    if (out[k] === undefined || out[k] === '') out[k] = v;
  };

  for (const [k, v] of Object.entries(raw)) {
    if (Array.isArray(v)) {
      if (k.toLowerCase() === 'ports' || k === '开放端口' || k === '监听端口') {
        setIf(k, v.join(','));
      } else if (v.length > 0 && (typeof v[0] === 'string' || typeof v[0] === 'number')) {
        if (/ip/i.test(k)) setIf(k, String(v[0]));
        else setIf(k, v.join(','));
      }
    } else if (v && typeof v === 'object') {
      // Unpack common cloud nested structures
      if (Array.isArray(v.IpAddress) && v.IpAddress[0]) setIf(k, v.IpAddress[0]);
      if (v.PrivateIpAddress?.IpAddress?.[0]) setIf('PrivateIpAddress', v.PrivateIpAddress.IpAddress[0]);
      if (v.IpAddress && typeof v.IpAddress === 'string') setIf(k, v.IpAddress);
      if (v.name && typeof v.name === 'string') setIf(k, v.name);
      if (v.Zone && typeof v.Zone === 'string') setIf('zone', v.Zone);
    } else {
      setIf(k, v);
    }
  }

  // Cloud nested IP paths
  if (raw.InnerIpAddress?.IpAddress?.[0]) setIf('InnerIpAddress', raw.InnerIpAddress.IpAddress[0]);
  if (raw.VpcAttributes?.PrivateIpAddress?.IpAddress?.[0]) setIf('PrivateIpAddress', raw.VpcAttributes.PrivateIpAddress.IpAddress[0]);
  if (raw.PublicIpAddress?.IpAddress?.[0]) setIf('PublicIpAddress', raw.PublicIpAddress.IpAddress[0]);
  if (raw.EipAddress?.IpAddress) setIf('EipAddress', raw.EipAddress.IpAddress);
  if (Array.isArray(raw.NetworkInterfaces) && raw.NetworkInterfaces[0]?.PrivateIpAddress) {
    setIf('PrivateIpAddress', raw.NetworkInterfaces[0].PrivateIpAddress);
  }
  if (raw.Placement?.AvailabilityZone) setIf('region', raw.Placement.AvailabilityZone);

  // Unpack Tags / labels / metadata
  const tagContainers = [];
  if (Array.isArray(raw.Tags?.Tag)) tagContainers.push(raw.Tags.Tag);
  else if (Array.isArray(raw.Tags)) tagContainers.push(raw.Tags);
  else if (raw.Tags && typeof raw.Tags === 'object') tagContainers.push(raw.Tags);
  if (Array.isArray(raw.tags)) tagContainers.push(raw.tags);
  else if (raw.tags && typeof raw.tags === 'object') tagContainers.push(raw.tags);
  if (raw.labels && typeof raw.labels === 'object' && !Array.isArray(raw.labels)) tagContainers.push(raw.labels);
  if (raw.metadata && typeof raw.metadata === 'object' && !Array.isArray(raw.metadata)) tagContainers.push(raw.metadata);

  for (const container of tagContainers) {
    if (Array.isArray(container)) {
      for (const t of container) {
        const tk = t?.TagKey || t?.Key || t?.key || t?.name;
        const tv = t?.TagValue ?? t?.Value ?? t?.value;
        if (tk && tv !== undefined && tv !== null && tv !== '') {
          setIf(`tag:${tk}`, tv);
        }
      }
    } else {
      for (const [tk, tv] of Object.entries(container)) {
        if (tv !== undefined && tv !== null && tv !== '' && typeof tv !== 'object') {
          setIf(`tag:${tk}`, tv);
        }
      }
    }
  }

  return out;
}

function autoMapHostRecord(raw, defaultSource = 'api', fieldMapping = null, defaults = {}) {
  const flat = flattenCandidateFields(raw);
  const entries = Object.entries(flat);
  const normalizedMap = new Map();
  for (const [k, v] of entries) {
    const bareKey = k.startsWith('tag:') ? k.slice(4) : k;
    const nk = normKey(bareKey);
    if (!normalizedMap.has(nk)) normalizedMap.set(nk, { sourceKey: k, value: v });
  }

  const fieldMatches = [];
  const pick = (target) => {
    // 1. Explicit override mapping
    if (fieldMapping && fieldMapping[target]) {
      const overrideKey = String(fieldMapping[target]);
      if (flat[overrideKey] !== undefined) {
        return { sourceKey: overrideKey, value: flat[overrideKey] };
      }
    }
    // 2. Alias lookup
    const aliases = HOST_FIELD_ALIASES[target] || [target];
    for (const alias of aliases) {
      const hit = normalizedMap.get(normKey(alias));
      if (hit && hit.value !== undefined && hit.value !== null && hit.value !== '') {
        return hit;
      }
    }
    return null;
  };

  const mapped = {
    source_type: String(raw?.source_type || defaultSource || 'api').trim(),
    hostname: '',
    ip_address: '',
    public_ip: '',
    os_name: 'Linux',
    vendor: defaults.vendor || 'REST API / CMDB',
    region: defaults.region || 'default',
    business_unit: defaults.business_unit || '核心业务线',
    business_system: '默认业务系统',
    criticality: 'important',
    environment: 'prod',
    data_sensitivity: 'L2',
    owner: defaults.owner || 'API同步',
    ports: '',
    status: 'online',
    components: Array.isArray(raw?.components) ? raw.components : [],
  };

  for (const target of Object.keys(HOST_FIELD_ALIASES)) {
    const hit = pick(target);
    if (!hit) continue;
    const rawVal = hit.value;
    let finalVal = Array.isArray(rawVal) ? rawVal.join(',') : String(rawVal).trim();
    if (target === 'criticality') finalVal = inferCriticalityValue(rawVal);
    else if (target === 'environment') finalVal = inferEnvironmentValue(rawVal);
    else if (target === 'data_sensitivity') finalVal = inferSensitivityValue(rawVal);
    else if (target === 'status') finalVal = inferStatusValue(rawVal);
    mapped[target] = finalVal;
    fieldMatches.push({
      target,
      targetLabel: HOST_TARGET_LABELS[target] || target,
      sourceKey: hit.sourceKey,
      rawSample: String(rawVal).slice(0, 60),
      mappedValue: String(finalVal).slice(0, 60),
    });
  }

  // Fallback hostname <-> ip_address
  if (!mapped.hostname && mapped.ip_address) mapped.hostname = mapped.ip_address;
  return { mapped, fieldMatches };
}

export function previewAutoMapHosts(payload) {
  const isEnvelope =
    payload &&
    typeof payload === 'object' &&
    !Array.isArray(payload) &&
    ('payload' in payload || 'field_mapping' in payload);
  const rawData = isEnvelope && payload.payload !== undefined ? payload.payload : payload;
  const fieldMapping = isEnvelope ? payload.field_mapping || null : null;
  const defaultSource = String((isEnvelope && payload.source_type) || 'api').trim() || 'api';

  const { items: rawItems, detectedSchema } = extractRecordArray(rawData);
  const matchAgg = new Map();
  const previewItems = [];

  for (const raw of rawItems.slice(0, 50)) {
    const { mapped, fieldMatches } = autoMapHostRecord(raw, defaultSource, fieldMapping);
    if (!mapped.hostname) continue;
    previewItems.push(mapped);
    for (const fm of fieldMatches) {
      if (!matchAgg.has(fm.target)) {
        matchAgg.set(fm.target, fm);
      }
    }
  }

  return {
    ok: true,
    detectedSchema,
    totalDetected: rawItems.length,
    mappings: Array.from(matchAgg.values()),
    previewItems,
  };
}

export async function batchIngestPlatformHosts(pool, payload) {
  const isEnvelope =
    payload &&
    typeof payload === 'object' &&
    !Array.isArray(payload) &&
    ('payload' in payload || 'field_mapping' in payload);
  const rawData = isEnvelope && payload.payload !== undefined ? payload.payload : payload;
  const fieldMapping = isEnvelope ? payload.field_mapping || null : null;
  const defaultSource =
    String((!Array.isArray(payload) && payload?.source_type) || 'api').trim() || 'api';

  const { items: rawItems, detectedSchema } = extractRecordArray(rawData);
  if (!Array.isArray(rawItems) || rawItems.length === 0) {
    throw badRequest('批量 API 接入至少需要 1 条主机记录');
  }

  const items = [];
  const matchAgg = new Map();
  for (const raw of rawItems.slice(0, 500)) {
    const { mapped, fieldMatches } = autoMapHostRecord(raw, defaultSource, fieldMapping);
    if (!mapped.hostname) continue;
    const host = await createPlatformHost(pool, mapped);
    items.push(host);
    for (const fm of fieldMatches) {
      if (!matchAgg.has(fm.target)) matchAgg.set(fm.target, fm);
    }
  }
  return {
    ok: true,
    ingested: items.length,
    detectedSchema,
    mappings: Array.from(matchAgg.values()),
    items,
  };
}

function sanitizeServerOrigin(rawOrigin) {
  const s = String(rawOrigin || '').trim().replace(/\/+$/, '');
  return /^https?:\/\/[a-zA-Z0-9._:-]+$/.test(s) ? s : 'http://localhost:8080';
}

export function renderHostCollectionScript(kind, rawOrigin) {
  const origin = sanitizeServerOrigin(rawOrigin);
  const rel = loadCollectorRelease();
  const pyRel = rel.python_source || 'python/collect_server_info_v1.6.12_20261211.py';
  const goRel = rel.go_source || 'go/collect_v1.6.12_20261211.go';
  const pyFilename = path.basename(pyRel);
  const goFilename = path.basename(goRel);

  switch (String(kind || '').trim()) {
    case 'collector_py': {
      return {
        filename: pyFilename,
        contentType: 'text/x-python; charset=utf-8',
        content: readEdrClientFile(pyRel),
      };
    }
    case 'rules_yaml': {
      return {
        filename: 'services.yaml',
        contentType: 'text/yaml; charset=utf-8',
        content: readEdrClientFile('rules/services.yaml'),
      };
    }
    case 'collector_go': {
      return {
        filename: goFilename,
        contentType: 'text/plain; charset=utf-8',
        content: readEdrClientFile(goRel),
      };
    }
    case 'linux_sh': {
      const content = `#!/usr/bin/env bash
set -euo pipefail

# AegisOps Native 205-Rule EDR Runtime Collector Runner (${pyFilename})
ORIGIN="__ORIGIN__"
WORK="$(mktemp -d /tmp/aegisops-edr.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

curl -fsSL "$ORIGIN/api/asset-platform/scripts/collector_py" -o "$WORK/${pyFilename}"
curl -fsSL "$ORIGIN/api/asset-platform/scripts/rules_yaml" -o "$WORK/services.yaml"

PY_BIN="$(command -v python3 || command -v python)"
"$PY_BIN" "$WORK/${pyFilename}" -r "$WORK/services.yaml" -o "$WORK/server_info.csv" --submit "$ORIGIN/edr/api/ingest"
`;
      return { filename: 'aegisops-edr-collect.sh', contentType: 'text/x-shellscript; charset=utf-8', content: content.replaceAll('__ORIGIN__', origin) };
    }
    case 'windows_ps1': {
      const content = `$ErrorActionPreference = "Stop"
$Origin = "__ORIGIN__"
$Work = Join-Path $env:TEMP "aegisops-edr"
New-Item -ItemType Directory -Force -Path $Work | Out-Null

Invoke-WebRequest -UseBasicParsing -Uri "$Origin/api/asset-platform/scripts/collector_py" -OutFile (Join-Path $Work "${pyFilename}")
Invoke-WebRequest -UseBasicParsing -Uri "$Origin/api/asset-platform/scripts/rules_yaml" -OutFile (Join-Path $Work "services.yaml")

$PyCmd = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } elseif (Get-Command python3 -ErrorAction SilentlyContinue) { "python3" } else { "py" }
& $PyCmd (Join-Path $Work "${pyFilename}") -r (Join-Path $Work "services.yaml") -o (Join-Path $Work "server_info.csv") --submit "$Origin/edr/api/ingest"
`;
      return { filename: 'aegisops-edr-collect.ps1', contentType: 'text/plain; charset=utf-8', content: content.replaceAll('__ORIGIN__', origin) };
    }
    case 'edr_client_sh': {
      const content = `#!/usr/bin/env bash
set -euo pipefail

# AegisOps Native 205-Rule EDR Client Installer (${pyFilename})
ORIGIN="__ORIGIN__"
INSTALL_DIR="/opt/aegisops-edr"
mkdir -p "$INSTALL_DIR"

curl -fsSL "$ORIGIN/api/asset-platform/scripts/collector_py" -o "$INSTALL_DIR/${pyFilename}"
curl -fsSL "$ORIGIN/api/asset-platform/scripts/rules_yaml" -o "$INSTALL_DIR/services.yaml"
chmod +x "$INSTALL_DIR/${pyFilename}"

cat > "$INSTALL_DIR/run-collect.sh" <<'SCRIPT_EOF'
#!/usr/bin/env bash
PY_BIN="$(command -v python3 || command -v python)"
"$PY_BIN" "/opt/aegisops-edr/${pyFilename}" \\
  -r "/opt/aegisops-edr/services.yaml" \\
  -o "/opt/aegisops-edr/server_info.csv" \\
  --submit "__ORIGIN__/edr/api/ingest"
SCRIPT_EOF

chmod +x "$INSTALL_DIR/run-collect.sh"
"$INSTALL_DIR/run-collect.sh"
(crontab -l 2>/dev/null | grep -v "$INSTALL_DIR/run-collect.sh"; echo "*/30 * * * * $INSTALL_DIR/run-collect.sh >/var/log/aegisops-edr.log 2>&1") | crontab - 2>/dev/null || true
echo "[AegisOps EDR v1.6.12] Native 205-rule collector installed and reported to $ORIGIN/edr/api/ingest"
`;
      return { filename: 'aegisops-edr-client.sh', contentType: 'text/x-shellscript; charset=utf-8', content: content.replaceAll('__ORIGIN__', origin) };
    }
    case 'ansible_playbook': {
      const content = `---
- name: AegisOps Native 205-Rule EDR Asset Collection
  hosts: all
  gather_facts: true
  vars:
    aegisops_origin: "__ORIGIN__"
    collector_dir: "/tmp/aegisops-edr"
  tasks:
    - name: Ensure remote collector workspace exists
      ansible.builtin.file:
        path: "{{ collector_dir }}"
        state: directory
        mode: "0755"

    - name: Download native EDR collector (${pyFilename})
      ansible.builtin.get_url:
        url: "{{ aegisops_origin }}/api/asset-platform/scripts/collector_py"
        dest: "{{ collector_dir }}/${pyFilename}"
        mode: "0755"

    - name: Download 205-rule service fingerprint catalog (services.yaml)
      ansible.builtin.get_url:
        url: "{{ aegisops_origin }}/api/asset-platform/scripts/rules_yaml"
        dest: "{{ collector_dir }}/services.yaml"
        mode: "0644"

    - name: Run 205-rule runtime asset collection and submit to AegisOps EDR
      ansible.builtin.command: >-
        python3 {{ collector_dir }}/${pyFilename}
        -r {{ collector_dir }}/services.yaml
        -o {{ collector_dir }}/server_info.csv
        --submit {{ aegisops_origin }}/edr/api/ingest
      changed_when: false
`;
      return { filename: 'aegisops-edr-ansible.yml', contentType: 'text/yaml; charset=utf-8', content: content.replaceAll('__ORIGIN__', origin) };
    }
    default:
      throw badRequest('不支持的采集脚本类型，可选: collector_py, rules_yaml, collector_go, linux_sh, windows_ps1, edr_client_sh, ansible_playbook');
  }
}

// =========================================================================
// 6. Unified Asset Business Attributes Profiles
// =========================================================================
export async function listAssetBusinessProfiles(pool) {
  const { rows } = await pool.query('SELECT * FROM asset_business_profiles ORDER BY updated_at DESC');
  return rows;
}

export async function upsertAssetBusinessProfile(pool, payload) {
  const rawKey = String(payload.asset_key || payload.hostname || payload.ip_address || '').trim().toLowerCase();
  if (!rawKey) throw badRequest('资产标识 (asset_key / hostname / ip_address) 不能为空');

  const hostname = String(payload.hostname || payload.asset_key || '').trim();
  const ipAddress = String(payload.ip_address || '').trim();
  const businessUnit = String(payload.business_unit || '核心业务线').trim();
  const businessSystem = String(payload.business_system || '默认业务系统').trim();
  const criticality = normalizeCriticality(payload.criticality, 'important');
  const environment = normalizeEnvironment(payload.environment, 'prod');
  const dataSensitivity = normalizeSensitivity(payload.data_sensitivity, 'L2');
  const owner = String(payload.owner || '于灏').trim();
  const businessOwner = String(payload.business_owner || '').trim();
  const hasTags = payload.tags_json !== undefined || payload.tags !== undefined;
  const tags = hasTags ? normalizeTags(payload.tags_json ?? payload.tags) : null;

  const { rows } = await pool.query(
    `INSERT INTO asset_business_profiles
       (asset_key, hostname, ip_address, business_unit, business_system, criticality, environment, data_sensitivity, owner, business_owner, tags_json, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, COALESCE($11::jsonb, '[]'::jsonb), NOW())
     ON CONFLICT (asset_key) DO UPDATE SET
       hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), asset_business_profiles.hostname),
       ip_address = COALESCE(NULLIF(EXCLUDED.ip_address, ''), asset_business_profiles.ip_address),
       business_unit = EXCLUDED.business_unit,
       business_system = EXCLUDED.business_system,
       criticality = EXCLUDED.criticality,
       environment = EXCLUDED.environment,
       data_sensitivity = EXCLUDED.data_sensitivity,
       owner = EXCLUDED.owner,
       business_owner = EXCLUDED.business_owner,
       tags_json = CASE WHEN $11::jsonb IS NOT NULL THEN $11::jsonb ELSE COALESCE(asset_business_profiles.tags_json, '[]'::jsonb) END,
       updated_at = NOW()
     RETURNING *`,
    [
      rawKey,
      hostname,
      ipAddress,
      businessUnit,
      businessSystem,
      criticality,
      environment,
      dataSensitivity,
      owner,
      businessOwner,
      tags !== null ? JSON.stringify(tags) : null,
    ]
  );

  // Sync matching records across platform hosts/databases/websites
  const tagsJsonStr = tags !== null ? JSON.stringify(tags) : null;
  await pool.query(
    `UPDATE asset_platform_hosts
     SET business_unit = $1, business_system = $2, criticality = $3, environment = $4, data_sensitivity = $5, owner = $6,
         tags_json = CASE WHEN $9::jsonb IS NOT NULL THEN $9::jsonb ELSE COALESCE(tags_json, '[]'::jsonb) END
     WHERE LOWER(hostname) = $7 OR (ip_address <> '' AND LOWER(ip_address) = $7) OR id = $8`,
    [businessUnit, businessSystem, criticality, environment, dataSensitivity, owner, rawKey, hostname, tagsJsonStr]
  );
  await pool.query(
    `UPDATE asset_platform_databases
     SET business_unit = $1, business_system = $2, criticality = $3, environment = $4, data_sensitivity = $5, owner = $6,
         tags_json = CASE WHEN $9::jsonb IS NOT NULL THEN $9::jsonb ELSE COALESCE(tags_json, '[]'::jsonb) END
     WHERE LOWER(host) = $7 OR LOWER(name) = $7 OR id = $8`,
    [businessUnit, businessSystem, criticality, environment, dataSensitivity, owner, rawKey, hostname, tagsJsonStr]
  );
  await pool.query(
    `UPDATE asset_platform_websites
     SET business_unit = $1, business_system = $2, criticality = $3, environment = $4, data_sensitivity = $5, owner = $6,
         tags_json = CASE WHEN $9::jsonb IS NOT NULL THEN $9::jsonb ELSE COALESCE(tags_json, '[]'::jsonb) END
     WHERE LOWER(target) = $7 OR (resolved_ip <> '' AND LOWER(resolved_ip) = $7) OR id = $8`,
    [businessUnit, businessSystem, criticality, environment, dataSensitivity, owner, rawKey, hostname, tagsJsonStr]
  );

  return rows[0];
}

export async function batchTagAssets(pool, payload = {}) {
  const targets = Array.isArray(payload.targets) ? payload.targets : [];
  if (!targets.length) throw badRequest('请选择至少一个需要打标的资产');
  const incomingTags = normalizeTags(payload.tags);
  const mode = payload.mode === 'replace' ? 'replace' : 'append';
  const hasOverride =
    Boolean(payload.criticality) ||
    Boolean(payload.environment) ||
    Boolean(payload.data_sensitivity) ||
    Boolean(payload.business_unit) ||
    Boolean(payload.business_system) ||
    Boolean(payload.owner);

  if (!incomingTags.length && mode === 'append' && !hasOverride) {
    throw badRequest('请选择至少一个标准标签或需要批量更新的业务属性');
  }

  let updated = 0;
  for (const t of targets) {
    const rawKey = String(t.asset_key || t.hostname || t.ip_address || '').trim().toLowerCase();
    if (!rawKey) continue;
    const { rows: curProfRows } = await pool.query(
      'SELECT * FROM asset_business_profiles WHERE asset_key = $1',
      [rawKey]
    );
    const curProf = curProfRows[0] || {};
    const existingTags = normalizeTags(curProf.tags_json || t.existing_tags || []);
    const mergedTags =
      mode === 'replace'
        ? incomingTags
        : normalizeTags([...existingTags, ...incomingTags]);

    await upsertAssetBusinessProfile(pool, {
      asset_key: rawKey,
      hostname: String(t.hostname || curProf.hostname || rawKey).trim(),
      ip_address: String(t.ip_address || curProf.ip_address || '').trim(),
      business_unit: String(payload.business_unit || curProf.business_unit || t.business_unit || '核心业务线').trim(),
      business_system: String(payload.business_system || curProf.business_system || t.business_system || '默认业务系统').trim(),
      criticality: normalizeCriticality(payload.criticality || curProf.criticality || t.criticality || 'important'),
      environment: normalizeEnvironment(payload.environment || curProf.environment || t.environment || 'prod'),
      data_sensitivity: normalizeSensitivity(payload.data_sensitivity || curProf.data_sensitivity || t.data_sensitivity || 'L2'),
      owner: String(payload.owner || curProf.owner || t.owner || '于灏').trim(),
      tags_json: mergedTags,
    });
    if (t.id) {
      const jsonStr = JSON.stringify(mergedTags);
      if (t.kind === 'host') {
        await pool.query('UPDATE asset_platform_hosts SET tags_json = $1::jsonb WHERE id = $2', [jsonStr, t.id]);
      } else if (t.kind === 'database') {
        await pool.query('UPDATE asset_platform_databases SET tags_json = $1::jsonb WHERE id = $2', [jsonStr, t.id]);
      } else if (t.kind === 'website') {
        await pool.query('UPDATE asset_platform_websites SET tags_json = $1::jsonb WHERE id = $2', [jsonStr, t.id]);
      }
    }
    updated += 1;
  }

  return { ok: true, updated, mode, tags: incomingTags };
}

export async function deleteAssetBusinessProfile(pool, assetKey) {
  const cleanKey = String(assetKey || '').trim().toLowerCase();
  const { rowCount } = await pool.query('DELETE FROM asset_business_profiles WHERE asset_key = $1', [cleanKey]);
  return rowCount > 0;
}

// =========================================================================
// 6. Targeted Asset Vulnerability Scan (EDR + External Scanner Tool API)
// =========================================================================
export async function scanAssetTarget(pool, payload = {}) {
  const assetType = String(payload.asset_type || 'host').trim().toLowerCase();
  const hostId = String(payload.host_id || '').trim();
  const hostname = String(payload.hostname || '').trim();
  const ipAddress = String(payload.ip_address || '').trim();
  const mode = ['edr', 'scanner_api', 'both'].includes(String(payload.mode || 'both'))
    ? String(payload.mode || 'both')
    : 'both';
  const scannerIntegrationId = String(payload.scanner_integration_id || '').trim();
  const callbackOrigin = String(payload.callback_origin || '').trim().replace(/\/+$/, '');
  const callbackUrl = callbackOrigin
    ? `${callbackOrigin}/api/attack-surface/ingest`
    : '/api/attack-surface/ingest';

  let edrResult = null;
  let scannerResult = null;

  if (mode === 'edr' || mode === 'both') {
    const t0 = Date.now();
    try {
      await fetch(`${EDR_API_URL}/api/vulns/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname, ip: ipAddress }),
        signal: AbortSignal.timeout(10000),
      }).catch(() => null);

      const [hostsResp, vulnsResp] = await Promise.all([
        fetch(`${EDR_API_URL}/api/hosts`, { signal: AbortSignal.timeout(8000) }),
        fetch(`${EDR_API_URL}/api/vulns`, { signal: AbortSignal.timeout(8000) }),
      ]);
      if (!hostsResp.ok) throw new Error(`EDR HTTP ${hostsResp.status}`);
      const hostsJson = await hostsResp.json();
      const vulnsJson = vulnsResp.ok ? await vulnsResp.json() : { items: [] };
      const edrHosts = hostsJson.items || hostsJson.hosts || (Array.isArray(hostsJson) ? hostsJson : []);
      const edrVulns = vulnsJson.items || vulnsJson.vulns || (Array.isArray(vulnsJson) ? vulnsJson : []);

      const targetNameLow = hostname.toLowerCase();
      const targetIpLow = ipAddress.toLowerCase();
      const matchedHost = edrHosts.find((h) => {
        const hn = String(h.hostname || h.name || '').toLowerCase();
        const hip = String(h.ip || h.ip_address || '').toLowerCase();
        return (targetNameLow && hn === targetNameLow) || (targetIpLow && targetIpLow !== '-' && hip === targetIpLow);
      });

      let openVulns = 0;
      if (matchedHost) {
        const hid = String(matchedHost.id ?? '');
        openVulns = edrVulns.filter((v) => {
          const affectedList = Array.isArray(v.hosts) ? v.hosts : Array.isArray(v.affected_host_ids) ? v.affected_host_ids : [];
          if (affectedList.some((x) => String(x?.id ?? x?.host_id ?? x) === hid || String(x?.hostname || '').toLowerCase() === targetNameLow)) {
            return true;
          }
          return false;
        }).length;
        if (openVulns === 0 && typeof matchedHost.vuln_count === 'number') {
          openVulns = matchedHost.vuln_count;
        }
      }

      const compCount = matchedHost
        ? Number(matchedHost.component_count ?? matchedHost.software_count ?? (Array.isArray(matchedHost.components) ? matchedHost.components.length : 0))
        : 0;

      edrResult = {
        ok: true,
        connected: true,
        host_found: Boolean(matchedHost),
        open_vulns: openVulns,
        component_count: compCount,
        latency_ms: Date.now() - t0,
        message: matchedHost
          ? `EDR 复扫完成：匹配到纳管主机「${matchedHost.hostname}」，组件指纹 ${compCount} 项，关联漏洞 ${openVulns} 条`
          : `EDR 服务已连接（当前纳管 ${edrHosts.length} 台主机），暂未发现「${hostname || ipAddress}」的 Agent 上报指纹`,
      };
    } catch (err) {
      edrResult = {
        ok: false,
        connected: false,
        host_found: false,
        open_vulns: 0,
        component_count: 0,
        latency_ms: Date.now() - t0,
        message: `EDR 检测不可达：${err?.message || '连接超时'}`,
      };
    }
  }

  if (mode === 'scanner_api' || mode === 'both') {
    const { rows: connRows } = await pool.query(
      `SELECT * FROM asset_platform_integrations
       WHERE category = 'vuln_scanner' AND enabled = TRUE
       ORDER BY created_at DESC`
    );
    const chosen = scannerIntegrationId
      ? connRows.find((c) => c.id === scannerIntegrationId)
      : connRows[0];

    if (!chosen || !String(chosen.endpoint || '').trim()) {
      scannerResult = {
        ok: false,
        configured: false,
        ingested_count: 0,
        message: '未配置外部漏洞扫描工具 API（可在检测弹窗中配置 Nuclei / OpenVAS / AWVS / 自定义漏扫接口）',
      };
    } else {
      const t0 = Date.now();
      try {
        await assertSafeOutboundUrl(chosen.endpoint, { allowPrivate: true, label: '漏洞扫描工具 API 地址' });
        const secret = chosen.auth_secret_enc ? decryptSecret(chosen.auth_secret_enc) : '';
        const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
        if (secret) {
          headers.Authorization = secret.toLowerCase().startsWith('bearer ') ? secret : `Bearer ${secret}`;
          headers['X-API-Key'] = secret;
        }
        const resp = await fetch(chosen.endpoint, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            target_host: hostname,
            target_ip: ipAddress,
            asset_type: assetType,
            callback_url: callbackUrl,
          }),
          signal: AbortSignal.timeout(10000),
        });
        const latencyMs = Date.now() - t0;
        const rawText = await resp.text().catch(() => '');
        let parsed = null;
        try {
          parsed = rawText ? JSON.parse(rawText) : null;
        } catch {
          parsed = null;
        }
        let ingestedCount = 0;
        const inlineItems = parsed
          ? parsed.items || parsed.findings || parsed.vulnerabilities || (Array.isArray(parsed) ? parsed : [])
          : [];
        if (Array.isArray(inlineItems) && inlineItems.length > 0) {
          const ing = await ingestAttackSurfaceFindings(pool, {
            category: 'vuln',
            source_type: 'scanner_api',
            scanner_name: chosen.name,
            items: inlineItems,
          });
          ingestedCount = ing.ingested || 0;
        }

        const ok = resp.ok;
        const msg = ok
          ? ingestedCount > 0
            ? `已触发「${chosen.name}」扫描（HTTP ${resp.status}, ${latencyMs}ms），同步入库 ${ingestedCount} 条漏洞`
            : `已向「${chosen.name}」下发检测任务（HTTP ${resp.status}, ${latencyMs}ms），等待回传至 ${callbackUrl}`
          : `漏扫工具「${chosen.name}」返回异常 HTTP ${resp.status}`;
        await pool.query(
          `UPDATE asset_platform_integrations SET last_status=$1, last_message=$2, last_synced_at=NOW() WHERE id=$3`,
          [ok ? 'ok' : 'error', msg, chosen.id]
        );
        scannerResult = {
          ok,
          configured: true,
          connector_name: chosen.name,
          http_status: resp.status,
          latency_ms: latencyMs,
          ingested_count: ingestedCount,
          message: msg,
        };
      } catch (err) {
        const msg = `调用「${chosen.name}」失败：${err?.message || '连接超时或不可达'}`;
        await pool.query(
          `UPDATE asset_platform_integrations SET last_status='error', last_message=$1, last_synced_at=NOW() WHERE id=$2`,
          [msg, chosen.id]
        );
        scannerResult = {
          ok: false,
          configured: true,
          connector_name: chosen.name,
          ingested_count: 0,
          message: msg,
        };
      }
    }
  }

  if (hostId) {
    await pool
      .query(`UPDATE asset_platform_hosts SET last_synced_at = NOW() WHERE id = $1`, [hostId])
      .catch(() => {});
  }

  return {
    ok: Boolean(edrResult?.ok || scannerResult?.ok),
    mode,
    target: { hostname, ip_address: ipAddress, asset_type: assetType },
    edr: edrResult,
    scanner: scannerResult,
  };
}
