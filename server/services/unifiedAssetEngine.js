import crypto from 'node:crypto';
import { syncEnterpriseAssetsToPlatform } from './assetPlatformEngine.js';

function deterministicUuid(seed) {
  const hex = crypto.createHash('sha256').update(String(seed)).digest('hex').slice(0, 32);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function normalizeCriticality(val) {
  const s = String(val || '').toUpperCase().trim();
  if (s === 'P0' || s === 'CRITICAL' || s === 'CORE') return 'P0';
  if (s === 'P1' || s === 'HIGH' || s === 'IMPORTANT') return 'P1';
  if (s === 'P2' || s === 'MEDIUM' || s === 'NORMAL') return 'P2';
  if (s === 'P3' || s === 'LOW') return 'P3';
  return 'P2';
}

const SENS_RANK = { L1: 1, L2: 2, L3: 3, L4: 4 };

export async function syncUnifiedAssetsAndIdentities(pool) {
  await syncEnterpriseAssetsToPlatform(pool).catch(() => {});
  const [hostsRes, dbsRes, websRes, profilesRes, dscRes, linRes, usersRes, respRes] = await Promise.all([
    pool.query('SELECT * FROM asset_platform_hosts').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM asset_platform_databases').catch(() => ({ rows: [] })),
    pool.query(`SELECT w.*, d.fields->>'service_name' AS service_name
                FROM asset_platform_websites w LEFT JOIN asset_inventory_details d ON d.website_id=w.id`).catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM asset_business_profiles').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM dsc_data_assets').catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM dsc_lineage_edges').catch(() => ({ rows: [] })),
    pool.query('SELECT id, username, role, phone, mfa_sms_enabled, status FROM users').catch(() => ({ rows: [] })),
    pool.query("SELECT id, display_name AS name, org_unit_code AS business_unit, role_codes_json FROM orch_staff WHERE status = 'active'").catch(() => ({ rows: [] })),
  ]);

  const profileByKey = new Map();
  for (const p of profilesRes.rows) {
    if (p.asset_key) profileByKey.set(String(p.asset_key).toLowerCase(), p);
    if (p.hostname) profileByKey.set(String(p.hostname).toLowerCase(), p);
    if (p.ip_address) profileByKey.set(String(p.ip_address).toLowerCase(), p);
  }

  const businessSystemUuids = new Map();
  const assetByIp = new Map();
  const assetByName = new Map();
  const dscIdToUuid = new Map();

  async function ensureBusinessSystem(name) {
    const clean = String(name || '').trim();
    if (!clean) return null;
    if (businessSystemUuids.has(clean)) return businessSystemUuids.get(clean);
    const uuid = deterministicUuid(`business_system:${clean.toLowerCase()}`);
    await pool.query(
      `INSERT INTO unified_assets
         (asset_uuid, asset_type, display_name, business_system, criticality, env, source_systems_json, confidence_score, last_seen_at, updated_at)
       VALUES ($1, 'business_system', $2, $2, 'P1', 'prod', '["aegisops_asset_center"]'::jsonb, 90, NOW(), NOW())
       ON CONFLICT (asset_uuid) DO UPDATE SET last_seen_at = NOW(), updated_at = NOW()`,
      [uuid, clean]
    );
    businessSystemUuids.set(clean, uuid);
    return uuid;
  }

  async function upsertRelation(sourceUuid, targetUuid, relationType, sourceOfTruth = 'aegisops') {
    if (!sourceUuid || !targetUuid || sourceUuid === targetUuid) return;
    const id = `rel_${crypto.createHash('md5').update(`${sourceUuid}|${targetUuid}|${relationType}`).digest('hex').slice(0, 16)}`;
    await pool.query(
      `INSERT INTO asset_relations (id, source_uuid, target_uuid, relation_type, source_of_truth, updated_at)
       VALUES ($1, $2, $3, $4, $5, NOW())
       ON CONFLICT (id) DO UPDATE SET updated_at = NOW()`,
      [id, sourceUuid, targetUuid, relationType, sourceOfTruth]
    );
  }

  // 1. Hosts -> unified_assets (fingerprint priority: instance_id/agent_id > hostname > ip)
  for (const h of hostsRes.rows) {
    const fpKey = h.cloud_instance_id
      ? `inst:${h.cloud_instance_id}`
      : h.hostname
      ? `host:${String(h.hostname).toLowerCase()}`
      : `host_ip:${h.ip_address || h.id}`;
    const uuid = h.asset_uuid || deterministicUuid(fpKey);
    const prof =
      profileByKey.get(String(h.hostname || '').toLowerCase()) ||
      profileByKey.get(String(h.ip_address || '').toLowerCase()) ||
      null;
    const bizSys = String(prof?.business_system || h.business_system || h.business_unit || '').trim();
    const owner = String(prof?.owner || h.owner || '').trim();
    const crit = normalizeCriticality(prof?.criticality || h.criticality || 'P2');
    const env = String(prof?.env || h.environment || h.env || 'prod').toLowerCase();
    const exposed = Boolean(prof?.internet_exposed || h.internet_exposed || h.public_ip);
    const lastSeen = h.last_heartbeat_at || h.updated_at || h.created_at || new Date();
    const staleDays = (Date.now() - new Date(lastSeen).getTime()) / (1000 * 86400);
    const lifecycle = h.status === 'offline' ? 'offline' : staleDays > 14 ? 'stale' : 'active';
    const sources = [h.source_type || 'manual', prof ? 'business_profile' : null].filter(Boolean);

    await pool.query(
      `INSERT INTO unified_assets
         (asset_uuid, asset_type, display_name, primary_ip, hostnames_json, fingerprints_json, business_system, owner_name,
          criticality, env, internet_exposed, lifecycle_status, source_systems_json, confidence_score, last_seen_at, updated_at)
       VALUES ($1, 'host', $2, $3, $4::jsonb, $5::jsonb, $6, $7, $8, $9, $10, $11, $12::jsonb, $13, $14, NOW())
       ON CONFLICT (asset_uuid) DO UPDATE SET
         display_name = EXCLUDED.display_name,
         primary_ip = COALESCE(NULLIF(EXCLUDED.primary_ip, ''), unified_assets.primary_ip),
         business_system = COALESCE(NULLIF(EXCLUDED.business_system, ''), unified_assets.business_system),
         owner_name = COALESCE(NULLIF(EXCLUDED.owner_name, ''), unified_assets.owner_name),
         criticality = EXCLUDED.criticality,
         env = EXCLUDED.env,
         internet_exposed = EXCLUDED.internet_exposed,
         lifecycle_status = EXCLUDED.lifecycle_status,
         source_systems_json = EXCLUDED.source_systems_json,
         last_seen_at = EXCLUDED.last_seen_at,
         updated_at = NOW()`,
      [
        uuid,
        h.hostname || h.ip_address || h.id,
        h.ip_address || '',
        JSON.stringify([h.hostname].filter(Boolean)),
        JSON.stringify({ os: h.os_name || h.os || '', cloud_instance_id: h.cloud_instance_id || '', collector: h.collector_type || '' }),
        bizSys,
        owner,
        crit,
        env,
        exposed,
        lifecycle,
        JSON.stringify([...new Set(sources)]),
        bizSys && owner ? 92 : 76,
        lastSeen,
      ]
    );
    if (!h.asset_uuid) {
      await pool.query('UPDATE asset_platform_hosts SET asset_uuid = $1 WHERE id = $2', [uuid, h.id]);
    }
    if (h.ip_address) assetByIp.set(String(h.ip_address), uuid);
    if (h.hostname) assetByName.set(String(h.hostname).toLowerCase(), uuid);
    const bizUuid = await ensureBusinessSystem(bizSys);
    if (bizUuid) await upsertRelation(bizUuid, uuid, 'contains', 'asset_platform');
  }

  // 2. Databases -> unified_assets
  for (const d of dbsRes.rows) {
    const dbEngine = d.engine || d.db_type || '';
    const dbName = d.name || d.db_name || d.host || d.id;
    const uuid = d.asset_uuid || deterministicUuid(`db:${d.host || dbName}:${d.port || 0}:${dbName}`);
    const bizSys = String(d.business_unit || '').trim();
    const owner = String(d.owner || '').trim();
    const crit = normalizeCriticality(d.criticality || 'P1');
    await pool.query(
      `INSERT INTO unified_assets
         (asset_uuid, asset_type, display_name, primary_ip, fingerprints_json, business_system, owner_name,
          criticality, env, internet_exposed, data_sensitivity_max, lifecycle_status, source_systems_json, confidence_score, last_seen_at, updated_at)
       VALUES ($1, 'database', $2, $3, $4::jsonb, $5, $6, $7, $8, FALSE, 'L3', 'active', '["asset_platform_db"]'::jsonb, 88, NOW(), NOW())
       ON CONFLICT (asset_uuid) DO UPDATE SET
         display_name = EXCLUDED.display_name,
         business_system = COALESCE(NULLIF(EXCLUDED.business_system, ''), unified_assets.business_system),
         owner_name = COALESCE(NULLIF(EXCLUDED.owner_name, ''), unified_assets.owner_name),
         criticality = EXCLUDED.criticality,
         last_seen_at = NOW(),
         updated_at = NOW()`,
      [uuid, dbName, d.host || '', JSON.stringify({ db_type: dbEngine, port: d.port, version: d.version || '' }), bizSys, owner, crit, d.environment || d.env || 'prod']
    );
    if (!d.asset_uuid) {
      await pool.query('UPDATE asset_platform_databases SET asset_uuid = $1 WHERE id = $2', [uuid, d.id]);
    }
    if (d.host && assetByIp.has(String(d.host))) {
      await upsertRelation(uuid, assetByIp.get(String(d.host)), 'runs_on', 'asset_platform');
    }
    const bizUuid = await ensureBusinessSystem(bizSys);
    if (bizUuid) await upsertRelation(bizUuid, uuid, 'stores', 'asset_platform');
  }

  // 3. Websites / Apps -> unified_assets
  for (const w of websRes.rows) {
    const webDomain = w.root_domain || w.domain || w.target || '';
    const webUrl = w.url || (w.protocol && w.target ? `${w.protocol}://${w.target}` : w.target || '');
    const tlsEnabled = w.https_enabled != null ? Boolean(w.https_enabled) : String(w.protocol || '').toLowerCase() === 'https';
    const uuid = w.asset_uuid || deterministicUuid(`web:${webDomain || webUrl || w.id}`);
    const bizSys = String(w.business_unit || '').trim();
    const owner = String(w.owner || '').trim();
    const crit = normalizeCriticality(w.criticality || 'P1');
    await pool.query(
      `INSERT INTO unified_assets
         (asset_uuid, asset_type, display_name, primary_ip, hostnames_json, fingerprints_json, business_system, owner_name,
          criticality, env, internet_exposed, lifecycle_status, source_systems_json, confidence_score, last_seen_at, updated_at)
       VALUES ($1, 'app_api', $2, $3, $4::jsonb, $5::jsonb, $6, $7, $8, 'prod', $9, 'active', '["asset_platform_web"]'::jsonb, 85, NOW(), NOW())
       ON CONFLICT (asset_uuid) DO UPDATE SET
         display_name = EXCLUDED.display_name,
         primary_ip = COALESCE(NULLIF(EXCLUDED.primary_ip, ''), unified_assets.primary_ip),
         hostnames_json = EXCLUDED.hostnames_json,
         internet_exposed = EXCLUDED.internet_exposed,
         last_seen_at = NOW(),
         updated_at = NOW()`,
      [uuid, w.service_name || webDomain || webUrl || w.title || w.id, w.resolved_ip || '', JSON.stringify([webDomain].filter(Boolean)), JSON.stringify({ url: webUrl, tls: tlsEnabled }), bizSys, owner, crit, Boolean(w.target || webDomain || webUrl || w.port)]
    );
    if (!w.asset_uuid) {
      await pool.query('UPDATE asset_platform_websites SET asset_uuid = $1 WHERE id = $2', [uuid, w.id]);
    }
    if (w.resolved_ip && assetByIp.has(String(w.resolved_ip))) {
      await upsertRelation(uuid, assetByIp.get(String(w.resolved_ip)), 'exposed_via', 'asset_platform');
    }
    const bizUuid = await ensureBusinessSystem(bizSys);
    if (bizUuid) await upsertRelation(bizUuid, uuid, 'exposed_via', 'asset_platform');
  }

  // 4. Data Security Assets -> unified_assets
  for (const da of dscRes.rows) {
    const aType = da.asset_type === 'api_endpoint' ? 'app_api' : da.asset_type === 'account_data' ? 'identity' : 'db_table';
    const uuid = da.asset_uuid || deterministicUuid(`dsc:${da.id}`);
    dscIdToUuid.set(da.id, uuid);
    const crit = da.sensitivity_level === 'L4' ? 'P0' : da.sensitivity_level === 'L3' ? 'P1' : 'P2';
    await pool.query(
      `INSERT INTO unified_assets
         (asset_uuid, asset_type, display_name, fingerprints_json, business_system, owner_name,
          criticality, env, data_sensitivity_max, lifecycle_status, source_systems_json, confidence_score, last_seen_at, updated_at)
       VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, 'active', '["data_security_center"]'::jsonb, 90, NOW(), NOW())
       ON CONFLICT (asset_uuid) DO UPDATE SET
         data_sensitivity_max = CASE
           WHEN EXCLUDED.data_sensitivity_max > unified_assets.data_sensitivity_max THEN EXCLUDED.data_sensitivity_max
           ELSE unified_assets.data_sensitivity_max
         END,
         last_seen_at = NOW(),
         updated_at = NOW()`,
      [
        uuid,
        aType,
        da.name,
        JSON.stringify({ source_system: da.source_system, schema: da.schema_name, engine: da.engine || 'PostgreSQL', category: da.category }),
        da.source_system || '数据安全中台',
        da.owner || '平台数据治理',
        crit,
        String(da.env || 'prod').toLowerCase(),
        da.sensitivity_level || 'L1',
      ]
    );
    if (!da.asset_uuid) {
      await pool.query('UPDATE dsc_data_assets SET asset_uuid = $1 WHERE id = $2', [uuid, da.id]);
    }
  }

  // Link Data Lineage edges into asset_relations
  for (const edge of linRes.rows) {
    const sUuid = dscIdToUuid.get(edge.source_asset_id);
    const tUuid = dscIdToUuid.get(edge.target_asset_id);
    if (sUuid && tUuid) {
      await upsertRelation(sUuid, tUuid, edge.lineage_kind === 'hive_etl' ? 'stores' : 'calls', 'dsc_lineage');
    }
  }

  // 5. Unified Identities (users + soar_responders)
  for (const u of usersRes.rows) {
    const iUuid = deterministicUuid(`identity:user:${u.username}`);
    await pool.query(
      `INSERT INTO unified_identities
         (identity_uuid, identity_type, account_name, department, privilege_level, mfa_enabled, status, source_system, updated_at)
       VALUES ($1, 'human', $2, '安全运营中心', $3, $4, $5, 'AegisOps IAM', NOW())
       ON CONFLICT (identity_uuid) DO UPDATE SET
         privilege_level = EXCLUDED.privilege_level,
         mfa_enabled = EXCLUDED.mfa_enabled,
         status = EXCLUDED.status,
         updated_at = NOW()`,
      [iUuid, u.username, u.role === 'admin' ? 'privileged' : 'standard', Boolean(u.mfa_sms_enabled), u.status || 'active']
    );
  }
  for (const r of respRes.rows) {
    const roleLabel = Array.isArray(r.role_codes_json) && r.role_codes_json.length > 0 ? r.role_codes_json[0] : (r.role || 'responder');
    const iUuid = deterministicUuid(`identity:responder:${r.name}`);
    await pool.query(
      `INSERT INTO unified_identities
         (identity_uuid, identity_type, account_name, department, privilege_level, mfa_enabled, status, source_system, updated_at)
       VALUES ($1, 'human', $2, $3, $4, FALSE, 'active', 'SOAR Responder Directory', NOW())
       ON CONFLICT (identity_uuid) DO UPDATE SET department = EXCLUDED.department, updated_at = NOW()`,
      [iUuid, r.name, r.business_unit || '应急响应', roleLabel]
    );
  }

  // 6. Backfill asset_uuid onto attack_surface_findings & security_events by IP/name match
  const findings = await pool.query("SELECT id, asset_name, asset_ip FROM attack_surface_findings WHERE COALESCE(asset_uuid, '') = ''").catch(() => ({ rows: [] }));
  for (const f of findings.rows) {
    const matchedUuid = (f.asset_ip && assetByIp.get(String(f.asset_ip))) || (f.asset_name && assetByName.get(String(f.asset_name).toLowerCase())) || '';
    if (matchedUuid) {
      await pool.query('UPDATE attack_surface_findings SET asset_uuid = $1 WHERE id = $2', [matchedUuid, f.id]);
    }
  }

  return getUnifiedAssetSummary(pool);
}

export async function getUnifiedAssetSummary(pool) {
  const { rows } = await pool.query('SELECT asset_type, criticality, business_system, owner_name, env, lifecycle_status, internet_exposed, data_sensitivity_max FROM unified_assets');
  const active = rows.filter((r) => r.lifecycle_status !== 'decommissioned');
  const complete = active.filter((r) => Boolean(r.business_system && r.owner_name && r.criticality && r.env));
  const byType = {};
  for (const r of active) byType[r.asset_type] = (byType[r.asset_type] || 0) + 1;
  return {
    totalActive: active.length,
    totalAll: rows.length,
    staleOrOffline: active.filter((r) => r.lifecycle_status === 'stale' || r.lifecycle_status === 'offline').length,
    unownedCount: active.filter((r) => !r.owner_name || !r.business_system).length,
    internetExposedCount: active.filter((r) => r.internet_exposed).length,
    completenessRate: active.length ? Math.round((complete.length / active.length) * 100) : 0,
    byType,
  };
}

export async function listUnifiedAssets(pool, { asset_type = 'all', criticality = 'all', lifecycle = 'all', q = '', incomplete_only = false } = {}) {
  const { rows } = await pool.query(
    `SELECT a.*,
            (SELECT COUNT(*)::int FROM unified_risks r WHERE r.asset_uuid = a.asset_uuid AND r.status NOT IN ('closed','accepted_exception')) AS open_risk_count,
            (SELECT COUNT(*)::int FROM unified_alerts al WHERE al.asset_uuid = a.asset_uuid AND al.triage_status IN ('new','escalated')) AS open_alert_count
     FROM unified_assets a
     ORDER BY CASE a.criticality WHEN 'P0' THEN 1 WHEN 'P1' THEN 2 WHEN 'P2' THEN 3 ELSE 4 END, a.updated_at DESC`
  );
  const qLow = String(q || '').trim().toLowerCase();
  const items = rows.filter((r) => {
    if (asset_type && asset_type !== 'all' && r.asset_type !== asset_type) return false;
    if (criticality && criticality !== 'all' && r.criticality !== criticality) return false;
    if (lifecycle && lifecycle !== 'all' && r.lifecycle_status !== lifecycle) return false;
    if (incomplete_only && r.business_system && r.owner_name) return false;
    if (qLow) {
      const hay = `${r.display_name} ${r.primary_ip} ${r.business_system} ${r.owner_name} ${r.asset_uuid}`.toLowerCase();
      if (!hay.includes(qLow)) return false;
    }
    return true;
  });
  return { items, summary: await getUnifiedAssetSummary(pool) };
}

export async function getUnifiedAssetGraph(pool, assetUuid) {
  const { rows: assetRows } = await pool.query('SELECT * FROM unified_assets WHERE asset_uuid = $1', [assetUuid]);
  if (!assetRows[0]) return null;
  const [relRes, riskRes, alertRes] = await Promise.all([
    pool.query('SELECT * FROM asset_relations WHERE source_uuid = $1 OR target_uuid = $1', [assetUuid]),
    pool.query('SELECT risk_id, risk_type, title, score, risk_level, priority, status, due_at FROM unified_risks WHERE asset_uuid = $1 ORDER BY score DESC LIMIT 30', [assetUuid]),
    pool.query('SELECT alert_id, title, severity, hit_count, triage_status, last_seen_at, incident_id FROM unified_alerts WHERE asset_uuid = $1 ORDER BY last_seen_at DESC LIMIT 30', [assetUuid]),
  ]);
  const neighborIds = [...new Set(relRes.rows.flatMap((r) => [r.source_uuid, r.target_uuid]).filter((id) => id !== assetUuid))];
  const neighborsRes = neighborIds.length
    ? await pool.query('SELECT asset_uuid, asset_type, display_name, primary_ip, criticality, business_system, data_sensitivity_max FROM unified_assets WHERE asset_uuid = ANY($1::text[])', [neighborIds])
    : { rows: [] };
  const byId = new Map(neighborsRes.rows.map((n) => [n.asset_uuid, n]));
  return {
    asset: assetRows[0],
    relations: relRes.rows.map((r) => ({
      ...r,
      direction: r.source_uuid === assetUuid ? 'downstream' : 'upstream',
      peer: byId.get(r.source_uuid === assetUuid ? r.target_uuid : r.source_uuid) || null,
    })),
    risks: riskRes.rows,
    alerts: alertRes.rows,
  };
}

export async function mergeUnifiedAssets(pool, primaryUuid, duplicateUuid) {
  if (!primaryUuid || !duplicateUuid || primaryUuid === duplicateUuid) {
    const err = new Error('主资产与重复资产 UUID 无效');
    err.status = 400;
    throw err;
  }
  const { rows } = await pool.query('SELECT * FROM unified_assets WHERE asset_uuid = ANY($1::text[])', [[primaryUuid, duplicateUuid]]);
  const primary = rows.find((r) => r.asset_uuid === primaryUuid);
  const dup = rows.find((r) => r.asset_uuid === duplicateUuid);
  if (!primary || !dup) {
    const err = new Error('未找到对应的统一资产记录');
    err.status = 404;
    throw err;
  }
  const mergedSources = [...new Set([...(primary.source_systems_json || []), ...(dup.source_systems_json || [])])];
  const mergedHosts = [...new Set([...(primary.hostnames_json || []), ...(dup.hostnames_json || [])])];
  const maxSens = (SENS_RANK[dup.data_sensitivity_max] || 1) > (SENS_RANK[primary.data_sensitivity_max] || 1)
    ? dup.data_sensitivity_max
    : primary.data_sensitivity_max;

  await pool.query(
    `UPDATE unified_assets
     SET hostnames_json = $1::jsonb,
         source_systems_json = $2::jsonb,
         business_system = COALESCE(NULLIF(business_system, ''), $3),
         owner_name = COALESCE(NULLIF(owner_name, ''), $4),
         internet_exposed = internet_exposed OR $5,
         data_sensitivity_max = $6,
         updated_at = NOW()
     WHERE asset_uuid = $7`,
    [JSON.stringify(mergedHosts), JSON.stringify(mergedSources), dup.business_system || '', dup.owner_name || '', Boolean(dup.internet_exposed), maxSens, primaryUuid]
  );
  await pool.query('UPDATE asset_relations SET source_uuid = $1 WHERE source_uuid = $2', [primaryUuid, duplicateUuid]);
  await pool.query('UPDATE asset_relations SET target_uuid = $1 WHERE target_uuid = $2', [primaryUuid, duplicateUuid]);
  await pool.query('UPDATE unified_risks SET asset_uuid = $1 WHERE asset_uuid = $2', [primaryUuid, duplicateUuid]);
  await pool.query('UPDATE unified_alerts SET asset_uuid = $1 WHERE asset_uuid = $2', [primaryUuid, duplicateUuid]);
  await pool.query('DELETE FROM unified_assets WHERE asset_uuid = $1', [duplicateUuid]);

  const { rows: updated } = await pool.query('SELECT * FROM unified_assets WHERE asset_uuid = $1', [primaryUuid]);
  return updated[0];
}

export async function listUnifiedIdentities(pool) {
  const { rows } = await pool.query('SELECT * FROM unified_identities ORDER BY privilege_level DESC, account_name ASC');
  return rows;
}

export async function updateUnifiedAssetMetadata(pool, assetUuid, payload = {}) {
  const { rows: curRows } = await pool.query('SELECT * FROM unified_assets WHERE asset_uuid = $1', [assetUuid]);
  if (!curRows[0]) return null;
  const cur = curRows[0];
  const allowedLifecycle = ['discovered', 'registered', 'active', 'changed', 'stale', 'offline', 'decommissioned'];
  const nextLifecycle = allowedLifecycle.includes(String(payload.lifecycle_status || ''))
    ? String(payload.lifecycle_status)
    : cur.lifecycle_status;
  const nextCrit = ['P0', 'P1', 'P2', 'P3'].includes(String(payload.criticality || '')) ? String(payload.criticality) : cur.criticality;
  const nextEnv = ['prod', 'staging', 'dev', 'test'].includes(String(payload.env || '')) ? String(payload.env) : cur.env;
  const nextOwner = payload.owner_name !== undefined ? String(payload.owner_name).trim() : cur.owner_name;
  const nextBiz = payload.business_system !== undefined ? String(payload.business_system).trim() : cur.business_system;
  const nextExposed = payload.internet_exposed !== undefined ? Boolean(payload.internet_exposed) : Boolean(cur.internet_exposed);
  const nextConf = Math.min(100, Math.max(40, (nextOwner && nextBiz ? 94 : 74) + (nextLifecycle === 'active' ? 4 : 0)));

  const { rows } = await pool.query(
    `UPDATE unified_assets
     SET lifecycle_status = $1, criticality = $2, env = $3, owner_name = $4, business_system = $5,
         internet_exposed = $6, confidence_score = $7, updated_at = NOW()
     WHERE asset_uuid = $8 RETURNING *`,
    [nextLifecycle, nextCrit, nextEnv, nextOwner, nextBiz, nextExposed, nextConf, assetUuid]
  );
  return { before: cur, after: rows[0] };
}

export async function addAssetRelation(pool, { source_uuid, target_uuid, relation_type = 'calls' }) {
  if (!source_uuid || !target_uuid || source_uuid === target_uuid) {
    const err = new Error('源资产与目标资产 UUID 无效或相同');
    err.status = 400;
    throw err;
  }
  const id = `rel_${crypto.createHash('md5').update(`${source_uuid}|${target_uuid}|${relation_type}`).digest('hex').slice(0, 16)}`;
  const { rows } = await pool.query(
    `INSERT INTO asset_relations (id, source_uuid, target_uuid, relation_type, source_of_truth, updated_at)
     VALUES ($1,$2,$3,$4,'manual_graph',NOW())
     ON CONFLICT (id) DO UPDATE SET updated_at = NOW() RETURNING *`,
    [id, source_uuid, target_uuid, String(relation_type || 'calls')]
  );
  return rows[0];
}

export async function getExposureManagementOverview(pool) {
  const [assetsRes, findingsRes, aclRes, baselinesRes, idRes, relRes] = await Promise.all([
    pool.query("SELECT * FROM unified_assets WHERE lifecycle_status != 'decommissioned'").catch(() => ({ rows: [] })),
    pool.query("SELECT * FROM attack_surface_findings WHERE status NOT IN ('resolved','false_positive') ORDER BY created_at DESC LIMIT 200").catch(() => ({ rows: [] })),
    pool.query("SELECT * FROM acl_audit_alerts WHERE status != 'resolved'").catch(() => ({ rows: [] })),
    pool.query("SELECT * FROM dsc_baselines WHERE status IN ('fail','warn')").catch(() => ({ rows: [] })),
    pool.query('SELECT * FROM unified_identities').catch(() => ({ rows: [] })),
    pool.query('SELECT COUNT(*)::int AS cnt FROM asset_relations').catch(() => ({ rows: [{ cnt: 0 }] })),
  ]);

  const easmAssets = assetsRes.rows.filter((a) => a.internet_exposed || a.asset_type === 'app_api');
  const easmPorts = findingsRes.rows.filter((f) => f.category === 'port_acl' || f.finding_type === 'high_risk_port');
  const vulnFindings = findingsRes.rows.filter((f) => f.category === 'vuln' || f.finding_type === 'vulnerability' || f.finding_type === 'code_audit');
  const weakPassFindings = findingsRes.rows.filter((f) => f.category === 'weak_pass' || f.finding_type === 'weak_password');
  const noMfaPrivileged = idRes.rows.filter((i) => !i.mfa_enabled && (i.privilege_level === 'privileged' || i.privilege_level === 'admin'));

  return {
    easm: {
      label: 'EASM · 外部攻击面',
      exposed_assets: easmAssets.length,
      high_risk_ports: easmPorts.length,
      items: easmAssets.slice(0, 15),
    },
    caasm: {
      label: 'CAASM · 企业资产与攻击面关联',
      total_assets: assetsRes.rows.length,
      relations_count: relRes.rows[0]?.cnt || 0,
      unowned_assets: assetsRes.rows.filter((a) => !a.owner_name || !a.business_system).length,
    },
    vuln_mgmt: {
      label: 'Vulnerability Management · 漏洞管理',
      open_vulns: vulnFindings.length,
      critical_high: vulnFindings.filter((v) => v.severity === 'critical' || v.severity === 'high').length,
    },
    config_assess: {
      label: 'Configuration Assessment · 配置风险评估',
      acl_alerts: aclRes.rows.length,
      baseline_issues: baselinesRes.rows.length,
      items: [
        ...aclRes.rows.slice(0, 8).map((a) => ({ id: a.id, kind: 'ACL策略配置', title: a.summary, risk: 'high', asset: a.asset_name || a.business_system })),
        ...baselinesRes.rows.slice(0, 8).map((b) => ({ id: b.id, kind: '数据安全基线', title: b.title, risk: b.risk_level, asset: b.affected_asset })),
      ],
    },
    identity_exposure: {
      label: 'Identity Exposure · 身份与权限暴露',
      total_identities: idRes.rows.length,
      privileged_no_mfa: noMfaPrivileged.length,
      weak_passwords: weakPassFindings.length,
      identities: idRes.rows,
      weak_password_items: weakPassFindings.slice(0, 12),
    },
  };
}
