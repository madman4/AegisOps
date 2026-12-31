import crypto from 'node:crypto';
import { assertSafeOutboundUrl, decryptSecret, encryptSecret, maskSecret } from './securityGuard.js';

function httpError(status, message) {
  const err = new Error(message);
  err.status = status;
  return err;
}

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const VALID_STATUSES = new Set(['open', 'dispatched', 'closed', 'ignored']);
const VALID_PLATFORMS = new Set(['siem', 'soc', 'ndr', 'firewall', 'waf', 'edr', 'cloud_sec', 'custom']);
const VALID_MODES = new Set(['webhook_push', 'api_pull']);

function normalizeSeverity(val, fallback = 'high') {
  const s = String(val || '').trim().toLowerCase();
  if (['critical', 'crit', 'p0', '严重', '超危', '致命', '5'].includes(s)) return 'critical';
  if (['high', 'p1', '高', '高危', '4'].includes(s)) return 'high';
  if (['medium', 'med', 'mid', 'p2', '中', '中危', '3'].includes(s)) return 'medium';
  if (['low', 'info', 'informational', 'p3', '低', '低危', '提示', '1', '2'].includes(s)) return 'low';
  return VALID_SEVERITIES.has(s) ? s : fallback;
}

function normalizePlatformType(val) {
  const s = String(val || '').trim().toLowerCase();
  if (VALID_PLATFORMS.has(s)) return s;
  if (s.includes('fw') || s.includes('firewall') || s.includes('防火墙')) return 'firewall';
  if (s.includes('waf') || s.includes('web应用防火墙')) return 'waf';
  if (s.includes('edr') || s.includes('终端') || s.includes('主机')) return 'edr';
  if (s.includes('ndr') || s.includes('流量') || s.includes('ids')) return 'ndr';
  if (s.includes('cloud') || s.includes('云')) return 'cloud_sec';
  if (s.includes('soc')) return 'soc';
  if (s.includes('siem')) return 'siem';
  return 'custom';
}

function normalizeIngestMode(val) {
  const s = String(val || '').trim().toLowerCase();
  return VALID_MODES.has(s) ? s : 'webhook_push';
}

function pickAlias(obj, aliases) {
  if (!obj || typeof obj !== 'object') return undefined;
  const lowerMap = {};
  for (const [k, v] of Object.entries(obj)) {
    lowerMap[k.toLowerCase()] = v;
  }
  for (const key of aliases) {
    if (obj[key] !== undefined && obj[key] !== null && obj[key] !== '') return obj[key];
    const lv = lowerMap[key.toLowerCase()];
    if (lv !== undefined && lv !== null && lv !== '') return lv;
  }
  return undefined;
}

function extractCve(val, fallbackText = '') {
  const raw = String(val || '');
  const m = raw.match(/CVE-\d{4}-\d{4,7}/i) || String(fallbackText || '').match(/CVE-\d{4}-\d{4,7}/i);
  return m ? m[0].toUpperCase() : raw.trim().toUpperCase();
}

function makeEventNo() {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  const rand = crypto.randomBytes(2).toString('hex').toUpperCase();
  return `EVT-${y}${m}${d}-${rand}`;
}

function makeIngestToken() {
  return `evtok_${crypto.randomBytes(12).toString('hex')}`;
}

function sanitizeSource(row) {
  const { auth_secret_enc, ...rest } = row;
  const hasSecret = Boolean(auth_secret_enc && String(auth_secret_enc).trim());
  return {
    ...rest,
    has_secret: hasSecret,
    auth_secret_masked: hasSecret ? maskSecret(auth_secret_enc) : '',
  };
}

function buildAuthHeaders(source) {
  const headers = { Accept: 'application/json' };
  const secret = source.auth_secret_enc ? decryptSecret(source.auth_secret_enc) : '';
  if (!secret) return headers;
  const headerName = (source.auth_header || '').trim();
  if (source.auth_type === 'bearer') {
    headers[headerName || 'Authorization'] = secret.toLowerCase().startsWith('bearer ')
      ? secret
      : `Bearer ${secret}`;
  } else if (source.auth_type === 'basic') {
    headers[headerName || 'Authorization'] = secret.toLowerCase().startsWith('basic ')
      ? secret
      : `Basic ${Buffer.from(secret).toString('base64')}`;
  } else if (source.auth_type === 'api_key') {
    headers[headerName || 'X-API-Key'] = secret;
  }
  return headers;
}

export async function seedDefaultSecurityEventData(pool) {
  const { rows: srcCount } = await pool.query('SELECT COUNT(*)::int AS c FROM security_event_sources');
  if ((srcCount[0]?.c || 0) > 0) return;

  const siemTok = makeIngestToken();
  const wafTok = makeIngestToken();

  await pool.query(
    `INSERT INTO security_event_sources
       (id, name, platform_type, ingest_mode, endpoint_url, auth_type, auth_header, ingest_token, enabled, event_count, last_received_at, last_status, last_message)
     VALUES
       ('src_siem_default', '企业 SIEM / SOC 事件推送接口', 'siem', 'webhook_push', '', 'api_key', 'X-Ingest-Token', $1, TRUE, 0, NULL, 'ready', '默认 Webhook 接收通道已就绪'),
       ('src_fw_waf_default', '边界防火墙 / WAF 告警推送接口', 'waf', 'webhook_push', '', 'api_key', 'X-Ingest-Token', $2, TRUE, 0, NULL, 'ready', '默认 Webhook 接收通道已就绪')
     ON CONFLICT (id) DO NOTHING`,
    [siemTok, wafTok]
  );

  if (process.env.DEMO_DATA !== 'true') return;
  const { rows: evCount } = await pool.query('SELECT COUNT(*)::int AS c FROM security_events');
  if ((evCount[0]?.c || 0) > 0) return;

  const defaults = [
    {
      id: 'sec_evt_seed_01',
      event_no: 'EVT-SEED-0001',
      source_id: 'src_fw_waf_default',
      source_platform: '边界防火墙 / WAF 告警推送接口',
      platform_type: 'waf',
      title: 'Apache Tomcat Partial PUT 远程代码执行攻击尝试',
      severity: 'critical',
      category: 'Web漏洞利用',
      status: 'open',
      src_ip: '198.51.100.42',
      dst_ip: '10.10.2.15',
      asset_name: 'api-gateway-prod-02',
      cve_id: 'CVE-2025-24813',
      summary: '边界 WAF 捕获畸形 PUT 请求携带序列化 Session Payload，命中 Tomcat 路径等价绕过特征。',
      offset: '18 minutes',
    },
    {
      id: 'sec_evt_seed_02',
      event_no: 'EVT-SEED-0002',
      source_id: 'src_siem_default',
      source_platform: '企业 SIEM / SOC 事件推送接口',
      platform_type: 'siem',
      title: 'OpenSSH 服务异常并发连接与 regreSSHion 探测',
      severity: 'high',
      category: '暴力破解/漏洞探测',
      status: 'open',
      src_ip: '203.0.113.88',
      dst_ip: '10.10.1.24',
      asset_name: 'bastion-edge-01',
      cve_id: 'CVE-2024-6387',
      summary: '外部源 IP 在 120 秒内发起大量 SSH 协议异常握手超时连接，疑似针对 OpenSSH 信号竞争漏洞探测。',
      offset: '42 minutes',
    },
    {
      id: 'sec_evt_seed_03',
      event_no: 'EVT-SEED-0003',
      source_id: 'src_siem_default',
      source_platform: '企业 SIEM / SOC 事件推送接口',
      platform_type: 'siem',
      title: '容器运行时疑似逃逸文件描述符异常访问',
      severity: 'high',
      category: '容器逃逸',
      status: 'open',
      src_ip: '10.20.4.11',
      dst_ip: '10.20.4.1',
      asset_name: 'k8s-worker-prod-07',
      cve_id: 'CVE-2024-21626',
      summary: '工作节点检测到异常 /proc/self/fd 目录挂载与宿主机敏感文件读取行为，关联 runc 工作目录泄露特征。',
      offset: '95 minutes',
    },
    {
      id: 'sec_evt_seed_04',
      event_no: 'EVT-SEED-0004',
      source_id: 'src_fw_waf_default',
      source_platform: '边界防火墙 / WAF 告警推送接口',
      platform_type: 'firewall',
      title: '核心数据库端口 5432 非授权网段横向扫描',
      severity: 'medium',
      category: '横向移动',
      status: 'open',
      src_ip: '10.30.8.91',
      dst_ip: '10.10.9.5',
      asset_name: 'pg-core-db-01',
      cve_id: '',
      summary: '办公网测试终端向生产数据库网段发起高频 SYN 探测，已被边界 ACL 暂时阻断。',
      offset: '3 hours',
    },
  ];

  for (const item of defaults) {
    await pool.query(
      `INSERT INTO security_events
         (id, event_no, source_id, source_platform, platform_type, title, severity, category, status, src_ip, dst_ip, asset_name, cve_id, summary, occurred_at, raw_payload)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14, NOW() - $15::interval, $16::jsonb)
       ON CONFLICT (id) DO NOTHING`,
      [
        item.id,
        item.event_no,
        item.source_id,
        item.source_platform,
        item.platform_type,
        item.title,
        item.severity,
        item.category,
        item.status,
        item.src_ip,
        item.dst_ip,
        item.asset_name,
        item.cve_id,
        item.summary,
        item.offset,
        JSON.stringify({ seeded: true, ...item }),
      ]
    );
  }
}

export async function listSecurityEvents(pool, { severity = '', status = '', platform_type = '', source_id = '', q = '' } = {}) {
  const where = [];
  const params = [];
  let idx = 1;

  if (severity && VALID_SEVERITIES.has(String(severity).toLowerCase())) {
    where.push(`severity = $${idx++}`);
    params.push(String(severity).toLowerCase());
  }
  if (status && VALID_STATUSES.has(String(status).toLowerCase())) {
    where.push(`status = $${idx++}`);
    params.push(String(status).toLowerCase());
  }
  if (platform_type && platform_type !== 'all') {
    where.push(`platform_type = $${idx++}`);
    params.push(normalizePlatformType(platform_type));
  }
  if (source_id && source_id !== 'all') {
    where.push(`source_id = $${idx++}`);
    params.push(String(source_id));
  }
  if (q && String(q).trim()) {
    const kw = `%${String(q).trim()}%`;
    where.push(
      `(event_no ILIKE $${idx} OR title ILIKE $${idx} OR asset_name ILIKE $${idx} OR src_ip ILIKE $${idx} OR dst_ip ILIKE $${idx} OR cve_id ILIKE $${idx} OR source_platform ILIKE $${idx} OR category ILIKE $${idx})`
    );
    params.push(kw);
    idx++;
  }

  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const [rowsRes, statsRes, srcStatsRes, platformRes, earliestRes] = await Promise.all([
    pool.query(
      `SELECT * FROM security_events ${whereSql} ORDER BY occurred_at DESC, created_at DESC LIMIT 200`,
      params
    ),
    pool.query(`
      SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE status = 'open')::int AS open,
        COUNT(*) FILTER (WHERE status = 'open' AND severity = 'critical')::int AS critical,
        COUNT(*) FILTER (WHERE status = 'open' AND severity = 'high')::int AS high,
        COUNT(*) FILTER (WHERE status = 'open' AND severity = 'medium')::int AS medium,
        COUNT(*) FILTER (WHERE status = 'open' AND severity = 'low')::int AS low,
        COUNT(*) FILTER (WHERE status = 'dispatched')::int AS dispatched,
        COUNT(*) FILTER (WHERE status = 'closed')::int AS closed,
        COUNT(*) FILTER (WHERE occurred_at >= CURRENT_DATE)::int AS today_count
      FROM security_events
    `),
    pool.query(`
      SELECT
        COUNT(*)::int AS source_count,
        COUNT(*) FILTER (WHERE enabled = TRUE)::int AS enabled_source_count
      FROM security_event_sources
    `),
    pool.query(`
      SELECT platform_type, COUNT(*)::int AS count
      FROM security_events
      GROUP BY platform_type
      ORDER BY count DESC
    `),
    pool.query(`
      SELECT id, event_no, title, severity, occurred_at
      FROM security_events
      WHERE status = 'open'
      ORDER BY occurred_at ASC
      LIMIT 1
    `),
  ]);

  const byPlatform = {};
  for (const r of platformRes.rows) {
    byPlatform[r.platform_type] = r.count;
  }

  return {
    items: rowsRes.rows,
    stats: {
      ...(statsRes.rows[0] || {
        total: 0,
        open: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        dispatched: 0,
        closed: 0,
        today_count: 0,
      }),
      source_count: srcStatsRes.rows[0]?.source_count || 0,
      enabled_source_count: srcStatsRes.rows[0]?.enabled_source_count || 0,
      by_platform: byPlatform,
      earliest_open: earliestRes.rows[0] || null,
    },
  };
}

function mapRawEvent(raw, sourceMeta = {}) {
  const fm = sourceMeta?.field_mapping_json && typeof sourceMeta.field_mapping_json === 'object' ? sourceMeta.field_mapping_json : {};
  const mappedAliases = (field, defaults) => (fm[field] ? [String(fm[field]), ...defaults] : defaults);
  const title = String(
    pickAlias(raw, mappedAliases('title', ['title', 'name', 'alert_name', 'rule_name', 'event_name', '告警名称', '事件名称', '标题', '规则名称'])) ||
      '外部安全平台告警事件'
  ).trim();
  const summary = String(
    pickAlias(raw, mappedAliases('summary', ['summary', 'description', 'detail', 'msg', 'message', '详情', '描述', '摘要', '告警详情'])) || ''
  ).trim();
  const severity = normalizeSeverity(
    pickAlias(raw, mappedAliases('severity', ['severity', 'level', 'priority', 'risk_level', '等级', '严重程度', '风险等级'])),
    'high'
  );
  const category = String(
    pickAlias(raw, mappedAliases('category', ['category', 'event_type', 'attack_type', 'type', '类型', '事件类型', '攻击类型'])) || '入侵检测'
  ).trim();
  const srcIp = String(
    pickAlias(raw, mappedAliases('src_ip', ['src_ip', 'source_ip', 'attacker_ip', 'remote_ip', '源IP', '攻击IP', '来源IP'])) || ''
  ).trim();
  const dstIp = String(
    pickAlias(raw, mappedAliases('dst_ip', ['dst_ip', 'dest_ip', 'target_ip', 'asset_ip', 'local_ip', '目的IP', '目标IP', '资产IP'])) || ''
  ).trim();
  const assetName = String(
    pickAlias(raw, mappedAliases('asset_name', ['asset_name', 'hostname', 'host', 'target', 'device', '资产', '主机', '目标资产'])) || ''
  ).trim();
  const cveId = extractCve(pickAlias(raw, mappedAliases('cve_id', ['cve_id', 'cve', 'CVE', 'vuln_id', '漏洞编号'])), `${title} ${summary}`);
  const platformName = String(
    pickAlias(raw, ['source_platform', 'platform', 'vendor', '来源平台', '平台']) || sourceMeta.name || '外部安全平台'
  ).trim();
  const platformType = normalizePlatformType(
    pickAlias(raw, ['platform_type', 'product_type', 'source_type']) || sourceMeta.platform_type || platformName
  );
  const rawTime = pickAlias(raw, ['occurred_at', 'timestamp', 'event_time', 'time', '发生时间', '告警时间']);
  let occurredAt = new Date();
  if (rawTime) {
    const parsed = new Date(rawTime);
    if (!Number.isNaN(parsed.getTime())) occurredAt = parsed;
  }

  return {
    title,
    summary,
    severity,
    category,
    src_ip: srcIp,
    dst_ip: dstIp,
    asset_name: assetName,
    cve_id: cveId,
    source_platform: platformName,
    platform_type: platformType,
    occurred_at: occurredAt.toISOString(),
    raw_payload: raw && typeof raw === 'object' ? raw : { value: raw },
  };
}

export async function ingestSecurityEvents(pool, payload, { sourceId = '', providedToken = '', isAdmin = false } = {}) {
  let sourceMeta = null;
  if (sourceId) {
    const { rows } = await pool.query('SELECT * FROM security_event_sources WHERE id = $1', [sourceId]);
    if (!rows[0]) throw httpError(404, `未找到事件接收源: ${sourceId}`);
    sourceMeta = rows[0];
    if (!sourceMeta.enabled) throw httpError(403, '该事件接收源已停用');
    if (providedToken) {
      if (String(providedToken).trim() !== String(sourceMeta.ingest_token).trim()) {
        throw httpError(401, '事件接入令牌 (ingest_token) 无效');
      }
    } else if (!isAdmin) {
      throw httpError(401, '缺少事件接入令牌 (X-Ingest-Token)');
    }
  }

  let rawList = [];
  if (Array.isArray(payload)) {
    rawList = payload;
  } else if (payload && Array.isArray(payload.events)) {
    rawList = payload.events;
  } else if (payload && Array.isArray(payload.items)) {
    rawList = payload.items;
  } else if (payload && typeof payload === 'object' && Object.keys(payload).length > 0) {
    rawList = [payload];
  }

  if (rawList.length === 0) {
    throw httpError(400, '请提供有效的安全事件 JSON 对象或 events 数组');
  }

  const inserted = [];
  for (const raw of rawList.slice(0, 200)) {
    const ev = mapRawEvent(raw, sourceMeta || {});
    const id = `sec_evt_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
    const eventNo = makeEventNo();
    const { rows } = await pool.query(
      `INSERT INTO security_events
         (id, event_no, source_id, source_platform, platform_type, title, severity, category, status, src_ip, dst_ip, asset_name, cve_id, summary, occurred_at, raw_payload)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'open',$9,$10,$11,$12,$13,$14::timestamptz,$15::jsonb)
       RETURNING *`,
      [
        id,
        eventNo,
        sourceMeta?.id || '',
        ev.source_platform,
        ev.platform_type,
        ev.title,
        ev.severity,
        ev.category,
        ev.src_ip,
        ev.dst_ip,
        ev.asset_name,
        ev.cve_id,
        ev.summary,
        ev.occurred_at,
        JSON.stringify(ev.raw_payload || {}),
      ]
    );
    inserted.push(rows[0]);
  }

  if (sourceMeta) {
    await pool.query(
      `UPDATE security_event_sources
       SET event_count = event_count + $1, last_received_at = NOW(), last_status = 'ok', last_message = $2
       WHERE id = $3`,
      [inserted.length, `最近成功接收 ${inserted.length} 条事件`, sourceMeta.id]
    );
  }

  return { ok: true, ingested: inserted.length, items: inserted };
}

export async function updateSecurityEvent(pool, id, payload = {}) {
  const fields = [];
  const params = [];
  let idx = 1;

  if (payload.status !== undefined) {
    const s = String(payload.status).trim().toLowerCase();
    if (!VALID_STATUSES.has(s)) throw httpError(400, `无效事件状态: ${s}`);
    fields.push(`status = $${idx++}`);
    params.push(s);
  }
  if (payload.soar_incident_id !== undefined) {
    fields.push(`soar_incident_id = $${idx++}`);
    params.push(String(payload.soar_incident_id || ''));
  }
  if (payload.soar_incident_no !== undefined) {
    fields.push(`soar_incident_no = $${idx++}`);
    params.push(String(payload.soar_incident_no || ''));
  }
  if (fields.length === 0) throw httpError(400, '无可更新字段');

  params.push(id);
  const { rows } = await pool.query(
    `UPDATE security_events SET ${fields.join(', ')} WHERE id = $${idx} RETURNING *`,
    params
  );
  return rows[0] || null;
}

export async function deleteSecurityEvent(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM security_events WHERE id = $1', [id]);
  return rowCount > 0;
}

export async function listEventSources(pool) {
  const { rows } = await pool.query('SELECT * FROM security_event_sources ORDER BY created_at DESC');
  return rows.map(sanitizeSource);
}

export async function createEventSource(pool, payload = {}) {
  const name = String(payload.name || '').trim();
  if (!name) throw httpError(400, '对接平台名称不能为空');
  const id = `src_${crypto.randomBytes(5).toString('hex')}`;
  const platformType = normalizePlatformType(payload.platform_type || 'siem');
  const ingestMode = normalizeIngestMode(payload.ingest_mode || 'webhook_push');
  const endpointUrl = String(payload.endpoint_url || '').trim();
  if (endpointUrl) await assertSafeOutboundUrl(endpointUrl, { allowPrivate: true, label: '平台 API 地址' });
  const authType = String(payload.auth_type || 'api_key').trim().toLowerCase();
  const authHeader = String(payload.auth_header || 'X-API-Key').trim();
  const authSecretEnc = payload.auth_secret ? encryptSecret(String(payload.auth_secret)) : '';
  const ingestToken = String(payload.ingest_token || '').trim() || makeIngestToken();
  const enabled = payload.enabled !== false;
  const fieldMapping = payload.field_mapping_json && typeof payload.field_mapping_json === 'object' ? payload.field_mapping_json : {};

  const { rows } = await pool.query(
    `INSERT INTO security_event_sources
       (id, name, platform_type, ingest_mode, endpoint_url, auth_type, auth_header, auth_secret_enc, ingest_token, field_mapping_json, enabled, last_status, last_message)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,'ready',$12)
     RETURNING *`,
    [
      id,
      name,
      platformType,
      ingestMode,
      endpointUrl,
      authType,
      authHeader,
      authSecretEnc,
      ingestToken,
      JSON.stringify(fieldMapping),
      enabled,
      ingestMode === 'webhook_push' ? 'Webhook 接收通道已创建' : 'API 拉取源已创建，待连通测试',
    ]
  );
  return sanitizeSource(rows[0]);
}

export async function updateEventSource(pool, id, payload = {}) {
  const { rows: existing } = await pool.query('SELECT * FROM security_event_sources WHERE id = $1', [id]);
  if (!existing[0]) return null;
  const cur = existing[0];

  const name = payload.name !== undefined ? String(payload.name).trim() : cur.name;
  if (!name) throw httpError(400, '对接平台名称不能为空');
  const platformType = payload.platform_type !== undefined ? normalizePlatformType(payload.platform_type) : cur.platform_type;
  const ingestMode = payload.ingest_mode !== undefined ? normalizeIngestMode(payload.ingest_mode) : cur.ingest_mode;
  const endpointUrl = payload.endpoint_url !== undefined ? String(payload.endpoint_url).trim() : cur.endpoint_url;
  if (endpointUrl) await assertSafeOutboundUrl(endpointUrl, { allowPrivate: true, label: '平台 API 地址' });
  const authType = payload.auth_type !== undefined ? String(payload.auth_type).trim().toLowerCase() : cur.auth_type;
  const authHeader = payload.auth_header !== undefined ? String(payload.auth_header).trim() : cur.auth_header;
  const authSecretEnc =
    payload.auth_secret !== undefined && String(payload.auth_secret).trim()
      ? encryptSecret(String(payload.auth_secret))
      : cur.auth_secret_enc;
  const ingestToken = payload.regenerate_token
    ? makeIngestToken()
    : payload.ingest_token !== undefined && String(payload.ingest_token).trim()
    ? String(payload.ingest_token).trim()
    : cur.ingest_token;
  const enabled = payload.enabled !== undefined ? Boolean(payload.enabled) : cur.enabled;
  const fieldMapping =
    payload.field_mapping_json && typeof payload.field_mapping_json === 'object'
      ? payload.field_mapping_json
      : cur.field_mapping_json || {};

  const { rows } = await pool.query(
    `UPDATE security_event_sources
     SET name=$1, platform_type=$2, ingest_mode=$3, endpoint_url=$4, auth_type=$5, auth_header=$6,
         auth_secret_enc=$7, ingest_token=$8, field_mapping_json=$9::jsonb, enabled=$10
     WHERE id=$11
     RETURNING *`,
    [name, platformType, ingestMode, endpointUrl, authType, authHeader, authSecretEnc, ingestToken, JSON.stringify(fieldMapping), enabled, id]
  );
  return sanitizeSource(rows[0]);
}

export async function deleteEventSource(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM security_event_sources WHERE id = $1', [id]);
  return rowCount > 0;
}

export async function testEventSource(pool, id) {
  const { rows } = await pool.query('SELECT * FROM security_event_sources WHERE id = $1', [id]);
  if (!rows[0]) throw httpError(404, '未找到指定事件接收源');
  const source = rows[0];

  if (source.ingest_mode === 'api_pull' && source.endpoint_url) {
    await assertSafeOutboundUrl(source.endpoint_url, { allowPrivate: true, label: '平台 API 地址' });
    const t0 = Date.now();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    try {
      const resp = await fetch(source.endpoint_url, {
        method: 'GET',
        headers: buildAuthHeaders(source),
        signal: ctrl.signal,
      });
      const latency = Date.now() - t0;
      const ok = resp.ok;
      const msg = ok ? `API 连通成功 (HTTP ${resp.status}, ${latency}ms)` : `API 返回异常 HTTP ${resp.status}`;
      await pool.query(
        `UPDATE security_event_sources SET last_status=$1, last_message=$2 WHERE id=$3`,
        [ok ? 'ok' : 'error', msg, id]
      );
      return { ok, mode: 'api_pull', http_status: resp.status, latency_ms: latency, message: msg };
    } catch (err) {
      const msg = `连接失败: ${err?.message || '超时或不可达'}`;
      await pool.query(
        `UPDATE security_event_sources SET last_status='error', last_message=$1 WHERE id=$2`,
        [msg, id]
      );
      return { ok: false, mode: 'api_pull', message: msg };
    } finally {
      clearTimeout(timer);
    }
  }

  const msg = '接收通道就绪，可直接推送事件';
  await pool.query(
    `UPDATE security_event_sources SET last_status='ok', last_message=$1 WHERE id=$2`,
    [msg, id]
  );
  return {
    ok: true,
    mode: 'webhook_push',
    ingest_path: `/api/security-events/ingest/${id}`,
    message: msg,
  };
}
