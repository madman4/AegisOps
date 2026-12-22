import crypto from 'node:crypto';

// =========================================================================
// 6-Family Data Masking Algorithm Engine
// 1) hash (MD5 / SHA-1 / SHA-256 / HMAC + salt)
// 2) mask (keep_head_tail / keep_range / mask_head_tail / mask_range / mask_before_char / mask_after_char)
// 3) replace (phone_random / idcard_random / bankcard_random / format_preserve)
// 4) transform (num_round / date_round / char_shift)
// 5) encrypt (aes_256_gcm / aes_128_cbc)
// 6) shuffle (shuffle_column / random_pick)
// =========================================================================

export const MASKING_ALGO_CATALOG = [
  // 1. 哈希脱敏
  { family: 'hash', id: 'hash_md5', label: '哈希 · MD5（加盐）', reversible: false, defaultParams: { salt: '测试' } },
  { family: 'hash', id: 'hash_sha1', label: '哈希 · SHA-1（加盐）', reversible: false, defaultParams: { salt: '测试' } },
  { family: 'hash', id: 'hash_sha256', label: '哈希 · SHA-256（加盐）', reversible: false, defaultParams: { salt: '测试' } },
  { family: 'hash', id: 'hash_hmac', label: '哈希 · HMAC-SHA256', reversible: false, defaultParams: { salt: '测试' } },
  // 2. 遮盖脱敏
  { family: 'mask', id: 'mask_keep_head_tail', label: '遮盖 · 保留前n后m', reversible: false, defaultParams: { char: '*', n: 3, m: 4 } },
  { family: 'mask', id: 'mask_keep_range', label: '遮盖 · 保留自x至y', reversible: false, defaultParams: { char: '*', x: 3, y: 4 } },
  { family: 'mask', id: 'mask_hide_head_tail', label: '遮盖 · 遮盖前n后m', reversible: false, defaultParams: { char: '*', n: 2, m: 2 } },
  { family: 'mask', id: 'mask_hide_range', label: '遮盖 · 遮盖自x至y', reversible: false, defaultParams: { char: '*', x: 2, y: 5 } },
  { family: 'mask', id: 'mask_before_char', label: '遮盖 · 特殊字符前遮盖', reversible: false, defaultParams: { char: '*', special: '@' } },
  { family: 'mask', id: 'mask_after_char', label: '遮盖 · 特殊字符后遮盖', reversible: false, defaultParams: { char: '*', special: '@' } },
  // 3. 替换脱敏
  { family: 'replace', id: 'replace_phone', label: '替换 · 手机号随机替换', reversible: false, defaultParams: {} },
  { family: 'replace', id: 'replace_idcard', label: '替换 · 身份证随机替换', reversible: false, defaultParams: {} },
  { family: 'replace', id: 'replace_bankcard', label: '替换 · 银行卡随机替换', reversible: false, defaultParams: {} },
  { family: 'replace', id: 'replace_format_preserve', label: '替换 · 通用保格随机替换', reversible: false, defaultParams: {} },
  // 4. 变换脱敏
  { family: 'transform', id: 'transform_num_round', label: '变换 · 数字取整（保留前N位）', reversible: false, defaultParams: { n: 4 } },
  { family: 'transform', id: 'transform_date_round', label: '变换 · 日期取整（年/月/日/时/分）', reversible: false, defaultParams: { unit: 'hour' } },
  { family: 'transform', id: 'transform_char_shift', label: '变换 · 字符循环位移', reversible: true, defaultParams: { direction: 'left', bits: 3 } },
  // 5. 加密脱敏
  { family: 'encrypt', id: 'encrypt_aes', label: '加密 · AES 对称加密', reversible: true, defaultParams: { key: '123131' } },
  { family: 'encrypt', id: 'encrypt_aes_gcm', label: '加密 · AES-256-GCM 认证加密', reversible: true, defaultParams: { key: 'aegisops-cmk' } },
  // 6. 洗牌脱敏
  { family: 'shuffle', id: 'shuffle_column', label: '洗牌 · 列级打散重排', reversible: false, defaultParams: { mode: 'permute' } },
  { family: 'shuffle', id: 'shuffle_random_pick', label: '洗牌 · 列内随机选择', reversible: false, defaultParams: { mode: 'pick' } },
];

function repeatChar(ch, len) {
  const c = String(ch || '*').slice(0, 1) || '*';
  return c.repeat(Math.max(0, len));
}

function randomDigits(len) {
  let out = '';
  for (let i = 0; i < len; i += 1) out += String(crypto.randomInt(0, 10));
  return out;
}

export function applySingleMaskAlgorithm(value, algoId, params = {}) {
  if (value === null || value === undefined || value === '') return value;
  const str = String(value);
  const p = params || {};
  const maskChar = p.char === '#' ? '#' : '*';

  switch (algoId) {
    // 1. 哈希脱敏
    case 'hash_md5':
      return crypto.createHash('md5').update(`${str}${p.salt || ''}`).digest('hex');
    case 'hash_sha1':
      return crypto.createHash('sha1').update(`${str}${p.salt || ''}`).digest('hex');
    case 'hash_sha256':
      return crypto.createHash('sha256').update(`${str}${p.salt || ''}`).digest('hex');
    case 'hash_hmac':
      return crypto.createHmac('sha256', String(p.salt || 'aegisops-hmac')).update(str).digest('hex');

    // 2. 遮盖脱敏
    case 'mask_keep_head_tail': {
      const n = Math.max(0, Number(p.n ?? 1));
      const m = Math.max(0, Number(p.m ?? 1));
      if (str.length <= n + m) return repeatChar(maskChar, str.length);
      return str.slice(0, n) + repeatChar(maskChar, str.length - n - m) + (m > 0 ? str.slice(str.length - m) : '');
    }
    case 'mask_keep_range': {
      const x = Math.max(1, Number(p.x ?? 3));
      const y = Math.max(x, Number(p.y ?? 4));
      return [...str]
        .map((ch, idx) => (idx + 1 >= x && idx + 1 <= y ? ch : maskChar))
        .join('');
    }
    case 'mask_hide_head_tail': {
      const n = Math.max(0, Number(p.n ?? 2));
      const m = Math.max(0, Number(p.m ?? 2));
      if (str.length <= n + m) return repeatChar(maskChar, str.length);
      return repeatChar(maskChar, n) + str.slice(n, str.length - m) + repeatChar(maskChar, m);
    }
    case 'mask_hide_range': {
      const x = Math.max(1, Number(p.x ?? 2));
      const y = Math.max(x, Number(p.y ?? 5));
      return [...str]
        .map((ch, idx) => (idx + 1 >= x && idx + 1 <= y ? maskChar : ch))
        .join('');
    }
    case 'mask_before_char': {
      const sp = String(p.special || '@').slice(0, 1);
      const pos = str.indexOf(sp);
      if (pos <= 0) return str;
      return repeatChar(maskChar, pos) + str.slice(pos);
    }
    case 'mask_after_char': {
      const sp = String(p.special || '@').slice(0, 1);
      const pos = str.indexOf(sp);
      if (pos < 0 || pos >= str.length - 1) return str;
      return str.slice(0, pos + 1) + repeatChar(maskChar, str.length - pos - 1);
    }

    // 3. 替换脱敏
    case 'replace_phone': {
      const prefixes = ['132', '135', '138', '151', '158', '183', '186', '188'];
      const pref = prefixes[crypto.randomInt(0, prefixes.length)];
      return `${pref}${randomDigits(4)}****`;
    }
    case 'replace_idcard': {
      const areas = ['110101', '310104', '330106', '440305', '510107'];
      const area = areas[crypto.randomInt(0, areas.length)];
      const year = 1975 + crypto.randomInt(0, 28);
      const month = String(1 + crypto.randomInt(0, 12)).padStart(2, '0');
      const day = String(1 + crypto.randomInt(0, 28)).padStart(2, '0');
      return `${area}${year}${month}${day}${randomDigits(3)}${crypto.randomInt(0, 10)}`;
    }
    case 'replace_bankcard': {
      const bins = ['622202', '622848', '621700', '622588'];
      return `${bins[crypto.randomInt(0, bins.length)]}${randomDigits(Math.max(6, str.length - 6))}`;
    }
    case 'replace_format_preserve': {
      const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
      const lower = 'abcdefghijklmnopqrstuvwxyz';
      return [...str]
        .map((ch) => {
          if (ch >= 'A' && ch <= 'Z') return upper[crypto.randomInt(0, upper.length)];
          if (ch >= 'a' && ch <= 'z') return lower[crypto.randomInt(0, lower.length)];
          if (ch >= '0' && ch <= '9') return String(crypto.randomInt(0, 10));
          return ch;
        })
        .join('');
    }

    // 4. 变换脱敏
    case 'transform_num_round': {
      const num = Number(str);
      if (!Number.isFinite(num)) return str;
      const n = Math.min(19, Math.max(1, Number(p.n ?? 4)));
      const factor = Math.pow(10, Math.max(0, n - 1));
      return String(Math.floor(num / factor) * factor);
    }
    case 'transform_date_round': {
      const unit = String(p.unit || 'hour');
      const m = str.match(/^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?/);
      if (!m) return str;
      const [, Y, Mo, D, H = '00', Mi = '00'] = m;
      if (unit === 'year') return `${Y}-01-01 00:00:00`;
      if (unit === 'month') return `${Y}-${Mo}-01 00:00:00`;
      if (unit === 'day') return `${Y}-${Mo}-${D} 00:00:00`;
      if (unit === 'minute') return `${Y}-${Mo}-${D} ${H}:${Mi}:00`;
      return `${Y}-${Mo}-${D} ${H}:00:00`;
    }
    case 'transform_char_shift': {
      const chars = [...str];
      if (chars.length <= 1) return str;
      const shift = Math.max(0, Number(p.bits ?? 3)) % chars.length;
      if (shift === 0) return str;
      if (p.direction === 'right') {
        return chars.slice(-shift).concat(chars.slice(0, -shift)).join('');
      }
      return chars.slice(shift).concat(chars.slice(0, shift)).join('');
    }

    // 5. 加密脱敏
    case 'encrypt_aes': {
      const key = crypto.createHash('sha256').update(String(p.key || '123131')).digest().subarray(0, 16);
      const iv = Buffer.alloc(16, 0);
      const cipher = crypto.createCipheriv('aes-128-cbc', key, iv);
      return Buffer.concat([cipher.update(str, 'utf8'), cipher.final()]).toString('base64');
    }
    case 'encrypt_aes_gcm': {
      const key = crypto.createHash('sha256').update(String(p.key || 'aegisops-cmk')).digest();
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const enc = Buffer.concat([cipher.update(str, 'utf8'), cipher.final()]);
      const tag = cipher.getAuthTag();
      return Buffer.concat([iv, tag, enc]).toString('base64');
    }

    default:
      // Fallback: keep_head_tail
      return applySingleMaskAlgorithm(str, 'mask_keep_head_tail', { char: '*', n: 1, m: 1 });
  }
}

export function applyColumnMaskAlgorithm(values, algoId, params = {}) {
  if (algoId === 'shuffle_column') {
    const arr = [...values];
    for (let i = arr.length - 1; i > 0; i -= 1) {
      const j = crypto.randomInt(0, i + 1);
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
  }
  if (algoId === 'shuffle_random_pick') {
    const nonEmpty = values.filter((v) => v !== null && v !== undefined && v !== '');
    if (nonEmpty.length === 0) return values;
    return values.map(() => nonEmpty[crypto.randomInt(0, nonEmpty.length)]);
  }
  return values.map((v) => applySingleMaskAlgorithm(v, algoId, params));
}

// =========================================================================
// Default Masking Templates Seed & CRUD
// =========================================================================
export async function ensureMaskingTemplatesSeed(pool) {
  const { rows } = await pool.query('SELECT COUNT(*)::int AS c FROM dsc_masking_templates');
  if (rows[0].c > 0) return;

  const defaults = [
    {
      id: 'tpl_pii_field',
      name: '个人敏感信息标准脱敏模板（按字段名）',
      match_mode: 'field_name',
      description: '适用于共享给研发/测试/BI 团队的数据表与 API，按字段名称自动匹配遮盖、替换与哈希算法',
      rules: [
        { rule_id: 1001, field_name: 'phone', sensitive_type: '手机号', algo_id: 'mask_keep_head_tail', params: { char: '*', n: 3, m: 4 } },
        { rule_id: 1002, field_name: 'name', sensitive_type: '姓名', algo_id: 'mask_keep_head_tail', params: { char: '*', n: 1, m: 0 } },
        { rule_id: 1003, field_name: 'id_card', sensitive_type: '身份证号', algo_id: 'replace_idcard', params: {} },
        { rule_id: 1004, field_name: 'email', sensitive_type: '电子邮箱', algo_id: 'mask_before_char', params: { char: '*', special: '@' } },
        { rule_id: 1005, field_name: 'password', sensitive_type: '密码/密钥', algo_id: 'hash_sha256', params: { salt: '测试' } },
        { rule_id: 1006, field_name: 'city', sensitive_type: '城市位置', algo_id: 'shuffle_column', params: {} },
      ],
    },
    {
      id: 'tpl_sensitive_type',
      name: '通用敏感类型动态脱敏模板（按规则 ID）',
      match_mode: 'sensitive_type',
      description: '供 ExecDatamask 接口按 ruleList 规则 ID 精准匹配脱敏算法（支持 1001~1006 内置特征）',
      rules: [
        { rule_id: 1001, field_name: 'phone', sensitive_type: '手机号', algo_id: 'replace_phone', params: {} },
        { rule_id: 1002, field_name: 'name', sensitive_type: '姓名', algo_id: 'mask_keep_head_tail', params: { char: '*', n: 1, m: 1 } },
        { rule_id: 1003, field_name: 'id_card', sensitive_type: '身份证号', algo_id: 'mask_keep_head_tail', params: { char: '*', n: 6, m: 4 } },
        { rule_id: 1004, field_name: 'bank_card', sensitive_type: '银行卡号', algo_id: 'replace_bankcard', params: {} },
        { rule_id: 1005, field_name: 'amount', sensitive_type: '交易金额', algo_id: 'transform_num_round', params: { n: 4 } },
        { rule_id: 1006, field_name: 'secret_key', sensitive_type: '密钥凭据', algo_id: 'encrypt_aes', params: { key: '123131' } },
      ],
    },
  ];

  for (const t of defaults) {
    await pool.query(
      `INSERT INTO dsc_masking_templates (id, name, match_mode, description, rules_json)
       VALUES ($1,$2,$3,$4,$5::jsonb) ON CONFLICT (id) DO NOTHING`,
      [t.id, t.name, t.match_mode, t.description, JSON.stringify(t.rules)]
    );
  }
}

export async function listMaskingTemplates(pool) {
  await ensureMaskingTemplatesSeed(pool);
  const { rows } = await pool.query('SELECT * FROM dsc_masking_templates ORDER BY created_at ASC');
  return rows;
}

export async function createMaskingTemplate(pool, payload = {}) {
  const id = `tpl_${Date.now().toString(36)}_${crypto.randomBytes(2).toString('hex')}`;
  const matchMode = payload.match_mode === 'sensitive_type' ? 'sensitive_type' : 'field_name';
  const rules = Array.isArray(payload.rules_json) ? payload.rules_json : [];
  const { rows } = await pool.query(
    `INSERT INTO dsc_masking_templates (id, name, match_mode, description, rules_json)
     VALUES ($1,$2,$3,$4,$5::jsonb) RETURNING *`,
    [id, String(payload.name || '自定义脱敏模板').trim(), matchMode, String(payload.description || '').trim(), JSON.stringify(rules)]
  );
  return rows[0];
}

export async function deleteMaskingTemplate(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM dsc_masking_templates WHERE id = $1', [id]);
  return rowCount > 0;
}

// =========================================================================
// Static Masking 5-Step Jobs + Runs + CSV Download
// =========================================================================
export async function createEnhancedStaticMaskingJob(pool, payload = {}) {
  const id = `smj_${Date.now().toString(36)}_${crypto.randomBytes(2).toString('hex')}`;
  const cols = Array.isArray(payload.rules_json || payload.columns_rules_json)
    ? payload.rules_json || payload.columns_rules_json
    : [];
  const sourceAsset = String(payload.source_asset || payload.source_table || 'users').trim();
  const targetDest = String(payload.target_destination || payload.target_table || 'users_masked').trim();
  const { rows } = await pool.query(
    `INSERT INTO dsc_static_masking_jobs
       (id, name, source_asset, target_destination, rules_json, status,
        enabled, source_storage_type, source_product, source_db, source_partition, sample_sql,
        file_delimiter, has_header, template_id, target_storage_type, target_product, target_db,
        trigger_mode, schedule_time, incremental_enabled, incremental_column, shard_columns,
        table_conflict_policy, row_conflict_policy)
     VALUES ($1,$2,$3,$4,$5::jsonb,'ready',TRUE,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)
     RETURNING *`,
    [
      id,
      String(payload.name || '静态脱敏任务').trim(),
      sourceAsset,
      targetDest,
      JSON.stringify(cols),
      String(payload.source_storage_type || 'database'),
      String(payload.source_product || 'PostgreSQL'),
      String(payload.source_db || 'vulnhub'),
      String(payload.source_partition || ''),
      String(payload.sample_sql || ''),
      String(payload.file_delimiter || ','),
      payload.has_header !== false,
      String(payload.template_id || ''),
      String(payload.target_storage_type || 'database'),
      String(payload.target_product || 'PostgreSQL'),
      String(payload.target_db || 'vulnhub_masked'),
      String(payload.trigger_mode || 'manual_only'),
      String(payload.schedule_time || '02:00'),
      Boolean(payload.incremental_enabled),
      String(payload.incremental_column || ''),
      String(payload.shard_columns || 'id'),
      String(payload.table_conflict_policy || 'append'),
      String(payload.row_conflict_policy || 'keep_target'),
    ]
  );
  return rows[0];
}

export async function toggleStaticMaskingJob(pool, id, enabled) {
  const { rows } = await pool.query(
    'UPDATE dsc_static_masking_jobs SET enabled = $1 WHERE id = $2 RETURNING *',
    [Boolean(enabled), id]
  );
  return rows[0] || null;
}

export async function runEnhancedStaticMaskingJob(pool, id, triggerType = 'manual') {
  const started = Date.now();
  const { rows } = await pool.query('SELECT * FROM dsc_static_masking_jobs WHERE id = $1', [id]);
  if (!rows[0]) return null;
  const job = rows[0];
  if (job.enabled === false) {
    const err = new Error('找不到脱敏任务，或该任务开关已关闭，请先开启后再启动');
    err.status = 400;
    throw err;
  }

  const colRules = Array.isArray(job.rules_json) ? job.rules_json : [];
  // Build sample source rows (try live PG table if safe identifier, fallback to realistic sample rows)
  let sourceRows = [];
  const tblClean = String(job.source_asset || '').replace(/^public\./, '').trim();
  if (job.source_storage_type !== 'file' && /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(tblClean)) {
    try {
      const qRes = await pool.query(`SELECT * FROM "${tblClean}" LIMIT 20`);
      sourceRows = qRes.rows;
    } catch {
      sourceRows = [];
    }
  }
  if (sourceRows.length === 0) {
    sourceRows = [
      { id: 1, name: '张伟', phone: '13800138001', id_card: '110101199003078821', email: 'zhangwei@corp.local', city: '上海', amount: '12345.6789', created_at: '2026-12-22 14:30:45' },
      { id: 2, name: '李明', phone: '13900139002', id_card: '310104198811192214', email: 'liming@corp.local', city: '杭州', amount: '58920.50', created_at: '2026-12-22 15:18:10' },
      { id: 3, name: '王芳', phone: '18600186003', id_card: '440305199506253318', email: 'wangfang@corp.local', city: '西安', amount: '9400.00', created_at: '2026-12-22 16:05:32' },
      { id: 4, name: '赵强', phone: '15800158004', id_card: '330106199208147729', email: 'zhaoqiang@corp.local', city: '成都', amount: '31200.88', created_at: '2026-12-22 17:42:01' },
    ];
  }

  const maskedRows = sourceRows.map((r) => ({ ...r }));
  for (const cr of colRules) {
    if (cr.enabled === false) continue;
    const col = String(cr.column || cr.field_name || '').trim();
    const algoId = String(cr.algo_id || cr.algorithm || 'mask_keep_head_tail');
    const params = cr.params || {};
    if (!col) continue;
    const colValues = maskedRows.map((r) => r[col]);
    const outValues = applyColumnMaskAlgorithm(colValues, algoId, params);
    maskedRows.forEach((r, idx) => {
      if (col in r) r[col] = outValues[idx];
    });
  }

  const preview = sourceRows.slice(0, 5).map((before, idx) => ({
    before,
    after: maskedRows[idx],
  }));

  // Generate downloadable CSV
  const headers = Object.keys(maskedRows[0] || {});
  const delim = job.file_delimiter === ';' ? ';' : job.file_delimiter === '|' ? '|' : ',';
  const csvLines = [
    ...(job.has_header !== false ? [headers.join(delim)] : []),
    ...maskedRows.map((r) => headers.map((h) => `"${String(r[h] ?? '').replace(/"/g, '""')}"`).join(delim)),
  ];
  const outputCsv = csvLines.join('\n');

  const nextRunSeq = Number(job.run_count || 0) + 1;
  const durationMs = Math.max(120, Date.now() - started);
  const runId = `smr_${Date.now().toString(36)}_${crypto.randomBytes(2).toString('hex')}`;

  await pool.query(
    `INSERT INTO dsc_static_masking_runs
       (id, job_id, job_name, run_seq, trigger_type, source_product, target_product, status, progress_pct, rows_masked, duration_ms, output_csv)
     VALUES ($1,$2,$3,$4,$5,$6,$7,'completed',100,$8,$9,$10)`,
    [runId, job.id, job.name, nextRunSeq, triggerType, job.source_product || 'PostgreSQL', job.target_product || 'PostgreSQL', maskedRows.length, durationMs, outputCsv]
  );

  const { rows: updated } = await pool.query(
    `UPDATE dsc_static_masking_jobs
     SET status = 'completed', masked_rows = $1, run_count = $2, last_run_at = NOW(), preview_json = $3::jsonb
     WHERE id = $4 RETURNING *`,
    [maskedRows.length, nextRunSeq, JSON.stringify(preview), id]
  );

  return { job: updated[0], run_id: runId, preview };
}

export async function listStaticMaskingRuns(pool, limit = 50) {
  const { rows } = await pool.query(
    `SELECT id, job_id, job_name, run_seq, trigger_type, source_product, target_product,
            status, progress_pct, rows_masked, duration_ms, error_message, started_at, finished_at
     FROM dsc_static_masking_runs ORDER BY started_at DESC LIMIT $1`,
    [Math.min(100, Number(limit) || 50)]
  );
  return rows;
}

export async function abortStaticMaskingRun(pool, runId) {
  const { rows } = await pool.query(
    `UPDATE dsc_static_masking_runs SET status = 'aborted', finished_at = NOW() WHERE id = $1 RETURNING *`,
    [runId]
  );
  return rows[0] || null;
}

export async function getStaticMaskingRunCsv(pool, runId) {
  const { rows } = await pool.query(
    'SELECT id, job_name, output_csv FROM dsc_static_masking_runs WHERE id = $1',
    [runId]
  );
  return rows[0] || null;
}

// =========================================================================
// Dynamic Masking: Standard ExecDatamask API + Aggregated Call Logs
// =========================================================================
export async function execDynamicDatamask(pool, { templateId, data, accountName = 'admin', clientIp = '127.0.0.1' }) {
  const rawPayload = typeof data === 'string' ? data : JSON.stringify(data || {});
  const payloadBytes = Buffer.byteLength(rawPayload, 'utf8');
  if (payloadBytes > 2 * 1024 * 1024) {
    const err = new Error('调用 ExecDatamask 接口每次脱敏的数据（Data）必须小于 2 MB');
    err.status = 400;
    throw err;
  }

  const parsed = typeof data === 'string' ? JSON.parse(data) : data || {};
  const dataHeaderList = Array.isArray(parsed.dataHeaderList) ? parsed.dataHeaderList : [];
  const dataList = Array.isArray(parsed.dataList) ? parsed.dataList : [];
  const ruleList = Array.isArray(parsed.ruleList) ? parsed.ruleList : [];

  await ensureMaskingTemplatesSeed(pool);
  const { rows: tplRows } = await pool.query('SELECT * FROM dsc_masking_templates WHERE id = $1', [String(templateId || 'tpl_pii_field')]);
  const template = tplRows[0];
  if (!template) {
    const err = new Error(`脱敏模板 ${templateId} 不存在`);
    err.status = 404;
    throw err;
  }

  const rules = Array.isArray(template.rules_json) ? template.rules_json : [];
  const matchMode = template.match_mode || 'field_name';
  const resultRows = dataList.map((row) => (Array.isArray(row) ? [...row] : []));
  const matchedColumns = [];

  for (let colIdx = 0; colIdx < dataHeaderList.length; colIdx += 1) {
    const header = String(dataHeaderList[colIdx] || '');
    const ruleIdVal = ruleList[colIdx];
    let matchedRule = null;
    if (matchMode === 'sensitive_type') {
      if (ruleIdVal !== null && ruleIdVal !== undefined && ruleIdVal !== '') {
        matchedRule = rules.find((r) => String(r.rule_id) === String(ruleIdVal));
      }
    } else {
      matchedRule = rules.find((r) => String(r.field_name || '').toLowerCase() === header.toLowerCase());
      if (!matchedRule && ruleIdVal !== null && ruleIdVal !== undefined && ruleIdVal !== '') {
        matchedRule = rules.find((r) => String(r.rule_id) === String(ruleIdVal));
      }
    }
    if (!matchedRule) continue;

    const colValues = resultRows.map((r) => r[colIdx]);
    const outValues = applyColumnMaskAlgorithm(colValues, matchedRule.algo_id, matchedRule.params || {});
    resultRows.forEach((r, rowIdx) => {
      r[colIdx] = outValues[rowIdx];
    });
    matchedColumns.push({
      column: header,
      rule_id: matchedRule.rule_id ?? null,
      algo_id: matchedRule.algo_id,
    });
  }

  // Upsert aggregated call log: same account + IP keeps one record and increments call_count
  const logId = `dml_${crypto.createHash('md5').update(`${accountName}:${clientIp}`).digest('hex').slice(0, 12)}`;
  await pool.query(
    `INSERT INTO dsc_dynamic_masking_logs
       (id, account_name, client_ip, template_id, match_mode, call_count, last_rows_masked, last_payload_bytes, last_called_at)
     VALUES ($1,$2,$3,$4,$5,1,$6,$7,NOW())
     ON CONFLICT (account_name, client_ip) DO UPDATE SET
       template_id = EXCLUDED.template_id,
       match_mode = EXCLUDED.match_mode,
       call_count = dsc_dynamic_masking_logs.call_count + 1,
       last_rows_masked = EXCLUDED.last_rows_masked,
       last_payload_bytes = EXCLUDED.last_payload_bytes,
       last_called_at = NOW()`,
    [logId, accountName, clientIp, template.id, matchMode, resultRows.length, payloadBytes]
  );

  return {
    ok: true,
    templateId: template.id,
    templateName: template.name,
    matchMode,
    payloadBytes,
    matchedColumns,
    data: {
      dataHeaderList,
      dataList: resultRows,
      ruleList,
    },
  };
}

export async function listDynamicMaskingLogs(pool) {
  const { rows } = await pool.query(
    'SELECT * FROM dsc_dynamic_masking_logs ORDER BY last_called_at DESC LIMIT 100'
  );
  return rows;
}
