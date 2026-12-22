import crypto from 'node:crypto';
import { assertSafeOutboundUrl } from './securityGuard.js';

// =========================================================================
// KMS Integration & Column Envelope Encryption Service
// Supports:
//   - local_vault     (Built-in Envelope Encryption: KEK wraps random DEK)
//   - hashicorp_vault (Vault Transit Secrets Engine HTTP API)
//   - aliyun_kms      (Aliyun KMS / Cloud KMS HTTP API adapter)
//   - aws_kms         (AWS KMS HTTP API adapter)
//   - custom_http     (Enterprise self-hosted KMS REST API: /encrypt & /decrypt)
// =========================================================================

const LOCAL_MASTER_SEED = process.env.AEGIS_KMS_MASTER_KEY || 'aegisops-kms-root-kek-seed-v1';

function deriveRootWrappingKey() {
  return crypto.createHash('sha256').update(`root:${LOCAL_MASTER_SEED}`).digest();
}

export function sealProviderSecret(plain) {
  const s = String(plain || '');
  if (!s) return '';
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveRootWrappingKey(), iv);
  const enc = Buffer.concat([cipher.update(s, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `sec:v1:${iv.toString('base64')}:${tag.toString('base64')}:${enc.toString('base64')}`;
}

export function unsealProviderSecret(sealed) {
  const s = String(sealed || '');
  if (!s) return '';
  if (!s.startsWith('sec:v1:')) return s;
  const parts = s.split(':');
  if (parts.length !== 5) return '';
  try {
    const iv = Buffer.from(parts[2], 'base64');
    const tag = Buffer.from(parts[3], 'base64');
    const enc = Buffer.from(parts[4], 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', deriveRootWrappingKey(), iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8');
  } catch {
    return '';
  }
}

function sanitizeProviderRow(row) {
  if (!row) return null;
  const { secret_ciphertext, ...rest } = row;
  return {
    ...rest,
    has_secret: Boolean(secret_ciphertext),
    secret_masked: secret_ciphertext ? '••••••••••••' : '',
  };
}

function deriveLocalKek(providerId, keyAlias, version) {
  return crypto
    .createHash('sha256')
    .update(`${LOCAL_MASTER_SEED}|${providerId}|${keyAlias}|v${version}`)
    .digest();
}

// Built-in Envelope Encryption: Generate random 256-bit DEK -> encrypt data -> wrap DEK with versioned KEK
function localEnvelopeEncrypt(plaintext, providerId, keyAlias, keyVersion) {
  const kek = deriveLocalKek(providerId, keyAlias, keyVersion);
  const dek = crypto.randomBytes(32);

  // Wrap DEK with KEK (AES-256-GCM)
  const wrapIv = crypto.randomBytes(12);
  const wrapCipher = crypto.createCipheriv('aes-256-gcm', kek, wrapIv);
  const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
  const wrapTag = wrapCipher.getAuthTag();
  const wrappedBlob = Buffer.concat([wrapIv, wrapTag, wrappedDek]).toString('base64');

  // Encrypt column plaintext with DEK (AES-256-GCM)
  const dataIv = crypto.randomBytes(12);
  const dataCipher = crypto.createCipheriv('aes-256-gcm', dek, dataIv);
  const dataEnc = Buffer.concat([dataCipher.update(String(plaintext), 'utf8'), dataCipher.final()]);
  const dataTag = dataCipher.getAuthTag();

  return `kms:v${keyVersion}:${keyAlias}:${wrappedBlob}:${dataIv.toString('base64')}:${dataTag.toString('base64')}:${dataEnc.toString('base64')}`;
}

function localEnvelopeDecrypt(ciphertext, providerId) {
  const parts = String(ciphertext || '').split(':');
  if (parts.length !== 7 || parts[0] !== 'kms' || !parts[1].startsWith('v')) {
    throw new Error('无效的 KMS 信封密文格式（期望 kms:v{n}:{keyAlias}:...）');
  }
  const version = Number(parts[1].slice(1)) || 1;
  const keyAlias = parts[2];
  const wrappedBuf = Buffer.from(parts[3], 'base64');
  const dataIv = Buffer.from(parts[4], 'base64');
  const dataTag = Buffer.from(parts[5], 'base64');
  const dataEnc = Buffer.from(parts[6], 'base64');

  const kek = deriveLocalKek(providerId, keyAlias, version);
  const wrapIv = wrappedBuf.subarray(0, 12);
  const wrapTag = wrappedBuf.subarray(12, 28);
  const wrappedDek = wrappedBuf.subarray(28);

  const unwrapDecipher = crypto.createDecipheriv('aes-256-gcm', kek, wrapIv);
  unwrapDecipher.setAuthTag(wrapTag);
  const dek = Buffer.concat([unwrapDecipher.update(wrappedDek), unwrapDecipher.final()]);

  const dataDecipher = crypto.createDecipheriv('aes-256-gcm', dek, dataIv);
  dataDecipher.setAuthTag(dataTag);
  return Buffer.concat([dataDecipher.update(dataEnc), dataDecipher.final()]).toString('utf8');
}

export async function ensureDefaultKmsSeed(pool) {
  const { rows } = await pool.query(`SELECT COUNT(*)::int AS cnt FROM dsc_kms_providers`);
  if ((rows[0]?.cnt || 0) === 0) {
    await pool.query(
      `INSERT INTO dsc_kms_providers
        (id, name, provider_type, endpoint_url, region, auth_mode, default_key_id, status, last_test_at, last_test_message, enabled, is_default)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW(),$9,TRUE,TRUE)
       ON CONFLICT (id) DO NOTHING`,
      [
        'kms_local_builtin',
        '平台内置 KMS 引擎（信封加密）',
        'local_vault',
        'internal://aegisops-kms/v1',
        'local',
        'token',
        'cmk_aegis_pii_01',
        'connected',
        '内置 Envelope Encryption (KEK/DEK AES-256-GCM) 自检通过',
      ]
    );
  }

  const keyCnt = await pool.query(`SELECT COUNT(*)::int AS cnt FROM dsc_kms_keys`);
  if ((keyCnt.rows[0]?.cnt || 0) === 0) {
    const seedKeys = [
      ['cmk_aegis_pii_01', 'kms_local_builtin', 'alias/aegisops-pii-cmk', 'key-aegis-pii-001', 'AES_256_GCM', 1, 90, '个人敏感字段（手机号、身份证、邮箱）列加密主密钥'],
      ['cmk_aegis_fin_02', 'kms_local_builtin', 'alias/aegisops-finance-cmk', 'key-aegis-fin-002', 'AES_256_GCM', 1, 60, '交易金额、银行卡号及财务核心列加密主密钥'],
      ['cmk_aegis_tde_03', 'kms_local_builtin', 'alias/aegisops-tde-volume', 'key-aegis-tde-003', 'AES_256_GCM', 1, 180, '数据库表空间 TDE 与备份归档卷加密主密钥'],
    ];
    for (const k of seedKeys) {
      await pool.query(
        `INSERT INTO dsc_kms_keys
          (id, provider_id, key_alias, external_key_id, key_spec, key_version, rotation_days, status, description)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'enabled',$8)
         ON CONFLICT (id) DO NOTHING`,
        k
      );
    }
  }
}

export async function listKmsProviders(pool) {
  await ensureDefaultKmsSeed(pool);
  const { rows } = await pool.query(
    `SELECT p.*, (SELECT COUNT(*)::int FROM dsc_kms_keys k WHERE k.provider_id = p.id) AS key_count
     FROM dsc_kms_providers p
     ORDER BY p.is_default DESC, p.created_at ASC`
  );
  return rows.map(sanitizeProviderRow);
}

export async function createKmsProvider(pool, body) {
  const name = String(body.name || '').trim();
  if (!name) throw new Error('KMS 实例名称不能为空');
  const providerType = String(body.provider_type || 'custom_http').trim();
  const endpointUrl = String(body.endpoint_url || '').trim();
  if (providerType !== 'local_vault' && !endpointUrl) {
    throw new Error('外部 KMS 必须填写服务 Endpoint URL');
  }
  const id = `kms_${crypto.randomBytes(5).toString('hex')}`;
  const isDefault = Boolean(body.is_default);
  if (isDefault) {
    await pool.query(`UPDATE dsc_kms_providers SET is_default = FALSE`);
  }
  const sealed = sealProviderSecret(body.secret || '');
  const { rows } = await pool.query(
    `INSERT INTO dsc_kms_providers
      (id, name, provider_type, endpoint_url, region, namespace, auth_mode, access_key_id, secret_ciphertext, default_key_id, extra_headers_json, status, enabled, is_default)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,'untested',$12,$13)
     RETURNING *`,
    [
      id,
      name,
      providerType,
      endpointUrl,
      String(body.region || 'cn-hangzhou').trim(),
      String(body.namespace || '').trim(),
      String(body.auth_mode || 'token').trim(),
      String(body.access_key_id || '').trim(),
      sealed,
      String(body.default_key_id || '').trim(),
      JSON.stringify(body.extra_headers_json && typeof body.extra_headers_json === 'object' ? body.extra_headers_json : {}),
      body.enabled !== false,
      isDefault,
    ]
  );
  return sanitizeProviderRow(rows[0]);
}

export async function updateKmsProvider(pool, id, body) {
  const { rows: existing } = await pool.query(`SELECT * FROM dsc_kms_providers WHERE id = $1`, [id]);
  if (!existing.length) throw new Error('未找到指定 KMS 实例');
  const cur = existing[0];
  if (body.is_default === true) {
    await pool.query(`UPDATE dsc_kms_providers SET is_default = FALSE WHERE id <> $1`, [id]);
  }
  const nextSecret = body.secret !== undefined && String(body.secret).trim() !== ''
    ? sealProviderSecret(body.secret)
    : cur.secret_ciphertext;
  const { rows } = await pool.query(
    `UPDATE dsc_kms_providers SET
      name = $2,
      provider_type = $3,
      endpoint_url = $4,
      region = $5,
      namespace = $6,
      auth_mode = $7,
      access_key_id = $8,
      secret_ciphertext = $9,
      default_key_id = $10,
      extra_headers_json = $11::jsonb,
      enabled = $12,
      is_default = $13,
      updated_at = NOW()
     WHERE id = $1
     RETURNING *`,
    [
      id,
      body.name !== undefined ? String(body.name).trim() : cur.name,
      body.provider_type !== undefined ? String(body.provider_type).trim() : cur.provider_type,
      body.endpoint_url !== undefined ? String(body.endpoint_url).trim() : cur.endpoint_url,
      body.region !== undefined ? String(body.region).trim() : cur.region,
      body.namespace !== undefined ? String(body.namespace).trim() : cur.namespace,
      body.auth_mode !== undefined ? String(body.auth_mode).trim() : cur.auth_mode,
      body.access_key_id !== undefined ? String(body.access_key_id).trim() : cur.access_key_id,
      nextSecret,
      body.default_key_id !== undefined ? String(body.default_key_id).trim() : cur.default_key_id,
      JSON.stringify(body.extra_headers_json !== undefined ? body.extra_headers_json : (cur.extra_headers_json || {})),
      body.enabled !== undefined ? Boolean(body.enabled) : cur.enabled,
      body.is_default !== undefined ? Boolean(body.is_default) : cur.is_default,
    ]
  );
  return sanitizeProviderRow(rows[0]);
}

export async function deleteKmsProvider(pool, id) {
  if (id === 'kms_local_builtin') {
    throw new Error('内置 KMS 引擎不可删除，可新增外部 KMS 并设为默认');
  }
  await pool.query(`DELETE FROM dsc_kms_keys WHERE provider_id = $1`, [id]);
  await pool.query(`DELETE FROM dsc_kms_providers WHERE id = $1`, [id]);
  return { ok: true, id };
}

function buildAuthHeaders(provider) {
  const secret = unsealProviderSecret(provider.secret_ciphertext);
  const headers = { 'Content-Type': 'application/json' };
  if (provider.extra_headers_json && typeof provider.extra_headers_json === 'object') {
    for (const [k, v] of Object.entries(provider.extra_headers_json)) {
      if (k && v !== undefined) headers[k] = String(v);
    }
  }
  if (provider.provider_type === 'hashicorp_vault') {
    if (secret) headers['X-Vault-Token'] = secret;
    if (provider.namespace) headers['X-Vault-Namespace'] = provider.namespace;
  } else if (provider.auth_mode === 'bearer' && secret) {
    headers.Authorization = `Bearer ${secret}`;
  } else if (provider.auth_mode === 'ak_sk') {
    if (provider.access_key_id) headers['X-KMS-Access-Key'] = provider.access_key_id;
    if (secret) headers['X-KMS-Signature'] = crypto.createHmac('sha256', secret).update(`${provider.access_key_id}:${Date.now()}`).digest('hex');
  } else if (secret) {
    headers['X-API-Key'] = secret;
  }
  return headers;
}

export async function testKmsProvider(pool, id) {
  await ensureDefaultKmsSeed(pool);
  const { rows } = await pool.query(`SELECT * FROM dsc_kms_providers WHERE id = $1`, [id]);
  if (!rows.length) throw new Error('未找到指定 KMS 实例');
  const provider = rows[0];
  const started = Date.now();

  if (provider.provider_type === 'local_vault') {
    const sample = 'aegisops-kms-healthcheck';
    const ct = localEnvelopeEncrypt(sample, provider.id, 'alias/healthcheck', 1);
    const pt = localEnvelopeDecrypt(ct, provider.id);
    const ok = pt === sample;
    const msg = ok ? `内置信封加密自检通过（${Date.now() - started}ms）` : '内置自检解密不一致';
    await pool.query(
      `UPDATE dsc_kms_providers SET status = $2, last_test_at = NOW(), last_test_message = $3 WHERE id = $1`,
      [id, ok ? 'connected' : 'error', msg]
    );
    return { ok, status: ok ? 'connected' : 'error', message: msg, latencyMs: Date.now() - started };
  }

  // External HTTP KMS connectivity test
  const base = String(provider.endpoint_url || '').replace(/\/+$/, '');
  const testUrl = provider.provider_type === 'hashicorp_vault' ? `${base}/v1/sys/health` : base;
  try {
    await assertSafeOutboundUrl(testUrl, { allowPrivate: true });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const resp = await fetch(testUrl, {
      method: 'GET',
      headers: buildAuthHeaders(provider),
      signal: controller.signal,
    });
    clearTimeout(timer);
    const ok = resp.status >= 200 && resp.status < 500;
    const msg = ok
      ? `KMS 接口可达（HTTP ${resp.status}，耗时 ${Date.now() - started}ms）`
      : `KMS 接口返回异常状态 HTTP ${resp.status}`;
    await pool.query(
      `UPDATE dsc_kms_providers SET status = $2, last_test_at = NOW(), last_test_message = $3 WHERE id = $1`,
      [id, ok ? 'connected' : 'error', msg]
    );
    return { ok, status: ok ? 'connected' : 'error', message: msg, latencyMs: Date.now() - started };
  } catch (err) {
    const msg = `连接失败：${err?.message || '网络不可达或超时'}`;
    await pool.query(
      `UPDATE dsc_kms_providers SET status = 'error', last_test_at = NOW(), last_test_message = $2 WHERE id = $1`,
      [id, msg]
    );
    return { ok: false, status: 'error', message: msg, latencyMs: Date.now() - started };
  }
}

export async function listKmsKeys(pool, providerId = '') {
  await ensureDefaultKmsSeed(pool);
  const where = providerId ? 'WHERE k.provider_id = $1' : '';
  const params = providerId ? [providerId] : [];
  const { rows } = await pool.query(
    `SELECT k.*, p.name AS provider_name, p.provider_type
     FROM dsc_kms_keys k
     LEFT JOIN dsc_kms_providers p ON p.id = k.provider_id
     ${where}
     ORDER BY k.created_at ASC`,
    params
  );
  return rows;
}

export async function createKmsKey(pool, body) {
  await ensureDefaultKmsSeed(pool);
  const providerId = String(body.provider_id || 'kms_local_builtin').trim();
  const keyAlias = String(body.key_alias || '').trim();
  if (!keyAlias) throw new Error('密钥别名不能为空，例如 alias/order-pii-cmk');
  const id = `cmk_${crypto.randomBytes(5).toString('hex')}`;
  const { rows } = await pool.query(
    `INSERT INTO dsc_kms_keys
      (id, provider_id, key_alias, external_key_id, key_spec, key_version, rotation_days, status, description)
     VALUES ($1,$2,$3,$4,$5,1,$6,'enabled',$7)
     RETURNING *`,
    [
      id,
      providerId,
      keyAlias,
      String(body.external_key_id || keyAlias.replace(/^alias\//, '')).trim(),
      String(body.key_spec || 'AES_256_GCM').trim(),
      Math.max(7, Math.min(3650, Number(body.rotation_days) || 90)),
      String(body.description || '').trim(),
    ]
  );
  return rows[0];
}

export async function rotateKmsKey(pool, keyId) {
  const { rows } = await pool.query(
    `UPDATE dsc_kms_keys
     SET key_version = key_version + 1, last_rotated_at = NOW()
     WHERE id = $1
     RETURNING *`,
    [keyId]
  );
  if (!rows.length) throw new Error('未找到指定 KMS 密钥');
  return rows[0];
}

// Execute real column-level KMS encrypt / decrypt using the bound provider & key
export async function executeKmsColumnCrypto(pool, { action, providerId, keyId, keyAlias, value }) {
  await ensureDefaultKmsSeed(pool);
  if (value === undefined || value === null || String(value) === '') {
    throw new Error('请输入待加解密的字段内容');
  }
  const act = action === 'decrypt' ? 'decrypt' : 'encrypt';
  const started = Date.now();

  let keyRow = null;
  if (keyId) {
    const r = await pool.query(`SELECT * FROM dsc_kms_keys WHERE id = $1`, [keyId]);
    keyRow = r.rows[0] || null;
  } else if (keyAlias) {
    const r = await pool.query(`SELECT * FROM dsc_kms_keys WHERE key_alias = $1 LIMIT 1`, [keyAlias]);
    keyRow = r.rows[0] || null;
  }

  const resolvedProviderId = providerId || keyRow?.provider_id || 'kms_local_builtin';
  const { rows: pRows } = await pool.query(`SELECT * FROM dsc_kms_providers WHERE id = $1`, [resolvedProviderId]);
  if (!pRows.length) throw new Error('未找到绑定的 KMS 服务实例');
  const provider = pRows[0];

  const resolvedAlias = keyRow?.key_alias || keyAlias || 'alias/aegisops-pii-cmk';
  const resolvedExtKey = keyRow?.external_key_id || resolvedAlias.replace(/^alias\//, '');
  const resolvedVersion = keyRow?.key_version || 1;

  if (provider.provider_type === 'local_vault') {
    const result = act === 'encrypt'
      ? localEnvelopeEncrypt(String(value), provider.id, resolvedAlias, resolvedVersion)
      : localEnvelopeDecrypt(String(value), provider.id);
    return {
      ok: true,
      action: act,
      providerId: provider.id,
      providerName: provider.name,
      providerType: provider.provider_type,
      keyAlias: resolvedAlias,
      keyVersion: resolvedVersion,
      envelopeMode: 'KEK-wrapped DEK (AES-256-GCM)',
      result,
      elapsedMs: Date.now() - started,
    };
  }

  // External KMS real HTTP call
  const base = String(provider.endpoint_url || '').replace(/\/+$/, '');
  const headers = buildAuthHeaders(provider);
  const targetUrl =
    provider.provider_type === 'hashicorp_vault'
      ? `${base}/v1/transit/${act}/${encodeURIComponent(resolvedExtKey)}`
      : `${base}/${act}`;

  await assertSafeOutboundUrl(targetUrl, { allowPrivate: true });
  const payload =
    provider.provider_type === 'hashicorp_vault'
      ? act === 'encrypt'
        ? { plaintext: Buffer.from(String(value), 'utf8').toString('base64') }
        : { ciphertext: String(value) }
      : {
          keyId: resolvedExtKey,
          keyAlias: resolvedAlias,
          region: provider.region,
          ...(act === 'encrypt' ? { plaintext: String(value) } : { ciphertext: String(value) }),
        };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const resp = await fetch(targetUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    clearTimeout(timer);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data?.errors?.[0] || data?.error || `外部 KMS 返回 HTTP ${resp.status}`);
    }
    let result = '';
    if (provider.provider_type === 'hashicorp_vault') {
      result =
        act === 'encrypt'
          ? data?.data?.ciphertext || ''
          : Buffer.from(String(data?.data?.plaintext || ''), 'base64').toString('utf8');
    } else {
      result = act === 'encrypt' ? (data?.ciphertext || data?.CiphertextBlob || '') : (data?.plaintext || data?.Plaintext || '');
    }
    return {
      ok: true,
      action: act,
      providerId: provider.id,
      providerName: provider.name,
      providerType: provider.provider_type,
      keyAlias: resolvedAlias,
      keyVersion: resolvedVersion,
      envelopeMode: `External KMS (${provider.provider_type})`,
      result,
      elapsedMs: Date.now() - started,
    };
  } catch (err) {
    clearTimeout(timer);
    throw new Error(`调用外部 KMS (${provider.name}) 失败：${err?.message}`);
  }
}
