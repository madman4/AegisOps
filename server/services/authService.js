import crypto from 'node:crypto';
import { pool } from '../db.js';

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.startsWith('scrypt:')) return false;
  const [, salt, hashHex] = storedHash.split(':');
  if (!salt || !hashHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function hashToken(rawToken) {
  return crypto.createHash('sha256').update(String(rawToken)).digest('hex');
}

export function getClientMeta(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const ip = fwd || req.socket?.remoteAddress || '127.0.0.1';
  const ua = String(req.headers['user-agent'] || 'Unknown').slice(0, 260);
  return { ip, ua };
}

export async function ensureDefaultAdmin() {
  const { rows } = await pool.query('SELECT COUNT(*)::int AS c FROM users');
  if (rows[0].c > 0) return;

  const adminHash = hashPassword('Admin@2026');
  await pool.query(
    `INSERT INTO users (id, username, phone, wechat_openid, wechat_nickname, password_hash, role, mfa_sms_enabled, status)
     VALUES ($1, $2, $3, $4, $5, $6, 'admin', FALSE, 'ACTIVE')
     ON CONFLICT (username) DO NOTHING`,
    ['usr_admin_001', 'admin', '13800138000', 'wx_openid_admin_demo', '安全管理员', adminHash]
  );
  console.log('[Auth] Initialized default admin account (admin / Admin@2026 / 13800138000).');
}

export async function recordLoginAudit({
  userId = null,
  username = null,
  phone = null,
  authMethod,
  status,
  ip,
  ua,
  detail = '',
}) {
  await pool.query(
    `INSERT INTO login_audit_logs (user_id, username, phone, auth_method, status, ip_address, user_agent, detail)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [userId, username, phone, authMethod, status, ip, ua, String(detail).slice(0, 300)]
  );
}

// 1. Graphic SVG Captcha
export async function createCaptcha() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = '';
  for (let i = 0; i < 4; i++) {
    code += chars[crypto.randomInt(0, chars.length)];
  }
  const id = `cap_${crypto.randomBytes(10).toString('hex')}`;
  await pool.query(
    `INSERT INTO auth_verifications (id, kind, code, expires_at)
     VALUES ($1, 'captcha', $2, NOW() + INTERVAL '5 minutes')`,
    [id, code]
  );

  // Build crisp distorted SVG
  const colors = ['#4F46E5', '#0F172A', '#DC2626', '#0284C7', '#059669'];
  const letters = code
    .split('')
    .map((ch, i) => {
      const x = 18 + i * 24 + crypto.randomInt(-2, 3);
      const y = 26 + crypto.randomInt(-3, 4);
      const rot = crypto.randomInt(-18, 19);
      const color = colors[crypto.randomInt(0, colors.length)];
      return `<text x="${x}" y="${y}" fill="${color}" font-family="monospace" font-size="22" font-weight="800" transform="rotate(${rot} ${x} ${y})">${ch}</text>`;
    })
    .join('');

  const lines = Array.from({ length: 4 })
    .map(() => {
      const x1 = crypto.randomInt(0, 40);
      const y1 = crypto.randomInt(4, 34);
      const x2 = crypto.randomInt(75, 118);
      const y2 = crypto.randomInt(4, 34);
      return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="#CBD5E1" stroke-width="1.2" />`;
    })
    .join('');

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="120" height="38" viewBox="0 0 120 38"><rect width="120" height="38" rx="6" fill="#F8FAFC"/>${lines}${letters}</svg>`;
  return { captchaId: id, svg };
}

export async function consumeCaptcha(captchaId, captchaCode) {
  if (!captchaId || !captchaCode) return false;
  const { rows } = await pool.query(
    `SELECT * FROM auth_verifications
     WHERE id = $1 AND kind = 'captcha' AND used = FALSE AND expires_at > NOW()`,
    [captchaId]
  );
  if (!rows.length) return false;
  await pool.query('UPDATE auth_verifications SET used = TRUE WHERE id = $1', [captchaId]);
  return rows[0].code.toUpperCase() === String(captchaCode).trim().toUpperCase();
}

// 2. SMS OTP Code (for login, register, MFA)
export async function createSmsCode(kind, phone, payload = {}) {
  const code = String(crypto.randomInt(100000, 999999));
  const id = `sms_${crypto.randomBytes(10).toString('hex')}`;
  await pool.query(
    `INSERT INTO auth_verifications (id, kind, target, code, payload_json, expires_at)
     VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '5 minutes')`,
    [id, kind, phone, code, JSON.stringify(payload)]
  );
  return { verificationId: id, code, expiresInSeconds: 300 };
}

export async function verifySmsCode({ verificationId, kind, phone, code }) {
  if (!code) return null;
  let rows;
  if (verificationId) {
    ({ rows } = await pool.query(
      `SELECT * FROM auth_verifications
       WHERE id = $1 AND kind = $2 AND used = FALSE AND expires_at > NOW()`,
      [verificationId, kind]
    ));
  } else {
    ({ rows } = await pool.query(
      `SELECT * FROM auth_verifications
       WHERE kind = $1 AND target = $2 AND used = FALSE AND expires_at > NOW()
       ORDER BY created_at DESC LIMIT 1`,
      [kind, phone]
    ));
  }
  if (!rows.length) return null;
  const rec = rows[0];
  if (rec.code !== String(code).trim()) return null;
  await pool.query('UPDATE auth_verifications SET used = TRUE WHERE id = $1', [rec.id]);
  return rec;
}

// 3. Session Management
export async function createSession(user, ip, ua) {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  await pool.query(
    `INSERT INTO user_sessions (token_hash, user_id, ip_address, user_agent, expires_at)
     VALUES ($1, $2, $3, $4, NOW() + INTERVAL '7 days')`,
    [tokenHash, user.id, ip, ua]
  );
  await pool.query('UPDATE users SET last_login_at = NOW() WHERE id = $1', [user.id]);
  return {
    token: rawToken,
    user: sanitizeUser(user),
  };
}

export async function getSessionUser(req) {
  const auth = String(req.headers.authorization || '');
  const rawToken = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!rawToken) return null;
  const tokenHash = hashToken(rawToken);
  const { rows } = await pool.query(
    `SELECT u.* FROM user_sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.status = 'ACTIVE'`,
    [tokenHash]
  );
  return rows[0] ? { user: rows[0], tokenHash } : null;
}

export async function revokeSession(tokenHash) {
  await pool.query('DELETE FROM user_sessions WHERE token_hash = $1', [tokenHash]);
}

export const MODULE_CATALOG = [
  { key: 'overview', label: '态势大盘', desc: '全局总览与核心风险趋势' },
  { key: 'intel', label: '情报监测', desc: '热点情报、漏洞趋势、漏洞库、预警' },
  { key: 'soar', label: '应急响应', desc: '事件作战室、工单归档、流程编排、值班' },
  { key: 'assets', label: '资产中心', desc: '主机、数据库、容器、网站与统一底座' },
  { key: 'detect', label: '风险治理', desc: '暴露面管理、漏洞、高危端口、ACL、弱口令' },
  { key: 'events', label: '安全事件', desc: 'ATT&CK 工作台、事件值守、风险审计' },
  { key: 'defense', label: '规则防护', desc: '防护规则、AI规则工坊、下发审计' },
  { key: 'data_sec', label: '数据安全', desc: '数据资产、血缘、目录、分类分级、加密脱敏、基线' },
  { key: 'system', label: '系统管理', desc: '数据源配置、连接器、账号权限与审计' },
  { key: 'other', label: '其他', desc: 'AgenticSOC 自主研判套件' },
];

export const VALID_MODULE_KEYS = new Set(MODULE_CATALOG.map((m) => m.key));

export const ROLE_PRESETS = {
  admin: { label: '超级管理员', modules: ['*'] },
  secops: { label: '安全运营', modules: ['overview', 'intel', 'soar', 'assets', 'detect', 'events', 'defense'] },
  data_sec: { label: '数据安全员', modules: ['overview', 'assets', 'data_sec', 'events'] },
  auditor: { label: '合规审计员', modules: ['overview', 'events', 'data_sec', 'system'] },
  analyst: { label: '安全分析员', modules: ['overview', 'intel', 'detect', 'events'] },
};

export function normalizeAllowedModules(raw, role = 'analyst') {
  if (role === 'admin') return ['*'];
  let list = raw;
  if (typeof list === 'string') {
    try {
      list = JSON.parse(list);
    } catch {
      list = null;
    }
  }
  if (!Array.isArray(list)) {
    return ROLE_PRESETS[role]?.modules || ['overview'];
  }
  if (list.includes('*')) return ['*'];
  const filtered = [...new Set(list.map((x) => String(x)).filter((k) => VALID_MODULE_KEYS.has(k)))];
  return filtered.length ? filtered : ['overview'];
}

export function sanitizeUser(u) {
  if (!u) return null;
  return {
    id: u.id,
    username: u.username,
    phone: u.phone ? `${u.phone.slice(0, 3)}****${u.phone.slice(-4)}` : null,
    phone_raw_bound: Boolean(u.phone),
    wechat_bound: Boolean(u.wechat_openid),
    wechat_nickname: u.wechat_nickname || null,
    role: u.role,
    allowed_modules: normalizeAllowedModules(u.allowed_modules, u.role),
    mfa_sms_enabled: Boolean(u.mfa_sms_enabled),
    status: u.status,
    last_login_at: u.last_login_at,
    created_at: u.created_at,
  };
}
