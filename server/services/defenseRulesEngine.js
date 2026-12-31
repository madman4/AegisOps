import crypto from 'node:crypto';
import { assertSafeOutboundUrl, decryptSecret, encryptSecret, maskSecret } from './securityGuard.js';
import { runFullPolicyAudit } from './aclAuditEngine.js';

function httpError(status, message) {
  const err = new Error(message);
  err.status = status;
  return err;
}

const VALID_PRODUCTS = new Set(['firewall', 'waf', 'edr', 'siem_detection']);
const VALID_STATUSES = new Set(['draft', 'deployed', 'disabled', 'failed']);
const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const VALID_ACTIONS = new Set(['block', 'virtual_patch', 'alert', 'isolate', 'rate_limit', 'drop', 'allow', 'permit']);

const PRODUCT_PREFIX = {
  firewall: 'FW',
  waf: 'WAF',
  edr: 'EDR',
  siem_detection: 'DET',
};

function normalizeProductType(val) {
  const s = String(val || '').trim().toLowerCase();
  if (VALID_PRODUCTS.has(s)) return s;
  if (s.includes('fw') || s.includes('firewall') || s.includes('防火墙')) return 'firewall';
  if (s.includes('waf')) return 'waf';
  if (s.includes('edr') || s.includes('nuclei') || s.includes('python')) return 'edr';
  return 'siem_detection';
}

function normalizeStatus(val, fallback = 'draft') {
  const s = String(val || '').trim().toLowerCase();
  return VALID_STATUSES.has(s) ? s : fallback;
}

function normalizeSeverity(val, fallback = 'high') {
  const s = String(val || '').trim().toLowerCase();
  if (['critical', 'crit', '严重', '超危'].includes(s)) return 'critical';
  if (['high', '高', '高危'].includes(s)) return 'high';
  if (['medium', 'med', '中', '中危'].includes(s)) return 'medium';
  if (['low', 'info', '低', '低危'].includes(s)) return 'low';
  return VALID_SEVERITIES.has(s) ? s : fallback;
}

function normalizeAction(val, fallback = 'block') {
  const s = String(val || '').trim().toLowerCase();
  return VALID_ACTIONS.has(s) ? s : fallback;
}

function makeRuleCode(productType) {
  const prefix = PRODUCT_PREFIX[productType] || 'DEF';
  const suffix = crypto.randomBytes(2).toString('hex').toUpperCase();
  return `${prefix}-${new Date().getFullYear()}-${suffix}`;
}

function sanitizeConnector(row) {
  const { auth_secret_enc, ...rest } = row;
  const hasSecret = Boolean(auth_secret_enc && String(auth_secret_enc).trim());
  return {
    ...rest,
    has_secret: hasSecret,
    auth_secret_masked: hasSecret ? maskSecret(auth_secret_enc) : '',
    is_configured: Boolean(row.api_url && String(row.api_url).trim()),
  };
}

function buildConnectorHeaders(connector) {
  const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
  if (connector.extra_headers_json && typeof connector.extra_headers_json === 'object') {
    for (const [k, v] of Object.entries(connector.extra_headers_json)) {
      if (k && v !== undefined && v !== null) headers[String(k)] = String(v);
    }
  }
  const secret = connector.auth_secret_enc ? decryptSecret(connector.auth_secret_enc) : '';
  if (secret) {
    const headerName = (connector.auth_header || '').trim();
    if (connector.auth_type === 'bearer') {
      headers[headerName || 'Authorization'] = secret.toLowerCase().startsWith('bearer ')
        ? secret
        : `Bearer ${secret}`;
    } else if (connector.auth_type === 'basic') {
      headers[headerName || 'Authorization'] = secret.toLowerCase().startsWith('basic ')
        ? secret
        : `Basic ${Buffer.from(secret).toString('base64')}`;
    } else if (connector.auth_type === 'api_key') {
      headers[headerName || 'X-API-Key'] = secret;
    }
  }
  return headers;
}

export async function seedDefaultDefenseRulesData(pool) {
  const [{ rows: connCnt }, { rows: ruleCnt }] = await Promise.all([
    pool.query('SELECT COUNT(*)::int AS c FROM defense_product_connectors'),
    pool.query('SELECT COUNT(*)::int AS c FROM defense_rules'),
  ]);
  if ((connCnt[0]?.c || 0) > 0 || (ruleCnt[0]?.c || 0) > 0) return;

  await pool.query(`
    INSERT INTO defense_product_connectors
      (id, product_type, name, vendor, api_url, http_method, auth_type, auth_header, timeout_ms, enabled, last_test_status, last_test_message)
    VALUES
      ('conn_fw_reserved', 'firewall', '防火墙策略API', '通用NGFW', '', 'POST', 'bearer', 'Authorization', 8000, TRUE, 'reserved', '预留 API 接口，填写设备地址与密钥后即可真实下发'),
      ('conn_waf_reserved', 'waf', 'WAF虚拟补丁API', 'ModSecurity / 云WAF', '', 'POST', 'bearer', 'Authorization', 8000, TRUE, 'reserved', '预留 API 接口，填写设备地址与密钥后即可真实下发'),
      ('conn_edr_reserved', 'edr', 'EDR端点防护API', 'AegisOps EDR / 终端防护', '', 'POST', 'api_key', 'X-API-Key', 8000, TRUE, 'reserved', '预留 API 接口，填写设备地址与密钥后即可真实下发'),
      ('conn_det_reserved', 'siem_detection', '安全事件检测模型API', 'SIEM / NDR / Sigma', '', 'POST', 'bearer', 'Authorization', 8000, TRUE, 'reserved', '预留 API 接口，填写平台地址与密钥后即可真实下发')
    ON CONFLICT (id) DO NOTHING
  `);

  if (process.env.DEMO_DATA !== 'true') return;
  const seedRules = [
    {
      id: 'dr_seed_fw_01',
      rule_code: 'FW-2026-1001',
      product_type: 'firewall',
      name: '阻断外部非授权网段访问 OpenSSH 竞争探测流量',
      action: 'drop',
      severity: 'high',
      status: 'deployed',
      cve_id: 'CVE-2024-6387',
      event_id: 'sec_evt_seed_02',
      event_title: 'OpenSSH 服务异常并发连接与 regreSSHion 探测',
      target_scope: '互联网边界防火墙组',
      connector_id: 'conn_fw_reserved',
      rule_content: 'deny tcp any any eq 22 rate-limit 10/min burst 20 log comment "Mitigate CVE-2024-6387 regreSSHion"',
      description: '限制公网 IP 对 SSH 22 端口的并发握手频率，仅允许堡垒机白名单直连。',
      last_dispatch_status: 'dry_run_ok',
    },
    {
      id: 'dr_seed_fw_02',
      rule_code: 'FW-2026-1002',
      product_type: 'firewall',
      name: '隔离办公网向核心数据库 5432 端口的横向扫描',
      action: 'block',
      severity: 'medium',
      status: 'deployed',
      cve_id: '',
      event_id: 'sec_evt_seed_04',
      event_title: '核心数据库端口 5432 非授权网段横向扫描',
      target_scope: '核心数据中心 ACL 策略组',
      connector_id: 'conn_fw_reserved',
      rule_content: 'deny tcp 10.30.0.0/16 10.10.9.0/24 eq 5432 log comment "Block lateral PostgreSQL scan"',
      description: '禁止办公及测试网段直接访问生产 PostgreSQL 实例端口。',
      last_dispatch_status: 'dry_run_ok',
    },
    {
      id: 'dr_seed_waf_01',
      rule_code: 'WAF-2026-2001',
      product_type: 'waf',
      name: 'Apache Tomcat Partial PUT 路径等价 RCE 虚拟补丁',
      action: 'virtual_patch',
      severity: 'critical',
      status: 'deployed',
      cve_id: 'CVE-2025-24813',
      event_id: 'sec_evt_seed_01',
      event_title: 'Apache Tomcat Partial PUT 远程代码执行攻击尝试',
      target_scope: '核心 API 网关 WAF 集群',
      connector_id: 'conn_waf_reserved',
      rule_content: 'SecRule REQUEST_METHOD "@streq PUT" "id:9202524813,phase:1,deny,status:403,chain,msg:\'CVE-2025-24813 Tomcat Partial PUT Block\'"\n  SecRule REQUEST_HEADERS:Content-Range "@rx ^bytes\\s+\\d+-\\d+/\\d+$"',
      description: '拦截携带异常 Content-Range 的 PUT 分块请求，防止 Tomcat 反序列化会话覆盖。',
      last_dispatch_status: 'dry_run_ok',
    },
    {
      id: 'dr_seed_waf_02',
      rule_code: 'WAF-2026-2002',
      product_type: 'waf',
      name: 'PHP CGI 参数注入 (CVE-2024-4577) 拦截策略',
      action: 'block',
      severity: 'critical',
      status: 'draft',
      cve_id: 'CVE-2024-4577',
      event_id: '',
      event_title: '',
      target_scope: 'Web 应用防护策略组',
      connector_id: 'conn_waf_reserved',
      rule_content: 'SecRule QUERY_STRING "@rx (%ad|allow_url_include|auto_prepend_file)" "id:920244577,phase:2,deny,status:403,t:urlDecodeUni,msg:\'CVE-2024-4577 PHP CGI Argument Injection\'"',
      description: '阻断利用软连字符编码绕过 CGI 参数保护的恶意查询字符串。',
      last_dispatch_status: '',
    },
    {
      id: 'dr_seed_edr_01',
      rule_code: 'EDR-2026-3001',
      product_type: 'edr',
      name: 'runc 容器逃逸 /proc/self/fd 异常访问监控与隔离',
      action: 'isolate',
      severity: 'high',
      status: 'deployed',
      cve_id: 'CVE-2024-21626',
      event_id: 'sec_evt_seed_03',
      event_title: '容器运行时疑似逃逸文件描述符异常访问',
      target_scope: 'K8s 生产工作节点组',
      connector_id: 'conn_edr_reserved',
      rule_content: '{"rule":"runc_fd_escape","proc_name":["runc","containerd-shim"],"path_glob":"/proc/self/fd/*","action":"alert_and_isolate","cve":"CVE-2024-21626"}',
      description: '检测容器进程异常引用宿主机文件描述符并联动终端隔离。',
      last_dispatch_status: 'dry_run_ok',
    },
    {
      id: 'dr_seed_edr_02',
      rule_code: 'EDR-2026-3002',
      product_type: 'edr',
      name: 'XZ Utils 后门库 liblzma 异常版本与 SSHD 注入基线',
      action: 'alert',
      severity: 'critical',
      status: 'draft',
      cve_id: 'CVE-2024-3094',
      event_id: '',
      event_title: '',
      target_scope: 'Linux 主机终端组',
      connector_id: 'conn_edr_reserved',
      rule_content: '{"rule":"xz_backdoor_check","lib_pattern":"liblzma.so.5.(6.0|6.1)","process":"sshd","action":"alert_critical","cve":"CVE-2024-3094"}',
      description: '巡检 Linux 主机是否存在受影响版本 liblzma 并监控 sshd 动态加载异常。',
      last_dispatch_status: '',
    },
    {
      id: 'dr_seed_det_01',
      rule_code: 'DET-2026-4001',
      product_type: 'siem_detection',
      name: 'HTTP/2 Rapid Reset 洪泛攻击关联检测模型',
      action: 'rate_limit',
      severity: 'high',
      status: 'deployed',
      cve_id: 'CVE-2023-44487',
      event_id: '',
      event_title: '',
      target_scope: '全网流量与日志分析模型',
      connector_id: 'conn_det_reserved',
      rule_content: 'title: HTTP/2 Rapid Reset DDoS Detection\nlogsource:\n  category: proxy\ndetection:\n  selection:\n    http2_frame: RST_STREAM\n  timeframe: 10s\n  condition: selection | count(src_ip) > 500\nlevel: high',
      description: '基于 10 秒滑窗聚合 RST_STREAM 帧频率，识别 Rapid Reset 拒绝服务利用。',
      last_dispatch_status: 'dry_run_ok',
    },
    {
      id: 'dr_seed_det_02',
      rule_code: 'DET-2026-4002',
      product_type: 'siem_detection',
      name: 'Citrix Bleed 会话令牌泄露异常回放检测规则',
      action: 'alert',
      severity: 'critical',
      status: 'draft',
      cve_id: 'CVE-2023-4966',
      event_id: '',
      event_title: '',
      target_scope: 'IAM 与网关审计模型',
      connector_id: 'conn_det_reserved',
      rule_content: 'title: Citrix NetScaler Bleed OpenID Endpoint Probe\nlogsource:\n  category: webserver\ndetection:\n  selection:\n    cs_uri_stem|contains: "/oauth/idp/.well-known/openid-configuration"\n    host_header_len|gt: 24000\n  condition: selection\nlevel: critical',
      description: '监测针对 OpenID 配置接口的超长 Host 头探测行为，关联 CVE-2023-4966。',
      last_dispatch_status: '',
    },
  ];

  for (const r of seedRules) {
    await pool.query(
      `INSERT INTO defense_rules
         (id, rule_code, product_type, name, action, severity, status, cve_id, event_id, event_title, target_scope, connector_id, rule_content, description, last_dispatched_at, last_dispatch_status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14, CASE WHEN $7 = 'deployed' THEN NOW() - INTERVAL '25 minutes' ELSE NULL END, $15)
       ON CONFLICT (id) DO NOTHING`,
      [
        r.id,
        r.rule_code,
        r.product_type,
        r.name,
        r.action,
        r.severity,
        r.status,
        r.cve_id,
        r.event_id,
        r.event_title,
        r.target_scope,
        r.connector_id,
        r.rule_content,
        r.description,
        r.last_dispatch_status,
      ]
    );
  }
}

export async function ensureDefenseRulesLifecycleSeed(pool) {
  if (process.env.DEMO_DATA !== 'true') return;
  // Backfill lifecycle & 5-tuple metadata on existing seeded rules where ticket_no is empty
  const backfills = [
    {
      id: 'dr_seed_fw_01',
      ticket_no: 'CHG-2026-0612',
      applicant: '网络安全组-林峰',
      business_system: '堡垒机与边界接入',
      asset_refs: 'bastion-edge-01,10.10.1.24',
      src_cidr: '0.0.0.0/0',
      dst_cidr: '10.10.1.24/32',
      dst_ports: '22',
      protocol: 'tcp',
      expires_interval: '120 days',
    },
    {
      id: 'dr_seed_fw_02',
      ticket_no: 'CHG-2026-0619',
      applicant: 'DBA团队-张伟',
      business_system: '核心数据服务',
      asset_refs: 'pg-core-db-01,10.10.9.5',
      src_cidr: '10.30.0.0/16',
      dst_cidr: '10.10.9.0/24',
      dst_ports: '5432',
      protocol: 'tcp',
      expires_interval: '180 days',
    },
    {
      id: 'dr_seed_waf_01',
      ticket_no: 'CHG-2026-0803',
      applicant: '应用安全-王敏',
      business_system: '核心API网关',
      asset_refs: 'api-gateway-prod-02,10.10.2.15',
      expires_interval: '90 days',
    },
    {
      id: 'dr_seed_waf_02',
      ticket_no: 'CHG-2026-0811',
      applicant: '应用安全-王敏',
      business_system: 'Web门户系统',
      asset_refs: '',
      expires_interval: '10 days',
    },
    {
      id: 'dr_seed_edr_01',
      ticket_no: 'CHG-2026-0704',
      applicant: '容器平台-赵磊',
      business_system: 'K8s生产集群',
      asset_refs: 'k8s-worker-prod-07,10.20.4.1',
      expires_interval: '180 days',
    },
    {
      id: 'dr_seed_edr_02',
      ticket_no: 'CHG-2026-0709',
      applicant: '主机安全-陈明',
      business_system: '基础设施平台',
      asset_refs: '',
      expires_interval: '90 days',
    },
    {
      id: 'dr_seed_det_01',
      ticket_no: 'CHG-2026-0521',
      applicant: 'SOC运营-周婷',
      business_system: '全网流量监控',
      asset_refs: '',
      expires_interval: '180 days',
    },
    {
      id: 'dr_seed_det_02',
      ticket_no: 'CHG-2026-0529',
      applicant: 'SOC运营-周婷',
      business_system: 'IAM统一认证',
      asset_refs: '',
      expires_interval: '12 days',
    },
  ];

  for (const b of backfills) {
    await pool.query(
      `UPDATE defense_rules
       SET ticket_no = COALESCE(NULLIF(ticket_no, ''), $2),
           applicant = COALESCE(NULLIF(applicant, ''), $3),
           business_system = COALESCE(NULLIF(business_system, ''), $4),
           asset_refs = COALESCE(NULLIF(asset_refs, ''), $5),
           src_cidr = COALESCE(NULLIF(src_cidr, ''), $6),
           dst_cidr = COALESCE(NULLIF(dst_cidr, ''), $7),
           dst_ports = COALESCE(NULLIF(dst_ports, ''), $8),
           protocol = COALESCE(NULLIF(protocol, ''), $9),
           expires_at = COALESCE(expires_at, NOW() + $10::interval)
       WHERE id = $1`,
      [
        b.id,
        b.ticket_no,
        b.applicant,
        b.business_system,
        b.asset_refs || '',
        b.src_cidr || '',
        b.dst_cidr || '',
        b.dst_ports || '',
        b.protocol || 'tcp',
        b.expires_interval,
      ]
    );
  }

  // Seed 3 realistic ACL audit scenario firewall policies (over-permissive, duplicate/redundant, expired & offline asset)
  const auditSeeds = [
    {
      id: 'dr_seed_fw_03',
      rule_code: 'FW-2026-1003',
      name: '临时放行公网访问订单库 3306（过粗高危示例）',
      action: 'allow',
      severity: 'critical',
      status: 'deployed',
      ticket_no: 'CHG-2026-0718',
      applicant: '研发运维-李强',
      business_system: '订单交易系统',
      asset_refs: 'order-db-prod-01',
      src_cidr: '0.0.0.0/0',
      dst_cidr: '10.10.2.0/24',
      dst_ports: '3306',
      protocol: 'tcp',
      policy_direction: 'inbound',
      policy_model: 'acl-first-match',
      rule_content: 'permit tcp 0.0.0.0/0 10.10.2.0/24 eq 3306 log comment "Temp DB debug CHG-2026-0718"',
      description: '调试订单库临时开通的过粗放行策略，存在互联网高危端口暴露风险。',
      expires_offset: '20 days',
    },
    {
      id: 'dr_seed_fw_04',
      rule_code: 'FW-2026-1004',
      name: '订单库 3306 放行策略（重复冗余示例）',
      action: 'allow',
      severity: 'high',
      status: 'deployed',
      ticket_no: 'CHG-2026-0725',
      applicant: '研发运维-刘洋',
      business_system: '订单交易系统',
      asset_refs: 'order-db-prod-01',
      src_cidr: '0.0.0.0/0',
      dst_cidr: '10.10.2.0/24',
      dst_ports: '3306',
      protocol: 'tcp',
      policy_direction: 'inbound',
      policy_model: 'acl-first-match',
      rule_content: 'permit tcp 0.0.0.0/0 10.10.2.0/24 eq 3306 log comment "Duplicate CHG-2026-0725"',
      description: '与 FW-2026-1003 完全重复的策略申请单，建议合并回收。',
      expires_offset: '8 days',
    },
    {
      id: 'dr_seed_fw_05',
      rule_code: 'FW-2025-1102',
      name: '旧版CRM系统 8080 端口放行（已过期/系统下线）',
      action: 'allow',
      severity: 'high',
      status: 'deployed',
      ticket_no: 'CHG-2025-1102',
      applicant: '销售IT-周杰',
      business_system: '旧版CRM系统(已下线)',
      asset_refs: 'crm-legacy-01,10.99.88.77',
      src_cidr: '10.20.0.0/16',
      dst_cidr: '10.99.88.77/32',
      dst_ports: '8080',
      protocol: 'tcp',
      policy_direction: 'east-west',
      policy_model: 'acl-first-match',
      rule_content: 'permit tcp 10.20.0.0/16 10.99.88.77/32 eq 8080 log comment "Legacy CRM access"',
      description: '旧版 CRM 业务下线后未回收的孤儿策略，已超过审批有效期。',
      expires_offset: '-30 days',
    },
  ];

  for (const s of auditSeeds) {
    await pool.query(
      `INSERT INTO defense_rules
         (id, rule_code, product_type, name, action, severity, status, ticket_no, applicant, business_system, asset_refs,
          src_cidr, dst_cidr, dst_ports, protocol, policy_direction, policy_model, target_scope, connector_id,
          rule_content, description, last_dispatched_at, last_dispatch_status, expires_at)
       VALUES ($1,$2,'firewall',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,'核心防火墙ACL组','conn_fw_reserved',
               $17,$18, NOW() - INTERVAL '15 days', 'dry_run_ok', NOW() + $19::interval)
       ON CONFLICT (id) DO NOTHING`,
      [
        s.id,
        s.rule_code,
        s.name,
        s.action,
        s.severity,
        s.status,
        s.ticket_no,
        s.applicant,
        s.business_system,
        s.asset_refs,
        s.src_cidr,
        s.dst_cidr,
        s.dst_ports,
        s.protocol,
        s.policy_direction,
        s.policy_model,
        s.rule_content,
        s.description,
        s.expires_offset,
      ]
    );
  }

  await runFullPolicyAudit(pool);
}

export async function listDefenseRulesOverview(pool, { product_type = '', status = '', cve_id = '', q = '', risk_only = false } = {}) {
  const where = [];
  const params = [];
  let idx = 1;

  if (product_type && product_type !== 'all' && VALID_PRODUCTS.has(String(product_type).toLowerCase())) {
    where.push(`r.product_type = $${idx++}`);
    params.push(String(product_type).toLowerCase());
  }
  if (status && status !== 'all' && VALID_STATUSES.has(String(status).toLowerCase())) {
    where.push(`r.status = $${idx++}`);
    params.push(String(status).toLowerCase());
  }
  if (cve_id && String(cve_id).trim()) {
    where.push(`r.cve_id ILIKE $${idx++}`);
    params.push(`%${String(cve_id).trim()}%`);
  }
  if (risk_only === true || String(risk_only) === 'true' || String(risk_only) === '1') {
    where.push(`(COALESCE(r.risk_level, 'none') <> 'none' OR r.status = 'failed' OR (r.expires_at IS NOT NULL AND r.expires_at < NOW()))`);
  }
  if (q && String(q).trim()) {
    const kw = `%${String(q).trim()}%`;
    where.push(
      `(r.rule_code ILIKE $${idx} OR r.name ILIKE $${idx} OR r.cve_id ILIKE $${idx} OR r.event_title ILIKE $${idx} OR r.target_scope ILIKE $${idx} OR r.ticket_no ILIKE $${idx} OR r.business_system ILIKE $${idx} OR r.asset_refs ILIKE $${idx} OR r.rule_content ILIKE $${idx})`
    );
    params.push(kw);
    idx++;
  }

  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

  const [rulesRes, statsRes, connRes, dispatchRes] = await Promise.all([
    pool.query(
      `SELECT r.*,
              v.title AS cve_title,
              v.severity AS cve_severity,
              c.name AS connector_name
       FROM defense_rules r
       LEFT JOIN vulnerabilities v ON v.cve_id = NULLIF(r.cve_id, '')
       LEFT JOIN defense_product_connectors c ON c.id = NULLIF(r.connector_id, '')
       ${whereSql}
       ORDER BY r.updated_at DESC, r.created_at DESC
       LIMIT 300`,
      params
    ),
    pool.query(`
      SELECT
        product_type,
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE status = 'deployed')::int AS deployed,
        COUNT(*) FILTER (WHERE status = 'draft')::int AS draft,
        COUNT(*) FILTER (WHERE status = 'disabled')::int AS disabled,
        COUNT(*) FILTER (WHERE status = 'failed')::int AS failed,
        COUNT(*) FILTER (WHERE COALESCE(risk_level, 'none') <> 'none' OR status = 'failed' OR (expires_at IS NOT NULL AND expires_at < NOW()))::int AS risk_count,
        COUNT(*) FILTER (WHERE expires_at IS NOT NULL AND expires_at < NOW())::int AS expired_count,
        COUNT(DISTINCT NULLIF(cve_id, ''))::int AS linked_cves,
        COUNT(*) FILTER (WHERE event_id <> '' OR event_title <> '')::int AS linked_events
      FROM defense_rules
      GROUP BY product_type
    `),
    pool.query('SELECT * FROM defense_product_connectors ORDER BY product_type ASC, created_at ASC'),
    pool.query(`
      SELECT d.*, r.rule_code, r.name AS rule_name, r.cve_id
      FROM defense_rule_dispatches d
      LEFT JOIN defense_rules r ON r.id = d.rule_id
      ORDER BY d.dispatched_at DESC
      LIMIT 60
    `),
  ]);

  const emptyBucket = () => ({
    total: 0,
    deployed: 0,
    draft: 0,
    disabled: 0,
    failed: 0,
    risk_count: 0,
    expired_count: 0,
    linked_cves: 0,
    linked_events: 0,
  });

  const byProduct = {
    firewall: emptyBucket(),
    waf: emptyBucket(),
    edr: emptyBucket(),
    siem_detection: emptyBucket(),
  };

  let totalRules = 0;
  let deployedRules = 0;
  let totalRisk = 0;
  let totalExpired = 0;
  let linkedEventsTotal = 0;
  for (const row of statsRes.rows) {
    const key = byProduct[row.product_type] ? row.product_type : 'siem_detection';
    byProduct[key] = {
      total: row.total,
      deployed: row.deployed,
      draft: row.draft,
      disabled: row.disabled,
      failed: row.failed,
      risk_count: row.risk_count || 0,
      expired_count: row.expired_count || 0,
      linked_cves: row.linked_cves,
      linked_events: row.linked_events,
    };
    totalRules += row.total;
    deployedRules += row.deployed;
    totalRisk += row.risk_count || 0;
    totalExpired += row.expired_count || 0;
    linkedEventsTotal += row.linked_events;
  }

  const { rows: uniqCve } = await pool.query(`SELECT COUNT(DISTINCT NULLIF(cve_id, ''))::int AS c FROM defense_rules`);
  const connectors = connRes.rows.map(sanitizeConnector);

  return {
    items: rulesRes.rows,
    stats: {
      ...byProduct,
      summary: {
        total_rules: totalRules,
        deployed_rules: deployedRules,
        risk_count: totalRisk,
        expired_count: totalExpired,
        linked_cves: uniqCve[0]?.c || 0,
        linked_events: linkedEventsTotal,
        connectors_total: connectors.length,
        connectors_configured: connectors.filter((c) => c.is_configured).length,
      },
    },
    connectors,
    recent_dispatches: dispatchRes.rows,
  };
}

export async function exportDefenseRules(pool, { product_type = '', status = 'deployed' } = {}) {
  const where = [];
  const params = [];
  let idx = 1;
  if (product_type && product_type !== 'all' && VALID_PRODUCTS.has(String(product_type).toLowerCase())) {
    where.push(`product_type = $${idx++}`);
    params.push(String(product_type).toLowerCase());
  }
  if (status && status !== 'all' && VALID_STATUSES.has(String(status).toLowerCase())) {
    where.push(`status = $${idx++}`);
    params.push(String(status).toLowerCase());
  }
  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const { rows } = await pool.query(
    `SELECT id, rule_code, product_type, name, action, severity, status, cve_id, event_id, event_title, target_scope, rule_content, description, version, last_dispatched_at, updated_at
     FROM defense_rules
     ${whereSql}
     ORDER BY product_type ASC, updated_at DESC`,
    params
  );
  return {
    exported_at: new Date().toISOString(),
    count: rows.length,
    rules: rows,
  };
}

export async function createDefenseRule(pool, payload = {}) {
  const productType = normalizeProductType(payload.product_type || 'waf');
  const name = String(payload.name || '').trim();
  const ruleContent = String(payload.rule_content || '').trim();
  if (!name) throw httpError(400, '规则名称不能为空');
  if (!ruleContent) throw httpError(400, '规则内容不能为空');

  const id = `dr_${productType}_${crypto.randomBytes(4).toString('hex')}`;
  const ruleCode = String(payload.rule_code || '').trim() || makeRuleCode(productType);
  const action = normalizeAction(payload.action || 'block');
  const severity = normalizeSeverity(payload.severity || 'high');
  const status = normalizeStatus(payload.status || 'draft');
  const cveId = String(payload.cve_id || '').trim().toUpperCase();
  const eventId = String(payload.event_id || '').trim();
  const eventTitle = String(payload.event_title || '').trim();
  const targetScope = String(payload.target_scope || '全网默认策略组').trim();
  const connectorId = String(payload.connector_id || '').trim();
  const description = String(payload.description || '').trim();
  const createdBy = String(payload.created_by || 'admin').trim();
  const ticketNo = String(payload.ticket_no || '').trim();
  const applicant = String(payload.applicant || '').trim();
  const businessSystem = String(payload.business_system || '').trim();
  const assetRefs = String(payload.asset_refs || '').trim();
  const srcCidr = String(payload.src_cidr || '').trim();
  const dstCidr = String(payload.dst_cidr || '').trim();
  const dstPorts = String(payload.dst_ports || '').trim();
  const protocol = String(payload.protocol || 'tcp').trim().toLowerCase();
  const policyDirection = String(payload.policy_direction || 'inbound').trim();
  const policyModel = String(payload.policy_model || 'acl-first-match').trim();
  const expiresAt = payload.expires_at && !Number.isNaN(new Date(payload.expires_at).getTime())
    ? new Date(payload.expires_at).toISOString()
    : null;

  await pool.query(
    `INSERT INTO defense_rules
       (id, rule_code, product_type, name, action, severity, status, cve_id, event_id, event_title, target_scope, connector_id, rule_content, description, created_by,
        ticket_no, applicant, business_system, asset_refs, src_cidr, dst_cidr, dst_ports, protocol, policy_direction, policy_model, expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26)`,
    [
      id, ruleCode, productType, name, action, severity, status, cveId, eventId, eventTitle, targetScope, connectorId, ruleContent, description, createdBy,
      ticketNo, applicant, businessSystem, assetRefs, srcCidr, dstCidr, dstPorts, protocol, policyDirection, policyModel, expiresAt,
    ]
  );
  await runFullPolicyAudit(pool);
  const { rows } = await pool.query('SELECT * FROM defense_rules WHERE id = $1', [id]);
  return rows[0];
}

export async function updateDefenseRule(pool, id, payload = {}) {
  const { rows: existing } = await pool.query('SELECT * FROM defense_rules WHERE id = $1', [id]);
  if (!existing[0]) return null;
  const cur = existing[0];

  const productType = payload.product_type !== undefined ? normalizeProductType(payload.product_type) : cur.product_type;
  const name = payload.name !== undefined ? String(payload.name).trim() : cur.name;
  const ruleContent = payload.rule_content !== undefined ? String(payload.rule_content).trim() : cur.rule_content;
  if (!name) throw httpError(400, '规则名称不能为空');
  if (!ruleContent) throw httpError(400, '规则内容不能为空');

  const action = payload.action !== undefined ? normalizeAction(payload.action) : cur.action;
  const severity = payload.severity !== undefined ? normalizeSeverity(payload.severity) : cur.severity;
  const status = payload.status !== undefined ? normalizeStatus(payload.status) : cur.status;
  const cveId = payload.cve_id !== undefined ? String(payload.cve_id).trim().toUpperCase() : cur.cve_id;
  const eventId = payload.event_id !== undefined ? String(payload.event_id).trim() : cur.event_id;
  const eventTitle = payload.event_title !== undefined ? String(payload.event_title).trim() : cur.event_title;
  const targetScope = payload.target_scope !== undefined ? String(payload.target_scope).trim() : cur.target_scope;
  const connectorId = payload.connector_id !== undefined ? String(payload.connector_id).trim() : cur.connector_id;
  const description = payload.description !== undefined ? String(payload.description).trim() : cur.description;
  const ticketNo = payload.ticket_no !== undefined ? String(payload.ticket_no).trim() : (cur.ticket_no || '');
  const applicant = payload.applicant !== undefined ? String(payload.applicant).trim() : (cur.applicant || '');
  const businessSystem = payload.business_system !== undefined ? String(payload.business_system).trim() : (cur.business_system || '');
  const assetRefs = payload.asset_refs !== undefined ? String(payload.asset_refs).trim() : (cur.asset_refs || '');
  const srcCidr = payload.src_cidr !== undefined ? String(payload.src_cidr).trim() : (cur.src_cidr || '');
  const dstCidr = payload.dst_cidr !== undefined ? String(payload.dst_cidr).trim() : (cur.dst_cidr || '');
  const dstPorts = payload.dst_ports !== undefined ? String(payload.dst_ports).trim() : (cur.dst_ports || '');
  const protocol = payload.protocol !== undefined ? String(payload.protocol).trim().toLowerCase() : (cur.protocol || 'tcp');
  const policyDirection = payload.policy_direction !== undefined ? String(payload.policy_direction).trim() : (cur.policy_direction || 'inbound');
  const policyModel = payload.policy_model !== undefined ? String(payload.policy_model).trim() : (cur.policy_model || 'acl-first-match');
  const expiresAt =
    payload.expires_at !== undefined
      ? payload.expires_at && !Number.isNaN(new Date(payload.expires_at).getTime())
        ? new Date(payload.expires_at).toISOString()
        : null
      : cur.expires_at;

  await pool.query(
    `UPDATE defense_rules
     SET product_type=$1, name=$2, action=$3, severity=$4, status=$5, cve_id=$6, event_id=$7, event_title=$8,
         target_scope=$9, connector_id=$10, rule_content=$11, description=$12,
         ticket_no=$13, applicant=$14, business_system=$15, asset_refs=$16,
         src_cidr=$17, dst_cidr=$18, dst_ports=$19, protocol=$20, policy_direction=$21, policy_model=$22, expires_at=$23,
         version = version + 1, updated_at = NOW()
     WHERE id=$24`,
    [
      productType, name, action, severity, status, cveId, eventId, eventTitle,
      targetScope, connectorId, ruleContent, description,
      ticketNo, applicant, businessSystem, assetRefs,
      srcCidr, dstCidr, dstPorts, protocol, policyDirection, policyModel, expiresAt, id,
    ]
  );
  await runFullPolicyAudit(pool);
  const { rows } = await pool.query('SELECT * FROM defense_rules WHERE id = $1', [id]);
  return rows[0];
}

export async function deleteDefenseRule(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM defense_rules WHERE id = $1', [id]);
  return rowCount > 0;
}

function mapAiRuleTypeToProduct(ruleType) {
  const t = String(ruleType || '').toLowerCase();
  if (t.includes('waf') || t.includes('modsec')) return 'waf';
  if (t.includes('suricata') || t.includes('snort') || t.includes('sigma')) return 'siem_detection';
  if (t.includes('nuclei') || t.includes('python') || t.includes('edr')) return 'edr';
  return 'siem_detection';
}

export async function syncDefenseRulesFromAiStudio(pool) {
  const [{ rows: aiRules }, { rows: existing }] = await Promise.all([
    pool.query('SELECT * FROM ai_generated_rules ORDER BY created_at DESC LIMIT 200'),
    pool.query(`SELECT source_ai_rule_id FROM defense_rules WHERE source_ai_rule_id <> ''`),
  ]);

  const seen = new Set(existing.map((r) => r.source_ai_rule_id));
  let imported = 0;
  let skipped = 0;

  for (const ar of aiRules) {
    if (seen.has(ar.id)) {
      skipped++;
      continue;
    }
    const productType = mapAiRuleTypeToProduct(ar.rule_type);
    const id = `dr_ai_${crypto.randomBytes(4).toString('hex')}`;
    const ruleCode = makeRuleCode(productType);
    await pool.query(
      `INSERT INTO defense_rules
         (id, rule_code, product_type, name, action, severity, status, cve_id, source_ai_rule_id, target_scope, rule_content, description, created_by)
       VALUES ($1,$2,$3,$4,$5,'high','draft',$6,$7,'AI规则工坊导入',$8,$9,'ai_studio')`,
      [
        id,
        ruleCode,
        productType,
        String(ar.title || `${ar.cve_id || ''} ${ar.rule_type || ''} 规则`).trim(),
        productType === 'waf' ? 'virtual_patch' : 'alert',
        String(ar.cve_id || '').trim().toUpperCase(),
        ar.id,
        String(ar.generated_code || '').trim(),
        String(ar.explanation || '').trim().slice(0, 500),
      ]
    );
    seen.add(ar.id);
    imported++;
  }

  return { ok: true, imported, skipped };
}

export async function dispatchDefenseRules(pool, { rule_ids = [], connector_id = '', operator = 'admin' } = {}) {
  const ids = Array.isArray(rule_ids) ? rule_ids.filter(Boolean) : [];
  if (ids.length === 0) throw httpError(400, '请选择至少一条待下发规则');

  const [{ rows: rules }, { rows: connectors }] = await Promise.all([
    pool.query('SELECT * FROM defense_rules WHERE id = ANY($1::text[])', [ids]),
    pool.query('SELECT * FROM defense_product_connectors WHERE enabled = TRUE ORDER BY created_at ASC'),
  ]);

  if (rules.length === 0) throw httpError(404, '未找到匹配的规则记录');

  const connById = new Map(connectors.map((c) => [c.id, c]));
  const results = [];

  for (const rule of rules) {
    const targetConn =
      (connector_id && connById.get(connector_id)) ||
      (rule.connector_id && connById.get(rule.connector_id)) ||
      connectors.find((c) => c.product_type === rule.product_type) ||
      null;

    let dispatchMode = 'dry_run';
    let status = 'dry_run_ok';
    let httpStatus = null;
    let latencyMs = 0;
    let responsePreview = '规则已集中校验（目标产品尚未配置远端API地址，未实际下发至设备）';
    let nextRuleStatus = 'dry_run';

    if (targetConn && targetConn.api_url && String(targetConn.api_url).trim()) {
      dispatchMode = 'api_push';
      await assertSafeOutboundUrl(targetConn.api_url, { allowPrivate: true, label: '防护产品 API 地址' });
      const t0 = Date.now();
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), Number(targetConn.timeout_ms) || 8000);
      try {
        const resp = await fetch(targetConn.api_url, {
          method: String(targetConn.http_method || 'POST').toUpperCase(),
          headers: buildConnectorHeaders(targetConn),
          body: JSON.stringify({
            rule_code: rule.rule_code,
            product_type: rule.product_type,
            name: rule.name,
            action: rule.action,
            severity: rule.severity,
            cve_id: rule.cve_id,
            event_id: rule.event_id,
            target_scope: rule.target_scope,
            rule_content: rule.rule_content,
            version: rule.version,
          }),
          signal: ctrl.signal,
        });
        latencyMs = Date.now() - t0;
        httpStatus = resp.status;
        const text = await resp.text().catch(() => '');
        responsePreview = text.slice(0, 300) || `HTTP ${resp.status}`;
        if (resp.ok) {
          status = 'success';
          nextRuleStatus = 'deployed';
        } else {
          status = 'failed';
          nextRuleStatus = 'failed';
        }
      } catch (err) {
        latencyMs = Date.now() - t0;
        status = 'failed';
        nextRuleStatus = 'failed';
        responsePreview = `API 推送失败: ${err?.message || '连接超时或不可达'}`;
      } finally {
        clearTimeout(timer);
      }
    }

    await pool.query(
      `UPDATE defense_rules
       SET status=$1, connector_id=COALESCE(NULLIF($2,''), connector_id), last_dispatched_at=NOW(), last_dispatch_status=$3, updated_at=NOW()
       WHERE id=$4`,
      [nextRuleStatus, targetConn?.id || '', status, rule.id]
    );

    await pool.query(
      `INSERT INTO defense_rule_dispatches
         (rule_id, connector_id, connector_name, product_type, dispatch_mode, status, http_status, latency_ms, response_preview, operator)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
      [
        rule.id,
        targetConn?.id || '',
        targetConn?.name || '未绑定远端API',
        rule.product_type,
        dispatchMode,
        status,
        httpStatus,
        latencyMs,
        responsePreview,
        String(operator || 'admin'),
      ]
    );

    results.push({
      rule_id: rule.id,
      rule_code: rule.rule_code,
      connector_name: targetConn?.name || '未绑定远端API',
      dispatch_mode: dispatchMode,
      status,
      http_status: httpStatus,
      latency_ms: latencyMs,
      response_preview: responsePreview,
    });
  }

  await runFullPolicyAudit(pool);
  return {
    ok: results.every((r) => r.status !== 'failed'),
    dispatched: results.length,
    results,
  };
}

export async function listDefenseConnectors(pool) {
  const { rows } = await pool.query('SELECT * FROM defense_product_connectors ORDER BY product_type ASC, created_at ASC');
  return rows.map(sanitizeConnector);
}

export async function createDefenseConnector(pool, payload = {}) {
  const name = String(payload.name || '').trim();
  if (!name) throw httpError(400, '连接器名称不能为空');
  const productType = normalizeProductType(payload.product_type || 'waf');
  const apiUrl = String(payload.api_url || '').trim();
  if (apiUrl) await assertSafeOutboundUrl(apiUrl, { allowPrivate: true, label: '防护产品 API 地址' });
  const id = `conn_${productType}_${crypto.randomBytes(4).toString('hex')}`;
  const vendor = String(payload.vendor || '').trim();
  const httpMethod = String(payload.http_method || 'POST').trim().toUpperCase();
  const authType = String(payload.auth_type || 'bearer').trim().toLowerCase();
  const authHeader = String(payload.auth_header || 'Authorization').trim();
  const authSecretEnc = payload.auth_secret ? encryptSecret(String(payload.auth_secret)) : '';
  const extraHeaders = payload.extra_headers_json && typeof payload.extra_headers_json === 'object' ? payload.extra_headers_json : {};
  const timeoutMs = Math.max(1000, Math.min(30000, Number(payload.timeout_ms) || 8000));
  const enabled = payload.enabled !== false;

  const { rows } = await pool.query(
    `INSERT INTO defense_product_connectors
       (id, product_type, name, vendor, api_url, http_method, auth_type, auth_header, auth_secret_enc, extra_headers_json, timeout_ms, enabled, last_test_status, last_test_message)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13,$14)
     RETURNING *`,
    [
      id,
      productType,
      name,
      vendor,
      apiUrl,
      httpMethod,
      authType,
      authHeader,
      authSecretEnc,
      JSON.stringify(extraHeaders),
      timeoutMs,
      enabled,
      apiUrl ? 'untested' : 'reserved',
      apiUrl ? '已配置远端 API 地址，待连通测试' : '预留 API 接口，填写地址与密钥后即可真实下发',
    ]
  );
  return sanitizeConnector(rows[0]);
}

export async function updateDefenseConnector(pool, id, payload = {}) {
  const { rows: existing } = await pool.query('SELECT * FROM defense_product_connectors WHERE id = $1', [id]);
  if (!existing[0]) return null;
  const cur = existing[0];

  const name = payload.name !== undefined ? String(payload.name).trim() : cur.name;
  if (!name) throw httpError(400, '连接器名称不能为空');
  const productType = payload.product_type !== undefined ? normalizeProductType(payload.product_type) : cur.product_type;
  const vendor = payload.vendor !== undefined ? String(payload.vendor).trim() : cur.vendor;
  const apiUrl = payload.api_url !== undefined ? String(payload.api_url).trim() : cur.api_url;
  if (apiUrl) await assertSafeOutboundUrl(apiUrl, { allowPrivate: true, label: '防护产品 API 地址' });
  const httpMethod = payload.http_method !== undefined ? String(payload.http_method).trim().toUpperCase() : cur.http_method;
  const authType = payload.auth_type !== undefined ? String(payload.auth_type).trim().toLowerCase() : cur.auth_type;
  const authHeader = payload.auth_header !== undefined ? String(payload.auth_header).trim() : cur.auth_header;
  const authSecretEnc =
    payload.auth_secret !== undefined && String(payload.auth_secret).trim()
      ? encryptSecret(String(payload.auth_secret))
      : cur.auth_secret_enc;
  const extraHeaders =
    payload.extra_headers_json && typeof payload.extra_headers_json === 'object'
      ? payload.extra_headers_json
      : cur.extra_headers_json || {};
  const timeoutMs =
    payload.timeout_ms !== undefined
      ? Math.max(1000, Math.min(30000, Number(payload.timeout_ms) || 8000))
      : cur.timeout_ms;
  const enabled = payload.enabled !== undefined ? Boolean(payload.enabled) : cur.enabled;

  const { rows } = await pool.query(
    `UPDATE defense_product_connectors
     SET product_type=$1, name=$2, vendor=$3, api_url=$4, http_method=$5, auth_type=$6, auth_header=$7,
         auth_secret_enc=$8, extra_headers_json=$9::jsonb, timeout_ms=$10, enabled=$11
     WHERE id=$12
     RETURNING *`,
    [productType, name, vendor, apiUrl, httpMethod, authType, authHeader, authSecretEnc, JSON.stringify(extraHeaders), timeoutMs, enabled, id]
  );
  return sanitizeConnector(rows[0]);
}

export async function deleteDefenseConnector(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM defense_product_connectors WHERE id = $1', [id]);
  return rowCount > 0;
}

export async function testDefenseConnector(pool, id) {
  const { rows } = await pool.query('SELECT * FROM defense_product_connectors WHERE id = $1', [id]);
  if (!rows[0]) throw httpError(404, '未找到指定连接器');
  const conn = rows[0];

  if (!conn.api_url || !String(conn.api_url).trim()) {
    const msg = '尚未填写远端 API 地址，当前处于预留校验模式';
    await pool.query(
      `UPDATE defense_product_connectors SET last_test_status='reserved', last_test_message=$1, last_test_at=NOW() WHERE id=$2`,
      [msg, id]
    );
    return { ok: true, mode: 'reserved', message: msg };
  }

  await assertSafeOutboundUrl(conn.api_url, { allowPrivate: true, label: '防护产品 API 地址' });
  const t0 = Date.now();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), Number(conn.timeout_ms) || 8000);
  try {
    const resp = await fetch(conn.api_url, {
      method: 'HEAD',
      headers: buildConnectorHeaders(conn),
      signal: ctrl.signal,
    }).catch(() =>
      fetch(conn.api_url, {
        method: 'GET',
        headers: buildConnectorHeaders(conn),
        signal: ctrl.signal,
      })
    );
    const latency = Date.now() - t0;
    const ok = resp.status < 500;
    const msg = ok ? `连通性验证通过 (HTTP ${resp.status}, ${latency}ms)` : `目标接口返回服务端异常 HTTP ${resp.status}`;
    await pool.query(
      `UPDATE defense_product_connectors SET last_test_status=$1, last_test_message=$2, last_test_at=NOW() WHERE id=$3`,
      [ok ? 'ok' : 'error', msg, id]
    );
    return { ok, mode: 'live', http_status: resp.status, latency_ms: latency, message: msg };
  } catch (err) {
    const msg = `连通测试失败: ${err?.message || '超时或不可达'}`;
    await pool.query(
      `UPDATE defense_product_connectors SET last_test_status='error', last_test_message=$1, last_test_at=NOW() WHERE id=$2`,
      [msg, id]
    );
    return { ok: false, mode: 'live', message: msg };
  } finally {
    clearTimeout(timer);
  }
}
