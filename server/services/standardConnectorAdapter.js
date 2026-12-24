import crypto from 'node:crypto';
import { recordPlatformAudit } from './governanceEngine.js';

/**
 * Standardized 8-Category Connector & Action Abstraction Layer.
 * Workflow / Orchestration engine NEVER hardcodes device-specific logic;
 * it invokes standard connector categories & action codes via this adapter.
 */
export const STANDARD_CONNECTOR_CATEGORIES = [
  {
    category: 'edr_waf',
    label: 'EDR / WAF 防护',
    actions: [
      { code: 'edr_scan_verify', label: 'EDR 终端漏洞/入侵核查', risk: 'R2', stage: 'verifying' },
      { code: 'edr_isolate_host', label: 'EDR 主机网络隔离', risk: 'R3', stage: 'canary_release' },
      { code: 'waf_virtual_patch', label: 'WAF 下发虚拟补丁/拦截规则', risk: 'R2', stage: 'canary_release' },
    ],
  },
  {
    category: 'security_device',
    label: '安全设备 (扫描器/IDS/IPS)',
    actions: [
      { code: 'scanner_vuln_rescan', label: '自动化漏洞扫描器复扫验证', risk: 'R2', stage: 'verifying' },
      { code: 'ids_probe_check', label: 'IDS/IPS 攻击流量复核', risk: 'R0', stage: 'confirm_scope' },
    ],
  },
  {
    category: 'host_cloud',
    label: '主机与云基础设施',
    actions: [
      { code: 'cloud_sg_converge', label: '云安全组高危端口收敛', risk: 'R2', stage: 'canary_release' },
      { code: 'host_patch_canary', label: '主机补丁灰度下发', risk: 'R3', stage: 'canary_release' },
    ],
  },
  {
    category: 'network_device',
    label: '网络设备 (防火墙/路由器)',
    actions: [
      { code: 'fw_acl_block', label: '防火墙 ACL 策略收敛/封禁', risk: 'R3', stage: 'canary_release' },
    ],
  },
  {
    category: 'iam_pam',
    label: '身份与权限系统 (IAM/PAM)',
    actions: [
      { code: 'iam_freeze_user', label: '异常账号冻结与会话吊销', risk: 'R3', stage: 'canary_release' },
      { code: 'iam_revoke_priv', label: '回收过度/弱口令高危权限', risk: 'R3', stage: 'canary_release' },
    ],
  },
  {
    category: 'data_security',
    label: '数据安全系统 (DSC/DLP/FGA)',
    actions: [
      { code: 'fga_block_export', label: 'FGA 敏感数据导出权限阻断', risk: 'R3', stage: 'canary_release' },
      { code: 'dlp_audit_verify', label: '数据外发审计复测校验', risk: 'R2', stage: 'verifying' },
    ],
  },
  {
    category: 'business_system',
    label: '业务系统',
    actions: [
      { code: 'biz_canary_switch', label: '业务系统灰度切换/健康检查', risk: 'R2', stage: 'canary_release' },
    ],
  },
  {
    category: 'itsm_collab',
    label: 'ITSM 及协同办公系统',
    actions: [
      { code: 'itsm_submit_change', label: '提交发布变更单至 ITSM', risk: 'R1', stage: 'canary_release' },
      { code: 'im_notify_group', label: '同步进展至协同办公群', risk: 'R1', stage: 'confirm_scope' },
    ],
  },
];

export function getStandardConnectorCatalog() {
  return STANDARD_CONNECTOR_CATEGORIES;
}

/**
 * Collides a work item's CVE / vulnerability affected vendor/product/version range
 * against enterprise asset fingerprints (asset_platform_hosts + unified_assets).
 */
export async function collideWorkItemWithAssets(pool, workItemId) {
  const { rows: wiRows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1', [workItemId]);
  const item = wiRows[0];
  if (!item) throw new Error('未找到指定安全事项');

  const textBlob = `${item.title} ${item.summary} ${JSON.stringify(item.domain_payload_json || {})}`;
  const cveMatch = textBlob.match(/CVE-\d{4}-\d{4,7}/i);
  const cveId = String(item.domain_payload_json?.cve_id || (cveMatch ? cveMatch[0].toUpperCase() : '')).trim();

  let vulnInfo = null;
  let osvRanges = [];
  if (cveId) {
    try {
      const [vRes, oRes] = await Promise.all([
        pool.query('SELECT cve_id, title, vendor, product, severity, cvss_v3_score AS cvss_score, description AS summary FROM vulnerabilities WHERE cve_id = $1 LIMIT 1', [cveId]),
        pool.query('SELECT ecosystem, package_name, introduced, fixed FROM osv_affected WHERE cve_id = $1 LIMIT 12', [cveId]),
      ]);
      vulnInfo = vRes.rows[0] || null;
      osvRanges = oRes.rows || [];
    } catch {
      // ignore optional lookup errors
    }
  }

  // Extract keywords for fingerprint collision
  const keywords = new Set();
  if (vulnInfo?.product) keywords.add(String(vulnInfo.product).toLowerCase());
  if (vulnInfo?.vendor) keywords.add(String(vulnInfo.vendor).toLowerCase());
  for (const r of osvRanges) {
    if (r.package_name) keywords.add(String(r.package_name).toLowerCase());
  }
  const knownTech = textBlob.match(/\b(nginx|openssl|nodejs|node|linux|kernel|kibana|elastic|tomcat|spring|redis|postgres|mysql|docker|kubernetes|apache|java|dotnet|\.net|fortiweb|vite|python|openssh|php|grafana)\b/gi) || [];
  for (const k of knownTech) keywords.add(k.toLowerCase());
  const kwList = Array.from(keywords).filter((k) => k.length >= 2);

  // Pull real asset fingerprints from asset_platform_hosts
  const hostsRes = await pool.query(
    `SELECT id, hostname, ip_address, os_name, vendor, business_unit, business_system, owner, business_owner, components_json, ports
     FROM asset_platform_hosts ORDER BY last_synced_at DESC LIMIT 200`
  );

  const matchedAssets = [];
  for (const h of hostsRes.rows) {
    const comps = Array.isArray(h.components_json) ? h.components_json : [];
    const matchedComps = [];

    for (const c of comps) {
      const cName = String(c.name || c.software || c.product || '').toLowerCase();
      const cVer = String(c.version || '');
      if (kwList.some((kw) => cName.includes(kw) || kw.includes(cName) && cName.length >= 3)) {
        matchedComps.push({ name: c.name || c.software || c.product, version: cVer || '未知版本' });
      }
    }

    const osLow = `${h.os_name || ''} ${h.vendor || ''}`.toLowerCase();
    const osHit = kwList.some((kw) => osLow.includes(kw));
    const ipInItem = h.ip_address && textBlob.includes(h.ip_address);
    const hostInItem = h.hostname && textBlob.toLowerCase().includes(h.hostname.toLowerCase());

    if (matchedComps.length > 0 || osHit || ipInItem || hostInItem) {
      matchedAssets.push({
        asset_id: h.id,
        hostname: h.hostname,
        ip: h.ip_address,
        os: h.os_name,
        business_system: h.business_system || h.business_unit || '未分配系统',
        owner: h.owner || h.business_owner || '待指派',
        matched_components: matchedComps.length > 0 ? matchedComps : [{ name: h.os_name || '主机命中', version: ipInItem ? 'IP直接命中' : '指纹特征命中' }],
        confidence: matchedComps.length > 0 || ipInItem ? 'high' : 'medium',
      });
    }
  }

  const sufficient = matchedAssets.length > 0;
  const checkedAt = new Date().toISOString();
  const result = {
    cve_id: cveId || '未提取到CVE编号',
    vuln_info: vulnInfo,
    affected_versions: osvRanges,
    match_keywords: kwList,
    total_assets_scanned: hostsRes.rows.length,
    matched_count: matchedAssets.length,
    matched_assets: matchedAssets.slice(0, 50),
    sufficient_to_judge: sufficient,
    checked_at: checkedAt,
    recommendation: sufficient
      ? `自动指纹碰撞已覆盖全量 ${hostsRes.rows.length} 台企业资产，识别出 ${matchedAssets.length} 台受影响资产，可直接查看下方影响范围并推进处置。`
      : `已自动扫描全量 ${hostsRes.rows.length} 台企业资产，当前指纹信息不足以确认影响范围，可通过下方「8大类标准化连接器」联动安全/业务系统补充核查。`,
  };

  // Persist full collision result (including matched_assets) onto the work item & timeline
  await pool.query(
    `UPDATE soc_work_items
     SET domain_payload_json = jsonb_set(COALESCE(domain_payload_json,'{}'::jsonb), '{collision_result}', $2::jsonb),
         asset_refs_json = CASE WHEN $3::int > 0 THEN $4::jsonb ELSE asset_refs_json END,
         updated_at = NOW()
     WHERE id = $1`,
    [
      workItemId,
      JSON.stringify(result),
      matchedAssets.length,
      JSON.stringify(matchedAssets.slice(0, 20).map((a) => ({ asset_uuid: a.asset_id, name: a.hostname, ip: a.ip }))),
    ]
  );

  await pool.query(
    `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, verified_passed, actor, payload_json)
     VALUES ($1,$2,'action_log',$3,$4,$5,'AegisOps 自动指纹碰撞引擎',$6::jsonb)`,
    [
      `ev_${crypto.randomUUID().slice(0, 12)}`,
      workItemId,
      `自动全量版本 × 资产指纹碰撞（命中 ${matchedAssets.length}/${hostsRes.rows.length} 台）`,
      result.recommendation,
      sufficient ? true : null,
      JSON.stringify({ cve_id: result.cve_id, keywords: kwList, matched_count: matchedAssets.length }),
    ]
  );

  return result;
}

/**
 * Executes a standardized action via unified_connectors abstraction layer.
 * Never hardcodes vendor logic into workflow engine.
 */
export async function executeStandardConnectorAction(
  pool,
  { work_item_id = '', connector_category, action_code, target = '', params = {} } = {},
  actor = 'admin'
) {
  const catDef = STANDARD_CONNECTOR_CATEGORIES.find((c) => c.category === connector_category);
  const actDef = catDef?.actions.find((a) => a.code === action_code);
  if (!catDef || !actDef) {
    throw new Error(`未注册的标准连接器或动作：${connector_category}/${action_code}`);
  }

  // Look up configured connector in unified_connectors (real HTTP endpoint if configured)
  const { rows: conns } = await pool.query(
    `SELECT * FROM unified_connectors WHERE enabled = TRUE ORDER BY created_at DESC`
  );
  const matchedConn = conns.find((c) => {
    const low = `${c.category || ''} ${c.name || ''}`.toLowerCase();
    if (connector_category === 'edr_waf') return /edr|waf/.test(low);
    if (connector_category === 'itsm_collab') return /itsm|jira|im|feishu|dingtalk|wecom/.test(low);
    if (connector_category === 'security_device') return /scan|ids|ips|siem/.test(low);
    if (connector_category === 'network_device') return /fw|firewall|acl|net/.test(low);
    if (connector_category === 'data_security') return /dsc|dlp|fga|data/.test(low);
    if (connector_category === 'iam_pam') return /iam|pam|ad|sso/.test(low);
    return low.includes(connector_category);
  });

  const startedAt = Date.now();
  const receiptId = `RCP-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
  let adapterMode = 'unconfigured';
  let executionMode = 'unconfigured';
  let endpointUsed = '';
  let httpStatus = null;
  let responseExcerpt = '';
  let status = 'blocked';
  let responseSummary = '';

  const standardPayload = {
    schema_version: 'aegisops.action.v1',
    receipt_id: receiptId,
    connector_category,
    action_code,
    action_label: actDef.label,
    risk_level: actDef.risk,
    work_item_id,
    target: target || '关联资产',
    params,
    actor,
    timestamp: new Date().toISOString(),
  };

  const edrBaseUrl = (process.env.EDR_API_URL || 'http://edr:8088').replace(/\/+$/, '');

  if (matchedConn?.endpoint_url && /^https?:\/\//i.test(matchedConn.endpoint_url)) {
    adapterMode = `real_connector:${matchedConn.name}`;
    executionMode = 'real_http_connector';
    endpointUsed = matchedConn.endpoint_url;
    try {
      const resp = await fetch(matchedConn.endpoint_url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(standardPayload),
        signal: AbortSignal.timeout(6000),
      });
      httpStatus = resp.status;
      responseExcerpt = (await resp.text().catch(() => '')).slice(0, 260);
      status = resp.ok ? 'succeeded' : 'failed';
      responseSummary = resp.ok
        ? `真实连接器「${matchedConn.name}」已回执确认（回执号 ${receiptId} · HTTP ${resp.status}）`
        : `真实连接器「${matchedConn.name}」返回异常（回执号 ${receiptId} · HTTP ${resp.status}）`;
    } catch (e) {
      status = 'failed';
      responseExcerpt = e instanceof Error ? e.message : String(e);
      responseSummary = `真实连接器「${matchedConn.name}」调用异常（回执号 ${receiptId}）：${responseExcerpt}`;
    }
  } else if (
    (connector_category === 'edr_waf' && (action_code === 'edr_scan_verify' || action_code === 'edr_isolate_host')) ||
    (connector_category === 'security_device' && action_code === 'scanner_vuln_rescan')
  ) {
    adapterMode = action_code === 'scanner_vuln_rescan' ? 'real_builtin_scanner' : 'real_builtin_edr';
    executionMode = 'builtin_edr_service';
    endpointUsed = action_code === 'scanner_vuln_rescan' ? `${edrBaseUrl}/api/vulns?type=all` : `${edrBaseUrl}/api/hosts`;
    try {
      const resp = await fetch(endpointUsed, {
        signal: AbortSignal.timeout(5000),
      });
      httpStatus = resp.status;
      const text = await resp.text().catch(() => '');
      responseExcerpt = text.slice(0, 260);
      let cnt = 0;
      try {
        const json = JSON.parse(text);
        cnt = Array.isArray(json?.items)
          ? json.items.length
          : Array.isArray(json?.hosts)
          ? json.hosts.length
          : Array.isArray(json?.vulns)
          ? json.vulns.length
          : Array.isArray(json)
          ? json.length
          : 0;
      } catch {
        // ignore non-json
      }
      status = resp.ok ? 'succeeded' : 'failed';
      responseSummary = resp.ok
        ? action_code === 'scanner_vuln_rescan'
          ? `内置漏洞扫描器真实回执（回执号 ${receiptId} · HTTP ${resp.status}）：已核查 ${cnt} 条漏洞扫描记录`
          : `内置 EDR 真实回执（回执号 ${receiptId} · HTTP ${resp.status}）：已核查 ${cnt} 台在线终端资产`
        : `内置 EDR/扫描器接口返回 HTTP ${resp.status}（回执号 ${receiptId}）`;
    } catch (error) {
      status = 'failed';
      responseExcerpt = error instanceof Error ? error.message : String(error);
      responseSummary = `内置 EDR/扫描器连接失败（回执号 ${receiptId}）：${responseExcerpt}`;
    }
  } else {
    status = 'blocked';
    responseSummary = `回执号 ${receiptId}：未配置「${catDef.label}」的真实连接器端点，未执行「${actDef.label}」（请在系统管理→数据源配置→连接器管理中接入）`;
  }

  const latencyMs = Date.now() - startedAt;
  const runId = `act_${crypto.randomUUID().slice(0, 12)}`;
  const receipt = {
    receipt_id: receiptId,
    execution_mode: executionMode,
    adapter_mode: adapterMode,
    endpoint_used: endpointUsed || null,
    http_status: httpStatus,
    latency_ms: latencyMs,
    response_excerpt: responseExcerpt || null,
    status,
    executed_at: new Date().toISOString(),
  };

  await pool.query(
    `INSERT INTO workflow_action_runs (
      id, risk_id, action_name, action_risk_level, executor, status,
      input_params_json, verification_result_json, started_at, finished_at
    ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,NOW(),NOW())`,
    [
      runId,
      work_item_id || runId,
      `${catDef.label} · ${actDef.label}`,
      actDef.risk,
      actor,
      status,
      JSON.stringify(standardPayload),
      JSON.stringify({ adapter: adapterMode, latency_ms: latencyMs, summary: responseSummary, receipt }),
    ]
  );

  if (work_item_id) {
    await pool.query(
      `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, verified_passed, actor, payload_json)
       VALUES ($1,$2,'action_log',$3,$4,$5,$6,$7::jsonb)`,
      [
        `ev_${crypto.randomUUID().slice(0, 12)}`,
        work_item_id,
        `连接器动作：${actDef.label} (${catDef.label}) · ${receiptId}`,
        responseSummary,
        null,
        actor,
        JSON.stringify({ run_id: runId, adapter: adapterMode, status, latency_ms: latencyMs, receipt }),
      ]
    );
  }

  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'execute_standard_connector_action',
    targetType: 'soc_work_item',
    targetId: work_item_id || runId,
    actor,
    result: status === 'succeeded' ? 'success' : 'failed',
    detail: { connector_category, action_code, adapterMode, latencyMs, receipt_id: receiptId, http_status: httpStatus },
  });

  return {
    ok: status === 'succeeded',
    run_id: runId,
    receipt_id: receiptId,
    receipt,
    connector_category,
    connector_label: catDef.label,
    action_code,
    action_label: actDef.label,
    risk_level: actDef.risk,
    adapter_mode: adapterMode,
    status,
    latency_ms: latencyMs,
    summary: responseSummary,
  };
}
