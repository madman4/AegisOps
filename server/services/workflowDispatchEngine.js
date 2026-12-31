import { WORK_ITEM_LIFECYCLES } from './workItemStages.js';
import { inTransaction } from './transaction.js';
import crypto from 'node:crypto';
import { recordPlatformAudit } from './governanceEngine.js';
import { hashPassword } from './authService.js';

export const DEFAULT_STAFF_PASSWORD = process.env.STAFF_DEFAULT_PASSWORD || 'Aegis@2026';

/**
 * Ensures every personnel record in orch_staff has a real, active login account in `users`
 * so assigned tasks can be received and executed directly after logging in.
 */
export async function syncStaffUserAccount(pool, { username, display_name, password = '' }) {
  const cleanUser = String(username || '').trim().toLowerCase();
  const cleanName = String(display_name || cleanUser).trim();
  if (!cleanUser || !/^[a-zA-Z0-9_.-]{2,32}$/.test(cleanUser)) return null;

  const { rows: existing } = await pool.query('SELECT id, username, status FROM users WHERE username = $1 LIMIT 1', [cleanUser]);
  if (existing.length > 0) {
    await pool.query(
      `UPDATE users SET wechat_nickname = COALESCE(NULLIF(wechat_nickname, ''), $2) WHERE id = $1`,
      [existing[0].id, cleanName]
    );
    return { ...existing[0], created: false };
  }

  const pwdHash = hashPassword(password && password.length >= 6 ? password : DEFAULT_STAFF_PASSWORD);
  const userId = `usr_st_${crypto.randomUUID().slice(0, 10)}`;
  const allowedModules = ['overview', 'soar', 'intel', 'assets', 'detect', 'events', 'defense', 'data_sec'];
  const { rows } = await pool.query(
    `INSERT INTO users (id, username, wechat_nickname, password_hash, role, allowed_modules, mfa_sms_enabled, status)
     VALUES ($1, $2, $3, $4, 'analyst', $5::jsonb, FALSE, 'ACTIVE')
     ON CONFLICT (username) DO NOTHING
     RETURNING id, username, status`,
    [userId, cleanUser, cleanName, pwdHash, JSON.stringify(allowedModules)]
  );
  return rows[0] ? { ...rows[0], created: true } : null;
}

/**
 * Classifies a work item into a concrete technical risk subtype for condition matching.
 */
export function classifyWorkItemTechSubtype(item) {
  const blob = `${item.title || ''} ${item.summary || ''} ${item.source_system || ''} ${item.source_ref_type || ''} ${JSON.stringify(item.domain_payload_json || {})}`.toLowerCase();
  if (item.source_ref_type === 'hot_intel') return '情报';
  if (item.domain === 'data_security' || item.item_type === 'data_security_finding') {
    if (/导出|下载|外发|export|dump/.test(blob)) return '数据批量导出';
    if (/基线|baseline|加密|脱敏/.test(blob)) return '数安基线不合规';
    if (/分类|分级|敏感识别/.test(blob)) return '数据分类分级异常';
    return '敏感数据异常访问';
  }
  if (/弱口令|weak.?pass|brute|暴力破解|空口令/.test(blob)) return '弱口令';
  if (/acl|防火墙|策略过粗|0\.0\.0\.0|any.*any/.test(blob)) return 'ACL审计';
  if (/高危端口|端口暴露|port|3389|22|6379|3306/.test(blob)) return '高危端口';
  if (/基线|baseline|配置风险|合规/.test(blob)) return '基线';
  if (/cve-|漏洞|vuln|rce|注入|反序列化|越权/.test(blob)) return '漏洞';
  return '安全审计事件';
}

/**
 * Evaluates a workflow node's configured event attribute conditions against a real work item.
 */
export function evaluateNodeConditions(node, item, techSubtype) {
  const cfg = node?.config || {};
  const reasons = [];
  let matched = true;

  const triggerConds = Array.isArray(cfg.trigger_conditions) ? cfg.trigger_conditions : [];
  if (triggerConds.length > 0) {
    if (triggerConds.includes(techSubtype)) {
      reasons.push(`命中风险子类：${techSubtype}`);
    } else {
      reasons.push(`风险子类(${techSubtype})未在预设触发集合内`);
    }
  }

  const sevMap = { critical: '严重', high: '高危', medium: '中危', low: '低危' };
  const itemSevCn = sevMap[String(item.severity || 'high').toLowerCase()] || '高危';
  const attrSevs = Array.isArray(cfg.attr_severities) ? cfg.attr_severities : [];
  if (attrSevs.length > 0) {
    const sevHit = attrSevs.some((s) => String(s).includes(itemSevCn));
    if (sevHit) {
      reasons.push(`命中风险等级：${itemSevCn}`);
    } else {
      matched = false;
      reasons.push(`未命中等级条件（当前：${itemSevCn}）`);
    }
  }

  const attrAssets = Array.isArray(cfg.attr_assets) ? cfg.attr_assets : [];
  if (attrAssets.length > 0) {
    const payload = item.domain_payload_json || {};
    const hitAttrs = [];
    if (attrAssets.includes('核心资产') && Number(item.risk_factors_json?.asset_criticality_pts || 0) >= 15) hitAttrs.push('核心资产');
    if (attrAssets.includes('外网暴露') && Number(item.risk_factors_json?.exposure_pts || 0) >= 12) hitAttrs.push('外网暴露');
    if (attrAssets.includes('存在公开PoC') && Boolean(payload.has_public_exploit || Number(item.risk_factors_json?.exploitability_pts || 0) >= 12)) hitAttrs.push('存在公开PoC');
    if (attrAssets.includes('KEV在野利用') && Boolean(payload.kev)) hitAttrs.push('KEV在野利用');
    if (attrAssets.includes('指纹命中') && Number(payload.collision_result?.matched_count || 0) > 0) hitAttrs.push('指纹命中');
    reasons.push(hitAttrs.length > 0 ? `命中资产属性：${hitAttrs.join('、')}` : `待核实资产属性：${attrAssets.join('、')}`);
  }

  const attrData = Array.isArray(cfg.attr_data_levels) ? cfg.attr_data_levels : [];
  if (attrData.length > 0) {
    const dl = String(item.domain_payload_json?.data_level || '');
    const dlHit = attrData.some((d) => dl && (dl.includes(d.slice(0, 2)) || d.includes(dl.slice(0, 2))));
    reasons.push(dlHit ? `命中数据敏感级：${dl}` : `数据级别待确认（期望：${attrData.join('、')}）`);
  }

  if (reasons.length === 0) reasons.push(`通用环节放行（${techSubtype} · ${itemSevCn}）`);
  return { matched, tech_subtype: techSubtype, severity_cn: itemSevCn, reasons };
}

export const ACTION_RISK_MATRIX = {
  R0: {
    level: 'R0',
    label: 'R0 只读查询',
    approval: 'none',
    description: '资产/账号/告警/情报查询，自动执行免审批',
  },
  R1: {
    level: 'R1',
    label: 'R1 通知与工单',
    approval: 'none',
    description: 'IM 群通知、工单创建、战报生成，自动执行并审计留痕',
  },
  R2: {
    level: 'R2',
    label: 'R2 低风险策略',
    approval: 'authorized_auto',
    description: '灰度规则、观察模式、漏洞复扫触发，授权后自动执行',
  },
  R3: {
    level: 'R3',
    label: 'R3 高风险处置',
    approval: 'single',
    description: 'EDR 主机隔离、账号冻结、权限回收、生产 WAF 封禁，强制单人安全审批',
  },
  R4: {
    level: 'R4',
    label: 'R4 重大影响操作',
    approval: 'dual',
    description: '核心业务中断、全网段批量封禁、生产库访问阻断，强制双人审批与二次确认',
  },
};

export const STANDARD_ACTION_CATALOG = [
  { code: 'query_asset', name: '查询资产上下文', category: 'data', risk_level: 'R0', connector_type: 'cmdb', idempotent: true, rollbackable: false, params_schema: ['asset_name', 'ip'] },
  { code: 'query_identity', name: '查询账号与权限', category: 'data', risk_level: 'R0', connector_type: 'iam', idempotent: true, rollbackable: false, params_schema: ['username'] },
  { code: 'query_intel', name: '查询威胁情报', category: 'data', risk_level: 'R0', connector_type: 'threat_intel', idempotent: true, rollbackable: false, params_schema: ['cve_id', 'ioc'] },
  { code: 'ai_triage', name: 'AI 辅助研判与评分', category: 'analysis', risk_level: 'R0', connector_type: 'ai_copilot', idempotent: true, rollbackable: false, params_schema: ['work_item_id'] },
  { code: 'notify_im', name: '钉钉 / 企微 / 飞书通知', category: 'integration', risk_level: 'R1', connector_type: 'im', idempotent: true, rollbackable: false, params_schema: ['channel', 'message'] },
  { code: 'create_itsm_ticket', name: '创建 ITSM / Jira 工单', category: 'integration', risk_level: 'R1', connector_type: 'itsm', idempotent: true, rollbackable: false, params_schema: ['project', 'summary'] },
  { code: 'trigger_vuln_rescan', name: '触发漏洞复扫验证', category: 'action', risk_level: 'R2', connector_type: 'scanner', idempotent: true, rollbackable: false, params_schema: ['target_ip', 'cve_id'] },
  { code: 'waf_canary_rule', name: 'WAF 策略灰度调优', category: 'action', risk_level: 'R2', connector_type: 'waf', idempotent: true, rollbackable: true, params_schema: ['rule_id', 'mode'] },
  { code: 'waf_block_ip', name: '生产 WAF 封禁攻击源 IP', category: 'action', risk_level: 'R3', connector_type: 'waf', idempotent: true, rollbackable: true, params_schema: ['src_ip', 'ttl_hours'] },
  { code: 'edr_isolate_host', name: 'EDR 主机网络隔离', category: 'action', risk_level: 'R3', connector_type: 'edr', idempotent: true, rollbackable: true, params_schema: ['hostname', 'ip'] },
  { code: 'iam_freeze_account', name: 'IAM 账号冻结 / 权限回收', category: 'action', risk_level: 'R3', connector_type: 'iam', idempotent: true, rollbackable: true, params_schema: ['username', 'reason'] },
  { code: 'fga_restrict_data', name: 'FGA 数据访问权限阻断', category: 'action', risk_level: 'R3', connector_type: 'data_fga', idempotent: true, rollbackable: true, params_schema: ['actor', 'data_asset'] },
  { code: 'batch_network_block', name: '全网段批量封禁 / 业务熔断', category: 'action', risk_level: 'R4', connector_type: 'firewall', idempotent: true, rollbackable: true, params_schema: ['cidr_list', 'confirm_ticket'] },
];

const DEFAULT_WORKFLOWS = [
  {
    id: 'wf_netsec_6step',
    code: 'WF-NETSEC-6STEP',
    name: '网络安全标准处置流程',
    category: 'netsec_6step',
    description: '覆盖情报、漏洞、基线、弱口令、ACL审计、高危端口、安全审计事件等网络安全技术风险，按 6 步标准流转，每环节可指定人、配置反馈窗口与 SLA 计时器。',
    applicable_domains_json: ['risk_governance', 'security_incident', 'rule_protection'],
    applicable_item_types_json: ['risk_item', 'security_incident', 'detection_finding', 'protection_finding'],
    min_severity: 'low',
    approval_policy: '灰度发布环节需关联流程系统变更单',
    verification_standard: '验证测试通过并完成验收关单',
    rollback_strategy: '灰度异常立即回退至变更前状态',
    nodes_json: [
      { id: 'confirm_scope', category: 'human', node_type: 'confirm_scope', label: '① 分析确认', x: 0, y: 0, risk_level: 'R1', config: { dispatch_mode: 'oncall_role', role_code: 'L1_TRIAGE', assignee_name: '', sla_hours: 4, timer_remind_before_hours: 1, timer_escalate_action: 'notify_im', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '填写影响范围与属实研判结论...', tool_code: 'asset_collision', tool_codes: ['asset_collision', 'im_group'], require_change: false, trigger_conditions: ['情报', '漏洞', '基线', '弱口令', 'ACL审计', '高危端口', '安全审计事件'] } },
      { id: 'design_fix', category: 'human', node_type: 'design_fix', label: '② 制定方案', x: 0, y: 0, risk_level: 'R1', config: { dispatch_mode: 'oncall_role', role_code: 'L2_RESPONDER', assignee_name: '', sla_hours: 8, timer_remind_before_hours: 2, timer_escalate_action: 'notify_im', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '填写具体修复/止血方案及回退预案...', tool_code: 'none', tool_codes: [], require_change: false } },
      { id: 'test_fix', category: 'human', node_type: 'test_fix', label: '③ 测试方案', x: 0, y: 0, risk_level: 'R1', config: { dispatch_mode: 'oncall_role', role_code: 'APP_OWNER', assignee_name: '', sla_hours: 12, timer_remind_before_hours: 2, timer_escalate_action: 'escalate_lead', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '填写具体测试方案、回归步骤与业务兼容性验证结果...', tool_code: 'none', tool_codes: [], require_change: false } },
      { id: 'canary_release', category: 'human', node_type: 'canary_release', label: '④ 灰度发布', x: 0, y: 0, risk_level: 'R3', config: { dispatch_mode: 'oncall_role', role_code: 'NET_POLICY', assignee_name: '', sla_hours: 12, timer_remind_before_hours: 2, timer_escalate_action: 'escalate_lead', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '填写灰度发布范围、变更单号及灰度监控指标...', tool_code: 'itsm_change', tool_codes: ['itsm_change', 'im_group'], require_change: true } },
      { id: 'verifying', category: 'human', node_type: 'verifying', label: '⑤ 验证测试', x: 0, y: 0, risk_level: 'R1', config: { dispatch_mode: 'oncall_role', role_code: 'L2_RESPONDER', assignee_name: '', sla_hours: 8, timer_remind_before_hours: 1, timer_escalate_action: 'notify_im', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '填写自动化扫描器复扫或 EDR 终端核查验证结论...', tool_code: 'scanner_rescan', tool_codes: ['scanner_rescan', 'edr_verify'], require_change: false } },
      { id: 'closed', category: 'human', node_type: 'closed', label: '⑥ 验收关单', x: 0, y: 0, risk_level: 'R1', config: { dispatch_mode: 'oncall_role', role_code: 'L2_RESPONDER', assignee_name: '', sla_hours: 4, timer_remind_before_hours: 1, timer_escalate_action: 'notify_im', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '填写最终验收意见与闭环总结...', tool_code: 'none', tool_codes: ['im_group'], require_change: false } },
    ],
    edges_json: [
      { id: 'e1', source: 'confirm_scope', target: 'design_fix', condition_label: '' },
      { id: 'e2', source: 'design_fix', target: 'test_fix', condition_label: '' },
      { id: 'e3', source: 'test_fix', target: 'canary_release', condition_label: '' },
      { id: 'e4', source: 'canary_release', target: 'verifying', condition_label: '' },
      { id: 'e5', source: 'verifying', target: 'closed', condition_label: '' },
    ],
  },
  {
    id: 'wf_datasec_6step',
    code: 'WF-DATASEC-6STEP',
    name: '数据安全标准处置流程',
    category: 'datasec_6step',
    description: '覆盖敏感数据异常访问、数据批量导出、数安基线不合规与分类分级异常等数据安全风险，按 6 步标准流转，每环节可指定人、配置反馈窗口与 SLA 计时器。',
    applicable_domains_json: ['data_security'],
    applicable_item_types_json: ['data_security_finding'],
    min_severity: 'low',
    approval_policy: '数据权限阻断/变更发布需关联变更单',
    verification_standard: '数据访问复测与基线复核通过后关单',
    rollback_strategy: '误阻断权限可按审计快照快速回滚',
    nodes_json: [
      { id: 'confirm_scope', category: 'human', node_type: 'confirm_scope', label: '① 分析确认', x: 0, y: 0, risk_level: 'R1', config: { dispatch_mode: 'oncall_role', role_code: 'DATA_SEC', assignee_name: '', sla_hours: 2, timer_remind_before_hours: 1, timer_escalate_action: 'notify_im', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '核实涉及的数据资产、敏感分级与异常账号行为...', tool_code: 'none', require_change: false, trigger_conditions: ['敏感数据异常访问', '数据批量导出', '数安基线不合规', '数据分类分级异常'] } },
      { id: 'design_fix', category: 'human', node_type: 'design_fix', label: '② 制定方案', x: 0, y: 0, risk_level: 'R1', config: { dispatch_mode: 'oncall_role', role_code: 'DATA_SEC', assignee_name: '', sla_hours: 4, timer_remind_before_hours: 1, timer_escalate_action: 'notify_im', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '制定权限回收、脱敏/加密或访问阻断止血方案...', tool_code: 'none', require_change: false } },
      { id: 'test_fix', category: 'human', node_type: 'test_fix', label: '③ 测试方案', x: 0, y: 0, risk_level: 'R1', config: { dispatch_mode: 'oncall_role', role_code: 'APP_OWNER', assignee_name: '', sla_hours: 8, timer_remind_before_hours: 2, timer_escalate_action: 'escalate_lead', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '验证脱敏/权限策略对正常业务查询无影响...', tool_code: 'none', require_change: false } },
      { id: 'canary_release', category: 'human', node_type: 'canary_release', label: '④ 灰度发布', x: 0, y: 0, risk_level: 'R3', config: { dispatch_mode: 'oncall_role', role_code: 'DATA_SEC', assignee_name: '', sla_hours: 8, timer_remind_before_hours: 2, timer_escalate_action: 'escalate_lead', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '执行数据访问阻断/脱敏策略灰度上线并关联变更单...', tool_code: 'itsm_change', require_change: true } },
      { id: 'verifying', category: 'human', node_type: 'verifying', label: '⑤ 验证测试', x: 0, y: 0, risk_level: 'R1', config: { dispatch_mode: 'oncall_role', role_code: 'DATA_SEC', assignee_name: '', sla_hours: 4, timer_remind_before_hours: 1, timer_escalate_action: 'notify_im', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '复测异常导出阻断效果与数据安全基线状态...', tool_code: 'connector_dispatch', require_change: false } },
      { id: 'closed', category: 'human', node_type: 'closed', label: '⑥ 验收关单', x: 0, y: 0, risk_level: 'R1', config: { dispatch_mode: 'oncall_role', role_code: 'DATA_SEC', assignee_name: '', sla_hours: 4, timer_remind_before_hours: 1, timer_escalate_action: 'notify_im', auto_dispatch: true, feedback_enabled: true, feedback_placeholder: '确认数据风险已消除并归档审计留痕...', tool_code: 'none', require_change: false } },
    ],
    edges_json: [
      { id: 'e1', source: 'confirm_scope', target: 'design_fix', condition_label: '' },
      { id: 'e2', source: 'design_fix', target: 'test_fix', condition_label: '' },
      { id: 'e3', source: 'test_fix', target: 'canary_release', condition_label: '' },
      { id: 'e4', source: 'canary_release', target: 'verifying', condition_label: '' },
      { id: 'e5', source: 'verifying', target: 'closed', condition_label: '' },
    ],
  },
];

export async function ensureDefaultWorkflows(pool) {
  // Remove legacy seed templates so only the 2 focused workflows (Network Security & Data Security) appear
  await pool.query(
    `DELETE FROM orch_workflows WHERE code IN ('WF-STD-6STEP','WF-VULN-STD','WF-INC-EDR','WF-WAF-TUNING','WF-DSC-EXPORT')`
  );
  for (const wf of DEFAULT_WORKFLOWS) {
    await pool.query(
      `INSERT INTO orch_workflows (
        id, code, name, category, description, applicable_domains_json, applicable_item_types_json,
        min_severity, version, status, approval_policy, verification_standard, rollback_strategy,
        nodes_json, edges_json
      ) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,1,'published',$9,$10,$11,$12::jsonb,$13::jsonb)
      ON CONFLICT (code) DO NOTHING`,
      [
        wf.id,
        wf.code,
        wf.name,
        wf.category,
        wf.description,
        JSON.stringify(wf.applicable_domains_json),
        JSON.stringify(wf.applicable_item_types_json),
        wf.min_severity,
        wf.approval_policy,
        wf.verification_standard,
        wf.rollback_strategy,
        JSON.stringify(wf.nodes_json),
        JSON.stringify(wf.edges_json),
      ]
    );
  }
}

export async function ensureDefaultDispatchDirectory(pool) {
  const { rows } = await pool.query('SELECT COUNT(*)::int AS c FROM orch_org_units');
  if ((rows[0]?.c || 0) === 0) {
    const orgs = [
      { id: 'org_soc', code: 'ORG_SOC', name: '安全运营中心 (SOC)', business_systems: ['核心业务系统', '生产监控域', '应急联动业务域'], lead_name: '张伟', description: '负责 7×24 安全事件研判、应急响应与编排调度' },
      { id: 'org_netsec', code: 'ORG_NETSEC', name: '网络与防护策略组', business_systems: ['边界防护域', '网络边界策略', '暴露面纳管系统'], lead_name: '李明', description: '负责 WAF、防火墙 ACL、边界暴露面与基线治理' },
      { id: 'org_datasec', code: 'ORG_DATASEC', name: '数据安全治理组', business_systems: ['核心数据平台', '上海市卫生健康数据融合平台'], lead_name: '王芳', description: '负责敏感数据分类分级、脱敏加密与异常导出处置' },
      { id: 'org_infra', code: 'ORG_INFRA', name: '基础设施与业务运维组', business_systems: ['生产业务集群', '卫健委和民族宗教局团队'], lead_name: '于灏', description: '负责主机漏洞补丁修复、中间件升级与业务恢复验证' },
    ];
    for (const o of orgs) {
      await pool.query(
        `INSERT INTO orch_org_units (id, code, name, business_systems_json, lead_name, description)
         VALUES ($1,$2,$3,$4::jsonb,$5,$6) ON CONFLICT (code) DO NOTHING`,
        [o.id, o.code, o.name, JSON.stringify(o.business_systems), o.lead_name, o.description]
      );
    }

    const roles = [
      { id: 'role_l1', code: 'L1_TRIAGE', name: 'L1 监测研判工程师', tier: 'L1', org_unit_code: 'ORG_SOC', skills: ['告警研判', 'SIEM', 'ATT&CK'], description: '一线值守与告警初筛' },
      { id: 'role_l2', code: 'L2_RESPONDER', name: 'L2 应急处置工程师', tier: 'L2', org_unit_code: 'ORG_SOC', skills: ['漏洞应急', 'EDR处置', 'SOAR编排'], description: '主导事件遏制与跨组协同' },
      { id: 'role_l3', code: 'L3_EXPERT', name: 'L3 威胁狩猎与取证专家', tier: 'L3', org_unit_code: 'ORG_SOC', skills: ['内存取证', '恶意代码分析', '攻击链回溯'], description: '疑难入侵深度调查与根除' },
      { id: 'role_net', code: 'NET_POLICY', name: '网络策略与 WAF 架构师', tier: 'L2', org_unit_code: 'ORG_NETSEC', skills: ['WAF规则', '防火墙ACL', '流量分析'], description: '防护策略调优与变更审批' },
      { id: 'role_data', code: 'DATA_SEC', name: '数据安全治理专家', tier: 'L2', org_unit_code: 'ORG_DATASEC', skills: ['DLP', 'FGA权限', '数据库审计'], description: '敏感数据异常外发阻断与审计' },
      { id: 'role_app', code: 'APP_OWNER', name: '业务系统运维负责人', tier: 'BIZ', org_unit_code: 'ORG_INFRA', skills: ['补丁升级', 'Kibana/Linux运维', '变更窗口'], description: '业务侧漏洞修复与恢复验收' },
    ];
    for (const r of roles) {
      await pool.query(
        `INSERT INTO orch_roles (id, code, name, tier, org_unit_code, required_skills_json, description)
         VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7) ON CONFLICT (code) DO NOTHING`,
        [r.id, r.code, r.name, r.tier, r.org_unit_code, JSON.stringify(r.skills), r.description]
      );
    }

    const staff = [
      { id: 'st_1', username: 'zhangwei', display_name: '张伟', org_unit_code: 'ORG_SOC', roles: ['L2_RESPONDER'], skills: ['SOAR编排', 'EDR处置', '漏洞应急'], contact: 'zhangwei@aegisops.local' },
      { id: 'st_2', username: 'chenjie', display_name: '陈杰', org_unit_code: 'ORG_SOC', roles: ['L1_TRIAGE'], skills: ['告警研判', 'SIEM', 'ATT&CK'], contact: 'chenjie@aegisops.local' },
      { id: 'st_3', username: 'zhoulin', display_name: '周林', org_unit_code: 'ORG_SOC', roles: ['L3_EXPERT'], skills: ['内存取证', '攻击链回溯'], contact: 'zhoulin@aegisops.local' },
      { id: 'st_4', username: 'liming', display_name: '李明', org_unit_code: 'ORG_NETSEC', roles: ['NET_POLICY'], skills: ['WAF规则', '防火墙ACL'], contact: 'liming@aegisops.local' },
      { id: 'st_5', username: 'wangfang', display_name: '王芳', org_unit_code: 'ORG_DATASEC', roles: ['DATA_SEC'], skills: ['DLP', 'FGA权限', '数据库审计'], contact: 'wangfang@aegisops.local' },
      { id: 'st_6', username: 'yuhao', display_name: '于灏', org_unit_code: 'ORG_INFRA', roles: ['APP_OWNER'], skills: ['补丁升级', 'Linux运维', 'Kibana'], contact: 'yuhao@aegisops.local' },
    ];
    for (const s of staff) {
      await pool.query(
        `INSERT INTO orch_staff (id, username, display_name, org_unit_code, role_codes_json, skills_json, contact)
         VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7) ON CONFLICT DO NOTHING`,
        [s.id, s.username, s.display_name, s.org_unit_code, JSON.stringify(s.roles), JSON.stringify(s.skills), s.contact]
      );
    }

    const schedules = [
      { id: 'sch_1', role_code: 'L1_TRIAGE', org_unit_code: 'ORG_SOC', staff_id: 'st_2', staff_name: '陈杰', backup_staff_name: '张伟', shift_label: '白班/全天值守', escalation_minutes: 15 },
      { id: 'sch_2', role_code: 'L2_RESPONDER', org_unit_code: 'ORG_SOC', staff_id: 'st_1', staff_name: '张伟', backup_staff_name: '周林', shift_label: '主值班 (7×24)', escalation_minutes: 30 },
      { id: 'sch_3', role_code: 'L3_EXPERT', org_unit_code: 'ORG_SOC', staff_id: 'st_3', staff_name: '周林', backup_staff_name: '张伟', shift_label: '专家备勤', escalation_minutes: 60 },
      { id: 'sch_4', role_code: 'NET_POLICY', org_unit_code: 'ORG_NETSEC', staff_id: 'st_4', staff_name: '李明', backup_staff_name: '张伟', shift_label: '工作日 + 紧急响应', escalation_minutes: 30 },
      { id: 'sch_5', role_code: 'DATA_SEC', org_unit_code: 'ORG_DATASEC', staff_id: 'st_5', staff_name: '王芳', backup_staff_name: '张伟', shift_label: '数据安全值守', escalation_minutes: 30 },
      { id: 'sch_6', role_code: 'APP_OWNER', org_unit_code: 'ORG_INFRA', staff_id: 'st_6', staff_name: '于灏', backup_staff_name: '张伟', shift_label: '业务运维值班', escalation_minutes: 60 },
    ];
    for (const sc of schedules) {
      await pool.query(
        `INSERT INTO orch_oncall_schedules (id, role_code, org_unit_code, staff_id, staff_name, backup_staff_name, shift_label, escalation_minutes, active)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,TRUE) ON CONFLICT (id) DO NOTHING`,
        [sc.id, sc.role_code, sc.org_unit_code, sc.staff_id, sc.staff_name, sc.backup_staff_name, sc.shift_label, sc.escalation_minutes]
      );
    }
  }

  // Always ensure all active orch_staff members have real login accounts in `users`
  try {
    const { rows: allStaff } = await pool.query(`SELECT username, display_name FROM orch_staff WHERE status = 'active'`);
    for (const st of allStaff) {
      await syncStaffUserAccount(pool, { username: st.username, display_name: st.display_name });
    }
  } catch (err) {
    console.error('[StaffAccountSync]', err.message);
  }

  // Normalize legacy phantom/placeholder owners in existing tables to active on-call staff
  try {
    const ownerMap = await getActiveRoleOwnerMap(pool);
    const l2 = ownerMap.byRole.L2_RESPONDER || '张伟';
    const l1 = ownerMap.byRole.L1_TRIAGE || '陈杰';
    const ds = ownerMap.byRole.DATA_SEC || '王芳';
    const app = ownerMap.byRole.APP_OWNER || '于灏';
    await pool.query(
      `UPDATE unified_risks SET owner_name = CASE
         WHEN owner_name IN ('数据安全官','平台数据治理') THEN $1
         WHEN owner_name IN ('SOC 值守') THEN $2
         WHEN owner_name IN ('运维值班','Agent采集') THEN $3
         ELSE $4
       END
       WHERE owner_name IN ('数据安全官','平台数据治理','SOC 值守','安全值班','运维值班','安全管理员','Agent采集')`,
      [ds, l1, app, l2]
    ).catch(() => {});
    await pool.query(
      `UPDATE soc_work_items SET owner = CASE
         WHEN owner IN ('数据安全官','平台数据治理') THEN $1
         WHEN owner IN ('SOC 值守') THEN $2
         WHEN owner IN ('运维值班') THEN $3
         ELSE $4
       END
       WHERE owner IN ('数据安全官','平台数据治理','SOC 值守','安全值班','运维值班','安全管理员')`,
      [ds, l1, app, l2]
    ).catch(() => {});
    await pool.query(
      `UPDATE asset_platform_hosts SET owner = $1 WHERE owner IN ('运维值班','Agent采集','平台数据治理')`,
      [app]
    ).catch(() => {});
  } catch (err) {
    console.error('[OwnerNormalize]', err.message);
  }
}

const PHANTOM_OWNERS = new Set([
  '', '待指派', '待认领', '数据安全官', '平台数据治理', 'SOC 值守', '安全值班', '运维值班', '安全管理员', 'Agent采集', 'admin', 'system',
]);
const GENERIC_OWNER_RE = /值守|值班|安全官|管理员|治理|平台|中心|团队|部门|默认|采集/;

export async function getActiveRoleOwnerMap(pool) {
  const byRole = {
    L1_TRIAGE: '陈杰',
    L2_RESPONDER: '张伟',
    L3_EXPERT: '周林',
    NET_POLICY: '李明',
    DATA_SEC: '王芳',
    APP_OWNER: '于灏',
  };
  const validNames = new Set(Object.values(byRole));
  try {
    const [schedRes, staffRes] = await Promise.all([
      pool.query(`SELECT role_code, staff_name FROM orch_oncall_schedules WHERE active = TRUE ORDER BY id ASC`),
      pool.query(`SELECT display_name, role_codes_json FROM orch_staff WHERE status = 'active' ORDER BY id ASC`),
    ]);
    for (const s of staffRes.rows || []) {
      if (s.display_name) validNames.add(String(s.display_name).trim());
      const codes = Array.isArray(s.role_codes_json) ? s.role_codes_json : [];
      for (const c of codes) {
        if (c && s.display_name && !byRole[c]) byRole[c] = String(s.display_name).trim();
      }
    }
    for (const sc of schedRes.rows || []) {
      if (sc.role_code && sc.staff_name) {
        byRole[sc.role_code] = String(sc.staff_name).trim();
        validNames.add(String(sc.staff_name).trim());
      }
    }
  } catch {
    // Fallback to default seeded directory
  }

  const resolveOwner = (rawOwner, fallbackRole = 'L2_RESPONDER') => {
    const clean = String(rawOwner || '').trim();
    if (clean && validNames.has(clean)) return clean;
    if (clean === '数据安全官' || clean === '平台数据治理') return byRole.DATA_SEC || '王芳';
    if (clean === 'SOC 值守') return byRole.L1_TRIAGE || '陈杰';
    if (clean === '运维值班' || clean === 'Agent采集') return byRole.APP_OWNER || '于灏';
    if (clean && !PHANTOM_OWNERS.has(clean) && !GENERIC_OWNER_RE.test(clean)) return clean;
    return byRole[fallbackRole] || byRole.L2_RESPONDER || '张伟';
  };

  return { byRole, validNames, resolveOwner };
}

export async function listWorkflows(pool) {
  await ensureDefaultWorkflows(pool);
  const { rows } = await pool.query('SELECT * FROM orch_workflows ORDER BY created_at ASC');
  return { items: rows, action_catalog: STANDARD_ACTION_CATALOG, risk_matrix: ACTION_RISK_MATRIX };
}

export async function saveWorkflow(pool, payload = {}, actor = 'admin') {
  await ensureDefaultWorkflows(pool);
  const isUpdate = Boolean(payload.id);
  const id = payload.id || `wf_${crypto.randomUUID().slice(0, 12)}`;
  const code = String(payload.code || `WF-${Date.now().toString().slice(-6)}`).trim().toUpperCase();
  const name = String(payload.name || '新建可视化编排预案').trim();
  const nodes = Array.isArray(payload.nodes_json) ? payload.nodes_json : [];
  const edges = Array.isArray(payload.edges_json) ? payload.edges_json : [];
  if (nodes.length && nodes.every(node => node.category === 'human') &&
      (nodes.at(-2)?.node_type !== 'verifying' || nodes.at(-1)?.node_type !== 'closed')) {
    invalid('人工处置流程必须以验证、关单两个环节结束');
  }

  if (isUpdate) {
    const { rows: cur } = await pool.query('SELECT version FROM orch_workflows WHERE id = $1', [id]);
    const nextVersion = payload.bump_version ? (cur[0]?.version || 1) + 1 : cur[0]?.version || 1;
    const { rows } = await pool.query(
      `UPDATE orch_workflows SET
        name = $2, category = $3, description = $4, min_severity = $5, status = $6,
        approval_policy = $7, verification_standard = $8, rollback_strategy = $9,
        nodes_json = $10::jsonb, edges_json = $11::jsonb, version = $12, updated_at = NOW()
       WHERE id = $1 RETURNING *`,
      [
        id,
        name,
        payload.category || 'vuln_remediation',
        payload.description || '',
        payload.min_severity || 'medium',
        payload.status || 'published',
        payload.approval_policy || 'R3单人审批 / R4双人审批',
        payload.verification_standard || '',
        payload.rollback_strategy || '',
        JSON.stringify(nodes),
        JSON.stringify(edges),
        nextVersion,
      ]
    );
    await recordPlatformAudit(pool, {
      module: 'orchestration',
      action: 'update_workflow',
      targetType: 'orch_workflow',
      targetId: id,
      actor,
      result: 'success',
      detail: { name, version: nextVersion, node_count: nodes.length },
    });
    return rows[0];
  }

  const { rows } = await pool.query(
    `INSERT INTO orch_workflows (
      id, code, name, category, description, min_severity, status,
      approval_policy, verification_standard, rollback_strategy, nodes_json, edges_json, created_by
    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13) RETURNING *`,
    [
      id,
      code,
      name,
      payload.category || 'vuln_remediation',
      payload.description || '',
      payload.min_severity || 'medium',
      payload.status || 'draft',
      payload.approval_policy || 'R3单人审批 / R4双人审批',
      payload.verification_standard || '复测验证通过并留存证据',
      payload.rollback_strategy || '支持回滚或补偿',
      JSON.stringify(nodes),
      JSON.stringify(edges),
      actor,
    ]
  );
  return rows[0];
}

export async function getDispatchDirectory(pool) {
  await ensureDefaultDispatchDirectory(pool);
  const [orgs, roles, staff, schedules] = await Promise.all([
    pool.query('SELECT * FROM orch_org_units ORDER BY created_at ASC'),
    pool.query('SELECT * FROM orch_roles ORDER BY tier ASC, code ASC'),
    pool.query(
      `SELECT s.*,
              (u.id IS NOT NULL) AS account_linked,
              u.status AS account_status,
              u.role AS account_role,
              u.last_login_at AS account_last_login_at
       FROM orch_staff s
       LEFT JOIN users u ON LOWER(u.username) = LOWER(s.username)
       ORDER BY s.created_at ASC`
    ),
    pool.query('SELECT * FROM orch_oncall_schedules ORDER BY created_at ASC'),
  ]);
  return {
    org_units: orgs.rows,
    roles: roles.rows,
    staff: staff.rows.map((st) => ({
      ...st,
      account_linked: Boolean(st.account_linked),
      default_password_hint: DEFAULT_STAFF_PASSWORD,
    })),
    schedules: schedules.rows,
  };
}

export async function saveOrchStaffMember(pool, payload = {}, actor = 'admin') {
  await ensureDefaultDispatchDirectory(pool);
  const displayName = String(payload.display_name || '').trim();
  if (!displayName) throw new Error('人员姓名不能为空');
  const username =
    String(payload.username || '').trim() ||
    `u_${Date.now().toString(36)}_${crypto.randomUUID().slice(0, 4)}`;
  const orgCode = String(payload.org_unit_code || 'ORG_SOC').trim();
  const roleCodes = Array.isArray(payload.role_codes)
    ? payload.role_codes
    : payload.role_code
    ? [String(payload.role_code).trim()]
    : ['L2_RESPONDER'];
  const skills = Array.isArray(payload.skills)
    ? payload.skills
    : String(payload.skills || '')
        .split(/[,，、]/)
        .map((s) => s.trim())
        .filter(Boolean);
  const contact = String(payload.contact || '').trim();
  const id = payload.id || `st_${crypto.randomUUID().slice(0, 10)}`;

  const { rows } = await pool.query(
    `INSERT INTO orch_staff (id, username, display_name, org_unit_code, role_codes_json, skills_json, contact, status)
     VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,'active')
     ON CONFLICT (id) DO UPDATE SET
       username = CASE WHEN $9 THEN EXCLUDED.username ELSE orch_staff.username END,
       display_name = EXCLUDED.display_name,
       org_unit_code = EXCLUDED.org_unit_code,
       role_codes_json = EXCLUDED.role_codes_json,
       skills_json = EXCLUDED.skills_json,
       contact = EXCLUDED.contact
     RETURNING *`,
    [id, username, displayName, orgCode, JSON.stringify(roleCodes), JSON.stringify(skills), contact, payload.username !== undefined]
  );

  // Sync on-call schedule according to is_oncall flag
  if (payload.is_oncall === true) {
    const schId = `sch_${id}`;
    await pool.query(
      `INSERT INTO orch_oncall_schedules (id, role_code, org_unit_code, staff_id, staff_name, backup_staff_name, shift_label, escalation_minutes, active)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,TRUE)
       ON CONFLICT (id) DO UPDATE SET
         role_code = EXCLUDED.role_code,
         org_unit_code = EXCLUDED.org_unit_code,
         staff_name = EXCLUDED.staff_name,
         backup_staff_name = EXCLUDED.backup_staff_name,
         shift_label = EXCLUDED.shift_label,
         escalation_minutes = EXCLUDED.escalation_minutes,
         active = TRUE`,
      [
        schId,
        roleCodes[0] || 'L2_RESPONDER',
        orgCode,
        id,
        displayName,
        String(payload.backup_staff_name || '张伟').trim(),
        String(payload.shift_label || '主值班 (7×24)').trim(),
        Number(payload.escalation_minutes) || 30,
      ]
    );
  } else if (payload.is_oncall === false) {
    await pool.query('DELETE FROM orch_oncall_schedules WHERE staff_id = $1', [id]);
  }

  // Automatically create/sync a real login account in `users` for this staff member
  const linkedAccount = await syncStaffUserAccount(pool, {
    username,
    display_name: displayName,
    password: String(payload.password || ''),
  });

  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'save_dispatch_staff',
    targetType: 'orch_staff',
    targetId: id,
    actor,
    result: 'success',
    detail: { display_name: displayName, username, org_unit_code: orgCode, role_codes: roleCodes, account_linked: Boolean(linkedAccount) },
  });
  return {
    ...rows[0],
    account_linked: Boolean(linkedAccount),
    default_password_hint: DEFAULT_STAFF_PASSWORD,
  };
}

export async function deleteOrchStaffMember(pool, id, actor = 'admin') {
  await pool.query('DELETE FROM orch_oncall_schedules WHERE staff_id = $1', [id]);
  const { rowCount } = await pool.query('DELETE FROM orch_staff WHERE id = $1', [id]);
  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'delete_dispatch_staff',
    targetType: 'orch_staff',
    targetId: id,
    actor,
    result: 'success',
  });
  return { ok: rowCount > 0 };
}

export async function toggleOrchSchedule(pool, scheduleId, active) {
  const { rows } = await pool.query(
    'UPDATE orch_oncall_schedules SET active = $2 WHERE id = $1 RETURNING *',
    [scheduleId, Boolean(active)]
  );
  return rows[0] || null;
}

export async function saveOrchOrgUnit(pool, payload = {}, actor = 'admin') {
  const name = String(payload.name || '').trim();
  if (!name) throw new Error('组织/团队名称不能为空');
  const code = String(payload.code || `ORG_${Date.now().toString(36).toUpperCase().slice(-5)}`).trim().toUpperCase();
  const id = payload.id || `org_${crypto.randomUUID().slice(0, 10)}`;
  const businessSystems = Array.isArray(payload.business_systems)
    ? payload.business_systems
    : String(payload.business_systems || '')
        .split(/[,，、]/)
        .map((s) => s.trim())
        .filter(Boolean);
  const { rows } = await pool.query(
    `INSERT INTO orch_org_units (id, code, name, business_systems_json, lead_name, description)
     VALUES ($1,$2,$3,$4::jsonb,$5,$6)
     ON CONFLICT (code) DO UPDATE SET
       name = EXCLUDED.name,
       business_systems_json = EXCLUDED.business_systems_json,
       lead_name = EXCLUDED.lead_name,
       description = EXCLUDED.description
     RETURNING *`,
    [id, code, name, JSON.stringify(businessSystems), String(payload.lead_name || '').trim(), String(payload.description || '').trim()]
  );
  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'save_dispatch_org',
    targetType: 'orch_org_unit',
    targetId: id,
    actor,
    result: 'success',
    detail: { code, name },
  });
  return rows[0];
}

export async function saveOrchRole(pool, payload = {}, actor = 'admin') {
  const name = String(payload.name || '').trim();
  if (!name) throw new Error('角色名称不能为空');
  const code = String(payload.code || `ROLE_${Date.now().toString(36).toUpperCase().slice(-5)}`).trim().toUpperCase();
  const id = payload.id || `role_${crypto.randomUUID().slice(0, 10)}`;
  const skills = Array.isArray(payload.required_skills)
    ? payload.required_skills
    : String(payload.required_skills || '')
        .split(/[,，、]/)
        .map((s) => s.trim())
        .filter(Boolean);
  const { rows } = await pool.query(
    `INSERT INTO orch_roles (id, code, name, tier, org_unit_code, required_skills_json, description)
     VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7)
     ON CONFLICT (code) DO UPDATE SET
       name = EXCLUDED.name,
       tier = EXCLUDED.tier,
       org_unit_code = EXCLUDED.org_unit_code,
       required_skills_json = EXCLUDED.required_skills_json,
       description = EXCLUDED.description
     RETURNING *`,
    [
      id,
      code,
      name,
      String(payload.tier || 'L2').trim(),
      String(payload.org_unit_code || 'ORG_SOC').trim(),
      JSON.stringify(skills),
      String(payload.description || '').trim(),
    ]
  );
  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'save_dispatch_role',
    targetType: 'orch_role',
    targetId: id,
    actor,
    result: 'success',
    detail: { code, name },
  });
  return rows[0];
}

export async function bindStaffMembers(pool, { mode, target_code, staff_ids = [] } = {}, actor = 'admin') {
  if (!target_code) throw new Error('缺少目标组织或角色编码');
  const selectedSet = new Set((staff_ids || []).map(String));

  if (mode === 'org') {
    // Assign selected staff to this org_unit_code
    for (const sid of selectedSet) {
      await pool.query('UPDATE orch_staff SET org_unit_code = $1 WHERE id = $2', [target_code, sid]);
      await pool.query('UPDATE orch_oncall_schedules SET org_unit_code = $1 WHERE staff_id = $2', [target_code, sid]);
    }
  } else if (mode === 'role') {
    const { rows: allStaff } = await pool.query('SELECT id, role_codes_json FROM orch_staff');
    for (const st of allStaff) {
      const curRoles = Array.isArray(st.role_codes_json) ? st.role_codes_json.map(String) : [];
      const hasRole = curRoles.includes(target_code);
      const shouldHave = selectedSet.has(st.id);
      if (shouldHave && !hasRole) {
        await pool.query('UPDATE orch_staff SET role_codes_json = $1::jsonb WHERE id = $2', [
          JSON.stringify([...curRoles, target_code]),
          st.id,
        ]);
      } else if (!shouldHave && hasRole) {
        await pool.query('UPDATE orch_staff SET role_codes_json = $1::jsonb WHERE id = $2', [
          JSON.stringify(curRoles.filter((r) => r !== target_code)),
          st.id,
        ]);
      }
    }
  }

  await recordPlatformAudit(pool, {
    module: 'orchestration',
    action: 'bind_dispatch_staff',
    targetType: mode === 'org' ? 'orch_org_unit' : 'orch_role',
    targetId: target_code,
    actor,
    result: 'success',
    detail: { mode, target_code, count: selectedSet.size },
  });
  return { ok: true, count: selectedSet.size };
}

export async function resolveAutoDispatch(pool, { business_system = '', domain = 'risk_governance', role_code = '', severity = 'high' } = {}) {
  await ensureDefaultDispatchDirectory(pool);
  const dir = await getDispatchDirectory(pool);

  // 1. Match Org Unit by business_system or domain
  let matchedOrg = dir.org_units.find((o) =>
    (o.business_systems_json || []).some((bs) => business_system && String(bs).toLowerCase().includes(business_system.toLowerCase()))
  );
  if (!matchedOrg) {
    const domainToOrg = {
      risk_governance: 'ORG_INFRA',
      security_incident: 'ORG_SOC',
      rule_protection: 'ORG_NETSEC',
      data_security: 'ORG_DATASEC',
    };
    matchedOrg = dir.org_units.find((o) => o.code === domainToOrg[domain]);
  }

  // 2. Match Role
  const domainToRole = {
    risk_governance: severity === 'critical' ? 'L2_RESPONDER' : 'APP_OWNER',
    security_incident: severity === 'critical' ? 'L3_EXPERT' : 'L2_RESPONDER',
    rule_protection: 'NET_POLICY',
    data_security: 'DATA_SEC',
  };
  const targetRoleCode = role_code || domainToRole[domain] || 'L2_RESPONDER';
  const matchedRole = dir.roles.find((r) => r.code === targetRoleCode);

  // 3. Match Active On-Call Schedule
  const matchedSchedule = dir.schedules.find(schedule => schedule.active &&
    schedule.role_code === matchedRole?.code && schedule.org_unit_code === matchedOrg?.code &&
    dir.staff.some(st => st.status === 'active' && st.id === schedule.staff_id &&
      st.org_unit_code === schedule.org_unit_code && st.role_codes_json.includes(schedule.role_code)));

  return {
    business_system: business_system || '默认业务域',
    org_unit: matchedOrg ? { code: matchedOrg.code, name: matchedOrg.name, lead: matchedOrg.lead_name } : null,
    role: matchedRole ? { code: matchedRole.code, name: matchedRole.name, tier: matchedRole.tier } : null,
    assignee: matchedSchedule?.staff_name || '待认领',
    backup_assignee: matchedSchedule?.backup_staff_name || '值班主管',
    escalation_minutes: matchedSchedule?.escalation_minutes || 30,
    route_trace: [
      `业务归属：${business_system || domain}`,
      `匹配组织：${matchedOrg?.name || 'SOC'}`,
      `匹配角色：${matchedRole?.name || targetRoleCode}`,
      `值班派单：${matchedSchedule?.staff_name || '待认领'}（超时 ${matchedSchedule?.escalation_minutes || 30}m 升级至 ${matchedSchedule?.backup_staff_name || '主管'}）`,
    ],
  };
}

function invalid(message) {
  throw Object.assign(new Error(message), { status: 409 });
}

// Only advance after durable completion of the current node.
async function advance(pool, wf, workItem, runId, actor, logs, dryRun) {
  const work_item_id = workItem?.id;
  for (const node of wf.nodes_json.slice(logs.length)) {
    const startedAt = new Date().toISOString();
    const riskLevel = node.risk_level || 'R0';
    const isHighRisk = ['R3', 'R4'].includes(riskLevel);
    const log = {node_id: node.id, label: node.label, category: node.category,
      risk_level: riskLevel, started_at: startedAt};
    if (dryRun) {
      logs.push({...log, status: 'simulated', output: '仅预览，未执行'});
      continue;
    }
    if (node.category === 'action' && isHighRisk) {
      // Create real approval_records gate (R3 single, R4 dual)
      const approvalId = `apr_${crypto.randomUUID().slice(0, 12)}`;
      const actionRunId = `act_${crypto.randomUUID().slice(0, 12)}`;
      const approverHint = node.config?.approver_name
        ? `指定审批人：${node.config.approver_name}${riskLevel === 'R4' && node.config?.second_approver_name ? ` + ${node.config.second_approver_name}` : ''}`
        : riskLevel === 'R4'
        ? '双人审批（安全负责人 + 业务负责人）'
        : '安全负责人审批';
      await pool.query(
        `INSERT INTO approval_records (
          id, target_type, target_id, action_name, action_risk_level, requester, approver, status,
          params_snapshot_json, precheck_result_json, comment
        ) VALUES ($1,'orch_workflow_run',$2,$3,$4,$5,$6,'pending',$7::jsonb,$8::jsonb,$9)`,
        [
          approvalId,
          runId,
          node.label || node.node_type,
          riskLevel,
          actor,
          node.config?.approver_name || '',
          JSON.stringify({
            workflow_id: wf.id,
            node_id: node.id,
            work_item_id,
            dual_approval: riskLevel === 'R4',
            approver_name: node.config?.approver_name || '',
            second_approver_name: node.config?.second_approver_name || '',
          }),
          JSON.stringify({ precheck: 'passed', mode: approverHint }),
          `${wf.name} 触发 ${riskLevel} 高风险动作（${approverHint}）`,
        ]
      );
      await pool.query(
        `INSERT INTO workflow_action_runs (
          id, approval_id, risk_id, action_name, action_risk_level, executor, status,
          input_params_json, precheck_result_json, started_at
        ) VALUES ($1,$2,$3,$4,$5,$6,'pending_approval',$7::jsonb,$8::jsonb,NOW())`,
        [
          actionRunId,
          approvalId,
          work_item_id || runId,
          node.label || node.node_type,
          riskLevel,
          actor,
          JSON.stringify({ node_type: node.node_type, workflow_run_id: runId }),
          JSON.stringify({ gate: riskLevel, requires_dual: riskLevel === 'R4' }),
        ]
      );

      logs.push({
        node_id: node.id,
        label: node.label,
        category: node.category,
        risk_level: riskLevel,
        status: 'waiting_approval',
        approval_id: approvalId,
        action_run_id: actionRunId,
        started_at: startedAt,

        output: `触发 ${riskLevel} 安全审批门禁（${approverHint} · 审批单 ${approvalId}），流程暂停等待放行`,
      });
      return 'waiting_approval';
    }

    if (node.category === 'human') {
      const route = await resolveAutoDispatch(pool, {...workItem, role_code: node.config?.role_code});
      const assignee = node.config?.dispatch_mode === 'fixed' ? node.config.assignee_name : route.assignee;
      const taskId = 'tsk_' + crypto.randomUUID();
      await pool.query(
        `INSERT INTO orch_tasks (id, task_no, work_item_id, title, task_type, department, role_code,
          assignee, status, priority, note, sla_due_at)
         VALUES ($1,$2,$3,$4,'workflow_task',$5,$6,$7,'pending',$8,$9,NOW()+$10*INTERVAL '1 hour')`,
        [taskId, 'TSK-'+crypto.randomUUID().slice(0,12), work_item_id, node.label,
          route.org_unit?.name || workItem.department, node.config?.role_code || '',
          assignee || '待认领', workItem.severity, runId, Number(node.config?.sla_hours) || 8]);
      logs.push({...log, status:'waiting_task', task_id:taskId, output:`等待人工办理：${assignee || '待认领'}`});
      return 'waiting_task';
    }
    // A configured URL alone does not implement the action contract.
    logs.push({...log, status:'blocked', output:'没有绑定可执行的节点适配器，未发送请求，请转人工处理'});
    return 'blocked';
  }
  return dryRun ? 'simulated' : 'succeeded';
}

export function executeWorkflowRun(pool, workflowId, {work_item_id = '', trigger_mode = 'manual'} = {}, actor = 'admin') {
  return inTransaction(pool, async client => {
    const {rows:[wf]} = await client.query('SELECT * FROM orch_workflows WHERE id = $1 FOR SHARE', [workflowId]);
    const dryRun = trigger_mode === 'test_dry_run';
    if (!wf?.nodes_json?.length || (!dryRun && wf.status !== 'published')) invalid('请选择有节点的已发布流程');
    const {rows:[item]} = await client.query('SELECT * FROM soc_work_items WHERE id = $1 FOR UPDATE', [work_item_id]);
    if (!dryRun && (!item || ['closed','verified','accepted_risk','false_positive','merged','escalated'].includes(item.status))) invalid('请选择有效的未结束事项');
    if (!dryRun) {
      const pending = await client.query(`SELECT id FROM orch_workflow_runs WHERE workflow_id=$1 AND work_item_id=$2
        AND status IN ('waiting_task','waiting_approval','running')`, [workflowId, work_item_id]);
      if (pending.rows.length) invalid('该事项已有待处理实例');
    }
    const id = 'run_'+crypto.randomUUID();
    const logs = [];
    const status = await advance(client,wf,item,id,actor,logs,dryRun);
    const {rows:[run]} = await client.query(
      `INSERT INTO orch_workflow_runs (id,run_no,workflow_id,workflow_name,workflow_version,work_item_id,
        status,trigger_mode,current_node_id,node_logs_json,started_by,finished_at,context_vars_json)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13::jsonb) RETURNING *`,
      [id,'RUN-'+crypto.randomUUID().slice(0,12),wf.id,wf.name,wf.version,work_item_id,status,
        dryRun ? 'test_dry_run' : 'manual', dryRun ? '' : logs.at(-1).node_id,JSON.stringify(logs),actor,
        dryRun ? new Date() : null, JSON.stringify({nodes:wf.nodes_json})]);
    if (!dryRun) await client.query('UPDATE orch_workflows SET run_count=run_count+1 WHERE id=$1',[wf.id]);
    return run;
  });
}

export function batchExecuteWorkflow(pool, ...args) {
  return inTransaction(pool, client => dispatchBatch(client, ...args));
}

async function resolveStages(pool, wf) {
  const dir = await getDispatchDirectory(pool);
  const nodes = Array.isArray(wf.nodes_json) ? wf.nodes_json : [];

  if (!nodes.length || wf.status !== 'published') invalid('批量分派仅支持已发布的流程');
  // Resolve each stage's concrete assignee from config (fixed person or active on-call for role)
  const stagePlan = Object.create(null);
  const resolvedStages = [];
  for (const node of nodes) {
    const isFixed = node.config?.dispatch_mode === 'fixed';
    let assignee = isFixed ? String(node.config.assignee_name || '').trim() : '';
    const roleCode = node.config?.role_code || (wf.category === 'datasec_6step' ? 'DATA_SEC' : 'L2_RESPONDER');
    if (!isFixed) {
      const member =
        dir.staff.find(
          (st) =>
            st.status === 'active' &&
            st.role_codes_json.includes(roleCode) &&
            dir.schedules.some((sc) => sc.active && sc.staff_id === st.id && sc.role_code === roleCode)
        ) ||
        dir.staff.find((st) => st.status === 'active' && st.role_codes_json.includes(roleCode));
      if (!member) invalid(`角色 ${roleCode} 没有在岗人员`);
      assignee = member.display_name;
    }
    if (isFixed) {
      const matches = dir.staff.filter(st => st.display_name === assignee);
      if (!assignee || matches.length !== 1 || matches[0].status !== 'active') invalid('指定人员不存在、重名或已停用');
    }
    const stageKey = node.node_type || node.id;
    if (!/^[a-z0-9_-]+$/i.test(stageKey) || Object.hasOwn(stagePlan,stageKey) || Object.hasOwn(Object.prototype,stageKey)) invalid('环节标识重复或无效');
    const entry = {
      stage_key: stageKey,
      label: node.label,
      category: node.category || 'human',
      assignee,
      role_code: isFixed ? '' : roleCode,
      dispatch_mode: isFixed ? 'fixed' : 'oncall_role',
      sla_hours: Number(node.config?.sla_hours) || 8,
      timer_remind_before_hours: Number(node.config?.timer_remind_before_hours) || 1,
      timer_escalate_action: String(node.config?.timer_escalate_action || 'notify_im'),
      require_change: Boolean(node.config?.require_change) || stageKey === 'canary_release',
      auto_dispatch: node.config?.auto_dispatch !== false,
      feedback_enabled: node.config?.feedback_enabled !== false,
      feedback_placeholder: String(node.config?.feedback_placeholder || '').trim(),
      tool_code: String(node.config?.tool_code || 'none'),
      tool_codes: Array.isArray(node.config?.tool_codes)
        ? node.config.tool_codes
        : node.config?.tool_code && node.config.tool_code !== 'none'
        ? [node.config.tool_code]
        : [],
    };
    stagePlan[stageKey] = entry;
    resolvedStages.push(entry);
  }
  if (resolvedStages.at(-2)?.stage_key !== 'verifying' || resolvedStages.at(-1)?.stage_key !== 'closed') {
    invalid('流程必须以验证、关单两个环节结束');
  }
  return {stagePlan, resolvedStages};
}

function matchesWorkflow(wf, item) {
  const category = item.source_ref_type === 'hot_intel' ? 'intel' :
    item.domain === 'data_security' || item.item_type === 'data_security_finding' ? 'datasec' : 'netsec';
  const allowed = wf.nodes_json?.[0]?.config?.event_major_categories;
  const levels = ['low','medium','high','critical'];
  return (!allowed?.length || allowed.includes(category)) &&
    (!wf.applicable_domains_json?.length || wf.applicable_domains_json.includes(item.domain)) &&
    (!wf.applicable_item_types_json?.length || wf.applicable_item_types_json.includes(item.item_type)) &&
    levels.indexOf(item.severity) >= levels.indexOf(wf.min_severity);
}

async function dispatchBatch(pool, workflowId, { work_item_ids = [] } = {}, actor = 'admin') {
  await ensureDefaultWorkflows(pool);
  const { rows: wfRows } = await pool.query('SELECT * FROM orch_workflows WHERE id = $1', [workflowId]);
  const wf = wfRows[0];
  if (!wf) throw new Error('未找到指定编排场景');

  const ids = Array.isArray(work_item_ids) ? [...new Set(work_item_ids.filter(Boolean))].sort() : [];
  if (ids.length === 0) throw new Error('请至少勾选一条待编排的单子');

  const {stagePlan, resolvedStages} = await resolveStages(pool, wf);
  const planSummary = resolvedStages.map((s) => `${s.label}:${s.assignee}`).join(' → ');
  const results = [];

  for (const itemId of ids) {
    const { rows: wiRows } = await pool.query('SELECT * FROM soc_work_items WHERE id = $1 FOR UPDATE', [itemId]);
    const item = wiRows[0];
    if (!item || ['closed','verified','accepted_risk','false_positive','merged','escalated'].includes(item.status)) invalid('存在无效或已结束事项，请刷新重选');

    if (!matchesWorkflow(wf,item)) invalid('事项不符合编排的事件大类、适用范围或最低风险等级');
    const curPayload =
      item.domain_payload_json && typeof item.domain_payload_json === 'object' ? item.domain_payload_json : {};
    // The standard template maps onto the domain lifecycle. Custom plans retain their order.
    const defaults = WORK_ITEM_LIFECYCLES[item.item_type].filter(st => st.key !== 'false_positive');
    const ordered = wf.category === 'standard_6step' && item.item_type !== 'risk_item'
      ? defaults : resolvedStages.map(stage => ({key:stage.stage_key,label:stage.label,closed:stage.stage_key==='closed'}));
    if (ordered.at(-2)?.key !== 'verifying' || ordered.at(-1)?.key !== 'closed') invalid('流程必须以验证、关单两个环节结束');
    if (curPayload.stage_records?.verifying && curPayload.orchestrated_workflow_id !== wf.id) invalid('复测期间不能切换流程');
    const plan = Object.fromEntries(ordered.map((stage,index) => [stage.key,{
      ...(stagePlan[stage.key] || resolvedStages[index] || resolvedStages[0]),
      stage_key:stage.key,label:stage.label,
      require_change:stagePlan[stage.key]?.require_change || stage.key==='canary_release',
    }]));
    if (curPayload.stage_records && curPayload.ordered_stages &&
        JSON.stringify(curPayload.ordered_stages.map(st=>st.key)) !== JSON.stringify(ordered.map(st=>st.key))) {
      invalid('已开始办理的事项不能更换环节顺序');
    }
    const current = ordered.map(st => plan[st.key]).find(stage => !curPayload.stage_records?.[stage.stage_key]?.completed);
    if (!current) invalid('所选事项已完成全部环节');
    const firstAssignee = current.assignee;
    const nextPayload = {
      ...curPayload,
      orchestrated_workflow_id: wf.id,
      orchestrated_workflow_name: wf.name,
      stage_plan: plan,
      ordered_stages: ordered,
    };

    await pool.query(
      `UPDATE soc_work_items
       SET owner = $2, domain_payload_json = $3::jsonb, updated_at = NOW()
       WHERE id = $1`,
      [itemId, firstAssignee, JSON.stringify(nextPayload)]
    );

    await pool.query(
      `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, actor)
       VALUES ($1,$2,'action_log',$3,$4,$5)`,
      [
        `ev_${crypto.randomUUID().slice(0, 12)}`,
        itemId,
        `批量编排分派：${wf.name}`,
        `已自动指定各环节处理人：${planSummary}`,
        actor,
      ]
    );

    const existing = await pool.query(`UPDATE orch_tasks SET assignee=$2, title=$3, role_code=$4,
        sla_due_at=COALESCE(sla_due_at,NOW()+$5*INTERVAL '1 hour')
        WHERE work_item_id=$1 AND task_type='stage_dispatch' AND status='pending' RETURNING id`,
      [itemId,firstAssignee,current.label,current.role_code,current.sla_hours]);
    if (current.auto_dispatch === false) {
      await pool.query("UPDATE orch_tasks SET status='rejected',updated_at=NOW() WHERE work_item_id=$1 AND task_type='stage_dispatch' AND status='pending'",[itemId]);
    } else if (!existing.rows.length) await pool.query(
      `INSERT INTO orch_tasks (id,task_no,work_item_id,title,task_type,role_code,assignee,status,priority,sla_due_at)
       VALUES ($1,$2,$3,$4,'stage_dispatch',$5,$6,'pending',$7,NOW()+$8*INTERVAL '1 hour')`,
      ['tsk_'+crypto.randomUUID(),'TSK-'+crypto.randomUUID().slice(0,12),itemId,current.label,current.role_code,firstAssignee,item.severity,current.sla_hours]);

    results.push({
      work_item_id: item.id,
      item_no: item.item_no,
      title: item.title,
      owner: firstAssignee,
      stages_assigned: ordered.length,
    });
  }

  const runId = `run_${crypto.randomUUID().slice(0, 12)}`;
  const runNo = `BATCH-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomUUID().slice(0, 4).toUpperCase()}`;
  await pool.query(
    `INSERT INTO orch_workflow_runs (
      id, run_no, workflow_id, workflow_name, workflow_version, work_item_id,
      status, trigger_mode, node_logs_json, started_by, finished_at
    ) VALUES ($1,$2,$3,$4,$5,$6,'dispatched','batch',$7::jsonb,$8,NOW())`,
    [
      runId,
      runNo,
      wf.id,
      wf.name,
      wf.version,
      `batch:${results.length}`,
      JSON.stringify(
        resolvedStages.map((s) => ({
          node_id: s.stage_key,
          label: s.label,
          category: 'human',
          risk_level: s.require_change ? 'R3' : 'R1',
          status: 'planned',
          started_at: new Date().toISOString(),
          output: `已批量分派给「${s.assignee}」（覆盖 ${results.length} 条单子）`,
        }))
      ),
      actor,
    ]
  );

  return {
    ok: true,
    run_no: runNo,
    workflow_name: wf.name,
    dispatched_count: results.length,
    plan_summary: planSummary,
    results,
  };
}

export function resumeWorkflowRun(pool, runId, actor = 'admin') {
  return inTransaction(pool, async client => {
    const {rows:[run]} = await client.query('SELECT * FROM orch_workflow_runs WHERE id = $1 FOR UPDATE',[runId]);
    if (!['waiting_task','waiting_approval'].includes(run?.status)) invalid('流程当前不可续跑');
    const logs = run.node_logs_json;
    const last = logs.at(-1);
    if (!last || last.status !== run.status || last.node_id !== run.current_node_id) invalid('流程节点与实例状态不一致');
    let status;
    if (run.status === 'waiting_approval') {
      const {rows:[apr]} = await client.query(
        `SELECT * FROM approval_records WHERE id=$1 AND target_id=$2 AND target_type='orch_workflow_run'
         AND status='pending' AND (expires_at IS NULL OR expires_at>NOW()) FOR UPDATE`,[last.approval_id,runId]);
      if (!apr || apr.params_snapshot_json.node_id !== last.node_id) invalid('审批已失效或节点不匹配');
      const snapshot = apr.params_snapshot_json;
      const voters = snapshot.approved_by || [];
      const designated = voters.length ? snapshot.second_approver_name : snapshot.approver_name;
      if (!actor || voters.includes(actor) || (designated && actor !== designated)) invalid('请由指定的不同审批人确认');
      voters.push(actor);
      const pending = apr.action_risk_level === 'R4' && voters.length < 2;
      await client.query(`UPDATE approval_records SET status=$2, approver=$3, params_snapshot_json=$4::jsonb,
        decided_at=CASE WHEN $2='approved' THEN NOW() ELSE NULL END WHERE id=$1`,
        [apr.id,pending?'pending':'approved',actor,JSON.stringify({...snapshot,approved_by:voters})]);
      status = pending ? 'waiting_approval' : 'blocked';
      last.status = status;
      last.output = pending ? '已记录首位审批，等待第二人' : '审批通过，尚未绑定执行适配器，未执行';
      if (!pending) await client.query(`UPDATE workflow_action_runs SET status='blocked',approver=$2,error_detail=$3
        WHERE id=$1 AND approval_id=$4`,[last.action_run_id,actor,last.output,apr.id]);
    } else {
      const {rows:[item]} = await client.query('SELECT * FROM soc_work_items WHERE id=$1 FOR UPDATE',[run.work_item_id]);
      const task = await client.query(`SELECT id FROM orch_tasks WHERE id=$1 AND work_item_id=$2 AND status='completed'`,
        [last.task_id,run.work_item_id]);
      if (!item || !task.rows.length || !run.context_vars_json?.nodes) invalid('请先完成当前人工任务');
      last.status='succeeded';
      last.output='人工任务已完成';
      status = await advance(client,{id:run.workflow_id,name:run.workflow_name,nodes_json:run.context_vars_json.nodes},item,runId,actor,logs,false);
      if (status === 'succeeded') await client.query('UPDATE orch_workflows SET success_count=success_count+1 WHERE id=$1',[run.workflow_id]);
    }
    const {rows:[updated]} = await client.query(
      `UPDATE orch_workflow_runs SET status=$3,node_logs_json=$2::jsonb,current_node_id=$4,
        finished_at=CASE WHEN $3='succeeded' THEN NOW() ELSE NULL END WHERE id=$1 RETURNING *`,
      [runId,JSON.stringify(logs),status,status==='succeeded'?'':logs.at(-1).node_id]);
    return updated;
  });
}

export async function getAutomationMonitorData(pool) {
  await ensureDefaultWorkflows(pool);
  const [runsRes, actionsRes, approvalsRes, connectorsRes] = await Promise.all([
    pool.query('SELECT * FROM orch_workflow_runs ORDER BY started_at DESC LIMIT 30'),
    pool.query('SELECT * FROM workflow_action_runs ORDER BY created_at DESC LIMIT 40'),
    pool.query('SELECT * FROM approval_records ORDER BY created_at DESC LIMIT 30'),
    pool.query('SELECT * FROM unified_connectors ORDER BY created_at DESC'),
  ]);

  const runs = runsRes.rows;
  const actions = actionsRes.rows.map(action => action.verification_result_json?.adapter === 'mock_standard_adapter'
    ? {...action, status:'simulated'} : action);
  const approvals = approvalsRes.rows;
  const connectors = connectorsRes.rows.map((c) => {
    const url = c.base_url || c.endpoint_url || '';
    return {
      ...c,
      endpoint_url: url,
      adapter_mode: url && /^https?:\/\//i.test(url) ? 'real_http' : 'unconfigured',
    };
  });

  return {
    summary: {
      running_workflows: runs.filter((r) => ['running','waiting_approval','waiting_task'].includes(r.status)).length,
      waiting_approvals: approvals.filter((a) => a.status === 'pending').length,
      succeeded_actions: actions.filter((a) => a.status === 'succeeded' || a.status === 'completed').length,
      failed_actions: actions.filter((a) => a.status === 'failed').length,
      active_connectors: connectors.filter((c) => c.enabled).length,
      real_connectors: connectors.filter((c) => c.adapter_mode === 'real_http').length,
    },
    workflow_runs: runs,
    action_runs: actions,
    approvals,
    connectors,
    action_catalog: STANDARD_ACTION_CATALOG,
    risk_matrix: ACTION_RISK_MATRIX,
  };
}

export async function getUnifiedOrchMetrics(pool) {
  const [wiRes, wfRes, actRes, ruleRes, dscRes] = await Promise.all([
    pool.query(`
      SELECT
        COUNT(*) FILTER (WHERE domain = 'risk_governance')::int AS risk_total,
        COUNT(*) FILTER (WHERE domain = 'risk_governance' AND severity IN ('critical','high'))::int AS risk_high,
        COUNT(*) FILTER (WHERE domain = 'risk_governance' AND status IN ('closed','verified') AND verification_status='passed')::int AS risk_closed,
        COUNT(*) FILTER (WHERE domain = 'risk_governance' AND verification_status = 'passed' AND status IN ('verifying','closed','verified'))::int AS risk_verified,
        COUNT(*) FILTER (WHERE domain = 'security_incident')::int AS inc_total,
        COUNT(*) FILTER (WHERE domain = 'security_incident' AND severity IN ('critical','high'))::int AS inc_p1p2,
        COUNT(*) FILTER (WHERE domain = 'rule_protection')::int AS rule_findings,
        COUNT(*) FILTER (WHERE domain = 'rule_protection' AND status IN ('closed','verified'))::int AS rule_closed,
        COUNT(*) FILTER (WHERE domain = 'data_security')::int AS data_risks,
        COUNT(*) FILTER (WHERE domain = 'data_security' AND status IN ('closed','verified'))::int AS data_closed,
        COUNT(*) FILTER (WHERE domain='security_incident' AND sla_due_at <= NOW() AND status='closed' AND (domain_payload_json->'stage_records'->'closed'->>'updated_at')::timestamptz <= sla_due_at)::int AS sla_met,
        COUNT(*) FILTER (WHERE domain='security_incident' AND sla_due_at <= NOW())::int AS total_items
      FROM soc_work_items
    `),
    pool.query(`
      SELECT
        COUNT(*)::int AS total_runs,
        COUNT(*) FILTER (WHERE status = 'succeeded')::int AS succeeded_runs,
        COUNT(*) FILTER (WHERE status = 'failed')::int AS failed_runs,
        COUNT(*) FILTER (WHERE status = 'waiting_approval')::int AS waiting_runs
      FROM orch_workflow_runs WHERE trigger_mode NOT IN ('test_dry_run','batch')
    `),
    pool.query(`
      SELECT
        COUNT(*)::int AS total_actions,
        COUNT(*) FILTER (WHERE status IN ('succeeded','completed'))::int AS ok_actions,
        COUNT(*) FILTER (WHERE status = 'failed')::int AS fail_actions
      FROM workflow_action_runs
      WHERE COALESCE(verification_result_json->>'adapter','') <> 'mock_standard_adapter'
    `),
    pool.query(`
      SELECT
        COUNT(*)::int AS total_rules,
        COUNT(*) FILTER (WHERE status IN ('active','deployed'))::int AS active_rules
      FROM defense_rules WHERE NOT starts_with(id,'dr_seed_')
    `),
    pool.query(`
      SELECT
        COUNT(*)::int AS total_dsc_events,
        COUNT(*) FILTER (WHERE status IN ('resolved','closed','blocked'))::int AS resolved_dsc
      FROM dsc_risk_events
    `),
  ]);

  const wi = wiRes.rows[0] || {};
  const wf = wfRes.rows[0] || {};
  const act = actRes.rows[0] || {};
  const rl = ruleRes.rows[0] || {};
  const ds = dscRes.rows[0] || {};

  const pct = (a, b) => (b > 0 ? Math.round((a / b) * 100) : 0);

  return {
    window: '全部时间（实时库聚合）',
    domains: {
      risk_governance: {
        title: '风险治理度量',
        source: 'soc_work_items (risk_governance)',
        metrics: [
          { label: '风险发现总数', value: wi.risk_total || 0, unit: '项' },
          { label: '高危/严重风险', value: wi.risk_high || 0, unit: '项' },
          { label: '风险治理完成率', value: `${pct(wi.risk_closed, wi.risk_total)}%`, unit: '' },
          { label: '风险复测通过率', value: `${pct(wi.risk_verified, wi.risk_total)}%`, unit: '' },
        ],
      },
      security_incident: {
        title: '安全事件度量',
        source: 'soc_work_items (security_incident) + incidents',
        metrics: [
          { label: '安全事件总数', value: wi.inc_total || 0, unit: '起' },
          { label: 'P1/P2 高危事件', value: wi.inc_p1p2 || 0, unit: '起' },
          { label: 'SLA 达标率', value: wi.total_items ? `${pct(wi.sla_met, wi.total_items)}%` : '暂无到期事项', unit: '' },
          { label: '待审批遏制动作', value: wf.waiting_runs || 0, unit: '项' },
        ],
      },
      rule_protection: {
        title: '规则防护度量',
        source: 'defense_rules + soc_work_items (rule_protection)',
        metrics: [
          { label: '纳管防护规则总数', value: rl.total_rules || 0, unit: '条' },
          { label: '防护策略部署率', value: `${pct(rl.active_rules, rl.total_rules)}%`, unit: '' },
          { label: '防护失效/异常发现', value: wi.rule_findings || 0, unit: '项' },
          { label: '策略治理完成率', value: `${pct(wi.rule_closed, wi.rule_findings)}%`, unit: '' },
        ],
      },
      data_security: {
        title: '数据安全度量',
        source: 'dsc_risk_events + soc_work_items (data_security)',
        metrics: [
          { label: '数据安全风险总数', value: wi.data_risks || 0, unit: '项' },
          { label: '异常访问/导出事件', value: ds.total_dsc_events || 0, unit: '起' },
          { label: '数据风险治理完成率', value: `${pct(wi.data_closed, wi.data_risks)}%`, unit: '' },
          { label: '异常访问阻断/处置率', value: `${pct(ds.resolved_dsc, ds.total_dsc_events)}%`, unit: '' },
        ],
      },
      orchestration: {
        title: '统一编排效能度量',
        source: 'orch_workflow_runs + workflow_action_runs',
        metrics: [
          { label: '编排流程执行总数', value: wf.total_runs || 0, unit: '次' },
          { label: '流程成功率', value: wf.total_runs > 0 ? `${pct(wf.succeeded_runs, wf.total_runs)}%` : '暂无执行', unit: '' },
          { label: '自动化动作成功率', value: act.total_actions > 0 ? `${pct(act.ok_actions, act.total_actions)}%` : '暂无执行', unit: '' },
          { label: '自动化失败待补偿', value: act.fail_actions || 0, unit: '次' },
        ],
      },
    },
  };
}

/**
 * Automatically matches and binds a published scenario orchestration workflow
 * (with per-stage auto_dispatch, assignee, feedback_enabled, feedback_placeholder, tool_code)
 * onto a work item (daily security issue or emergency incident) and dispatches the first stage task.
 */
export async function autoBindWorkflowToWorkItem(pool, item, actor = 'system') {
  if (!item || ['closed', 'verified', 'accepted_risk', 'false_positive', 'merged', 'escalated'].includes(item.status)) {
    return item;
  }
  const curPayload = item.domain_payload_json && typeof item.domain_payload_json === 'object' ? item.domain_payload_json : {};
  if (curPayload.stage_plan && curPayload.orchestrated_workflow_id) {
    return item;
  }

  await ensureDefaultWorkflows(pool);
  const { rows: wfs } = await pool.query(
    `SELECT * FROM orch_workflows WHERE status = 'published' ORDER BY created_at ASC`
  );
  if (!wfs.length) return item;

  const matchedWf = wfs.find(wf => matchesWorkflow(wf,item));
  if (!matchedWf) return item;
  const {stagePlan: plan, resolvedStages} = await resolveStages(pool, matchedWf);
  const techSubtype = classifyWorkItemTechSubtype(item);
  const rawNodes = Array.isArray(matchedWf.nodes_json) ? matchedWf.nodes_json : [];
  for (const node of rawNodes) {
    const sk = node.node_type || node.id;
    if (plan[sk]) {
      plan[sk].condition_eval = evaluateNodeConditions(node, item, techSubtype);
    }
  }

  const ordered = resolvedStages.map((st) => ({
    key: st.stage_key,
    label: st.label,
    closed: st.stage_key === 'closed',
  }));

  const stageRecords = curPayload.stage_records || {};
  const currentStage = ordered.map((st) => plan[st.key]).find((st) => !stageRecords[st.stage_key]?.completed) || plan[ordered[0].key];
  const nextOwner = currentStage?.assignee || item.owner || '待认领';

  const nextPayload = {
    ...curPayload,
    tech_risk_subtype: techSubtype,
    orchestrated_workflow_id: matchedWf.id,
    orchestrated_workflow_name: matchedWf.name,
    auto_orchestrated_at: new Date().toISOString(),
    stage_plan: plan,
    ordered_stages: ordered,
  };

  const { rows: updated } = await pool.query(
    `UPDATE soc_work_items
     SET owner = $2, domain_payload_json = $3::jsonb, updated_at = NOW()
     WHERE id = $1 RETURNING *`,
    [item.id, nextOwner, JSON.stringify(nextPayload)]
  );

  if (currentStage?.auto_dispatch !== false) {
    const existing = await pool.query(
      `SELECT id FROM orch_tasks WHERE work_item_id = $1 AND task_type = 'stage_dispatch' AND status = 'pending' LIMIT 1`,
      [item.id]
    );
    if (!existing.rows.length) {
      await pool.query(
        `INSERT INTO orch_tasks (id, task_no, work_item_id, title, task_type, department, role_code, assignee, status, priority, sla_due_at, note)
         VALUES ($1,$2,$3,$4,'stage_dispatch',$5,$6,$7,'pending',$8,NOW()+$9*INTERVAL '1 hour',$10)`,
        [
          `tsk_${crypto.randomUUID().slice(0, 12)}`,
          `TSK-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
          item.id,
          `${currentStage.label}（自动编排派发）`,
          item.department || '安全运营中心',
          currentStage.role_code || 'L2_RESPONDER',
          nextOwner,
          item.severity || 'high',
          currentStage.sla_hours || 8,
          `已按场景「${matchedWf.name}」自动识别并派发至 ${nextOwner}`,
        ]
      );
    }
  }

  await pool.query(
    `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, actor)
     VALUES ($1,$2,'action_log',$3,$4,$5)`,
    [
      `ev_${crypto.randomUUID().slice(0, 12)}`,
      item.id,
      `自动联动场景编排：${matchedWf.name}`,
      `已按编排规则自动分派各环节处理人，当前进入「${currentStage.label}」（处理人：${nextOwner}）`,
      actor,
    ]
  );

  return updated[0] || item;
}
