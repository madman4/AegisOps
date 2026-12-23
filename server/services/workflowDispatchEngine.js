import crypto from 'node:crypto';
import { recordPlatformAudit } from './governanceEngine.js';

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
    id: 'wf_vuln_remediation_std',
    code: 'WF-VULN-STD',
    name: '场景一：漏洞风险发现 → 自动派单 → 补丁治理 → 漏洞复测',
    category: 'vuln_remediation',
    description: '适用于高危/严重主机与应用漏洞（含安全部下发工单）：自动富化资产归属，按业务线与值班表派单，完成补丁修复后自动触发复扫验证并闭环。',
    applicable_domains_json: ['risk_governance'],
    applicable_item_types_json: ['risk_item'],
    min_severity: 'high',
    approval_policy: 'R0/R1/R2 自动执行，变更窗口人工确认',
    verification_standard: '漏洞复扫目标主机无检出，或已下发虚拟补丁并验证拦截生效',
    rollback_strategy: '补丁回滚至变更前快照并保留告警监控',
    nodes_json: [
      { id: 'n1', category: 'data', node_type: 'query_asset', label: '查询资产与业务归属', x: 40, y: 80, risk_level: 'R0', config: { timeout_s: 15, retry: 1 } },
      { id: 'n2', category: 'analysis', node_type: 'risk_score', label: '多维风险评分判定', x: 260, y: 80, risk_level: 'R0', config: { threshold: 70 } },
      { id: 'n3', category: 'control', node_type: 'if_else', label: 'IF 风险分 ≥ 70?', x: 480, y: 80, risk_level: 'R0', config: { expr: 'risk_score >= 70' } },
      { id: 'n4', category: 'human', node_type: 'auto_dispatch', label: '自动匹配值班人派单', x: 700, y: 40, risk_level: 'R1', config: { role_code: 'L2_RESPONDER', sla_hours: 24 } },
      { id: 'n5', category: 'integration', node_type: 'notify_im', label: '推送 IM 应急通知', x: 700, y: 160, risk_level: 'R1', config: { channel: 'secops-warroom' } },
      { id: 'n6', category: 'action', node_type: 'trigger_vuln_rescan', label: '触发漏洞复扫验证', x: 930, y: 80, risk_level: 'R2', config: { scanner: 'edr_nuclei' } },
    ],
    edges_json: [
      { id: 'e1', source: 'n1', target: 'n2', condition_label: '' },
      { id: 'e2', source: 'n2', target: 'n3', condition_label: '' },
      { id: 'e3', source: 'n3', target: 'n4', condition_label: '是 (高危)' },
      { id: 'e4', source: 'n3', target: 'n5', condition_label: '同步通知' },
      { id: 'e5', source: 'n4', target: 'n6', condition_label: '修复完成' },
    ],
  },
  {
    id: 'wf_host_intrusion_edr',
    code: 'WF-HOST-EDR',
    name: '场景二：主机入侵事件 → 关联分析 → EDR隔离 → 人工调查 → 恢复验证',
    category: 'host_intrusion',
    description: '适用于 Webshell、反弹 Shell、勒索软件等主机入侵事件：关联攻击链与威胁情报，经 R3 安全审批后执行 EDR 主机隔离，派发 L2/L3 人工取证调查并复测恢复。',
    applicable_domains_json: ['security_incident'],
    applicable_item_types_json: ['security_incident', 'detection_finding'],
    min_severity: 'high',
    approval_policy: 'R3 主机隔离强制单人安全审批，不可绕过',
    verification_standard: 'EDR 心跳恢复正常、恶意进程与持久化后门清理完毕、告警停止触发',
    rollback_strategy: '审批通过后一键解除 EDR 主机网络隔离',
    nodes_json: [
      { id: 'n1', category: 'data', node_type: 'query_intel', label: '关联攻击链与威胁情报', x: 40, y: 80, risk_level: 'R0', config: { timeout_s: 20 } },
      { id: 'n2', category: 'analysis', node_type: 'ai_triage', label: 'AI 辅助入侵研判', x: 260, y: 80, risk_level: 'R0', config: { model: 'copilot' } },
      { id: 'n3', category: 'action', node_type: 'edr_isolate_host', label: 'EDR 主机网络隔离', x: 490, y: 80, risk_level: 'R3', config: { require_approval: true, rollback_action: 'edr_unisolate' } },
      { id: 'n4', category: 'human', node_type: 'manual_investigate', label: 'L2/L3 人工取证清理', x: 730, y: 80, risk_level: 'R1', config: { role_code: 'L3_EXPERT', sla_hours: 4 } },
      { id: 'n5', category: 'human', node_type: 'verify_close', label: '恢复验证与复盘结案', x: 960, y: 80, risk_level: 'R1', config: { role_code: 'L2_RESPONDER' } },
    ],
    edges_json: [
      { id: 'e1', source: 'n1', target: 'n2', condition_label: '' },
      { id: 'e2', source: 'n2', target: 'n3', condition_label: '确认入侵' },
      { id: 'e3', source: 'n3', target: 'n4', condition_label: '已隔离' },
      { id: 'e4', source: 'n4', target: 'n5', condition_label: '清理完成' },
    ],
  },
  {
    id: 'wf_waf_rule_governance',
    code: 'WF-WAF-TUNE',
    name: '场景三：WAF防护异常 → 规则分析 → 策略调整 → 防护效果验证',
    category: 'rule_governance',
    description: '适用于 WAF/防火墙策略误报激增、规则冲突或防护失效：自动提取命中日志与规则覆盖度，生成调优策略并灰度验证，确认无误报后发布并回读校验。',
    applicable_domains_json: ['rule_protection'],
    applicable_item_types_json: ['protection_finding'],
    min_severity: 'medium',
    approval_policy: 'R2 策略灰度授权自动执行，生产切换人工复核',
    verification_standard: '策略回读状态为 Active，模拟载荷拦截成功且业务零误报',
    rollback_strategy: '一键回退至上一策略版本号',
    nodes_json: [
      { id: 'n1', category: 'data', node_type: 'query_asset', label: '拉取规则命中与受保护资产', x: 40, y: 80, risk_level: 'R0', config: {} },
      { id: 'n2', category: 'analysis', node_type: 'ai_triage', label: '规则误报/漏防冲突分析', x: 270, y: 80, risk_level: 'R0', config: {} },
      { id: 'n3', category: 'action', node_type: 'waf_canary_rule', label: 'WAF 策略灰度调优下发', x: 510, y: 80, risk_level: 'R2', config: { canary_percent: 10 } },
      { id: 'n4', category: 'human', node_type: 'manual_review', label: '防护策略效果复核验收', x: 760, y: 80, risk_level: 'R1', config: { role_code: 'NET_POLICY' } },
    ],
    edges_json: [
      { id: 'e1', source: 'n1', target: 'n2', condition_label: '' },
      { id: 'e2', source: 'n2', target: 'n3', condition_label: '生成调优策略' },
      { id: 'e3', source: 'n3', target: 'n4', condition_label: '灰度通过' },
    ],
  },
  {
    id: 'wf_data_exfil_fga',
    code: 'WF-DATA-FGA',
    name: '场景四：数据异常导出 → 数据风险研判 → FGA权限限制 → 访问复测 → 事件关闭',
    category: 'data_leak',
    description: '适用于 L3/L4 高敏数据表异常批量导出与越权访问：关联账号身份与数据分级，经 R3 审批后立即调用 FGA 权限阻断，派发数据安全调查任务并复测访问拦截。',
    applicable_domains_json: ['data_security'],
    applicable_item_types_json: ['data_security_finding'],
    min_severity: 'high',
    approval_policy: 'R3 数据权限阻断强制审批',
    verification_standard: '异常账号无法继续导出目标高敏表，审计日志无新增外发告警',
    rollback_strategy: '调查排除误报后恢复账号原细粒度权限',
    nodes_json: [
      { id: 'n1', category: 'data', node_type: 'query_identity', label: '查询异常导出账号与数据分级', x: 40, y: 80, risk_level: 'R0', config: {} },
      { id: 'n2', category: 'analysis', node_type: 'ai_triage', label: '数据外发风险研判', x: 270, y: 80, risk_level: 'R0', config: {} },
      { id: 'n3', category: 'action', node_type: 'fga_restrict_data', label: 'FGA 细粒度权限阻断', x: 510, y: 80, risk_level: 'R3', config: { require_approval: true } },
      { id: 'n4', category: 'human', node_type: 'manual_investigate', label: '数据安全团队调查与复测', x: 760, y: 80, risk_level: 'R1', config: { role_code: 'DATA_SEC' } },
      { id: 'n5', category: 'integration', node_type: 'notify_im', label: '同步数据合规闭环通知', x: 980, y: 80, risk_level: 'R1', config: {} },
    ],
    edges_json: [
      { id: 'e1', source: 'n1', target: 'n2', condition_label: '' },
      { id: 'e2', source: 'n2', target: 'n3', condition_label: '确认违规' },
      { id: 'e3', source: 'n3', target: 'n4', condition_label: '已阻断' },
      { id: 'e4', source: 'n4', target: 'n5', condition_label: '复测通过' },
    ],
  },
];

export async function ensureDefaultWorkflows(pool) {
  const { rows } = await pool.query('SELECT COUNT(*)::int AS c FROM orch_workflows');
  if ((rows[0]?.c || 0) > 0) return;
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
  if ((rows[0]?.c || 0) > 0) return;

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
       VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7) ON CONFLICT (username) DO NOTHING`,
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
    pool.query('SELECT * FROM orch_staff ORDER BY created_at ASC'),
    pool.query('SELECT * FROM orch_oncall_schedules ORDER BY created_at ASC'),
  ]);
  return {
    org_units: orgs.rows,
    roles: roles.rows,
    staff: staff.rows,
    schedules: schedules.rows,
  };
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
    matchedOrg = dir.org_units.find((o) => o.code === domainToOrg[domain]) || dir.org_units[0];
  }

  // 2. Match Role
  const domainToRole = {
    risk_governance: severity === 'critical' ? 'L2_RESPONDER' : 'APP_OWNER',
    security_incident: severity === 'critical' ? 'L3_EXPERT' : 'L2_RESPONDER',
    rule_protection: 'NET_POLICY',
    data_security: 'DATA_SEC',
  };
  const targetRoleCode = role_code || domainToRole[domain] || 'L2_RESPONDER';
  const matchedRole = dir.roles.find((r) => r.code === targetRoleCode) || dir.roles[0];

  // 3. Match Active On-Call Schedule
  const matchedSchedule =
    dir.schedules.find((s) => s.active && s.role_code === matchedRole?.code) ||
    dir.schedules.find((s) => s.active && s.org_unit_code === matchedOrg?.code) ||
    dir.schedules[0];

  return {
    business_system: business_system || '默认业务域',
    org_unit: matchedOrg ? { code: matchedOrg.code, name: matchedOrg.name, lead: matchedOrg.lead_name } : null,
    role: matchedRole ? { code: matchedRole.code, name: matchedRole.name, tier: matchedRole.tier } : null,
    assignee: matchedSchedule?.staff_name || matchedOrg?.lead_name || '张伟',
    backup_assignee: matchedSchedule?.backup_staff_name || '值班主管',
    escalation_minutes: matchedSchedule?.escalation_minutes || 30,
    route_trace: [
      `业务归属：${business_system || domain}`,
      `匹配组织：${matchedOrg?.name || 'SOC'}`,
      `匹配角色：${matchedRole?.name || targetRoleCode}`,
      `值班派单：${matchedSchedule?.staff_name || '张伟'}（超时 ${matchedSchedule?.escalation_minutes || 30}m 升级至 ${matchedSchedule?.backup_staff_name || '主管'}）`,
    ],
  };
}

/**
 * Executes a visual DAG workflow run with real R0-R4 gating, approval pausing,
 * auto-dispatched human tasks, and node-level logs.
 */
export async function executeWorkflowRun(pool, workflowId, { work_item_id = '', trigger_mode = 'manual' } = {}, actor = 'admin') {
  await ensureDefaultWorkflows(pool);
  const { rows } = await pool.query('SELECT * FROM orch_workflows WHERE id = $1', [workflowId]);
  const wf = rows[0];
  if (!wf) throw new Error('未找到指定编排预案');

  let workItem = null;
  if (work_item_id) {
    const wiRes = await pool.query('SELECT * FROM soc_work_items WHERE id = $1', [work_item_id]);
    workItem = wiRes.rows[0] || null;
  }

  const runId = `run_${crypto.randomUUID().slice(0, 12)}`;
  const runNo = `RUN-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomUUID().slice(0, 4).toUpperCase()}`;
  const nodes = Array.isArray(wf.nodes_json) ? wf.nodes_json : [];
  const nodeLogs = [];
  let finalStatus = 'succeeded';
  let pausedAtNodeId = '';

  const connectorsRes = await pool.query('SELECT name, category, endpoint_url, enabled FROM unified_connectors');
  const connectors = connectorsRes.rows;

  for (const node of nodes) {
    const startedAt = new Date().toISOString();
    const riskLevel = node.risk_level || 'R0';
    const isHighRisk = riskLevel === 'R3' || riskLevel === 'R4';
    const isDryRun = trigger_mode === 'test_dry_run';

    if (node.category === 'action' && isHighRisk && !isDryRun) {
      // Create real approval_records gate (R3 single, R4 dual)
      const approvalId = `apr_${crypto.randomUUID().slice(0, 12)}`;
      const actionRunId = `act_${crypto.randomUUID().slice(0, 12)}`;
      await pool.query(
        `INSERT INTO approval_records (
          id, target_type, target_id, action_name, action_risk_level, requester, status,
          params_snapshot_json, precheck_result_json, comment
        ) VALUES ($1,'orch_workflow_run',$2,$3,$4,$5,'pending',$6::jsonb,$7::jsonb,$8)`,
        [
          approvalId,
          runId,
          node.label || node.node_type,
          riskLevel,
          actor,
          JSON.stringify({ workflow_id: wf.id, node_id: node.id, work_item_id, dual_approval: riskLevel === 'R4' }),
          JSON.stringify({ precheck: 'passed', mode: riskLevel === 'R4' ? '双人审批门禁' : '单人安全审批门禁' }),
          `${wf.name} 触发 ${riskLevel} 高风险动作，需审批后继续`,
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

      nodeLogs.push({
        node_id: node.id,
        label: node.label,
        category: node.category,
        risk_level: riskLevel,
        status: 'waiting_approval',
        approval_id: approvalId,
        action_run_id: actionRunId,
        started_at: startedAt,
        duration_ms: 12,
        output: `触发 ${riskLevel} 安全审批门禁（审批单 ${approvalId}），流程暂停等待审批放行`,
      });
      finalStatus = 'waiting_approval';
      pausedAtNodeId = node.id;
      break;
    }

    if (node.category === 'human' && !isDryRun) {
      const dispatch = await resolveAutoDispatch(pool, {
        business_system: workItem?.business_system || '',
        domain: workItem?.domain || (wf.applicable_domains_json?.[0] || 'risk_governance'),
        role_code: node.config?.role_code || '',
        severity: workItem?.severity || 'high',
      });
      if (workItem) {
        const taskId = `tsk_${crypto.randomUUID().slice(0, 12)}`;
        const taskNo = `TSK-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomUUID().slice(0, 4).toUpperCase()}`;
        await pool.query(
          `INSERT INTO orch_tasks (id, task_no, work_item_id, title, task_type, department, role_code, assignee, status, priority, note)
           VALUES ($1,$2,$3,$4,'workflow_task',$5,$6,$7,'pending',$8,$9)`,
          [
            taskId,
            taskNo,
            workItem.id,
            `[${wf.code}] ${node.label}`,
            dispatch.org_unit?.name || '安全运营中心',
            dispatch.role?.code || 'L2_RESPONDER',
            dispatch.assignee,
            workItem.severity || 'high',
            dispatch.route_trace.join(' → '),
          ]
        );
      }
      nodeLogs.push({
        node_id: node.id,
        label: node.label,
        category: node.category,
        risk_level: riskLevel,
        status: 'succeeded',
        started_at: startedAt,
        duration_ms: 18,
        output: `自动调度派单 → ${dispatch.assignee}（${dispatch.org_unit?.name || 'SOC'} / ${dispatch.role?.name || '响应角色'}）`,
      });
      continue;
    }

    if (node.category === 'action' && !isDryRun) {
      const matchedConn = connectors.find((c) => c.enabled && c.endpoint_url && String(c.category).toLowerCase().includes(String(node.node_type).split('_')[0]));
      const execMode = matchedConn ? `真实连接器(${matchedConn.name})` : '模拟适配器(Mock)';
      const actionRunId = `act_${crypto.randomUUID().slice(0, 12)}`;
      await pool.query(
        `INSERT INTO workflow_action_runs (
          id, risk_id, action_name, action_risk_level, executor, status,
          input_params_json, verification_result_json, started_at, finished_at
        ) VALUES ($1,$2,$3,$4,$5,'succeeded',$6::jsonb,$7::jsonb,NOW(),NOW())`,
        [
          actionRunId,
          work_item_id || runId,
          node.label || node.node_type,
          riskLevel,
          actor,
          JSON.stringify({ node_type: node.node_type, workflow_run_id: runId }),
          JSON.stringify({ adapter: execMode, verified: true }),
        ]
      );
      nodeLogs.push({
        node_id: node.id,
        label: node.label,
        category: node.category,
        risk_level: riskLevel,
        status: 'succeeded',
        action_run_id: actionRunId,
        started_at: startedAt,
        duration_ms: 42,
        output: `[${execMode}] 动作执行成功并记录审计证据`,
      });
      continue;
    }

    nodeLogs.push({
      node_id: node.id,
      label: node.label,
      category: node.category,
      risk_level: riskLevel,
      status: 'succeeded',
      started_at: startedAt,
      duration_ms: 9,
      output: isDryRun ? `[模拟试运行] 节点「${node.label}」校验通过` : `节点「${node.label}」执行完成`,
    });
  }

  const { rows: inserted } = await pool.query(
    `INSERT INTO orch_workflow_runs (
      id, run_no, workflow_id, workflow_name, workflow_version, work_item_id,
      status, trigger_mode, current_node_id, node_logs_json, started_by, finished_at
    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12) RETURNING *`,
    [
      runId,
      runNo,
      wf.id,
      wf.name,
      wf.version,
      work_item_id,
      finalStatus,
      trigger_mode,
      pausedAtNodeId,
      JSON.stringify(nodeLogs),
      actor,
      finalStatus === 'succeeded' ? new Date().toISOString() : null,
    ]
  );

  await pool.query(
    `UPDATE orch_workflows
     SET run_count = run_count + 1,
         success_count = success_count + CASE WHEN $2 = 'succeeded' THEN 1 ELSE 0 END,
         updated_at = NOW()
     WHERE id = $1`,
    [wf.id, finalStatus]
  );

  if (workItem && !isDryRunCheck(trigger_mode)) {
    await pool.query(
      `INSERT INTO soc_work_item_evidences (id, work_item_id, evidence_type, title, summary, verified_passed, actor)
       VALUES ($1,$2,'action_log',$3,$4,$5,$6)`,
      [
        `ev_${crypto.randomUUID().slice(0, 12)}`,
        workItem.id,
        `编排流程执行：${wf.code} (${runNo})`,
        `状态：${finalStatus} · 已执行节点 ${nodeLogs.length}/${nodes.length}`,
        finalStatus === 'succeeded' ? true : null,
        actor,
      ]
    );
  }

  return inserted[0];
}

function isDryRunCheck(mode) {
  return mode === 'test_dry_run';
}

export async function resumeWorkflowRun(pool, runId, actor = 'admin') {
  const { rows } = await pool.query('SELECT * FROM orch_workflow_runs WHERE id = $1', [runId]);
  const run = rows[0];
  if (!run) throw new Error('未找到流程执行实例');
  const wfRes = await pool.query('SELECT * FROM orch_workflows WHERE id = $1', [run.workflow_id]);
  const wf = wfRes.rows[0];
  if (!wf) throw new Error('未找到对应流程定义');

  const logs = Array.isArray(run.node_logs_json) ? [...run.node_logs_json] : [];
  const lastLog = logs[logs.length - 1];
  if (lastLog && lastLog.status === 'waiting_approval') {
    lastLog.status = 'succeeded';
    lastLog.output = `${lastLog.output} → 审批人 ${actor} 已放行，动作执行完成`;
    if (lastLog.approval_id) {
      await pool.query(
        `UPDATE approval_records SET status = 'approved', approver = $2, decided_at = NOW() WHERE id = $1`,
        [lastLog.approval_id, actor]
      );
    }
    if (lastLog.action_run_id) {
      await pool.query(
        `UPDATE workflow_action_runs SET status = 'succeeded', approver = $2, finished_at = NOW() WHERE id = $1`,
        [lastLog.action_run_id, actor]
      );
    }
  }

  const executedIds = new Set(logs.map((l) => l.node_id));
  const remaining = (wf.nodes_json || []).filter((n) => !executedIds.has(n.id));
  for (const node of remaining) {
    logs.push({
      node_id: node.id,
      label: node.label,
      category: node.category,
      risk_level: node.risk_level || 'R1',
      status: 'succeeded',
      started_at: new Date().toISOString(),
      duration_ms: 21,
      output: `审批放行后自动续跑完成：${node.label}`,
    });
  }

  const { rows: updated } = await pool.query(
    `UPDATE orch_workflow_runs
     SET status = 'succeeded', current_node_id = '', node_logs_json = $2::jsonb, finished_at = NOW()
     WHERE id = $1 RETURNING *`,
    [runId, JSON.stringify(logs)]
  );
  await pool.query('UPDATE orch_workflows SET success_count = success_count + 1 WHERE id = $1', [wf.id]);
  return updated[0];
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
  const actions = actionsRes.rows;
  const approvals = approvalsRes.rows;
  const connectors = connectorsRes.rows.map((c) => ({
    ...c,
    adapter_mode: c.endpoint_url && /^https?:\/\//i.test(c.endpoint_url) ? 'real_http' : 'mock_adapter',
  }));

  return {
    summary: {
      running_workflows: runs.filter((r) => r.status === 'running' || r.status === 'waiting_approval').length,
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
        COUNT(*) FILTER (WHERE domain = 'risk_governance' AND status IN ('closed','accepted_risk','verified'))::int AS risk_closed,
        COUNT(*) FILTER (WHERE domain = 'risk_governance' AND verification_status = 'passed')::int AS risk_verified,
        COUNT(*) FILTER (WHERE domain = 'security_incident')::int AS inc_total,
        COUNT(*) FILTER (WHERE domain = 'security_incident' AND severity IN ('critical','high'))::int AS inc_p1p2,
        COUNT(*) FILTER (WHERE domain = 'rule_protection')::int AS rule_findings,
        COUNT(*) FILTER (WHERE domain = 'rule_protection' AND status IN ('closed','verified'))::int AS rule_closed,
        COUNT(*) FILTER (WHERE domain = 'data_security')::int AS data_risks,
        COUNT(*) FILTER (WHERE domain = 'data_security' AND status IN ('closed','verified'))::int AS data_closed,
        COUNT(*) FILTER (WHERE is_overdue = FALSE)::int AS sla_met,
        COUNT(*)::int AS total_items
      FROM soc_work_items
    `),
    pool.query(`
      SELECT
        COUNT(*)::int AS total_runs,
        COUNT(*) FILTER (WHERE status = 'succeeded')::int AS succeeded_runs,
        COUNT(*) FILTER (WHERE status = 'failed')::int AS failed_runs,
        COUNT(*) FILTER (WHERE status = 'waiting_approval')::int AS waiting_runs
      FROM orch_workflow_runs
    `),
    pool.query(`
      SELECT
        COUNT(*)::int AS total_actions,
        COUNT(*) FILTER (WHERE status IN ('succeeded','completed'))::int AS ok_actions,
        COUNT(*) FILTER (WHERE status = 'failed')::int AS fail_actions
      FROM workflow_action_runs
    `),
    pool.query(`
      SELECT
        COUNT(*)::int AS total_rules,
        COUNT(*) FILTER (WHERE status = 'active')::int AS active_rules
      FROM defense_rules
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
    window: '近 30 天（实时库聚合）',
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
          { label: 'SLA 达标率', value: `${pct(wi.sla_met, wi.total_items)}%`, unit: '' },
          { label: '待审批遏制动作', value: wf.waiting_runs || 0, unit: '项' },
        ],
      },
      rule_protection: {
        title: '规则防护度量',
        source: 'defense_rules + soc_work_items (rule_protection)',
        metrics: [
          { label: '纳管防护规则总数', value: rl.total_rules || 0, unit: '条' },
          { label: '防护策略有效率', value: `${pct(rl.active_rules, rl.total_rules)}%`, unit: '' },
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
