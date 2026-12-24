import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Clock,
  Cpu,
  Database,
  Filter,
  GitBranch,
  MessageSquare,
  Play,
  Plus,
  Save,
  Shield,
  Sliders,
  Trash2,
  UserCheck,
  Wrench,
  Zap,
} from 'lucide-react';
import {
  batchExecuteOrchWorkflowApi,
  fetchDispatchDirectory,
  fetchOrchWorkItems,
  fetchOrchWorkflows,
  saveOrchWorkflowApi,
  type DispatchDirectoryResponse,
  type OrchWorkItem,
  type OrchWorkflow,
  type WorkflowNode,
} from '../api';

const EVENT_MAJOR_CATEGORIES = [
  { key: 'intel', label: '情报' },
  { key: 'netsec', label: '网络安全事件' },
  { key: 'datasec', label: '数据安全事件' },
];

const NETSEC_CONDITIONS = [
  '情报',
  '漏洞',
  '基线',
  '弱口令',
  'ACL审计',
  '高危端口',
  '安全审计事件',
];

const DATASEC_CONDITIONS = [
  '敏感数据异常访问',
  '数据批量导出',
  '数安基线不合规',
  '数据分类分级异常',
];

const SEVERITY_OPTIONS = ['严重(Critical)', '高危(High)', '中危(Medium)', '低危(Low)'];
const ASSET_ATTR_OPTIONS = ['核心资产', '外网暴露', '存在公开PoC', 'KEV在野利用', '指纹命中'];
const DATA_LEVEL_OPTIONS = ['L4 极高敏感', 'L3 高敏感', 'L2 中敏感', '涉及个人信息'];

const STAGE_TOOL_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'im_group', label: '一键拉群 / IM 应急通知' },
  { value: 'itsm_change', label: 'ITSM 提交发布变更单' },
  { value: 'asset_collision', label: '版本×资产指纹自动碰撞' },
  { value: 'scanner_rescan', label: '自动化漏洞扫描器复扫' },
  { value: 'edr_verify', label: 'EDR 终端核查 / 主机隔离' },
  { value: 'waf_patch', label: 'WAF 虚拟补丁 / IP 封禁' },
  { value: 'fw_acl_block', label: '防火墙 ACL 策略收敛' },
  { value: 'iam_freeze', label: 'IAM 账号冻结 / 权限回收' },
  { value: 'fga_block', label: 'FGA 敏感数据导出阻断' },
  { value: 'connector_dispatch', label: '8大类标准化连接器调度' },
];

const TIMEOUT_ACTION_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'notify_im', label: 'IM 群自动催办通知' },
  { value: 'escalate_lead', label: '超时自动升级至主管' },
  { value: 'reassign_oncall', label: '超时自动转派值班组长' },
];

type PaletteGroupKey = 'attr' | 'data' | 'analysis' | 'human' | 'control' | 'action';

interface PaletteComponentDef {
  id: string;
  group: PaletteGroupKey;
  category: WorkflowNode['category'];
  node_type: string;
  label: string;
  desc: string;
  risk_level: WorkflowNode['risk_level'];
  defaultTool?: string;
  defaultAttrHint?: string;
}

const PALETTE_GROUPS: Array<{ key: PaletteGroupKey; label: string; badgeCls: string }> = [
  { key: 'attr', label: 'A. 事件属性条件', badgeCls: 'bg-purple-50 text-purple-700 border-purple-200' },
  { key: 'data', label: 'B. 数据查询与富化', badgeCls: 'bg-sky-50 text-sky-700 border-sky-200' },
  { key: 'analysis', label: 'C. 分析研判', badgeCls: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
  { key: 'human', label: 'D. 人工处置环节', badgeCls: 'bg-blue-50 text-blue-700 border-blue-200' },
  { key: 'control', label: 'E. 计时器与控制', badgeCls: 'bg-amber-50 text-amber-800 border-amber-200' },
  { key: 'action', label: 'F. 自动化与集成工具', badgeCls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
];

const CANVAS_COMPONENT_LIBRARY: PaletteComponentDef[] = [
  // A. Event Attribute Condition Components (the essence of event properties)
  { id: 'attr_major_cat', group: 'attr', category: 'control', node_type: 'cond_event_cat', label: '事件大类条件', desc: '情报 / 网络安全事件 / 数据安全事件', risk_level: 'R0', defaultAttrHint: '按事件大类分流匹配' },
  { id: 'attr_tech_type', group: 'attr', category: 'control', node_type: 'cond_risk_type', label: '技术风险子类条件', desc: '漏洞 / 基线 / 弱口令 / ACL / 高危端口 / 审计', risk_level: 'R0', defaultAttrHint: '按细分风险类型触发' },
  { id: 'attr_severity', group: 'attr', category: 'control', node_type: 'cond_severity', label: '风险等级与评分条件', desc: '严重 / 高危 / 中危 / 风险分阈值判定', risk_level: 'R0', defaultAttrHint: '严重/高危进入应急快速通道' },
  { id: 'attr_asset_exp', group: 'attr', category: 'control', node_type: 'cond_asset_attr', label: '资产与暴露属性条件', desc: '核心资产 / 外网暴露 / PoC / KEV / 指纹命中', risk_level: 'R0', defaultAttrHint: '核心资产+外网暴露优先处置' },
  { id: 'attr_data_level', group: 'attr', category: 'control', node_type: 'cond_data_level', label: '数据敏感分级条件', desc: 'L4 极高敏感 / L3 高敏感 / 涉及个人信息', risk_level: 'R0', defaultAttrHint: 'L3/L4敏感数据触发紧急止血' },
  // B. Data & Enrichment
  { id: 'data_collision', group: 'data', category: 'data', node_type: 'asset_collision', label: '版本×资产指纹碰撞', desc: '全量自动识别受影响资产范围', risk_level: 'R0', defaultTool: 'asset_collision' },
  { id: 'data_asset', group: 'data', category: 'data', node_type: 'query_asset', label: '查询资产与业务归属', desc: '拉取主机、业务系统与业务负责人', risk_level: 'R0' },
  { id: 'data_identity', group: 'data', category: 'data', node_type: 'query_identity', label: '查询账号与权限上下文', desc: '查询涉事账号、角色与异常会话', risk_level: 'R0' },
  { id: 'data_intel', group: 'data', category: 'data', node_type: 'query_intel', label: '查询漏洞/CVE 情报', desc: '关联 KEV、EPSS 与 PoC 利用证据', risk_level: 'R0' },
  // C. Analysis
  { id: 'ana_score', group: 'analysis', category: 'analysis', node_type: 'risk_score_eval', label: '多维风险评分判定', desc: '综合资产、暴露、敏感度计算优先级', risk_level: 'R0' },
  { id: 'ana_rule', group: 'analysis', category: 'analysis', node_type: 'rule_match_check', label: '规则命中与误报研判', desc: '核验检测规则命中与误报特征', risk_level: 'R0' },
  { id: 'ana_ai', group: 'analysis', category: 'analysis', node_type: 'ai_triage', label: 'AI 辅助研判分析', desc: '聚合上下文并生成处置建议草稿', risk_level: 'R0' },
  // D. Human Stages
  { id: 'hum_confirm', group: 'human', category: 'human', node_type: 'custom_confirm', label: '人工分析确认环节', desc: '指定人 + 属实确认与反馈窗口', risk_level: 'R1' },
  { id: 'hum_plan', group: 'human', category: 'human', node_type: 'custom_plan', label: '制定/测试修复方案', desc: '指定人 + 具体方案回复窗口', risk_level: 'R1' },
  { id: 'hum_canary', group: 'human', category: 'human', node_type: 'custom_canary', label: '灰度发布与变更单', desc: '指定人 + ITSM 发布变更单关联', risk_level: 'R3', defaultTool: 'itsm_change' },
  { id: 'hum_review', group: 'human', category: 'human', node_type: 'custom_review', label: '双人复核与验收关单', desc: '指定复核人 + 证据验收闭环', risk_level: 'R1' },
  // E. Control & Timer
  { id: 'ctl_timer', group: 'control', category: 'control', node_type: 'sla_timer', label: 'SLA 计时器与超时升级', desc: '时限倒计时 + 提前预警 + 超时升级', risk_level: 'R1' },
  { id: 'ctl_branch', group: 'control', category: 'control', node_type: 'cond_branch', label: 'IF/ELSE 条件分支', desc: '按事件属性条件走不同处置路径', risk_level: 'R0' },
  { id: 'ctl_approval', group: 'control', category: 'control', node_type: 'approval_gate', label: '高危动作审批门禁', desc: 'R3 单人审批 / R4 双人审批放行', risk_level: 'R3' },
  // F. Automated Actions & Integrations
  { id: 'act_scanner', group: 'action', category: 'action', node_type: 'scanner_rescan', label: '自动化扫描器复扫', desc: '调用漏洞扫描器验证修复结果', risk_level: 'R2', defaultTool: 'scanner_rescan' },
  { id: 'act_edr', group: 'action', category: 'action', node_type: 'edr_action', label: 'EDR 核查 / 主机隔离', desc: '调用 EDR 终端核查或网络隔离', risk_level: 'R3', defaultTool: 'edr_verify' },
  { id: 'act_waf', group: 'action', category: 'action', node_type: 'waf_action', label: 'WAF 虚拟补丁 / 封禁', desc: '下发 WAF 拦截规则或封禁攻击源', risk_level: 'R2', defaultTool: 'waf_patch' },
  { id: 'act_acl', group: 'action', category: 'action', node_type: 'fw_acl_action', label: '防火墙 ACL 策略收敛', desc: '收敛过粗访问控制策略与高危端口', risk_level: 'R3', defaultTool: 'fw_acl_block' },
  { id: 'act_iam', group: 'action', category: 'action', node_type: 'iam_action', label: 'IAM 账号冻结/回收', desc: '冻结异常账号或回收过度权限', risk_level: 'R3', defaultTool: 'iam_freeze' },
  { id: 'act_fga', group: 'action', category: 'action', node_type: 'fga_action', label: 'FGA 敏感数据导出阻断', desc: '阻断异常数据导出并复测数据权限', risk_level: 'R3', defaultTool: 'fga_block' },
  { id: 'act_itsm', group: 'action', category: 'integration', node_type: 'itsm_im_sync', label: 'ITSM 变更单 / IM 群通知', desc: '提交变更单并同步飞书/钉钉/企微群', risk_level: 'R1', defaultTool: 'itsm_change' },
];

const NODE_CAT_BADGE: Record<string, { label: string; cls: string }> = {
  human: { label: '人工处置', cls: 'bg-blue-50 text-blue-700 border-blue-200' },
  control: { label: '条件/计时', cls: 'bg-amber-50 text-amber-800 border-amber-200' },
  data: { label: '数据查询', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  analysis: { label: '分析研判', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
  action: { label: '自动化执行', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  integration: { label: '协同集成', cls: 'bg-teal-50 text-teal-700 border-teal-200' },
};

export const WorkflowDesignerView: React.FC = () => {
  const [workflows, setWorkflows] = useState<OrchWorkflow[]>([]);
  const [activeWf, setActiveWf] = useState<OrchWorkflow | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('');
  const [paletteTab, setPaletteTab] = useState<PaletteGroupKey>('attr');
  const [directory, setDirectory] = useState<DispatchDirectoryResponse | null>(null);
  const [workItems, setWorkItems] = useState<OrchWorkItem[]>([]);
  const [selectedItemIds, setSelectedItemIds] = useState<string[]>([]);
  const [showBatchPanel, setShowBatchPanel] = useState(false);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const loadAll = async (keepWfId?: string) => {
    try {
      const [wfRes, dirRes, wiRes] = await Promise.all([
        fetchOrchWorkflows(),
        fetchDispatchDirectory(),
        fetchOrchWorkItems({ status: 'active' }),
      ]);
      const list = wfRes.items || [];
      setWorkflows(list);
      setDirectory(dirRes);
      const allItems = [...wiRes.items];
      while (allItems.length < wiRes.total) {
        const page = await fetchOrchWorkItems({ status: 'active', offset: allItems.length });
        if (!page.items.length) break;
        allItems.push(...page.items);
      }
      setWorkItems(Array.from(new Map(allItems.map(item => [item.id, item])).values()));
      const target = list.find((w) => w.id === (keepWfId || activeWf?.id)) || list[0] || null;
      if (target) {
        const cloned = structuredClone(target);
        setActiveWf(cloned);
        if (!selectedNodeId || !cloned.nodes_json.some((n) => n.id === selectedNodeId)) {
          setSelectedNodeId(cloned.nodes_json[0]?.id || '');
        }
      }
    } catch (e) {
      setToast(`加载失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const isDataSecFlow = useMemo(() => {
    if (!activeWf) return false;
    return (
      activeWf.code === 'WF-DATASEC-6STEP' ||
      activeWf.category === 'datasec_6step' ||
      (activeWf.applicable_domains_json || []).includes('data_security')
    );
  }, [activeWf]);

  const conditionPool = isDataSecFlow ? DATASEC_CONDITIONS : NETSEC_CONDITIONS;

  const activeMajorCategories: string[] = useMemo(() => {
    const saved = activeWf?.nodes_json?.[0]?.config?.event_major_categories;
    if (Array.isArray(saved) && saved.length > 0) return saved;
    return isDataSecFlow ? ['datasec'] : ['intel', 'netsec'];
  }, [activeWf, isDataSecFlow]);

  const activeConditions: string[] = useMemo(() => {
    const saved = activeWf?.nodes_json?.[0]?.config?.trigger_conditions;
    if (Array.isArray(saved) && saved.length > 0) return saved;
    return conditionPool;
  }, [activeWf, conditionPool]);

  const selectedNodeIdx = useMemo(
    () => (activeWf ? activeWf.nodes_json.findIndex((n) => n.id === selectedNodeId) : -1),
    [activeWf, selectedNodeId]
  );
  const selectedNode = selectedNodeIdx >= 0 && activeWf ? activeWf.nodes_json[selectedNodeIdx] : null;

  const resolvePreviewAssignee = (node: WorkflowNode): string => {
    if (node.config?.dispatch_mode === 'fixed' && node.config?.assignee_name) {
      return String(node.config.assignee_name);
    }
    const rc = node.config?.role_code || (isDataSecFlow ? 'DATA_SEC' : 'L2_RESPONDER');
    const sch = directory?.schedules.find((s) => s.active && s.role_code === rc);
    const bySchedule = directory?.staff.find(
      (st) => st.status === 'active' && st.id === sch?.staff_id && st.role_codes_json.includes(rc)
    );
    const byRole = directory?.staff.find((st) => st.status === 'active' && st.role_codes_json.includes(rc));
    return bySchedule?.display_name || byRole?.display_name || '按值班自动分配';
  };

  const toggleEntryListField = (fieldKey: 'event_major_categories' | 'trigger_conditions', currentList: string[], val: string, minMsg: string) => {
    if (!activeWf || activeWf.nodes_json.length === 0) return;
    const cur = new Set(currentList);
    if (cur.has(val)) {
      if (cur.size <= 1) {
        setToast(minMsg);
        return;
      }
      cur.delete(val);
    } else {
      cur.add(val);
    }
    const nextNodes = activeWf.nodes_json.map((n, idx) =>
      idx === 0 ? { ...n, config: { ...(n.config || {}), [fieldKey]: Array.from(cur) } } : n
    );
    setActiveWf({ ...activeWf, nodes_json: nextNodes });
  };

  const updateNode = (index: number, patch: Partial<WorkflowNode>) => {
    if (!activeWf) return;
    const nextNodes = activeWf.nodes_json.map((n, i) => (i === index ? { ...n, ...patch } : n));
    setActiveWf({ ...activeWf, nodes_json: nextNodes });
  };

  const updateNodeConfig = (index: number, cfgPatch: Record<string, any>) => {
    if (!activeWf) return;
    const nextNodes = activeWf.nodes_json.map((n, i) =>
      i === index ? { ...n, config: { ...(n.config || {}), ...cfgPatch } } : n
    );
    setActiveWf({ ...activeWf, nodes_json: nextNodes });
  };

  const getNodeToolCodes = (node: WorkflowNode): string[] => {
    if (Array.isArray(node.config?.tool_codes)) return node.config.tool_codes.filter((t: string) => t && t !== 'none');
    if (node.config?.tool_code && node.config.tool_code !== 'none') return [String(node.config.tool_code)];
    return [];
  };

  const toggleNodeTool = (index: number, toolCode: string) => {
    if (!activeWf) return;
    const node = activeWf.nodes_json[index];
    const cur = getNodeToolCodes(node);
    const next = cur.includes(toolCode) ? cur.filter((x) => x !== toolCode) : [...cur, toolCode];
    updateNodeConfig(index, {
      tool_codes: next,
      tool_code: next[0] || 'none',
      require_change: next.includes('itsm_change') ? true : Boolean(node.config?.require_change),
    });
  };

  const toggleNodeAttrArray = (index: number, cfgKey: string, val: string) => {
    if (!activeWf) return;
    const curArr: string[] = Array.isArray(activeWf.nodes_json[index]?.config?.[cfgKey])
      ? activeWf.nodes_json[index].config[cfgKey]
      : [];
    const next = curArr.includes(val) ? curArr.filter((x) => x !== val) : [...curArr, val];
    updateNodeConfig(index, { [cfgKey]: next });
  };

  const addPaletteComponent = (comp: PaletteComponentDef) => {
    if (!activeWf) return;
    const suffix = Date.now().toString(36).slice(-4);
    const defaultRole = isDataSecFlow ? 'DATA_SEC' : 'L2_RESPONDER';
    const newNode: WorkflowNode = {
      id: `${comp.node_type}_${suffix}`,
      category: comp.category,
      node_type: `${comp.node_type}_${suffix}`,
      label: comp.label,
      x: 0,
      y: 0,
      risk_level: comp.risk_level,
      config: {
        dispatch_mode: 'oncall_role',
        role_code: defaultRole,
        assignee_name: '',
        sla_hours: comp.group === 'control' ? 4 : 8,
        timer_remind_before_hours: 1,
        timer_escalate_action: 'notify_im',
        auto_dispatch: true,
        feedback_enabled: true,
        feedback_placeholder: comp.defaultAttrHint || `填写「${comp.label}」处理结论与反馈...`,
        tool_code: comp.defaultTool || 'none',
        tool_codes: comp.defaultTool && comp.defaultTool !== 'none' ? [comp.defaultTool] : [],
        require_change: comp.defaultTool === 'itsm_change',
        attr_severities: ['严重(Critical)', '高危(High)'],
        attr_assets: [],
        attr_data_levels: [],
      },
    };
    const nodes = [...activeWf.nodes_json];
    const insertAt = nodes.findIndex((n) => n.node_type === 'verifying');
    nodes.splice(insertAt < 0 ? nodes.length : insertAt, 0, newNode);
    setActiveWf({ ...activeWf, nodes_json: nodes });
    setSelectedNodeId(newNode.id);
    setToast(`已在画布新增组件「${comp.label}」，可在右侧配置事件属性条件、人员与计时器`);
  };

  const moveNode = (index: number, delta: -1 | 1) => {
    if (!activeWf) return;
    const target = index + delta;
    if (target < 0 || target >= activeWf.nodes_json.length) return;
    const next = [...activeWf.nodes_json];
    [next[index], next[target]] = [next[target], next[index]];
    setActiveWf({ ...activeWf, nodes_json: next });
  };

  const removeNode = (index: number) => {
    if (!activeWf) return;
    const target = activeWf.nodes_json[index];
    if (activeWf.nodes_json.length <= 2) {
      setToast('流程至少需要保留 2 个环节');
      return;
    }
    if (target.node_type === 'verifying' || target.node_type === 'closed') {
      setToast('「验证测试」与「验收关单」为闭环必备环节，不可删除');
      return;
    }
    const nextNodes = activeWf.nodes_json.filter((_, i) => i !== index);
    setActiveWf({ ...activeWf, nodes_json: nextNodes });
    if (selectedNodeId === target.id) {
      setSelectedNodeId(nextNodes[Math.max(0, index - 1)]?.id || '');
    }
    setToast(`已从画布删除节点「${target.label}」`);
  };

  const handleSave = async () => {
    if (!activeWf) return;
    setBusy(true);
    try {
      const edges = activeWf.nodes_json.slice(0, -1).map((n, i) => ({
        id: `e_${i + 1}`,
        source: n.id,
        target: activeWf.nodes_json[i + 1].id,
        condition_label: '',
      }));
      const res = await saveOrchWorkflowApi({ ...activeWf, edges_json: edges });
      setToast(`已保存「${res.workflow.name}」（共 ${res.workflow.nodes_json.length} 个画布节点，已有编排需批量应用后更新）`);
      await loadAll(res.workflow.id);
    } catch (e) {
      setToast(`保存失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const matchingWorkItems = useMemo(() => {
    if (!activeWf) return [];
    const levels = ['low','medium','high','critical'];
    return workItems.filter(w => activeMajorCategories.includes(w.event_category || 'netsec') &&
      (!activeWf.applicable_domains_json?.length || activeWf.applicable_domains_json.includes(w.domain)) &&
      (!activeWf.applicable_item_types_json?.length || activeWf.applicable_item_types_json.includes(w.item_type)) &&
      levels.indexOf(w.severity) >= levels.indexOf(activeWf.min_severity));
  }, [workItems, activeWf, activeMajorCategories]);

  useEffect(() => {
    const eligible = new Set(matchingWorkItems.map(item => item.id));
    setSelectedItemIds(ids => ids.filter(id => eligible.has(id)));
  }, [matchingWorkItems]);

  const handleBatchApply = async () => {
    if (!activeWf || selectedItemIds.length === 0) return;
    setBusy(true);
    try {
      await saveOrchWorkflowApi(activeWf);
      const res = await batchExecuteOrchWorkflowApi(activeWf.id, { work_item_ids: selectedItemIds });
      setSelectedItemIds([]);
      setToast(`已将「${activeWf.name}」批量应用至 ${res.dispatched_count} 条事项（批次 ${res.run_no}）`);
      await loadAll(activeWf.id);
    } catch (e) {
      setToast(`批量应用失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3 text-xs">
      {/* Top Scenario Switcher (Network Security & Data Security) */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-1.5 font-bold text-slate-900 mr-1">
            <GitBranch className="w-4 h-4 text-blue-700" />
            <span>编排流程场景：</span>
          </div>
          {workflows.map((wf) => {
            const active = wf.id === activeWf?.id;
            const isData = wf.code === 'WF-DATASEC-6STEP' || wf.category === 'datasec_6step';
            return (
              <button
                key={wf.id}
                type="button"
                onClick={() => {
                  const cloned = structuredClone(wf);
                  setActiveWf(cloned);
                  setSelectedNodeId(cloned.nodes_json[0]?.id || '');
                  setSelectedItemIds([]);
                }}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold transition-colors cursor-pointer ${
                  active
                    ? isData
                      ? 'bg-emerald-700 text-white shadow-2xs'
                      : 'bg-blue-700 text-white shadow-2xs'
                    : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                }`}
              >
                <Shield className="w-3.5 h-3.5" />
                {wf.name}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setShowBatchPanel((v) => !v)}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
          >
            <Play className="w-3.5 h-3.5 text-blue-700" />
            批量应用到现有事项 ({matchingWorkItems.length})
          </button>
          <button
            type="button"
            onClick={handleSave}
            disabled={busy || !activeWf}
            className="inline-flex items-center gap-1 px-3.5 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <Save className="w-3.5 h-3.5" /> 保存画布编排
          </button>
        </div>
      </div>

      {toast && (
        <div className="px-4 py-2 rounded-lg bg-blue-50 border border-blue-200 text-blue-900 flex items-center justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="cursor-pointer font-bold">×</button>
        </div>
      )}

      {/* 3-Column Visual Canvas Orchestration Workspace */}
      {activeWf && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-3.5">
          {/* LEFT: Event Classification + Trigger Fields + Full 6-Group Component Library (3 cols) */}
          <div className="xl:col-span-3 space-y-3">
            {/* 1. Event Major Category & Subtype Trigger Selector */}
            <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2.5">
              <div className="font-bold text-slate-900 flex items-center gap-1.5">
                <Filter className="w-3.5 h-3.5 text-blue-700" />
                事件大类与触发属性条件
              </div>
              <div className="space-y-1.5">
                <div className="text-[10px] font-semibold text-slate-500">事件大类（情报 / 网络安全 / 数据安全）：</div>
                <div className="flex flex-wrap gap-1">
                  {EVENT_MAJOR_CATEGORIES.map((mc) => {
                    const checked = activeMajorCategories.includes(mc.key);
                    return (
                      <button
                        key={mc.key}
                        type="button"
                        onClick={() =>
                          toggleEntryListField('event_major_categories', activeMajorCategories, mc.key, '至少保留 1 个事件大类')
                        }
                        className={`px-2 py-1 rounded-md border text-[11px] font-semibold cursor-pointer transition-colors ${
                          checked
                            ? 'bg-slate-900 text-white border-slate-900'
                            : 'bg-slate-50 text-slate-600 border-slate-200 hover:bg-slate-100'
                        }`}
                      >
                        {checked ? '✓ ' : '+ '}
                        {mc.label}
                      </button>
                    );
                  })}
                </div>
              </div>
              <div className="space-y-1.5 pt-1 border-t border-slate-100">
                <div className="text-[10px] font-semibold text-slate-500">技术风险条件字段：</div>
                <div className="flex flex-wrap gap-1">
                  {conditionPool.map((cond) => {
                    const checked = activeConditions.includes(cond);
                    return (
                      <button
                        key={cond}
                        type="button"
                        onClick={() =>
                          toggleEntryListField('trigger_conditions', activeConditions, cond, '至少保留 1 个技术风险条件')
                        }
                        className={`px-2 py-0.5 rounded-md border text-[10px] font-semibold cursor-pointer transition-colors ${
                          checked
                            ? isDataSecFlow
                              ? 'bg-emerald-50 text-emerald-800 border-emerald-300'
                              : 'bg-blue-50 text-blue-800 border-blue-300'
                            : 'bg-slate-50 text-slate-500 border-slate-200 hover:bg-slate-100'
                        }`}
                      >
                        {checked ? '✓ ' : '+ '}
                        {cond}
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* 2. Complete 6-Group Canvas Node Component Library */}
            <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2.5">
              <div className="font-bold text-slate-900 flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5">
                  <Plus className="w-3.5 h-3.5 text-blue-700" />
                  画布节点组件库 ({CANVAS_COMPONENT_LIBRARY.length})
                </span>
                <span className="text-[10px] text-slate-400">点击加入画布</span>
              </div>

              <div className="grid grid-cols-2 gap-1">
                {PALETTE_GROUPS.map((g) => (
                  <button
                    key={g.key}
                    type="button"
                    onClick={() => setPaletteTab(g.key)}
                    className={`px-2 py-1 rounded-md border text-[10px] font-semibold text-left truncate cursor-pointer transition-colors ${
                      paletteTab === g.key
                        ? 'bg-blue-700 text-white border-blue-700'
                        : 'bg-slate-50 text-slate-600 border-slate-200 hover:bg-slate-100'
                    }`}
                  >
                    {g.label}
                  </button>
                ))}
              </div>

              <div className="space-y-1.5 max-h-[340px] overflow-y-auto pr-0.5">
                {CANVAS_COMPONENT_LIBRARY.filter((c) => c.group === paletteTab).map((comp) => (
                  <button
                    key={comp.id}
                    type="button"
                    onClick={() => addPaletteComponent(comp)}
                    className="w-full text-left px-2.5 py-2 rounded-lg border border-slate-200 hover:border-blue-400 hover:bg-blue-50/40 transition-colors cursor-pointer space-y-0.5"
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="font-semibold text-slate-900 text-[11px]">{comp.label}</span>
                      <span className="text-[9px] font-mono px-1 py-0.5 rounded bg-slate-100 text-slate-600">
                        {comp.risk_level}
                      </span>
                    </div>
                    <div className="text-[10px] text-slate-500 leading-snug">{comp.desc}</div>
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* CENTER: Visual Flow Canvas (5 cols) */}
          <div className="xl:col-span-5 bg-slate-50 rounded-xl border border-slate-200/90 shadow-2xs p-4 bg-[radial-gradient(#cbd5e1_1px,transparent_1px)] [background-size:16px_16px] overflow-y-auto max-h-[720px]">
            <div className="max-w-md mx-auto space-y-2">
              {/* Entry Trigger Card on Canvas */}
              <div className="bg-white rounded-xl border-2 border-slate-300 px-3.5 py-2.5 shadow-2xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-bold text-slate-900">
                    <Zap className="w-3.5 h-3.5 text-amber-500" />
                    触发入口 · {activeWf.name}
                  </span>
                  <div className="flex gap-1">
                    {activeMajorCategories.map((mc) => (
                      <span key={mc} className="text-[10px] px-1.5 py-0.5 rounded bg-slate-900 text-white font-semibold">
                        {EVENT_MAJOR_CATEGORIES.find((x) => x.key === mc)?.label || mc}
                      </span>
                    ))}
                  </div>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {activeConditions.map((c) => (
                    <span
                      key={c}
                      className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                        isDataSecFlow ? 'bg-emerald-50 text-emerald-700' : 'bg-blue-50 text-blue-700'
                      }`}
                    >
                      {c}
                    </span>
                  ))}
                </div>
              </div>

              {/* Connected Canvas Nodes */}
              {activeWf.nodes_json.map((node, idx) => {
                const isSelected = node.id === selectedNodeId;
                const catMeta = NODE_CAT_BADGE[node.category] || NODE_CAT_BADGE.human;
                const nodeTools = getNodeToolCodes(node);
                const canDelete = node.node_type !== 'verifying' && node.node_type !== 'closed';
                const nodeSevs: string[] = Array.isArray(node.config?.attr_severities) ? node.config.attr_severities : [];
                const nodeAssets: string[] = Array.isArray(node.config?.attr_assets) ? node.config.attr_assets : [];
                return (
                  <React.Fragment key={node.id}>
                    <div className="flex justify-center">
                      <div className="flex flex-col items-center">
                        <div className="w-0.5 h-3 bg-slate-300" />
                        <div className="w-0 h-0 border-l-[5px] border-l-transparent border-r-[5px] border-r-transparent border-t-[6px] border-t-slate-400" />
                      </div>
                    </div>

                    <div
                      onClick={() => setSelectedNodeId(node.id)}
                      className={`bg-white rounded-xl border-2 p-3 cursor-pointer transition-all shadow-2xs ${
                        isSelected
                          ? 'border-blue-600 ring-2 ring-blue-100'
                          : 'border-slate-200 hover:border-blue-300'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="space-y-1 min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[10px] font-bold text-slate-400">#{idx + 1}</span>
                            <span className="font-bold text-slate-900 text-xs">{node.label}</span>
                            <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${catMeta.cls}`}>
                              {catMeta.label}
                            </span>
                          </div>

                          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-600">
                            <span className="inline-flex items-center gap-1 font-semibold text-blue-700">
                              <UserCheck className="w-3 h-3" />
                              {resolvePreviewAssignee(node)}
                              {node.config?.dispatch_mode === 'fixed' ? '（固定）' : '（值班）'}
                            </span>
                            <span className="inline-flex items-center gap-1 text-amber-700 font-mono">
                              <Clock className="w-3 h-3" />
                              SLA {node.config?.sla_hours ?? 8}h
                              {node.config?.timer_remind_before_hours ? ` · 提前${node.config.timer_remind_before_hours}h` : ''}
                            </span>
                          </div>

                          <div className="flex flex-wrap gap-1 pt-0.5">
                            {node.config?.auto_dispatch !== false && (
                              <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-medium">
                                自动派发
                              </span>
                            )}
                            {node.config?.feedback_enabled !== false && (
                              <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-medium">
                                <MessageSquare className="w-2.5 h-2.5" /> 反馈窗口
                              </span>
                            )}
                            {nodeTools.map((tc) => (
                              <span key={tc} className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-medium">
                                <Wrench className="w-2.5 h-2.5" />
                                {STAGE_TOOL_OPTIONS.find((t) => t.value === tc)?.label || tc}
                              </span>
                            ))}
                            {node.config?.require_change && (
                              <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 text-[10px] font-semibold">
                                需变更单
                              </span>
                            )}
                            {nodeSevs.slice(0, 2).map((sv) => (
                              <span key={sv} className="px-1.5 py-0.5 rounded bg-purple-50 text-purple-700 text-[10px]">
                                条件:{sv.split('(')[0]}
                              </span>
                            ))}
                            {nodeAssets.slice(0, 2).map((as) => (
                              <span key={as} className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 text-[10px]">
                                {as}
                              </span>
                            ))}
                          </div>
                        </div>

                        <div className="flex items-center gap-1 shrink-0" onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            onClick={() => moveNode(idx, -1)}
                            disabled={idx === 0}
                            className="p-1 rounded border border-slate-200 text-slate-500 hover:bg-slate-100 disabled:opacity-30 cursor-pointer"
                            title="上移"
                          >
                            <ArrowUp className="w-3 h-3" />
                          </button>
                          <button
                            type="button"
                            onClick={() => moveNode(idx, 1)}
                            disabled={idx === activeWf.nodes_json.length - 1}
                            className="p-1 rounded border border-slate-200 text-slate-500 hover:bg-slate-100 disabled:opacity-30 cursor-pointer"
                            title="下移"
                          >
                            <ArrowDown className="w-3 h-3" />
                          </button>
                          {canDelete && (
                            <button
                              type="button"
                              onClick={() => removeNode(idx)}
                              className="p-1 rounded border border-rose-200 text-rose-600 hover:bg-rose-50 cursor-pointer"
                              title="删除此节点"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  </React.Fragment>
                );
              })}

              {/* End Closure Node */}
              <div className="flex justify-center">
                <div className="flex flex-col items-center">
                  <div className="w-0.5 h-3 bg-slate-300" />
                  <div className="w-0 h-0 border-l-[5px] border-l-transparent border-r-[5px] border-r-transparent border-t-[6px] border-t-emerald-500" />
                </div>
              </div>
              <div className="bg-emerald-50 border border-emerald-200 rounded-xl px-3.5 py-2 text-center text-emerald-800 font-semibold flex items-center justify-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5" />
                闭环归档至「历史处理事件」
              </div>
            </div>
          </div>

          {/* RIGHT: Selected Node Attribute Conditions + Assignee + Timer + Feedback + Tool (4 cols) */}
          <div className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3.5 overflow-y-auto max-h-[720px]">
            <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
              <div className="font-bold text-slate-900 flex items-center gap-1.5">
                <Sliders className="w-4 h-4 text-blue-700" />
                节点属性条件与执行配置
              </div>
              {selectedNode && (
                <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-600">
                  #{selectedNodeIdx + 1} · {selectedNode.node_type}
                </span>
              )}
            </div>

            {!selectedNode ? (
              <div className="py-12 text-center text-slate-400">请在中间画布点击任意节点进行配置</div>
            ) : (
              <div className="space-y-3">
                {/* Node Name */}
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">节点 / 环节名称</label>
                  <input
                    value={selectedNode.label}
                    onChange={(e) => updateNode(selectedNodeIdx, { label: e.target.value })}
                    className="w-full px-3 py-1.5 rounded-lg border border-slate-200 bg-white font-semibold text-slate-900"
                  />
                </div>

                {/* Event Attribute Conditions for this Node */}
                <div className="p-3 rounded-lg bg-purple-50/40 border border-purple-200/80 space-y-2">
                  <div className="font-bold text-purple-900 flex items-center gap-1">
                    <Cpu className="w-3.5 h-3.5 text-purple-600" /> 节点触发事件属性条件
                  </div>
                  <div className="space-y-1.5">
                    <div className="text-[10px] text-slate-600">风险等级条件：</div>
                    <div className="flex flex-wrap gap-1">
                      {SEVERITY_OPTIONS.map((sv) => {
                        const checked = (selectedNode.config?.attr_severities || []).includes(sv);
                        return (
                          <button
                            key={sv}
                            type="button"
                            onClick={() => toggleNodeAttrArray(selectedNodeIdx, 'attr_severities', sv)}
                            className={`px-2 py-0.5 rounded border text-[10px] font-semibold cursor-pointer ${
                              checked
                                ? 'bg-purple-700 text-white border-purple-700'
                                : 'bg-white text-slate-600 border-slate-200'
                            }`}
                          >
                            {sv}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                  <div className="space-y-1.5">
                    <div className="text-[10px] text-slate-600">
                      {isDataSecFlow ? '数据敏感等级属性：' : '资产与暴露属性条件：'}
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {(isDataSecFlow ? DATA_LEVEL_OPTIONS : ASSET_ATTR_OPTIONS).map((attr) => {
                        const field = isDataSecFlow ? 'attr_data_levels' : 'attr_assets';
                        const checked = (selectedNode.config?.[field] || []).includes(attr);
                        return (
                          <button
                            key={attr}
                            type="button"
                            onClick={() => toggleNodeAttrArray(selectedNodeIdx, field, attr)}
                            className={`px-2 py-0.5 rounded border text-[10px] font-semibold cursor-pointer ${
                              checked
                                ? 'bg-blue-700 text-white border-blue-700'
                                : 'bg-white text-slate-600 border-slate-200'
                            }`}
                          >
                            {attr}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>

                {/* Person / Role Dispatch */}
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/80 space-y-2">
                  <div className="font-bold text-slate-800 flex items-center justify-between">
                    <span className="inline-flex items-center gap-1">
                      <UserCheck className="w-3.5 h-3.5 text-blue-700" /> 人员指定与自动派发
                    </span>
                    <label className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-700 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={selectedNode.config?.auto_dispatch !== false}
                        onChange={(e) => updateNodeConfig(selectedNodeIdx, { auto_dispatch: e.target.checked })}
                      />
                      流转自动派发
                    </label>
                  </div>

                  <div className="grid grid-cols-2 gap-2">
                    <select
                      value={selectedNode.config?.dispatch_mode || 'oncall_role'}
                      onChange={(e) => updateNodeConfig(selectedNodeIdx, { dispatch_mode: e.target.value })}
                      className="px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-700"
                    >
                      <option value="oncall_role">按角色值班分配</option>
                      <option value="fixed">指定固定人员</option>
                    </select>

                    {selectedNode.config?.dispatch_mode === 'fixed' ? (
                      <select
                        value={selectedNode.config?.assignee_name || ''}
                        onChange={(e) => updateNodeConfig(selectedNodeIdx, { assignee_name: e.target.value })}
                        className="px-2.5 py-1.5 rounded-lg border border-blue-200 bg-white text-slate-800"
                      >
                        <option value="">请选择人员...</option>
                        {(directory?.staff || []).map((st) => (
                          <option key={st.id} value={st.display_name}>
                            {st.display_name}（{st.org_unit_code}）
                          </option>
                        ))}
                      </select>
                    ) : (
                      <select
                        value={selectedNode.config?.role_code || (isDataSecFlow ? 'DATA_SEC' : 'L2_RESPONDER')}
                        onChange={(e) => updateNodeConfig(selectedNodeIdx, { role_code: e.target.value })}
                        className="px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-800"
                      >
                        {(directory?.roles || []).map((r) => (
                          <option key={r.code} value={r.code}>
                            [{r.tier}] {r.name}
                          </option>
                        ))}
                      </select>
                    )}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    当前生效处理人：<strong className="text-blue-700">{resolvePreviewAssignee(selectedNode)}</strong>
                  </div>
                </div>

                {/* SLA Timer Orchestration */}
                <div className="p-3 rounded-lg bg-amber-50/50 border border-amber-200/80 space-y-2">
                  <div className="font-bold text-amber-900 flex items-center gap-1">
                    <Clock className="w-3.5 h-3.5 text-amber-600" /> SLA 计时器编排
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <label className="block text-[10px] text-slate-600 mb-0.5">环节 SLA 时限（小时）</label>
                      <input
                        type="number"
                        min={1}
                        value={selectedNode.config?.sla_hours ?? 8}
                        onChange={(e) => updateNodeConfig(selectedNodeIdx, { sla_hours: Number(e.target.value) })}
                        className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-[10px] text-slate-600 mb-0.5">到期前提前预警（小时）</label>
                      <input
                        type="number"
                        min={0}
                        value={selectedNode.config?.timer_remind_before_hours ?? 1}
                        onChange={(e) =>
                          updateNodeConfig(selectedNodeIdx, { timer_remind_before_hours: Number(e.target.value) })
                        }
                        className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white font-mono"
                      />
                    </div>
                  </div>
                  <select
                    value={selectedNode.config?.timer_escalate_action || 'notify_im'}
                    onChange={(e) => updateNodeConfig(selectedNodeIdx, { timer_escalate_action: e.target.value })}
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-800"
                  >
                    {TIMEOUT_ACTION_OPTIONS.map((o) => (
                      <option key={o.value} value={o.value}>
                        {o.label}
                      </option>
                    ))}
                  </select>
                </div>

                {/* Feedback Window Config */}
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/80 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-800 inline-flex items-center gap-1">
                      <MessageSquare className="w-3.5 h-3.5 text-blue-700" /> 结论反馈窗口
                    </span>
                    <label className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={selectedNode.config?.feedback_enabled !== false}
                        onChange={(e) => updateNodeConfig(selectedNodeIdx, { feedback_enabled: e.target.checked })}
                      />
                      启用反馈框
                    </label>
                  </div>
                  {selectedNode.config?.feedback_enabled !== false && (
                    <input
                      value={selectedNode.config?.feedback_placeholder || ''}
                      onChange={(e) => updateNodeConfig(selectedNodeIdx, { feedback_placeholder: e.target.value })}
                      placeholder="填写执行人反馈框的引导提示文案..."
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-[11px]"
                    />
                  )}
                </div>

                {/* Integrated Tools & Change Ticket (Multi-Select) */}
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/80 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-800 inline-flex items-center gap-1">
                      <Database className="w-3.5 h-3.5 text-indigo-600" /> 集成工具与变更单（支持多选）
                    </span>
                    <label className="inline-flex items-center gap-1 text-[11px] font-medium text-amber-700 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(selectedNode.config?.require_change)}
                        onChange={(e) => updateNodeConfig(selectedNodeIdx, { require_change: e.target.checked })}
                      />
                      必填变更单号
                    </label>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {STAGE_TOOL_OPTIONS.map((opt) => {
                      const active = getNodeToolCodes(selectedNode).includes(opt.value);
                      return (
                        <button
                          key={opt.value}
                          type="button"
                          onClick={() => toggleNodeTool(selectedNodeIdx, opt.value)}
                          className={`px-2 py-1 rounded-md border text-[10px] font-semibold cursor-pointer transition-colors ${
                            active
                              ? 'bg-indigo-600 text-white border-indigo-600'
                              : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-100'
                          }`}
                        >
                          {active ? '✓ ' : '+ '}
                          {opt.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Optional Collapsible Batch Apply Drawer */}
      {showBatchPanel && activeWf && (
        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-bold text-slate-900">
              将「{activeWf.name}」批量刷新应用到现有活跃事项（新入库事项已自动联动）
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  setSelectedItemIds(
                    selectedItemIds.length === matchingWorkItems.length ? [] : matchingWorkItems.map((i) => i.id)
                  )
                }
                className="px-2.5 py-1 rounded-lg border border-slate-200 text-slate-700 font-semibold cursor-pointer"
              >
                {selectedItemIds.length === matchingWorkItems.length && matchingWorkItems.length > 0 ? '取消全选' : '全选'}
              </button>
              <button
                type="button"
                disabled={busy || selectedItemIds.length === 0}
                onClick={handleBatchApply}
                className="px-3 py-1 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer disabled:opacity-50"
              >
                批量应用 ({selectedItemIds.length})
              </button>
            </div>
          </div>
          <div className="max-h-48 overflow-y-auto divide-y divide-slate-100 border border-slate-200 rounded-lg">
            {matchingWorkItems.length === 0 ? (
              <div className="p-4 text-center text-slate-400">暂无匹配该流程的未闭环事项</div>
            ) : (
              matchingWorkItems.map((wi) => (
                <label key={wi.id} className="px-3 py-2 flex items-center gap-2.5 hover:bg-slate-50 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedItemIds.includes(wi.id)}
                    onChange={(e) =>
                      setSelectedItemIds((prev) =>
                        e.target.checked ? [...prev, wi.id] : prev.filter((x) => x !== wi.id)
                      )
                    }
                  />
                  <span className="font-mono text-slate-500">{wi.item_no}</span>
                  <span className="font-semibold text-slate-900 flex-1 truncate">{wi.title}</span>
                  <span className="text-slate-500">{wi.owner || '待指派'}</span>
                </label>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
};
