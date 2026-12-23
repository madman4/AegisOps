import React, { useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  GitBranch,
  Link2,
  Play,
  Plus,
  Save,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react';
import {
  executeOrchWorkflowApi,
  fetchOrchWorkflows,
  resumeOrchWorkflowRunApi,
  saveOrchWorkflowApi,
  type ActionRiskLevel,
  type OrchWorkflow,
  type OrchWorkflowRun,
  type WorkflowNode,
  type WorkflowNodeCategory,
} from '../api';

const PALETTE_GROUPS: Array<{
  category: WorkflowNodeCategory;
  title: string;
  badgeCls: string;
  items: Array<{ node_type: string; label: string; risk_level: ActionRiskLevel }>;
}> = [
  {
    category: 'data',
    title: 'A. 数据处理节点',
    badgeCls: 'bg-sky-50 text-sky-700 border-sky-200',
    items: [
      { node_type: 'query_asset', label: '查询资产', risk_level: 'R0' },
      { node_type: 'query_identity', label: '查询账号', risk_level: 'R0' },
      { node_type: 'query_intel', label: '查询威胁情报', risk_level: 'R0' },
    ],
  },
  {
    category: 'analysis',
    title: 'B. 分析研判节点',
    badgeCls: 'bg-blue-50 text-blue-700 border-blue-200',
    items: [
      { node_type: 'risk_score', label: '风险评分', risk_level: 'R0' },
      { node_type: 'ai_triage', label: 'AI 辅助研判', risk_level: 'R0' },
    ],
  },
  {
    category: 'action',
    title: 'C. 自动化执行节点',
    badgeCls: 'bg-rose-50 text-rose-700 border-rose-200',
    items: [
      { node_type: 'trigger_vuln_rescan', label: '漏洞复扫验证', risk_level: 'R2' },
      { node_type: 'waf_canary_rule', label: 'WAF 策略调优', risk_level: 'R2' },
      { node_type: 'waf_block_ip', label: 'WAF 封禁 IP', risk_level: 'R3' },
      { node_type: 'edr_isolate_host', label: 'EDR 主机隔离', risk_level: 'R3' },
      { node_type: 'iam_freeze_account', label: '账号冻结/回收', risk_level: 'R3' },
      { node_type: 'fga_restrict_data', label: 'FGA 数据权限阻断', risk_level: 'R3' },
      { node_type: 'batch_network_block', label: '批量封禁/熔断', risk_level: 'R4' },
    ],
  },
  {
    category: 'human',
    title: 'D. 人工任务节点',
    badgeCls: 'bg-amber-50 text-amber-800 border-amber-200',
    items: [
      { node_type: 'auto_dispatch', label: '自动匹配值班派单', risk_level: 'R1' },
      { node_type: 'manual_investigate', label: '人工研判/取证', risk_level: 'R1' },
      { node_type: 'verify_close', label: '复核验收结案', risk_level: 'R1' },
    ],
  },
  {
    category: 'control',
    title: 'E. 控制节点',
    badgeCls: 'bg-slate-100 text-slate-700 border-slate-300',
    items: [
      { node_type: 'if_else', label: 'IF/ELSE 条件分支', risk_level: 'R0' },
      { node_type: 'parallel', label: '并行执行', risk_level: 'R0' },
      { node_type: 'wait_timer', label: '等待 / 超时控制', risk_level: 'R0' },
    ],
  },
  {
    category: 'integration',
    title: 'F. 集成节点',
    badgeCls: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    items: [
      { node_type: 'notify_im', label: '钉钉/企微/飞书通知', risk_level: 'R1' },
      { node_type: 'create_itsm_ticket', label: 'ITSM / Jira 工单', risk_level: 'R1' },
      { node_type: 'webhook_call', label: 'REST API / Webhook', risk_level: 'R2' },
    ],
  },
];

const RISK_BADGE: Record<ActionRiskLevel, string> = {
  R0: 'bg-slate-100 text-slate-600',
  R1: 'bg-sky-100 text-sky-700',
  R2: 'bg-blue-100 text-blue-700',
  R3: 'bg-amber-100 text-amber-800',
  R4: 'bg-rose-600 text-white',
};

const NODE_W = 180;
const NODE_H = 66;

export const WorkflowDesignerView: React.FC = () => {
  const [workflows, setWorkflows] = useState<OrchWorkflow[]>([]);
  const [activeWf, setActiveWf] = useState<OrchWorkflow | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [connectFromId, setConnectFromId] = useState<string | null>(null);
  const [lastRun, setLastRun] = useState<OrchWorkflowRun | null>(null);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const draggingRef = useRef<{ nodeId: string; offsetX: number; offsetY: number } | null>(null);

  const load = async (keepId?: string) => {
    try {
      const res = await fetchOrchWorkflows();
      setWorkflows(res.items);
      const target = res.items.find((w) => w.id === (keepId || activeWf?.id)) || res.items[0] || null;
      if (target) {
        setActiveWf(structuredClone(target));
        setSelectedNodeId(target.nodes_json?.[0]?.id || null);
      }
    } catch (e) {
      setToast(`加载预案失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const addNodeFromPalette = (category: WorkflowNodeCategory, node_type: string, label: string, risk_level: ActionRiskLevel) => {
    if (!activeWf) return;
    const idx = activeWf.nodes_json.length;
    const newNode: WorkflowNode = {
      id: `n_${Date.now().toString(36).slice(-5)}`,
      category,
      node_type,
      label,
      x: 60 + (idx % 4) * 220,
      y: 60 + Math.floor(idx / 4) * 110,
      risk_level,
      config: { timeout_s: 30, retry: 1 },
    };
    setActiveWf({
      ...activeWf,
      nodes_json: [...activeWf.nodes_json, newNode],
    });
    setSelectedNodeId(newNode.id);
  };

  const handleNodeMouseDown = (e: React.MouseEvent, node: WorkflowNode) => {
    e.stopPropagation();
    if (connectFromId) {
      if (connectFromId !== node.id && activeWf) {
        const exists = activeWf.edges_json.some((ed) => ed.source === connectFromId && ed.target === node.id);
        if (!exists) {
          setActiveWf({
            ...activeWf,
            edges_json: [
              ...activeWf.edges_json,
              { id: `e_${Date.now().toString(36).slice(-5)}`, source: connectFromId, target: node.id, condition_label: '' },
            ],
          });
        }
      }
      setConnectFromId(null);
      return;
    }
    setSelectedNodeId(node.id);
    const rect = canvasRef.current?.getBoundingClientRect();
    if (!rect) return;
    draggingRef.current = {
      nodeId: node.id,
      offsetX: e.clientX - rect.left - node.x,
      offsetY: e.clientY - rect.top - node.y,
    };
  };

  const handleCanvasMouseMove = (e: React.MouseEvent) => {
    const drag = draggingRef.current;
    if (!drag || !canvasRef.current || !activeWf) return;
    const rect = canvasRef.current.getBoundingClientRect();
    const nx = Math.max(12, Math.round(e.clientX - rect.left - drag.offsetX));
    const ny = Math.max(12, Math.round(e.clientY - rect.top - drag.offsetY));
    setActiveWf((prev) =>
      prev
        ? {
            ...prev,
            nodes_json: prev.nodes_json.map((n) => (n.id === drag.nodeId ? { ...n, x: nx, y: ny } : n)),
          }
        : prev
    );
  };

  const handleCanvasMouseUp = () => {
    draggingRef.current = null;
  };

  const updateSelectedNode = (patch: Partial<WorkflowNode>) => {
    if (!activeWf || !selectedNodeId) return;
    setActiveWf({
      ...activeWf,
      nodes_json: activeWf.nodes_json.map((n) => (n.id === selectedNodeId ? { ...n, ...patch } : n)),
    });
  };

  const deleteSelectedNode = () => {
    if (!activeWf || !selectedNodeId) return;
    setActiveWf({
      ...activeWf,
      nodes_json: activeWf.nodes_json.filter((n) => n.id !== selectedNodeId),
      edges_json: activeWf.edges_json.filter((ed) => ed.source !== selectedNodeId && ed.target !== selectedNodeId),
    });
    setSelectedNodeId(null);
  };

  const handleSave = async (bumpVersion = false) => {
    if (!activeWf) return;
    setBusy(true);
    try {
      const res = await saveOrchWorkflowApi({ ...activeWf, bump_version: bumpVersion });
      setToast(`预案「${res.workflow.name}」已保存（v${res.workflow.version}）`);
      await load(res.workflow.id);
    } catch (e) {
      setToast(`保存失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateNew = async () => {
    setBusy(true);
    try {
      const res = await saveOrchWorkflowApi({
        name: `自定义安全编排预案 ${workflows.length + 1}`,
        category: 'cross_domain',
        description: '跨安全域自定义可视化 DAG 编排流程',
        status: 'draft',
        nodes_json: [
          { id: 'n1', category: 'data', node_type: 'query_asset', label: '查询资产上下文', x: 50, y: 80, risk_level: 'R0', config: {} },
          { id: 'n2', category: 'human', node_type: 'auto_dispatch', label: '自动匹配值班人派单', x: 300, y: 80, risk_level: 'R1', config: {} },
        ],
        edges_json: [{ id: 'e1', source: 'n1', target: 'n2', condition_label: '' }],
      });
      setToast(`已新建预案 ${res.workflow.code}`);
      await load(res.workflow.id);
    } catch (e) {
      setToast(`新建失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleExecute = async (mode: 'test_dry_run' | 'manual') => {
    if (!activeWf) return;
    setBusy(true);
    try {
      const res = await executeOrchWorkflowApi(activeWf.id, { trigger_mode: mode });
      setLastRun(res.run);
      setToast(
        res.run.status === 'waiting_approval'
          ? `流程 ${res.run.run_no} 已触发高风险审批门禁，正在等待审批放行`
          : `流程 ${res.run.run_no} 执行完成（状态：${res.run.status}）`
      );
      await load(activeWf.id);
    } catch (e) {
      setToast(`执行失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleApproveAndResume = async () => {
    if (!lastRun) return;
    setBusy(true);
    try {
      const res = await resumeOrchWorkflowRunApi(lastRun.id);
      setLastRun(res.run);
      setToast(`审批已放行，流程 ${res.run.run_no} 已自动续跑完成`);
    } catch (e) {
      setToast(`续跑失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const selectedNode = activeWf?.nodes_json.find((n) => n.id === selectedNodeId) || null;
  const nodeRunMap = new Map((lastRun?.node_logs_json || []).map((l) => [l.node_id, l]));

  return (
    <div className="space-y-3 text-xs">
      {/* Playbook Selector & Actions Bar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <GitBranch className="w-4 h-4 text-blue-700" />
          <select
            value={activeWf?.id || ''}
            onChange={(e) => {
              const found = workflows.find((w) => w.id === e.target.value);
              if (found) {
                setActiveWf(structuredClone(found));
                setSelectedNodeId(found.nodes_json?.[0]?.id || null);
                setLastRun(null);
              }
            }}
            className="px-3 py-1.5 rounded-lg border border-slate-200 bg-white font-semibold text-slate-800 max-w-md"
          >
            {workflows.map((w) => (
              <option key={w.id} value={w.id}>
                [{w.code} v{w.version}] {w.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={handleCreateNew}
            disabled={busy}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> 新建预案
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleSave(false)}
            disabled={busy || !activeWf}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
          >
            <Save className="w-3.5 h-3.5" /> 保存草稿
          </button>
          <button
            type="button"
            onClick={() => handleSave(true)}
            disabled={busy || !activeWf}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-blue-200 bg-blue-50 hover:bg-blue-100 text-blue-700 font-semibold cursor-pointer"
          >
            发布新版本
          </button>
          <button
            type="button"
            onClick={() => handleExecute('test_dry_run')}
            disabled={busy || !activeWf}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-emerald-200 bg-emerald-50 hover:bg-emerald-100 text-emerald-700 font-semibold cursor-pointer"
          >
            <Sparkles className="w-3.5 h-3.5" /> 模拟试运行
          </button>
          <button
            type="button"
            onClick={() => handleExecute('manual')}
            disabled={busy || !activeWf}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" /> 执行编排
          </button>
        </div>
      </div>

      {toast && (
        <div className="px-4 py-2 rounded-lg bg-blue-50 border border-blue-200 text-blue-900 flex items-center justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="text-blue-600 cursor-pointer">×</button>
        </div>
      )}

      {/* 3-Column Visual Editor: Left Palette | Center Interactive DAG Canvas | Right Node Config */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3">
        {/* Left: Node Component Palette */}
        <div className="xl:col-span-3 bg-white rounded-xl border border-slate-200/80 p-3 shadow-2xs space-y-3 max-h-[540px] overflow-y-auto">
          <div className="font-bold text-slate-800 text-xs">节点组件库（点击添加到画布）</div>
          {PALETTE_GROUPS.map((g) => (
            <div key={g.category} className="space-y-1.5">
              <div className="text-[11px] font-semibold text-slate-500">{g.title}</div>
              <div className="space-y-1">
                {g.items.map((it) => (
                  <button
                    key={it.node_type}
                    type="button"
                    onClick={() => addNodeFromPalette(g.category, it.node_type, it.label, it.risk_level)}
                    className={`w-full px-2.5 py-1.5 rounded-lg border text-left flex items-center justify-between hover:opacity-90 cursor-pointer ${g.badgeCls}`}
                  >
                    <span className="font-medium text-[11px]">{it.label}</span>
                    <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${RISK_BADGE[it.risk_level]}`}>
                      {it.risk_level}
                    </span>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>

        {/* Center: Interactive Visual DAG Canvas */}
        <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-3.5 py-2 border-b border-slate-100 flex items-center justify-between bg-slate-50/70">
            <div className="text-[11px] text-slate-600">
              画布交互：<strong>拖拽节点</strong>调整位置 · 选中节点后点击「连线」连接目标节点
              {connectFromId && <span className="ml-2 text-blue-700 font-bold">（请点击目标节点完成连线）</span>}
            </div>
            <span className="text-[10px] text-slate-400">
              节点 {activeWf?.nodes_json.length || 0} · 连线 {activeWf?.edges_json.length || 0}
            </span>
          </div>

          <div
            ref={canvasRef}
            onMouseMove={handleCanvasMouseMove}
            onMouseUp={handleCanvasMouseUp}
            onMouseLeave={handleCanvasMouseUp}
            className="relative flex-1 min-h-[480px] overflow-auto bg-[radial-gradient(#cbd5e1_1px,transparent_1px)] [background-size:18px_18px]"
          >
            <div className="relative min-w-[1160px] min-h-[460px]">
              {/* SVG Edges */}
              <svg className="absolute inset-0 w-full h-full pointer-events-none">
                <defs>
                  <marker id="wf-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                    <path d="M0,0 L8,4 L0,8 Z" fill="#64748b" />
                  </marker>
                </defs>
                {(activeWf?.edges_json || []).map((ed) => {
                  const src = activeWf?.nodes_json.find((n) => n.id === ed.source);
                  const tgt = activeWf?.nodes_json.find((n) => n.id === ed.target);
                  if (!src || !tgt) return null;
                  const x1 = src.x + NODE_W;
                  const y1 = src.y + NODE_H / 2;
                  const x2 = tgt.x;
                  const y2 = tgt.y + NODE_H / 2;
                  const cx = (x1 + x2) / 2;
                  return (
                    <g key={ed.id}>
                      <path
                        d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                        fill="none"
                        stroke="#64748b"
                        strokeWidth="1.8"
                        markerEnd="url(#wf-arrow)"
                      />
                      {ed.condition_label && (
                        <text
                          x={cx}
                          y={(y1 + y2) / 2 - 6}
                          textAnchor="middle"
                          className="fill-slate-600 text-[10px] font-semibold"
                        >
                          {ed.condition_label}
                        </text>
                      )}
                    </g>
                  );
                })}
              </svg>

              {/* Positioned Draggable Nodes */}
              {(activeWf?.nodes_json || []).map((node) => {
                const isSel = node.id === selectedNodeId;
                const runLog = nodeRunMap.get(node.id);
                const statusRing =
                  runLog?.status === 'succeeded'
                    ? 'ring-2 ring-emerald-500 border-emerald-500'
                    : runLog?.status === 'waiting_approval'
                    ? 'ring-2 ring-amber-500 border-amber-500'
                    : isSel
                    ? 'ring-2 ring-blue-600 border-blue-600'
                    : 'border-slate-300 hover:border-blue-400';

                return (
                  <div
                    key={node.id}
                    onMouseDown={(e) => handleNodeMouseDown(e, node)}
                    style={{ left: node.x, top: node.y, width: NODE_W, height: NODE_H }}
                    className={`absolute select-none bg-white rounded-xl border px-3 py-2 shadow-sm cursor-grab active:cursor-grabbing flex flex-col justify-between ${statusRing}`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="text-[10px] uppercase font-mono text-slate-400">{node.category}</span>
                      <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${RISK_BADGE[node.risk_level || 'R0']}`}>
                        {node.risk_level || 'R0'}
                      </span>
                    </div>
                    <div className="font-semibold text-[11px] text-slate-900 truncate">{node.label}</div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right: Selected Node Config & Playbook Metadata */}
        <div className="xl:col-span-3 bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-4 max-h-[540px] overflow-y-auto">
          {selectedNode ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-bold text-slate-800">节点参数配置</span>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setConnectFromId(selectedNode.id)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-blue-50 text-blue-700 hover:bg-blue-100 text-[11px] font-semibold cursor-pointer"
                  >
                    <Link2 className="w-3 h-3" /> 连线
                  </button>
                  <button
                    type="button"
                    onClick={deleteSelectedNode}
                    className="p-1 rounded text-rose-600 hover:bg-rose-50 cursor-pointer"
                    title="删除节点"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">节点名称</label>
                <input
                  value={selectedNode.label}
                  onChange={(e) => updateSelectedNode({ label: e.target.value })}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">动作风险分级（R0–R4 审批门禁）</label>
                <select
                  value={selectedNode.risk_level}
                  onChange={(e) => updateSelectedNode({ risk_level: e.target.value as ActionRiskLevel })}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white"
                >
                  <option value="R0">R0 · 只读查询（免审批）</option>
                  <option value="R1">R1 · 通知/工单（自动）</option>
                  <option value="R2">R2 · 低风险策略（授权自动）</option>
                  <option value="R3">R3 · 高风险动作（单人审批）</option>
                  <option value="R4">R4 · 重大影响（双人审批）</option>
                </select>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">超时(秒)</label>
                  <input
                    type="number"
                    value={selectedNode.config?.timeout_s ?? 30}
                    onChange={(e) =>
                      updateSelectedNode({ config: { ...selectedNode.config, timeout_s: Number(e.target.value) } })
                    }
                    className="w-full px-2 py-1 rounded border border-slate-200"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">自动重试</label>
                  <input
                    type="number"
                    value={selectedNode.config?.retry ?? 1}
                    onChange={(e) =>
                      updateSelectedNode({ config: { ...selectedNode.config, retry: Number(e.target.value) } })
                    }
                    className="w-full px-2 py-1 rounded border border-slate-200"
                  />
                </div>
              </div>
            </div>
          ) : (
            <div className="text-slate-400 text-[11px]">点击画布中的节点以编辑参数</div>
          )}

          {activeWf && (
            <div className="pt-3 border-t border-slate-100 space-y-2 text-[11px]">
              <div className="font-bold text-slate-800">预案治理元数据</div>
              <div>
                <span className="text-slate-400">审批策略：</span>
                <span className="text-slate-700">{activeWf.approval_policy}</span>
              </div>
              <div>
                <span className="text-slate-400">验证标准：</span>
                <span className="text-slate-700">{activeWf.verification_standard}</span>
              </div>
              <div>
                <span className="text-slate-400">回滚策略：</span>
                <span className="text-slate-700">{activeWf.rollback_strategy}</span>
              </div>
              <div className="text-slate-500">
                累计执行 {activeWf.run_count} 次 · 成功 {activeWf.success_count} 次
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Bottom: Execution Logs Panel */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2">
        <div className="flex items-center justify-between">
          <div className="font-bold text-slate-800 flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-blue-700" />
            底部执行日志 {lastRun ? `· ${lastRun.run_no} (${lastRun.status})` : '· 点击上方「模拟试运行」或「执行编排」查看节点执行实录'}
          </div>
          {lastRun?.status === 'waiting_approval' && (
            <button
              type="button"
              onClick={handleApproveAndResume}
              disabled={busy}
              className="px-3 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer"
            >
              审批放行并续跑剩余节点
            </button>
          )}
        </div>
        {lastRun ? (
          <div className="space-y-1.5">
            {lastRun.node_logs_json.map((log, i) => (
              <div key={i} className="px-3 py-2 rounded-lg bg-slate-50 border border-slate-200/70 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div className="flex items-center gap-2">
                  {log.status === 'succeeded' ? (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                  ) : (
                    <ShieldAlert className="w-3.5 h-3.5 text-amber-600" />
                  )}
                  <span className="font-semibold text-slate-900">{log.label}</span>
                  <span className="px-1.5 py-0.5 rounded bg-slate-200 text-slate-700 font-mono text-[10px]">{log.risk_level}</span>
                  <span className="text-slate-600">{log.output}</span>
                </div>
                <span className="font-mono text-[10px] text-slate-400">{log.duration_ms}ms</span>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-[11px] text-slate-400 py-2">尚无本次画布执行日志。</div>
        )}
      </div>
    </div>
  );
};
