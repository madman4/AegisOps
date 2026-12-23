import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  FileCheck2,
  FileSpreadsheet,
  GitBranch,
  GitMerge,
  Layers,
  ListChecks,
  Plus,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  Split,
  Wrench,
  X,
} from 'lucide-react';
import {
  addOrchEvidenceApi,
  createOrchTaskApi,
  createOrchWorkItemApi,
  escalateOrchWorkItemApi,
  fetchOrchOverview,
  fetchOrchWorkItemDetail,
  fetchOrchWorkItems,
  mergeOrchWorkItemsApi,
  splitOrchWorkItemApi,
  syncOrchWorkItemsApi,
  transitionOrchWorkItemApi,
  updateOrchTaskApi,
  type OrchDomain,
  type OrchItemType,
  type OrchOverviewResponse,
  type OrchTask,
  type OrchWorkItem,
  type OrchWorkItemDetailResponse,
} from '../api';

interface OrchestrationWorkbenchProps {
  onOpenSecDeptTicket: () => void;
  onJumpToSoarIncident?: (incidentId: string) => void;
  onSwitchToLegacyWarRoom?: () => void;
}

const DOMAIN_TABS: Array<{ key: 'all' | OrchDomain; label: string }> = [
  { key: 'all', label: '全部安全域' },
  { key: 'risk_governance', label: '风险治理' },
  { key: 'security_incident', label: '安全事件' },
  { key: 'rule_protection', label: '规则防护' },
  { key: 'data_security', label: '数据安全' },
];

const DOMAIN_BADGE: Record<OrchDomain, { label: string; cls: string }> = {
  risk_governance: { label: '风险治理', cls: 'bg-amber-50 text-amber-800 border-amber-200' },
  security_incident: { label: '安全事件', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
  rule_protection: { label: '规则防护', cls: 'bg-blue-50 text-blue-700 border-blue-200' },
  data_security: { label: '数据安全', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
};

const ITEM_TYPE_LABEL: Record<OrchItemType, string> = {
  risk_item: '风险治理事项',
  security_incident: '安全事件',
  detection_finding: '检测发现',
  protection_finding: '防护异常',
  data_security_finding: '数据安全风险',
};

const SEV_META: Record<string, { label: string; cls: string }> = {
  critical: { label: '严重', cls: 'bg-rose-600 text-white' },
  high: { label: '高危', cls: 'bg-orange-500 text-white' },
  medium: { label: '中危', cls: 'bg-amber-100 text-amber-800 border border-amber-200' },
  low: { label: '低危', cls: 'bg-slate-100 text-slate-600 border border-slate-200' },
};

const TASK_STATUS_LABEL: Record<OrchTask['status'], { label: string; cls: string }> = {
  pending: { label: '待接收', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  in_progress: { label: '处置中', cls: 'bg-blue-50 text-blue-700 border-blue-200' },
  reviewing: { label: '复核中', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  completed: { label: '已完成', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  rejected: { label: '已退回', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
};

export const OrchestrationWorkbench: React.FC<OrchestrationWorkbenchProps> = ({
  onOpenSecDeptTicket,
  onJumpToSoarIncident,
  onSwitchToLegacyWarRoom,
}) => {
  const [overview, setOverview] = useState<OrchOverviewResponse | null>(null);
  const [items, setItems] = useState<OrchWorkItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<OrchWorkItemDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  // Filters
  const [domain, setDomain] = useState<'all' | OrchDomain>('all');
  const [itemType, setItemType] = useState<string>('all');
  const [severity, setSeverity] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('active');
  const [q, setQ] = useState('');

  // Right workspace tab
  const [wsTab, setWsTab] = useState<'overview' | 'playbook' | 'tasks' | 'evidence'>('overview');

  // Selection for merge
  const [checkedIds, setCheckedIds] = useState<string[]>([]);

  // Modals / forms
  const [createOpen, setCreateOpen] = useState(false);
  const [newForm, setNewForm] = useState({
    title: '',
    summary: '',
    domain: 'risk_governance' as OrchDomain,
    item_type: 'risk_item' as OrchItemType,
    severity: 'high' as 'critical' | 'high' | 'medium' | 'low',
    business_system: '核心业务系统',
    department: '安全运营中心',
    owner: '',
    exposed: false,
    exploitable: false,
  });

  const [taskDraft, setTaskDraft] = useState({
    title: '',
    assignee: '',
    department: '安全运营中心',
    role_code: 'L2_RESPONDER',
    note: '',
  });
  const [evDraft, setEvDraft] = useState({
    title: '',
    summary: '',
    verified_passed: 'pass' as 'pass' | 'fail' | 'note',
  });

  const loadAll = useCallback(
    async (keepId?: string | null) => {
      setLoading(true);
      try {
        const [ov, listRes] = await Promise.all([
          fetchOrchOverview(),
          fetchOrchWorkItems({
            domain,
            item_type: itemType,
            severity,
            status: statusFilter,
            q: q.trim() || undefined,
          }),
        ]);
        setOverview(ov);
        setItems(listRes.items);
        const target = keepId ?? selectedId ?? listRes.items[0]?.id ?? null;
        if (target && listRes.items.some((i) => i.id === target)) {
          setSelectedId(target);
        } else {
          setSelectedId(listRes.items[0]?.id ?? null);
        }
      } catch (e) {
        setToast(`加载失败：${e instanceof Error ? e.message : String(e)}`);
      } finally {
        setLoading(false);
      }
    },
    [domain, itemType, severity, statusFilter, q, selectedId]
  );

  const loadDetail = useCallback(async (id: string) => {
    try {
      const d = await fetchOrchWorkItemDetail(id);
      setDetail(d);
    } catch {
      setDetail(null);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [domain, itemType, severity, statusFilter]);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    } else {
      setDetail(null);
    }
  }, [selectedId, loadDetail]);

  const handleSyncDomains = async () => {
    setSyncing(true);
    try {
      const res = await syncOrchWorkItemsApi();
      setToast(
        `已完成四大安全域同步：风险治理 ${res.synced.risk_governance || 0} · 安全事件 ${res.synced.security_incident || 0} · 规则防护 ${res.synced.rule_protection || 0} · 数据安全 ${res.synced.data_security || 0}`
      );
      await loadAll();
    } catch (e) {
      setToast(`同步失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSyncing(false);
    }
  };

  const handleCreateItem = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newForm.title.trim()) return;
    try {
      const res = await createOrchWorkItemApi(newForm);
      setCreateOpen(false);
      setNewForm({ ...newForm, title: '', summary: '' });
      setToast(`已登记安全运营事项 ${res.item.item_no}`);
      await loadAll(res.item.id);
    } catch (err) {
      setToast(`创建失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleTransition = async (nextStatus: string) => {
    if (!detail) return;
    try {
      await transitionOrchWorkItemApi(detail.item.id, { status: nextStatus });
      setToast(`事项 ${detail.item.item_no} 状态已更新`);
      await Promise.all([loadAll(detail.item.id), loadDetail(detail.item.id)]);
    } catch (err) {
      setToast(`状态更新失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleEscalate = async () => {
    if (!detail) return;
    const reason = window.prompt('请输入升级为安全事件的原因（将保留原事项并建立溯源关联）：', '风险影响面扩大，需按安全事件启动应急遏制');
    if (reason === null) return;
    try {
      const res = await escalateOrchWorkItemApi(detail.item.id, { reason });
      setToast(`已将 ${detail.item.item_no} 升级为安全事件 ${res.incident.item_no}（原事项已保留关联）`);
      await loadAll(res.incident.id);
    } catch (err) {
      setToast(`升级失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSplit = async () => {
    if (!detail) return;
    const subTitle = window.prompt('请输入拆分后的子事项标题：', `${detail.item.title} - 专项处置项`);
    if (!subTitle?.trim()) return;
    try {
      const res = await splitOrchWorkItemApi(detail.item.id, { sub_title: subTitle.trim() });
      setToast(`已拆分出子事项 ${res.child.item_no}`);
      await Promise.all([loadAll(detail.item.id), loadDetail(detail.item.id)]);
    } catch (err) {
      setToast(`拆分失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleMergeSelected = async () => {
    if (checkedIds.length < 2) return;
    const targetId = checkedIds[0];
    const sourceIds = checkedIds.slice(1);
    const reason = window.prompt(`将把选中的 ${sourceIds.length} 条事项归并到首条事项中，请输入归并原因：`, '同源资产/同根因风险归并治理');
    if (reason === null) return;
    try {
      await mergeOrchWorkItemsApi({ target_id: targetId, source_ids: sourceIds, reason });
      setCheckedIds([]);
      setToast(`已归并 ${sourceIds.length} 条关联事项`);
      await loadAll(targetId);
    } catch (err) {
      setToast(`归并失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleCreateTask = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !taskDraft.title.trim()) return;
    try {
      await createOrchTaskApi(detail.item.id, taskDraft);
      setTaskDraft({ title: '', assignee: '', department: detail.item.department || '安全运营中心', role_code: 'L2_RESPONDER', note: '' });
      setToast('已派发人工处置任务');
      await Promise.all([loadDetail(detail.item.id), loadAll(detail.item.id)]);
    } catch (err) {
      setToast(`派发任务失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleUpdateTaskStatus = async (taskId: string, status: OrchTask['status']) => {
    if (!detail) return;
    try {
      await updateOrchTaskApi(taskId, { status });
      await Promise.all([loadDetail(detail.item.id), loadAll(detail.item.id)]);
    } catch (err) {
      setToast(`更新任务失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleAddEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !evDraft.title.trim()) return;
    try {
      await addOrchEvidenceApi(detail.item.id, {
        evidence_type: evDraft.verified_passed === 'note' ? 'manual_note' : 'verification',
        title: evDraft.title.trim(),
        summary: evDraft.summary.trim(),
        verified_passed: evDraft.verified_passed === 'pass' ? true : evDraft.verified_passed === 'fail' ? false : null,
      });
      setEvDraft({ title: '', summary: '', verified_passed: 'pass' });
      setToast('已留存执行证据与验证结果');
      await Promise.all([loadDetail(detail.item.id), loadAll(detail.item.id)]);
    } catch (err) {
      setToast(`记录证据失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const kpis = overview?.kpis;
  const domainCounts = overview?.domain_counts;

  const getStatusLabel = (item: OrchWorkItem) => {
    const stages = overview?.lifecycles?.[item.item_type] || [];
    return stages.find((s) => s.key === item.status)?.label || item.status;
  };

  return (
    <div className="space-y-4">
      {/* Top 6 Core KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        {[
          {
            label: '活跃安全事项',
            value: kpis?.active_items ?? 0,
            sub: `全域累计 ${domainCounts?.all ?? 0}`,
            tone: 'text-blue-700',
            border: 'border-l-blue-600',
          },
          {
            label: '高危风险事项',
            value: kpis?.high_risk_items ?? 0,
            sub: '严重 + 高危未闭环',
            tone: 'text-rose-600',
            border: 'border-l-rose-600',
          },
          {
            label: '待处置任务',
            value: kpis?.pending_tasks ?? 0,
            sub: `含待审批 ${kpis?.pending_approvals ?? 0}`,
            tone: 'text-amber-700',
            border: 'border-l-amber-500',
          },
          {
            label: '超期事项',
            value: kpis?.overdue_items ?? 0,
            sub: '超过 SLA 截止线',
            tone: (kpis?.overdue_items ?? 0) > 0 ? 'text-rose-600' : 'text-slate-700',
            border: (kpis?.overdue_items ?? 0) > 0 ? 'border-l-rose-500' : 'border-l-slate-300',
          },
          {
            label: '自动化执行成功率',
            value: kpis?.automation_success_rate !== null && kpis?.automation_success_rate !== undefined ? `${kpis.automation_success_rate}%` : '暂无执行',
            sub: `累计动作 ${kpis?.total_action_runs ?? 0} 次`,
            tone: 'text-emerald-700',
            border: 'border-l-emerald-600',
          },
          {
            label: '风险治理完成率',
            value: `${kpis?.risk_completion_rate ?? 0}%`,
            sub: '风险治理域闭环占比',
            tone: 'text-slate-800',
            border: 'border-l-slate-600',
          },
        ].map((card) => (
          <div
            key={card.label}
            className={`bg-white rounded-xl border border-slate-200/80 border-l-4 ${card.border} px-4 py-3 shadow-2xs`}
          >
            <div className="text-[11px] text-slate-500 font-medium">{card.label}</div>
            <div className={`text-xl font-bold mt-1 tabular-nums ${card.tone}`}>{card.value}</div>
            <div className="text-[10px] text-slate-400 mt-0.5">{card.sub}</div>
          </div>
        ))}
      </div>

      {/* Domain Filter Bar & Action Toolbar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {DOMAIN_TABS.map((t) => {
              const count = domainCounts ? domainCounts[t.key] : 0;
              const active = domain === t.key;
              return (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => setDomain(t.key)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                    active
                      ? 'bg-blue-700 text-white'
                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-slate-900'
                  }`}
                >
                  {t.label}
                  <span className={`ml-1.5 text-[10px] px-1.5 py-0.5 rounded-full ${active ? 'bg-white/20 text-white' : 'bg-white text-slate-500'}`}>
                    {count}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            {checkedIds.length >= 2 && (
              <button
                type="button"
                onClick={handleMergeSelected}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-semibold cursor-pointer"
              >
                <GitMerge className="w-3.5 h-3.5" /> 归并选中 ({checkedIds.length})
              </button>
            )}
            <button
              type="button"
              onClick={handleSyncDomains}
              disabled={syncing}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
              {syncing ? '同步中...' : '同步全域事项'}
            </button>
            <button
              type="button"
              onClick={onOpenSecDeptTicket}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-blue-200 bg-blue-50 hover:bg-blue-100 text-blue-700 font-semibold cursor-pointer"
            >
              <FileSpreadsheet className="w-3.5 h-3.5" /> 引入安全部工单
            </button>
            <button
              type="button"
              onClick={() => setCreateOpen(true)}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> 登记事项
            </button>
            {onSwitchToLegacyWarRoom && (
              <button
                type="button"
                onClick={onSwitchToLegacyWarRoom}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 font-medium cursor-pointer"
              >
                经典作战室
              </button>
            )}
          </div>
        </div>

        {/* Multi-facet Filter Row */}
        <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-slate-100 text-xs">
          <div className="relative flex-1 min-w-[200px] max-w-sm">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void loadAll();
              }}
              placeholder="搜索事项编号、标题、来源系统..."
              className="w-full pl-8 pr-3 py-1.5 rounded-lg border border-slate-200 text-xs focus:outline-none focus:border-blue-500"
            />
          </div>
          <select
            value={itemType}
            onChange={(e) => setItemType(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-xs text-slate-700"
          >
            <option value="all">全部事项类型</option>
            <option value="risk_item">风险治理事项</option>
            <option value="security_incident">安全事件</option>
            <option value="detection_finding">检测发现</option>
            <option value="protection_finding">防护异常</option>
            <option value="data_security_finding">数据安全风险</option>
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-xs text-slate-700"
          >
            <option value="all">全部风险等级</option>
            <option value="critical">严重</option>
            <option value="high">高危</option>
            <option value="medium">中危</option>
            <option value="low">低危</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-xs text-slate-700"
          >
            <option value="active">仅未闭环事项</option>
            <option value="overdue">仅超期事项</option>
            <option value="all">全部状态（含已闭环）</option>
          </select>
          <button
            type="button"
            onClick={() => void loadAll()}
            className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-medium cursor-pointer"
          >
            筛选
          </button>
        </div>
      </div>

      {toast && (
        <div className="px-4 py-2 rounded-lg bg-blue-50 border border-blue-200 text-blue-900 text-xs flex items-center justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="text-blue-500 hover:text-blue-800 cursor-pointer">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Main Split: Left Work Item List (5 cols) + Right 11-Section Unified Workspace (7 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left List */}
        <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-4 py-2.5 border-b border-slate-100 flex items-center justify-between text-xs">
            <span className="font-bold text-slate-800 flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5 text-blue-700" />
              统一安全运营事项 ({items.length})
            </span>
            <span className="text-[11px] text-slate-400">按综合风险分 & SLA 优先排序</span>
          </div>
          <div className="divide-y divide-slate-100 max-h-[680px] overflow-y-auto">
            {loading && items.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">正在加载统一安全运营事项...</div>
            ) : items.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400 space-y-2">
                <div>当前筛选条件下暂无安全运营事项</div>
                <button
                  type="button"
                  onClick={handleSyncDomains}
                  className="px-3 py-1.5 rounded-lg bg-blue-50 text-blue-700 font-semibold hover:bg-blue-100 cursor-pointer"
                >
                  从四大安全域同步事项
                </button>
              </div>
            ) : (
              items.map((it) => {
                const active = it.id === selectedId;
                const dMeta = DOMAIN_BADGE[it.domain] || DOMAIN_BADGE.risk_governance;
                const sMeta = SEV_META[it.severity] || SEV_META.high;
                const checked = checkedIds.includes(it.id);
                return (
                  <div
                    key={it.id}
                    onClick={() => setSelectedId(it.id)}
                    className={`px-3.5 py-3 cursor-pointer transition-colors border-l-2 ${
                      active ? 'bg-blue-50/60 border-l-blue-700' : 'hover:bg-slate-50 border-l-transparent'
                    }`}
                  >
                    <div className="flex items-start gap-2">
                      <input
                        type="checkbox"
                        checked={checked}
                        onClick={(e) => e.stopPropagation()}
                        onChange={(e) => {
                          setCheckedIds((prev) =>
                            e.target.checked ? [...prev, it.id] : prev.filter((x) => x !== it.id)
                          );
                        }}
                        className="mt-1 rounded border-slate-300 cursor-pointer"
                        title="勾选用于同源事项归并"
                      />
                      <div className="flex-1 min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center justify-between gap-1.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[11px] font-bold text-slate-600">{it.item_no}</span>
                            <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${dMeta.cls}`}>
                              {dMeta.label}
                            </span>
                            <span className="text-[10px] text-slate-500">{ITEM_TYPE_LABEL[it.item_type]}</span>
                          </div>
                          <div className="flex items-center gap-1">
                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${sMeta.cls}`}>{sMeta.label}</span>
                            <span className="px-1.5 py-0.5 rounded bg-slate-900 text-white font-mono text-[10px] font-bold">
                              {it.risk_score}分
                            </span>
                          </div>
                        </div>
                        <div className="text-xs font-semibold text-slate-900 line-clamp-2 leading-snug">
                          {it.title}
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                          <span className="truncate">
                            {it.business_system} · {it.owner || '待指派'}
                          </span>
                          <div className="flex items-center gap-1.5 shrink-0">
                            {it.is_overdue && (
                              <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200 text-[10px] font-semibold">
                                超期
                              </span>
                            )}
                            <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-medium">
                              {getStatusLabel(it)}
                            </span>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right: 11-Section Unified Workspace */}
        <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          {!detail ? (
            <div className="p-12 text-center text-xs text-slate-400">请在左侧选择一条安全运营事项进入统一处置工作区</div>
          ) : (
            <div className="flex flex-col h-full">
              {/* Workspace Header */}
              <div className="px-5 py-4 border-b border-slate-100 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-xs font-bold text-blue-700">{detail.item.item_no}</span>
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${(DOMAIN_BADGE[detail.item.domain] || DOMAIN_BADGE.risk_governance).cls}`}>
                        {(DOMAIN_BADGE[detail.item.domain] || DOMAIN_BADGE.risk_governance).label}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                        {ITEM_TYPE_LABEL[detail.item.item_type]}
                      </span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${(SEV_META[detail.item.severity] || SEV_META.high).cls}`}>
                        {(SEV_META[detail.item.severity] || SEV_META.high).label} · {detail.item.risk_score}分
                      </span>
                    </div>
                    <h3 className="text-sm font-bold text-slate-900 leading-snug">{detail.item.title}</h3>
                    <div className="text-[11px] text-slate-500">
                      来源：{detail.item.source_system} · 业务系统：{detail.item.business_system} · 责任部门：{detail.item.department} · 责任人：{detail.item.owner || '待指派'}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 text-xs shrink-0">
                    {detail.item.item_type !== 'security_incident' && (
                      <button
                        type="button"
                        onClick={handleEscalate}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-rose-200 bg-rose-50 hover:bg-rose-100 text-rose-700 font-semibold cursor-pointer"
                      >
                        <ArrowUpRight className="w-3.5 h-3.5" /> 升级为事件
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={handleSplit}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-medium cursor-pointer"
                    >
                      <Split className="w-3.5 h-3.5" /> 拆分
                    </button>
                    {detail.item.linked_soar_incident_id && onJumpToSoarIncident && (
                      <button
                        type="button"
                        onClick={() => onJumpToSoarIncident(detail.item.linked_soar_incident_id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
                      >
                        打开作战室
                      </button>
                    )}
                  </div>
                </div>

                {/* Independent Per-Type Lifecycle Stepper */}
                <div className="bg-slate-50 rounded-lg p-2.5 border border-slate-200/70">
                  <div className="flex items-center justify-between text-[10px] text-slate-500 mb-1.5">
                    <span>独立业务生命周期（{ITEM_TYPE_LABEL[detail.item.item_type]}）· 点击阶段流转</span>
                    <span>
                      验证状态：
                      <strong className={detail.item.verification_status === 'passed' ? 'text-emerald-700' : 'text-amber-700'}>
                        {detail.item.verification_status === 'passed' ? '复测通过' : detail.item.verification_status === 'failed' ? '复测未通过' : '待验证'}
                      </strong>
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {detail.lifecycle.map((stage) => {
                      const isCurrent = detail.item.status === stage.key;
                      return (
                        <button
                          key={stage.key}
                          type="button"
                          onClick={() => !isCurrent && handleTransition(stage.key)}
                          className={`px-2.5 py-1 rounded-md text-[11px] font-semibold transition-colors cursor-pointer ${
                            isCurrent
                              ? stage.closed
                                ? 'bg-emerald-600 text-white'
                                : 'bg-blue-700 text-white'
                              : 'bg-white border border-slate-200 text-slate-600 hover:border-blue-400 hover:text-blue-700'
                          }`}
                        >
                          {stage.label}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* Workspace Sub-tabs */}
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  {[
                    { key: 'overview', label: '概览与风险分析', icon: <ShieldAlert className="w-3.5 h-3.5" /> },
                    { key: 'playbook', label: `预案/动作/审批 (${detail.action_runs.length + detail.approvals.length})`, icon: <GitBranch className="w-3.5 h-3.5" /> },
                    { key: 'tasks', label: `人员任务 (${detail.tasks.length + detail.soar_work_orders.length})`, icon: <ListChecks className="w-3.5 h-3.5" /> },
                    { key: 'evidence', label: `证据与验证 (${detail.evidences.length})`, icon: <FileCheck2 className="w-3.5 h-3.5" /> },
                  ].map((tb) => (
                    <button
                      key={tb.key}
                      type="button"
                      onClick={() => setWsTab(tb.key as typeof wsTab)}
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                        wsTab === tb.key
                          ? 'bg-slate-900 text-white'
                          : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                      }`}
                    >
                      {tb.icon}
                      {tb.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Workspace Body */}
              <div className="p-5 overflow-y-auto max-h-[520px] space-y-4 text-xs">
                {wsTab === 'overview' && (
                  <>
                    {/* 1. 事项概览 */}
                    <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200/80 space-y-1.5">
                      <div className="font-bold text-slate-800">1. 事项摘要与原生域上下文</div>
                      <p className="text-slate-600 leading-relaxed">{detail.item.summary || '暂无摘要说明'}</p>
                      {Object.keys(detail.item.domain_payload_json || {}).length > 0 && (
                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {Object.entries(detail.item.domain_payload_json).map(([k, v]) =>
                            v !== '' && v !== null && v !== undefined && typeof v !== 'object' ? (
                              <span key={k} className="px-2 py-0.5 rounded bg-white border border-slate-200 text-[11px] text-slate-700 font-mono">
                                {k}: {String(v)}
                              </span>
                            ) : null
                          )}
                        </div>
                      )}
                    </div>

                    {/* 2. 多维风险分析 */}
                    <div className="p-3.5 rounded-lg border border-slate-200 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-slate-800">2. 多维综合风险评分拆解（非单一 CVSS）</span>
                        <span className="font-mono font-bold text-blue-700">{detail.item.risk_score} / 100</span>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-[11px]">
                        {[
                          ['严重程度', detail.item.risk_factors_json?.severity_pts],
                          ['资产重要性', detail.item.risk_factors_json?.asset_criticality_pts],
                          ['暴露面可达性', detail.item.risk_factors_json?.exposure_pts],
                          ['利用证据', detail.item.risk_factors_json?.exploitability_pts],
                          ['数据敏感等级', detail.item.risk_factors_json?.data_sensitivity_pts],
                          ['防护缺口修正', detail.item.risk_factors_json?.defense_gap_pts],
                        ].map(([k, v]) => (
                          <div key={String(k)} className="px-2.5 py-1.5 rounded bg-slate-50 border border-slate-100 flex items-center justify-between">
                            <span className="text-slate-500">{k}</span>
                            <span className="font-mono font-bold text-slate-800">{v ?? '-'}</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* 3 & 4. 关联资产 & 关联业务系统 */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      <div className="p-3.5 rounded-lg border border-slate-200 space-y-1.5">
                        <div className="font-bold text-slate-800 flex items-center gap-1.5">
                          <Server className="w-3.5 h-3.5 text-blue-700" /> 3. 关联资产 ({detail.item.asset_refs_json?.length || 0})
                        </div>
                        {(detail.item.asset_refs_json || []).length === 0 ? (
                          <div className="text-slate-400 text-[11px]">暂未绑定具体主机/数据资产</div>
                        ) : (
                          detail.item.asset_refs_json.map((a, idx) => (
                            <div key={idx} className="text-[11px] text-slate-700 font-mono bg-slate-50 px-2 py-1 rounded">
                              {a.name || a.asset_uuid} {a.ip ? `(${a.ip}${a.port ? `:${a.port}` : ''})` : ''}
                            </div>
                          ))
                        )}
                      </div>
                      <div className="p-3.5 rounded-lg border border-slate-200 space-y-1.5">
                        <div className="font-bold text-slate-800 flex items-center gap-1.5">
                          <Shield className="w-3.5 h-3.5 text-blue-700" /> 4. 业务归属与 SLA
                        </div>
                        <div className="text-[11px] text-slate-600 space-y-1">
                          <div>业务系统：<strong className="text-slate-900">{detail.item.business_system}</strong></div>
                          <div>责任部门：<strong className="text-slate-900">{detail.item.department}</strong></div>
                          <div>SLA 截止：<span className="font-mono">{detail.item.sla_due_at ? new Date(detail.item.sla_due_at).toLocaleString('zh-CN') : '—'}</span></div>
                        </div>
                      </div>
                    </div>

                    {/* 关联/归并/升级链路 */}
                    {detail.links.length > 0 && (
                      <div className="p-3.5 rounded-lg border border-slate-200 space-y-2">
                        <div className="font-bold text-slate-800">跨域关联 / 归并 / 升级溯源 ({detail.links.length})</div>
                        {detail.links.map((lk) => (
                          <div key={lk.id} className="text-[11px] bg-slate-50 px-2.5 py-1.5 rounded flex items-center justify-between gap-2">
                            <span>
                              <span className="font-mono font-bold text-blue-700">{lk.source_item_no}</span>
                              <span className="mx-1.5 px-1.5 py-0.5 rounded bg-slate-200 text-slate-700 text-[10px]">{lk.relation_type}</span>
                              <span className="font-mono font-bold text-slate-800">{lk.target_item_no}</span>
                            </span>
                            <span className="text-slate-500 truncate">{lk.note}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                )}

                {wsTab === 'playbook' && (
                  <div className="space-y-4">
                    <div className="space-y-2">
                      <div className="font-bold text-slate-800">5. 适用应急预案 ({detail.matched_playbooks.length})</div>
                      {detail.matched_playbooks.length === 0 ? (
                        <div className="text-slate-400 text-[11px]">暂无已配置预案，可在「预案与编排」中新建</div>
                      ) : (
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                          {detail.matched_playbooks.map((pb) => (
                            <div key={pb.id} className="p-2.5 rounded-lg border border-slate-200 bg-slate-50/70">
                              <div className="font-semibold text-slate-900">{pb.name}</div>
                              <div className="text-[11px] text-slate-500 line-clamp-2 mt-0.5">{pb.description}</div>
                              <div className="text-[10px] text-slate-400 mt-1">负责人：{pb.owner} · SLA {pb.sla_hours}h</div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="space-y-2">
                      <div className="font-bold text-slate-800">6 & 7. 流程与自动化动作记录 ({detail.action_runs.length})</div>
                      {detail.action_runs.length === 0 ? (
                        <div className="p-3 rounded-lg bg-slate-50 text-slate-400 text-[11px]">该事项暂无自动化动作执行记录</div>
                      ) : (
                        detail.action_runs.map((ar: any) => (
                          <div key={ar.id} className="p-2.5 rounded-lg border border-slate-200 flex items-center justify-between gap-2">
                            <div>
                              <div className="font-semibold text-slate-800">{ar.action_name}</div>
                              <div className="text-[10px] text-slate-500">风险等级：{ar.action_risk_level} · 执行人：{ar.executor}</div>
                            </div>
                            <span className="px-2 py-0.5 rounded bg-blue-50 text-blue-700 font-semibold text-[10px]">{ar.status}</span>
                          </div>
                        ))
                      )}
                    </div>

                    <div className="space-y-2">
                      <div className="font-bold text-slate-800">9. 安全审批记录 ({detail.approvals.length})</div>
                      {detail.approvals.length === 0 ? (
                        <div className="p-3 rounded-lg bg-slate-50 text-slate-400 text-[11px]">暂无待审或已审记录</div>
                      ) : (
                        detail.approvals.map((ap: any) => (
                          <div key={ap.id} className="p-2.5 rounded-lg border border-slate-200 flex items-center justify-between">
                            <div>
                              <div className="font-semibold text-slate-800">{ap.action_name}（{ap.action_risk_level}）</div>
                              <div className="text-[10px] text-slate-500">申请人：{ap.requester} · 审批人：{ap.approver || '待审批'}</div>
                            </div>
                            <span className="px-2 py-0.5 rounded bg-amber-50 text-amber-700 font-semibold text-[10px]">{ap.status}</span>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}

                {wsTab === 'tasks' && (
                  <div className="space-y-4">
                    <form onSubmit={handleCreateTask} className="p-3 rounded-lg bg-slate-50 border border-slate-200 grid grid-cols-1 sm:grid-cols-12 gap-2">
                      <input
                        required
                        value={taskDraft.title}
                        onChange={(e) => setTaskDraft({ ...taskDraft, title: e.target.value })}
                        placeholder="输入人工处置/复核任务标题..."
                        className="sm:col-span-5 px-2.5 py-1.5 rounded border border-slate-200 bg-white text-xs"
                      />
                      <input
                        value={taskDraft.assignee}
                        onChange={(e) => setTaskDraft({ ...taskDraft, assignee: e.target.value })}
                        placeholder="责任人姓名"
                        className="sm:col-span-3 px-2.5 py-1.5 rounded border border-slate-200 bg-white text-xs"
                      />
                      <select
                        value={taskDraft.role_code}
                        onChange={(e) => setTaskDraft({ ...taskDraft, role_code: e.target.value })}
                        className="sm:col-span-2 px-2 py-1.5 rounded border border-slate-200 bg-white text-xs"
                      >
                        <option value="L1_TRIAGE">L1 研判</option>
                        <option value="L2_RESPONDER">L2 处置</option>
                        <option value="L3_EXPERT">L3 专家</option>
                        <option value="APP_OWNER">业务运维</option>
                      </select>
                      <button
                        type="submit"
                        className="sm:col-span-2 px-3 py-1.5 rounded bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
                      >
                        派发任务
                      </button>
                    </form>

                    <div className="space-y-2">
                      <div className="font-bold text-slate-800">8. 独立人员处置任务 ({detail.tasks.length})</div>
                      {detail.tasks.length === 0 ? (
                        <div className="text-slate-400 text-[11px]">暂无编排任务，请在上方派发</div>
                      ) : (
                        detail.tasks.map((t) => {
                          const st = TASK_STATUS_LABEL[t.status] || TASK_STATUS_LABEL.pending;
                          return (
                            <div key={t.id} className="p-3 rounded-lg border border-slate-200 flex flex-wrap items-center justify-between gap-2">
                              <div>
                                <div className="flex items-center gap-1.5">
                                  <span className="font-mono font-bold text-slate-700">{t.task_no}</span>
                                  <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${st.cls}`}>{st.label}</span>
                                  <span className="text-[10px] text-slate-400">{t.role_code}</span>
                                </div>
                                <div className="font-semibold text-slate-900 mt-0.5">{t.title}</div>
                                <div className="text-[11px] text-slate-500">责任人：{t.assignee || '未指派'} · 部门：{t.department}</div>
                              </div>
                              <div className="flex items-center gap-1">
                                {t.status === 'pending' && (
                                  <button
                                    type="button"
                                    onClick={() => handleUpdateTaskStatus(t.id, 'in_progress')}
                                    className="px-2 py-1 rounded bg-blue-600 text-white text-[11px] font-semibold cursor-pointer"
                                  >
                                    开始处置
                                  </button>
                                )}
                                {t.status !== 'completed' && (
                                  <button
                                    type="button"
                                    onClick={() => handleUpdateTaskStatus(t.id, 'completed')}
                                    className="px-2 py-1 rounded bg-emerald-600 text-white text-[11px] font-semibold cursor-pointer"
                                  >
                                    标记完成
                                  </button>
                                )}
                              </div>
                            </div>
                          );
                        })
                      )}
                    </div>

                    {detail.soar_work_orders.length > 0 && (
                      <div className="space-y-2">
                        <div className="font-bold text-slate-800">关联 SOAR 处置工单 ({detail.soar_work_orders.length})</div>
                        {detail.soar_work_orders.map((wo) => (
                          <div key={wo.id} className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between text-[11px]">
                            <div>
                              <span className="font-mono font-bold text-blue-700">{wo.work_order_no}</span> · {wo.hostname} ({wo.ip_address}) · {wo.component}
                            </div>
                            <span className="text-slate-600">责任人：{wo.owner} · {wo.status}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {wsTab === 'evidence' && (
                  <div className="space-y-4">
                    <form onSubmit={handleAddEvidence} className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-2">
                      <div className="font-bold text-slate-800">10 & 11. 登记执行证据 / 治理结果验证</div>
                      <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                        <input
                          required
                          value={evDraft.title}
                          onChange={(e) => setEvDraft({ ...evDraft, title: e.target.value })}
                          placeholder="证据/复测标题（如：Kibana 漏洞复扫无检出）"
                          className="sm:col-span-6 px-2.5 py-1.5 rounded border border-slate-200 bg-white text-xs"
                        />
                        <select
                          value={evDraft.verified_passed}
                          onChange={(e) => setEvDraft({ ...evDraft, verified_passed: e.target.value as any })}
                          className="sm:col-span-3 px-2 py-1.5 rounded border border-slate-200 bg-white text-xs"
                        >
                          <option value="pass">复测验证：通过</option>
                          <option value="fail">复测验证：未通过</option>
                          <option value="note">普通执行证据</option>
                        </select>
                        <button
                          type="submit"
                          className="sm:col-span-3 px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer"
                        >
                          留存证据
                        </button>
                      </div>
                      <input
                        value={evDraft.summary}
                        onChange={(e) => setEvDraft({ ...evDraft, summary: e.target.value })}
                        placeholder="补充扫描报告摘要、命令回显或验证结果说明..."
                        className="w-full px-2.5 py-1.5 rounded border border-slate-200 bg-white text-xs"
                      />
                    </form>

                    <div className="space-y-2">
                      {detail.evidences.length === 0 ? (
                        <div className="text-slate-400 text-[11px]">暂无执行证据记录</div>
                      ) : (
                        detail.evidences.map((ev) => (
                          <div key={ev.id} className="p-3 rounded-lg border border-slate-200 space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                                {ev.verified_passed === true && <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />}
                                {ev.verified_passed === false && <AlertTriangle className="w-3.5 h-3.5 text-rose-600" />}
                                {ev.verified_passed === null && <Clock className="w-3.5 h-3.5 text-slate-400" />}
                                {ev.title}
                              </div>
                              <span className="text-[10px] text-slate-400 font-mono">
                                {ev.actor} · {new Date(ev.created_at).toLocaleString('zh-CN')}
                              </span>
                            </div>
                            {ev.summary && <div className="text-[11px] text-slate-600">{ev.summary}</div>}
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Create Work Item Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden text-xs">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
              <div className="font-bold text-sm text-slate-900 flex items-center gap-1.5">
                <Wrench className="w-4 h-4 text-blue-700" /> 登记统一安全运营事项
              </div>
              <button onClick={() => setCreateOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateItem} className="p-4 space-y-3">
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">事项标题 *</label>
                <input
                  required
                  value={newForm.title}
                  onChange={(e) => setNewForm({ ...newForm, title: e.target.value })}
                  placeholder="例如：核心网关 WAF 防护策略误报激增需调优"
                  className="w-full px-3 py-1.5 rounded-lg border border-slate-200"
                />
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">安全业务域</label>
                  <select
                    value={newForm.domain}
                    onChange={(e) => {
                      const d = e.target.value as OrchDomain;
                      const defaultType: Record<OrchDomain, OrchItemType> = {
                        risk_governance: 'risk_item',
                        security_incident: 'security_incident',
                        rule_protection: 'protection_finding',
                        data_security: 'data_security_finding',
                      };
                      setNewForm({ ...newForm, domain: d, item_type: defaultType[d] });
                    }}
                    className="w-full px-2 py-1.5 rounded-lg border border-slate-200 bg-white"
                  >
                    <option value="risk_governance">风险治理</option>
                    <option value="security_incident">安全事件</option>
                    <option value="rule_protection">规则防护</option>
                    <option value="data_security">数据安全</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">事项类型</label>
                  <select
                    value={newForm.item_type}
                    onChange={(e) => setNewForm({ ...newForm, item_type: e.target.value as OrchItemType })}
                    className="w-full px-2 py-1.5 rounded-lg border border-slate-200 bg-white"
                  >
                    <option value="risk_item">风险治理事项</option>
                    <option value="security_incident">安全事件</option>
                    <option value="detection_finding">检测发现</option>
                    <option value="protection_finding">防护异常</option>
                    <option value="data_security_finding">数据安全风险</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">风险等级</label>
                  <select
                    value={newForm.severity}
                    onChange={(e) => setNewForm({ ...newForm, severity: e.target.value as any })}
                    className="w-full px-2 py-1.5 rounded-lg border border-slate-200 bg-white"
                  >
                    <option value="critical">严重</option>
                    <option value="high">高危</option>
                    <option value="medium">中危</option>
                    <option value="low">低危</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-3 gap-2">
                <input
                  value={newForm.business_system}
                  onChange={(e) => setNewForm({ ...newForm, business_system: e.target.value })}
                  placeholder="业务系统"
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
                <input
                  value={newForm.department}
                  onChange={(e) => setNewForm({ ...newForm, department: e.target.value })}
                  placeholder="责任部门"
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
                <input
                  value={newForm.owner}
                  onChange={(e) => setNewForm({ ...newForm, owner: e.target.value })}
                  placeholder="责任人"
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
              </div>
              <textarea
                rows={3}
                value={newForm.summary}
                onChange={(e) => setNewForm({ ...newForm, summary: e.target.value })}
                placeholder="事项详细说明..."
                className="w-full px-3 py-1.5 rounded-lg border border-slate-200"
              />
              <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setCreateOpen(false)}
                  className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
                >
                  提交登记
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
