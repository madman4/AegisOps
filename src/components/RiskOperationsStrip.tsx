import React, { useCallback, useEffect, useMemo, useState } from 'react';
import type { EChartsOption } from 'echarts';
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Info,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { EChartBox } from './EChartBox';
import {
  decideApprovalApi,
  fetchOpsMetrics,
  fetchUnifiedInboxTodos,
  fetchUnifiedRisks,
  recalculateUnifiedRisksApi,
  runIntelAssetCollisionApi,
  type OpsMetricItem,
  type OpsTrendGranularity,
  type OpsTrendPoint,
  type ScoringModelSpec,
  type UnifiedInboxTodo,
  type UnifiedRiskItem,
} from '../api';
import type { NavTab } from '../types';
import type { DataSecuritySection } from './DataSecurityView';

interface RiskOperationsStripProps {
  onOpenRisk: (riskId: string) => void;
  onNavigate: (tab: NavTab) => void;
  onOpenDataSecurity?: (section: DataSecuritySection) => void;
  onOpenSecurityEvents?: (subView: 'duty' | 'audit') => void;
}

const LEVEL_BADGE: Record<string, string> = {
  critical: 'bg-rose-100 text-rose-700 border-rose-200',
  high: 'bg-orange-100 text-orange-700 border-orange-200',
  medium: 'bg-amber-100 text-amber-700 border-amber-200',
  low: 'bg-slate-100 text-slate-600 border-slate-200',
};

const PAGE_SIZE = 5;

export const RiskOperationsStrip: React.FC<RiskOperationsStripProps> = ({
  onOpenRisk,
  onNavigate,
  onOpenDataSecurity,
  onOpenSecurityEvents,
}) => {
  const [risks, setRisks] = useState<UnifiedRiskItem[]>([]);
  const [riskStats, setRiskStats] = useState({ total: 0, open: 0, critical: 0, high: 0, closedVerified: 0, exceptions: 0 });
  const [scoringModel, setScoringModel] = useState<ScoringModelSpec | null>(null);
  const [showScoringInfo, setShowScoringInfo] = useState(false);

  const [todos, setTodos] = useState<UnifiedInboxTodo[]>([]);
  const [todoCounts, setTodoCounts] = useState({
    all: 0,
    high_risk_approval: 0,
    risk_remediation: 0,
    alert_triage: 0,
    asset_ownership: 0,
    data_security: 0,
  });
  const [todoFilter, setTodoFilter] = useState<'all' | UnifiedInboxTodo['category']>('all');
  const [todoPage, setTodoPage] = useState(1);

  const [metrics, setMetrics] = useState<OpsMetricItem[]>([]);
  const [opsTrend, setOpsTrend] = useState<OpsTrendPoint[]>([]);
  const [granularity, setGranularity] = useState<OpsTrendGranularity>('day');
  const [notice,setNotice] = useState('');
  const [busy, setBusy] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const [rRes, tRes, mRes] = await Promise.all([
        fetchUnifiedRisks({ status: 'active', limit: 8 }),
        fetchUnifiedInboxTodos(),
        fetchOpsMetrics(granularity),
      ]);
      setRisks(rRes.items || []);
      setRiskStats(rRes.stats);
      setScoringModel(rRes.scoringModel);
      setTodos(tRes.items || []);
      setTodoCounts(tRes.counts);
      setMetrics(mRes.metrics || []);
      setOpsTrend(mRes.ops_trend || []);
    } catch {
      // keep non-blocking on dashboard
    }
  }, [granularity]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const filteredTodos = useMemo(() => {
    if (todoFilter === 'all') return todos;
    return todos.filter((t) => t.category === todoFilter);
  }, [todos, todoFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredTodos.length / PAGE_SIZE));
  const pagedTodos = filteredTodos.slice((todoPage - 1) * PAGE_SIZE, todoPage * PAGE_SIZE);

  useEffect(() => {
    setTodoPage(1);
  }, [todoFilter]);

  const handleRecalc = async () => {
    setBusy(true);
    try {
      await recalculateUnifiedRisksApi();
      setNotice('风险已重新计算');
      await loadData();
    } catch (e) { setNotice(String(e)); } finally {
      setBusy(false);
    }
  };

  const handleQuickApprove = async (id: string, decision: 'approved' | 'rejected') => {
    setBusy(true);
    try {
      const {run} = await decideApprovalApi(id, { decision, comment: decision === 'approved' ? '统一待办中心审批通过' : '统一待办中心驳回' });
      setNotice(decision === 'rejected' ? '审批已驳回' : run?.error_detail || (run?.status === 'pending_verification' ? '已提交至外部系统，等待验证' : '审批已记录，请核对执行状态'));
      await loadData();
    } catch (e) { setNotice(String(e)); } finally {
      setBusy(false);
    }
  };

  const handleTodoClick = (item: UnifiedInboxTodo) => {
    if (item.category === 'risk_remediation') {
      onOpenRisk(item.target_id);
    } else if (item.category === 'alert_triage') {
      onOpenSecurityEvents ? onOpenSecurityEvents('duty') : onNavigate('security_events');
    } else if (item.category === 'asset_ownership') {
      onNavigate('assets');
    } else if (item.category === 'data_security') {
      onOpenDataSecurity ? onOpenDataSecurity('baselines') : onNavigate('data_security');
    }
  };

  const latestPt = opsTrend.length > 0 ? opsTrend[opsTrend.length - 1] : null;

  const opsTrendOption = useMemo<EChartsOption>(() => {
    const labels = opsTrend.map((p) => p.label);
    return {
      animationDuration: 350,
      tooltip: {
        trigger: 'axis',
        backgroundColor: 'rgba(15, 23, 42, 0.94)',
        borderWidth: 0,
        textStyle: { color: '#f8fafc', fontSize: 11 },
      },
      grid: {
        left: 34,
        right: 16,
        top: 14,
        bottom: 24,
        containLabel: false,
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: labels,
        axisLine: { lineStyle: { color: '#e2e8f0' } },
        axisTick: { show: false },
        axisLabel: {
          color: '#94a3b8',
          fontSize: 10,
          fontFamily: 'ui-monospace, SFMono-Regular, monospace',
        },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        splitLine: { lineStyle: { color: '#f1f5f9', type: 'dashed' } },
        axisLabel: {
          color: '#94a3b8',
          fontSize: 10,
          fontFamily: 'ui-monospace, SFMono-Regular, monospace',
        },
      },
      series: [
        {
          name: '待办',
          type: 'line',
          smooth: 0.35,
          showSymbol: opsTrend.length <= 12,
          symbolSize: 5,
          lineStyle: { width: 2.2, color: '#f59e0b' },
          itemStyle: { color: '#f59e0b' },
          areaStyle: {
            color: {
              type: 'linear',
              x: 0,
              y: 0,
              x2: 0,
              y2: 1,
              colorStops: [
                { offset: 0, color: 'rgba(245, 158, 11, 0.18)' },
                { offset: 1, color: 'rgba(245, 158, 11, 0.01)' },
              ],
            },
          },
          data: opsTrend.map((p) => p.todos),
        },
        {
          name: '核心风险',
          type: 'line',
          smooth: 0.35,
          showSymbol: opsTrend.length <= 12,
          symbolSize: 5,
          lineStyle: { width: 2.4, color: '#f43f5e' },
          itemStyle: { color: '#f43f5e' },
          areaStyle: {
            color: {
              type: 'linear',
              x: 0,
              y: 0,
              x2: 0,
              y2: 1,
              colorStops: [
                { offset: 0, color: 'rgba(244, 63, 94, 0.16)' },
                { offset: 1, color: 'rgba(244, 63, 94, 0.01)' },
              ],
            },
          },
          data: opsTrend.map((p) => p.core_risks),
        },
        {
          name: '已处理',
          type: 'line',
          smooth: 0.35,
          showSymbol: opsTrend.length <= 12,
          symbolSize: 5,
          lineStyle: { width: 2.2, color: '#059669' },
          itemStyle: { color: '#059669' },
          areaStyle: {
            color: {
              type: 'linear',
              x: 0,
              y: 0,
              x2: 0,
              y2: 1,
              colorStops: [
                { offset: 0, color: 'rgba(5, 150, 105, 0.14)' },
                { offset: 1, color: 'rgba(5, 150, 105, 0.01)' },
              ],
            },
          },
          data: opsTrend.map((p) => p.handled),
        },
      ],
    };
  }, [opsTrend]);

  return (
    <div className="space-y-3 text-xs">
      {notice && <div role="status">{notice}</div>}
      {/* Equal-Height Horizontal Row: Wrapped Metric Cards (Left) + Full-Bleed Trend Chart (Right) */}
      {(metrics.length > 0 || opsTrend.length > 0) && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 items-stretch">
          <div className="xl:col-span-5 grid grid-cols-2 gap-2.5 h-full">
            {metrics.map((m, idx) => {
              const paletteMap: Record<string, { border: string; bg: string; val: string; pill: string }> = {
                asset_coverage: {
                  border: 'border-slate-200 hover:border-slate-300',
                  bg: 'bg-white',
                  val: 'text-slate-900',
                  pill: 'bg-slate-100 text-slate-600',
                },
                risk_closure_rate: {
                  border: 'border-slate-200 hover:border-slate-300',
                  bg: 'bg-white',
                  val: 'text-emerald-700',
                  pill: 'bg-emerald-50 text-emerald-700',
                },
                alert_precision: {
                  border: 'border-slate-200 hover:border-slate-300',
                  bg: 'bg-white',
                  val: 'text-slate-900',
                  pill: 'bg-slate-100 text-slate-600',
                },
                mttr: {
                  border: 'border-slate-200 hover:border-slate-300',
                  bg: 'bg-white',
                  val: 'text-amber-700',
                  pill: 'bg-amber-50 text-amber-700',
                },
                mttd: {
                  border: 'border-slate-200 hover:border-slate-300',
                  bg: 'bg-white',
                  val: 'text-indigo-700',
                  pill: 'bg-indigo-50 text-indigo-700',
                },
              };
              const pal = paletteMap[m.key] || {
                border: 'border-l-4 border-l-slate-400 border-slate-200/80',
                bg: 'bg-white',
                val: 'text-slate-900',
                pill: 'bg-slate-100 text-slate-600',
              };
              const drillTarget =
                m.key === 'asset_coverage'
                  ? 'assets'
                  : m.key === 'risk_closure_rate'
                  ? 'edr'
                  : m.key === 'mttr'
                  ? 'soar'
                  : 'security_events';
              return (
                <button
                  type="button"
                  key={m.key}
                  onClick={() => onNavigate(drillTarget)}
                  className={`text-left rounded-xl border ${pal.border} ${pal.bg} hover:shadow-sm px-3.5 py-2.5 shadow-2xs flex flex-col justify-between cursor-pointer transition-all ${
                    idx === metrics.length - 1 && metrics.length % 2 === 1 ? 'col-span-2' : ''
                  }`}
                >
                  <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
                    <span>{m.label}</span>
                    <span title={`${m.formula}（${m.numerator}/${m.denominator}）`} className="text-slate-400 hover:text-indigo-600 cursor-help">
                      <Info className="w-3.5 h-3.5" />
                    </span>
                  </div>
                  <div className="mt-1.5 flex items-baseline justify-between gap-2">
                    <span className={`text-xl font-extrabold font-mono tracking-tight ${pal.val}`}>{m.value}</span>
                    <span className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-semibold ${pal.pill}`}>
                      {m.numerator}/{m.denominator}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>

          <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs flex flex-col h-full min-h-[250px]">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-100 shrink-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-bold text-slate-900 text-sm">核心风险、待办与处理趋势</span>
                <div className="flex items-center gap-2.5 text-[11px]">
                  <span className="inline-flex items-center gap-1 text-slate-600">
                    <span className="w-2 h-2 rounded-full bg-rose-500 inline-block" /> 核心风险
                    {latestPt && <b className="font-mono text-rose-600">{latestPt.core_risks}</b>}
                  </span>
                  <span className="inline-flex items-center gap-1 text-slate-600">
                    <span className="w-2 h-2 rounded-full bg-amber-500 inline-block" /> 待办
                    {latestPt && <b className="font-mono text-amber-600">{latestPt.todos}</b>}
                  </span>
                  <span className="inline-flex items-center gap-1 text-slate-600">
                    <span className="w-2 h-2 rounded-full bg-emerald-600 inline-block" /> 已处理
                    {latestPt && <b className="font-mono text-emerald-700">{latestPt.handled}</b>}
                  </span>
                </div>
              </div>
              <div className="inline-flex items-center rounded-lg bg-slate-100 p-0.5 text-[11px]">
                {(
                  [
                    ['day', '30天'],
                    ['week', '周'],
                    ['month', '月'],
                    ['quarter', '季'],
                    ['year', '年'],
                  ] as Array<[OpsTrendGranularity, string]>
                ).map(([g, label]) => (
                  <button
                    key={g}
                    type="button"
                    onClick={() => setGranularity(g)}
                    className={`px-2 py-0.5 rounded-md font-semibold transition-colors cursor-pointer ${
                      granularity === g ? 'bg-white text-indigo-600 shadow-2xs' : 'text-slate-500 hover:text-slate-800'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex-1 w-full min-h-[195px] pt-1">
              {opsTrend.length > 0 ? (
                <EChartBox option={opsTrendOption} height="100%" className="w-full h-full min-h-[195px]" />
              ) : (
                <div className="w-full h-full min-h-[195px] flex items-center justify-center text-slate-400">
                  正在加载运营趋势...
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Main 2-Column Risk & Unified Inbox Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3.5">
        {/* Left: Unified Top Risk Queue */}
        <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-4 py-2.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-600" />
              <span className="font-bold text-slate-900 text-sm">核心风险</span>
              <button
                type="button"
                onClick={() => setShowScoringInfo((v) => !v)}
                className="text-indigo-600 hover:text-indigo-800 cursor-pointer"
                title="查看 Risk = f(T, A, E, B, C) 统一评分说明"
              >
                <Info className="w-3.5 h-3.5" />
              </button>
              <span className="text-[11px] text-slate-500">
                超危 <b className="text-rose-600 font-mono">{riskStats.critical}</b> · 高危 <b className="text-orange-600 font-mono">{riskStats.high}</b> · 待闭环 <b className="font-mono">{riskStats.open}</b>
              </span>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await runIntelAssetCollisionApi();
                    await loadData();
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer disabled:opacity-50"
              >
                情报碰撞
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleRecalc}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3 h-3 ${busy ? 'animate-spin' : ''}`} /> 重算风险
              </button>
            </div>
          </div>

          {showScoringInfo && scoringModel && (
            <div className="px-4 py-2.5 bg-indigo-50/70 border-b border-indigo-100 text-[11px] text-slate-700 space-y-1">
              <div className="font-mono font-bold text-indigo-800">{scoringModel.formula}</div>
              <div>{scoringModel.summary}</div>
            </div>
          )}

          <div className="divide-y divide-slate-100 flex-1">
            {risks.slice(0, 6).map((r) => (
              <div
                key={r.risk_id}
                onClick={() => onOpenRisk(r.risk_id)}
                className="px-4 py-2.5 hover:bg-slate-50 cursor-pointer flex items-center justify-between gap-3"
              >
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex items-center gap-1.5">
                    <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold uppercase ${LEVEL_BADGE[r.risk_level] || LEVEL_BADGE.medium}`}>
                      {r.priority}
                    </span>
                    <span className="font-semibold text-slate-900 truncate">{r.title}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 flex flex-wrap gap-x-3">
                    <span>资产：{r.asset_name || '待归属'}</span>
                    <span>业务：{r.business_system || '未归类'}</span>
                    <span className="font-mono text-[10px] text-slate-400">
                      T:{r.factor_t} A:{r.factor_a} E:{r.factor_e} B:{r.factor_b} C:-{r.factor_c}
                    </span>
                  </div>
                </div>
                <div className="shrink-0 text-right">
                  <div className="font-mono font-extrabold text-sm text-rose-600">{r.score}</div>
                  <div className="text-[10px] text-indigo-600 font-semibold">详情 →</div>
                </div>
              </div>
            ))}
            {risks.length === 0 && (
              <div className="p-8 text-center text-slate-400">当前无待处置高危风险</div>
            )}
          </div>
        </div>

        {/* Right: Unified Inbox (待办中心) */}
        <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-4 py-2.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <span className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-indigo-600" /> 待办与审批 ({todoCounts.all})
            </span>
          </div>

          <div className="px-3 py-2 border-b border-slate-100 flex flex-wrap gap-1 bg-slate-50/50">
            {(
              [
                ['all', `全部 ${todoCounts.all}`],
                ['high_risk_approval', `风险审批 ${todoCounts.high_risk_approval}`],
                ['risk_remediation', `风险修复 ${todoCounts.risk_remediation}`],
                ['alert_triage', `告警研判 ${todoCounts.alert_triage}`],
                ['asset_ownership', `资产归属 ${todoCounts.asset_ownership}`],
                ['data_security', `数安处置 ${todoCounts.data_security}`],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setTodoFilter(k)}
                className={`px-2 py-1 rounded-md text-[11px] font-semibold cursor-pointer ${
                  todoFilter === k ? 'bg-indigo-600 text-white' : 'bg-white border border-slate-200 text-slate-600 hover:bg-slate-100'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="divide-y divide-slate-100 flex-1">
            {pagedTodos.map((item) => (
              <div
                key={`${item.category}-${item.id}`}
                onClick={() => handleTodoClick(item)}
                className="px-3.5 py-2.5 hover:bg-slate-50 cursor-pointer flex items-center justify-between gap-2"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-bold shrink-0">
                      {item.category_label}
                    </span>
                    <span className="font-semibold text-slate-900 truncate">{item.title}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5 truncate">{item.subtitle}</div>
                </div>
                {item.category === 'high_risk_approval' ? (
                  <div className="flex items-center gap-1 shrink-0" onClick={(e) => e.stopPropagation()}>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleQuickApprove(item.target_id, 'approved')}
                      className="px-2 py-1 rounded bg-emerald-600 text-white text-[10px] font-bold cursor-pointer"
                    >
                      批准
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleQuickApprove(item.target_id, 'rejected')}
                      className="px-2 py-1 rounded bg-slate-200 text-slate-700 text-[10px] font-bold cursor-pointer"
                    >
                      驳回
                    </button>
                  </div>
                ) : (
                  <CheckCircle2 className="w-3.5 h-3.5 text-slate-300 shrink-0" />
                )}
              </div>
            ))}
            {pagedTodos.length === 0 && (
              <div className="p-8 text-center text-slate-400">当前分类暂无待办事项</div>
            )}
          </div>

          {filteredTodos.length > PAGE_SIZE && (
            <div className="px-3.5 py-2 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-500 bg-slate-50/40">
              <span>第 {todoPage} / {totalPages} 页</span>
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  disabled={todoPage <= 1}
                  onClick={() => setTodoPage((p) => Math.max(1, p - 1))}
                  className="p-1 rounded bg-white border border-slate-200 disabled:opacity-40 cursor-pointer"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  disabled={todoPage >= totalPages}
                  onClick={() => setTodoPage((p) => Math.min(totalPages, p + 1))}
                  className="p-1 rounded bg-white border border-slate-200 disabled:opacity-40 cursor-pointer"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
