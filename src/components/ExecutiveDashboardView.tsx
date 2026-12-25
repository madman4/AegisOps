import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as echarts from 'echarts';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Database,
  Flame,
  Info,
  KeyRound,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Siren,
} from 'lucide-react';
import {
  fetchCommandCenterV2,
  fetchHotIntelRankings,
  fetchSoarIncidents,
  type CommandCenterKpiItem,
  type CommandCenterPriorityRisk,
  type CommandCenterV2Response,
  type CommandCenterWorkbenchTask,
  type HotIntelResponse,
  type SoarIncidentSummary,
} from '../api';
import type { DataSecuritySection } from './DataSecurityView';
import type { DashboardData, NavTab } from '../types';
import { RiskDetailDrawer } from './RiskDetailDrawer';

interface ExecutiveDashboardViewProps {
  dashboardData: DashboardData | null;
  onNavigate: (tab: NavTab) => void;
  onOpenDataSecurity?: (section: DataSecuritySection) => void;
  onOpenAgenticSoc?: (tab: 'command' | 'audit') => void;
  onOpenMediaConfig?: () => void;
  onOpenCveDetail: (cveId: string) => void;
  onDrillToSystem?: (systemName: string) => void;
  onOpenSoarIncident: (incidentId: string) => void;
  onOpenSoarWorkOrders?: () => void;
  onOpenSecurityEvents?: (subView: 'duty' | 'audit') => void;
  onStartSoarIncident: (cveId: string) => Promise<void> | void;
  onStartCustomSoarIncident?: (
    title: string,
    severity?: 'critical' | 'high' | 'medium' | 'low'
  ) => Promise<void> | void;
}

const LEVEL_META: Record<string, { label: string; cls: string }> = {
  critical: { label: '严重', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
  high: { label: '高危', cls: 'bg-orange-50 text-orange-700 border-orange-200' },
  medium: { label: '中危', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  low: { label: '低危', cls: 'bg-slate-100 text-slate-600 border-slate-200' },
};

const PRIORITY_CLS: Record<string, string> = {
  P0: 'bg-rose-600 text-white',
  P1: 'bg-orange-600 text-white',
  P2: 'bg-amber-500 text-white',
  P3: 'bg-slate-500 text-white',
};

const RISK_STATUS_LABEL: Record<string, string> = {
  open: '待处置',
  triaging: '研判中',
  assigned: '已派单',
  mitigating: '整改中',
  pending_verification: '待复测',
  accepted_exception: '例外接受',
  reopened: '已重开',
  closed: '已闭环',
};

function formatDateShort(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(0, 10);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

function formatSlaCountdown(hours: number | null, overdue: boolean): string {
  if (hours === null || hours === undefined) return '无 SLA 约束';
  const absH = Math.abs(hours);
  const text = absH >= 24 ? `${(absH / 24).toFixed(1)} 天` : `${absH.toFixed(1)} 小时`;
  return overdue ? `已超期 ${text}` : `剩余 ${text}`;
}

export const ExecutiveDashboardView: React.FC<ExecutiveDashboardViewProps> = ({
  onNavigate,
  onOpenDataSecurity,
  onOpenCveDetail,
  onDrillToSystem,
  onOpenSoarIncident,
}) => {
  const [granularity, setGranularity] = useState<'day' | 'week' | 'month' | 'quarter'>('day');
  const [domainFilter, setDomainFilter] = useState<'all' | 'network' | 'data' | 'identity'>('all');
  const [riskQuickFilter, setRiskQuickFilter] = useState<'all' | 'crit_high' | 'overdue' | 'core'>('all');
  const [riskSearch, setRiskSearch] = useState('');
  const [workbenchTab, setWorkbenchTab] = useState<string>('all');

  const [data, setData] = useState<CommandCenterV2Response | null>(null);
  const [soarIncidents, setSoarIncidents] = useState<SoarIncidentSummary[]>([]);
  const [hotIntel, setHotIntel] = useState<HotIntelResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [openTooltipKey, setOpenTooltipKey] = useState<string | null>(null);
  const [activeRiskId, setActiveRiskId] = useState<string | null>(null);

  const riskCenterRef = useRef<HTMLDivElement | null>(null);
  const distChartRef = useRef<HTMLDivElement | null>(null);
  const trendChartRef = useRef<HTMLDivElement | null>(null);
  const totalRiskTrendRef = useRef<HTMLDivElement | null>(null);
  const deptTopRef = useRef<HTMLDivElement | null>(null);
  const sysTopRef = useRef<HTMLDivElement | null>(null);
  const onNavigateRef = useRef(onNavigate);
  const onDrillToSystemRef = useRef(onDrillToSystem);
  onNavigateRef.current = onNavigate;
  onDrillToSystemRef.current = onDrillToSystem;

  const requestId = useRef(0);
  const [errors,setErrors] = useState<string[]>([]);
  const loadAll = useCallback(async (g: 'day' | 'week' | 'month' | 'quarter') => {
    const id = ++requestId.current;
    setErrors([]);
    setData(prev => prev?.granularity === g ? prev : null);
    setOpenTooltipKey(null);
    setHotIntel(null);
    setLoading(true);
    const failed = (module: string) => {
      if (id === requestId.current) setErrors(prev => [...prev,module]);
    };
    void fetchSoarIncidents({}).then(res => {
      if (id === requestId.current) setSoarIncidents(res.items.filter(i => i.status !== 'closed'));
    }).catch(() => failed('应急事件'));
    try {
      const result = await fetchCommandCenterV2(g);
      if (id !== requestId.current) return;
      setData(result);
      const days = Math.ceil((Date.parse(result.generatedAt) - Date.parse(result.periodStart) + 1) / 86400000);
      void fetchHotIntelRankings({days}).then(res => {
        if (id === requestId.current) setHotIntel(res);
      }).catch(() => failed('热点情报'));
    } catch { failed('驾驶舱'); }
    finally { if (id === requestId.current) setLoading(false); }
  }, []);

  useEffect(() => {
    loadAll(granularity);
  }, [granularity, loadAll]);

  // ECharts A: Risk Level Distribution Donut
  // Render Total Risk Trend (Total, Handled, Unhandled) + Department & System Top Rankings
  useEffect(() => {
    const cleanups: Array<() => void> = [];

    if (totalRiskTrendRef.current && data?.total_risk_trend?.length) {
      const pts = data.total_risk_trend;
      const chart = echarts.init(totalRiskTrendRef.current);
      chart.setOption({
        tooltip: { trigger: 'axis' },
        legend: { top: 0, right: 6, itemWidth: 10, itemHeight: 8, textStyle: { fontSize: 11, color: '#475569' } },
        grid: { top: 30, left: 36, right: 16, bottom: 22 },
        xAxis: {
          type: 'category',
          data: pts.map((p) => p.label),
          axisLine: { lineStyle: { color: '#e2e8f0' } },
          axisLabel: { color: '#64748b', fontSize: 10 },
        },
        yAxis: {
          type: 'value',
          minInterval: 1,
          splitLine: { lineStyle: { color: '#f1f5f9' } },
          axisLabel: { color: '#64748b', fontSize: 10 },
        },
        series: [
          {
            name: '总数',
            type: 'line',
            smooth: true,
            symbolSize: 4,
            lineStyle: { width: 2, color: '#2563eb' },
            itemStyle: { color: '#2563eb' },
            data: pts.map((p) => p.total),
          },
          {
            name: '已处理',
            type: 'bar',
            stack: 'risk',
            barMaxWidth: 14,
            itemStyle: { color: '#10b981' },
            data: pts.map((p) => p.handled),
          },
          {
            name: '未处理',
            type: 'bar',
            stack: 'risk',
            barMaxWidth: 14,
            itemStyle: { color: '#f43f5e', borderRadius: [3, 3, 0, 0] },
            data: pts.map((p) => p.unhandled),
          },
        ],
      });
      const onR = () => chart.resize();
      window.addEventListener('resize', onR);
      cleanups.push(() => {
        window.removeEventListener('resize', onR);
        chart.dispose();
      });
    }

    if (deptTopRef.current && data?.rankings?.departments_top?.length) {
      const rows = [...data.rankings.departments_top].reverse();
      const chart = echarts.init(deptTopRef.current);
      chart.setOption({
        tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
        legend: { top: 0, right: 4, itemWidth: 10, itemHeight: 8, textStyle: { fontSize: 10, color: '#64748b' } },
        grid: { top: 26, left: 108, right: 20, bottom: 16 },
        xAxis: { type: 'value', minInterval: 1, splitLine: { lineStyle: { color: '#f1f5f9' } }, axisLabel: { fontSize: 10, color: '#64748b' } },
        yAxis: {
          type: 'category',
          data: rows.map((r) => r.dept_name),
          axisLine: { lineStyle: { color: '#e2e8f0' } },
          axisLabel: { fontSize: 10, color: '#334155', width: 98, overflow: 'truncate' },
        },
        series: [
          { name: '未处理', type: 'bar', stack: 'd', barMaxWidth: 14, itemStyle: { color: '#f43f5e' }, data: rows.map((r) => r.open_issues) },
          { name: '已处理', type: 'bar', stack: 'd', barMaxWidth: 14, itemStyle: { color: '#10b981', borderRadius: [0, 3, 3, 0] }, data: rows.map((r) => r.resolved_issues) },
        ],
      });
      chart.on('click', () => onNavigateRef.current('assets'));
      const onR = () => chart.resize();
      window.addEventListener('resize', onR);
      cleanups.push(() => {
        window.removeEventListener('resize', onR);
        chart.dispose();
      });
    }

    if (sysTopRef.current && data?.rankings?.systems_top?.length) {
      const rows = [...data.rankings.systems_top].reverse();
      const chart = echarts.init(sysTopRef.current);
      chart.setOption({
        tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
        legend: { top: 0, right: 4, itemWidth: 10, itemHeight: 8, textStyle: { fontSize: 10, color: '#64748b' } },
        grid: { top: 26, left: 118, right: 20, bottom: 16 },
        xAxis: { type: 'value', minInterval: 1, splitLine: { lineStyle: { color: '#f1f5f9' } }, axisLabel: { fontSize: 10, color: '#64748b' } },
        yAxis: {
          type: 'category',
          data: rows.map((r) => r.system_name),
          axisLine: { lineStyle: { color: '#e2e8f0' } },
          axisLabel: { fontSize: 10, color: '#334155', width: 108, overflow: 'truncate' },
        },
        series: [
          { name: '未处理', type: 'bar', stack: 's', barMaxWidth: 14, itemStyle: { color: '#f97316' }, data: rows.map((r) => r.open_issues) },
          { name: '已处理', type: 'bar', stack: 's', barMaxWidth: 14, itemStyle: { color: '#10b981', borderRadius: [0, 3, 3, 0] }, data: rows.map((r) => r.resolved_issues) },
        ],
      });
      chart.on('click', (params: any) => {
        const sysName = String(params?.name || '');
        if (sysName && onDrillToSystemRef.current) onDrillToSystemRef.current(sysName);
        else onNavigateRef.current('assets');
      });
      const onR = () => chart.resize();
      window.addEventListener('resize', onR);
      cleanups.push(() => {
        window.removeEventListener('resize', onR);
        chart.dispose();
      });
    }

    return () => cleanups.forEach((fn) => fn());
  }, [data?.total_risk_trend, data?.rankings]);

  const activeDist = data?.riskPosture.distribution[domainFilter] || {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    total: 0,
  };

  useEffect(() => {
    const el = distChartRef.current;
    if (!el || !data) return;
    const chart = echarts.init(el);
    chart.setOption({
      tooltip: {
        trigger: 'item',
        formatter: '{b}: <b>{c}</b> 项 ({d}%)',
        backgroundColor: '#ffffff',
        borderColor: '#e2e8f0',
        textStyle: { color: '#0f172a', fontSize: 12 },
      },
      series: [
        {
          name: '风险等级分布',
          type: 'pie',
          radius: ['56%', '80%'],
          center: ['50%', '50%'],
          avoidLabelOverlap: true,
          itemStyle: { borderColor: '#ffffff', borderWidth: 2 },
          label: { show: false },
          data: [
            { value: activeDist.critical, name: '严重', itemStyle: { color: '#dc2626' } },
            { value: activeDist.high, name: '高危', itemStyle: { color: '#ea580c' } },
            { value: activeDist.medium, name: '中危', itemStyle: { color: '#d97706' } },
            { value: activeDist.low, name: '低危', itemStyle: { color: '#64748b' } },
          ],
        },
      ],
      graphic: [
        {
          type: 'text',
          left: 'center',
          top: '41%',
          style: {
            text: String(activeDist.total),
            fill: '#0f172a',
            fontSize: 22,
            fontWeight: 700,
            fontFamily: 'ui-monospace, SFMono-Regular, monospace',
          },
        },
        {
          type: 'text',
          left: 'center',
          top: '57%',
          style: {
            text: '未关闭风险',
            fill: '#64748b',
            fontSize: 11,
          },
        },
      ],
    });
    const onResize = () => chart.resize();
    window.addEventListener('resize', onResize);
    return () => {
      window.removeEventListener('resize', onResize);
      chart.dispose();
    };
  }, [data, activeDist.critical, activeDist.high, activeDist.medium, activeDist.low, activeDist.total]);

  // ECharts B: Risk Trend (Strictly separating period New/Closed vs cumulative Open Stock)
  useEffect(() => {
    const el = trendChartRef.current;
    if (!el || !data) return;
    const pts = data.riskPosture.trend || [];
    const chart = echarts.init(el);
    chart.setOption({
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#ffffff',
        borderColor: '#e2e8f0',
        textStyle: { color: '#0f172a', fontSize: 11 },
      },
      legend: {
        top: 0,
        right: 8,
        itemWidth: 10,
        itemHeight: 8,
        textStyle: { fontSize: 11, color: '#475569' },
        data: ['周期新增风险', '周期已关闭风险', '未关闭风险存量'],
      },
      grid: { top: 32, left: 36, right: 38, bottom: 24 },
      xAxis: {
        type: 'category',
        data: pts.map((p) => p.label),
        axisLine: { lineStyle: { color: '#e2e8f0' } },
        axisLabel: { color: '#64748b', fontSize: 10 },
      },
      yAxis: [
        {
          type: 'value',
          name: '周期增减',
          nameTextStyle: { color: '#94a3b8', fontSize: 10 },
          minInterval: 1,
          splitLine: { lineStyle: { color: '#f1f5f9' } },
          axisLabel: { color: '#64748b', fontSize: 10 },
        },
        {
          type: 'value',
          name: '未闭环存量',
          nameTextStyle: { color: '#94a3b8', fontSize: 10 },
          minInterval: 1,
          splitLine: { show: false },
          axisLabel: { color: '#1d4ed8', fontSize: 10 },
        },
      ],
      series: [
        {
          name: '周期新增风险',
          type: 'bar',
          yAxisIndex: 0,
          barMaxWidth: 12,
          itemStyle: { color: '#f97316', borderRadius: [2, 2, 0, 0] },
          data: pts.map((p) => p.newCount),
        },
        {
          name: '周期已关闭风险',
          type: 'bar',
          yAxisIndex: 0,
          barMaxWidth: 12,
          itemStyle: { color: '#16a34a', borderRadius: [2, 2, 0, 0] },
          data: pts.map((p) => p.closedCount),
        },
        {
          name: '未关闭风险存量',
          type: 'line',
          yAxisIndex: 1,
          smooth: 0.25,
          symbolSize: 5,
          lineStyle: { color: '#1d4ed8', width: 2 },
          itemStyle: { color: '#1d4ed8' },
          areaStyle: { color: 'rgba(29, 78, 216, 0.06)' },
          data: pts.map((p) => p.openStock),
        },
      ],
    });
    const onResize = () => chart.resize();
    window.addEventListener('resize', onResize);
    return () => {
      window.removeEventListener('resize', onResize);
      chart.dispose();
    };
  }, [data]);

  // Layer 3 filtered priority risks
  const filteredRisks = useMemo(() => {
    const list = data?.priorityRisks || [];
    const q = riskSearch.trim().toLowerCase();
    return list.filter((r) => {
      if (domainFilter !== 'all' && r.domain !== domainFilter) return false;
      if (riskQuickFilter === 'crit_high' && r.risk_level !== 'critical' && r.risk_level !== 'high') return false;
      if (riskQuickFilter === 'overdue' && !r.overdue) return false;
      if (riskQuickFilter === 'core' && !r.is_core_asset) return false;
      if (q) {
        const blob = `${r.title} ${r.asset_name} ${r.cve_id} ${r.owner_name} ${r.domain_label}`.toLowerCase();
        if (!blob.includes(q)) return false;
      }
      return true;
    });
  }, [data?.priorityRisks, domainFilter, riskQuickFilter, riskSearch]);

  // Layer 5 merged workbench tasks (Backend tasks + Live Active SOAR Incidents)
  const periodIncidents = useMemo(() => data ? soarIncidents.filter(incident =>
    incident.created_at && Date.parse(incident.created_at) >= Date.parse(data.periodStart)
    && Date.parse(incident.created_at) <= Date.parse(data.generatedAt)
  ) : [], [soarIncidents, data]);

  const workbenchTasks = useMemo(() => {
    const base = data?.workbench.tasks || [];
    const soarTasks: CommandCenterWorkbenchTask[] = periodIncidents.map((inc) => {
      const due = inc.sla_deadline_at ? new Date(inc.sla_deadline_at) : null;
      const remH = due ? Math.round(((due.getTime() - Date.now()) / 3600_000) * 10) / 10 : null;
      return {
        id: `task_soar_${inc.id}`,
        category: 'incident_response',
        category_label: '安全事件响应',
        priority: inc.severity === 'critical' ? 'P0' : inc.severity === 'high' ? 'P1' : 'P2',
        title: `${inc.incident_no} · ${inc.title}`,
        target: inc.cve_id || inc.trigger_source || '应急作战室',
        owner: inc.commander || '安全值班',
        due_at: inc.sla_deadline_at || null,
        overdue: remH !== null && remH < 0,
        remaining_hours: remH,
        status: inc.status,
        incident_id: inc.id,
        nav_tab: 'soar',
      };
    });
    const merged = [...soarTasks, ...base];
    if (workbenchTab === 'all') return merged;
    return merged.filter((t) => t.category === workbenchTab);
  }, [data?.workbench.tasks, periodIncidents, workbenchTab]);

  const workbenchCounts = useMemo(() => {
    const c = data?.workbench.counts || {};
    const incCnt = periodIncidents.length;
    return {
      all: (c.all || 0) + incCnt,
      alert_triage: c.alert_triage || 0,
      risk_fix: c.risk_fix || 0,
      overdue_task: c.overdue_task || 0,
      approval_pending: c.approval_pending || 0,
      asset_owner: c.asset_owner || 0,
      data_security: c.data_security || 0,
      incident_response: incCnt,
    };
  }, [data?.workbench.counts, periodIncidents.length]);

  const handleKpiClick = (kpi: CommandCenterKpiItem) => {
    if (kpi.drillAction === 'filter_crit_high') {
      setRiskQuickFilter('crit_high');
      riskCenterRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } else if (kpi.drillAction === 'filter_core_assets') {
      setRiskQuickFilter('core');
      riskCenterRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } else if (kpi.drillAction === 'filter_overdue') {
      setRiskQuickFilter('overdue');
      riskCenterRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } else if (kpi.drillAction === 'nav_assets') {
      onNavigate('assets');
    } else if (kpi.drillAction === 'nav_edr') {
      onNavigate('edr');
    } else if (kpi.drillAction === 'nav_security_events') {
      onNavigate('security_events');
    }
  };

  const handleTaskAction = (task: CommandCenterWorkbenchTask) => {
    if (task.risk_id) {
      setActiveRiskId(task.risk_id);
      return;
    }
    if (task.incident_id) {
      onOpenSoarIncident(task.incident_id);
      return;
    }
    if (task.nav_tab === 'data_security' && onOpenDataSecurity) {
      onOpenDataSecurity('baselines');
      return;
    }
    onNavigate((task.nav_tab as NavTab) || 'dashboard');
  };

  const topHotVuln = hotIntel?.rankings?.[0];

  return (
    <div className="space-y-4 text-xs">
      {errors.length > 0 && <div role="alert" className="p-2 text-amber-800 bg-amber-50 rounded-lg">
        {errors.join('、')}加载失败，相关数据暂不可用或为上次结果，请刷新重试。
      </div>}
      {/* Compact Command Center Header + Subtle External Threat Strip */}
      <div className="bg-white rounded-lg border border-slate-200 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="font-bold text-slate-900 text-sm">安全运营指挥中心</span>
            <div className="flex items-center gap-1">
              {(
                [
                  ['day', '近30天(日)'],
                  ['week', '近12周'],
                  ['month', '近12月'],
                  ['quarter', '近4季度'],
                ] as const
              ).map(([g, label]) => (
                <button
                  key={g}
                  type="button"
                  aria-pressed={granularity === g}
                  onClick={() => setGranularity(g)}
                  className={`px-2.5 py-1 rounded text-[11px] font-semibold cursor-pointer ${
                    granularity === g ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          {data && <span className="text-slate-500 text-[11px]">
            {new Date(data.periodStart).toLocaleDateString('zh-CN')} – {new Date(data.generatedAt).toLocaleDateString('zh-CN')} · 对比前一等长时段
          </span>}
          {topHotVuln && (
            <button
              type="button"
              onClick={() => onOpenCveDetail(topHotVuln.cve_id)}
              className="hidden xl:inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded bg-rose-50 border border-rose-200 text-rose-700 hover:bg-rose-100 text-[11px] font-medium cursor-pointer"
            >
              <Flame className="w-3 h-3" />
              <span>外部高热：{topHotVuln.cve_id}</span>
              <span className="text-rose-500 max-w-[220px] truncate">{topHotVuln.title}</span>
            </button>
          )}
        </div>
        <div className="flex items-center gap-2">
          {data?.generatedAt && (
            <span className="font-mono text-[11px] text-slate-400">
              统计时间 {new Date(data.generatedAt).toLocaleTimeString('zh-CN')}
            </span>
          )}
          <button
            type="button"
            disabled={loading}
            onClick={() => loadAll(granularity)}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} /> 刷新态势
          </button>
        </div>
      </div>

      {/* ==================== 第一层：7 项核心运营指标卡片 ==================== */}
      <section aria-label="核心运营指标" className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-2.5">
        {(data?.summary_kpis || Array.from({ length: 7 })).map((card: any, idx) => {
          if (!card) {
            return <div key={idx} className="h-24 rounded-lg border border-slate-200 bg-white animate-pulse" />;
          }
          const showTip = openTooltipKey === card.key;
          const isMultiAsset = card.key === 'assets_managed';
          return (
            <div
              key={card.key}
              className="relative rounded-lg border border-slate-200 bg-white hover:border-blue-400 transition-colors p-3 flex flex-col justify-between"
            >
              <div className="flex items-center justify-between gap-1">
                <button
                  type="button"
                  onClick={() => onNavigate(card.navTab as NavTab)}
                  className="text-left text-[11px] font-semibold text-slate-600 hover:text-blue-700 cursor-pointer truncate"
                >
                  {card.label}
                </button>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setOpenTooltipKey(showTip ? null : card.key);
                  }}
                  title={card.formula}
                  className="text-slate-400 hover:text-blue-600 p-0.5 cursor-pointer shrink-0"
                >
                  <Info className="w-3.5 h-3.5" />
                </button>
              </div>

              <button
                type="button"
                onClick={() => onNavigate(card.navTab as NavTab)}
                className="text-left mt-1.5 cursor-pointer"
              >
                <div
                  className={`font-bold font-mono tabular-nums leading-snug ${
                    isMultiAsset ? 'text-xs text-slate-900' : 'text-lg text-slate-900'
                  }`}
                >
                  {card.display}
                </div>
              </button>

              <div className="mt-2 pt-1.5 border-t border-slate-100 flex items-center justify-between gap-1 text-[10px]">
                <span
                  className={`px-1.5 py-0.5 rounded font-semibold truncate ${
                    card.badge === '—'
                      ? 'text-slate-400 bg-transparent px-0'
                      : card.badgeAlert
                      ? 'bg-rose-50 text-rose-700 border border-rose-200'
                      : 'bg-slate-100 text-slate-600'
                  }`}
                >
                  {card.badge}
                </span>
              </div>

              {showTip && (
                <div className="absolute left-0 right-0 top-full mt-1 z-30 p-2.5 rounded-lg bg-slate-900 text-slate-100 shadow-xl text-[11px] space-y-1">
                  <div className="font-bold text-white">{card.label}</div>
                  <div className="text-slate-300 leading-relaxed">{card.formula}</div>
                </div>
              )}
            </div>
          );
        })}
      </section>

      {/* ==================== 部门风险排行 TOP / 业务系统排行 TOP / 总风险趋势图 ==================== */}
      {data && (
        <section aria-label="排行与总风险趋势" className="grid grid-cols-1 xl:grid-cols-12 gap-3.5">
          <div className="xl:col-span-4 bg-white rounded-lg border border-slate-200 p-3.5">
            <h2 className="text-sm font-bold text-slate-900 mb-1">部门风险排行 TOP</h2>
            <div ref={deptTopRef} className="w-full h-52" />
          </div>
          <div className="xl:col-span-4 bg-white rounded-lg border border-slate-200 p-3.5">
            <h2 className="text-sm font-bold text-slate-900 mb-1">业务系统风险排行 TOP</h2>
            <div ref={sysTopRef} className="w-full h-52" />
          </div>
          <div className="xl:col-span-4 bg-white rounded-lg border border-slate-200 p-3.5">
            <h2 className="text-sm font-bold text-slate-900 mb-1">总风险趋势（总数 / 已处理 / 未处理）</h2>
            <div ref={totalRiskTrendRef} className="w-full h-52" />
          </div>
        </section>
      )}

      {/* ==================== 双维运营指标：合规（等保）+ 技术（网安 / 数安） ==================== */}
      {data?.governance_dimensions && (
        <section aria-label="合规与技术运营指标" className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* 合规维度：等保合规与系统问题闭环 */}
          <div className="xl:col-span-7 bg-white rounded-lg border border-slate-200 p-4 flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-100">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-600" />
                <h2 className="text-sm font-bold text-slate-900">合规维度 · 等保合规</h2>
                <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-mono text-[11px] font-bold">
                  已过等保 {data.governance_dimensions.compliance.djbh_passed}/{data.governance_dimensions.compliance.total_systems}（{data.governance_dimensions.compliance.djbh_pass_rate}%）
                </span>
              </div>
              <span className="text-[11px] text-slate-500 font-mono">
                闭环 {data.governance_dimensions.compliance.resolved_issues}/{data.governance_dimensions.compliance.total_issues}
              </span>
            </div>

            <div className="overflow-x-auto max-h-52 overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-100">
                  <tr>
                    <th className="py-1.5 px-2.5">组织 / 部门</th>
                    <th className="py-1.5 px-2.5">应用系统</th>
                    <th className="py-1.5 px-2.5">等保状态</th>
                    <th className="py-1.5 px-2.5 text-right">已处理 / 问题数</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.governance_dimensions.systems_matrix.map((sys) => {
                    const djbhCls =
                      sys.djbh_status === 'passed'
                        ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                        : sys.djbh_status === 'testing'
                        ? 'bg-amber-50 text-amber-800 border-amber-200'
                        : 'bg-slate-100 text-slate-600 border-slate-200';
                    const djbhTxt =
                      sys.djbh_status === 'passed' ? '已通过' : sys.djbh_status === 'testing' ? '测评中' : '未测评';
                    return (
                      <tr
                        key={sys.id}
                        onClick={() => (onDrillToSystem ? onDrillToSystem(sys.system_name) : onNavigate('assets'))}
                        className="hover:bg-blue-50/40 cursor-pointer"
                      >
                        <td className="py-1.5 px-2.5 text-slate-500 truncate max-w-[140px]">
                          {sys.org_name} · {sys.dept_name}
                        </td>
                        <td className="py-1.5 px-2.5 font-semibold text-blue-700 hover:underline">{sys.system_name}</td>
                        <td className="py-1.5 px-2.5">
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${djbhCls}`}>
                            {sys.djbh_level}·{djbhTxt}
                          </span>
                        </td>
                        <td className="py-1.5 px-2.5 font-mono text-right">
                          <span className="text-emerald-700 font-bold">{sys.resolved_issues}</span>
                          <span className="text-slate-400"> / </span>
                          <span className="text-slate-800 font-bold">{sys.total_issues}</span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* 技术维度：网络安全（风险治理） + 数据安全（数据风险与审计） */}
          <div className="xl:col-span-5 bg-white rounded-lg border border-slate-200 p-4 flex flex-col gap-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-100">
              <h2 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
                <Activity className="w-4 h-4 text-blue-700" />
                技术维度 · 网安 & 数安
              </h2>
              <button
                type="button"
                onClick={() => onNavigate('soar')}
                className="text-[11px] text-blue-700 hover:underline font-semibold cursor-pointer"
              >
                运营中心处置 →
              </button>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-bold text-slate-800">网络安全（风险治理）</span>
                <span className="font-mono text-rose-600 font-bold">待处置 {data.governance_dimensions.technical.netsec.open}</span>
              </div>
              <div className="grid grid-cols-5 gap-1.5">
                {[
                  ['漏洞', data.governance_dimensions.technical.netsec.vulns],
                  ['基线', data.governance_dimensions.technical.netsec.baselines],
                  ['弱口令', data.governance_dimensions.technical.netsec.weak_passwords],
                  ['高危端口', data.governance_dimensions.technical.netsec.high_risk_ports],
                  ['ACL审计', data.governance_dimensions.technical.netsec.acl],
                ].map(([label, val]) => (
                  <button
                    key={String(label)}
                    type="button"
                    onClick={() => onNavigate('edr')}
                    className="p-2 rounded-lg bg-slate-50 hover:bg-blue-50 border border-slate-200/70 text-center cursor-pointer transition-colors"
                  >
                    <div className="text-[10px] text-slate-500">{label}</div>
                    <div className="text-sm font-bold font-mono text-slate-900 mt-0.5">{val}</div>
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-1.5 pt-2 border-t border-slate-100">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-bold text-slate-800">数据安全（风险与审计）</span>
                <span className="font-mono text-amber-700 font-bold">待处置 {data.governance_dimensions.technical.datasec.open}</span>
              </div>
              <div className="grid grid-cols-3 gap-2">
                {[
                  ['数据风险', data.governance_dimensions.technical.datasec.data_risks],
                  ['数安审计', data.governance_dimensions.technical.datasec.audit_events],
                  ['已闭环', data.governance_dimensions.technical.datasec.resolved],
                ].map(([label, val]) => (
                  <button
                    key={String(label)}
                    type="button"
                    onClick={() => onNavigate('data_security')}
                    className="p-2 rounded-lg bg-slate-50 hover:bg-emerald-50 border border-slate-200/70 text-center cursor-pointer transition-colors"
                  >
                    <div className="text-[10px] text-slate-500">{label}</div>
                    <div className="text-sm font-bold font-mono text-slate-900 mt-0.5">{val}</div>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </section>
      )}

      {data && (
        <section className="rounded-lg border border-slate-200 bg-white px-4 py-3">
          <div className="flex flex-wrap items-center gap-3 mb-3">
            <h2 className="text-sm font-bold text-slate-900">风险治理</h2>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
            {data.governance.map(group => {
              const rate = group.total ? group.fixed / group.total * 100 : null;
              return (
                <div key={group.key}>
                  <div className="flex justify-between font-semibold text-slate-700">
                    <span>{group.label}</span>
                    <span>修复率 {rate == null ? '—' : rate.toFixed(1) + '%'}</span>
                  </div>
                  <div className="my-2 h-1.5 rounded-full bg-slate-100 overflow-hidden">
                    <div className="h-full rounded-full bg-indigo-500" style={{ width: (rate ?? 0) + '%' }} />
                  </div>
                  <div className="text-[11px] text-slate-500">共 {group.total} 件 · 已处理 {group.handled} · 已修复 {group.fixed}</div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* ==================== 第二层：全局风险态势 (分布 + 趋势) ==================== */}
      <section aria-label="全局风险态势" className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* A. 风险等级分布 */}
        <div className="xl:col-span-4 bg-white rounded-lg border border-slate-200 p-4 flex flex-col justify-between">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-100">
            <h2 className="text-sm font-bold text-slate-900">统一风险库 · 期内新增未关闭风险</h2>
            <div className="flex items-center gap-1">
              {(
                [
                  ['all', '全部'],
                  ['network', '网安'],
                  ['data', '数安'],
                  ['identity', '身份'],
                ] as const
              ).map(([k, label]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setDomainFilter(k)}
                  className={`px-2 py-0.5 rounded text-[11px] font-semibold cursor-pointer ${
                    domainFilter === k ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-12 items-center gap-2 py-2 flex-1">
            <div className="col-span-6 h-48" ref={distChartRef} />
            <div className="col-span-6 space-y-2">
              {(
                [
                  ['critical', '严重风险', activeDist.critical, 'bg-rose-600'],
                  ['high', '高危风险', activeDist.high, 'bg-orange-500'],
                  ['medium', '中危风险', activeDist.medium, 'bg-amber-500'],
                  ['low', '低危风险', activeDist.low, 'bg-slate-400'],
                ] as const
              ).map(([lvl, label, count, dot]) => {
                const pct = activeDist.total > 0 ? Math.round((count / activeDist.total) * 100) : 0;
                return (
                  <button
                    key={lvl}
                    type="button"
                    onClick={() => {
                      setRiskQuickFilter(lvl === 'critical' || lvl === 'high' ? 'crit_high' : 'all');
                      riskCenterRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                    }}
                    className="w-full flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-50 hover:bg-slate-100 cursor-pointer"
                  >
                    <span className="inline-flex items-center gap-1.5 text-slate-700 font-medium">
                      <span className={`w-2 h-2 rounded-full ${dot}`} />
                      {label}
                    </span>
                    <span className="font-mono font-bold text-slate-900">
                      {count} <span className="text-[10px] font-normal text-slate-400">({pct}%)</span>
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* B. 风险变化趋势 */}
        <div className="xl:col-span-8 bg-white rounded-lg border border-slate-200 p-4 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-100">
            <h2 className="text-sm font-bold text-slate-900">风险变化趋势</h2>
            <span className="text-slate-500">统一风险库 · 存量含期前未关闭风险</span>
          </div>
          <div className="w-full h-56 mt-2" ref={trendChartRef} />
        </div>
      </section>

      {/* ==================== 第三层：风险优先处置中心 (Core Workspace) ==================== */}
      <section ref={riskCenterRef} aria-label="风险优先处置中心" className="bg-white rounded-lg border border-slate-200 overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 text-rose-600" />
              风险优先处置中心
            </h2>
            <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-600 font-mono text-[11px] font-semibold">
              {filteredRisks.length} 项
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1">
              {(
                [
                  ['all', '全部'],
                  ['crit_high', '严重/高危'],
                  ['overdue', '已超期'],
                  ['core', '影响核心资产'],
                ] as const
              ).map(([f, label]) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setRiskQuickFilter(f)}
                  className={`px-2.5 py-1 rounded text-[11px] font-semibold cursor-pointer ${
                    riskQuickFilter === f ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={riskSearch}
                onChange={(e) => setRiskSearch(e.target.value)}
                placeholder="搜索风险/资产/CVE/责任人..."
                className="pl-7 pr-2.5 py-1 rounded border border-slate-200 text-[11px] w-48 focus:outline-none focus:border-indigo-500"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-200 text-[11px]">
              <tr>
                <th className="py-2.5 px-4">风险名称</th>
                <th className="py-2.5 px-3">等级 / 评分</th>
                <th className="py-2.5 px-3">安全域</th>
                <th className="py-2.5 px-3">影响资产与重要性</th>
                <th className="py-2.5 px-3">发现时间</th>
                <th className="py-2.5 px-3">整改责任人</th>
                <th className="py-2.5 px-3">整改截止</th>
                <th className="py-2.5 px-3">处置状态</th>
                <th className="py-2.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredRisks.slice(0, 15).map((r: CommandCenterPriorityRisk) => {
                const lvl = LEVEL_META[r.risk_level] || LEVEL_META.medium;
                return (
                  <tr
                    key={r.risk_id}
                    onClick={() => setActiveRiskId(r.risk_id)}
                    className="hover:bg-slate-50/80 cursor-pointer"
                  >
                    <td className="py-2.5 px-4 max-w-xs">
                      <div className="font-semibold text-slate-900 truncate" title={r.title}>
                        {r.title}
                      </div>
                      <div className="text-[10px] text-slate-400 font-mono flex items-center gap-2 mt-0.5">
                        <span>{r.risk_id}</span>
                        {r.cve_id && <span className="text-indigo-600 font-semibold">{r.cve_id}</span>}
                        {r.internet_exposed && (
                          <span className="px-1 py-0.2 rounded bg-rose-50 text-rose-700 border border-rose-200">
                            外部暴露
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${lvl.cls}`}>
                          {lvl.label}
                        </span>
                        <span className="font-mono font-bold text-slate-900">{r.score}</span>
                      </div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap text-slate-700">{r.domain_label}</td>
                    <td className="py-2.5 px-3">
                      <div className="font-mono text-slate-800 truncate max-w-[160px]" title={r.asset_name}>
                        {r.asset_name}
                      </div>
                      <div className="text-[10px] text-slate-500 flex items-center gap-1.5 mt-0.5">
                        <span>影响 {r.affected_asset_count} 台</span>
                        <span
                          className={`px-1.5 py-0.2 rounded font-semibold ${
                            r.is_core_asset ? 'bg-indigo-50 text-indigo-700' : 'bg-slate-100 text-slate-600'
                          }`}
                        >
                          {r.asset_criticality_label}资产
                        </span>
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-500 whitespace-nowrap">
                      {formatDateShort(r.discovered_at)}
                    </td>
                    <td className="py-2.5 px-3 text-slate-700 whitespace-nowrap">{r.owner_name}</td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className={`font-mono ${r.overdue ? 'text-rose-600 font-bold' : 'text-slate-600'}`}>
                        {formatDateShort(r.due_at)}
                      </div>
                      {r.overdue && (
                        <span className="inline-block mt-0.5 px-1.5 py-0.2 rounded bg-rose-100 text-rose-700 text-[10px] font-bold">
                          已超期
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                        {RISK_STATUS_LABEL[r.status] || r.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setActiveRiskId(r.risk_id);
                        }}
                        className="px-2.5 py-1 rounded border border-slate-200 bg-white hover:border-indigo-300 hover:text-indigo-700 text-slate-700 font-semibold cursor-pointer"
                      >
                        风险详情
                      </button>
                    </td>
                  </tr>
                );
              })}
              {filteredRisks.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-slate-400">
                    当前筛选条件下暂无待处置风险
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* ==================== 第四层：安全能力运营视图 (3 Security Domains) ==================== */}
      <section aria-label="安全能力运营视图" className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {(data?.capabilities || []).map((dom) => {
          const IconComp = dom.key === 'network' ? Shield : dom.key === 'data' ? Database : KeyRound;
          return (
            <div key={dom.key} className="bg-white rounded-lg border border-slate-200 p-4 flex flex-col justify-between space-y-3">
              <div className="flex items-center justify-between pb-2.5 border-b border-slate-100">
                <div className="flex items-center gap-2">
                  <IconComp className="w-4 h-4 text-indigo-600" />
                  <h3 className="text-sm font-bold text-slate-900">{dom.title}</h3>
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold ${
                      dom.riskCount > 0 ? 'bg-rose-50 text-rose-700' : 'bg-emerald-50 text-emerald-700'
                    }`}
                  >
                    风险 {dom.riskCount}
                  </span>
                  <button
                    type="button"
                    onClick={() => onNavigate(dom.navTab as NavTab)}
                    className="inline-flex items-center gap-0.5 text-[11px] text-indigo-600 hover:underline font-semibold cursor-pointer"
                  >
                    进入 <ArrowRight className="w-3 h-3" />
                  </button>
                </div>
              </div>

              <div className="divide-y divide-slate-100">
                {dom.metrics.map((m) => (
                  <div key={m.label} className="py-2 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-slate-700 font-medium truncate">{m.label}</div>
                      <div className="text-[10px] text-slate-400 truncate">{m.detail}</div>
                    </div>
                    <div className="shrink-0">
                      {!m.available ? (
                        <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-400 text-[10px] font-medium">
                          {m.value}
                        </span>
                      ) : (
                        <span
                          className={`font-mono font-bold text-sm ${
                            m.alert ? 'text-rose-600' : 'text-slate-900'
                          }`}
                        >
                          {m.value}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          );
        })}
      </section>

      {/* ==================== 第五层：安全运营工作台 (7 Task Categories) ==================== */}
      <section aria-label="安全运营工作台" className="bg-white rounded-lg border border-slate-200 overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Siren className="w-4 h-4 text-indigo-600" />
            <h2 className="text-sm font-bold text-slate-900">安全运营工作台</h2>
          </div>
          <div className="flex flex-wrap items-center gap-1">
            {(
              [
                ['all', `全部 (${workbenchCounts.all})`],
                ['alert_triage', `待研判告警 (${workbenchCounts.alert_triage})`],
                ['risk_fix', `待修复风险 (${workbenchCounts.risk_fix})`],
                ['overdue_task', `超期整改 (${workbenchCounts.overdue_task})`],
                ['approval_pending', `待审批 (${workbenchCounts.approval_pending})`],
                ['asset_owner', `资产归属确认 (${workbenchCounts.asset_owner})`],
                ['data_security', `数据安全 (${workbenchCounts.data_security})`],
                ['incident_response', `事件响应 (${workbenchCounts.incident_response})`],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setWorkbenchTab(k)}
                className={`px-2.5 py-1 rounded text-[11px] font-semibold cursor-pointer ${
                  workbenchTab === k ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-200 text-[11px]">
              <tr>
                <th className="py-2 px-4 w-16">优先级</th>
                <th className="py-2 px-3 w-28">任务分类</th>
                <th className="py-2 px-3">任务标题与目标对象</th>
                <th className="py-2 px-3 w-28">责任人</th>
                <th className="py-2 px-3 w-36">SLA 倒计时</th>
                <th className="py-2 px-4 text-right w-28">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {workbenchTasks.slice(0, 18).map((t) => (
                <tr key={t.id} className="hover:bg-slate-50/70">
                  <td className="py-2 px-4">
                    <span className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-bold ${PRIORITY_CLS[t.priority] || PRIORITY_CLS.P2}`}>
                      {t.priority}
                    </span>
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                      {t.category_label}
                    </span>
                  </td>
                  <td className="py-2 px-3">
                    <div className="font-semibold text-slate-900 truncate max-w-md" title={t.title}>
                      {t.title}
                    </div>
                    <div className="text-[10px] text-slate-400 font-mono truncate max-w-md">{t.target}</div>
                  </td>
                  <td className="py-2 px-3 text-slate-700 whitespace-nowrap">{t.owner}</td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <span
                      className={`inline-flex items-center gap-1 font-mono text-[11px] ${
                        t.overdue ? 'text-rose-600 font-bold' : 'text-slate-600'
                      }`}
                    >
                      {t.overdue ? <AlertTriangle className="w-3 h-3" /> : <Clock className="w-3 h-3 text-slate-400" />}
                      {formatSlaCountdown(t.remaining_hours, t.overdue)}
                    </span>
                  </td>
                  <td className="py-2 px-4 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => handleTaskAction(t)}
                      className="px-2.5 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-semibold cursor-pointer"
                    >
                      去处置
                    </button>
                  </td>
                </tr>
              ))}
              {workbenchTasks.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    <CheckCircle2 className="w-5 h-5 text-emerald-500 mx-auto mb-1" />
                    当前分类下暂无待处理运营任务
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Unified Risk Detail Drawer (Risk Evidence, Linked Assets & Jump to Operations Center) */}
      <RiskDetailDrawer
        riskId={activeRiskId}
        onClose={() => setActiveRiskId(null)}
        onUpdated={() => loadAll(granularity)}
        onJumpToOpsCenter={() => onNavigate('soar')}
      />
    </div>
  );
};
