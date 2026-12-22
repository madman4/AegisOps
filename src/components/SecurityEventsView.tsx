import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock3,
  Copy,
  Edit3,
  ExternalLink,
  Plug,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  Siren,
  Trash2,
  Webhook,
  X,
} from 'lucide-react';
import {
  createSecurityEventSource,
  createSoarIncident,
  deleteSecurityEvent,
  deleteSecurityEventSource,
  fetchSecurityEventSources,
  fetchSecurityEvents,
  fetchUnifiedAuditEvents,
  ingestSecurityEvents,
  testSecurityEventSource,
  updateSecurityEvent,
  updateSecurityEventSource,
  type SecurityEventItem,
  type SecurityEventSeverity,
  type SecurityEventSource,
  type SecurityEventStatus,
} from '../api';
import { UnifiedRiskAuditPanel } from './UnifiedRiskAuditPanel';
import { SecurityEventWorkbench } from './SecurityEventWorkbench';

export type SecurityEventsSubView = 'workbench' | 'duty' | 'audit' | 'api';

interface SecurityEventsViewProps {
  onOpenCveDetail: (cveId: string) => void;
  onJumpToSoarIncident: (incidentId: string) => void;
  initialSubView?: SecurityEventsSubView;
  subViewNonce?: number;
  onLaunchSoar?: (cveId: string, title: string, severity?: 'critical' | 'high' | 'medium' | 'low') => Promise<void> | void;
  commander?: string;
}

const SEV_META: Record<SecurityEventSeverity, { label: string; badge: string; dot: string }> = {
  critical: { label: '严重', badge: 'bg-rose-50 text-rose-700 border-rose-200', dot: 'bg-rose-500' },
  high: { label: '高危', badge: 'bg-orange-50 text-orange-700 border-orange-200', dot: 'bg-orange-500' },
  medium: { label: '中危', badge: 'bg-amber-50 text-amber-700 border-amber-200', dot: 'bg-amber-500' },
  low: { label: '低危', badge: 'bg-sky-50 text-sky-700 border-sky-200', dot: 'bg-sky-500' },
};

const STATUS_META: Record<SecurityEventStatus, { label: string; cls: string }> = {
  open: { label: '待处置', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
  dispatched: { label: '已下发SOAR', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
  closed: { label: '已闭环', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  ignored: { label: '已忽略', cls: 'bg-slate-100 text-slate-600 border-slate-200' },
};

const PLATFORM_LABELS: Record<string, string> = {
  siem: 'SIEM',
  soc: 'SOC',
  ndr: 'NDR / 流量',
  firewall: '防火墙',
  waf: 'WAF',
  edr: 'EDR',
  cloud_sec: '云安全',
  custom: '自定义Webhook',
};

function fmtTime(val?: string | null) {
  if (!val) return '—';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return val;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export const SecurityEventsView: React.FC<SecurityEventsViewProps> = ({
  onOpenCveDetail,
  onJumpToSoarIncident,
  initialSubView = 'duty',
  subViewNonce = 0,
  onLaunchSoar,
  commander = 'admin',
}) => {
  const [subView, setSubView] = useState<SecurityEventsSubView>(initialSubView);
  const [auditOpenCount, setAuditOpenCount] = useState(0);

  useEffect(() => {
    if (initialSubView) setSubView(initialSubView);
  }, [initialSubView, subViewNonce]);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [sources, setSources] = useState<SecurityEventSource[]>([]);
  const [stats, setStats] = useState({
    total: 0,
    open: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    dispatched: 0,
    closed: 0,
    today_count: 0,
    source_count: 0,
    enabled_source_count: 0,
    earliest_open: null as { id: string; event_no: string; title: string; severity: string; occurred_at: string } | null,
  });
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState('');

  // Filters
  const [q, setQ] = useState('');
  const [sevFilter, setSevFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [platformFilter, setPlatformFilter] = useState('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  // Source modal
  const [sourceModalOpen, setSourceModalOpen] = useState(false);
  const [editingSource, setEditingSource] = useState<SecurityEventSource | null>(null);
  const [sourceForm, setSourceForm] = useState({
    name: '',
    platform_type: 'siem',
    ingest_mode: 'webhook_push' as 'webhook_push' | 'api_pull',
    endpoint_url: '',
    auth_type: 'api_key',
    auth_header: 'X-API-Key',
    auth_secret: '',
    enabled: true,
  });

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(''), 3200);
  };

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [evRes, srcRes, auditRes] = await Promise.all([
        fetchSecurityEvents({
          severity: sevFilter || undefined,
          status: statusFilter || undefined,
          platform_type: platformFilter !== 'all' ? platformFilter : undefined,
          q: q.trim() || undefined,
        }),
        fetchSecurityEventSources(),
        fetchUnifiedAuditEvents({ status: 'open' }).catch(() => null),
      ]);
      setEvents(evRes.items || []);
      setStats(evRes.stats);
      setSources(srcRes.items || []);
      if (auditRes?.stats) setAuditOpenCount(auditRes.stats.open ?? 0);
      if (evRes.items?.length && !selectedId) {
        setSelectedId(evRes.items[0].id);
      }
    } catch (e: any) {
      showToast(`加载失败：${e?.message || '网络异常'}`);
    } finally {
      setLoading(false);
    }
  }, [sevFilter, statusFilter, platformFilter, q, selectedId]);

  useEffect(() => {
    loadAll();
  }, [sevFilter, statusFilter, platformFilter]);

  const selectedEvent = useMemo(
    () => events.find((e) => e.id === selectedId) || events[0] || null,
    [events, selectedId]
  );

  const handleDispatchSoar = async (ev: SecurityEventItem) => {
    setBusy(true);
    try {
      const res = await createSoarIncident({
        cve_id: ev.cve_id || undefined,
        title: `[安全事件] ${ev.title}`,
        summary: `${ev.source_platform} · ${ev.asset_name || ev.dst_ip || '未知资产'}\n${ev.summary || ''}`.trim(),
        severity: ev.severity,
        commander,
        trigger_source: 'security_events_api',
      });
      await updateSecurityEvent(ev.id, {
        status: 'dispatched',
        soar_incident_id: res.incident.id,
        soar_incident_no: res.incident.incident_no,
      });
      await loadAll();
      showToast(`已下发 SOAR 工单 ${res.incident.incident_no}`);
    } catch (e: any) {
      showToast(`下发 SOAR 失败：${e?.message || '请稍后重试'}`);
    } finally {
      setBusy(false);
    }
  };

  const handleStatusChange = async (ev: SecurityEventItem, status: SecurityEventStatus) => {
    setBusy(true);
    try {
      await updateSecurityEvent(ev.id, { status });
      await loadAll();
      showToast(`已更新为「${STATUS_META[status].label}」`);
    } catch (e: any) {
      showToast(`状态更新失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteEvent = async (id: string) => {
    setBusy(true);
    try {
      await deleteSecurityEvent(id);
      if (selectedId === id) setSelectedId(null);
      await loadAll();
      showToast('已删除安全事件');
    } catch (e: any) {
      showToast(`删除失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSimulatePush = async () => {
    setBusy(true);
    try {
      const src = sources.find((s) => s.enabled);
      await ingestSecurityEvents(
        {
          title: '模拟外部平台告警：可疑 WebShell 注入行为',
          severity: 'high',
          category: 'Web漏洞利用',
          src_ip: '198.51.100.77',
          dst_ip: '10.10.2.28',
          asset_name: 'web-portal-01',
          cve_id: 'CVE-2025-24813',
          summary: '通过 API 测试接口模拟推送的安全事件，用于验证事件值守与 SOAR 工单联动。',
        },
        src?.id,
        src?.ingest_token
      );
      await loadAll();
      showToast('已通过 API 模拟推送 1 条安全事件');
    } catch (e: any) {
      showToast(`模拟推送失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleOpenCreateSource = () => {
    setEditingSource(null);
    setSourceForm({
      name: '',
      platform_type: 'siem',
      ingest_mode: 'webhook_push',
      endpoint_url: '',
      auth_type: 'api_key',
      auth_header: 'X-API-Key',
      auth_secret: '',
      enabled: true,
    });
    setSourceModalOpen(true);
  };

  const handleOpenEditSource = (src: SecurityEventSource) => {
    setEditingSource(src);
    setSourceForm({
      name: src.name,
      platform_type: src.platform_type,
      ingest_mode: src.ingest_mode,
      endpoint_url: src.endpoint_url || '',
      auth_type: src.auth_type || 'api_key',
      auth_header: src.auth_header || 'X-API-Key',
      auth_secret: '',
      enabled: src.enabled,
    });
    setSourceModalOpen(true);
  };

  const handleSaveSource = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourceForm.name.trim()) return;
    setBusy(true);
    try {
      if (editingSource) {
        await updateSecurityEventSource(editingSource.id, sourceForm);
        showToast('已更新平台 API 对接配置');
      } else {
        await createSecurityEventSource(sourceForm);
        showToast('已新增平台 API 对接');
      }
      setSourceModalOpen(false);
      await loadAll();
    } catch (err: any) {
      showToast(`保存失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleTestSource = async (src: SecurityEventSource) => {
    setBusy(true);
    try {
      const res = await testSecurityEventSource(src.id);
      await loadAll();
      showToast(res.message || (res.ok ? '测试通过' : '测试失败'));
    } catch (e: any) {
      showToast(`测试失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = (text: string, label: string) => {
    navigator.clipboard?.writeText(text).then(() => showToast(`已复制${label}`)).catch(() => {});
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080';

  return (
    <div className="space-y-3">
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 px-3.5 py-2 rounded-lg bg-slate-900 text-white text-xs font-medium shadow-lg">
          {toast}
        </div>
      )}

      {/* Top Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 bg-white border border-slate-200/80 rounded-xl px-3.5 py-2.5">
        <div className="flex items-center gap-1.5 flex-wrap">
          <button
            onClick={() => setSubView('workbench')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer transition-colors ${
              subView === 'workbench' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            事件闭环工作台 (ATT&CK)
          </button>
          <button
            onClick={() => setSubView('duty')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer transition-colors ${
              subView === 'duty' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <Activity className="w-3.5 h-3.5" />
            事件值守
            <span
              className={`px-1.5 py-0.2 rounded-full text-[10px] ${
                subView === 'duty' ? 'bg-white/20 text-white' : 'bg-slate-200 text-slate-700'
              }`}
            >
              {stats.open}
            </span>
          </button>
          <button
            onClick={() => setSubView('audit')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer transition-colors ${
              subView === 'audit' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            统一风险审计
            <span
              className={`px-1.5 py-0.2 rounded-full text-[10px] ${
                subView === 'audit' ? 'bg-white/20 text-white' : 'bg-amber-100 text-amber-800'
              }`}
            >
              {auditOpenCount}
            </span>
          </button>
          <button
            onClick={() => setSubView('api')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer transition-colors ${
              subView === 'api' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <Plug className="w-3.5 h-3.5" />
            API对接配置
            <span
              className={`px-1.5 py-0.2 rounded-full text-[10px] ${
                subView === 'api' ? 'bg-white/20 text-white' : 'bg-slate-200 text-slate-700'
              }`}
            >
              {stats.enabled_source_count}
            </span>
          </button>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleSimulatePush}
            disabled={busy}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-50 hover:bg-slate-100 border border-slate-200 text-xs font-medium text-slate-700 cursor-pointer disabled:opacity-50"
          >
            <Webhook className="w-3.5 h-3.5 text-indigo-600" />
            模拟API推送
          </button>
          <button
            onClick={loadAll}
            disabled={loading}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-white hover:bg-slate-50 border border-slate-200 text-xs font-medium text-slate-700 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
          <button
            disabled={!stats.earliest_open || busy}
            onClick={() => {
              if (!stats.earliest_open) return;
              setSubView('duty');
              setSelectedId(stats.earliest_open.id);
              const found = events.find((e) => e.id === stats.earliest_open?.id);
              if (found) handleDispatchSoar(found);
            }}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer disabled:opacity-40"
          >
            <Send className="w-3.5 h-3.5" />
            处理最早一件
          </button>
        </div>
      </div>

      {subView === 'workbench' && <SecurityEventWorkbench />}

      {subView === 'duty' && (
        <>
          {/* Compact Duty-Console KPI Band */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-2.5">
            <div className="xl:col-span-5 bg-white border border-slate-200/80 rounded-xl p-2.5">
              <div className="text-[11px] font-semibold text-rose-600 mb-1.5 px-1">待处置队列</div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                <button
                  onClick={() => {
                    setStatusFilter('open');
                    setSevFilter(sevFilter === 'critical' ? '' : 'critical');
                  }}
                  className={`rounded-lg border p-2 text-left cursor-pointer transition-colors ${
                    sevFilter === 'critical' ? 'border-rose-400 bg-rose-50' : 'border-slate-200/80 bg-slate-50/70 hover:border-rose-300'
                  }`}
                >
                  <div className="flex items-center gap-1 text-[10px] text-slate-500">
                    <Siren className="w-3 h-3 text-rose-500" /> 严重
                  </div>
                  <div className="text-lg font-bold text-rose-600 tabular-nums mt-0.5">{stats.critical}</div>
                </button>
                <button
                  onClick={() => {
                    setStatusFilter('open');
                    setSevFilter(sevFilter === 'high' ? '' : 'high');
                  }}
                  className={`rounded-lg border p-2 text-left cursor-pointer transition-colors ${
                    sevFilter === 'high' ? 'border-orange-400 bg-orange-50' : 'border-slate-200/80 bg-slate-50/70 hover:border-orange-300'
                  }`}
                >
                  <div className="flex items-center gap-1 text-[10px] text-slate-500">
                    <ShieldAlert className="w-3 h-3 text-orange-500" /> 高危
                  </div>
                  <div className="text-lg font-bold text-orange-600 tabular-nums mt-0.5">{stats.high}</div>
                </button>
                <button
                  onClick={() => {
                    setStatusFilter('open');
                    setSevFilter(sevFilter === 'medium' ? '' : 'medium');
                  }}
                  className={`rounded-lg border p-2 text-left cursor-pointer transition-colors ${
                    sevFilter === 'medium' ? 'border-amber-400 bg-amber-50' : 'border-slate-200/80 bg-slate-50/70 hover:border-amber-300'
                  }`}
                >
                  <div className="text-[10px] text-slate-500">中/低危</div>
                  <div className="text-lg font-bold text-amber-600 tabular-nums mt-0.5">{stats.medium + stats.low}</div>
                </button>
                <button
                  onClick={() => {
                    if (stats.earliest_open) setSelectedId(stats.earliest_open.id);
                  }}
                  className="rounded-lg border border-slate-200/80 bg-slate-50/70 hover:border-indigo-300 p-2 text-left cursor-pointer"
                >
                  <div className="flex items-center gap-1 text-[10px] text-slate-500">
                    <Clock3 className="w-3 h-3 text-amber-500" /> 最早待处置
                  </div>
                  <div className="text-sm font-bold text-slate-800 font-mono mt-1 truncate">
                    {stats.earliest_open ? fmtTime(stats.earliest_open.occurred_at) : '—'}
                  </div>
                </button>
              </div>
            </div>

            <div className="xl:col-span-7 bg-white border border-slate-200/80 rounded-xl p-2.5">
              <div className="text-[11px] font-semibold text-indigo-600 mb-1.5 px-1">接收与 SOAR 处置闭环</div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                <button
                  onClick={() => {
                    setSevFilter('');
                    setStatusFilter(statusFilter === 'open' ? '' : 'open');
                  }}
                  className={`rounded-lg border p-2 text-left cursor-pointer ${
                    statusFilter === 'open' ? 'border-indigo-400 bg-indigo-50' : 'border-slate-200/80 bg-slate-50/70 hover:border-indigo-300'
                  }`}
                >
                  <div className="text-[10px] text-slate-500">待处置</div>
                  <div className="text-lg font-bold text-slate-900 tabular-nums mt-0.5">{stats.open}</div>
                </button>
                <button
                  onClick={() => {
                    setSevFilter('');
                    setStatusFilter(statusFilter === 'dispatched' ? '' : 'dispatched');
                  }}
                  className={`rounded-lg border p-2 text-left cursor-pointer ${
                    statusFilter === 'dispatched' ? 'border-indigo-400 bg-indigo-50' : 'border-slate-200/80 bg-slate-50/70 hover:border-indigo-300'
                  }`}
                >
                  <div className="text-[10px] text-slate-500">已下发SOAR</div>
                  <div className="text-lg font-bold text-indigo-600 tabular-nums mt-0.5">{stats.dispatched}</div>
                </button>
                <button
                  onClick={() => {
                    setSevFilter('');
                    setStatusFilter(statusFilter === 'closed' ? '' : 'closed');
                  }}
                  className={`rounded-lg border p-2 text-left cursor-pointer ${
                    statusFilter === 'closed' ? 'border-emerald-400 bg-emerald-50' : 'border-slate-200/80 bg-slate-50/70 hover:border-emerald-300'
                  }`}
                >
                  <div className="flex items-center gap-1 text-[10px] text-slate-500">
                    <CheckCircle2 className="w-3 h-3 text-emerald-500" /> 已闭环
                  </div>
                  <div className="text-lg font-bold text-emerald-600 tabular-nums mt-0.5">{stats.closed}</div>
                </button>
                <button
                  onClick={() => setSubView('api')}
                  className="rounded-lg border border-slate-200/80 bg-slate-50/70 hover:border-indigo-300 p-2 text-left cursor-pointer"
                >
                  <div className="text-[10px] text-slate-500">接入平台</div>
                  <div className="text-lg font-bold text-slate-900 tabular-nums mt-0.5">
                    {stats.enabled_source_count}
                    <span className="text-xs font-normal text-slate-400"> / {stats.source_count}</span>
                  </div>
                </button>
              </div>
            </div>
          </div>

          {/* Filter Toolbar */}
          <div className="bg-white border border-slate-200/80 rounded-xl px-3 py-2 flex flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && loadAll()}
                placeholder="搜索事件号、标题、IP、资产、CVE..."
                className="w-full pl-8 pr-3 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:border-indigo-500"
              />
            </div>
            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-lg"
            >
              <option value="">全部等级</option>
              <option value="critical">严重</option>
              <option value="high">高危</option>
              <option value="medium">中危</option>
              <option value="low">低危</option>
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-lg"
            >
              <option value="">全部状态</option>
              <option value="open">待处置</option>
              <option value="dispatched">已下发SOAR</option>
              <option value="closed">已闭环</option>
              <option value="ignored">已忽略</option>
            </select>
            <select
              value={platformFilter}
              onChange={(e) => setPlatformFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-lg"
            >
              <option value="all">全部来源平台</option>
              {Object.entries(PLATFORM_LABELS).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
            <button
              onClick={loadAll}
              className="px-2.5 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-medium cursor-pointer"
            >
              筛选
            </button>
          </div>

          {/* Split Event Queue & SOAR Dispatch Panel */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
            <div className="lg:col-span-7 bg-white border border-slate-200/80 rounded-xl overflow-hidden">
              <div className="px-3.5 py-2 border-b border-slate-100 flex items-center justify-between text-xs font-semibold text-slate-700">
                <span>外部平台安全事件队列 ({events.length})</span>
                <span className="text-[11px] font-normal text-slate-400">按发生时间倒序</span>
              </div>
              {loading && events.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">加载中...</div>
              ) : events.length === 0 ? (
                <div className="p-10 text-center text-xs text-slate-400">
                  暂无匹配事件，可在「API对接配置」接入外部平台或点击「模拟API推送」
                </div>
              ) : (
                <div className="divide-y divide-slate-100 max-h-[600px] overflow-y-auto">
                  {events.map((ev) => {
                    const active = selectedEvent?.id === ev.id;
                    const sev = SEV_META[ev.severity] || SEV_META.high;
                    const st = STATUS_META[ev.status] || STATUS_META.open;
                    return (
                      <div
                        key={ev.id}
                        onClick={() => setSelectedId(ev.id)}
                        className={`p-3 cursor-pointer transition-colors ${
                          active ? 'bg-indigo-50/60 border-l-2 border-l-indigo-600' : 'hover:bg-slate-50/80'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${sev.badge}`}>
                                {sev.label}
                              </span>
                              <span className="font-mono text-[10px] text-slate-400">{ev.event_no}</span>
                              <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">
                                {PLATFORM_LABELS[ev.platform_type] || ev.source_platform}
                              </span>
                              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-medium ${st.cls}`}>
                                {st.label}
                              </span>
                            </div>
                            <div className="text-xs font-semibold text-slate-900 mt-1 leading-snug">{ev.title}</div>
                            <div className="flex flex-wrap items-center gap-2 mt-1.5 text-[11px] text-slate-500">
                              <span className="font-mono">
                                {ev.src_ip || '—'} → {ev.dst_ip || ev.asset_name || '—'}
                              </span>
                              {ev.cve_id && (
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onOpenCveDetail(ev.cve_id);
                                  }}
                                  className="px-1.5 py-0.5 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-mono text-[10px] font-semibold cursor-pointer"
                                >
                                  {ev.cve_id}
                                </button>
                              )}
                              {ev.soar_incident_no && (
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    if (ev.soar_incident_id) onJumpToSoarIncident(ev.soar_incident_id);
                                  }}
                                  className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 font-mono text-[10px] font-semibold cursor-pointer"
                                >
                                  {ev.soar_incident_no}
                                  <ExternalLink className="w-2.5 h-2.5" />
                                </button>
                              )}
                              <span className="ml-auto font-mono text-[10px] text-slate-400">{fmtTime(ev.occurred_at)}</span>
                            </div>
                          </div>

                          {ev.status === 'open' && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={(e) => {
                                e.stopPropagation();
                                handleDispatchSoar(ev);
                              }}
                              className="shrink-0 px-2.5 py-1 rounded-md bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                            >
                              下发SOAR
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Detail & SOAR Dispatch Panel */}
            <div className="lg:col-span-5 bg-white border border-slate-200/80 rounded-xl p-4 space-y-3 h-fit">
              {!selectedEvent ? (
                <div className="py-12 text-center text-xs text-slate-400">选择左侧事件查看详情与下发 SOAR 工单</div>
              ) : (
                <>
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span
                          className={`px-2 py-0.5 rounded border text-[11px] font-semibold ${
                            (SEV_META[selectedEvent.severity] || SEV_META.high).badge
                          }`}
                        >
                          {(SEV_META[selectedEvent.severity] || SEV_META.high).label}
                        </span>
                        <span className="font-mono text-xs text-slate-500">{selectedEvent.event_no}</span>
                        <span
                          className={`px-2 py-0.5 rounded border text-[11px] font-medium ${
                            (STATUS_META[selectedEvent.status] || STATUS_META.open).cls
                          }`}
                        >
                          {(STATUS_META[selectedEvent.status] || STATUS_META.open).label}
                        </span>
                      </div>
                      <h3 className="text-sm font-bold text-slate-900 mt-1.5 leading-snug">{selectedEvent.title}</h3>
                    </div>
                    <button
                      onClick={() => handleDeleteEvent(selectedEvent.id)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 hover:bg-rose-50 cursor-pointer"
                      title="删除事件"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  <div className="grid grid-cols-2 gap-2 text-xs bg-slate-50 rounded-lg p-2.5 border border-slate-100">
                    <div>
                      <div className="text-[10px] text-slate-400">来源平台</div>
                      <div className="font-medium text-slate-800 truncate">{selectedEvent.source_platform}</div>
                    </div>
                    <div>
                      <div className="text-[10px] text-slate-400">事件分类</div>
                      <div className="font-medium text-slate-800">{selectedEvent.category || '—'}</div>
                    </div>
                    <div>
                      <div className="text-[10px] text-slate-400">源 IP → 目标 IP</div>
                      <div className="font-mono text-[11px] text-slate-800">
                        {selectedEvent.src_ip || '—'} → {selectedEvent.dst_ip || '—'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] text-slate-400">受影响资产</div>
                      <div className="font-mono text-[11px] text-slate-800 truncate">{selectedEvent.asset_name || '—'}</div>
                    </div>
                    <div>
                      <div className="text-[10px] text-slate-400">关联 CVE</div>
                      {selectedEvent.cve_id ? (
                        <button
                          onClick={() => onOpenCveDetail(selectedEvent.cve_id)}
                          className="font-mono text-[11px] font-semibold text-indigo-600 hover:underline cursor-pointer"
                        >
                          {selectedEvent.cve_id}
                        </button>
                      ) : (
                        <div className="text-slate-400">未关联</div>
                      )}
                    </div>
                    <div>
                      <div className="text-[10px] text-slate-400">发生时间</div>
                      <div className="font-mono text-[11px] text-slate-800">{fmtTime(selectedEvent.occurred_at)}</div>
                    </div>
                  </div>

                  {selectedEvent.summary && (
                    <div className="text-xs text-slate-700 leading-relaxed bg-amber-50/50 border border-amber-100 rounded-lg p-2.5">
                      {selectedEvent.summary}
                    </div>
                  )}

                  {/* SOAR Primary Action */}
                  <div className="space-y-2 pt-1">
                    {selectedEvent.soar_incident_no ? (
                      <div className="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs">
                        <div>
                          <div className="text-[10px] text-emerald-700 font-medium">已关联 SOAR 处置工单</div>
                          <div className="font-mono font-bold text-emerald-800">{selectedEvent.soar_incident_no}</div>
                        </div>
                        <button
                          onClick={() => onJumpToSoarIncident(selectedEvent.soar_incident_id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold cursor-pointer"
                        >
                          前往作战室 <ExternalLink className="w-3 h-3" />
                        </button>
                      </div>
                    ) : (
                      <button
                        disabled={busy}
                        onClick={() => handleDispatchSoar(selectedEvent)}
                        className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
                      >
                        <Send className="w-3.5 h-3.5" />
                        通过 SOAR 流程下发处置工单
                      </button>
                    )}

                    <div className="flex items-center gap-2">
                      {selectedEvent.status !== 'closed' && (
                        <button
                          disabled={busy}
                          onClick={() => handleStatusChange(selectedEvent, 'closed')}
                          className="flex-1 px-2.5 py-1.5 rounded-lg border border-emerald-200 bg-emerald-50 hover:bg-emerald-100 text-emerald-700 text-xs font-medium cursor-pointer"
                        >
                          标记已闭环
                        </button>
                      )}
                      {selectedEvent.status !== 'ignored' && (
                        <button
                          disabled={busy}
                          onClick={() => handleStatusChange(selectedEvent, 'ignored')}
                          className="flex-1 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-slate-50 hover:bg-slate-100 text-slate-600 text-xs font-medium cursor-pointer"
                        >
                          忽略
                        </button>
                      )}
                      {selectedEvent.status !== 'open' && (
                        <button
                          disabled={busy}
                          onClick={() => handleStatusChange(selectedEvent, 'open')}
                          className="flex-1 px-2.5 py-1.5 rounded-lg border border-indigo-200 bg-indigo-50 hover:bg-indigo-100 text-indigo-700 text-xs font-medium cursor-pointer"
                        >
                          重开
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Raw JSON Payload */}
                  <div className="pt-1">
                    <div className="text-[11px] font-semibold text-slate-500 mb-1">原始报文 (JSON)</div>
                    <pre className="p-2.5 rounded-lg bg-slate-900 text-slate-200 font-mono text-[10px] leading-relaxed max-h-44 overflow-auto">
                      {JSON.stringify(selectedEvent.raw_payload || {}, null, 2)}
                    </pre>
                  </div>
                </>
              )}
            </div>
          </div>
        </>
      )}

      {subView === 'audit' && (
        <UnifiedRiskAuditPanel
          onLaunchSoar={async (cveId, title, severity) => {
            if (onLaunchSoar) {
              await onLaunchSoar(cveId, title, severity);
              return;
            }
            const res = await createSoarIncident({
              cve_id: cveId || undefined,
              title: title || '统一风险审计处置工单',
              severity:
                severity === 'critical' || severity === 'high' || severity === 'medium' || severity === 'low'
                  ? severity
                  : 'high',
              commander,
              trigger_source: 'unified_risk_audit',
            });
            onJumpToSoarIncident(res.incident.id);
          }}
        />
      )}

      {subView === 'api' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between bg-white border border-slate-200/80 rounded-xl px-4 py-3">
            <div>
              <div className="text-xs font-bold text-slate-900">外部平台事件 API 接入配置</div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                支持接收 SIEM / SOC / 防火墙 / WAF / EDR / NDR / 云安全平台推送事件（自动识别中英文字段并支持直连 SOAR 处置）
              </div>
            </div>
            <button
              onClick={handleOpenCreateSource}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              新增平台API对接
            </button>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
            {sources.map((src) => {
              const ingestUrl = `${origin}/api/security-events/ingest/${src.id}`;
              const curlCmd = `curl -X POST "${ingestUrl}" -H "Content-Type: application/json" -H "X-Ingest-Token: ${src.ingest_token}" -d '{"title":"示例告警","severity":"high","src_ip":"1.2.3.4","dst_ip":"10.0.0.8","cve_id":"CVE-2025-24813"}'`;
              return (
                <div key={src.id} className="bg-white border border-slate-200/80 rounded-xl p-4 space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-bold text-slate-900">{src.name}</span>
                        <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                          {PLATFORM_LABELS[src.platform_type] || src.platform_type}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">
                          {src.ingest_mode === 'webhook_push' ? 'Webhook 推送接收' : '主动 API 拉取'}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500 mt-1">
                        累计接收 <b className="text-slate-800">{src.event_count}</b> 条 · 最近接收 {fmtTime(src.last_received_at)} · {src.last_message || '就绪'}
                      </div>
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        onClick={async () => {
                          await updateSecurityEventSource(src.id, { enabled: !src.enabled });
                          await loadAll();
                        }}
                        className={`px-2 py-1 rounded text-[10px] font-semibold cursor-pointer ${
                          src.enabled ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'
                        }`}
                      >
                        {src.enabled ? '已启用' : '已停用'}
                      </button>
                      <button
                        onClick={() => handleOpenEditSource(src)}
                        className="p-1.5 rounded hover:bg-slate-100 text-slate-500 cursor-pointer"
                        title="编辑"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={async () => {
                          await deleteSecurityEventSource(src.id);
                          await loadAll();
                          showToast('已删除对接源');
                        }}
                        className="p-1.5 rounded hover:bg-rose-50 text-slate-400 hover:text-rose-600 cursor-pointer"
                        title="删除"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>

                  <div className="space-y-2 text-[11px]">
                    <div className="flex items-center gap-2 bg-slate-50 border border-slate-200/80 rounded-lg px-2.5 py-1.5">
                      <span className="text-slate-400 shrink-0">接收 URL</span>
                      <code className="font-mono text-slate-800 truncate flex-1">{ingestUrl}</code>
                      <button
                        onClick={() => handleCopy(ingestUrl, '接收 URL')}
                        className="text-indigo-600 hover:text-indigo-800 cursor-pointer"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                    </div>
                    <div className="flex items-center gap-2 bg-slate-50 border border-slate-200/80 rounded-lg px-2.5 py-1.5">
                      <span className="text-slate-400 shrink-0">接入令牌</span>
                      <code className="font-mono text-slate-800 truncate flex-1">{src.ingest_token}</code>
                      <button
                        onClick={() => handleCopy(src.ingest_token, '令牌')}
                        className="text-indigo-600 hover:text-indigo-800 cursor-pointer"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                    </div>
                    <pre className="p-2.5 rounded-lg bg-slate-900 text-slate-200 font-mono text-[10px] overflow-x-auto">
                      {curlCmd}
                    </pre>
                  </div>

                  <div className="flex items-center justify-end gap-2">
                    <button
                      onClick={() => handleCopy(curlCmd, ' Curl 示例')}
                      className="px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs text-slate-700 cursor-pointer"
                    >
                      复制 Curl
                    </button>
                    <button
                      disabled={busy}
                      onClick={() => handleTestSource(src)}
                      className="px-2.5 py-1.5 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 text-xs font-semibold cursor-pointer"
                    >
                      连通测试
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Create / Edit Source Modal */}
      {sourceModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveSource}
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg p-5 space-y-3.5"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">
                {editingSource ? '编辑平台 API 对接' : '新增平台 API 对接'}
              </h3>
              <button type="button" onClick={() => setSourceModalOpen(false)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <label className="col-span-2 space-y-1">
                <span className="text-slate-600 font-medium">对接平台名称 *</span>
                <input
                  required
                  value={sourceForm.name}
                  onChange={(e) => setSourceForm((p) => ({ ...p, name: e.target.value }))}
                  placeholder="例如：集团 Splunk SIEM / 边界 WAF 集群"
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">平台类型</span>
                <select
                  value={sourceForm.platform_type}
                  onChange={(e) => setSourceForm((p) => ({ ...p, platform_type: e.target.value }))}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                >
                  {Object.entries(PLATFORM_LABELS).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">接入模式</span>
                <select
                  value={sourceForm.ingest_mode}
                  onChange={(e) => setSourceForm((p) => ({ ...p, ingest_mode: e.target.value as 'webhook_push' | 'api_pull' }))}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                >
                  <option value="webhook_push">Webhook 推送接收</option>
                  <option value="api_pull">主动 API 拉取</option>
                </select>
              </label>
              {sourceForm.ingest_mode === 'api_pull' && (
                <>
                  <label className="col-span-2 space-y-1">
                    <span className="text-slate-600 font-medium">对方平台 API 地址</span>
                    <input
                      value={sourceForm.endpoint_url}
                      onChange={(e) => setSourceForm((p) => ({ ...p, endpoint_url: e.target.value }))}
                      placeholder="https://siem.example.com/api/v1/alerts"
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-slate-600 font-medium">认证方式</span>
                    <select
                      value={sourceForm.auth_type}
                      onChange={(e) => setSourceForm((p) => ({ ...p, auth_type: e.target.value }))}
                      className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                    >
                      <option value="api_key">API Key</option>
                      <option value="bearer">Bearer Token</option>
                      <option value="basic">Basic Auth</option>
                    </select>
                  </label>
                  <label className="space-y-1">
                    <span className="text-slate-600 font-medium">认证头名称</span>
                    <input
                      value={sourceForm.auth_header}
                      onChange={(e) => setSourceForm((p) => ({ ...p, auth_header: e.target.value }))}
                      placeholder="X-API-Key"
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>
                  <label className="col-span-2 space-y-1">
                    <span className="text-slate-600 font-medium">密钥 / Token（留空保持不变）</span>
                    <input
                      type="password"
                      value={sourceForm.auth_secret}
                      onChange={(e) => setSourceForm((p) => ({ ...p, auth_secret: e.target.value }))}
                      placeholder="可选，静态加密存储"
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                    />
                  </label>
                </>
              )}
            </div>
            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setSourceModalOpen(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-200 text-xs text-slate-600 cursor-pointer"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={busy}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer"
              >
                保存配置
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
