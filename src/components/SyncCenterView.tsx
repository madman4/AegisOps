import React, { useEffect, useState } from 'react';
import { confirmDialog } from './UiFeedback';
import {
  CheckCircle2,
  Clock,
  Database,
  Edit3,
  ExternalLink,
  GitBranch,
  KeyRound,
  Newspaper,
  Plus,
  Power,
  Radio,
  RefreshCw,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import {
  createHotIntelFeed,
  createSyncSource,
  deleteHotIntelFeed,
  deleteSyncSource,
  fetchHotIntelConfig,
  fetchSyncSources,
  refreshHotIntelMedia,
  saveHotIntelBroadcastSettings,
  triggerSyncSource,
  updateHotIntelFeed,
  updateSyncSource,
  type HotIntelBroadcastSettings,
  type HotIntelMediaFeed,
} from '../api';
import type { SyncLog, SyncSource } from '../types';
import { safeExternalUrl } from '../utils/safeUrl';
import { UnifiedConnectorsPanel } from './UnifiedConnectorsPanel';

const SYNC_METHODS = [
  'Git增量同步',
  '静态JSON直链',
  '静态CSV直链',
  '每日CSV.GZ直链',
  '静态ZIP/JSON直链',
  'REST API (自定义Header)',
];

const EMPTY_FORM = {
  name: '',
  category: '自定义威胁源',
  sync_method: '静态JSON直链',
  source_url: '',
  cron_expr: '0 2 * * *',
  enabled: true,
  description: '',
};

export const SyncCenterView: React.FC<{ initialTab?: 'cve' | 'media' | 'connectors' }> = ({ initialTab = 'cve' }) => {
  const [sectionTab, setSectionTab] = useState<'cve' | 'media' | 'connectors'>(initialTab);
  const [sources, setSources] = useState<SyncSource[]>([]);
  const [logs, setLogs] = useState<SyncLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [lastSyncReport, setLastSyncReport] = useState<{
    targetId: string;
    syncedAt: string;
    results: Array<{ id: string; status: string; fetched?: number; matched?: number; durationMs?: number; note?: string; message?: string }>;
    error?: string;
  } | null>(null);
  const [showRawSyncJson, setShowRawSyncJson] = useState(false);

  const [lastMediaReport, setLastMediaReport] = useState<{
    refreshedAt: string;
    totalInserted: number;
    sources: Array<{ id: string; name: string; ok: boolean; count: number; error?: string; ms?: number }>;
    error?: string;
  } | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);

  // Media RSS & Real-Time Broadcast Config State
  const [mediaFeeds, setMediaFeeds] = useState<HotIntelMediaFeed[]>([]);
  const [broadcastSettings, setBroadcastSettings] = useState<HotIntelBroadcastSettings>({
    enabled: true,
    interval_minutes: 60,
    include_media_in_marquee: true,
  });
  const [mediaLastSync, setMediaLastSync] = useState<string | null>(null);
  const [mediaBusy, setMediaBusy] = useState(false);
  const [mediaModalOpen, setMediaModalOpen] = useState(false);
  const [editingFeedId, setEditingFeedId] = useState<string | null>(null);
  const [feedForm, setFeedForm] = useState({ name: '', domain: '', url: '', weight: 1.2, enabled: true });

  useEffect(() => {
    setSectionTab(initialTab);
  }, [initialTab]);

  const loadData = () => {
    Promise.all([
      fetchSyncSources().then((res) => {
        setSources(res.sources);
        setLogs(res.logs || []);
      }),
      fetchHotIntelConfig()
        .then((cfg) => {
          setMediaFeeds(cfg.feeds || []);
          if (cfg.settings) setBroadcastSettings(cfg.settings);
          setMediaLastSync(cfg.lastRefreshedAt || null);
        })
        .catch(() => {}),
    ]).finally(() => setLoading(false));
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleSync = async (id: string, mode: 'auto' | 'full' | 'incremental' = 'auto') => {
    setSyncingId(mode === 'full' && id === 'all' ? 'all_full' : id);
    setToast(null);
    setShowRawSyncJson(false);
    try {
      const res = await triggerSyncSource(id, mode);
      setSources(res.sources);
      setLogs(res.logs || []);
      const results = res.results || [];
      const okCnt = results.filter((r) => r.status === 'SYNCED').length;
      const failCnt = results.length - okCnt;
      const totalMatched = results.reduce((acc, r) => acc + (Number(r.matched) || 0), 0);
      setLastSyncReport({
        targetId: id,
        syncedAt: res.syncedAt || new Date().toISOString(),
        results,
      });
      setToast(
        id === 'all'
          ? `同步完成：成功 ${okCnt} / 异常 ${failCnt}，匹配入库 ${totalMatched.toLocaleString()} 条（${new Date(res.syncedAt).toLocaleTimeString()}）`
          : `数据源 [${id}] 同步完成：${results[0]?.status === 'SYNCED' ? '成功' : '异常'} · ${results[0]?.message || results[0]?.note || ''}`
      );
    } catch (e: any) {
      const errMsg = e?.message || '请求失败';
      setLastSyncReport({
        targetId: id,
        syncedAt: new Date().toISOString(),
        results: [],
        error: errMsg,
      });
      setToast(`同步请求异常：${errMsg}`);
    } finally {
      setSyncingId(null);
    }
  };

  const openCreate = () => {
    setEditingId(null);
    setForm(EMPTY_FORM);
    setModalOpen(true);
  };

  const openEdit = (src: SyncSource) => {
    setEditingId(src.id);
    setForm({
      name: src.name,
      category: src.category,
      sync_method: src.sync_method,
      source_url: src.source_url,
      cron_expr: src.cron_expr || '0 2 * * *',
      enabled: src.enabled,
      description: src.description || '',
    });
    setModalOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.name.trim() || !form.source_url.trim()) return;
    if (editingId) {
      await updateSyncSource(editingId, form);
      setToast(`已更新数据源配置：${form.name}`);
    } else {
      await createSyncSource(form);
      setToast(`已新增自定义数据源：${form.name}`);
    }
    setModalOpen(false);
    loadData();
  };

  const handleToggle = async (src: SyncSource) => {
    await updateSyncSource(src.id, { enabled: !src.enabled });
    loadData();
  };

  const handleDelete = async (src: SyncSource) => {
    if (!(await confirmDialog(`确认删除数据源「${src.name}」吗？`, { danger: true }))) return;
    await deleteSyncSource(src.id);
    setToast(`已删除数据源：${src.name}`);
    loadData();
  };

  const handleSaveBroadcastSettings = async (patch: Partial<HotIntelBroadcastSettings>) => {
    setMediaBusy(true);
    try {
      const res = await saveHotIntelBroadcastSettings(patch);
      setBroadcastSettings(res.settings);
      setToast(
        res.settings.enabled
          ? `实时播报配置已生效：每 ${res.settings.interval_minutes} 分钟自动抓取并推送至前端`
          : '已暂停后台自动抓取（仍可手动触发）'
      );
    } catch (e: any) {
      setToast(`保存配置失败：${e?.message || '需要管理员权限'}`);
    } finally {
      setMediaBusy(false);
    }
  };

  const handleRefreshMediaNow = async () => {
    setMediaBusy(true);
    try {
      const r = await refreshHotIntelMedia();
      const okCnt = (r.sources || []).filter((s) => s.ok).length;
      const failCnt = (r.sources || []).length - okCnt;
      setLastMediaReport({
        refreshedAt: r.lastRefreshedAt || new Date().toISOString(),
        totalInserted: r.totalInserted || 0,
        sources: r.sources || [],
      });
      setToast(`媒体情报抓取完成：成功 ${okCnt} / 失败 ${failCnt}，共入库 ${r.totalInserted} 篇`);
      loadData();
    } catch (e: any) {
      const errMsg = e?.message || '需要管理员权限';
      setLastMediaReport({
        refreshedAt: new Date().toISOString(),
        totalInserted: 0,
        sources: [],
        error: errMsg,
      });
      setToast(`抓取失败：${errMsg}`);
    } finally {
      setMediaBusy(false);
    }
  };

  const handleSaveFeed = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!feedForm.name.trim() || !feedForm.url.trim()) return;
    setMediaBusy(true);
    try {
      if (editingFeedId) {
        await updateHotIntelFeed(editingFeedId, feedForm);
        setToast(`已更新安全媒体源：${feedForm.name}`);
      } else {
        await createHotIntelFeed(feedForm);
        setToast(`已新增安全媒体源：${feedForm.name}`);
      }
      setMediaModalOpen(false);
      loadData();
    } catch (err: any) {
      setToast(`保存媒体源失败：${err?.message}`);
    } finally {
      setMediaBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Section Switcher: CVE Sources vs Security Media & Real-Time Broadcast */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-1.5 shadow-2xs flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => setSectionTab('cve')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg font-semibold cursor-pointer ${
              sectionTab === 'cve' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <Database className="w-3.5 h-3.5" /> CVE 漏洞数据源 ({sources.length})
          </button>
          <button
            type="button"
            onClick={() => setSectionTab('media')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg font-semibold cursor-pointer ${
              sectionTab === 'media' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <Newspaper className="w-3.5 h-3.5" /> 安全媒体源与实时播报 ({mediaFeeds.length})
          </button>
          <button
            type="button"
            onClick={() => setSectionTab('connectors')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg font-semibold cursor-pointer ${
              sectionTab === 'connectors' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <KeyRound className="w-3.5 h-3.5" /> 连接器管理
          </button>
        </div>
        {toast && (
          <div className="px-3 py-1 rounded-lg bg-indigo-50 text-indigo-700 font-medium flex items-center gap-1.5">
            <Zap className="w-3.5 h-3.5" />
            <span>{toast}</span>
          </div>
        )}
      </div>

      {sectionTab === 'connectors' && <UnifiedConnectorsPanel />}

      {sectionTab === 'media' && (
        <div className="space-y-4 text-xs">
          {/* Real-Time Broadcast Schedule Bar */}
          <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-4">
              <div className="flex items-center gap-2">
                <Radio className={`w-4 h-4 ${broadcastSettings.enabled ? 'text-emerald-600' : 'text-slate-400'}`} />
                <span className="font-bold text-slate-900">实时播报与后端自动抓取</span>
              </div>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={broadcastSettings.enabled}
                  disabled={mediaBusy}
                  onChange={(e) => handleSaveBroadcastSettings({ enabled: e.target.checked })}
                  className="rounded text-indigo-600"
                />
                <span className="font-medium text-slate-700">启用定时自动抓取</span>
              </label>
              <div className="inline-flex items-center gap-1.5">
                <span className="text-slate-500">抓取周期</span>
                <select
                  value={broadcastSettings.interval_minutes}
                  disabled={mediaBusy}
                  onChange={(e) => handleSaveBroadcastSettings({ interval_minutes: Number(e.target.value) })}
                  className="px-2.5 py-1 rounded-md border border-slate-200 bg-white font-semibold text-slate-800"
                >
                  <option value={5}>每 5 分钟</option>
                  <option value={15}>每 15 分钟</option>
                  <option value={30}>每 30 分钟</option>
                  <option value={60}>每 1 小时</option>
                  <option value={120}>每 2 小时</option>
                </select>
              </div>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={broadcastSettings.include_media_in_marquee}
                  disabled={mediaBusy}
                  onChange={(e) => handleSaveBroadcastSettings({ include_media_in_marquee: e.target.checked })}
                  className="rounded text-indigo-600"
                />
                <span className="font-medium text-slate-700">跑马灯融合权威媒体快讯</span>
              </label>
              {mediaLastSync && (
                <span className="font-mono text-[11px] text-slate-400">
                  最近同步：{new Date(mediaLastSync).toLocaleTimeString('zh-CN')}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setEditingFeedId(null);
                  setFeedForm({ name: '', domain: '', url: '', weight: 1.2, enabled: true });
                  setMediaModalOpen(true);
                }}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> 新增媒体源
              </button>
              <button
                type="button"
                disabled={mediaBusy}
                onClick={handleRefreshMediaNow}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${mediaBusy ? 'animate-spin' : ''}`} />
                立即抓取并广播
              </button>
            </div>
          </div>

          {/* Media RSS Last Refresh Diagnostic Panel */}
          {lastMediaReport && (
            <div className="bg-white rounded-xl border border-indigo-200/80 shadow-2xs overflow-hidden">
              <div className="px-4 py-2.5 bg-indigo-50/70 border-b border-indigo-100 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-bold text-indigo-950">
                  <Zap className="w-3.5 h-3.5 text-indigo-600" />
                  <span>本次抓取请求返回结果（排错详情）</span>
                  <span className="font-mono text-[11px] font-normal text-indigo-700">
                    {new Date(lastMediaReport.refreshedAt).toLocaleTimeString('zh-CN')} · 入库 {lastMediaReport.totalInserted} 篇
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setLastMediaReport(null)}
                  className="text-slate-400 hover:text-slate-700 cursor-pointer"
                  title="关闭结果面板"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              {lastMediaReport.error ? (
                <div className="p-3 text-rose-700 bg-rose-50/60 font-mono text-[11px]">
                  请求报错：{lastMediaReport.error}
                </div>
              ) : (
                <div className="divide-y divide-slate-100 max-h-60 overflow-y-auto">
                  {lastMediaReport.sources.map((s) => (
                    <div key={s.id} className="px-4 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <div className="flex items-center gap-2 min-w-[200px]">
                        <span
                          className={`px-1.5 py-0.5 rounded font-bold text-[10px] ${
                            s.ok ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-50 text-rose-700'
                          }`}
                        >
                          {s.ok ? 'OK' : 'FAIL'}
                        </span>
                        <span className="font-semibold text-slate-800">{s.name}</span>
                        <span className="font-mono text-slate-400">({s.id})</span>
                      </div>
                      <div className="flex-1 font-mono text-slate-600 truncate" title={s.error || `解析 ${s.count} 篇`}>
                        {s.ok ? `抓取成功，提取 ${s.count} 篇情报` : `错误原因：${s.error || '未知错误'}`}
                      </div>
                      <span className="font-mono text-slate-400 shrink-0">{s.ms ?? 0}ms</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Media RSS Feeds Table */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <table className="w-full text-left">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                <tr>
                  <th className="py-2.5 px-4">媒体名称 / 域名</th>
                  <th className="py-2.5 px-3">RSS / Atom 地址</th>
                  <th className="py-2.5 px-3">权威权重</th>
                  <th className="py-2.5 px-3">最近抓取状态</th>
                  <th className="py-2.5 px-4 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {mediaFeeds.map((f) => (
                  <tr key={f.id} className={f.enabled ? 'hover:bg-slate-50/70' : 'opacity-60 bg-slate-50/40'}>
                    <td className="py-2.5 px-4">
                      <div className="font-bold text-slate-900">{f.name}</div>
                      <div className="font-mono text-[11px] text-slate-400">{f.domain}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 max-w-xs truncate" title={f.url}>
                      {f.url}
                    </td>
                    <td className="py-2.5 px-3 font-mono font-bold text-indigo-700">{Number(f.weight).toFixed(1)}x</td>
                    <td className="py-2.5 px-3">
                      {!f.enabled ? (
                        <span className="px-2 py-0.5 rounded bg-slate-200 text-slate-600 text-[10px] font-semibold">已停用</span>
                      ) : f.last_status === 'ok' ? (
                        <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">
                          正常 · {f.last_count ?? 0} 篇
                        </span>
                      ) : f.last_status === 'failed' ? (
                        <span className="px-2 py-0.5 rounded bg-rose-50 text-rose-700 text-[10px] font-semibold" title={f.last_error}>
                          失败 ({f.last_error || 'error'})
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-500 text-[10px]">待抓取</span>
                      )}
                    </td>
                    <td className="py-2.5 px-4 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={async () => {
                            await updateHotIntelFeed(f.id, { enabled: !f.enabled });
                            loadData();
                          }}
                          title={f.enabled ? '停用' : '启用'}
                          className="p-1.5 rounded border border-slate-200 hover:bg-slate-100 text-slate-600 cursor-pointer"
                        >
                          <Power className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setEditingFeedId(f.id);
                            setFeedForm({ name: f.name, domain: f.domain, url: f.url, weight: f.weight, enabled: f.enabled });
                            setMediaModalOpen(true);
                          }}
                          title="编辑"
                          className="p-1.5 rounded border border-slate-200 hover:bg-slate-100 text-slate-600 cursor-pointer"
                        >
                          <Edit3 className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            if (!(await confirmDialog(`确认删除媒体源「${f.name}」吗？`, { danger: true }))) return;
                            await deleteHotIntelFeed(f.id);
                            setToast(`已删除媒体源：${f.name}`);
                            loadData();
                          }}
                          title="删除"
                          className="p-1.5 rounded border border-slate-200 hover:bg-rose-50 text-slate-400 hover:text-rose-600 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {sectionTab === 'cve' && (
      <>
      {/* Clean Enterprise Header */}
      <div className="rounded-lg bg-white border border-slate-200 px-5 py-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1 max-w-2xl">
            <h2 className="text-base font-bold text-slate-900">多源漏洞情报与同步配置</h2>
            <p className="text-xs text-slate-500 leading-relaxed">
              管理官方漏洞库、静态 JSON/CSV 直链与自定义情报源，支持 Cron 定时调度、启停控制及 CVE-ID 自动关联入库。
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={openCreate}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-white hover:bg-slate-50 text-slate-700 text-xs font-semibold border border-slate-200 transition-colors cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              新增数据源
            </button>
            <button
              disabled={syncingId !== null}
              onClick={() => handleSync('all', 'full')}
              title="首次部署或数据不完整时点击，拉取全量归档包初始化（含 PoC-in-GitHub 完整包、CISA KEV、EPSS、Exploit-DB 等）"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 text-white hover:bg-slate-900 text-xs font-semibold transition-colors cursor-pointer disabled:opacity-60"
            >
              <Database className="w-3.5 h-3.5" />
              {syncingId === 'all_full' ? '正在执行全量初始化...' : '全量历史初始化'}
            </button>
            <button
              disabled={syncingId !== null}
              onClick={() => handleSync('all', 'auto')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 text-xs font-semibold transition-colors cursor-pointer disabled:opacity-60"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncingId === 'all' ? 'animate-spin' : ''}`} />
              {syncingId === 'all' ? '正在执行增量同步...' : '立即同步'}
            </button>
          </div>
        </div>
        {toast && (
          <div className="mt-3 px-3 py-2 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-700 font-medium flex items-center gap-2">
            <Zap className="w-3.5 h-3.5 text-indigo-600" />
            {toast}
          </div>
        )}
      </div>

      {/* CVE Sync Last Request Response Diagnostics */}
      {lastSyncReport && (
        <div className="bg-white rounded-xl border border-indigo-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="px-4 py-2.5 bg-indigo-50/70 border-b border-indigo-100 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Zap className="w-3.5 h-3.5 text-indigo-600" />
              <span className="font-bold text-indigo-950">
                本次同步请求返回结果（{lastSyncReport.targetId === 'all' ? '全量启用源' : lastSyncReport.targetId}）
              </span>
              <span className="font-mono text-[11px] text-indigo-700">
                {new Date(lastSyncReport.syncedAt).toLocaleTimeString('zh-CN')}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setShowRawSyncJson((v) => !v)}
                className="px-2 py-0.5 rounded bg-white border border-indigo-200 text-indigo-700 hover:bg-indigo-50 text-[11px] font-semibold cursor-pointer"
              >
                {showRawSyncJson ? '隐藏原始 JSON' : '查看原始 JSON'}
              </button>
              <button
                type="button"
                onClick={() => setLastSyncReport(null)}
                className="text-slate-400 hover:text-slate-700 cursor-pointer"
                title="关闭结果面板"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {lastSyncReport.error ? (
            <div className="p-3.5 bg-rose-50/60 text-rose-700 font-mono text-[11px]">
              接口请求异常：{lastSyncReport.error}
            </div>
          ) : lastSyncReport.results.length === 0 ? (
            <div className="p-3.5 text-amber-700 bg-amber-50/60 text-[11px]">
              未匹配到任何已启用的数据源，请检查数据源是否已启用。
            </div>
          ) : (
            <div className="divide-y divide-slate-100">
              {lastSyncReport.results.map((r) => {
                const srcName = sources.find((s) => s.id === r.id)?.name || r.id;
                const ok = r.status === 'SYNCED';
                return (
                  <div key={r.id} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <div className="flex items-center gap-2 min-w-[200px]">
                      <span
                        className={`px-1.5 py-0.5 rounded font-bold text-[10px] ${
                          ok ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-50 text-rose-700'
                        }`}
                      >
                        {ok ? '成功' : '失败/回退'}
                      </span>
                      <span className="font-bold text-slate-800">{srcName}</span>
                      <span className="font-mono text-slate-400">({r.id})</span>
                    </div>
                    <div className="font-mono text-slate-600 shrink-0">
                      拉取 <b>{(r.fetched ?? 0).toLocaleString()}</b> / 入库匹配 <b>{(r.matched ?? 0).toLocaleString()}</b>
                    </div>
                    <div
                      className={`flex-1 min-w-[220px] font-mono break-all ${ok ? 'text-slate-600' : 'text-rose-700'}`}
                    >
                      {r.message || r.note || '-'}
                    </div>
                    <span className="font-mono text-slate-400 shrink-0">{r.durationMs ?? 0}ms</span>
                  </div>
                );
              })}
            </div>
          )}

          {showRawSyncJson && (
            <pre className="p-3 bg-slate-900 text-emerald-300 font-mono text-[11px] overflow-x-auto max-h-56 border-t border-slate-200">
              {JSON.stringify(lastSyncReport, null, 2)}
            </pre>
          )}
        </div>
      )}

      {/* Sources Grid */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {[1, 2, 3, 4, 5, 6].map((i) => (
            <div key={i} className="h-48 bg-white rounded-xl border border-slate-200 animate-pulse" />
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {sources.map((src) => (
            <div
              key={src.id}
              className={`bg-white rounded-xl border p-5 shadow-2xs flex flex-col justify-between gap-4 transition-all ${
                src.enabled ? 'border-slate-200/80 hover:border-indigo-300' : 'border-slate-200/60 opacity-65 bg-slate-50/50'
              }`}
            >
              <div className="space-y-2.5">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-1.5">
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[11px] font-semibold">
                        {src.category}
                      </span>
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-mono">
                        <Clock className="w-2.5 h-2.5" /> {src.cron_expr || '0 2 * * *'}
                      </span>
                    </div>
                    <h3 className="text-sm font-bold text-slate-900 mt-1.5">{src.name}</h3>
                  </div>
                  <span
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                      !src.enabled
                        ? 'bg-slate-200 text-slate-500'
                        : src.status === 'SYNCED'
                        ? 'bg-emerald-50 text-emerald-700'
                        : 'bg-amber-50 text-amber-700'
                    }`}
                  >
                    <CheckCircle2 className="w-3 h-3" />
                    {!src.enabled ? '已停用' : src.status === 'SYNCED' ? '已同步' : '本地缓存'}
                  </span>
                </div>
                <p className="text-xs text-slate-500 leading-relaxed">{src.description}</p>
                <div className="text-[11px] font-mono text-slate-400 truncate" title={src.source_url}>
                  {src.source_url}
                </div>
              </div>

              <div className="space-y-3 pt-3 border-t border-slate-100">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-400 flex items-center gap-1">
                    <GitBranch className="w-3.5 h-3.5" /> {src.sync_method}
                  </span>
                  <span className="font-mono font-bold text-slate-800 flex items-center gap-1">
                    <Database className="w-3.5 h-3.5 text-indigo-500" />
                    {(src.record_count || 0).toLocaleString()} 条
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11px] text-slate-400">
                  <span>
                    {src.last_sync_at ? new Date(src.last_sync_at).toLocaleString() : '尚未同步'}
                  </span>
                  <div className="flex items-center gap-2">
                    {safeExternalUrl(src.source_url) && (
                      <a
                        href={safeExternalUrl(src.source_url)}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="p-1 text-slate-400 hover:text-indigo-600"
                        title="打开源站"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                      </a>
                    )}
                    <button
                      onClick={() => handleToggle(src)}
                      className={`p-1 cursor-pointer ${src.enabled ? 'text-emerald-600 hover:text-slate-500' : 'text-slate-400 hover:text-emerald-600'}`}
                      title={src.enabled ? '停用' : '启用'}
                    >
                      <Power className="w-3.5 h-3.5" />
                    </button>
                    <button
                      onClick={() => openEdit(src)}
                      className="p-1 text-slate-400 hover:text-indigo-600 cursor-pointer"
                      title="编辑配置"
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                    </button>
                    <button
                      onClick={() => handleDelete(src)}
                      className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer"
                      title="删除数据源"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                    <button
                      disabled={syncingId !== null || !src.enabled}
                      onClick={() => handleSync(src.id)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 hover:bg-indigo-100 font-semibold cursor-pointer disabled:opacity-40"
                    >
                      <RefreshCw className={`w-3 h-3 ${syncingId === src.id ? 'animate-spin' : ''}`} />
                      同步
                    </button>
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Sync Execution Logs Table */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
          <h3 className="text-sm font-bold text-slate-900">同步执行审计日志</h3>
          <span className="text-xs text-slate-400">最近20条记录</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
              <tr>
                <th className="py-2.5 px-5">数据源ID</th>
                <th className="py-2.5 px-3">状态</th>
                <th className="py-2.5 px-3">拉取/匹配</th>
                <th className="py-2.5 px-3">耗时</th>
                <th className="py-2.5 px-3">执行说明</th>
                <th className="py-2.5 px-5 text-right">时间</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    点击上方「立即全量同步」即可记录实时入库审计日志
                  </td>
                </tr>
              ) : (
                logs.map((l) => (
                  <tr key={l.id}>
                    <td className="py-2.5 px-5 font-mono font-semibold text-indigo-700">{l.source_id}</td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                          l.status === 'SUCCESS'
                            ? 'bg-emerald-50 text-emerald-700'
                            : 'bg-amber-50 text-amber-700'
                        }`}
                      >
                        {l.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-600">
                      {l.fetched_count} / {l.matched_count}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-500">{l.duration_ms}ms</td>
                    <td className="py-2.5 px-3 text-slate-600 max-w-md truncate">{l.message}</td>
                    <td className="py-2.5 px-5 text-right font-mono text-slate-400">
                      {new Date(l.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add / Edit Data Source Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-[2px]">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-100 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">
                {editingId ? '编辑数据源配置' : '新增自定义漏洞数据源'}
              </h3>
              <button onClick={() => setModalOpen(false)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleSave} className="p-6 space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">数据源名称 *</label>
                  <input
                    required
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    placeholder="如：CNVD国家漏洞库/内部资产情报"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">分类标签</label>
                  <input
                    value={form.category}
                    onChange={(e) => setForm({ ...form, category: e.target.value })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">同步方式</label>
                  <select
                    value={form.sync_method}
                    onChange={(e) => setForm({ ...form, sync_method: e.target.value })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white focus:outline-none focus:border-indigo-500"
                  >
                    {SYNC_METHODS.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Cron调度表达式</label>
                  <input
                    value={form.cron_expr}
                    onChange={(e) => setForm({ ...form, cron_expr: e.target.value })}
                    placeholder="0 2 * * *"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500"
                  />
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">数据源地址 (Git/HTTP URL) *</label>
                <input
                  required
                  value={form.source_url}
                  onChange={(e) => setForm({ ...form, source_url: e.target.value })}
                  placeholder="https://github.com/..."
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">功能说明</label>
                <textarea
                  rows={3}
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                  placeholder="说明该源提供的数据字段及关联方式..."
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div className="flex items-center justify-between pt-2">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.enabled}
                    onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                    className="rounded text-indigo-600"
                  />
                  <span className="font-medium text-slate-700">启用定时自动同步</span>
                </label>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setModalOpen(false)}
                    className="px-4 py-2 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                  >
                    取消
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
                  >
                    保存配置
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
      </>
      )}

      {/* Add / Edit Security Media RSS Feed Modal */}
      {mediaModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
              <h3 className="font-bold text-slate-900 text-sm">
                {editingFeedId ? '编辑安全媒体源' : '新增安全媒体 RSS / Atom 源'}
              </h3>
              <button onClick={() => setMediaModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleSaveFeed} className="p-5 space-y-3.5 text-xs">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">媒体名称 *</label>
                <input
                  required
                  value={feedForm.name}
                  onChange={(e) => setFeedForm({ ...feedForm, name: e.target.value })}
                  placeholder="如：CISA Alerts / FreeBuf / 安全客"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">RSS / Atom 订阅地址 *</label>
                <input
                  required
                  value={feedForm.url}
                  onChange={(e) => setFeedForm({ ...feedForm, url: e.target.value })}
                  placeholder="https://example.com/feed.xml"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">来源域名（可选）</label>
                  <input
                    value={feedForm.domain}
                    onChange={(e) => setFeedForm({ ...feedForm, domain: e.target.value })}
                    placeholder="自动从 URL 提取"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">权威权重 (0.5 ~ 2.0)</label>
                  <input
                    type="number"
                    step="0.1"
                    min="0.5"
                    max="2.0"
                    value={feedForm.weight}
                    onChange={(e) => setFeedForm({ ...feedForm, weight: Number(e.target.value) })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500"
                  />
                </div>
              </div>
              <div className="flex items-center justify-between pt-2">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={feedForm.enabled}
                    onChange={(e) => setFeedForm({ ...feedForm, enabled: e.target.checked })}
                    className="rounded text-indigo-600"
                  />
                  <span className="font-medium text-slate-700">启用此媒体源</span>
                </label>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setMediaModalOpen(false)}
                    className="px-4 py-2 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                  >
                    取消
                  </button>
                  <button
                    type="submit"
                    disabled={mediaBusy}
                    className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                  >
                    保存
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
