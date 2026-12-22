import React, { useCallback, useEffect, useState } from 'react';
import { Activity, Plug, Plus, RefreshCw, ShieldAlert, Trash2, X } from 'lucide-react';
import {
  createUnifiedConnectorApi,
  deleteUnifiedConnectorApi,
  fetchUnifiedConnectors,
  healthCheckConnectorApi,
  type UnifiedConnectorItem,
} from '../api';

const CAT_META: Record<'collector' | 'query' | 'actuator', { label: string; cls: string }> = {
  collector: { label: '数据采集类', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  query: { label: '查询研判类', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
  actuator: { label: '控制执行类 (高危)', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
};

const HEALTH_META: Record<string, { label: string; cls: string }> = {
  healthy: { label: '健康', cls: 'bg-emerald-50 text-emerald-700' },
  configured_local: { label: '本地/被动模式', cls: 'bg-slate-100 text-slate-600' },
  degraded: { label: '降级', cls: 'bg-amber-50 text-amber-700' },
  unhealthy: { label: '异常', cls: 'bg-rose-50 text-rose-700' },
  unknown: { label: '未检测', cls: 'bg-slate-100 text-slate-500' },
};

export const UnifiedConnectorsPanel: React.FC = () => {
  const [items, setItems] = useState<UnifiedConnectorItem[]>([]);
  const [counts, setCounts] = useState({ all: 0, collector: 0, query: 0, actuator: 0, healthy: 0 });
  const [catFilter, setCatFilter] = useState<'all' | 'collector' | 'query' | 'actuator'>('all');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [form, setForm] = useState({
    name: '',
    connector_category: 'collector' as 'collector' | 'query' | 'actuator',
    vendor_type: 'generic_rest',
    base_url: '',
    auth_type: 'bearer',
    credentials: '',
    rate_limit_rpm: 60,
    retry_max: 3,
  });

  const loadData = useCallback(async () => {
    try {
      const res = await fetchUnifiedConnectors(catFilter);
      setItems(res.items || []);
      setCounts(res.counts);
    } catch (e: any) {
      setNotice(`加载统一连接器失败：${e?.message}`);
    }
  }, [catFilter]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleHealthCheck = async (c: UnifiedConnectorItem) => {
    setBusyId(c.id);
    try {
      const res = await healthCheckConnectorApi(c.id);
      setNotice(`连接器「${c.name}」健康检查完成：${res.connector.health_status} (${res.latency_ms}ms)`);
      await loadData();
    } catch (e: any) {
      setNotice(`健康检查失败：${e?.message}`);
    } finally {
      setBusyId(null);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) return;
    setBusyId('create');
    try {
      await createUnifiedConnectorApi(form);
      setModalOpen(false);
      setForm({
        name: '',
        connector_category: 'collector',
        vendor_type: 'generic_rest',
        base_url: '',
        auth_type: 'bearer',
        credentials: '',
        rate_limit_rpm: 60,
        retry_max: 3,
      });
      setNotice('已注册统一连接器并加密存储凭据');
      await loadData();
    } catch (err: any) {
      setNotice(`创建失败：${err?.message}`);
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (c: UnifiedConnectorItem) => {
    setBusyId(c.id);
    try {
      await deleteUnifiedConnectorApi(c.id);
      setNotice(`已删除连接器「${c.name}」`);
      await loadData();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      {notice && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 flex items-center justify-between">
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice(null)} className="font-bold cursor-pointer">✕</button>
        </div>
      )}

      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              ['all', `全部 (${counts.all})`],
              ['collector', `数据采集类 (${counts.collector})`],
              ['query', `查询研判类 (${counts.query})`],
              ['actuator', `控制执行类 (${counts.actuator})`],
            ] as const
          ).map(([k, label]) => (
            <button
              key={k}
              type="button"
              onClick={() => setCatFilter(k)}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                catFilter === k ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => setModalOpen(true)}
          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" /> 注册统一连接器
        </button>
      </div>

      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
          <span className="font-bold text-slate-900 flex items-center gap-1.5">
            <Plug className="w-4 h-4 text-indigo-600" /> 统一连接器注册表（优先接入客户已有工具，统一认证/限流/重试/健康检查）
          </span>
        </div>
        <div className="divide-y divide-slate-100">
          {items.map((c) => {
            const cat = CAT_META[c.connector_category] || CAT_META.collector;
            const hl = HEALTH_META[c.health_status] || HEALTH_META.unknown;
            return (
              <div key={c.id} className="p-3.5 flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${cat.cls}`}>{cat.label}</span>
                    <span className="font-bold text-slate-900">{c.name}</span>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-600">{c.vendor_type}</span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${hl.cls}`}>{hl.label}</span>
                    {c.risk_level === 'high' && (
                      <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 text-[10px] font-bold">
                        <ShieldAlert className="w-3 h-3" /> 高危受控
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-slate-500 flex flex-wrap gap-x-4 gap-y-0.5">
                    <span>Endpoint: <code className="font-mono text-slate-700">{c.base_url || '本地/被动推送'}</code></span>
                    <span>限流: <b className="font-mono">{c.rate_limit_rpm}</b> req/min · 重试: <b className="font-mono">{c.retry_max}</b></span>
                    <span>版本: <span className="font-mono">{c.version}</span></span>
                    {c.last_error && <span className="text-amber-700">{c.last_error}</span>}
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    disabled={busyId === c.id}
                    onClick={() => handleHealthCheck(c)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-100 hover:bg-indigo-50 text-slate-700 hover:text-indigo-700 font-semibold cursor-pointer"
                  >
                    <Activity className="w-3.5 h-3.5" /> 健康检查
                  </button>
                  <button
                    type="button"
                    disabled={busyId === c.id}
                    onClick={() => handleDelete(c)}
                    className="p-1.5 rounded-lg bg-slate-100 hover:bg-rose-50 text-slate-500 hover:text-rose-700 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
          {items.length === 0 && <div className="p-8 text-center text-slate-400">暂无该分类连接器</div>}
        </div>
      </div>

      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/45 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={handleCreate} className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden text-xs">
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">注册统一连接器</h3>
              <button type="button" onClick={() => setModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3">
              <label className="block space-y-1">
                <span className="font-semibold text-slate-700">连接器名称 *</span>
                <input required value={form.name} onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))} placeholder="如：阿里云云防火墙执行器" className="w-full px-3 py-1.5 border border-slate-200 rounded-lg" />
              </label>
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">连接器类别</span>
                  <select value={form.connector_category} onChange={(e) => setForm((p) => ({ ...p, connector_category: e.target.value as any }))} className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white">
                    <option value="collector">数据采集类 (collector)</option>
                    <option value="query">查询研判类 (query)</option>
                    <option value="actuator">控制执行类 (actuator·高危)</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">产品/厂商类型</span>
                  <input value={form.vendor_type} onChange={(e) => setForm((p) => ({ ...p, vendor_type: e.target.value }))} placeholder="waf / edr / siem / cloud_api" className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono" />
                </label>
              </div>
              <label className="block space-y-1">
                <span className="font-semibold text-slate-700">Base URL（含 SSRF 校验）</span>
                <input value={form.base_url} onChange={(e) => setForm((p) => ({ ...p, base_url: e.target.value }))} placeholder="https://api.example.com/v1" className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono" />
              </label>
              <div className="grid grid-cols-3 gap-2">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">认证方式</span>
                  <select value={form.auth_type} onChange={(e) => setForm((p) => ({ ...p, auth_type: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white">
                    <option value="bearer">Bearer Token</option>
                    <option value="api_key">API Key</option>
                    <option value="ak_sk">AK / SK</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">限流 (RPM)</span>
                  <input type="number" min={1} value={form.rate_limit_rpm} onChange={(e) => setForm((p) => ({ ...p, rate_limit_rpm: Number(e.target.value) || 60 }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono" />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">最大重试</span>
                  <input type="number" min={0} max={10} value={form.retry_max} onChange={(e) => setForm((p) => ({ ...p, retry_max: Number(e.target.value) || 3 }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono" />
                </label>
              </div>
              <label className="block space-y-1">
                <span className="font-semibold text-slate-700">凭据/Token（AES-256-GCM 密文存储）</span>
                <input type="password" value={form.credentials} onChange={(e) => setForm((p) => ({ ...p, credentials: e.target.value }))} placeholder="可选，留空不修改" className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono" />
              </label>
            </div>
            <div className="px-5 py-3 border-t border-slate-100 bg-slate-50 flex justify-end gap-2">
              <button type="button" onClick={() => setModalOpen(false)} className="px-3.5 py-1.5 rounded-lg bg-white border border-slate-200 font-semibold cursor-pointer">取消</button>
              <button disabled={busyId === 'create'} type="submit" className="inline-flex items-center gap-1 px-4 py-1.5 rounded-lg bg-indigo-600 text-white font-bold cursor-pointer">
                {busyId === 'create' && <RefreshCw className="w-3 h-3 animate-spin" />} 注册并加密保存
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
