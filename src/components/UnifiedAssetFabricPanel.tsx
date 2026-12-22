import React, { useCallback, useEffect, useState } from 'react';
import { Edit3, GitFork, Plus, RefreshCw, ShieldCheck, X } from 'lucide-react';
import {
  addUnifiedAssetRelationApi,
  fetchUnifiedAssetGraph,
  fetchUnifiedAssets,
  syncUnifiedAssets,
  updateUnifiedAssetApi,
  type UnifiedAssetItem,
  type UnifiedAssetSummary,
} from '../api';

const LIFECYCLE_META: Record<string, { label: string; cls: string }> = {
  discovered: { label: '发现', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  registered: { label: '登记', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
  active: { label: '运行', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  changed: { label: '变更', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  stale: { label: '失联', cls: 'bg-orange-50 text-orange-700 border-orange-200' },
  offline: { label: '离线', cls: 'bg-slate-100 text-slate-600 border-slate-200' },
  decommissioned: { label: '下线', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
};

const REL_LABEL: Record<string, string> = {
  runs_on: '运行于 (runs_on)',
  contains: '包含组件/资产 (contains)',
  calls: '应用调用 (calls)',
  stores: '连接数据库/存储 (stores)',
  exposed_via: '暴露入口 (exposed_via)',
};

export const UnifiedAssetFabricPanel: React.FC = () => {
  const [items, setItems] = useState<UnifiedAssetItem[]>([]);
  const [summary, setSummary] = useState<UnifiedAssetSummary | null>(null);
  const [q, setQ] = useState('');
  const [lifecycleFilter, setLifecycleFilter] = useState('all');
  const [selectedUuid, setSelectedUuid] = useState<string>('');
  const [graph, setGraph] = useState<{
    asset: UnifiedAssetItem;
    relations: Array<{ id: string; relation_type: string; direction: 'upstream' | 'downstream'; peer: UnifiedAssetItem | null }>;
    risks: any[];
    alerts: any[];
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Edit asset lifecycle & ownership modal
  const [editAsset, setEditAsset] = useState<UnifiedAssetItem | null>(null);
  const [editForm, setEditForm] = useState({
    lifecycle_status: 'active',
    criticality: 'P2',
    env: 'prod',
    owner_name: '',
    business_system: '',
    internet_exposed: false,
  });

  // Add relation form
  const [relTargetUuid, setRelTargetUuid] = useState('');
  const [relType, setRelType] = useState('stores');

  const loadAssets = useCallback(async () => {
    const res = await fetchUnifiedAssets({ q, lifecycle: lifecycleFilter });
    setItems(res.items || []);
    setSummary(res.summary);
    if (!selectedUuid && res.items?.length) setSelectedUuid(res.items[0].asset_uuid);
  }, [q, lifecycleFilter, selectedUuid]);

  const loadGraph = useCallback(async (uuid: string) => {
    if (!uuid) return;
    try {
      setGraph(await fetchUnifiedAssetGraph(uuid));
    } catch {
      setGraph(null);
    }
  }, []);

  useEffect(() => {
    loadAssets();
  }, [loadAssets]);

  useEffect(() => {
    if (selectedUuid) loadGraph(selectedUuid);
  }, [selectedUuid, loadGraph]);

  const openEdit = (a: UnifiedAssetItem) => {
    setEditAsset(a);
    setEditForm({
      lifecycle_status: a.lifecycle_status || 'active',
      criticality: a.criticality || 'P2',
      env: a.env || 'prod',
      owner_name: a.owner_name || '',
      business_system: a.business_system || '',
      internet_exposed: Boolean(a.internet_exposed),
    });
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editAsset) return;
    setBusy(true);
    try {
      await updateUnifiedAssetApi(editAsset.asset_uuid, editForm);
      setEditAsset(null);
      setNotice(`已更新资产「${editAsset.display_name}」归属与生命周期`);
      await loadAssets();
      await loadGraph(editAsset.asset_uuid);
    } finally {
      setBusy(false);
    }
  };

  const handleAddRelation = async () => {
    if (!selectedUuid || !relTargetUuid) return;
    setBusy(true);
    try {
      await addUnifiedAssetRelationApi({ source_uuid: selectedUuid, target_uuid: relTargetUuid, relation_type: relType });
      setRelTargetUuid('');
      setNotice('已新增资产上下游依赖关系');
      await loadGraph(selectedUuid);
    } catch (e: any) {
      setNotice(`添加关系失败：${e?.message}`);
    } finally {
      setBusy(false);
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

      {/* 5-Standard Data Quality & Lifecycle Summary */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        <div className="bg-white rounded-xl border border-slate-200/80 p-3 shadow-2xs">
          <div className="text-[11px] text-slate-500">UUID 纳管活跃资产</div>
          <div className="text-xl font-extrabold font-mono text-slate-900 mt-1">{summary?.totalActive ?? 0}</div>
          <div className="text-[10px] text-slate-400">UUID + 多维指纹去重</div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200/80 p-3 shadow-2xs">
          <div className="text-[11px] text-slate-500">数据完整性</div>
          <div className="text-xl font-extrabold font-mono text-emerald-700 mt-1">{summary?.completenessRate ?? 0}%</div>
          <div className="text-[10px] text-slate-400">归属/等级/环境齐全</div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200/80 p-3 shadow-2xs">
          <div className="text-[11px] text-slate-500">待补齐归属资产</div>
          <div className="text-xl font-extrabold font-mono text-amber-600 mt-1">{summary?.unownedCount ?? 0}</div>
          <div className="text-[10px] text-slate-400">缺责任人或业务系统</div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200/80 p-3 shadow-2xs">
          <div className="text-[11px] text-slate-500">公网暴露资产</div>
          <div className="text-xl font-extrabold font-mono text-rose-600 mt-1">{summary?.internetExposedCount ?? 0}</div>
          <div className="text-[10px] text-slate-400">联动 EASM / 风险引擎</div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200/80 p-3 shadow-2xs flex flex-col justify-between">
          <div className="text-[11px] text-slate-500">全平台底座同步</div>
          <button
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await syncUnifiedAssets();
                await loadAssets();
                setNotice('已完成全平台统一资产 UUID 与指纹同步');
              } finally {
                setBusy(false);
              }
            }}
            className="mt-1 inline-flex items-center justify-center gap-1 py-1.5 px-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} /> 立即同步去重
          </button>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-3 shadow-2xs flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['all', 'discovered', 'registered', 'active', 'changed', 'decommissioned'] as const).map((lc) => (
            <button
              key={lc}
              type="button"
              onClick={() => setLifecycleFilter(lc)}
              className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                lifecycleFilter === lc ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {lc === 'all' ? '全部生命周期' : LIFECYCLE_META[lc]?.label || lc}
            </button>
          ))}
        </div>
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="搜索 UUID / 资产名 / IP / 业务系统 / 责任人..."
          className="px-3 py-1.5 border border-slate-200 rounded-lg w-64"
        />
      </div>

      {/* Main Split: Asset Ledger (UUID + Quality + Ownership) + Relationship Graph */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-200 sticky top-0">
                <tr>
                  <th className="py-2.5 px-3">资产与唯一 UUID</th>
                  <th className="py-2.5 px-3">生命周期</th>
                  <th className="py-2.5 px-3">归属（业务/责任人/等级/环境）</th>
                  <th className="py-2.5 px-3">数据质量</th>
                  <th className="py-2.5 px-3 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {items.slice(0, 40).map((a) => {
                  const lc = LIFECYCLE_META[a.lifecycle_status] || LIFECYCLE_META.active;
                  const active = a.asset_uuid === selectedUuid;
                  return (
                    <tr
                      key={a.asset_uuid}
                      onClick={() => setSelectedUuid(a.asset_uuid)}
                      className={`cursor-pointer ${active ? 'bg-indigo-50/60' : 'hover:bg-slate-50/70'}`}
                    >
                      <td className="py-2.5 px-3">
                        <div className="font-bold text-slate-900">{a.display_name}</div>
                        <div className="font-mono text-[10px] text-indigo-700">{a.asset_uuid.slice(0, 18)}…</div>
                        <div className="text-[10px] text-slate-400">{a.asset_type} {a.primary_ip ? `· ${a.primary_ip}` : ''}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${lc.cls}`}>{lc.label}</span>
                      </td>
                      <td className="py-2.5 px-3 text-[11px]">
                        <div className="font-semibold text-slate-800">{a.business_system || '未归属业务'}</div>
                        <div className="text-slate-500">{a.owner_name || '待指派'} · <b>{a.criticality}</b> · {a.env}</div>
                      </td>
                      <td className="py-2.5 px-3 text-[11px]">
                        <div className="font-mono font-bold text-emerald-700">可信度 {a.confidence_score}%</div>
                        <div className="text-[10px] text-slate-400">{new Date(a.last_seen_at).toLocaleDateString()}</div>
                      </td>
                      <td className="py-2.5 px-3 text-right" onClick={(e) => e.stopPropagation()}>
                        <button type="button" onClick={() => openEdit(a)} className="p-1.5 rounded-lg bg-slate-100 hover:bg-indigo-50 text-slate-600 hover:text-indigo-700 cursor-pointer" title="编辑归属与生命周期">
                          <Edit3 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: Asset Dependency Graph (主机 -> 组件 -> 应用 -> 数据库) */}
        <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
          <div className="font-bold text-slate-900 flex items-center gap-1.5 text-sm">
            <GitFork className="w-4 h-4 text-indigo-600" /> 资产多维指纹与依赖关系图谱
          </div>
          {!graph ? (
            <div className="py-10 text-center text-slate-400">点击左侧资产查看完整指纹、关联风险与上下游关系</div>
          ) : (
            <>
              <div className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 space-y-1 text-[11px]">
                <div className="font-bold text-slate-900">{graph.asset.display_name}</div>
                <div className="font-mono text-[10px] text-indigo-700 break-all">UUID: {graph.asset.asset_uuid}</div>
                <div className="text-slate-500">来源: {(graph.asset.source_systems_json || []).join(', ') || 'aegisops'}</div>
                <div className="text-slate-500 font-mono text-[10px]">
                  指纹: {JSON.stringify(graph.asset.fingerprints_json || {}).slice(0, 140)}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="font-bold text-slate-700">上下游拓扑关系 ({graph.relations.length})</div>
                {graph.relations.length === 0 ? (
                  <div className="text-slate-400 text-[11px]">暂无关联边，可在下方绑定「主机 → 应用 → 数据库」调用关系</div>
                ) : (
                  graph.relations.map((r) => (
                    <div key={r.id} className="px-3 py-2 rounded-lg bg-indigo-50/40 border border-indigo-100 flex items-center justify-between gap-2 text-[11px]">
                      <span className="font-semibold text-indigo-800">
                        {r.direction === 'upstream' ? '← 上游' : '下游 →'} {REL_LABEL[r.relation_type] || r.relation_type}
                      </span>
                      <span className="font-mono font-bold text-slate-900 truncate">{r.peer?.display_name || r.id}</span>
                    </div>
                  ))
                )}
              </div>

              {/* Add Relation Control */}
              <div className="pt-2 border-t border-slate-100 space-y-2">
                <div className="font-semibold text-slate-700 flex items-center gap-1">
                  <Plus className="w-3.5 h-3.5 text-indigo-600" /> 绑定资产关系（组件/应用/数据库）
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <select value={relType} onChange={(e) => setRelType(e.target.value)} className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white">
                    <option value="runs_on">运行于主机 (runs_on)</option>
                    <option value="contains">包含组件 (contains)</option>
                    <option value="calls">调用应用/API (calls)</option>
                    <option value="stores">连接数据库 (stores)</option>
                    <option value="exposed_via">公网暴露入口 (exposed_via)</option>
                  </select>
                  <select value={relTargetUuid} onChange={(e) => setRelTargetUuid(e.target.value)} className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white">
                    <option value="">选择目标关联资产...</option>
                    {items.filter((x) => x.asset_uuid !== selectedUuid).slice(0, 40).map((x) => (
                      <option key={x.asset_uuid} value={x.asset_uuid}>{x.display_name} ({x.asset_type})</option>
                    ))}
                  </select>
                </div>
                <button
                  type="button"
                  disabled={busy || !relTargetUuid}
                  onClick={handleAddRelation}
                  className="w-full py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-40"
                >
                  建立依赖关系
                </button>
              </div>

              <div className="pt-2 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-500">
                <span className="inline-flex items-center gap-1"><ShieldCheck className="w-3.5 h-3.5 text-rose-500" /> 关联未闭环风险: <b>{graph.risks.length}</b></span>
                <span>关联告警: <b>{graph.alerts.length}</b></span>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Edit Lifecycle & Ownership Modal */}
      {editAsset && (
        <div className="fixed inset-0 z-50 bg-slate-900/45 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={handleSaveEdit} className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-md overflow-hidden text-xs">
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">更新资产归属与生命周期</h3>
              <button type="button" onClick={() => setEditAsset(null)} className="text-slate-400 hover:text-slate-700 cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="p-5 space-y-3">
              <div className="font-mono text-[11px] text-indigo-700">{editAsset.display_name} ({editAsset.asset_uuid.slice(0, 16)}…)</div>
              <div className="grid grid-cols-2 gap-2.5">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">生命周期阶段</span>
                  <select value={editForm.lifecycle_status} onChange={(e) => setEditForm((p) => ({ ...p, lifecycle_status: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white">
                    <option value="discovered">发现 (discovered)</option>
                    <option value="registered">登记 (registered)</option>
                    <option value="active">运行 (active)</option>
                    <option value="changed">变更 (changed)</option>
                    <option value="decommissioned">下线 (decommissioned)</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">系统等级</span>
                  <select value={editForm.criticality} onChange={(e) => setEditForm((p) => ({ ...p, criticality: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white">
                    <option value="P0">P0 核心</option>
                    <option value="P1">P1 重要</option>
                    <option value="P2">P2 普通</option>
                    <option value="P3">P3 边缘</option>
                  </select>
                </label>
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">业务系统 / 部门</span>
                  <input value={editForm.business_system} onChange={(e) => setEditForm((p) => ({ ...p, business_system: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg" />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">安全责任人</span>
                  <input value={editForm.owner_name} onChange={(e) => setEditForm((p) => ({ ...p, owner_name: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg" />
                </label>
              </div>
              <div className="grid grid-cols-2 gap-2.5 items-center">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">部署环境</span>
                  <select value={editForm.env} onChange={(e) => setEditForm((p) => ({ ...p, env: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white">
                    <option value="prod">生产环境 (prod)</option>
                    <option value="staging">预发环境 (staging)</option>
                    <option value="dev">研发环境 (dev)</option>
                  </select>
                </label>
                <label className="inline-flex items-center gap-2 pt-4 cursor-pointer font-semibold text-slate-700">
                  <input type="checkbox" checked={editForm.internet_exposed} onChange={(e) => setEditForm((p) => ({ ...p, internet_exposed: e.target.checked }))} className="accent-rose-600" />
                  互联网公网暴露
                </label>
              </div>
            </div>
            <div className="px-5 py-3 border-t border-slate-100 bg-slate-50 flex justify-end gap-2">
              <button type="button" onClick={() => setEditAsset(null)} className="px-3 py-1.5 rounded-lg bg-white border border-slate-200 font-semibold cursor-pointer">取消</button>
              <button disabled={busy} type="submit" className="px-4 py-1.5 rounded-lg bg-indigo-600 text-white font-bold cursor-pointer">保存变更</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
