import React, { useMemo, useState } from 'react';
import {
  ArrowRight,
  Crosshair,
  Database,
  FileSpreadsheet,
  GitFork,
  Globe,
  Info,
  Layers,
  Maximize2,
  Minus,
  Plus,
  RotateCcw,
  Search,
  Server,
  ShieldCheck,
  Table2,
  Workflow,
} from 'lucide-react';
import type { DataLineageEdge, DataSecurityAsset } from '../api';

interface DataLineageGraphProps {
  nodes: DataSecurityAsset[];
  edges: DataLineageEdge[];
}

type LineageTab = 'table' | 'column' | 'app_call';

const LEVEL_BADGE: Record<string, string> = {
  L4: 'bg-rose-100 text-rose-700 border-rose-200',
  L3: 'bg-orange-100 text-orange-700 border-orange-200',
  L2: 'bg-sky-100 text-sky-700 border-sky-200',
  L1: 'bg-slate-100 text-slate-600 border-slate-200',
};

function getRoleMeta(node?: Partial<DataSecurityAsset>) {
  const role = node?.node_role || '';
  const engine = String(node?.engine || '').toLowerCase();
  if (role === 'dim_table') {
    return {
      label: '维度逻辑表',
      tileCls: 'bg-emerald-500 text-white',
      dotCls: 'bg-emerald-500',
      ringCls: 'border-emerald-500',
      icon: <Layers className="w-3.5 h-3.5" />,
    };
  }
  if (role === 'source_table') {
    return {
      label: '数据源表',
      tileCls: 'bg-sky-500 text-white',
      dotCls: 'bg-sky-500',
      ringCls: 'border-sky-500',
      icon: <FileSpreadsheet className="w-3.5 h-3.5" />,
    };
  }
  if (role === 'physical_table' || engine.includes('hive')) {
    return {
      label: '物理表 (Hive)',
      tileCls: 'bg-blue-600 text-white',
      dotCls: 'bg-blue-600',
      ringCls: 'border-blue-600',
      icon: <Table2 className="w-3.5 h-3.5" />,
    };
  }
  if (role === 'app_service' || node?.asset_type === 'api_endpoint') {
    return {
      label: '业务应用/API',
      tileCls: 'bg-indigo-600 text-white',
      dotCls: 'bg-indigo-600',
      ringCls: 'border-indigo-600',
      icon: <Globe className="w-3.5 h-3.5" />,
    };
  }
  if (node?.asset_type === 'account_data') {
    return {
      label: '身份账号库',
      tileCls: 'bg-violet-600 text-white',
      dotCls: 'bg-violet-600',
      ringCls: 'border-violet-600',
      icon: <Server className="w-3.5 h-3.5" />,
    };
  }
  return {
    label: '关系型库表',
    tileCls: 'bg-amber-500 text-white',
    dotCls: 'bg-amber-500',
    ringCls: 'border-amber-500',
    icon: <Database className="w-3.5 h-3.5" />,
  };
}

function fmtDate(val?: string) {
  if (!val) return '—';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return val;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export const DataLineageGraph: React.FC<DataLineageGraphProps> = ({ nodes, edges }) => {
  const [subTab, setSubTab] = useState<LineageTab>('table');
  const [search, setSearch] = useState('');
  const [zoom, setZoom] = useState(100);
  const [showUpstream, setShowUpstream] = useState(true);
  const [showDownstream, setShowDownstream] = useState(true);

  const defaultHiveFocus = useMemo(() => {
    const preferred = nodes.find((n) => n.id === 'hive_dwd_order_df');
    if (preferred) return preferred.id;
    const anyHive = nodes.find((n) => String(n.engine || '').toLowerCase() === 'hive');
    return anyHive?.id || nodes[0]?.id || '';
  }, [nodes]);

  const defaultAppFocus = useMemo(() => {
    const preferred = nodes.find((n) => n.id === 'tbl_incident_work_orders');
    if (preferred) return preferred.id;
    const anyApp = edges.find((e) => e.lineage_kind !== 'hive_etl')?.target_asset_id;
    return anyApp || nodes[0]?.id || '';
  }, [nodes, edges]);

  const [focusId, setFocusId] = useState<string>('');

  const activeFocusId = useMemo(() => {
    if (focusId && nodes.some((n) => n.id === focusId)) return focusId;
    return subTab === 'app_call' ? defaultAppFocus : defaultHiveFocus;
  }, [focusId, nodes, subTab, defaultAppFocus, defaultHiveFocus]);

  const filteredEdges = useMemo(() => {
    if (subTab === 'app_call') {
      return edges.filter((e) => (e.lineage_kind || 'app_call') === 'app_call');
    }
    return edges;
  }, [edges, subTab]);

  const nodeMap = useMemo(() => {
    const m = new Map<string, DataSecurityAsset>();
    for (const n of nodes) m.set(n.id, n);
    return m;
  }, [nodes]);

  const focusNode = nodeMap.get(activeFocusId) || nodes[0];

  const upstreamEdges = useMemo(
    () => filteredEdges.filter((e) => e.target_asset_id === activeFocusId),
    [filteredEdges, activeFocusId]
  );

  const downstreamEdges = useMemo(
    () => filteredEdges.filter((e) => e.source_asset_id === activeFocusId),
    [filteredEdges, activeFocusId]
  );

  const focusMeta = getRoleMeta(focusNode);
  const isHiveLineage =
    String(focusNode?.engine || '').toLowerCase() === 'hive' ||
    upstreamEdges.some((e) => e.lineage_kind === 'hive_etl') ||
    downstreamEdges.some((e) => e.lineage_kind === 'hive_etl');

  const searchableNodes = useMemo(() => {
    const base =
      subTab === 'app_call'
        ? nodes.filter((n) =>
            edges.some(
              (e) =>
                (e.lineage_kind || 'app_call') === 'app_call' &&
                (e.source_asset_id === n.id || e.target_asset_id === n.id)
            )
          )
        : nodes;
    const q = search.trim().toLowerCase();
    if (!q) return base;
    return base.filter((n) => `${n.name} ${n.source_system} ${n.engine || ''} ${n.category}`.toLowerCase().includes(q));
  }, [nodes, edges, subTab, search]);

  const columnRows = useMemo(() => {
    const upCols = upstreamEdges.flatMap((e) =>
      (e.column_lineage_json || []).map((c) => ({
        dir: 'upstream' as const,
        edge: e,
        ...c,
      }))
    );
    const downCols = downstreamEdges.flatMap((e) =>
      (e.column_lineage_json || []).map((c) => ({
        dir: 'downstream' as const,
        edge: e,
        ...c,
      }))
    );
    return { upCols, downCols };
  }, [upstreamEdges, downstreamEdges]);

  const totalColLineageCount = columnRows.upCols.length + columnRows.downCols.length;
  const scaleFactor = zoom / 100;

  if (!nodes.length || !focusNode) {
    return (
      <div className="bg-white rounded-xl border border-slate-200/80 p-10 text-center text-xs text-slate-400">
        暂无数据血缘记录，请点击上方「重算资产盘点与分类分级」生成 Hive 大数据血缘与应用调用关系。
      </div>
    );
  }

  return (
    <div className="space-y-3 text-xs">
      {/* Top Object Header Card (Dataphin-inspired) */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3.5 min-w-0">
          <div className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 shadow-xs ${focusMeta.tileCls}`}>
            {focusMeta.icon}
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 border border-amber-200 font-semibold text-[10px]">
                {focusNode.env || 'Prod'}
              </span>
              <span className="font-mono text-sm font-extrabold text-slate-900 truncate">{focusNode.name}</span>
              <span
                className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                  isHiveLineage
                    ? 'bg-blue-50 text-blue-700 border-blue-200'
                    : 'bg-indigo-50 text-indigo-700 border-indigo-200'
                }`}
              >
                {isHiveLineage ? 'Hive 大数据数仓血缘' : '关系型库表 · 应用调用血缘'}
              </span>
              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[focusNode.sensitivity_level] || LEVEL_BADGE.L2}`}>
                {focusNode.sensitivity_level}
              </span>
            </div>
            <div className="mt-1 text-[11px] text-slate-500 flex flex-wrap items-center gap-x-3 gap-y-0.5">
              <span>引擎：<b className="text-slate-700">{focusNode.engine || 'PostgreSQL'}</b></span>
              <span>所属域：<b className="text-slate-700">{focusNode.source_system}</b></span>
              <span>分类：<b className="text-slate-700">{focusNode.category}</b></span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={activeFocusId}
            onChange={(e) => {
              setFocusId(e.target.value);
              setShowUpstream(true);
              setShowDownstream(true);
            }}
            className="px-3 py-1.5 rounded-lg border border-slate-200 bg-slate-50 hover:bg-white text-xs font-mono text-slate-700 max-w-[260px]"
          >
            {searchableNodes.map((n) => (
              <option key={n.id} value={n.id}>
                [{n.engine || 'PG'}] {n.name}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Main Split: Left Canvas + Right Asset Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3">
        {/* Left: Interactive Lineage Workspace */}
        <div className="xl:col-span-9 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          {/* Sub-Tabs Bar + Search */}
          <div className="px-4 border-b border-slate-200/80 flex flex-wrap items-center justify-between gap-2 bg-white">
            <div className="flex items-center gap-5">
              {(
                [
                  ['table', '表级血缘', 'Hive 数仓及库表上下游直接依赖'],
                  ['column', '字段血缘', '敏感字段加工转换与密级传递链路'],
                  ['app_call', '应用调用血缘', '关系型数据库与应用/API 读写调用关系'],
                ] as Array<[LineageTab, string, string]>
              ).map(([key, label, tip]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => {
                    setSubTab(key);
                    if (key === 'app_call') {
                      const hasApp = edges.some(
                        (e) =>
                          (e.lineage_kind || 'app_call') === 'app_call' &&
                          (e.source_asset_id === activeFocusId || e.target_asset_id === activeFocusId)
                      );
                      if (!hasApp) setFocusId(defaultAppFocus);
                    } else if (key === 'table' || key === 'column') {
                      const isHiveNode = String(nodeMap.get(activeFocusId)?.engine || '').toLowerCase() === 'hive';
                      if (!isHiveNode && focusId === '') setFocusId(defaultHiveFocus);
                    }
                  }}
                  title={tip}
                  className={`py-3 text-xs font-bold inline-flex items-center gap-1 border-b-2 transition-colors cursor-pointer ${
                    subTab === key
                      ? 'border-blue-600 text-blue-700'
                      : 'border-transparent text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <span>{label}</span>
                  <Info className="w-3 h-3 text-slate-400" />
                </button>
              ))}
            </div>

            <div className="py-2 flex items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="请输入表名或应用名称"
                  className="pl-8 pr-3 py-1 rounded-md border border-slate-200 bg-slate-50 focus:bg-white focus:border-blue-500 outline-none text-xs w-52"
                />
              </div>
              {search.trim() && searchableNodes.length > 0 && searchableNodes[0].id !== activeFocusId && (
                <button
                  type="button"
                  onClick={() => setFocusId(searchableNodes[0].id)}
                  className="px-2 py-1 rounded bg-blue-600 text-white text-[11px] font-semibold cursor-pointer"
                >
                  定位首项
                </button>
              )}
            </div>
          </div>

          {/* Dot-Grid Canvas Body */}
          <div
            className="relative flex-1 min-h-[430px] overflow-auto p-5"
            style={{
              backgroundColor: '#f7faff',
              backgroundImage: 'radial-gradient(#cbd5e1 1px, transparent 1px)',
              backgroundSize: '18px 18px',
            }}
          >
            {/* Legend Strip */}
            <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-600 mb-6">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-4 h-4 rounded bg-blue-600 text-white inline-flex items-center justify-center"><Table2 className="w-2.5 h-2.5" /></span>
                Hive 物理表
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-4 h-4 rounded bg-emerald-500 text-white inline-flex items-center justify-center"><Layers className="w-2.5 h-2.5" /></span>
                维度逻辑表
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-4 h-4 rounded bg-sky-500 text-white inline-flex items-center justify-center"><FileSpreadsheet className="w-2.5 h-2.5" /></span>
                数据源表
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-4 h-4 rounded bg-amber-500 text-white inline-flex items-center justify-center"><Database className="w-2.5 h-2.5" /></span>
                关系型库表
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-4 h-4 rounded bg-indigo-600 text-white inline-flex items-center justify-center"><Globe className="w-2.5 h-2.5" /></span>
                业务应用 / API
              </span>
              <span className="ml-auto text-[10px] text-slate-400">
                提示：Hive 表展示 ETL 数据血缘，关系型数据库展示应用调用关系
              </span>
            </div>

            {subTab === 'column' ? (
              /* Column-Level Lineage Flow View */
              <div
                className="space-y-4 origin-top-left transition-transform"
                style={{ transform: `scale(${scaleFactor})` }}
              >
                {columnRows.upCols.length === 0 && columnRows.downCols.length === 0 ? (
                  <div className="bg-white/90 rounded-xl border border-dashed border-slate-300 p-8 text-center text-slate-500">
                    当前对象暂未记录字段级转换明细，可切换至 <button type="button" onClick={() => setFocusId(defaultHiveFocus)} className="text-blue-600 font-bold underline cursor-pointer">dw_hive_prod.dwd_order_detail_df</button> 查看完整 Hive 字段级脱敏血缘。
                  </div>
                ) : (
                  <div className="space-y-3">
                    {columnRows.upCols.length > 0 && (
                      <div className="bg-white rounded-xl border border-slate-200 shadow-2xs overflow-hidden">
                        <div className="px-4 py-2 bg-blue-50/70 border-b border-blue-100 flex items-center justify-between">
                          <span className="font-bold text-blue-800 flex items-center gap-1.5">
                            <GitFork className="w-3.5 h-3.5" /> 上游字段流入 → {focusNode.name}
                          </span>
                          <span className="font-mono text-[10px] text-blue-600">{columnRows.upCols.length} 条映射</span>
                        </div>
                        <div className="divide-y divide-slate-100">
                          {columnRows.upCols.map((row, idx) => (
                            <div key={`up-${idx}`} className="px-4 py-2.5 flex flex-wrap items-center gap-2 text-xs hover:bg-slate-50">
                              <button
                                type="button"
                                onClick={() => setFocusId(row.edge.source_asset_id)}
                                className="px-2 py-1 rounded bg-slate-100 hover:bg-blue-50 font-mono text-[11px] text-slate-700 cursor-pointer"
                              >
                                {row.edge.source.name}.<b className="text-blue-700">{row.source_col}</b>
                              </button>
                              <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                              <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 border border-indigo-200 font-mono text-[10px]">
                                {row.transform}
                              </span>
                              <ArrowRight className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                              <span className="px-2 py-1 rounded bg-blue-50 border border-blue-200 font-mono text-[11px] font-bold text-blue-800">
                                {row.target_col}
                              </span>
                              {row.level && (
                                <span className={`ml-auto px-1.5 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[row.level] || LEVEL_BADGE.L2}`}>
                                  {row.level}
                                </span>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {columnRows.downCols.length > 0 && (
                      <div className="bg-white rounded-xl border border-slate-200 shadow-2xs overflow-hidden">
                        <div className="px-4 py-2 bg-emerald-50/70 border-b border-emerald-100 flex items-center justify-between">
                          <span className="font-bold text-emerald-800 flex items-center gap-1.5">
                            <Workflow className="w-3.5 h-3.5" /> {focusNode.name} → 下游字段扩散
                          </span>
                          <span className="font-mono text-[10px] text-emerald-700">{columnRows.downCols.length} 条映射</span>
                        </div>
                        <div className="divide-y divide-slate-100">
                          {columnRows.downCols.map((row, idx) => (
                            <div key={`dn-${idx}`} className="px-4 py-2.5 flex flex-wrap items-center gap-2 text-xs hover:bg-slate-50">
                              <span className="px-2 py-1 rounded bg-blue-50 border border-blue-200 font-mono text-[11px] font-bold text-blue-800">
                                {row.source_col}
                              </span>
                              <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                              <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 font-mono text-[10px]">
                                {row.transform}
                              </span>
                              <ArrowRight className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                              <button
                                type="button"
                                onClick={() => setFocusId(row.edge.target_asset_id)}
                                className="px-2 py-1 rounded bg-slate-100 hover:bg-emerald-50 font-mono text-[11px] text-slate-700 cursor-pointer"
                              >
                                {row.edge.target.name}.<b className="text-emerald-700">{row.target_col}</b>
                              </button>
                              {row.level && (
                                <span className={`ml-auto px-1.5 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[row.level] || LEVEL_BADGE.L2}`}>
                                  {row.level}
                                </span>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            ) : (
              /* Table-Level / App-Call Interactive Graph View */
              <div
                className="flex items-center justify-center min-w-[760px] py-10 origin-top-left transition-transform"
                style={{ transform: `scale(${scaleFactor})` }}
              >
                <div className="flex items-center gap-0">
                  {/* Column 1: 1级上游 */}
                  <div className="flex flex-col gap-3 w-[235px]">
                    <div className="text-[11px] font-semibold text-slate-500 flex items-center justify-between px-1">
                      <span>1级上游 ({upstreamEdges.length})</span>
                      <button
                        type="button"
                        onClick={() => setShowUpstream((v) => !v)}
                        className="text-slate-400 hover:text-blue-600 cursor-pointer"
                      >
                        {showUpstream ? '收起' : '展开'}
                      </button>
                    </div>
                    {showUpstream && upstreamEdges.length > 0 ? (
                      upstreamEdges.map((e) => {
                        const srcMeta = getRoleMeta(e.source);
                        return (
                          <button
                            key={e.id}
                            type="button"
                            onClick={() => setFocusId(e.source_asset_id)}
                            className="relative text-left bg-white rounded-lg border border-slate-200 hover:border-blue-400 hover:shadow-md shadow-xs p-3 transition-all cursor-pointer group"
                          >
                            <span
                              className={`w-2.5 h-2.5 rounded-full border-2 bg-white absolute -left-1.5 top-1/2 -translate-y-1/2 ${srcMeta.ringCls}`}
                            />
                            <span
                              className={`w-2.5 h-2.5 rounded-full border-2 bg-white absolute -right-1.5 top-1/2 -translate-y-1/2 ${srcMeta.ringCls}`}
                            />
                            <span className="absolute -top-2 right-2 px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-[9px] text-slate-600 font-semibold">
                              {e.lineage_kind === 'hive_etl' ? '直接血缘' : '应用调用'}
                            </span>
                            <div className="flex items-center gap-2.5">
                              <div className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${srcMeta.tileCls}`}>
                                {srcMeta.icon}
                              </div>
                              <div className="min-w-0">
                                <div className="font-mono font-bold text-blue-700 group-hover:underline truncate text-[12px]">
                                  {e.source.name}
                                </div>
                                <div className="text-[10px] text-slate-400 truncate mt-0.5">
                                  {e.source.source_system || e.source.engine || 'PostgreSQL'} · {e.sensitivity_propagated}
                                </div>
                              </div>
                            </div>
                          </button>
                        );
                      })
                    ) : (
                      <div className="rounded-lg border border-dashed border-slate-200 bg-white/60 px-3 py-4 text-center text-[11px] text-slate-400">
                        {showUpstream ? '无直接上游节点' : '上游节点已折叠'}
                      </div>
                    )}
                  </div>

                  {/* Connector Left -> Center */}
                  <div className="relative w-24 h-24 flex items-center justify-center shrink-0">
                    <svg className="w-24 h-24 overflow-visible" viewBox="0 0 96 96">
                      <defs>
                        <marker id="lin-arrow" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
                          <path d="M0,0 L6,3 L0,6 Z" fill="#94a3b8" />
                        </marker>
                      </defs>
                      {upstreamEdges.length > 0 && showUpstream && (
                        <path
                          d="M 0 48 C 36 48, 56 48, 90 48"
                          fill="none"
                          stroke="#94a3b8"
                          strokeWidth="1.5"
                          markerEnd="url(#lin-arrow)"
                        />
                      )}
                    </svg>
                    {upstreamEdges.length > 0 && (
                      <button
                        type="button"
                        onClick={() => setShowUpstream((v) => !v)}
                        title={showUpstream ? '折叠上游' : '展开上游'}
                        className="absolute w-5 h-5 rounded-full bg-white border border-slate-300 shadow-2xs text-[10px] font-bold text-slate-600 flex items-center justify-center hover:border-blue-500 hover:text-blue-600 cursor-pointer"
                      >
                        {showUpstream ? upstreamEdges.length : '+'}
                      </button>
                    )}
                  </div>

                  {/* Column 2: Focused Center Node */}
                  <div className="relative w-[260px] shrink-0">
                    <span className="absolute -top-5 left-0 px-2 py-0.5 rounded-t-md bg-blue-600 text-white text-[10px] font-bold shadow-2xs">
                      {focusNode.asset_type === 'api_endpoint' ? '当前应用/API' : '当前表'}
                    </span>
                    <div className="relative bg-white rounded-lg border-2 border-blue-600 shadow-lg p-3.5">
                      <span className="w-2.5 h-2.5 rounded-full border-2 border-blue-600 bg-white absolute -left-1.5 top-1/2 -translate-y-1/2" />
                      <span className="w-2.5 h-2.5 rounded-full border-2 border-blue-600 bg-white absolute -right-1.5 top-1/2 -translate-y-1/2" />
                      <div className="flex items-center gap-2.5">
                        <div className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${focusMeta.tileCls}`}>
                          {focusMeta.icon}
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="font-mono font-extrabold text-blue-700 truncate text-[12px]" title={focusNode.name}>
                            {focusNode.name}
                          </div>
                          <div className="text-[10px] text-slate-500 truncate mt-0.5">
                            {focusNode.source_system} · {focusNode.engine || 'PostgreSQL'}
                          </div>
                        </div>
                      </div>
                      <div className="mt-2.5 pt-2 border-t border-slate-100 flex items-center justify-between text-[10px]">
                        <span className="text-slate-400">字段数 <b className="text-slate-700 font-mono">{focusNode.columns_json?.length || 0}</b></span>
                        <span className={`px-1.5 py-0.5 rounded border font-bold ${LEVEL_BADGE[focusNode.sensitivity_level] || LEVEL_BADGE.L2}`}>
                          密级 {focusNode.sensitivity_level}
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* Connector Center -> Right */}
                  <div className="relative w-24 h-24 flex items-center justify-center shrink-0">
                    <svg className="w-24 h-24 overflow-visible" viewBox="0 0 96 96">
                      {downstreamEdges.length > 0 && showDownstream &&
                        downstreamEdges.map((_, i) => {
                          const total = downstreamEdges.length;
                          const targetY = total === 1 ? 48 : 48 + (i - (total - 1) / 2) * 52;
                          return (
                            <path
                              key={i}
                              d={`M 0 48 C 42 48, 48 ${targetY}, 90 ${targetY}`}
                              fill="none"
                              stroke="#94a3b8"
                              strokeWidth="1.5"
                              markerEnd="url(#lin-arrow)"
                            />
                          );
                        })}
                    </svg>
                    {downstreamEdges.length > 0 && (
                      <button
                        type="button"
                        onClick={() => setShowDownstream((v) => !v)}
                        title={showDownstream ? '折叠下游' : '展开下游'}
                        className="absolute w-5 h-5 rounded-full bg-white border border-slate-300 shadow-2xs text-[10px] font-bold text-slate-600 flex items-center justify-center hover:border-blue-500 hover:text-blue-600 cursor-pointer"
                      >
                        {showDownstream ? downstreamEdges.length : '+'}
                      </button>
                    )}
                  </div>

                  {/* Column 3: 1级下游 */}
                  <div className="flex flex-col gap-3 w-[235px]">
                    <div className="text-[11px] font-semibold text-slate-500 flex items-center justify-between px-1">
                      <span>1级下游 ({downstreamEdges.length})</span>
                      <button
                        type="button"
                        onClick={() => setShowDownstream((v) => !v)}
                        className="text-slate-400 hover:text-blue-600 cursor-pointer"
                      >
                        {showDownstream ? '收起' : '展开'}
                      </button>
                    </div>
                    {showDownstream && downstreamEdges.length > 0 ? (
                      downstreamEdges.map((e) => {
                        const tgtMeta = getRoleMeta(e.target);
                        return (
                          <button
                            key={e.id}
                            type="button"
                            onClick={() => setFocusId(e.target_asset_id)}
                            className="relative text-left bg-white rounded-lg border border-slate-200 hover:border-emerald-400 hover:shadow-md shadow-xs p-3 transition-all cursor-pointer group"
                          >
                            <span
                              className={`w-2.5 h-2.5 rounded-full border-2 bg-white absolute -left-1.5 top-1/2 -translate-y-1/2 ${tgtMeta.ringCls}`}
                            />
                            <span
                              className={`w-2.5 h-2.5 rounded-full border-2 bg-white absolute -right-1.5 top-1/2 -translate-y-1/2 ${tgtMeta.ringCls}`}
                            />
                            <span className="absolute -top-2 right-2 px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-[9px] text-slate-600 font-semibold">
                              {e.lineage_kind === 'hive_etl' ? '直接血缘' : '应用调用'}
                            </span>
                            <div className="flex items-center gap-2.5">
                              <div className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${tgtMeta.tileCls}`}>
                                {tgtMeta.icon}
                              </div>
                              <div className="min-w-0">
                                <div className="font-mono font-bold text-blue-700 group-hover:underline truncate text-[12px]">
                                  {e.target.name}
                                </div>
                                <div className="text-[10px] text-slate-400 truncate mt-0.5">
                                  {e.target.source_system || e.target.engine || 'API'} · {e.sensitivity_propagated}
                                </div>
                              </div>
                            </div>
                          </button>
                        );
                      })
                    ) : (
                      <div className="rounded-lg border border-dashed border-slate-200 bg-white/60 px-3 py-4 text-center text-[11px] text-slate-400">
                        {showDownstream ? '无直接下游节点' : '下游节点已折叠'}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* Bottom-right Zoom & View Toolbar */}
            <div className="sticky bottom-1 float-right inline-flex items-center gap-1 bg-white border border-slate-200 rounded-lg shadow-md px-2 py-1 text-[11px] text-slate-600">
              <button type="button" onClick={() => setZoom(90)} title="适应画布" className="p-1 hover:bg-slate-100 rounded cursor-pointer">
                <Maximize2 className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => {
                  setFocusId(subTab === 'app_call' ? defaultAppFocus : defaultHiveFocus);
                  setShowUpstream(true);
                  setShowDownstream(true);
                }}
                title="定位核心表"
                className="p-1 hover:bg-slate-100 rounded cursor-pointer"
              >
                <Crosshair className="w-3.5 h-3.5" />
              </button>
              <button type="button" onClick={() => setZoom(100)} title="重置缩放" className="p-1 hover:bg-slate-100 rounded cursor-pointer">
                <RotateCcw className="w-3.5 h-3.5" />
              </button>
              <span className="h-3.5 w-px bg-slate-200 mx-0.5" />
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(65, z - 10))}
                className="p-1 hover:bg-slate-100 rounded cursor-pointer"
              >
                <Minus className="w-3.5 h-3.5" />
              </button>
              <span className="font-mono w-10 text-center font-semibold text-slate-700">{zoom}%</span>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(130, z + 10))}
                className="p-1 hover:bg-slate-100 rounded cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>

        {/* Right: Asset Information Inspector Panel (Dataphin-inspired) */}
        <div className="xl:col-span-3 bg-white rounded-xl border border-slate-200/80 shadow-2xs p-4 space-y-4">
          <div className="text-sm font-bold text-slate-900 border-b border-slate-100 pb-2">资产信息</div>

          <div className="space-y-2">
            <div className="inline-block px-2 py-0.5 rounded bg-blue-50 text-blue-700 font-bold text-[11px]">基础信息</div>
            <dl className="space-y-1.5 text-[11px]">
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">环境</dt>
                <dd className="text-slate-800 font-medium">{focusNode.env || 'Prod'}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">对象类型</dt>
                <dd className="text-slate-800 font-medium">{focusMeta.label}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">存储引擎</dt>
                <dd className="text-slate-800 font-mono font-semibold">{focusNode.engine || 'PostgreSQL'}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">所属域</dt>
                <dd className="text-slate-800 truncate">{focusNode.source_system}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">负责人</dt>
                <dd className="text-slate-800">{focusNode.owner || '数据治理组'}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">产出任务</dt>
                <dd className="text-blue-600 truncate text-right" title={upstreamEdges[0]?.pipeline_name || downstreamEdges[0]?.pipeline_name}>
                  {upstreamEdges[0]?.pipeline_name || downstreamEdges[0]?.pipeline_name || '源头直连'}
                </dd>
              </div>
            </dl>
          </div>

          <div className="space-y-2 pt-2 border-t border-slate-100">
            <div className="inline-block px-2 py-0.5 rounded bg-blue-50 text-blue-700 font-bold text-[11px]">变更与血缘信息</div>
            <dl className="space-y-1.5 text-[11px]">
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">血缘类型</dt>
                <dd className="text-slate-800 font-semibold">{isHiveLineage ? 'Hive ETL 血缘' : '应用调用关系'}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">1级上游</dt>
                <dd className="font-mono font-bold text-slate-800">{upstreamEdges.length}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">1级下游</dt>
                <dd className="font-mono font-bold text-slate-800">{downstreamEdges.length}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">字段映射</dt>
                <dd className="font-mono font-bold text-blue-700">{totalColLineageCount}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">最近扫描</dt>
                <dd className="font-mono text-slate-700">{fmtDate(focusNode.last_scanned_at)}</dd>
              </div>
            </dl>
          </div>

          <div className="space-y-2 pt-2 border-t border-slate-100">
            <div className="inline-block px-2 py-0.5 rounded bg-blue-50 text-blue-700 font-bold text-[11px]">使用与安全信息</div>
            <dl className="space-y-1.5 text-[11px]">
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400 shrink-0">估算记录数</dt>
                <dd className="font-mono font-bold text-indigo-700">{Number(focusNode.record_count || 0).toLocaleString()}</dd>
              </div>
              <div className="flex justify-between gap-2 items-center">
                <dt className="text-slate-400 shrink-0">数据分级</dt>
                <dd>
                  <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[focusNode.sensitivity_level] || LEVEL_BADGE.L2}`}>
                    {focusNode.sensitivity_level}
                  </span>
                </dd>
              </div>
              <div className="pt-1">
                <dt className="text-slate-400 mb-1 flex items-center gap-1">
                  <ShieldCheck className="w-3 h-3 text-emerald-600" /> 加密脱敏策略
                </dt>
                <dd className="px-2 py-1.5 rounded bg-slate-50 border border-slate-100 text-slate-700 leading-relaxed">
                  {focusNode.masking_policy || 'TLS 传输加密保护'}
                </dd>
              </div>
            </dl>
          </div>
        </div>
      </div>
    </div>
  );
};
