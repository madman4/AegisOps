import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Database,
  FileSearch,
  FolderTree,
  GitFork,
  Globe,
  Lock,
  RefreshCw,
  Search,
  ShieldCheck,
  Siren,
  Tag,
  Users,
} from 'lucide-react';
import {
  fetchClassificationRules,
  fetchDataAssets,
  fetchDataBaselines,
  fetchDataCatalog,
  fetchDataLineage,
  fetchDataSecurityOverview,
  fetchMaskingPolicies,
  triggerBaselineScan,
  triggerDataSecurityDiscover,
  type DataBaselineCheck,
  type DataClassificationRule,
  type DataClassificationTemplate,
  type DataLineageEdge,
  type DataMaskingPolicy,
  type DataSecurityAsset,
  type DataSecurityOverview,
} from '../api';

import { DataLineageGraph } from './DataLineageGraph';
import { DataClassificationPanel } from './DataClassificationPanel';
import { DataMaskingPanel } from './DataMaskingPanel';

export type DataSecuritySection =
  | 'assets'
  | 'lineage'
  | 'catalog'
  | 'classification'
  | 'masking'
  | 'baselines';

interface DataSecurityViewProps {
  activeSection: DataSecuritySection;
  onChangeSection: (section: DataSecuritySection) => void;
  hideInPageTabs?: boolean;
  onOpenAgenticSocAudit?: () => void;
  onLaunchSoar: (cveId: string, title: string, severity?: 'critical' | 'high') => Promise<void> | void;
}

const LEVEL_BADGE: Record<string, string> = {
  L4: 'bg-rose-100 text-rose-700 border-rose-200',
  L3: 'bg-orange-100 text-orange-700 border-orange-200',
  L2: 'bg-sky-100 text-sky-700 border-sky-200',
  L1: 'bg-slate-100 text-slate-600 border-slate-200',
};

const LEVEL_LABEL: Record<string, string> = {
  L4: 'L4 绝密/极高敏',
  L3: 'L3 核心/高敏',
  L2: 'L2 内部/受控',
  L1: 'L1 公开/常规',
};

const ASSET_TYPE_LABEL: Record<string, string> = {
  db_table: '数据库表',
  api_endpoint: 'API 接口',
  account_data: '账号与身份数据',
};

export const DataSecurityView: React.FC<DataSecurityViewProps> = ({
  activeSection,
  onChangeSection,
  hideInPageTabs = false,
  onOpenAgenticSocAudit,
}) => {
  const [overview, setOverview] = useState<DataSecurityOverview | null>(null);
  const [assets, setAssets] = useState<DataSecurityAsset[]>([]);
  const [lineage, setLineage] = useState<{ nodes: DataSecurityAsset[]; edges: DataLineageEdge[] }>({ nodes: [], edges: [] });
  const [catalog, setCatalog] = useState<Array<{ category: string; count: number; maxSensitivity: string; items: DataSecurityAsset[] }>>([]);
  const [rules, setRules] = useState<DataClassificationRule[]>([]);
  const [templates, setTemplates] = useState<DataClassificationTemplate[]>([]);
  const [masking, setMasking] = useState<DataMaskingPolicy[]>([]);
  const [baselines, setBaselines] = useState<DataBaselineCheck[]>([]);

  const [assetTypeFilter, setAssetTypeFilter] = useState<'all' | 'db_table' | 'api_endpoint' | 'account_data'>('all');
  const [sensitivityFilter, setSensitivityFilter] = useState('all');
  const [onlyIncremental, setOnlyIncremental] = useState(false);

  const incrementalAssets = useMemo(() => {
    const cutoff = Date.now() - 7 * 86400000;
    return assets.filter((a) => {
      const ts = new Date((a as any).last_scanned_at || (a as any).created_at || 0).getTime();
      return ts >= cutoff;
    });
  }, [assets]);

  const displayedAssets = useMemo(() => {
    return onlyIncremental ? incrementalAssets : assets;
  }, [assets, incrementalAssets, onlyIncremental]);

  const deltaStats = useMemo(() => {
    const incTotal = incrementalAssets.length;
    const incSensitive = incrementalAssets.filter((a) => a.sensitivity_level === 'L3' || a.sensitivity_level === 'L4').length;
    const baseTotal = Math.max(1, (overview?.totalAssets ?? assets.length) - incTotal);
    const pct = Math.min(100, Math.round((incTotal / baseTotal) * 100));
    return { incTotal, incSensitive, pct };
  }, [incrementalAssets, overview, assets.length]);
  const [query, setQuery] = useState('');
  const [baselineRiskFilter, setBaselineRiskFilter] = useState<'all' | 'high' | 'medium' | 'low'>('all');
  const [baselineStatusFilter, setBaselineStatusFilter] = useState<'all' | 'fail' | 'warn' | 'pass'>('all');
  const [catalogExpandedTypes, setCatalogExpandedTypes] = useState<Record<string, boolean>>({
    db_table: true,
    api_endpoint: true,
    account_data: true,
  });
  const [selectedCatalogNode, setSelectedCatalogNode] = useState<{
    type: 'all' | 'db_table' | 'api_endpoint' | 'account_data';
    category?: string;
  }>({ type: 'all' });
  const [selectedCatalogAssetId, setSelectedCatalogAssetId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, as, lin, cat, rl, mk, bs] = await Promise.all([
        fetchDataSecurityOverview(),
        fetchDataAssets({ asset_type: assetTypeFilter, sensitivity: sensitivityFilter, q: query }),
        fetchDataLineage(),
        fetchDataCatalog(query),
        fetchClassificationRules(),
        fetchMaskingPolicies(),
        fetchDataBaselines(),
      ]);
      setOverview(ov);
      setAssets(as.items || []);
      setLineage(lin);
      setCatalog(cat.groups || []);
      setRules(rl.items || []);
      setTemplates(rl.templates || []);
      setMasking(mk.items || []);
      setBaselines(bs.items || []);
    } catch (e: any) {
      setNotice(`加载数据安全中心失败：${e?.message}`);
    } finally {
      setLoading(false);
    }
  }, [assetTypeFilter, sensitivityFilter, query]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleDiscover = async () => {
    setBusy(true);
    try {
      await triggerDataSecurityDiscover();
      await loadAll();
      setNotice('已完成 PostgreSQL 表结构、API 接口与账号数据的自动化盘点与分类分级巡检');
    } catch (e: any) {
      setNotice(`盘点扫描失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const filteredBaselines = useMemo(
    () =>
      baselines.filter((b) => {
        if (baselineRiskFilter !== 'all' && (b.risk_level || 'medium') !== baselineRiskFilter) return false;
        if (baselineStatusFilter !== 'all' && b.status !== baselineStatusFilter) return false;
        return true;
      }),
    [baselines, baselineRiskFilter, baselineStatusFilter]
  );

  const catalogFlatItems = useMemo(() => catalog.flatMap((g) => g.items || []), [catalog]);

  const catalogTypeTree = useMemo(() => {
    const sensRank: Record<string, number> = { L1: 1, L2: 2, L3: 3, L4: 4 };
    const typeDefs: Array<{ type: 'db_table' | 'api_endpoint' | 'account_data'; label: string }> = [
      { type: 'db_table', label: '库表资产' },
      { type: 'api_endpoint', label: 'API 接口' },
      { type: 'account_data', label: '账号与身份数据' },
    ];
    return typeDefs.map((def) => {
      const items = catalogFlatItems.filter((item) => item.asset_type === def.type);
      const catMap = new Map<string, DataSecurityAsset[]>();
      for (const item of items) {
        const cat = item.category || '未分类数据';
        if (!catMap.has(cat)) catMap.set(cat, []);
        catMap.get(cat)!.push(item);
      }
      const categories = Array.from(catMap.entries()).map(([category, catItems]) => ({
        category,
        count: catItems.length,
        maxSensitivity: catItems.reduce(
          (m, x) => ((sensRank[x.sensitivity_level] || 1) > (sensRank[m] || 1) ? x.sensitivity_level : m),
          'L1'
        ),
        items: catItems,
      }));
      return {
        ...def,
        count: items.length,
        highSensCount: items.filter((i) => i.sensitivity_level === 'L3' || i.sensitivity_level === 'L4').length,
        totalRecords: items.reduce((s, i) => s + Number(i.record_count || 0), 0),
        totalFields: items.reduce((s, i) => s + (Array.isArray(i.columns_json) ? i.columns_json.length : 0), 0),
        categories,
      };
    });
  }, [catalogFlatItems]);

  const selectedCatalogItems = useMemo(() => {
    return catalogFlatItems.filter((item) => {
      if (selectedCatalogNode.type !== 'all' && item.asset_type !== selectedCatalogNode.type) return false;
      if (selectedCatalogNode.category && (item.category || '未分类数据') !== selectedCatalogNode.category) return false;
      return true;
    });
  }, [catalogFlatItems, selectedCatalogNode]);

  const selectedCatalogSummary = useMemo(() => {
    const levels = { L4: 0, L3: 0, L2: 0, L1: 0 };
    let records = 0;
    let fields = 0;
    let protectedCount = 0;
    for (const item of selectedCatalogItems) {
      if (levels[item.sensitivity_level] !== undefined) levels[item.sensitivity_level] += 1;
      records += Number(item.record_count || 0);
      fields += Array.isArray(item.columns_json) ? item.columns_json.length : 0;
      if (item.encryption_status === 'encrypted' || item.encryption_status === 'masked') protectedCount += 1;
    }
    return {
      count: selectedCatalogItems.length,
      records,
      fields,
      protectedCount,
      levels,
    };
  }, [selectedCatalogItems]);

  const selectedCatalogAsset = useMemo(() => {
    if (!selectedCatalogItems.length) return null;
    if (selectedCatalogAssetId) {
      const found = selectedCatalogItems.find((i) => i.id === selectedCatalogAssetId);
      if (found) return found;
    }
    return selectedCatalogItems[0];
  }, [selectedCatalogItems, selectedCatalogAssetId]);

  return (
    <div className="space-y-4">
      {notice && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-xs text-indigo-900 flex items-center justify-between">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)} className="text-indigo-500 font-bold cursor-pointer">✕</button>
        </div>
      )}

      {/* Top 6 Data Security Governance KPI Cards — All Clickable Drilldowns with Delta Trends */}
      <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">
        <button
          type="button"
          onClick={() => {
            setAssetTypeFilter('all');
            setSensitivityFilter('all');
            setOnlyIncremental(false);
            onChangeSection('assets');
          }}
          className="text-left rounded-xl border border-indigo-200/70 border-l-4 border-l-indigo-500 bg-gradient-to-br from-indigo-50/45 via-white to-white hover:border-indigo-400 px-3.5 py-2.5 shadow-2xs cursor-pointer transition-all"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>全量数据资产</span>
            <Database className="w-3.5 h-3.5 text-indigo-600" />
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-xl font-extrabold font-mono text-indigo-700">{overview?.totalAssets ?? 0}</span>
            <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 font-mono text-[10px] font-bold">
              +{deltaStats.incTotal} 近7天
            </span>
          </div>
          <div className="text-[10px] text-slate-500">
            库表 {overview?.byType.db_table ?? 0} · API {overview?.byType.api_endpoint ?? 0} · 账号 {overview?.byType.account_data ?? 0}
          </div>
        </button>

        <button
          type="button"
          onClick={() => {
            setAssetTypeFilter('all');
            setSensitivityFilter('L4');
            setOnlyIncremental(false);
            onChangeSection('assets');
          }}
          className="text-left rounded-xl border border-rose-200/70 border-l-4 border-l-rose-500 bg-gradient-to-br from-rose-50/45 via-white to-white hover:border-rose-400 px-3.5 py-2.5 shadow-2xs cursor-pointer transition-all"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>高敏数据 (L3/L4)</span>
            <Tag className="w-3.5 h-3.5 text-rose-600" />
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-xl font-extrabold font-mono text-rose-600">
              {(overview?.byLevel.L3 ?? 0) + (overview?.byLevel.L4 ?? 0)}
            </span>
            <span className="px-1.5 py-0.5 rounded bg-rose-100/80 text-rose-700 font-mono text-[10px] font-bold">
              +{deltaStats.incSensitive} 异动
            </span>
          </div>
          <div className="text-[10px] text-slate-500">
            L4 {overview?.byLevel.L4 ?? 0} · L3 {overview?.byLevel.L3 ?? 0} · 点击下钻 →
          </div>
        </button>

        <button
          type="button"
          onClick={() => {
            setAssetTypeFilter('all');
            setSensitivityFilter('all');
            setOnlyIncremental(true);
            onChangeSection('assets');
          }}
          className={`text-left rounded-xl border border-l-4 px-3.5 py-2.5 shadow-2xs cursor-pointer transition-all ${
            onlyIncremental && activeSection === 'assets'
              ? 'border-amber-500 border-l-amber-600 bg-amber-50/70'
              : 'border-amber-200/70 border-l-amber-500 bg-gradient-to-br from-amber-50/45 via-white to-white hover:border-amber-400'
          }`}
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>近7天增量异动</span>
            <Activity className="w-3.5 h-3.5 text-amber-600" />
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-xl font-extrabold font-mono text-amber-700">+{deltaStats.incTotal}</span>
            <span className="px-1.5 py-0.5 rounded bg-amber-100/80 text-amber-800 font-mono text-[10px] font-bold">
              +{deltaStats.pct}%
            </span>
          </div>
          <div className="text-[10px] text-amber-700 font-medium">点击仅看增量资产 →</div>
        </button>

        <button
          type="button"
          onClick={() => onChangeSection('lineage')}
          className="text-left rounded-xl border border-sky-200/70 border-l-4 border-l-sky-500 bg-gradient-to-br from-sky-50/45 via-white to-white hover:border-sky-400 px-3.5 py-2.5 shadow-2xs cursor-pointer transition-all"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>数据血缘链路</span>
            <GitFork className="w-3.5 h-3.5 text-sky-600" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-sky-700">{overview?.lineageEdges ?? 0}</div>
          <div className="text-[10px] text-slate-500">跨库 → API → 应用流向 →</div>
        </button>

        <button
          type="button"
          onClick={() => onChangeSection('masking')}
          className="text-left rounded-xl border border-purple-200/70 border-l-4 border-l-purple-500 bg-gradient-to-br from-purple-50/45 via-white to-white hover:border-purple-400 px-3.5 py-2.5 shadow-2xs cursor-pointer transition-all"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>加密脱敏覆盖</span>
            <Lock className="w-3.5 h-3.5 text-purple-600" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-purple-700">
            {overview?.maskingActive ?? 0}/{overview?.maskingTotal ?? 0}
          </div>
          <div className="text-[10px] text-slate-500">受保护资产 {overview?.protectedAssets ?? 0} 项 →</div>
        </button>

        <button
          type="button"
          onClick={() => onChangeSection('baselines')}
          className="text-left rounded-xl border border-emerald-200/70 border-l-4 border-l-emerald-500 bg-gradient-to-br from-emerald-50/45 via-white to-white hover:border-emerald-400 px-3.5 py-2.5 shadow-2xs cursor-pointer transition-all"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>安全基线得分</span>
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-emerald-600">{overview?.baselineScore ?? 100}%</div>
          <div className="text-[10px] text-slate-500">
            合规 {overview?.baselinePass ?? 0}/{overview?.baselineTotal ?? 0} · 点击下钻 →
          </div>
        </button>
      </div>

      {/* In-Page Navigation Tabs (hidden when sidebar provides the 6 sub-menus) */}
      {!hideInPageTabs && (
        <div className="bg-white rounded-xl border border-slate-200/80 px-3 py-2 shadow-2xs flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ['assets', '数据资产'],
                ['lineage', '数据血缘'],
                ['catalog', '数据目录'],
                ['classification', '分类分级'],
                ['masking', '静态加密与动态脱敏'],
                ['baselines', '数据安全基线'],
              ] as Array<[DataSecuritySection, string]>
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => onChangeSection(key)}
                className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                  activeSection === key
                    ? 'bg-indigo-600 text-white shadow-2xs'
                    : 'bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          {onOpenAgenticSocAudit && (
            <button
              type="button"
              onClick={onOpenAgenticSocAudit}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 font-semibold cursor-pointer"
            >
              <Activity className="w-3.5 h-3.5" />
              前往安全事件 · 统一风险审计 →
            </button>
          )}
        </div>
      )}

      {/* Action & Filter Strip */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          {(activeSection === 'assets' || activeSection === 'catalog') && (
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="检索表名 / API / 字段 / 分类 / 责任人..."
                className="pl-8 pr-3 py-1.5 border border-slate-200 rounded-lg w-64 focus:outline-none focus:border-indigo-500"
              />
            </div>
          )}
          {activeSection === 'assets' && (
            <>
              <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5">
                {(
                  [
                    ['all', '全部'],
                    ['db_table', '数据库表'],
                    ['api_endpoint', 'API接口'],
                    ['account_data', '账号数据'],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    type="button"
                    onClick={() => setAssetTypeFilter(k)}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-semibold cursor-pointer ${
                      assetTypeFilter === k ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <select
                value={sensitivityFilter}
                onChange={(e) => setSensitivityFilter(e.target.value)}
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
              >
                <option value="all">全部密级</option>
                <option value="L4">L4 极高敏</option>
                <option value="L3">L3 核心高敏</option>
                <option value="L2">L2 内部受控</option>
                <option value="L1">L1 常规公开</option>
              </select>
              <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-amber-200 bg-amber-50/70 text-amber-800 font-semibold cursor-pointer">
                <input
                  type="checkbox"
                  checked={onlyIncremental}
                  onChange={(e) => setOnlyIncremental(e.target.checked)}
                  className="accent-amber-600"
                />
                <span>仅看增量数据 ({deltaStats.incTotal})</span>
              </label>
            </>
          )}
        </div>

        <button
          type="button"
          disabled={busy}
          onClick={handleDiscover}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${busy || loading ? 'animate-spin' : ''}`} />
          重算资产盘点与分类分级
        </button>
      </div>

      {/* 1. 数据资产 (DB Tables / APIs / Accounts) */}
      {activeSection === 'assets' && (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                <tr>
                  <th className="py-2.5 px-4">数据资产名称</th>
                  <th className="py-2.5 px-3">资产类型</th>
                  <th className="py-2.5 px-3">所属系统</th>
                  <th className="py-2.5 px-3">数据分级 / 分类</th>
                  <th className="py-2.5 px-3">记录估算</th>
                  <th className="py-2.5 px-3">加密与脱敏策略</th>
                  <th className="py-2.5 px-4">敏感字段样本</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {displayedAssets.map((a) => {
                  const isInc = incrementalAssets.some((x) => x.id === a.id);
                  return (
                  <tr key={a.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 font-mono font-bold text-slate-900">
                      <span>{a.name}</span>
                      {isInc && (
                        <span className="ml-1.5 px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-200 text-[9px] font-sans font-bold">
                          增量
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3">
                      <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                        {ASSET_TYPE_LABEL[a.asset_type] || a.asset_type}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-600">{a.source_system}</td>
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-1.5">
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[a.sensitivity_level] || LEVEL_BADGE.L1}`}>
                          {a.sensitivity_level}
                        </span>
                        <span className="text-slate-700">{a.category}</span>
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-indigo-700 font-semibold">
                      {Number(a.record_count || 0).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 text-[11px] text-slate-600">{a.masking_policy || 'TLS 传输保护'}</td>
                    <td className="py-2.5 px-4 max-w-[260px]">
                      <div className="flex flex-wrap gap-1">
                        {(a.columns_json || []).slice(0, 5).map((col, idx) => (
                          <span key={idx} className="px-1.5 py-0.5 rounded bg-slate-50 border border-slate-200/80 font-mono text-[10px] text-slate-600">
                            {col.name}
                          </span>
                        ))}
                        {(a.columns_json || []).length > 5 && (
                          <span className="text-[10px] text-slate-400">+{a.columns_json.length - 5}</span>
                        )}
                      </div>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 2. 数据血缘 (Dataphin-style Interactive Hive ETL + Relational App-Call Lineage Graph) */}
      {activeSection === 'lineage' && (
        <DataLineageGraph nodes={lineage.nodes} edges={lineage.edges} />
      )}

      {/* 3. 数据目录 (Left Type/Domain Tree + Right Detail & Field Inspector) */}
      {activeSection === 'catalog' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 text-xs">
          {/* Left: Asset Type -> Category Tree */}
          <div className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <span className="font-bold text-slate-900 flex items-center gap-1.5">
                <FolderTree className="w-4 h-4 text-indigo-600" /> 数据目录类型树
              </span>
              <span className="font-mono text-[11px] text-slate-400">{catalogFlatItems.length} 项</span>
            </div>

            <div className="p-3 space-y-1.5 max-h-[680px] overflow-y-auto">
              {/* Root: All Catalog */}
              <button
                type="button"
                onClick={() => {
                  setSelectedCatalogNode({ type: 'all' });
                  setSelectedCatalogAssetId(null);
                }}
                className={`w-full flex items-center justify-between px-3 py-2 rounded-lg font-semibold cursor-pointer transition-colors ${
                  selectedCatalogNode.type === 'all'
                    ? 'bg-indigo-600 text-white shadow-2xs'
                    : 'bg-slate-50 text-slate-700 hover:bg-slate-100'
                }`}
              >
                <span>全部数据资产目录</span>
                <span className="font-mono text-[11px]">{catalogFlatItems.length}</span>
              </button>

              {/* 3 Asset Type Branches (库表 / API / 账号) */}
              {catalogTypeTree.map((branch) => {
                const expanded = catalogExpandedTypes[branch.type] ?? true;
                const branchSelected = selectedCatalogNode.type === branch.type && !selectedCatalogNode.category;
                const BranchIcon =
                  branch.type === 'db_table' ? Database : branch.type === 'api_endpoint' ? Globe : Users;
                return (
                  <div key={branch.type} className="space-y-1 pt-1">
                    <div
                      className={`flex items-center justify-between rounded-lg px-2 py-1.5 transition-colors ${
                        branchSelected
                          ? 'bg-indigo-50 text-indigo-800 border border-indigo-200 font-bold'
                          : 'hover:bg-slate-50 text-slate-800 font-semibold'
                      }`}
                    >
                      <div className="flex items-center gap-1.5 min-w-0 flex-1">
                        <button
                          type="button"
                          onClick={() =>
                            setCatalogExpandedTypes((prev) => ({ ...prev, [branch.type]: !expanded }))
                          }
                          className="p-0.5 text-slate-400 hover:text-slate-700 cursor-pointer"
                          title={expanded ? '折叠子类目' : '展开子类目'}
                        >
                          {expanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedCatalogNode({ type: branch.type });
                            setCatalogExpandedTypes((prev) => ({ ...prev, [branch.type]: true }));
                            setSelectedCatalogAssetId(null);
                          }}
                          className="flex items-center gap-1.5 min-w-0 flex-1 text-left cursor-pointer"
                        >
                          <BranchIcon className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
                          <span className="truncate">{branch.label}</span>
                        </button>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0 font-mono text-[10px]">
                        {branch.highSensCount > 0 && (
                          <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-600 font-bold">
                            高敏 {branch.highSensCount}
                          </span>
                        )}
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 font-bold">
                          {branch.count}
                        </span>
                      </div>
                    </div>

                    {expanded && branch.categories.length > 0 && (
                      <div className="ml-5 pl-2.5 border-l border-slate-200 space-y-0.5">
                        {branch.categories.map((cat) => {
                          const catSelected =
                            selectedCatalogNode.type === branch.type && selectedCatalogNode.category === cat.category;
                          return (
                            <button
                              key={`${branch.type}-${cat.category}`}
                              type="button"
                              onClick={() => {
                                setSelectedCatalogNode({ type: branch.type, category: cat.category });
                                setSelectedCatalogAssetId(null);
                              }}
                              className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md text-left cursor-pointer transition-colors ${
                                catSelected
                                  ? 'bg-indigo-600 text-white font-semibold'
                                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                              }`}
                            >
                              <span className="truncate">{cat.category}</span>
                              <div className="flex items-center gap-1 shrink-0">
                                <span
                                  className={`px-1 rounded text-[9px] font-bold ${
                                    catSelected ? 'bg-indigo-500 text-white' : LEVEL_BADGE[cat.maxSensitivity] || LEVEL_BADGE.L1
                                  }`}
                                >
                                  {cat.maxSensitivity}
                                </span>
                                <span className={`font-mono text-[10px] ${catSelected ? 'text-indigo-100' : 'text-slate-400'}`}>
                                  {cat.count}
                                </span>
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right: Node Statistics + Asset Details Table + Field Inspector */}
          <div className="xl:col-span-8 space-y-4">
            {/* Summary Strip */}
            <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-[11px] text-slate-400">当前目录节点</div>
                <div className="text-sm font-bold text-slate-900 mt-0.5">
                  {selectedCatalogNode.type === 'all'
                    ? '全部数据资产（库表 · API · 账号）'
                    : `${ASSET_TYPE_LABEL[selectedCatalogNode.type]}${selectedCatalogNode.category ? ` / ${selectedCatalogNode.category}` : ''}`}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-[11px]">
                <div className="px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200/70">
                  资产数 <b className="font-mono text-slate-900">{selectedCatalogSummary.count}</b>
                </div>
                <div className="px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200/70">
                  字段数 <b className="font-mono text-indigo-700">{selectedCatalogSummary.fields}</b>
                </div>
                <div className="px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200/70">
                  总记录量 <b className="font-mono text-slate-900">{selectedCatalogSummary.records.toLocaleString()}</b>
                </div>
                <div className="px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200/70">
                  加密/脱敏覆盖 <b className="font-mono text-emerald-700">{selectedCatalogSummary.protectedCount}/{selectedCatalogSummary.count}</b>
                </div>
                <div className="flex items-center gap-1 font-mono text-[10px]">
                  <span className="px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 font-bold">L4:{selectedCatalogSummary.levels.L4}</span>
                  <span className="px-1.5 py-0.5 rounded bg-orange-100 text-orange-700 font-bold">L3:{selectedCatalogSummary.levels.L3}</span>
                  <span className="px-1.5 py-0.5 rounded bg-sky-100 text-sky-700 font-bold">L2:{selectedCatalogSummary.levels.L2}</span>
                  <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 font-bold">L1:{selectedCatalogSummary.levels.L1}</span>
                </div>
              </div>
            </div>

            {/* Catalog Detail Table */}
            <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
              <div className="overflow-x-auto max-h-[340px] overflow-y-auto">
                <table className="w-full text-left">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-100 sticky top-0">
                    <tr>
                      <th className="py-2.5 px-4">资产名称 / 来源</th>
                      <th className="py-2.5 px-3">类型</th>
                      <th className="py-2.5 px-3">数据分类</th>
                      <th className="py-2.5 px-3">密级</th>
                      <th className="py-2.5 px-3">记录数 / 字段数</th>
                      <th className="py-2.5 px-3">加密与脱敏策略</th>
                      <th className="py-2.5 px-4">负责人</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {selectedCatalogItems.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="py-8 text-center text-slate-400">
                          当前节点下暂无匹配的数据目录资产
                        </td>
                      </tr>
                    ) : (
                      selectedCatalogItems.map((item) => {
                        const isSelected = selectedCatalogAsset?.id === item.id;
                        return (
                          <tr
                            key={item.id}
                            onClick={() => setSelectedCatalogAssetId(item.id)}
                            className={`cursor-pointer transition-colors ${
                              isSelected ? 'bg-indigo-50/70' : 'hover:bg-slate-50/80'
                            }`}
                          >
                            <td className="py-2.5 px-4">
                              <div className="font-mono font-bold text-slate-900">{item.name}</div>
                              <div className="text-[10px] text-slate-400">
                                {item.source_system} · {item.schema_name}
                              </div>
                            </td>
                            <td className="py-2.5 px-3">
                              <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-medium">
                                {ASSET_TYPE_LABEL[item.asset_type] || item.asset_type}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-slate-700">{item.category}</td>
                            <td className="py-2.5 px-3">
                              <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[item.sensitivity_level] || LEVEL_BADGE.L1}`}>
                                {item.sensitivity_level}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-slate-700">
                              {Number(item.record_count || 0).toLocaleString()} 行 · {item.columns_json?.length || 0} 字段
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                                  item.encryption_status === 'encrypted'
                                    ? 'bg-emerald-50 text-emerald-700'
                                    : item.encryption_status === 'masked'
                                    ? 'bg-purple-50 text-purple-700'
                                    : 'bg-sky-50 text-sky-700'
                                }`}
                              >
                                {item.masking_policy || item.encryption_status}
                              </span>
                            </td>
                            <td className="py-2.5 px-4 text-slate-600">{item.owner}</td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Selected Asset Field & Metadata Inspector */}
            {selectedCatalogAsset && (
              <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-bold text-indigo-700 text-sm">{selectedCatalogAsset.name}</span>
                    <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[selectedCatalogAsset.sensitivity_level] || LEVEL_BADGE.L1}`}>
                      {LEVEL_LABEL[selectedCatalogAsset.sensitivity_level] || selectedCatalogAsset.sensitivity_level}
                    </span>
                  </div>
                  <span className="text-[11px] text-slate-400 font-mono">
                    最近扫描：{new Date(selectedCatalogAsset.last_scanned_at).toLocaleString()}
                  </span>
                </div>
                <div className="text-[11px] text-slate-600 flex flex-wrap gap-x-4 gap-y-1">
                  <span>数据源：{selectedCatalogAsset.source_system}</span>
                  <span>Schema/域：{selectedCatalogAsset.schema_name}</span>
                  <span>保护策略：{selectedCatalogAsset.masking_policy || selectedCatalogAsset.encryption_status}</span>
                  <span>数据责任人：{selectedCatalogAsset.owner}</span>
                </div>
                <div className="pt-1">
                  <div className="text-[11px] font-semibold text-slate-500 mb-1.5">
                    包含字段 / 属性结构 ({selectedCatalogAsset.columns_json?.length || 0})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(selectedCatalogAsset.columns_json || []).map((col) => (
                      <span
                        key={col.name}
                        className="px-2 py-0.5 rounded-md bg-slate-50 border border-slate-200 font-mono text-[10px] text-slate-700"
                      >
                        {col.name} <span className="text-slate-400">: {col.type}</span>
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 4. 分类分级 (DataWorks 分类体系 + 识别规则 + 识别任务 + 人工核验与AI复核 + 测试沙箱) */}
      {activeSection === 'classification' && (
        <DataClassificationPanel
          overview={overview}
          rules={rules}
          templates={templates}
          assets={assets}
          onRefresh={loadAll}
          onNotice={(msg) => setNotice(msg)}
        />
      )}

      {/* 5. 静态加密与动态脱敏 (列加密 + 数据/卷加密 + 静态脱敏任务 + 动态脱敏与6+算法演练台) */}
      {activeSection === 'masking' && (
        <DataMaskingPanel
          masking={masking}
          assets={assets}
          onRefresh={loadAll}
          onNotice={(msg) => setNotice(msg)}
        />
      )}

      {/* 6. 数据安全基线 */}
      {activeSection === 'baselines' && (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-bold text-slate-900 flex items-center gap-1.5">
                <FileSearch className="w-4 h-4 text-emerald-600" /> 数据安全合规基线检查 ({filteredBaselines.length}/{baselines.length})
              </span>
              <span className="font-mono font-bold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded-full">
                合规率 {overview?.baselineScore ?? 100}%
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={baselineRiskFilter}
                onChange={(e) => setBaselineRiskFilter(e.target.value as any)}
                className="px-2.5 py-1 border border-slate-200 rounded-lg bg-slate-50"
              >
                <option value="all">全部风险等级</option>
                <option value="high">高危 High</option>
                <option value="medium">中危 Medium</option>
                <option value="low">低危 Low</option>
              </select>
              <select
                value={baselineStatusFilter}
                onChange={(e) => setBaselineStatusFilter(e.target.value as any)}
                className="px-2.5 py-1 border border-slate-200 rounded-lg bg-slate-50"
              >
                <option value="all">全部状态</option>
                <option value="fail">不合规 FAIL</option>
                <option value="warn">告警 WARN</option>
                <option value="pass">通过 PASS</option>
              </select>
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await triggerBaselineScan();
                    setBaselines(res.items || []);
                    setOverview(res.overview);
                    setNotice('已完成数据安全多域基线重扫描');
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1 px-3 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
                立即执行基线扫描
              </button>
            </div>
          </div>

          <div className="divide-y divide-slate-100">
            {filteredBaselines.map((b) => (
              <div key={b.id} className="p-4 flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1.5 flex-1 min-w-[280px]">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`px-2 py-0.5 rounded font-bold text-[10px] uppercase ${
                        b.status === 'pass'
                          ? 'bg-emerald-50 text-emerald-700'
                          : b.status === 'warn'
                          ? 'bg-amber-50 text-amber-700'
                          : 'bg-rose-50 text-rose-700'
                      }`}
                    >
                      {b.status === 'pass' ? '通过 PASS' : b.status === 'warn' ? '告警 WARN' : '不合规 FAIL'}
                    </span>
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                        b.risk_level === 'high'
                          ? 'bg-rose-100 text-rose-700'
                          : b.risk_level === 'medium'
                          ? 'bg-orange-100 text-orange-700'
                          : 'bg-sky-100 text-sky-700'
                      }`}
                    >
                      {b.risk_level === 'high' ? '高危' : b.risk_level === 'medium' ? '中危' : '低危'}
                    </span>
                    <span className="font-bold text-slate-900">{b.title}</span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">{b.standard}</span>
                  </div>
                  <div className="text-slate-600">{b.detail}</div>
                  {b.affected_asset && (
                    <div className="text-[11px] text-slate-500">
                      检查范围：<code className="font-mono text-indigo-700">{b.affected_asset}</code>
                    </div>
                  )}
                  {b.status !== 'pass' && (
                    <div className="text-[11px] text-amber-700 bg-amber-50/70 px-2.5 py-1 rounded border border-amber-200/70">
                      整改建议：{b.remediation}
                    </div>
                  )}
                </div>
                <div className="text-right space-y-1 shrink-0">
                  <div className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-semibold text-[10px]">
                    {b.check_domain || b.category}
                  </div>
                  <div className="font-mono text-[10px] text-slate-400">
                    {new Date(b.checked_at).toLocaleString()}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
