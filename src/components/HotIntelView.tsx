import React, { useEffect, useState } from 'react';
import {
  Bot,
  ExternalLink,
  Eye,
  Flame,
  Globe,
  Newspaper,
  RefreshCw,
  ShieldAlert,
  Siren,
  Sparkles,
  Zap,
} from 'lucide-react';
import {
  analyzeHotIntelWithAi,
  fetchHotIntelRankings,
  refreshHotIntelMedia,
  trackHotIntelClick,
  type HotIntelItem,
  type HotIntelResponse,
} from '../api';
import { safeExternalUrl } from '../utils/safeUrl';
import { KevBadge, SeverityBadge } from './SeverityBadge';

interface HotIntelViewProps {
  onOpenCveDetail: (cveId: string) => void;
  onStartSoarIncident: (cveId: string) => Promise<void> | void;
}

export const HotIntelView: React.FC<HotIntelViewProps> = ({
  onOpenCveDetail,
  onStartSoarIncident,
}) => {
  const [data, setData] = useState<HotIntelResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [subTab, setSubTab] = useState<'rankings' | 'articles'>('rankings');
  const [category, setCategory] = useState('');
  const [component, setComponent] = useState('');
  const [days, setDays] = useState(365);
  const [sourceFilter, setSourceFilter] = useState('');
  const [busyCve, setBusyCve] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    try {
      const res = await fetchHotIntelRankings({
        category: category || undefined,
        component: component || undefined,
        days,
        source: sourceFilter || undefined,
      });
      setData(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [category, component, days, sourceFilter]);

  useEffect(() => {
    let active = true;
    let es: EventSource | null = null;
    try {
      es = new EventSource('/api/hot-intel/stream');
      es.addEventListener('hot_intel_updated', () => {
        if (active) loadData();
      });
    } catch {
      // ignore if EventSource unavailable
    }
    return () => {
      active = false;
      if (es) es.close();
    };
  }, [category, component, days, sourceFilter]);

  const handleRefreshMedia = async () => {
    setRefreshing(true);
    setToast(null);
    try {
      const res = await refreshHotIntelMedia();
      const okCount = res.sources.filter((s) => s.ok).length;
      setToast(
        `已完成全网安全媒体情报采集：${okCount}/${res.sources.length} 个源成功，共入库/更新 ${res.totalInserted} 篇情报并重新计算热度排行`
      );
      await loadData();
    } catch (e: any) {
      setToast(`采集失败：${e?.message}`);
    } finally {
      setRefreshing(false);
    }
  };

  const handleOpenDetail = (cveId: string) => {
    trackHotIntelClick(cveId)
      .then((r) => {
        setData((prev) =>
          prev
            ? {
                ...prev,
                rankings: prev.rankings.map((item) =>
                  item.cve_id === cveId ? { ...item, click_count: r.click_count } : item
                ),
              }
            : prev
        );
      })
      .catch(() => {});
    onOpenCveDetail(cveId);
  };

  const handleAiAnalyze = async (item: HotIntelItem) => {
    setBusyCve(`ai:${item.cve_id}`);
    setToast(null);
    try {
      const res = await analyzeHotIntelWithAi(item.cve_id);
      setData((prev) =>
        prev
          ? {
              ...prev,
              rankings: prev.rankings.map((x) =>
                x.cve_id === item.cve_id
                  ? {
                      ...x,
                      ai_verdict: res.ai_verdict,
                      ai_exploit_difficulty: res.ai_exploit_difficulty,
                      ai_summary: res.ai_summary,
                      ai_analyzed_at: new Date().toISOString(),
                    }
                  : x
              ),
            }
          : prev
      );
      setToast(`已完成 ${item.cve_id} AI热度与利用难度研判（引擎：${res.mode}）`);
    } catch (e: any) {
      setToast(`AI研判失败：${e?.message}`);
    } finally {
      setBusyCve(null);
    }
  };

  const handleLaunchSoar = async (cveId: string) => {
    setBusyCve(`soar:${cveId}`);
    try {
      await onStartSoarIncident(cveId);
    } finally {
      setBusyCve(null);
    }
  };

  const allComponents = (data?.componentGroups || []).flatMap((g) => g.items);

  return (
    <div className="space-y-4">
      {/* Top 4 KPI Cards */}
      <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>P0建议立即启动SOAR应急</span>
            <Flame className="w-4 h-4 text-rose-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-rose-600 font-mono">
            {data?.stats.p0Immediate ?? 0}
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>通用组件命中</span>
            <Zap className="w-4 h-4 text-amber-500" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-slate-900 font-mono">
            {data?.stats.matchedHotVulns ?? 0}
            <span className="text-xs font-normal text-slate-400 ml-1">
              / {data?.stats.totalComponents ?? 90}+组件
            </span>
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>安全媒体情报</span>
            <Newspaper className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-slate-900 font-mono">
            {data?.stats.totalArticles ?? 0}
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>监控媒体源</span>
            <Globe className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-slate-900 font-mono">
            {data?.stats.mediaSources ?? 8}
          </div>
        </div>
      </div>

      {/* Filter & Live Fetch Toolbar */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <button
              onClick={() => setSubTab('rankings')}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                subTab === 'rankings' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:text-slate-900'
              }`}
            >
              高热应急漏洞排行 ({data?.rankings.length ?? 0})
            </button>
            <button
              onClick={() => setSubTab('articles')}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                subTab === 'articles' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:text-slate-900'
              }`}
            >
              全网安全媒体实时情报流 ({data?.articles.length ?? 0})
            </button>
          </div>

          <button
            disabled={refreshing}
            onClick={handleRefreshMedia}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? '正在拉取全网媒体RSS...' : '实时拉取全网媒体情报'}
          </button>
        </div>

        {/* Enterprise Component Category Filter Pills */}
        {subTab === 'rankings' && (
          <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-100">
            <span className="text-slate-400 font-semibold">企业通用组件域：</span>
            <button
              onClick={() => {
                setCategory('');
                setComponent('');
              }}
              className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                !category && !component ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              全部({data?.stats.totalComponents ?? 90}+)
            </button>
            {(data?.componentGroups || []).map((g) => (
              <button
                key={g.category}
                onClick={() => {
                  setCategory(category === g.category ? '' : g.category);
                  setComponent('');
                }}
                className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                  category === g.category
                    ? 'bg-indigo-600 text-white'
                    : 'bg-slate-50 border border-slate-200 text-slate-600 hover:border-indigo-300'
                }`}
              >
                {g.category}
              </button>
            ))}

            <select
              value={component}
              onChange={(e) => setComponent(e.target.value)}
              className="px-2.5 py-1 border border-slate-200 rounded-md bg-white text-slate-700 font-medium"
            >
              <option value="">按具体组件筛选...</option>
              {allComponents.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>

            <select
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
              className="px-2.5 py-1 border border-slate-200 rounded-md bg-white text-slate-700 font-medium"
            >
              <option value={90}>近90天</option>
              <option value={365}>近1年</option>
              <option value={730}>近2年</option>
            </select>
          </div>
        )}
      </div>

      {toast && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 text-xs font-medium flex items-center justify-between gap-2">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="text-indigo-500 hover:text-indigo-800 cursor-pointer">×</button>
        </div>
      )}

      {subTab === 'rankings' ? (
        <div className="space-y-3">
          {loading ? (
            <div className="h-64 bg-white rounded-xl border border-slate-200 animate-pulse" />
          ) : !data?.rankings.length ? (
            <div className="bg-white rounded-xl border border-slate-200 p-10 text-center text-xs text-slate-400">
              当前筛选条件下暂无命中企业通用组件的高热漏洞，可切换时间范围或点击「实时拉取全网媒体情报」。
            </div>
          ) : (
            data.rankings.map((item, idx) => (
              <div
                key={item.cve_id}
                className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs hover:border-indigo-300 transition-all space-y-3"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-xs font-extrabold text-slate-400">#{idx + 1}</span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          item.priority_tier === 'P0_IMMEDIATE'
                            ? 'bg-rose-600 text-white'
                            : item.priority_tier === 'P1_WATCH'
                            ? 'bg-amber-100 text-amber-800'
                            : 'bg-slate-100 text-slate-600'
                        }`}
                      >
                        {item.priority_tier === 'P0_IMMEDIATE'
                          ? 'P0 应急'
                          : item.priority_tier === 'P1_WATCH'
                          ? 'P1 重点跟踪'
                          : 'P2 常规关注'}
                      </span>
                      <button
                        onClick={() => handleOpenDetail(item.cve_id)}
                        className="font-mono text-sm font-bold text-indigo-700 hover:underline cursor-pointer"
                      >
                        {item.cve_id}
                      </button>
                      <SeverityBadge severity={item.severity as any} />
                      {item.is_kev === 1 && <KevBadge />}
                      {item.matched_components.map((c) => (
                        <span
                          key={c}
                          className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 border border-indigo-200/70 text-[10px] font-bold"
                        >
                          {c}
                        </span>
                      ))}
                    </div>

                    <div
                      onClick={() => handleOpenDetail(item.cve_id)}
                      className="text-sm font-bold text-slate-900 hover:text-indigo-700 cursor-pointer leading-snug"
                    >
                      {item.title}
                    </div>

                    {/* Multi-Signal Metrics Strip */}
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-500 pt-0.5">
                      <span>
                        综合应急分：<b className="font-mono text-rose-600 text-xs">{item.emergency_score}</b>/100
                      </span>
                      <span>
                        全网炒作热度：<b className="font-mono text-orange-600">{item.hype_score}</b>
                      </span>
                      <span>
                        利用容易度：<b className="font-mono text-indigo-700">{item.exploit_ease_score}</b>
                        <span className="ml-1 px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                          {item.exploit_difficulty.label}
                        </span>
                      </span>
                      <span>
                        CVSS <b className="font-mono text-slate-800">{item.cvss_v3_score?.toFixed(1) ?? '—'}</b>
                      </span>
                      <span>
                        EPSS <b className="font-mono text-slate-800">{(item.epss_score * 100).toFixed(1)}%</b>
                      </span>
                      <span>
                        媒体提及 <b className="font-mono text-slate-800">{item.media_mentions}</b>篇
                      </span>
                      <span className="inline-flex items-center gap-0.5">
                        <Eye className="w-3 h-3 text-slate-400" />
                        热度点击 <b className="font-mono text-slate-800">{item.click_count}</b>
                      </span>
                      <span className="font-mono text-slate-400">{item.published_date}</span>
                    </div>
                  </div>

                  {/* Action Buttons */}
                  <div className="flex items-center gap-1.5 shrink-0 text-xs">
                    <button
                      disabled={busyCve === `ai:${item.cve_id}`}
                      onClick={() => handleAiAnalyze(item)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer disabled:opacity-50"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      {busyCve === `ai:${item.cve_id}` ? 'AI研判中...' : item.ai_summary ? '重新AI研判' : 'AI研判'}
                    </button>
                    <button
                      disabled={busyCve === `soar:${item.cve_id}`}
                      onClick={() => handleLaunchSoar(item.cve_id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                    >
                      <Siren className="w-3.5 h-3.5" />
                      {busyCve === `soar:${item.cve_id}` ? '立案中...' : '启动SOAR应急'}
                    </button>
                  </div>
                </div>

                {/* AI Triage Verdict Box */}
                {item.ai_summary && (
                  <div className="p-3 rounded-xl bg-gradient-to-r from-indigo-50/80 to-slate-50 border border-indigo-200/70 text-xs flex flex-wrap items-start gap-2">
                    <Bot className="w-4 h-4 text-indigo-600 shrink-0 mt-0.5" />
                    <div className="flex-1 min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-bold text-indigo-900">AI应急研判：{item.ai_verdict}</span>
                        {item.ai_exploit_difficulty && (
                          <span className="px-1.5 py-0.5 rounded bg-white border border-indigo-200 text-indigo-700 text-[10px] font-semibold">
                            利用难度：{item.ai_exploit_difficulty}
                          </span>
                        )}
                      </div>
                      <div className="text-slate-700 leading-relaxed">{item.ai_summary}</div>
                    </div>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      ) : (
        /* Live Security Media Articles Feed */
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-bold text-slate-800">权威安全媒体与社区实时情报流</span>
            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="px-2.5 py-1 border border-slate-200 rounded-md bg-white text-slate-700"
            >
              <option value="">全部监控来源 ({data?.feeds.length ?? 8})</option>
              {(data?.feeds || []).map((f) => (
                <option key={f.id} value={f.domain}>
                  {f.name} ({f.domain})
                </option>
              ))}
            </select>
          </div>
          <div className="divide-y divide-slate-100">
            {!data?.articles.length ? (
              <div className="p-10 text-center text-xs text-slate-400">
                暂未采集到媒体文章，请点击右上角「实时拉取全网媒体情报」立即抓取最新资讯。
              </div>
            ) : (
              data.articles.map((art) => {
                const safeHref = safeExternalUrl(art.url);
                return (
                  <div key={art.id} className="p-4 hover:bg-slate-50/70 space-y-1.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="px-2 py-0.5 rounded bg-slate-900 text-white text-[10px] font-bold">
                          {art.source_name}
                        </span>
                        {art.extracted_cves.map((cve) => (
                          <button
                            key={cve}
                            onClick={() => handleOpenDetail(cve)}
                            className="px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200 font-mono text-[10px] font-bold hover:bg-rose-100 cursor-pointer"
                          >
                            {cve}
                          </button>
                        ))}
                        {art.matched_components.map((c) => (
                          <span
                            key={c}
                            className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold"
                          >
                            {c}
                          </span>
                        ))}
                      </div>
                      <span className="font-mono text-[11px] text-slate-400">
                        {new Date(art.published_at).toLocaleString()}
                      </span>
                    </div>
                    <div className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                      {safeHref ? (
                        <a
                          href={safeHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="hover:text-indigo-700 inline-flex items-center gap-1"
                        >
                          {art.title} <ExternalLink className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        </a>
                      ) : (
                        <span>{art.title}</span>
                      )}
                    </div>
                    {art.summary && <p className="text-slate-500 line-clamp-2 leading-relaxed">{art.summary}</p>}
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
};
