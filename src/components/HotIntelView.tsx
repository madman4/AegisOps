import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Bot,
  Check,
  Code2,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FileText,
  Flame,
  Globe,
  Layers,
  Newspaper,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Sparkles,
  Star,
  Zap,
} from 'lucide-react';
import {
  analyzeHotIntelWithAi,
  fetchDailyIntelBrief,
  fetchHotIntelRankings,
  fetchPocIndex,
  fetchSrcIntelFeed,
  refreshHotIntelMedia,
  trackHotIntelClick,
  type DailyIntelBrief,
  type HotIntelItem,
  type HotIntelResponse,
  type PocIndexResponse,
  type SrcIntelResponse,
} from '../api';
import { safeExternalUrl } from '../utils/safeUrl';
import { KevBadge, SeverityBadge } from './SeverityBadge';

interface HotIntelViewProps {
  onOpenCveDetail: (cveId: string) => void;
  onStartSoarIncident: (cveId: string) => Promise<void> | void;
}

type HotIntelSubTab = 'featured' | 'feed' | 'rankings' | 'daily' | 'poc' | 'src';

export const HotIntelView: React.FC<HotIntelViewProps> = ({
  onOpenCveDetail,
  onStartSoarIncident,
}) => {
  const [data, setData] = useState<HotIntelResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [subTab, setSubTab] = useState<HotIntelSubTab>('featured');

  // Rankings / Featured controls
  const [rankingsMode, setRankingsMode] = useState<'list' | 'clusters'>('list');
  const [actionFilter, setActionFilter] = useState<'all' | 'act_today' | 'poc' | 'kev'>('all');
  const [category, setCategory] = useState('');
  const [component, setComponent] = useState('');
  const [days, setDays] = useState(365);

  // All Feed controls
  const [sourceFilter, setSourceFilter] = useState('');
  const [feedQuery, setFeedQuery] = useState('');

  // Daily Brief state
  const [dailyBrief, setDailyBrief] = useState<DailyIntelBrief | null>(null);
  const [briefLoading, setBriefLoading] = useState(false);
  const [copiedBrief, setCopiedBrief] = useState(false);

  // PoC Index state
  const [pocData, setPocData] = useState<PocIndexResponse | null>(null);
  const [pocLoading, setPocLoading] = useState(false);
  const [pocQuery, setPocQuery] = useState('');
  const [pocSource, setPocSource] = useState('');
  const [pocVerifiedOnly, setPocVerifiedOnly] = useState(false);

  // SRC Intel state
  const [srcData, setSrcData] = useState<SrcIntelResponse | null>(null);
  const [srcLoading, setSrcLoading] = useState(false);
  const [srcSource, setSrcSource] = useState('');
  const [srcQuery, setSrcQuery] = useState('');

  const [busyCve, setBusyCve] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const reqSeqRef = useRef(0);
  const loadDataRef = useRef<() => Promise<void>>(async () => {});

  const loadData = async () => {
    const seq = ++reqSeqRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const res = await fetchHotIntelRankings({
        category: category || undefined,
        component: component || undefined,
        days,
        source: sourceFilter || undefined,
      });
      if (seq === reqSeqRef.current) setData(res);
    } catch (e: any) {
      if (seq === reqSeqRef.current) setLoadError(e?.message || '热点情报加载失败');
    } finally {
      if (seq === reqSeqRef.current) setLoading(false);
    }
  };
  loadDataRef.current = loadData;

  useEffect(() => {
    loadData();
  }, [category, component, days, sourceFilter]);

  useEffect(() => {
    let active = true;
    let es: EventSource | null = null;
    try {
      es = new EventSource('/api/hot-intel/stream');
      es.addEventListener('hot_intel_updated', () => {
        if (active) void loadDataRef.current();
      });
    } catch {
      // ignore if EventSource unavailable
    }
    return () => {
      active = false;
      if (es) es.close();
    };
  }, []);

  // Lazy-load Daily Brief
  useEffect(() => {
    if (subTab === 'daily' && !dailyBrief && !briefLoading) {
      setBriefLoading(true);
      fetchDailyIntelBrief(30)
        .then(setDailyBrief)
        .catch(() => {})
        .finally(() => setBriefLoading(false));
    }
  }, [subTab, dailyBrief, briefLoading]);

  // Lazy-load PoC Index
  useEffect(() => {
    if (subTab !== 'poc') return;
    let active = true;
    setPocLoading(true);
    const timer = setTimeout(() => {
      fetchPocIndex({
        q: pocQuery.trim() || undefined,
        source: pocSource || undefined,
        verified: pocVerifiedOnly || undefined,
        limit: 80,
      })
        .then((res) => {
          if (active) setPocData(res);
        })
        .catch(() => {})
        .finally(() => {
          if (active) setPocLoading(false);
        });
    }, 180);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [subTab, pocQuery, pocSource, pocVerifiedOnly]);

  // Lazy-load SRC Intel
  useEffect(() => {
    if (subTab !== 'src') return;
    let active = true;
    setSrcLoading(true);
    const timer = setTimeout(() => {
      fetchSrcIntelFeed({
        source: srcSource || undefined,
        q: srcQuery.trim() || undefined,
        limit: 80,
      })
        .then((res) => {
          if (active) setSrcData(res);
        })
        .catch(() => {})
        .finally(() => {
          if (active) setSrcLoading(false);
        });
    }, 150);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [subTab, srcSource, srcQuery]);

  const featuredItems = useMemo(() => {
    if (data?.featured && data.featured.length > 0) return data.featured;
    return (data?.rankings || [])
      .filter((r) => r.act_today || r.priority_tier === 'P0_IMMEDIATE' || r.emergency_score >= 65)
      .slice(0, 20);
  }, [data]);

  const filteredRankings = useMemo(() => {
    const list = data?.rankings || [];
    if (actionFilter === 'act_today') return list.filter((r) => r.act_today || r.priority_tier === 'P0_IMMEDIATE');
    if (actionFilter === 'poc') return list.filter((r) => r.has_working_poc || r.has_public_exploit === 1);
    if (actionFilter === 'kev') return list.filter((r) => r.is_kev === 1);
    return list;
  }, [data?.rankings, actionFilter]);

  const filteredArticles = useMemo(() => {
    const list = data?.articles || [];
    const q = feedQuery.trim().toLowerCase();
    if (!q) return list;
    return list.filter((a) =>
      `${a.title} ${a.summary} ${a.source_name} ${a.extracted_cves.join(' ')} ${a.matched_components.join(' ')}`
        .toLowerCase()
        .includes(q)
    );
  }, [data?.articles, feedQuery]);

  const allComponents = (data?.componentGroups || []).flatMap((g) => g.items);

  const handleCopyBrief = async () => {
    if (!dailyBrief?.markdown) return;
    try {
      await navigator.clipboard.writeText(dailyBrief.markdown);
      setCopiedBrief(true);
      setTimeout(() => setCopiedBrief(false), 2000);
    } catch {
      setToast('复制失败，请手动选中简报内容复制');
    }
  };

  const handleDownloadBrief = () => {
    if (!dailyBrief?.markdown) return;
    const blob = new Blob([dailyBrief.markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegisops-vuln-daily-${dailyBrief.date}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleRefreshMedia = async () => {
    setRefreshing(true);
    setToast(null);
    try {
      const res = await refreshHotIntelMedia();
      const okCount = res.sources.filter((s) => s.ok).length;
      setToast(
        `已完成全网安全媒体与 SRC 情报采集：${okCount}/${res.sources.length} 个源成功，共入库/更新 ${res.totalInserted} 篇情报并重新计算热度排行`
      );
      setDailyBrief(null);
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
                featured: prev.featured?.map((item) =>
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
    try {
      const res = await analyzeHotIntelWithAi(item.cve_id);
      const patch = (x: HotIntelItem) =>
        x.cve_id === item.cve_id
          ? {
              ...x,
              ai_verdict: res.ai_verdict,
              ai_exploit_difficulty: res.ai_exploit_difficulty,
              ai_summary: res.ai_summary,
              ai_analyzed_at: new Date().toISOString(),
            }
          : x;
      setData((prev) =>
        prev
          ? {
              ...prev,
              rankings: prev.rankings.map(patch),
              featured: prev.featured?.map(patch),
            }
          : prev
      );
      setToast(`已完成 ${item.cve_id} AI 应急研判（引擎：${res.mode}）`);
    } catch (e: any) {
      setToast(`AI 研判失败：${e?.message}`);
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

  const renderHotCard = (item: HotIntelItem, idx: number, showCuratedBadge = false) => (
    <div
      key={item.cve_id}
      className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs hover:border-indigo-300 transition-all space-y-3"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-mono text-xs font-extrabold text-slate-400">#{idx + 1}</span>
            {showCuratedBadge && (
              <span className="px-2 py-0.5 rounded bg-indigo-600 text-white text-[10px] font-bold">
                双维严选
              </span>
            )}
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
                ? 'P0 今日必处置'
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
            {item.has_working_poc && (
              <span className="px-2 py-0.5 rounded bg-orange-50 text-orange-700 border border-orange-200 text-[10px] font-bold">
                可用PoC
              </span>
            )}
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

          {item.action_reason && (
            <div className="text-[11px] text-slate-600 bg-slate-50 border border-slate-200/70 rounded-lg px-2.5 py-1 inline-flex items-center gap-1.5">
              <span className={`font-bold ${item.act_today ? 'text-rose-600' : 'text-indigo-700'}`}>
                {item.action_verdict || '行动建议'}：
              </span>
              <span>{item.action_reason}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-500 pt-0.5">
            <span>
              综合应急分：<b className="font-mono text-rose-600 text-xs">{item.emergency_score}</b>/100
            </span>
            <span>
              全网热度：<b className="font-mono text-orange-600">{item.hype_score}</b>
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
              点击 <b className="font-mono text-slate-800">{item.click_count}</b>
            </span>
            <span className="font-mono text-slate-400">{item.published_date}</span>
          </div>
        </div>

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

      {item.related_articles && item.related_articles.length > 0 && (
        <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
          <span className="font-semibold text-slate-400">关联聚簇报道：</span>
          {item.related_articles.map((ra, i) => {
            const href = safeExternalUrl(ra.url);
            return href ? (
              <a
                key={i}
                href={href}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-50 hover:bg-indigo-50 border border-slate-200 hover:border-indigo-200 text-slate-700 hover:text-indigo-700 max-w-xs truncate"
              >
                <span className="font-semibold text-slate-500 shrink-0">[{ra.source_name}]</span>
                <span className="truncate">{ra.title}</span>
                <ExternalLink className="w-3 h-3 shrink-0 text-slate-400" />
              </a>
            ) : null;
          })}
        </div>
      )}

      {item.ai_summary && (
        <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs flex flex-wrap items-start gap-2">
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
  );

  return (
    <div className="space-y-4">
      {/* Top KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>今日必处置 (P0)</span>
            <ShieldAlert className="w-4 h-4 text-rose-500" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-rose-600 font-mono">
            {data?.stats.actToday ?? data?.stats.p0Immediate ?? 0}
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>双维精选推荐</span>
            <Sparkles className="w-4 h-4 text-indigo-500" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-slate-900 font-mono">
            {featuredItems.length}
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>可用 PoC 命中</span>
            <Zap className="w-4 h-4 text-amber-500" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-orange-600 font-mono">
            {data?.stats.workingPoc ?? 0}
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>安全媒体与SRC文章</span>
            <Newspaper className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-slate-900 font-mono">
            {data?.stats.totalArticles ?? 0}
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>监控情报源</span>
            <Globe className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-slate-900 font-mono">
            {data?.stats.mediaSources ?? 11}
          </div>
        </div>
      </div>

      {loadError && (
        <div className="bg-rose-50 border border-rose-200 text-rose-700 rounded-xl px-4 py-2.5 text-xs flex items-center justify-between gap-2">
          <span>热点情报加载失败：{loadError}</span>
          <button
            type="button"
            onClick={() => void loadData()}
            className="px-2.5 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer"
          >
            重试
          </button>
        </div>
      )}

      {/* 6 Independent VulnHot-Style Tabs Toolbar */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {[
              { id: 'featured' as const, label: '精选', count: featuredItems.length, icon: <Sparkles className="w-3.5 h-3.5" /> },
              { id: 'feed' as const, label: '全部漏洞动态', count: data?.articles.length ?? 0, icon: <Newspaper className="w-3.5 h-3.5" /> },
              { id: 'rankings' as const, label: '热点榜', count: data?.rankings.length ?? 0, icon: <Flame className="w-3.5 h-3.5" /> },
              { id: 'daily' as const, label: '漏洞日报', icon: <FileText className="w-3.5 h-3.5" /> },
              { id: 'poc' as const, label: 'POC 索引', count: pocData?.stats.totalPocs, icon: <Code2 className="w-3.5 h-3.5" /> },
              { id: 'src' as const, label: 'SRC 情报', count: srcData?.stats.totalItems, icon: <ShieldCheck className="w-3.5 h-3.5" /> },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setSubTab(t.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                  subTab === t.id
                    ? 'bg-indigo-600 text-white shadow-2xs'
                    : 'bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-slate-900'
                }`}
              >
                {t.icon}
                <span>{t.label}</span>
                {typeof t.count === 'number' && (
                  <span
                    className={`px-1.5 py-0.2 rounded text-[10px] font-mono ${
                      subTab === t.id ? 'bg-white/20 text-white' : 'bg-white text-slate-500'
                    }`}
                  >
                    {t.count}
                  </span>
                )}
              </button>
            ))}
          </div>

          <button
            disabled={refreshing}
            onClick={handleRefreshMedia}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? '正在拉取全网RSS...' : '实时更新热点情报'}
          </button>
        </div>

        {/* Sub-filters for 热点榜 */}
        {subTab === 'rankings' && (
          <div className="space-y-2 pt-2 border-t border-slate-100">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-slate-400 font-semibold">行动导向：</span>
                {[
                  { id: 'all' as const, label: `全部高热 (${data?.rankings.length ?? 0})` },
                  { id: 'act_today' as const, label: `今日必处置 (${data?.stats.actToday ?? data?.stats.p0Immediate ?? 0})` },
                  { id: 'poc' as const, label: `已有公开 PoC (${data?.stats.workingPoc ?? 0})` },
                  { id: 'kev' as const, label: `CISA KEV 在野 (${(data?.rankings || []).filter((r) => r.is_kev === 1).length})` },
                ].map((pill) => (
                  <button
                    key={pill.id}
                    type="button"
                    onClick={() => setActionFilter(pill.id)}
                    className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer transition-colors ${
                      actionFilter === pill.id
                        ? pill.id === 'act_today'
                          ? 'bg-rose-600 text-white'
                          : 'bg-indigo-600 text-white'
                        : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                    }`}
                  >
                    {pill.label}
                  </button>
                ))}
              </div>

              <div className="inline-flex items-center rounded-lg bg-slate-100 p-0.5">
                <button
                  type="button"
                  onClick={() => setRankingsMode('list')}
                  className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                    rankingsMode === 'list' ? 'bg-white text-indigo-700 shadow-2xs' : 'text-slate-500'
                  }`}
                >
                  热点榜单
                </button>
                <button
                  type="button"
                  onClick={() => setRankingsMode('clusters')}
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                    rankingsMode === 'clusters' ? 'bg-white text-indigo-700 shadow-2xs' : 'text-slate-500'
                  }`}
                >
                  <Layers className="w-3 h-3" />
                  事件聚簇 ({data?.clusters?.length ?? 0})
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="text-slate-400 font-semibold">企业组件域：</span>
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
          </div>
        )}
      </div>

      {toast && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 text-xs font-medium flex items-center justify-between gap-2">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="text-indigo-500 hover:text-indigo-800 cursor-pointer">
            ×
          </button>
        </div>
      )}

      {/* TAB 1: 精选 (Curated Dual-Gate Picks) */}
      {subTab === 'featured' && (
        <div className="space-y-3">
          <div className="bg-indigo-50/70 border border-indigo-200/70 rounded-xl px-4 py-2.5 text-xs text-indigo-900 flex flex-wrap items-center justify-between gap-2">
            <span>
              <b>双维严选机制</b>：同时校验「可利用度（KEV/EPSS/PoC/CVSS向量）」与「全网权威热度」，过滤无利用价值的纯炒作噪音，仅呈现今日值得立即行动的高价值漏洞。
            </span>
            <button
              type="button"
              onClick={() => setSubTab('rankings')}
              className="text-indigo-700 font-bold hover:underline cursor-pointer shrink-0"
            >
              查看完整热点榜 →
            </button>
          </div>
          {loading ? (
            <div className="h-64 bg-white rounded-xl border border-slate-200 animate-pulse" />
          ) : !featuredItems.length ? (
            <div className="bg-white rounded-xl border border-slate-200 p-10 text-center text-xs text-slate-400">
              当前暂无双维精选漏洞，可切换至「热点榜」或点击「实时更新热点情报」。
            </div>
          ) : (
            featuredItems.map((item, idx) => renderHotCard(item, idx, true))
          )}
        </div>
      )}

      {/* TAB 2: 全部漏洞动态 (Deduped Global Vuln Feed) */}
      {subTab === 'feed' && (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2">
              <span className="font-bold text-slate-800">全部漏洞动态流（自动跨源判重）</span>
              {(data?.stats.dedupedSaved || 0) > 0 && (
                <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 text-[10px] font-semibold">
                  已去重过滤 {data?.stats.dedupedSaved} 篇重复转载
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={feedQuery}
                  onChange={(e) => setFeedQuery(e.target.value)}
                  placeholder="搜索标题 / CVE / 组件..."
                  className="pl-8 pr-2.5 py-1 border border-slate-200 rounded-md bg-slate-50 focus:bg-white text-slate-700 w-48"
                />
              </div>
              <select
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
                className="px-2.5 py-1 border border-slate-200 rounded-md bg-white text-slate-700"
              >
                <option value="">全部监控来源 ({data?.feeds.length ?? 11})</option>
                {(data?.feeds || []).map((f) => (
                  <option key={f.id} value={f.domain}>
                    {f.name} ({f.domain})
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="divide-y divide-slate-100">
            {!filteredArticles.length ? (
              <div className="p-10 text-center text-xs text-slate-400">
                暂无匹配的漏洞动态，请调整筛选或点击右上角「实时更新热点情报」。
              </div>
            ) : (
              filteredArticles.map((art) => {
                const safeHref = safeExternalUrl(art.url);
                return (
                  <div key={art.id} className="p-4 hover:bg-slate-50/70 space-y-1.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="px-2 py-0.5 rounded bg-slate-900 text-white text-[10px] font-bold">
                          {art.source_name}
                        </span>
                        {(art.duplicate_count || 0) > 0 && (
                          <span
                            title={`已自动去重合并：${(art.merged_sources || []).join('、')}`}
                            className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 text-[10px] font-semibold"
                          >
                            已去重合并 +{art.duplicate_count} 篇转载
                          </span>
                        )}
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

      {/* TAB 3: 热点榜 (Hot Rankings + Event Clusters Switch) */}
      {subTab === 'rankings' &&
        (rankingsMode === 'list' ? (
          <div className="space-y-3">
            {loading ? (
              <div className="h-64 bg-white rounded-xl border border-slate-200 animate-pulse" />
            ) : !filteredRankings.length ? (
              <div className="bg-white rounded-xl border border-slate-200 p-10 text-center text-xs text-slate-400">
                当前筛选条件下暂无命中企业通用组件的高热漏洞，可切换筛选条件或点击「实时更新热点情报」。
              </div>
            ) : (
              filteredRankings.map((item, idx) => renderHotCard(item, idx, false))
            )}
          </div>
        ) : (
          <div className="space-y-3">
            {!data?.clusters?.length ? (
              <div className="bg-white rounded-xl border border-slate-200 p-10 text-center text-xs text-slate-400">
                暂无多源聚簇事件，请点击右上角「实时更新热点情报」进行跨源聚簇分析。
              </div>
            ) : (
              data.clusters.map((cls) => (
                <div
                  key={cls.cluster_id}
                  className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5 text-xs"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-1 flex-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            cls.state === 'in_wild'
                              ? 'bg-rose-600 text-white'
                              : cls.state === 'poc_released'
                              ? 'bg-orange-500 text-white'
                              : cls.state === 'breaking'
                              ? 'bg-indigo-600 text-white'
                              : 'bg-slate-100 text-slate-600'
                          }`}
                        >
                          {cls.state === 'in_wild'
                            ? '在野利用'
                            : cls.state === 'poc_released'
                            ? 'PoC已公开'
                            : cls.state === 'breaking'
                            ? `${cls.source_count}源突发聚簇`
                            : '持续跟踪'}
                        </span>
                        {cls.cves.map((cve) => (
                          <button
                            key={cve}
                            onClick={() => handleOpenDetail(cve)}
                            className="px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200 font-mono text-[10px] font-bold hover:bg-rose-100 cursor-pointer"
                          >
                            {cve}
                          </button>
                        ))}
                        {cls.components.map((c) => (
                          <span key={c} className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                            {c}
                          </span>
                        ))}
                      </div>
                      <div className="text-sm font-bold text-slate-900 leading-snug">{cls.title}</div>
                      <div className="text-[11px] text-slate-500">
                        来源共识：<b className="text-slate-700">{cls.sources.join(' · ')}</b>（共 {cls.article_count} 篇去重报道）
                      </div>
                    </div>
                    {cls.primary_cve && (
                      <button
                        onClick={() => handleLaunchSoar(cls.primary_cve!)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer shrink-0"
                      >
                        <Siren className="w-3.5 h-3.5" />
                        转SOAR应急
                      </button>
                    )}
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-2 border-t border-slate-100">
                    {cls.articles.map((a) => {
                      const href = safeExternalUrl(a.url);
                      return (
                        <div key={a.id} className="px-2.5 py-1.5 rounded-lg bg-slate-50 border border-slate-200/60 flex items-center justify-between gap-2">
                          {href ? (
                            <a
                              href={href}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-slate-700 hover:text-indigo-700 truncate font-medium"
                            >
                              <span className="text-slate-400 mr-1">[{a.source_name}]</span>
                              {a.title}
                            </a>
                          ) : (
                            <span className="text-slate-700 truncate">{a.title}</span>
                          )}
                          <span className="text-[10px] text-slate-400 font-mono shrink-0">
                            {new Date(a.published_at).toLocaleDateString()}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))
            )}
          </div>
        ))}

      {/* TAB 4: 漏洞日报 (Deterministic Daily Brief) */}
      {subTab === 'daily' && (
        <div className="bg-white rounded-xl border border-slate-200/80 p-5 shadow-2xs space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-100">
            <div>
              <h3 className="text-sm font-bold text-slate-900">
                漏洞日报 {dailyBrief?.date ? `(${dailyBrief.date})` : ''}
              </h3>
              <p className="text-[11px] text-slate-500 mt-0.5">
                规则引擎确定性编排生成（零大模型延迟），包含今日必处置清单、新增可用 PoC 与多源事件聚簇
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setBriefLoading(true);
                  fetchDailyIntelBrief(30)
                    .then(setDailyBrief)
                    .finally(() => setBriefLoading(false));
                }}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${briefLoading ? 'animate-spin' : ''}`} />
                重新生成
              </button>
              <button
                type="button"
                onClick={handleDownloadBrief}
                disabled={!dailyBrief?.markdown}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" />
                导出 .md
              </button>
              <button
                type="button"
                onClick={handleCopyBrief}
                disabled={!dailyBrief?.markdown}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
              >
                {copiedBrief ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedBrief ? '已复制 Markdown' : '复制 Markdown 日报'}
              </button>
            </div>
          </div>

          {briefLoading ? (
            <div className="h-48 bg-slate-50 rounded-xl animate-pulse" />
          ) : dailyBrief ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="p-3 rounded-lg bg-rose-50 border border-rose-200/70">
                  <div className="text-[11px] text-rose-600 font-semibold">今日必处置</div>
                  <div className="text-xl font-extrabold font-mono text-rose-700 mt-0.5">{dailyBrief.summary.act_today_count}</div>
                </div>
                <div className="p-3 rounded-lg bg-orange-50 border border-orange-200/70">
                  <div className="text-[11px] text-orange-600 font-semibold">已有公开 PoC</div>
                  <div className="text-xl font-extrabold font-mono text-orange-700 mt-0.5">{dailyBrief.summary.working_poc_count}</div>
                </div>
                <div className="p-3 rounded-lg bg-indigo-50 border border-indigo-200/70">
                  <div className="text-[11px] text-indigo-600 font-semibold">多源聚簇事件</div>
                  <div className="text-xl font-extrabold font-mono text-indigo-700 mt-0.5">{dailyBrief.summary.cluster_count}</div>
                </div>
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-[11px] text-slate-500 font-semibold">纳入评估总数</div>
                  <div className="text-xl font-extrabold font-mono text-slate-800 mt-0.5">{dailyBrief.summary.total_ranked}</div>
                </div>
              </div>
              <pre className="p-4 rounded-xl bg-slate-900 text-slate-100 font-mono text-[11px] leading-relaxed overflow-x-auto whitespace-pre-wrap">
                {dailyBrief.markdown}
              </pre>
            </div>
          ) : (
            <div className="p-8 text-center text-slate-400">暂无日报数据</div>
          )}
        </div>
      )}

      {/* TAB 5: POC 索引 (Global Public PoC Index) */}
      {subTab === 'poc' && (
        <div className="space-y-3 text-xs">
          <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-bold text-slate-900 text-sm">全局公开 POC / Exploit 索引</span>
                {pocData && (
                  <span className="text-[11px] text-slate-500">
                    共 <b className="font-mono text-slate-800">{pocData.stats.totalPocs.toLocaleString()}</b> 条 PoC · 覆盖{' '}
                    <b className="font-mono text-indigo-700">{pocData.stats.totalCves.toLocaleString()}</b> 个 CVE · 已验证{' '}
                    <b className="font-mono text-emerald-700">{pocData.stats.verifiedCount.toLocaleString()}</b> 条
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={pocQuery}
                    onChange={(e) => setPocQuery(e.target.value)}
                    placeholder="检索 CVE / 厂商 / 组件 / PoC..."
                    className="pl-8 pr-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50 focus:bg-white text-slate-700 w-56"
                  />
                </div>
                <select
                  value={pocSource}
                  onChange={(e) => setPocSource(e.target.value)}
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white text-slate-700"
                >
                  <option value="">全部 PoC 来源</option>
                  {(pocData?.stats.sources || []).map((s) => (
                    <option key={s.source} value={s.source}>
                      {s.source} ({s.count})
                    </option>
                  ))}
                </select>
                <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-slate-50 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={pocVerifiedOnly}
                    onChange={(e) => setPocVerifiedOnly(e.target.checked)}
                  />
                  <span className="font-medium text-slate-700">仅看已验证</span>
                </label>
              </div>
            </div>
          </div>

          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            {pocLoading ? (
              <div className="h-56 animate-pulse bg-slate-50" />
            ) : !pocData?.items.length ? (
              <div className="p-10 text-center text-slate-400">暂无匹配的公开 PoC 记录</div>
            ) : (
              <div className="divide-y divide-slate-100">
                {pocData.items.map((p) => {
                  const href = safeExternalUrl(p.url || '');
                  return (
                    <div key={p.id} className="p-3.5 hover:bg-slate-50/70 flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <button
                            onClick={() => handleOpenDetail(p.cve_id)}
                            className="font-mono text-xs font-bold text-indigo-700 hover:underline cursor-pointer"
                          >
                            {p.cve_id}
                          </button>
                          {p.severity && <SeverityBadge severity={p.severity as any} compact />}
                          {p.is_kev === 1 && <KevBadge />}
                          <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                            {p.source}
                          </span>
                          {p.verified === 1 && (
                            <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 text-[10px] font-bold">
                              已验证
                            </span>
                          )}
                          {p.stars > 0 && (
                            <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-200 font-mono text-[10px] font-bold">
                              <Star className="w-3 h-3 fill-amber-400 text-amber-500" />
                              {p.stars}
                            </span>
                          )}
                          {p.matched_components.map((c) => (
                            <span key={c} className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                              {c}
                            </span>
                          ))}
                        </div>
                        <div className="text-slate-900 font-semibold leading-snug">
                          {p.poc_title || p.vuln_title || p.cve_id}
                        </div>
                        {p.vuln_title && p.poc_title && p.poc_title !== p.vuln_title && (
                          <div className="text-[11px] text-slate-500 truncate">{p.vuln_title}</div>
                        )}
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {href && (
                          <a
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 bg-white hover:border-indigo-300 text-slate-700 font-semibold"
                          >
                            PoC 链接 <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                        <button
                          type="button"
                          onClick={() => handleLaunchSoar(p.cve_id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer"
                        >
                          <Siren className="w-3 h-3" /> 应急
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 6: SRC 情报 (Domestic & Global SRC / Official Advisories) */}
      {subTab === 'src' && (
        <div className="space-y-3 text-xs">
          <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <span className="font-bold text-slate-900 text-sm">国内外 SRC 与官方安全响应情报</span>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  汇聚 CISA、MSRC、阿里云先知、Seebug Paper、安全内参、Google Cloud Security、FreeBuf 等官方与 SRC 动态
                </p>
              </div>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={srcQuery}
                  onChange={(e) => setSrcQuery(e.target.value)}
                  placeholder="搜索 SRC 通告 / CVE / 组件..."
                  className="pl-8 pr-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50 focus:bg-white text-slate-700 w-56"
                />
              </div>
            </div>

            {srcData?.stats.sources && srcData.stats.sources.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setSrcSource('')}
                  className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                    !srcSource ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  }`}
                >
                  全部 SRC ({srcData.stats.totalItems})
                </button>
                {srcData.stats.sources.map((s) => (
                  <button
                    key={s.name}
                    type="button"
                    onClick={() => setSrcSource(srcSource === s.name ? '' : s.name)}
                    className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                      srcSource === s.name
                        ? 'bg-indigo-600 text-white'
                        : 'bg-slate-50 border border-slate-200 text-slate-700 hover:border-indigo-300'
                    }`}
                  >
                    {s.name} <span className="font-mono opacity-75">({s.count})</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            {srcLoading ? (
              <div className="h-56 animate-pulse bg-slate-50" />
            ) : !srcData?.items.length ? (
              <div className="p-10 text-center text-slate-400">
                暂无 SRC 情报记录，请点击右上角「实时更新热点情报」拉取最新通告。
              </div>
            ) : (
              <div className="divide-y divide-slate-100">
                {srcData.items.map((art) => {
                  const safeHref = safeExternalUrl(art.url);
                  return (
                    <div key={art.id} className="p-4 hover:bg-slate-50/70 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="px-2 py-0.5 rounded bg-indigo-600 text-white text-[10px] font-bold">
                            {art.source_name}
                          </span>
                          {(art.duplicate_count || 0) > 0 && (
                            <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 text-[10px] font-semibold">
                              已去重合并 +{art.duplicate_count}
                            </span>
                          )}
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
                            <span key={c} className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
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
                })}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
