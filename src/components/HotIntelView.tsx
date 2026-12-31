import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Bot,
  Check,
  ChevronLeft,
  ChevronRight,
  Code2,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FileText,
  Flame,
  Layers,
  Newspaper,
  RefreshCw,
  Search,
  ShieldCheck,
  Siren,
  Sparkles,
  Star,
} from 'lucide-react';
import {
  analyzeHotIntelWithAi,
  fetchDailyIntelBrief,
  fetchHotIntelRankings,
  fetchPocIndex,
  fetchSrcIntelFeed,
  fetchVulnDynamicsFeed,
  refreshHotIntelMedia,
  trackHotIntelClick,
  type DailyIntelBrief,
  type HotIntelItem,
  type HotIntelResponse,
  type PocIndexResponse,
  type SrcIntelResponse,
  type VulnDynamicsFeedResponse,
} from '../api';
import { safeExternalUrl } from '../utils/safeUrl';
import { KevBadge, SeverityBadge } from './SeverityBadge';

export type HotIntelSection = 'featured' | 'feed' | 'rankings' | 'daily' | 'poc' | 'src';

interface HotIntelViewProps {
  activeSection?: HotIntelSection;
  onChangeSection?: (section: HotIntelSection) => void;
  onOpenCveDetail: (cveId: string) => void;
  onStartSoarIncident: (cveId: string) => Promise<void> | void;
}

const SECTION_META: Record<HotIntelSection, { title: string; subtitle: string }> = {
  featured: {
    title: '情报精选',
    subtitle: '双维独立评分严选（可利用度 × 权威热度），过滤纯炒作噪音，聚焦今日必须行动的高危漏洞',
  },
  feed: {
    title: '全部漏洞动态',
    subtitle: '全网安全媒体与官方渠道实时资讯流，自动跨源判重并提取 CVE 与受影响组件',
  },
  rankings: {
    title: '热点榜',
    subtitle: '按“今日要不要动手”与“是否已有可用 PoC”排序，支持事件聚簇视图与 99+ 企业组件域筛选',
  },
  daily: {
    title: '漏洞日报',
    subtitle: '规则引擎确定性编排（零大模型延迟），结构化呈现今日必处置、新增 PoC 与多源事件聚簇',
  },
  poc: {
    title: 'POC 索引',
    subtitle: '全局公开 PoC / Exploit / Nuclei 模板实时索引，支持按智能推荐、GitHub Stars、最新披露与 CVSS 检索',
  },
  src: {
    title: 'SRC 情报',
    subtitle: '汇聚国内外主流 SRC 应急响应中心入口与官方安全通告动态，过滤非安全博客噪音',
  },
};

export const HotIntelView: React.FC<HotIntelViewProps> = ({
  activeSection,
  onChangeSection,
  onOpenCveDetail,
  onStartSoarIncident,
}) => {
  const [data, setData] = useState<HotIntelResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [internalTab, setInternalTab] = useState<HotIntelSection>(activeSection || 'featured');
  const subTab: HotIntelSection = activeSection || internalTab;
  const setSubTab = (next: HotIntelSection) => {
    setInternalTab(next);
    onChangeSection?.(next);
  };

  useEffect(() => {
    if (activeSection) setInternalTab(activeSection);
  }, [activeSection]);

  // Rankings controls
  const [rankingsMode, setRankingsMode] = useState<'list' | 'clusters'>('list');
  const [actionFilter, setActionFilter] = useState<'all' | 'act_today' | 'poc' | 'kev'>('all');
  const [category, setCategory] = useState('');
  const [component, setComponent] = useState('');
  const [days, setDays] = useState(365);

  // Standalone Fast Feed controls
  const [feedData, setFeedData] = useState<VulnDynamicsFeedResponse | null>(null);
  const [feedLoading, setFeedLoading] = useState(false);
  const [sourceFilter, setSourceFilter] = useState('');
  const [feedQuery, setFeedQuery] = useState('');
  const [feedHasCve, setFeedHasCve] = useState(false);
  const [feedPage, setFeedPage] = useState(1);

  // Daily Brief state
  const [dailyBrief, setDailyBrief] = useState<DailyIntelBrief | null>(null);
  const [briefLoading, setBriefLoading] = useState(false);
  const [showRawMd, setShowRawMd] = useState(false);
  const [copiedBrief, setCopiedBrief] = useState(false);

  // PoC Index state (with sort & pagination)
  const [pocData, setPocData] = useState<PocIndexResponse | null>(null);
  const [pocLoading, setPocLoading] = useState(false);
  const [pocQuery, setPocQuery] = useState('');
  const [pocSource, setPocSource] = useState('');
  const [pocSort, setPocSort] = useState<'recommended' | 'stars' | 'latest' | 'cvss'>('recommended');
  const [pocVerifiedOnly, setPocVerifiedOnly] = useState(false);
  const [pocPage, setPocPage] = useState(1);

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
  }, [category, component, days]);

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

  // Fast standalone Feed loader
  useEffect(() => {
    if (subTab !== 'feed') return;
    let active = true;
    setFeedLoading(true);
    const timer = setTimeout(() => {
      fetchVulnDynamicsFeed({
        source: sourceFilter || undefined,
        q: feedQuery.trim() || undefined,
        has_cve: feedHasCve || undefined,
        page: feedPage,
        pageSize: 25,
      })
        .then((res) => {
          if (active) setFeedData(res);
        })
        .catch(() => {})
        .finally(() => {
          if (active) setFeedLoading(false);
        });
    }, 120);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [subTab, sourceFilter, feedQuery, feedHasCve, feedPage]);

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
        sort: pocSort,
        page: pocPage,
        pageSize: 30,
      })
        .then((res) => {
          if (active) setPocData(res);
        })
        .catch(() => {})
        .finally(() => {
          if (active) setPocLoading(false);
        });
    }, 160);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [subTab, pocQuery, pocSource, pocVerifiedOnly, pocSort, pocPage]);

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
    }, 140);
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
        `已完成全网安全媒体与 SRC 情报采集：${okCount}/${res.sources.length} 个源成功，共入库/更新 ${res.totalInserted} 篇情报`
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

  const renderScoreBar = (label: string, score: number, colorCls: string) => (
    <div className="flex items-center gap-1.5 min-w-[115px]">
      <span className="text-[10px] text-slate-400 shrink-0">{label}</span>
      <div className="flex-1 h-1.5 rounded-full bg-slate-100 overflow-hidden">
        <div className={`h-full rounded-full ${colorCls}`} style={{ width: `${Math.min(100, Math.max(4, score))}%` }} />
      </div>
      <span className="font-mono text-[10px] font-bold text-slate-700 w-6 text-right">{score}</span>
    </div>
  );

  const renderRankBadge = (idx: number) => {
    if (idx === 0) return <span className="w-6 h-6 rounded-md bg-rose-600 text-white font-mono text-xs font-extrabold flex items-center justify-center shrink-0">1</span>;
    if (idx === 1) return <span className="w-6 h-6 rounded-md bg-orange-500 text-white font-mono text-xs font-extrabold flex items-center justify-center shrink-0">2</span>;
    if (idx === 2) return <span className="w-6 h-6 rounded-md bg-amber-500 text-white font-mono text-xs font-extrabold flex items-center justify-center shrink-0">3</span>;
    return <span className="w-6 h-6 rounded-md bg-slate-100 text-slate-500 font-mono text-[11px] font-bold flex items-center justify-center shrink-0">{idx + 1}</span>;
  };

  const renderHotCard = (item: HotIntelItem, idx: number, curated = false) => (
    <div
      key={item.cve_id}
      className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs hover:border-indigo-300 hover:shadow-xs transition-all space-y-2.5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3 min-w-0 flex-1">
          {renderRankBadge(idx)}
          <div className="min-w-0 flex-1 space-y-1.5">
            <div className="flex flex-wrap items-center gap-1.5">
              {curated && (
                <span className="px-2 py-0.5 rounded bg-indigo-600 text-white text-[10px] font-bold">
                  双维精选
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
              <SeverityBadge severity={item.severity as any} compact />
              {item.is_kev === 1 && <KevBadge />}
              {item.has_working_poc && (
                <span className="px-2 py-0.5 rounded bg-orange-50 text-orange-700 border border-orange-200 text-[10px] font-bold">
                  可用PoC{item.poc_count > 0 ? ` · ${item.poc_count}` : ''}
                </span>
              )}
              {item.github_stars > 0 && (
                <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-200 font-mono text-[10px] font-bold">
                  <Star className="w-3 h-3 fill-amber-400 text-amber-500" />
                  {item.github_stars}
                </span>
              )}
              {item.matched_components.map((c) => (
                <span
                  key={c}
                  className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold"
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
                  {item.action_verdict || '研判'}：
                </span>
                <span>{item.action_reason}</span>
              </div>
            )}

            {/* VulnHot Dual-Score Mini Bars + Key Metrics */}
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 pt-1 text-[11px] text-slate-500">
              {renderScoreBar('可利用度', item.exploit_ease_score, 'bg-rose-500')}
              {renderScoreBar('情报热度', item.hype_score, 'bg-amber-500')}
              <span>
                CVSS <b className="font-mono text-slate-800">{item.cvss_v3_score?.toFixed(1) ?? '—'}</b>
              </span>
              <span>
                EPSS <b className="font-mono text-slate-800">{(item.epss_score * 100).toFixed(1)}%</b>
              </span>
              <span>
                媒体 <b className="font-mono text-slate-800">{item.media_mentions}</b>篇
              </span>
              <span className="inline-flex items-center gap-0.5">
                <Eye className="w-3 h-3 text-slate-400" />
                <b className="font-mono text-slate-800">{item.click_count}</b>
              </span>
              <span className="font-mono text-slate-400">{item.published_date}</span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1.5 shrink-0 text-xs">
          <button
            disabled={busyCve === `ai:${item.cve_id}`}
            onClick={() => handleAiAnalyze(item)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            {busyCve === `ai:${item.cve_id}` ? '研判中...' : item.ai_summary ? '重新研判' : 'AI研判'}
          </button>
          <button
            disabled={busyCve === `soar:${item.cve_id}`}
            onClick={() => handleLaunchSoar(item.cve_id)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <Siren className="w-3.5 h-3.5" />
            {busyCve === `soar:${item.cve_id}` ? '立案中...' : 'SOAR应急'}
          </button>
        </div>
      </div>

      {item.related_articles && item.related_articles.length > 0 && (
        <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
          <span className="font-semibold text-slate-400">关联报道：</span>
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
        <div className="p-3 rounded-lg bg-indigo-50/50 border border-indigo-200/70 text-xs flex flex-wrap items-start gap-2">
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

  const meta = SECTION_META[subTab];

  return (
    <div className="space-y-4">
      {/* Compact VulnHot-Style Section Header */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3.5 shadow-2xs flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-extrabold text-slate-900 tracking-tight">{meta.title}</h2>
            <span className="px-2 py-0.5 rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200/70 text-[10px] font-semibold">
              {data?.stats.mediaSources ?? 14} 监控源
            </span>
            {data?.stats.lastRefreshedAt && (
              <span className="text-[11px] font-mono text-slate-400">
                最近同步：{new Date(data.stats.lastRefreshedAt).toLocaleString()}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-500">{meta.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          {/* Quick cross-jump pills */}
          <div className="hidden xl:flex items-center gap-1 bg-slate-100 p-0.5 rounded-lg">
            {[
              { id: 'featured' as const, label: '精选' },
              { id: 'feed' as const, label: '动态' },
              { id: 'rankings' as const, label: '热点榜' },
              { id: 'daily' as const, label: '日报' },
              { id: 'poc' as const, label: 'POC' },
              { id: 'src' as const, label: 'SRC' },
            ].map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => setSubTab(p.id)}
                className={`px-2 py-1 rounded-md font-semibold cursor-pointer transition-colors ${
                  subTab === p.id ? 'bg-white text-indigo-700 shadow-2xs' : 'text-slate-500 hover:text-slate-800'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>

          <button
            disabled={refreshing}
            onClick={handleRefreshMedia}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? '拉取中...' : '更新情报'}
          </button>
        </div>
      </div>

      {loadError && (
        <div className="bg-rose-50 border border-rose-200 text-rose-700 rounded-xl px-4 py-2.5 text-xs flex items-center justify-between gap-2">
          <span>情报加载失败：{loadError}</span>
          <button
            type="button"
            onClick={() => void loadData()}
            className="px-2.5 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer"
          >
            重试
          </button>
        </div>
      )}

      {toast && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 text-xs font-medium flex items-center justify-between gap-2">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="text-indigo-500 hover:text-indigo-800 cursor-pointer">
            ×
          </button>
        </div>
      )}

      {/* ==================== 1. 精选 (Featured) ==================== */}
      {subTab === 'featured' && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3">
              <div className="text-[11px] font-semibold text-slate-500">双维精选条目</div>
              <div className="text-2xl font-extrabold font-mono text-indigo-600 mt-0.5">{featuredItems.length}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3">
              <div className="text-[11px] font-semibold text-slate-500">今日必处置 (P0)</div>
              <div className="text-2xl font-extrabold font-mono text-rose-600 mt-0.5">{data?.stats.actToday ?? 0}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3">
              <div className="text-[11px] font-semibold text-slate-500">已有公开 PoC</div>
              <div className="text-2xl font-extrabold font-mono text-orange-600 mt-0.5">{data?.stats.workingPoc ?? 0}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3">
              <div className="text-[11px] font-semibold text-slate-500">覆盖企业通用组件</div>
              <div className="text-2xl font-extrabold font-mono text-slate-900 mt-0.5">{data?.stats.totalComponents ?? 99}</div>
            </div>
          </div>

          {loading ? (
            <div className="h-64 bg-white rounded-xl border border-slate-200 animate-pulse" />
          ) : !featuredItems.length ? (
            <div className="bg-white rounded-xl border border-slate-200 p-10 text-center text-xs text-slate-400">
              当前暂无双维精选漏洞，可切换至「热点榜」或点击「更新情报」。
            </div>
          ) : (
            <div className="space-y-3">{featuredItems.map((item, idx) => renderHotCard(item, idx, true))}</div>
          )}
        </div>
      )}

      {/* ==================== 2. 全部漏洞动态 (Feed) ==================== */}
      {subTab === 'feed' && (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Newspaper className="w-4 h-4 text-indigo-600" />
              <span className="font-bold text-slate-800">
                实时去重动态（共 {feedData?.total ?? data?.articles.length ?? 0} 篇）
              </span>
              {(feedData?.stats.dedupedSaved || 0) > 0 && (
                <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 text-[10px] font-semibold">
                  已去重合并 {feedData?.stats.dedupedSaved} 篇转载
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <label className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-slate-200 bg-slate-50 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={feedHasCve}
                  onChange={(e) => {
                    setFeedHasCve(e.target.checked);
                    setFeedPage(1);
                  }}
                />
                <span className="font-semibold text-slate-700">仅看含 CVE</span>
              </label>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={feedQuery}
                  onChange={(e) => {
                    setFeedQuery(e.target.value);
                    setFeedPage(1);
                  }}
                  placeholder="搜索标题 / CVE / 组件..."
                  className="pl-8 pr-2.5 py-1 border border-slate-200 rounded-md bg-slate-50 focus:bg-white text-slate-700 w-48"
                />
              </div>
              <select
                value={sourceFilter}
                onChange={(e) => {
                  setSourceFilter(e.target.value);
                  setFeedPage(1);
                }}
                className="px-2.5 py-1 border border-slate-200 rounded-md bg-white text-slate-700"
              >
                <option value="">全部监控来源 ({data?.feeds.length ?? 14})</option>
                {(data?.feeds || []).map((f) => (
                  <option key={f.id} value={f.domain}>
                    {f.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {feedLoading ? (
            <div className="h-64 animate-pulse bg-slate-50" />
          ) : !(feedData?.items || []).length ? (
            <div className="p-10 text-center text-slate-400">暂无匹配的漏洞动态，可取消筛选条件或点击「更新情报」。</div>
          ) : (
            <>
              <div className="divide-y divide-slate-100">
                {(feedData?.items || []).map((art) => {
                  const safeHref = safeExternalUrl(art.url);
                  return (
                    <div key={art.id} className="px-4 py-3.5 hover:bg-slate-50/70 space-y-1.5">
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
                              合并 +{art.duplicate_count} 篇转载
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
                            <span key={c} className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                              {c}
                            </span>
                          ))}
                        </div>
                        <span className="font-mono text-[11px] text-slate-400">
                          {new Date(art.published_at).toLocaleString()}
                        </span>
                      </div>
                      <div className="font-bold text-slate-900 text-sm">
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

              {feedData && feedData.totalPages > 1 && (
                <div className="px-4 py-2.5 border-t border-slate-100 flex items-center justify-between text-slate-500">
                  <span>
                    第 <b className="font-mono text-slate-800">{feedData.page}</b> / {feedData.totalPages} 页（共 {feedData.total} 条）
                  </span>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      disabled={feedPage <= 1}
                      onClick={() => setFeedPage((p) => Math.max(1, p - 1))}
                      className="inline-flex items-center gap-0.5 px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
                    >
                      <ChevronLeft className="w-3.5 h-3.5" /> 上一页
                    </button>
                    <button
                      type="button"
                      disabled={feedPage >= feedData.totalPages}
                      onClick={() => setFeedPage((p) => Math.min(feedData.totalPages, p + 1))}
                      className="inline-flex items-center gap-0.5 px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
                    >
                      下一页 <ChevronRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* ==================== 3. 热点榜 (Hot Rankings & Clusters) ==================== */}
      {subTab === 'rankings' && (
        <div className="space-y-3">
          <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <Flame className="w-4 h-4 text-rose-500" />
                {[
                  { id: 'all' as const, label: `全部高热 (${data?.rankings.length ?? 0})` },
                  { id: 'act_today' as const, label: `今日必处置 (${data?.stats.actToday ?? 0})` },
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

            <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-100">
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
                全部({data?.stats.totalComponents ?? 99})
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

          {rankingsMode === 'list' ? (
            loading ? (
              <div className="h-64 bg-white rounded-xl border border-slate-200 animate-pulse" />
            ) : !filteredRankings.length ? (
              <div className="bg-white rounded-xl border border-slate-200 p-10 text-center text-xs text-slate-400">
                当前筛选条件下暂无高热漏洞。
              </div>
            ) : (
              <div className="space-y-3">{filteredRankings.map((item, idx) => renderHotCard(item, idx, false))}</div>
            )
          ) : (
            <div className="space-y-3">
              {!data?.clusters?.length ? (
                <div className="bg-white rounded-xl border border-slate-200 p-10 text-center text-xs text-slate-400">
                  暂无多源聚簇事件。
                </div>
              ) : (
                data.clusters.map((cls) => (
                  <div key={cls.cluster_id} className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5 text-xs">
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
          )}
        </div>
      )}

      {/* ==================== 4. 漏洞日报 (Structured Daily Brief) ==================== */}
      {subTab === 'daily' && (
        <div className="space-y-4 text-xs">
          <div className="bg-white rounded-xl border border-slate-200/80 p-5 shadow-2xs space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-100">
              <div className="flex items-center gap-2">
                <FileText className="w-4 h-4 text-indigo-600" />
                <h3 className="text-sm font-bold text-slate-900">
                  AegisOps 安全漏洞日报 {dailyBrief?.date ? `· ${dailyBrief.date}` : ''}
                </h3>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowRawMd((v) => !v)}
                  className="px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
                >
                  {showRawMd ? '切换排版视图' : '查看 Markdown 原文'}
                </button>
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
                  刷新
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
                  {copiedBrief ? '已复制' : '复制日报'}
                </button>
              </div>
            </div>

            {briefLoading ? (
              <div className="h-56 bg-slate-50 rounded-xl animate-pulse" />
            ) : dailyBrief ? (
              <div className="space-y-5">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div className="p-3 rounded-lg bg-rose-50 border border-rose-200/70">
                    <div className="text-[11px] text-rose-600 font-semibold">今日必处置</div>
                    <div className="text-2xl font-extrabold font-mono text-rose-700 mt-0.5">{dailyBrief.summary.act_today_count}</div>
                  </div>
                  <div className="p-3 rounded-lg bg-orange-50 border border-orange-200/70">
                    <div className="text-[11px] text-orange-600 font-semibold">已有公开 PoC</div>
                    <div className="text-2xl font-extrabold font-mono text-orange-700 mt-0.5">{dailyBrief.summary.working_poc_count}</div>
                  </div>
                  <div className="p-3 rounded-lg bg-indigo-50 border border-indigo-200/70">
                    <div className="text-[11px] text-indigo-600 font-semibold">多源聚簇事件</div>
                    <div className="text-2xl font-extrabold font-mono text-indigo-700 mt-0.5">{dailyBrief.summary.cluster_count}</div>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                    <div className="text-[11px] text-slate-500 font-semibold">纳入评估总数</div>
                    <div className="text-2xl font-extrabold font-mono text-slate-800 mt-0.5">{dailyBrief.summary.total_ranked}</div>
                  </div>
                </div>

                {showRawMd ? (
                  <pre className="p-4 rounded-xl bg-slate-900 text-slate-100 font-mono text-[11px] leading-relaxed overflow-x-auto whitespace-pre-wrap">
                    {dailyBrief.markdown}
                  </pre>
                ) : (
                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                    <div className="lg:col-span-2 space-y-4">
                      <div className="space-y-2">
                        <h4 className="font-bold text-slate-900 text-xs uppercase tracking-wider flex items-center gap-1.5">
                          <span className="w-2 h-2 rounded-full bg-rose-500" /> 1. 今日必处置清单 (P0 Act Today)
                        </h4>
                        <div className="divide-y divide-slate-100 border border-slate-200/80 rounded-xl overflow-hidden">
                          {dailyBrief.act_today_items.map((r, i) => (
                            <div key={r.cve_id} className="p-3 bg-white hover:bg-slate-50/70 flex items-start justify-between gap-2">
                              <div className="space-y-1 min-w-0">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-mono text-slate-400 font-bold">#{i + 1}</span>
                                  <button onClick={() => handleOpenDetail(r.cve_id)} className="font-mono font-bold text-indigo-700 hover:underline cursor-pointer">
                                    {r.cve_id}
                                  </button>
                                  <SeverityBadge severity={r.severity as any} compact />
                                  <span className="font-mono text-[10px] font-bold text-rose-600">应急分 {r.emergency_score}</span>
                                </div>
                                <div className="font-semibold text-slate-800">{r.title}</div>
                                <div className="text-[11px] text-slate-500">{r.action_reason}</div>
                              </div>
                              <button
                                onClick={() => handleLaunchSoar(r.cve_id)}
                                className="px-2 py-1 rounded bg-rose-50 hover:bg-rose-100 text-rose-700 font-semibold shrink-0 cursor-pointer"
                              >
                                应急
                              </button>
                            </div>
                          ))}
                        </div>
                      </div>

                      <div className="space-y-2">
                        <h4 className="font-bold text-slate-900 text-xs uppercase tracking-wider flex items-center gap-1.5">
                          <span className="w-2 h-2 rounded-full bg-orange-500" /> 2. 已有公开 PoC 重点跟踪
                        </h4>
                        <div className="divide-y divide-slate-100 border border-slate-200/80 rounded-xl overflow-hidden">
                          {dailyBrief.new_poc_items.map((r) => (
                            <div key={r.cve_id} className="p-3 bg-white hover:bg-slate-50/70 flex items-center justify-between gap-2">
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <button onClick={() => handleOpenDetail(r.cve_id)} className="font-mono font-bold text-indigo-700 hover:underline cursor-pointer">
                                    {r.cve_id}
                                  </button>
                                  <span className="text-[10px] font-mono text-slate-500">
                                    CVSS {r.cvss_v3_score ?? '-'} · EPSS {((r.epss_score || 0) * 100).toFixed(1)}% · PoC {r.poc_count || 1}
                                  </span>
                                </div>
                                <div className="text-slate-700 truncate mt-0.5">{r.title}</div>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-4">
                      <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200/80 space-y-2.5">
                        <h4 className="font-bold text-slate-800">高频受影响企业组件</h4>
                        <div className="flex flex-wrap gap-1.5">
                          {dailyBrief.component_breakdown.map((c) => (
                            <button
                              key={c.component}
                              type="button"
                              onClick={() => {
                                setComponent(c.component);
                                setSubTab('rankings');
                              }}
                              className="px-2 py-1 rounded-md bg-white border border-slate-200 hover:border-indigo-300 text-slate-700 font-medium cursor-pointer"
                            >
                              {c.component} <span className="font-mono text-indigo-600 font-bold">{c.count}</span>
                            </button>
                          ))}
                        </div>
                      </div>

                      <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200/80 space-y-2">
                        <h4 className="font-bold text-slate-800">多源事件聚簇 Top 5</h4>
                        <div className="space-y-2">
                          {dailyBrief.top_clusters.slice(0, 5).map((c) => (
                            <div key={c.cluster_id} className="p-2.5 rounded-lg bg-white border border-slate-200/70 space-y-1">
                              <div className="font-semibold text-slate-800 line-clamp-2">{c.title}</div>
                              <div className="text-[10px] text-slate-400">
                                {c.source_count} 源报道 {c.primary_cve ? `· ${c.primary_cve}` : ''}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="p-8 text-center text-slate-400">暂无日报数据</div>
            )}
          </div>
        </div>
      )}

      {/* ==================== 5. POC 索引 (Global Public PoC Index) ==================== */}
      {subTab === 'poc' && (
        <div className="space-y-3 text-xs">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3">
              <div className="text-[11px] font-semibold text-slate-500">收录公开 PoC 总数</div>
              <div className="text-2xl font-extrabold font-mono text-slate-900 mt-0.5">
                {(pocData?.stats.totalPocs ?? 0).toLocaleString()}
              </div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3">
              <div className="text-[11px] font-semibold text-slate-500">覆盖 CVE 漏洞数</div>
              <div className="text-2xl font-extrabold font-mono text-indigo-600 mt-0.5">
                {(pocData?.stats.totalCves ?? 0).toLocaleString()}
              </div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3">
              <div className="text-[11px] font-semibold text-slate-500">官方/已验证条目</div>
              <div className="text-2xl font-extrabold font-mono text-emerald-600 mt-0.5">
                {(pocData?.stats.verifiedCount ?? 0).toLocaleString()}
              </div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3">
              <div className="text-[11px] font-semibold text-slate-500">最高 GitHub Stars</div>
              <div className="text-2xl font-extrabold font-mono text-amber-600 mt-0.5">
                {(pocData?.stats.topStars ?? 0).toLocaleString()}
              </div>
            </div>
          </div>

          <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <Code2 className="w-4 h-4 text-indigo-600" />
                <button
                  type="button"
                  onClick={() => {
                    setPocSource('');
                    setPocPage(1);
                  }}
                  className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                    !pocSource ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  }`}
                >
                  全部来源
                </button>
                {(pocData?.stats.sources || []).map((s) => (
                  <button
                    key={s.source}
                    type="button"
                    onClick={() => {
                      setPocSource(pocSource === s.source ? '' : s.source);
                      setPocPage(1);
                    }}
                    className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                      pocSource === s.source
                        ? 'bg-indigo-600 text-white'
                        : 'bg-slate-50 border border-slate-200 text-slate-700 hover:border-indigo-300'
                    }`}
                  >
                    {s.source} <span className="font-mono opacity-75">({s.count.toLocaleString()})</span>
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={pocQuery}
                    onChange={(e) => {
                      setPocQuery(e.target.value);
                      setPocPage(1);
                    }}
                    placeholder="检索 CVE / 厂商 / 组件 / PoC..."
                    className="pl-8 pr-2.5 py-1 border border-slate-200 rounded-lg bg-slate-50 focus:bg-white text-slate-700 w-52"
                  />
                </div>
                <select
                  value={pocSort}
                  onChange={(e) => {
                    setPocSort(e.target.value as any);
                    setPocPage(1);
                  }}
                  className="px-2.5 py-1 border border-slate-200 rounded-lg bg-white text-slate-700 font-medium"
                >
                  <option value="recommended">智能推荐 (可执行优先)</option>
                  <option value="stars">按 GitHub Stars 排序</option>
                  <option value="latest">按最新披露排序</option>
                  <option value="cvss">按 CVSS 评分排序</option>
                </select>
                <label className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-slate-200 bg-slate-50 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={pocVerifiedOnly}
                    onChange={(e) => {
                      setPocVerifiedOnly(e.target.checked);
                      setPocPage(1);
                    }}
                  />
                  <span className="font-medium text-slate-700">仅已验证</span>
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
              <>
                <div className="divide-y divide-slate-100">
                  {pocData.items.map((p) => {
                    const href = safeExternalUrl(p.url || '');
                    return (
                      <div key={p.id} className="px-4 py-3 hover:bg-slate-50/70 flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <button
                              onClick={() => handleOpenDetail(p.cve_id)}
                              className="font-mono text-xs font-bold text-indigo-700 hover:underline cursor-pointer"
                            >
                              {p.cve_id}
                            </button>
                            {p.severity && <SeverityBadge severity={p.severity as any} compact />}
                            {p.cvss_v3_score != null && (
                              <span className="font-mono text-[10px] font-bold text-slate-600">CVSS {p.cvss_v3_score.toFixed(1)}</span>
                            )}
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
                            {p.published_date && <span className="font-mono text-[10px] text-slate-400">{p.published_date}</span>}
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
                              PoC 仓库 <ExternalLink className="w-3 h-3" />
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
                {pocData.totalPages && pocData.totalPages > 1 && (
                  <div className="px-4 py-2.5 border-t border-slate-100 flex items-center justify-between text-slate-500">
                    <span>
                      第 <b className="font-mono text-slate-800">{pocData.page}</b> / {pocData.totalPages.toLocaleString()} 页（匹配 {(pocData.total ?? 0).toLocaleString()} 条）
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={pocPage <= 1}
                        onClick={() => setPocPage((p) => Math.max(1, p - 1))}
                        className="inline-flex items-center gap-0.5 px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
                      >
                        <ChevronLeft className="w-3.5 h-3.5" /> 上一页
                      </button>
                      <button
                        type="button"
                        disabled={pocPage >= pocData.totalPages}
                        onClick={() => setPocPage((p) => Math.min(pocData.totalPages || 1, p + 1))}
                        className="inline-flex items-center gap-0.5 px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
                      >
                        下一页 <ChevronRight className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {/* ==================== 6. SRC 情报 (SRC Directory + Official Advisory Stream) ==================== */}
      {subTab === 'src' && (
        <div className="space-y-4 text-xs">
          {/* Domestic & Global SRC Portal Directory */}
          {srcData?.directory && srcData.directory.length > 0 && (
            <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-bold text-slate-900 flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-indigo-600" />
                  国内外主流 SRC 应急响应中心导航
                </span>
                <span className="text-[11px] text-slate-400">点击直达官方漏洞公告与提交门户</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {srcData.directory.map((portal) => {
                  const href = safeExternalUrl(portal.url);
                  return (
                    <a
                      key={portal.id}
                      href={href || '#'}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="p-3 rounded-lg bg-slate-50 hover:bg-indigo-50/60 border border-slate-200/80 hover:border-indigo-300 transition-all flex items-start justify-between gap-2 group"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-1.5">
                          <span className="font-bold text-slate-900 group-hover:text-indigo-700 truncate">
                            {portal.name}
                          </span>
                          <span className="px-1.5 py-0.2 rounded bg-white border border-slate-200 text-[10px] font-semibold text-slate-600 shrink-0">
                            {portal.region} · {portal.badge}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-500 truncate">{portal.scope}</div>
                      </div>
                      <ExternalLink className="w-3.5 h-3.5 text-slate-400 group-hover:text-indigo-600 shrink-0 mt-0.5" />
                    </a>
                  );
                })}
              </div>
            </div>
          )}

          {/* Filtered SRC & Official Advisory Stream */}
          <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setSrcSource('')}
                  className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                    !srcSource ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  }`}
                >
                  全部官方通告 ({srcData?.stats.totalItems ?? 0})
                </button>
                {(srcData?.stats.sources || []).map((s) => (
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
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={srcQuery}
                  onChange={(e) => setSrcQuery(e.target.value)}
                  placeholder="搜索通告 / CVE / 组件..."
                  className="pl-8 pr-2.5 py-1 border border-slate-200 rounded-lg bg-slate-50 focus:bg-white text-slate-700 w-52"
                />
              </div>
            </div>
          </div>

          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            {srcLoading ? (
              <div className="h-56 animate-pulse bg-slate-50" />
            ) : !srcData?.items.length ? (
              <div className="p-10 text-center text-slate-400">
                暂无匹配的 SRC 与官方安全通告，可点击右上角「更新情报」拉取最新源。
              </div>
            ) : (
              <div className="divide-y divide-slate-100">
                {srcData.items.map((art) => {
                  const safeHref = safeExternalUrl(art.url);
                  return (
                    <div key={art.id} className="px-4 py-3.5 hover:bg-slate-50/70 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="px-2 py-0.5 rounded bg-indigo-600 text-white text-[10px] font-bold">
                            {art.source_name}
                          </span>
                          {(art.duplicate_count || 0) > 0 && (
                            <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 text-[10px] font-semibold">
                              已合并 +{art.duplicate_count}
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
                      <div className="font-bold text-slate-900 text-sm">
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
