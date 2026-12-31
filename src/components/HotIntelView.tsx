import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  ExternalLink,
  Search,
  Star,
} from 'lucide-react';
import {
  fetchPocIndex,
  fetchSrcIntelFeed,
  fetchVulnHotBrief,
  fetchVulnHotBriefArchive,
  fetchVulnHotItems,
  fetchVulnHotTopics,
  type PocIndexResponse,
  type SrcIntelResponse,
  type VulnHotArchiveItem,
  type VulnHotBriefResponse,
  type VulnHotFeedItem,
  type VulnHotItemsResponse,
  type VulnHotTopicsResponse,
} from '../api';
import { safeExternalUrl } from '../utils/safeUrl';
import { KevBadge, SeverityBadge } from './SeverityBadge';

export type HotIntelSection = 'featured' | 'feed' | 'rankings' | 'daily' | 'poc' | 'src';

interface HotIntelViewProps {
  activeSection?: HotIntelSection;
  onChangeSection?: (section: HotIntelSection) => void;
  onOpenCveDetail: (cveId: string) => void;
  onStartSoarIncident?: (cveId: string, title?: string) => Promise<void> | void;
}

const CATEGORIES: Array<{ key: string; label: string; badgeCls: string }> = [
  { key: '', label: '全部', badgeCls: 'bg-slate-100 text-slate-600' },
  { key: 'exploited', label: '在野利用', badgeCls: 'bg-rose-50 text-rose-700 border border-rose-200/80' },
  { key: 'poc', label: '公开 PoC', badgeCls: 'bg-orange-50 text-orange-700 border border-orange-200/80' },
  { key: 'advisory', label: '安全通告', badgeCls: 'bg-indigo-50 text-indigo-700 border border-indigo-200/80' },
  { key: 'supply-chain', label: '供应链', badgeCls: 'bg-violet-50 text-violet-700 border border-violet-200/80' },
  { key: 'incident', label: '安全事件', badgeCls: 'bg-amber-50 text-amber-700 border border-amber-200/80' },
];

const CAT_MAP = Object.fromEntries(CATEGORIES.map((c) => [c.key, c]));
const WEEKDAYS_ZH = ['一', '二', '三', '四', '五', '六', '日'];
const WEEKDAYS_SHORT = ['日', '一', '二', '三', '四', '五', '六'];
const MONTHS_ZH = ['一月', '二月', '三月', '四月', '五月', '六月', '七月', '八月', '九月', '十月', '十一月', '十二月'];

function formatRelativeTime(iso: string): string {
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return '';
  const diffMin = Math.floor((Date.now() - ts) / 60000);
  if (diffMin < 1) return '刚刚';
  if (diffMin < 60) return `${diffMin} 分钟前`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} 小时前`;
  const d = new Date(ts);
  return `${d.getMonth() + 1}月${d.getDate()}日`;
}

function formatDayGroupHeader(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '近期';
  const today = new Date();
  const yest = new Date(Date.now() - 86400000);
  const label = `${d.getMonth() + 1}月${d.getDate()}日`;
  if (d.toDateString() === today.toDateString()) return `今天 · ${label}`;
  if (d.toDateString() === yest.toDateString()) return `昨天 · ${label}`;
  return `${d.getFullYear()}年${label}`;
}

function buildCalendarCells(year: number, month: number): Array<{ iso: string; day: number } | null> {
  const firstDow = (new Date(year, month - 1, 1).getDay() + 6) % 7; // Mon=0 .. Sun=6
  const daysInMonth = new Date(year, month, 0).getDate();
  const cells: Array<{ iso: string; day: number } | null> = [];
  for (let i = 0; i < firstDow; i++) cells.push(null);
  for (let d = 1; d <= daysInMonth; d++) {
    const iso = `${year}-${String(month).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
    cells.push({ iso, day: d });
  }
  return cells;
}

export const HotIntelView: React.FC<HotIntelViewProps> = ({
  activeSection,
  onOpenCveDetail,
  onStartSoarIncident,
}) => {
  const section: HotIntelSection = activeSection || 'featured';

  // 1 & 2. Featured / All Dynamics state
  const [category, setCategory] = useState('');
  const [timeWindow, setTimeWindow] = useState<'24h' | '7d'>('7d');
  const [searchQuery, setSearchQuery] = useState('');
  const [itemsData, setItemsData] = useState<VulnHotItemsResponse | null>(null);
  const [itemsLoading, setItemsLoading] = useState(false);

  // 3. Hot Topics state
  const [topicsData, setTopicsData] = useState<VulnHotTopicsResponse | null>(null);
  const [topicsLoading, setTopicsLoading] = useState(false);

  // 4. Vulnerability Reports (Daily / Weekly / Monthly + Interactive Calendar)
  const [briefPeriod, setBriefPeriod] = useState<'daily' | 'weekly' | 'monthly'>('daily');
  const [selectedBriefKey, setSelectedBriefKey] = useState<string>('');
  const [archiveItems, setArchiveItems] = useState<VulnHotArchiveItem[]>([]);
  const [briefData, setBriefData] = useState<VulnHotBriefResponse | null>(null);
  const [briefLoading, setBriefLoading] = useState(false);
  const [copiedBrief, setCopiedBrief] = useState(false);
  const [calYear, setCalYear] = useState<number>(() => new Date().getFullYear());
  const [calMonth, setCalMonth] = useState<number>(() => new Date().getMonth() + 1);

  // 5. PoC Index state
  const [pocData, setPocData] = useState<PocIndexResponse | null>(null);
  const [pocLoading, setPocLoading] = useState(false);
  const [pocQuery, setPocQuery] = useState('');
  const [pocSource, setPocSource] = useState('');
  const [pocSort, setPocSort] = useState<'recommended' | 'stars' | 'latest' | 'cvss'>('recommended');
  const [pocPage, setPocPage] = useState(1);

  // 6. SRC Intel state (VulnHOT 国内 SRC 情报: 最新变化 / 补天专属 / 漏洞盒子 / 自建 SRC)
  const [srcData, setSrcData] = useState<SrcIntelResponse | null>(null);
  const [srcLoading, setSrcLoading] = useState(false);
  const [srcTab, setSrcTab] = useState<'changes' | 'butian' | 'vulbox' | 'self'>('changes');
  const [srcIndustry, setSrcIndustry] = useState('');
  const [srcQuery, setSrcQuery] = useState('');
  const [soarBusyKey, setSoarBusyKey] = useState<string | null>(null);

  const handleTriggerSoar = async (key: string, cveId: string, title?: string) => {
    if (!onStartSoarIncident || soarBusyKey) return;
    setSoarBusyKey(key);
    try {
      await onStartSoarIncident(cveId, title);
    } finally {
      setSoarBusyKey(null);
    }
  };

  // Load Featured / All Dynamics
  useEffect(() => {
    if (section !== 'featured' && section !== 'feed') return;
    let active = true;
    setItemsLoading(true);
    const timer = setTimeout(() => {
      fetchVulnHotItems({
        mode: section === 'featured' ? 'selected' : 'all',
        window: timeWindow,
        category: category || undefined,
        q: section === 'feed' && searchQuery.trim() ? searchQuery.trim() : undefined,
        limit: 50,
      })
        .then((res) => {
          if (active) setItemsData(res);
        })
        .catch(() => {})
        .finally(() => {
          if (active) setItemsLoading(false);
        });
    }, section === 'feed' ? 160 : 0);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [section, timeWindow, category, searchQuery]);

  // Load Hot Topics
  useEffect(() => {
    if (section !== 'rankings') return;
    let active = true;
    setTopicsLoading(true);
    fetchVulnHotTopics()
      .then((res) => {
        if (active) setTopicsData(res);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setTopicsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [section]);

  // Load Report Archive when entering 漏洞报告 or changing period
  useEffect(() => {
    if (section !== 'daily') return;
    let active = true;
    fetchVulnHotBriefArchive(briefPeriod)
      .then((res) => {
        if (!active) return;
        setArchiveItems(res.items || []);
        const latestKey = res.items?.[0]?.key || '';
        if (briefPeriod === 'daily' && /^\d{4}-\d{2}-\d{2}$/.test(latestKey)) {
          setCalYear(Number(latestKey.slice(0, 4)));
          setCalMonth(Number(latestKey.slice(5, 7)));
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [section, briefPeriod]);

  // Load Specific or Latest Report
  useEffect(() => {
    if (section !== 'daily') return;
    let active = true;
    setBriefLoading(true);
    fetchVulnHotBrief(briefPeriod, selectedBriefKey || undefined)
      .then((res) => {
        if (active) setBriefData(res);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setBriefLoading(false);
      });
    return () => {
      active = false;
    };
  }, [section, briefPeriod, selectedBriefKey]);

  // Load PoC Index
  useEffect(() => {
    if (section !== 'poc') return;
    let active = true;
    setPocLoading(true);
    const timer = setTimeout(() => {
      fetchPocIndex({
        q: pocQuery.trim() || undefined,
        source: pocSource || undefined,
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
    }, 150);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [section, pocQuery, pocSource, pocSort, pocPage]);

  // Load SRC Intel
  useEffect(() => {
    if (section !== 'src') return;
    let active = true;
    setSrcLoading(true);
    const timer = setTimeout(() => {
      fetchSrcIntelFeed({
        tab: srcTab,
        industry: srcTab === 'self' && srcIndustry ? srcIndustry : undefined,
        q: srcQuery.trim() || undefined,
        limit: 150,
      })
        .then((res) => {
          if (active) setSrcData(res);
        })
        .catch(() => {})
        .finally(() => {
          if (active) setSrcLoading(false);
        });
    }, 120);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [section, srcTab, srcIndustry, srcQuery]);

  // Group Featured items by Day
  const groupedFeatured = useMemo(() => {
    const groups: Array<{ dayLabel: string; items: VulnHotFeedItem[] }> = [];
    const map = new Map<string, VulnHotFeedItem[]>();
    for (const item of itemsData?.items || []) {
      const label = formatDayGroupHeader(item.publishedAt);
      if (!map.has(label)) {
        map.set(label, []);
        groups.push({ dayLabel: label, items: map.get(label)! });
      }
      map.get(label)!.push(item);
    }
    return groups;
  }, [itemsData?.items]);

  // Calendar helpers for 漏洞报告
  const availableDateSet = useMemo(
    () => new Set(archiveItems.map((a) => a.key)),
    [archiveItems]
  );
  const calendarCells = useMemo(() => buildCalendarCells(calYear, calMonth), [calYear, calMonth]);
  const activeBriefKey = selectedBriefKey || briefData?.date || archiveItems[0]?.key || '';
  const currentArchiveIdx = useMemo(
    () => archiveItems.findIndex((a) => a.key === activeBriefKey),
    [archiveItems, activeBriefKey]
  );

  // Group archive items by month (for left 往期 sidebar matching vulnhot.com)
  const groupedArchive = useMemo(() => {
    const groups: Array<{ ym: string; label: string; items: VulnHotArchiveItem[] }> = [];
    const map = new Map<string, VulnHotArchiveItem[]>();
    for (const it of archiveItems) {
      const ym =
        briefPeriod === 'daily' && /^\d{4}-\d{2}-\d{2}$/.test(it.key)
          ? it.key.slice(0, 7)
          : briefPeriod === 'weekly'
          ? it.key.slice(0, 4)
          : 'all';
      const label =
        briefPeriod === 'daily' && /^\d{4}-\d{2}$/.test(ym)
          ? `${ym.slice(0, 4)} 年 ${Number(ym.slice(5, 7))} 月`
          : briefPeriod === 'weekly'
          ? `${ym} 年周报`
          : '全部月报';
      if (!map.has(ym)) {
        map.set(ym, []);
        groups.push({ ym, label, items: map.get(ym)! });
      }
      map.get(ym)!.push(it);
    }
    return groups;
  }, [archiveItems, briefPeriod]);

  // Derived newspaper stats, lead metadata & highlights (matching vulnhot.com frontpage)
  const reportMeta = useMemo(() => {
    const allItems = (briefData?.sections || []).flatMap((s) => s.items);
    const uniqueSources = new Set(allItems.map((i) => i.sourceName).filter(Boolean));
    const authCount = allItems.filter((i) =>
      /GHSA|GitHub|CISA|MSRC|绿盟|NVD|Sploitus|Bleeping|CERT/i.test(i.sourceName || '')
    ).length;
    const totalChars =
      (briefData?.lead?.title?.length || 0) +
      (briefData?.lead?.leadParagraph?.length || 0) +
      allItems.reduce((acc, i) => acc + (i.title?.length || 0) + (i.summary?.length || 0), 0);
    const readMinutes = Math.max(1, Math.ceil(totalChars / 320));
    const leadMatch = briefData?.lead
      ? allItems.find((i) => i.title === briefData.lead?.title) || allItems[0] || null
      : allItems[0] || null;
    const highlights = allItems.filter((i) => i.title !== briefData?.lead?.title).slice(0, 3);
    const monthIssueCount = calendarCells.filter((c) => c && availableDateSet.has(c.iso)).length;
    return {
      totalItems: allItems.length,
      sourceCount: uniqueSources.size,
      authCount: authCount || uniqueSources.size,
      readMinutes,
      leadMatch,
      highlights,
      monthIssueCount,
    };
  }, [briefData, calendarCells, availableDateSet]);

  const activeDateParts = useMemo(() => {
    if (briefPeriod === 'daily' && /^\d{4}-\d{2}-\d{2}$/.test(activeBriefKey)) {
      const [y, m, d] = activeBriefKey.split('-').map(Number);
      const dow = WEEKDAYS_SHORT[new Date(y, m - 1, d).getDay()];
      return {
        fullDate: `${y} 年 ${m} 月 ${d} 日 · 星期${dow}`,
        bigNum: String(d).padStart(2, '0'),
        subLine1: `${y} 年 ${m} 月`,
        subLine2: `星期${dow}`,
        issueNo: currentArchiveIdx >= 0 ? Math.max(1, archiveItems.length - currentArchiveIdx) : archiveItems.length,
      };
    }
    if (briefPeriod === 'weekly') {
      const cur = archiveItems[currentArchiveIdx];
      return {
        fullDate: `${activeBriefKey}${cur?.periodStart ? ` · ${cur.periodStart} ~ ${cur.periodEnd}` : ''}`,
        bigNum: activeBriefKey.split('-')[1] || 'W',
        subLine1: activeBriefKey.slice(0, 4) + ' 年',
        subLine2: '每周综述',
        issueNo: currentArchiveIdx >= 0 ? Math.max(1, archiveItems.length - currentArchiveIdx) : archiveItems.length,
      };
    }
    return {
      fullDate: `${activeBriefKey} · 月度综述`,
      bigNum: activeBriefKey.slice(5, 7) || 'M',
      subLine1: activeBriefKey.slice(0, 4) + ' 年',
      subLine2: '每月综述',
      issueNo: currentArchiveIdx >= 0 ? Math.max(1, archiveItems.length - currentArchiveIdx) : archiveItems.length,
    };
  }, [briefPeriod, activeBriefKey, currentArchiveIdx, archiveItems]);

  const shiftCalendarMonth = (delta: number) => {
    let nextM = calMonth + delta;
    let nextY = calYear;
    if (nextM > 12) {
      nextM = 1;
      nextY += 1;
    } else if (nextM < 1) {
      nextM = 12;
      nextY -= 1;
    }
    setCalYear(nextY);
    setCalMonth(nextM);
  };

  const handleCopyBrief = async () => {
    if (!briefData?.markdown) return;
    try {
      await navigator.clipboard.writeText(briefData.markdown);
      setCopiedBrief(true);
      setTimeout(() => setCopiedBrief(false), 1800);
    } catch {
      // ignore
    }
  };

  const renderFeedRow = (item: VulnHotFeedItem, showReason: boolean) => {
    const catMeta = CAT_MAP[item.category] || { label: item.category || '通告', badgeCls: 'bg-slate-100 text-slate-600' };
    const href = safeExternalUrl(item.url);

    return (
      <article key={item.id} className="px-5 py-4 hover:bg-slate-50/70 transition-colors space-y-1.5">
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className={`px-1.5 py-0.5 rounded font-medium ${catMeta.badgeCls}`}>{catMeta.label}</span>
          {typeof item.score === 'number' && (
            <span className="font-mono text-[10.5px] font-semibold text-indigo-600">评分 {item.score}</span>
          )}
          {item.cves.slice(0, 3).map((cve) => (
            <button
              key={cve}
              type="button"
              onClick={() => onOpenCveDetail(cve)}
              className="font-mono text-[11px] font-semibold text-indigo-600 hover:text-indigo-700 hover:underline cursor-pointer"
            >
              {cve}
            </button>
          ))}
          {item.cves.length > 0 && onStartSoarIncident && (
            <button
              type="button"
              disabled={soarBusyKey === `item_${item.id}`}
              onClick={() => handleTriggerSoar(`item_${item.id}`, item.cves[0], item.title)}
              className="ml-auto px-2 py-0.5 rounded-md bg-rose-50 text-rose-700 border border-rose-200/80 hover:bg-rose-100 text-[10.5px] font-semibold cursor-pointer disabled:opacity-50"
            >
              {soarBusyKey === `item_${item.id}` ? '立案中...' : 'SOAR 处置'}
            </button>
          )}
          <span className="text-slate-300">·</span>
          <span className="text-slate-500">{item.sourceName}</span>
          <span className="text-slate-300">·</span>
          <span className="text-slate-400 font-mono">{formatRelativeTime(item.publishedAt)}</span>
        </div>

        <h3 className="text-sm font-semibold text-slate-900 leading-snug">
          {href ? (
            <a
              href={href}
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-indigo-600 transition-colors inline-flex items-baseline gap-1.5"
            >
              <span>{item.title}</span>
              <ExternalLink className="w-3 h-3 text-slate-400 shrink-0 translate-y-[1px]" />
            </a>
          ) : (
            <span>{item.title}</span>
          )}
        </h3>

        {item.summary && (
          <p className="text-xs text-slate-600 leading-relaxed line-clamp-2">{item.summary}</p>
        )}

        {showReason && item.reason && (
          <p className="text-xs text-slate-600 bg-indigo-50/40 border-l-2 border-indigo-500 pl-2.5 py-1 mt-1 rounded-r">
            <span className="font-semibold text-slate-800">为什么值得看：</span>
            {item.reason}
          </p>
        )}
      </article>
    );
  };

  return (
    <div className="w-full space-y-3">
      {/* ==================== 1. 精选 (VulnHOT /featured) ==================== */}
      {section === 'featured' && (
        <div className="space-y-3">
          <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2 shadow-2xs flex flex-wrap items-center justify-between gap-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-sm font-bold text-slate-900 pr-1.5">精选</span>
              <span className="h-4 w-px bg-slate-200 mr-1" aria-hidden="true" />
              {CATEGORIES.map((c) => (
                <button
                  key={c.key}
                  type="button"
                  onClick={() => setCategory(c.key)}
                  className={`px-2.5 py-1 rounded-lg font-medium cursor-pointer transition-colors ${
                    category === c.key
                      ? 'bg-indigo-600 text-white shadow-2xs'
                      : 'bg-slate-50 border border-slate-200/80 text-slate-600 hover:text-indigo-700 hover:border-indigo-200'
                  }`}
                >
                  {c.label}
                </button>
              ))}
            </div>

            <div className="inline-flex items-center rounded-lg bg-slate-100 p-0.5">
              {(['24h', '7d'] as const).map((w) => (
                <button
                  key={w}
                  type="button"
                  onClick={() => setTimeWindow(w)}
                  className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                    timeWindow === w ? 'bg-white text-indigo-700 shadow-2xs' : 'text-slate-500 hover:text-slate-800'
                  }`}
                >
                  {w === '24h' ? '24 小时' : '近 7 天'}
                </button>
              ))}
            </div>
          </div>

          {itemsLoading ? (
            <div className="bg-white rounded-xl border border-slate-200/80 divide-y divide-slate-100">
              {[1, 2, 3, 4].map((i) => (
                <div key={i} className="p-5 space-y-2 animate-pulse">
                  <div className="h-3 w-40 bg-slate-100 rounded" />
                  <div className="h-4 w-3/4 bg-slate-200 rounded" />
                  <div className="h-3 w-full bg-slate-100 rounded" />
                </div>
              ))}
            </div>
          ) : groupedFeatured.length === 0 ? (
            <div className="bg-white rounded-xl border border-slate-200/80 p-12 text-center text-xs text-slate-400">
              当前时间窗口内暂无精选情报
            </div>
          ) : (
            groupedFeatured.map((group) => (
              <section key={group.dayLabel} className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
                <div className="px-5 py-2.5 bg-slate-50/80 border-b border-slate-200/70 flex items-center justify-between text-xs">
                  <span className="font-bold text-slate-800">{group.dayLabel}</span>
                  <span className="text-slate-400 font-mono">{group.items.length} 条精选</span>
                </div>
                <div className="divide-y divide-slate-100">
                  {group.items.map((item) => renderFeedRow(item, true))}
                </div>
              </section>
            ))
          )}
        </div>
      )}

      {/* ==================== 2. 全部漏洞动态 (VulnHOT /all) ==================== */}
      {section === 'feed' && (
        <div className="space-y-3">
          <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2 shadow-2xs flex flex-wrap items-center justify-between gap-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-sm font-bold text-slate-900 pr-1.5">全部漏洞动态</span>
              <span className="h-4 w-px bg-slate-200 mr-1" aria-hidden="true" />
              {CATEGORIES.map((c) => (
                <button
                  key={c.key}
                  type="button"
                  onClick={() => setCategory(c.key)}
                  className={`px-2.5 py-1 rounded-lg font-medium cursor-pointer transition-colors ${
                    category === c.key
                      ? 'bg-indigo-600 text-white shadow-2xs'
                      : 'bg-slate-50 border border-slate-200/80 text-slate-600 hover:text-indigo-700 hover:border-indigo-200'
                  }`}
                >
                  {c.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="筛选关键词或 CVE..."
                  className="pl-8 pr-3 py-1 bg-slate-50 border border-slate-200/90 rounded-lg text-slate-700 focus:outline-none focus:bg-white focus:border-indigo-400 w-52"
                />
              </div>
              <div className="inline-flex items-center rounded-lg bg-slate-100 p-0.5">
                {(['24h', '7d'] as const).map((w) => (
                  <button
                    key={w}
                    type="button"
                    onClick={() => setTimeWindow(w)}
                    className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                      timeWindow === w ? 'bg-white text-indigo-700 shadow-2xs' : 'text-slate-500 hover:text-slate-800'
                    }`}
                  >
                    {w === '24h' ? '24h' : '7d'}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <section className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            {itemsLoading ? (
              <div className="divide-y divide-slate-100">
                {[1, 2, 3, 4, 5].map((i) => (
                  <div key={i} className="p-5 space-y-2 animate-pulse">
                    <div className="h-3 w-36 bg-slate-100 rounded" />
                    <div className="h-4 w-2/3 bg-slate-200 rounded" />
                  </div>
                ))}
              </div>
            ) : !(itemsData?.items || []).length ? (
              <div className="p-12 text-center text-xs text-slate-400">暂无匹配的漏洞动态</div>
            ) : (
              <div className="divide-y divide-slate-100">
                {(itemsData?.items || []).map((item) => renderFeedRow(item, false))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* ==================== 3. 热点榜 (VulnHOT /hot) ==================== */}
      {section === 'rankings' && (
        <section className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          <div className="px-5 py-3 bg-slate-50/70 border-b border-slate-200/70 flex items-center justify-between text-xs">
            <span className="font-bold text-slate-800">当前热点榜 · 按事件跨源去重排序</span>
            {topicsData?.generatedAt && (
              <span className="text-slate-400 font-mono">
                更新于 {formatRelativeTime(topicsData.generatedAt)}
              </span>
            )}
          </div>

          {topicsLoading ? (
            <div className="divide-y divide-slate-100">
              {[1, 2, 3, 4, 5].map((i) => (
                <div key={i} className="p-5 space-y-2 animate-pulse">
                  <div className="h-4 w-3/4 bg-slate-200 rounded" />
                  <div className="h-3 w-1/2 bg-slate-100 rounded" />
                </div>
              ))}
            </div>
          ) : !(topicsData?.items || []).length ? (
            <div className="p-12 text-center text-xs text-slate-400">暂无热点事件</div>
          ) : (
            <ol className="divide-y divide-slate-100">
              {(topicsData?.items || []).map((t) => {
                const href = safeExternalUrl(t.url);
                const rankStr = String(t.rank).padStart(2, '0');
                return (
                  <li key={t.id} className="px-5 py-4 hover:bg-slate-50/70 transition-colors flex items-start gap-4">
                    <span
                      className={`font-mono text-lg font-extrabold leading-none pt-0.5 w-7 shrink-0 ${
                        t.rank === 1
                          ? 'text-rose-600'
                          : t.rank === 2
                          ? 'text-orange-500'
                          : t.rank === 3
                          ? 'text-amber-500'
                          : 'text-slate-300'
                      }`}
                    >
                      {rankStr}
                    </span>
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                        {t.isEventHot && t.sourceCount >= 2 && (
                          <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200/80 font-semibold">
                            {t.sourceCount} 源聚簇
                          </span>
                        )}
                        {t.category && CAT_MAP[t.category] && (
                          <span className={`px-1.5 py-0.5 rounded font-medium ${CAT_MAP[t.category].badgeCls}`}>
                            {CAT_MAP[t.category].label}
                          </span>
                        )}
                        {t.cves.slice(0, 3).map((cve) => (
                          <button
                            key={cve}
                            type="button"
                            onClick={() => onOpenCveDetail(cve)}
                            className="font-mono font-semibold text-indigo-600 hover:underline cursor-pointer"
                          >
                            {cve}
                          </button>
                        ))}
                        {t.cves.length > 0 && onStartSoarIncident && (
                          <button
                            type="button"
                            disabled={soarBusyKey === `topic_${t.id}`}
                            onClick={() => handleTriggerSoar(`topic_${t.id}`, t.cves[0], t.title)}
                            className="ml-auto px-2 py-0.5 rounded-md bg-rose-50 text-rose-700 border border-rose-200/80 hover:bg-rose-100 text-[10.5px] font-semibold cursor-pointer disabled:opacity-50"
                          >
                            {soarBusyKey === `topic_${t.id}` ? '立案中...' : 'SOAR 处置'}
                          </button>
                        )}
                        <span className="text-slate-400 font-mono">{formatRelativeTime(t.latestAt)}</span>
                      </div>

                      <h3 className="text-sm font-semibold text-slate-900 leading-snug">
                        {href ? (
                          <a
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="hover:text-indigo-600 inline-flex items-baseline gap-1.5"
                          >
                            <span>{t.title}</span>
                            <ExternalLink className="w-3 h-3 text-slate-400 shrink-0" />
                          </a>
                        ) : (
                          <span>{t.title}</span>
                        )}
                      </h3>

                      {t.summary && (
                        <p className="text-xs text-slate-600 leading-relaxed line-clamp-2">{t.summary}</p>
                      )}

                      {t.sourceNames.length > 0 && (
                        <div className="text-[11px] text-slate-400">
                          信源：{t.sourceNames.join(' · ')}
                        </div>
                      )}
                    </div>
                  </li>
                );
              })}
            </ol>
          )}
        </section>
      )}

      {/* ==================== 4. 漏洞报告 (1:1 VulnHOT 报纸版式 + 左侧往期 + 右上点阵日历) ==================== */}
      {section === 'daily' && (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden grid grid-cols-1 lg:grid-cols-[248px_minmax(0,1fr)] min-h-[calc(100vh-88px)]">
          {/* Left Archive Rail (matches vulnhot.com: 日报|周报|月报 + 往期月分组列表) */}
          <aside className="border-b lg:border-b-0 lg:border-r border-slate-200/80 bg-slate-50/40 flex flex-col">
            <div className="p-3.5 border-b border-slate-200/70">
              <div className="grid grid-cols-3 rounded-full bg-slate-200/70 p-1 text-xs">
                {[
                  { key: 'daily' as const, label: '日报' },
                  { key: 'weekly' as const, label: '周报' },
                  { key: 'monthly' as const, label: '月报' },
                ].map((p) => (
                  <button
                    key={p.key}
                    type="button"
                    onClick={() => {
                      setBriefPeriod(p.key);
                      setSelectedBriefKey('');
                    }}
                    className={`py-1.5 rounded-full font-semibold cursor-pointer transition-all ${
                      briefPeriod === p.key
                        ? 'bg-white text-indigo-600 shadow-2xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="px-4 pt-3 pb-1.5 text-[11px] font-medium text-slate-400">往期</div>

            <div className="flex-1 overflow-y-auto max-h-[calc(100vh-190px)] px-2.5 pb-4 space-y-3">
              {groupedArchive.map((grp) => (
                <div key={grp.ym} className="space-y-1">
                  <div className="px-2 py-1 flex items-center justify-between text-[11.5px] font-semibold text-slate-500">
                    <span>{grp.label}</span>
                    <span className="font-mono text-[11px] text-slate-400">{grp.items.length}</span>
                  </div>
                  <div className="space-y-0.5">
                    {grp.items.map((it) => {
                      const isSelected = activeBriefKey === it.key;
                      const isDaily = briefPeriod === 'daily' && /^\d{4}-\d{2}-\d{2}$/.test(it.key);
                      const dayNum = isDaily ? it.key.slice(8, 10) : it.label.replace(/^\d{4}-/, '');
                      const dow = isDaily
                        ? `周${WEEKDAYS_SHORT[new Date(`${it.key}T00:00:00`).getDay()]}`
                        : it.periodStart
                        ? it.periodStart.slice(5)
                        : '';
                      return (
                        <button
                          key={it.key}
                          type="button"
                          onClick={() => {
                            setSelectedBriefKey(it.key);
                            if (isDaily) {
                              setCalYear(Number(it.key.slice(0, 4)));
                              setCalMonth(Number(it.key.slice(5, 7)));
                            }
                          }}
                          className={`w-full text-left px-2.5 py-2 rounded-xl flex items-start gap-2.5 transition-colors cursor-pointer ${
                            isSelected ? 'bg-indigo-50/90' : 'hover:bg-slate-100/80'
                          }`}
                        >
                          <div className="w-8 shrink-0 text-center leading-tight pt-0.5">
                            <div
                              className={`font-mono text-sm font-extrabold ${
                                isSelected ? 'text-indigo-600' : 'text-slate-800'
                              }`}
                            >
                              {dayNum}
                            </div>
                            <div className="text-[10px] text-slate-400 mt-0.5">{dow}</div>
                          </div>
                          <div
                            className={`text-[12px] leading-snug line-clamp-2 flex-1 min-w-0 ${
                              isSelected ? 'text-slate-900 font-semibold' : 'text-slate-600'
                            }`}
                          >
                            {it.headline || it.label}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </aside>

          {/* Right Newspaper Canvas */}
          <article className="p-5 sm:p-7 lg:px-10 lg:py-7 space-y-0 min-w-0">
            {/* 1. Top Newspaper Meta Strip */}
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-slate-400 pb-4">
              <span>{activeDateParts.fullDate}</span>
              <span className="hidden sm:inline tracking-widest">
                漏洞 · {briefPeriod === 'weekly' ? '每周综述' : briefPeriod === 'monthly' ? '每月综述' : '每日要闻'}
              </span>
              <div className="flex items-center gap-3">
                <span>
                  {briefPeriod === 'weekly' ? '每周一 10:00 出刊' : briefPeriod === 'monthly' ? '每月 1 日出刊' : '每天 08:00 出刊'}
                </span>
                {briefData?.markdown && (
                  <button
                    type="button"
                    onClick={handleCopyBrief}
                    className="inline-flex items-center gap-1 text-slate-400 hover:text-indigo-600 cursor-pointer"
                    title="复制 Markdown"
                  >
                    {copiedBrief ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                  </button>
                )}
              </div>
            </div>

            {/* 2. Hero Masthead + Date & Dot-Matrix Calendar Card */}
            <header className="flex flex-wrap items-center justify-between gap-6 pb-6 border-b border-slate-200/80">
              <div>
                <h1 className="text-4xl sm:text-[44px] font-black tracking-tight leading-none select-none">
                  <span className="text-indigo-600">漏洞</span>
                  <span className="text-slate-900">
                    {briefPeriod === 'weekly' ? '周报' : briefPeriod === 'monthly' ? '月报' : '日报'}
                  </span>
                </h1>
                <div className="text-[11px] font-medium tracking-[0.28em] text-slate-400 mt-2.5 uppercase">
                  AEGISOPS · VULN REPORT
                </div>
              </div>

              {/* Integrated Issue Date + Compact Dot-Matrix Calendar Card */}
              <div className="bg-slate-50/90 border border-slate-200/80 rounded-2xl flex items-stretch overflow-hidden shrink-0">
                <div className="px-5 py-3.5 flex flex-col items-center justify-center text-center min-w-[116px]">
                  <span className="text-[10.5px] text-slate-400 font-medium">第 {activeDateParts.issueNo} 期</span>
                  <span className="text-4xl font-black font-mono text-slate-900 leading-none my-1.5">
                    {activeDateParts.bigNum}
                  </span>
                  <span className="text-[11px] text-slate-500">{activeDateParts.subLine1}</span>
                  <span className="text-[10.5px] text-slate-400">{activeDateParts.subLine2}</span>
                </div>

                {briefPeriod === 'daily' && (
                  <div className="border-l border-slate-200/80 px-4 py-3 min-w-[188px]">
                    <div className="flex items-center justify-between text-[11px] mb-2">
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => shiftCalendarMonth(-1)}
                          className="text-slate-400 hover:text-indigo-600 cursor-pointer"
                          aria-label="上个月"
                        >
                          <ChevronLeft className="w-3 h-3" />
                        </button>
                        <span className="font-semibold text-slate-700">{MONTHS_ZH[calMonth - 1]}</span>
                        <button
                          type="button"
                          onClick={() => shiftCalendarMonth(1)}
                          className="text-slate-400 hover:text-indigo-600 cursor-pointer"
                          aria-label="下个月"
                        >
                          <ChevronRight className="w-3 h-3" />
                        </button>
                      </div>
                      <span className="text-[10px] text-slate-400">本月 {reportMeta.monthIssueCount} 期</span>
                    </div>

                    <div className="grid grid-cols-7 gap-1 text-center text-[9.5px] text-slate-400 mb-1">
                      {WEEKDAYS_ZH.map((w) => (
                        <span key={w}>{w}</span>
                      ))}
                    </div>

                    <div className="grid grid-cols-7 gap-1 place-items-center">
                      {calendarCells.map((cell, idx) => {
                        if (!cell) return <span key={`e-${idx}`} className="w-4 h-4" />;
                        const hasIssue = availableDateSet.has(cell.iso);
                        const isSelected = activeBriefKey === cell.iso;
                        return (
                          <button
                            key={cell.iso}
                            type="button"
                            disabled={!hasIssue}
                            title={hasIssue ? `${cell.iso}（点击查看该期日报）` : cell.iso}
                            onClick={() => setSelectedBriefKey(cell.iso)}
                            className={`w-4 h-4 rounded-full flex items-center justify-center transition-all ${
                              hasIssue ? 'cursor-pointer hover:scale-125' : 'cursor-default'
                            }`}
                          >
                            <span
                              className={`rounded-full transition-all ${
                                isSelected
                                  ? 'w-2.5 h-2.5 bg-indigo-600 ring-4 ring-indigo-100'
                                  : hasIssue
                                  ? 'w-1.5 h-1.5 bg-slate-800 hover:bg-indigo-600'
                                  : 'w-1 h-1 bg-slate-200'
                              }`}
                            />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            </header>

            {/* 3. Stats Ribbon */}
            <div className="flex flex-wrap items-center justify-between gap-4 py-3.5 border-b border-slate-200/80 text-xs">
              <div className="flex flex-wrap items-center gap-6">
                <span className="inline-flex items-baseline gap-1.5">
                  <b className="text-lg font-extrabold font-mono text-slate-900">{reportMeta.totalItems}</b>
                  <span className="text-slate-400">条漏洞情报</span>
                </span>
                <span className="inline-flex items-baseline gap-1.5">
                  <b className="text-lg font-extrabold font-mono text-slate-900">{reportMeta.sourceCount}</b>
                  <span className="text-slate-400">个来源</span>
                </span>
                <span className="inline-flex items-baseline gap-1.5">
                  <b className="text-lg font-extrabold font-mono text-slate-900">{reportMeta.authCount}</b>
                  <span className="text-slate-400">件权威源报道</span>
                </span>
              </div>
              <span className="text-slate-400">约 {reportMeta.readMinutes} 分钟读完</span>
            </div>

            {/* 4. 2-Column Editorial Frontpage: Left (头条 + 版面全文) | Right (今日看点 + 本期版面目录) */}
            {briefLoading ? (
              <div className="py-8 space-y-4 animate-pulse">
                <div className="h-8 w-3/4 bg-slate-200 rounded" />
                <div className="h-20 bg-slate-100 rounded-lg" />
                <div className="h-44 bg-slate-100 rounded-lg" />
              </div>
            ) : !briefData ? (
              <div className="py-16 text-center text-xs text-slate-400">暂无该期报告数据</div>
            ) : (
              <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_272px] gap-8 pt-6 items-start">
                {/* Main Editorial Column */}
                <div className="space-y-8 min-w-0">
                  {/* Lead Story (— 头条) */}
                  {(briefData.lead || reportMeta.leadMatch) && (
                    <section className="space-y-4 pb-6 border-b border-slate-200/80">
                      <div className="flex items-center gap-2 text-xs font-semibold text-indigo-600">
                        <span className="w-4 h-[2px] bg-indigo-600 inline-block" />
                        <span>头条</span>
                      </div>
                      <h2 className="text-2xl sm:text-[28px] font-extrabold text-slate-900 leading-[1.3] tracking-tight">
                        {briefData.lead?.title || reportMeta.leadMatch?.title}
                      </h2>
                      <p className="text-[14.5px] text-slate-600 leading-7">
                        {briefData.lead?.leadParagraph || briefData.lead?.summary || reportMeta.leadMatch?.summary}
                      </p>
                      {reportMeta.leadMatch && (
                        <div className="flex flex-wrap items-center gap-3 text-xs text-slate-500 pt-1">
                          <span className="inline-flex items-center gap-1.5 font-medium text-slate-700">
                            <span className="w-2 h-2 rounded-full bg-indigo-500" />
                            {reportMeta.leadMatch.sourceName}
                          </span>
                          {safeExternalUrl(reportMeta.leadMatch.url) && (
                            <a
                              href={safeExternalUrl(reportMeta.leadMatch.url)!}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-slate-500 hover:text-indigo-600 inline-flex items-center gap-0.5"
                            >
                              原文 <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                          {reportMeta.leadMatch.cves.slice(0, 3).map((cve) => (
                            <button
                              key={cve}
                              type="button"
                              onClick={() => onOpenCveDetail(cve)}
                              className="font-mono font-semibold text-indigo-600 hover:underline cursor-pointer"
                            >
                              {cve}
                            </button>
                          ))}
                        </div>
                      )}
                    </section>
                  )}

                  {briefData.overview && (
                    <p className="text-[13.5px] text-slate-600 leading-7 bg-slate-50/80 border border-slate-200/70 rounded-xl p-4">
                      {briefData.overview}
                    </p>
                  )}

                  {/* Numbered Editorial Sections (01, 02, 03...) */}
                  <div className="space-y-7">
                    {briefData.sections.map((sec, sIdx) => (
                      <section key={sec.label} id={`report-sec-${sIdx}`} className="space-y-3">
                        <div className="flex items-center justify-between border-b border-slate-200/80 pb-2">
                          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2.5">
                            <span className="font-mono text-indigo-600 font-extrabold">
                              {String(sIdx + 1).padStart(2, '0')}
                            </span>
                            <span>{sec.label}</span>
                          </h3>
                          <span className="text-[11.5px] text-slate-400 font-mono">{sec.items.length} 件</span>
                        </div>
                        <div className="divide-y divide-slate-100">
                          {sec.items.map((it, idx) => {
                            const href = safeExternalUrl(it.url);
                            return (
                              <div key={idx} className="py-3.5 space-y-1.5">
                                <div className="text-[14.5px] font-semibold text-slate-900 leading-snug">
                                  {href ? (
                                    <a
                                      href={href}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="hover:text-indigo-600 inline-flex items-baseline gap-1.5"
                                    >
                                      <span>{it.title}</span>
                                      <ExternalLink className="w-3 h-3 text-slate-400 shrink-0" />
                                    </a>
                                  ) : (
                                    <span>{it.title}</span>
                                  )}
                                </div>
                                {it.summary && (
                                  <p className="text-[12.5px] text-slate-600 leading-relaxed">{it.summary}</p>
                                )}
                                <div className="flex flex-wrap items-center gap-2.5 text-[11.5px] text-slate-400 pt-0.5">
                                  <span className="text-slate-500">{it.sourceName}</span>
                                  {it.cves.slice(0, 4).map((cve) => (
                                    <button
                                      key={cve}
                                      type="button"
                                      onClick={() => onOpenCveDetail(cve)}
                                      className="font-mono font-semibold text-indigo-600 hover:underline cursor-pointer"
                                    >
                                      {cve}
                                    </button>
                                  ))}
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </section>
                    ))}
                  </div>
                </div>

                {/* Right Highlights & Section TOC Column (— 今日看点 + — 本期版面) */}
                <aside className="xl:border-l xl:border-slate-200/80 xl:pl-6 space-y-7">
                  {reportMeta.highlights.length > 0 && (
                    <div className="space-y-3.5">
                      <div className="flex items-center gap-2 text-xs font-semibold text-indigo-600">
                        <span className="w-4 h-[2px] bg-indigo-600 inline-block" />
                        <span>{briefPeriod === 'weekly' ? '本周看点' : briefPeriod === 'monthly' ? '本月看点' : '今日看点'}</span>
                      </div>
                      <ol className="space-y-4">
                        {reportMeta.highlights.map((h, i) => {
                          const href = safeExternalUrl(h.url);
                          return (
                            <li key={i} className="flex items-start gap-3">
                              <span className="font-mono text-base font-extrabold text-indigo-600 leading-none pt-0.5 shrink-0">
                                {i + 1}
                              </span>
                              <div className="min-w-0 space-y-1">
                                <div className="text-[13px] font-semibold text-slate-900 leading-snug">
                                  {href ? (
                                    <a href={href} target="_blank" rel="noopener noreferrer" className="hover:text-indigo-600">
                                      {h.title}
                                    </a>
                                  ) : (
                                    h.title
                                  )}
                                </div>
                                <div className="text-[11px] text-slate-400">{h.sourceName}</div>
                              </div>
                            </li>
                          );
                        })}
                      </ol>
                    </div>
                  )}

                  {briefData.sections.length > 0 && (
                    <div className="space-y-3 pt-4 border-t border-slate-200/70">
                      <div className="flex items-center gap-2 text-xs font-semibold text-indigo-600">
                        <span className="w-4 h-[2px] bg-indigo-600 inline-block" />
                        <span>本期版面</span>
                      </div>
                      <div className="space-y-1.5">
                        {briefData.sections.map((sec, sIdx) => (
                          <button
                            key={sec.label}
                            type="button"
                            onClick={() => {
                              document.getElementById(`report-sec-${sIdx}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                            }}
                            className="w-full flex items-center justify-between gap-2 py-1.5 text-left text-xs hover:text-indigo-600 cursor-pointer group"
                          >
                            <span className="flex items-center gap-2 min-w-0">
                              <span className="font-mono font-bold text-slate-400 group-hover:text-indigo-600">
                                {String(sIdx + 1).padStart(2, '0')}
                              </span>
                              <span className="font-medium text-slate-700 group-hover:text-indigo-600 truncate">
                                {sec.label}
                              </span>
                            </span>
                            <span className="font-mono text-[11px] text-slate-400 shrink-0">{sec.items.length} 件</span>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </aside>
              </div>
            )}
          </article>
        </div>
      )}

      {/* ==================== 5. POC 索引 (VulnHOT /poc) ==================== */}
      {section === 'poc' && (
        <div className="space-y-3 text-xs">
          <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2 shadow-2xs flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex items-center gap-2.5 flex-1 min-w-[260px]">
              <span className="text-sm font-bold text-slate-900 shrink-0">PoC 索引</span>
              <span className="h-4 w-px bg-slate-200 shrink-0" aria-hidden="true" />
              <div className="relative flex-1 max-w-md">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={pocQuery}
                  onChange={(e) => {
                    setPocQuery(e.target.value);
                    setPocPage(1);
                  }}
                  placeholder={`检索 ${(pocData?.stats.totalPocs ?? 59412).toLocaleString()} 条公开 PoC（输入 CVE 编号 / 组件）...`}
                  className="w-full pl-8 pr-3 py-1.5 bg-slate-50 border border-slate-200/90 rounded-lg text-slate-800 focus:outline-none focus:bg-white focus:border-indigo-400"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => {
                  setPocSource('');
                  setPocPage(1);
                }}
                className={`px-2.5 py-1 rounded-lg font-medium cursor-pointer ${
                  !pocSource
                    ? 'bg-indigo-600 text-white shadow-2xs'
                    : 'bg-slate-50 border border-slate-200/80 text-slate-600 hover:text-indigo-700'
                }`}
              >
                全部
              </button>
              {(pocData?.stats.sources || []).map((s) => (
                <button
                  key={s.source}
                  type="button"
                  onClick={() => {
                    setPocSource(pocSource === s.source ? '' : s.source);
                    setPocPage(1);
                  }}
                  className={`px-2.5 py-1 rounded-lg font-medium cursor-pointer ${
                    pocSource === s.source
                      ? 'bg-indigo-600 text-white shadow-2xs'
                      : 'bg-slate-50 border border-slate-200/80 text-slate-600 hover:text-indigo-700'
                  }`}
                >
                  {s.source}
                </button>
              ))}
              <select
                value={pocSort}
                onChange={(e) => {
                  setPocSort(e.target.value as any);
                  setPocPage(1);
                }}
                className="px-2.5 py-1 bg-white border border-slate-200/90 rounded-lg text-slate-700"
              >
                <option value="recommended">默认推荐</option>
                <option value="stars">Stars 最高</option>
                <option value="latest">最新披露</option>
                <option value="cvss">CVSS 最高</option>
              </select>
            </div>
          </div>

          <section className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            {pocLoading ? (
              <div className="h-64 animate-pulse bg-slate-50" />
            ) : !(pocData?.items || []).length ? (
              <div className="p-12 text-center text-slate-400">未找到匹配的公开 PoC</div>
            ) : (
              <>
                <div className="divide-y divide-slate-100">
                  {pocData!.items.map((p) => {
                    const href = safeExternalUrl(p.url || '');
                    return (
                      <div key={p.id} className="px-5 py-3.5 hover:bg-slate-50/70 flex items-start justify-between gap-3">
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                            <button
                              type="button"
                              onClick={() => onOpenCveDetail(p.cve_id)}
                              className="font-mono font-semibold text-indigo-600 hover:underline cursor-pointer"
                            >
                              {p.cve_id}
                            </button>
                            {p.severity && <SeverityBadge severity={p.severity as any} compact />}
                            {p.is_kev === 1 && <KevBadge />}
                            <span className="text-slate-500">{p.source}</span>
                            {p.stars > 0 && (
                              <span className="inline-flex items-center gap-0.5 font-mono text-amber-600 font-semibold">
                                <Star className="w-3 h-3 fill-amber-400 text-amber-500" />
                                {p.stars}
                              </span>
                            )}
                            {p.published_date && <span className="text-slate-400 font-mono">{p.published_date}</span>}
                            {onStartSoarIncident && (
                              <button
                                type="button"
                                disabled={soarBusyKey === `poc_${p.id}`}
                                onClick={() => handleTriggerSoar(`poc_${p.id}`, p.cve_id, p.poc_title || p.vuln_title || p.cve_id)}
                                className="ml-auto px-2 py-0.5 rounded-md bg-rose-50 text-rose-700 border border-rose-200/80 hover:bg-rose-100 text-[10.5px] font-semibold cursor-pointer disabled:opacity-50"
                              >
                                {soarBusyKey === `poc_${p.id}` ? '立案中...' : 'SOAR 处置'}
                              </button>
                            )}
                          </div>
                          <div className="text-sm font-medium text-slate-900 leading-snug">
                            {href ? (
                              <a
                                href={href}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="hover:text-indigo-600 inline-flex items-baseline gap-1"
                              >
                                <span>{p.poc_title || p.vuln_title || p.cve_id}</span>
                                <ExternalLink className="w-3 h-3 text-slate-400 shrink-0" />
                              </a>
                            ) : (
                              <span>{p.poc_title || p.vuln_title || p.cve_id}</span>
                            )}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
                {pocData?.totalPages && pocData.totalPages > 1 && (
                  <div className="px-5 py-2.5 border-t border-slate-100 flex items-center justify-between text-slate-500">
                    <span className="font-mono text-[11px]">
                      {pocData.page} / {pocData.totalPages.toLocaleString()} 页 · 共 {(pocData.total ?? 0).toLocaleString()} 条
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
          </section>
        </div>
      )}

      {/* ==================== 6. 国内 SRC 情报 (VulnHOT /src-intel) ==================== */}
      {section === 'src' && (
        <div className="space-y-3 text-xs">
          {/* Header + 4-tab bar matching VulnHOT 国内 SRC 情报 */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-5 pt-4 pb-3 flex flex-wrap items-baseline justify-between gap-2 border-b border-slate-100">
              <div className="flex flex-wrap items-baseline gap-2.5">
                <h2 className="text-base font-bold text-slate-900">国内 SRC 情报</h2>
                <span className="text-[11px] text-slate-400">
                  {srcData?.scheduleNote || '每天 09:00 与 15:00 各抓取一次'}
                </span>
              </div>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={srcQuery}
                  onChange={(e) => setSrcQuery(e.target.value)}
                  placeholder="搜索厂商、SRC 名称或行业..."
                  className="pl-8 pr-3 py-1 bg-slate-50 border border-slate-200/90 rounded-lg text-slate-700 focus:outline-none focus:bg-white focus:border-indigo-400 w-56"
                />
              </div>
            </div>

            <div className="px-5 py-2.5 flex flex-wrap items-center justify-between gap-2 bg-slate-50/40">
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    { id: 'changes', label: '最新变化', count: srcData?.counts.changes ?? 0 },
                    { id: 'butian', label: '补天专属', count: srcData?.counts.butian ?? 0 },
                    { id: 'vulbox', label: '漏洞盒子', count: srcData?.counts.vulbox ?? 0 },
                    { id: 'self', label: '自建 SRC', count: srcData?.counts.self ?? 0 },
                  ] as const
                ).map((t) => {
                  const active = srcTab === t.id;
                  return (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => {
                        setSrcTab(t.id);
                        if (t.id !== 'self') setSrcIndustry('');
                      }}
                      className={`px-3 py-1.5 rounded-lg font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                        active
                          ? 'bg-indigo-600 text-white shadow-2xs'
                          : 'bg-white border border-slate-200/80 text-slate-600 hover:text-indigo-700 hover:border-indigo-200'
                      }`}
                    >
                      <span>{t.label}</span>
                      <span
                        className={`text-[11px] font-mono px-1.5 py-0.2 rounded-full ${
                          active ? 'bg-white/20 text-white' : 'bg-slate-100 text-slate-500'
                        }`}
                      >
                        {t.count}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Industry filter pills for 自建 SRC */}
            {srcTab === 'self' && (srcData?.industries || []).length > 0 && (
              <div className="px-5 py-2 border-t border-slate-100 flex flex-wrap items-center gap-1.5 bg-white">
                <button
                  type="button"
                  onClick={() => setSrcIndustry('')}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer ${
                    !srcIndustry
                      ? 'bg-indigo-50 text-indigo-700 border border-indigo-200'
                      : 'text-slate-500 hover:bg-slate-100'
                  }`}
                >
                  全部行业
                </button>
                {srcData!.industries.map((ind) => (
                  <button
                    key={ind.name}
                    type="button"
                    onClick={() => setSrcIndustry(srcIndustry === ind.name ? '' : ind.name)}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer ${
                      srcIndustry === ind.name
                        ? 'bg-indigo-50 text-indigo-700 border border-indigo-200'
                        : 'text-slate-600 hover:bg-slate-100'
                    }`}
                  >
                    {ind.name}
                    <span className="ml-1 text-slate-400 font-mono">{ind.count}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Content List */}
          <section className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            {srcLoading ? (
              <div className="h-64 animate-pulse bg-slate-50" />
            ) : srcTab === 'changes' ? (
              !(srcData?.events || []).length ? (
                <div className="p-12 text-center text-slate-400">暂无 SRC 变更记录</div>
              ) : (
                <div className="divide-y divide-slate-100">
                  {srcData!.events.map((ev) => {
                    const href = safeExternalUrl(ev.url);
                    const badgeCls =
                      ev.kind === 'new'
                        ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                        : ev.kind === 'gone'
                          ? 'bg-rose-50 text-rose-700 border-rose-200'
                          : 'bg-amber-50 text-amber-700 border-amber-200';
                    const badgeText = ev.kind === 'new' ? '上线' : ev.kind === 'gone' ? '下线' : '变更';
                    const dt = ev.created_at ? new Date(ev.created_at) : null;
                    const timeStr =
                      dt && !Number.isNaN(dt.getTime())
                        ? `${String(dt.getMonth() + 1).padStart(2, '0')}-${String(dt.getDate()).padStart(2, '0')} ${String(dt.getHours()).padStart(2, '0')}:${String(dt.getMinutes()).padStart(2, '0')}`
                        : '';
                    return (
                      <div
                        key={ev.id}
                        className="px-5 py-3 hover:bg-slate-50/70 flex flex-wrap items-center justify-between gap-2"
                      >
                        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                          <span
                            className={`px-2 py-0.5 rounded-md border text-[11px] font-semibold shrink-0 ${badgeCls}`}
                          >
                            {badgeText}
                          </span>
                          {href ? (
                            <a
                              href={href}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="font-semibold text-slate-900 hover:text-indigo-600 inline-flex items-center gap-1 truncate"
                            >
                              <span className="truncate">{ev.name}</span>
                              <ExternalLink className="w-3 h-3 text-slate-400 shrink-0" />
                            </a>
                          ) : (
                            <span className="font-semibold text-slate-900 truncate">{ev.name}</span>
                          )}
                          <span className="text-[11px] text-slate-500">
                            {ev.source_label}
                            {ev.change_summary ? ` · ${ev.change_summary}` : ''}
                          </span>
                        </div>
                        <span className="text-[11px] font-mono text-slate-400 shrink-0">{timeStr}</span>
                      </div>
                    );
                  })}
                </div>
              )
            ) : !(srcData?.projects || []).length ? (
              <div className="p-12 text-center text-slate-400">暂无匹配的 SRC 项目</div>
            ) : (
              <div className="divide-y divide-slate-100">
                {srcData!.projects.map((proj) => {
                  const href = safeExternalUrl(proj.url);
                  const isOpen = proj.status === 'open';
                  const hasReward = proj.reward_min != null || proj.reward_max != null;
                  return (
                    <div
                      key={proj.id}
                      className="px-5 py-3.5 hover:bg-slate-50/70 flex flex-wrap items-center justify-between gap-3"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-semibold border ${
                              isOpen
                                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                : 'bg-slate-100 text-slate-500 border-slate-200'
                            }`}
                          >
                            {isOpen ? '收录中' : '已关闭'}
                          </span>
                          {href ? (
                            <a
                              href={href}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-sm font-semibold text-slate-900 hover:text-indigo-600 inline-flex items-center gap-1"
                            >
                              <span>{proj.name}</span>
                              <ExternalLink className="w-3 h-3 text-slate-400 shrink-0" />
                            </a>
                          ) : (
                            <span className="text-sm font-semibold text-slate-900">{proj.name}</span>
                          )}
                          {proj.industry && (
                            <span className="px-2 py-0.5 rounded-full bg-indigo-50 text-indigo-700 text-[10px] font-medium">
                              {proj.industry}
                            </span>
                          )}
                          {proj.is_new && (
                            <span className="px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-200 text-[10px] font-semibold">
                              NEW
                            </span>
                          )}
                        </div>
                        {proj.note && (
                          <p className="text-[11px] text-slate-500 line-clamp-1">{proj.note}</p>
                        )}
                      </div>
                      <div className="flex items-center gap-3 shrink-0">
                        {hasReward && (
                          <span className="font-mono text-xs font-semibold text-indigo-700 bg-indigo-50/70 px-2.5 py-1 rounded-lg border border-indigo-100">
                            ¥{proj.reward_min ?? 0} ~ ¥{proj.reward_max ?? 0}
                          </span>
                        )}
                        {href && (
                          <a
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-[11px] font-medium text-slate-500 hover:text-indigo-600"
                          >
                            访问 SRC
                          </a>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
};
