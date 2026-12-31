import React, { useEffect, useMemo, useState } from 'react';
import {
  Building2,
  Calendar,
  ChevronLeft,
  ChevronRight,
  Filter,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
  Terminal,
  Wrench,
  Globe,
} from 'lucide-react';
import { fetchVendors, fetchVulnerabilities, type VulnListSummary } from '../api';
import type { Severity, TimeRange, VendorSummary, VulnFilterState, VulnerabilityItem } from '../types';
import { KevBadge, SeverityBadge } from './SeverityBadge';

interface VulnLibraryViewProps {
  filters: VulnFilterState;
  onChangeFilters: (next: VulnFilterState) => void;
  onOpenDetail: (cveId: string) => void;
  mode?: 'all' | 'exploits';
}

const SEVERITIES: Array<{ key: Severity; label: string }> = [
  { key: 'CRITICAL', label: '超危' },
  { key: 'HIGH', label: '高危' },
  { key: 'MEDIUM', label: '中危' },
  { key: 'LOW', label: '低危' },
];

const TIME_QUICK_FILTERS: Array<{ key?: TimeRange; label: string }> = [
  { key: undefined, label: '全部时间' },
  { key: 'day', label: '日' },
  { key: 'week', label: '周' },
  { key: 'month', label: '月' },
  { key: 'year', label: '年度' },
];

const CURRENT_YEAR = new Date().getFullYear();
const YEARS_LIST = Array.from({ length: CURRENT_YEAR - 1999 + 1 }, (_, i) => CURRENT_YEAR - i);
const MONTHS_LIST = Array.from({ length: 12 }, (_, i) => 12 - i);

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function getMonthRange(year: number, month: number): { from: string; to: string } {
  const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  return {
    from: `${year}-${pad2(month)}-01`,
    to: `${year}-${pad2(month)}-${pad2(lastDay)}`,
  };
}

interface WeekOption {
  key: string;
  weekNum: number;
  from: string;
  to: string;
  label: string;
}

function buildWeeksForYear(year: number): WeekOption[] {
  const weeks: WeekOption[] = [];
  // Start from the Monday of week 1 (first Monday on or before Jan 4)
  const jan4 = new Date(Date.UTC(year, 0, 4));
  const jan4Dow = (jan4.getUTCDay() + 6) % 7; // Mon=0 .. Sun=6
  const start = new Date(jan4.getTime() - jan4Dow * 86400000);
  const today = new Date();
  const maxDate =
    year === today.getUTCFullYear()
      ? new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate()))
      : new Date(Date.UTC(year, 11, 31));

  let cur = start;
  let w = 1;
  while (cur <= maxDate && w <= 53) {
    const end = new Date(cur.getTime() + 6 * 86400000);
    const from = `${cur.getUTCFullYear()}-${pad2(cur.getUTCMonth() + 1)}-${pad2(cur.getUTCDate())}`;
    const to = `${end.getUTCFullYear()}-${pad2(end.getUTCMonth() + 1)}-${pad2(end.getUTCDate())}`;
    weeks.push({
      key: `${year}-W${pad2(w)}`,
      weekNum: w,
      from,
      to,
      label: `第 ${w} 周 (${from.slice(5)} ~ ${to.slice(5)})`,
    });
    cur = new Date(cur.getTime() + 7 * 86400000);
    w += 1;
  }
  return weeks.reverse();
}

const ECOSYSTEMS = [
  'General / CNA',
  'Maven',
  'PyPI',
  'npm',
  'Packagist',
  'Go',
  'crates.io',
  'NuGet',
  'RubyGems',
];

const POC_SOURCES = [
  { value: 'CISA KEV', label: 'Tier 1: CISA KEV在野利用' },
  { value: 'Nuclei', label: 'Tier 2: Nuclei检测模板' },
  { value: 'Exploit-DB', label: 'Tier 2: Exploit-DB验证利用' },
  { value: 'PoC-in-GitHub', label: 'Tier 3: PoC-in-GitHub' },
];

export const VulnLibraryView: React.FC<VulnLibraryViewProps> = ({
  filters,
  onChangeFilters,
  onOpenDetail,
  mode = 'all',
}) => {
  const [items, setItems] = useState<VulnerabilityItem[]>([]);
  const [total, setTotal] = useState(0);
  const [summary, setSummary] = useState<VulnListSummary>({
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    kev: 0,
    exploitable: 0,
  });
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [localQ, setLocalQ] = useState(filters.q || '');
  const [vendorOptions, setVendorOptions] = useState<VendorSummary[]>([]);
  const [showAdvancedFilters, setShowAdvancedFilters] = useState(false);

  // Explicit sub-period selectors for Day / Week / Month / Year
  const todayIso = new Date().toISOString().slice(0, 10);
  const [selectedDay, setSelectedDay] = useState(todayIso);
  const [selectedYear, setSelectedYear] = useState(CURRENT_YEAR);
  const [selectedMonth, setSelectedMonth] = useState(new Date().getMonth() + 1);
  const [selectedWeekKey, setSelectedWeekKey] = useState(() => {
    const initialWeeks = buildWeeksForYear(CURRENT_YEAR);
    return initialWeeks[0]?.key || `${CURRENT_YEAR}-W01`;
  });
  const [loadError, setLoadError] = useState<string | null>(null);
  const [retryNonce, setRetryNonce] = useState(0);

  const weeksInYear = useMemo(() => buildWeeksForYear(selectedYear), [selectedYear]);

  const applyTimeMode = (nextRange?: TimeRange) => {
    if (!nextRange) {
      onChangeFilters({ ...filters, range: undefined, date_from: undefined, date_to: undefined, page: 1 });
      return;
    }
    if (nextRange === 'day') {
      onChangeFilters({ ...filters, range: 'day', date_from: selectedDay, date_to: selectedDay, page: 1 });
    } else if (nextRange === 'week') {
      const weeks = buildWeeksForYear(selectedYear);
      const picked = weeks.find((w) => w.key === selectedWeekKey) || weeks[0];
      if (picked) {
        setSelectedWeekKey(picked.key);
        onChangeFilters({ ...filters, range: 'week', date_from: picked.from, date_to: picked.to, page: 1 });
      }
    } else if (nextRange === 'month') {
      const { from, to } = getMonthRange(selectedYear, selectedMonth);
      onChangeFilters({ ...filters, range: 'month', date_from: from, date_to: to, page: 1 });
    } else if (nextRange === 'year') {
      onChangeFilters({
        ...filters,
        range: 'year',
        date_from: `${selectedYear}-01-01`,
        date_to: `${selectedYear}-12-31`,
        page: 1,
      });
    }
  };

  useEffect(() => {
    fetchVendors()
      .then((res) => {
        const named = res.vendors.filter(
          (v) => v.vendor && !['unknown', 'n/a', 'unspecified'].includes(v.vendor.trim().toLowerCase())
        );
        setVendorOptions(named);
      })
      .catch(() => {});
  }, []);

  const hotVendors = useMemo(() => vendorOptions.slice(0, 10), [vendorOptions]);

  useEffect(() => {
    setLocalQ(filters.q || '');
  }, [filters.q]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setLoadError(null);
    const effectiveFilters: VulnFilterState =
      mode === 'exploits' ? { ...filters, has_public_exploit: true } : filters;

    fetchVulnerabilities(effectiveFilters)
      .then((res) => {
        if (!active) return;
        setItems(res.items);
        setTotal(res.total);
        if (res.summary) setSummary(res.summary);
        setTotalPages(Math.max(1, res.totalPages));
      })
      .catch((err) => {
        if (!active) return;
        setLoadError(err instanceof Error ? err.message : '漏洞列表加载失败');
        setItems([]);
        setTotal(0);
        setSummary({ total: 0, critical: 0, high: 0, medium: 0, low: 0, kev: 0, exploitable: 0 });
        setTotalPages(1);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [filters, mode, retryNonce]);

  const toggleSeverity = (sev: Severity) => {
    const current = (filters.severity || '').split(',').filter(Boolean);
    const next = current.includes(sev) ? current.filter((s) => s !== sev) : [...current, sev];
    onChangeFilters({ ...filters, severity: next.join(','), page: 1 });
  };

  const selectedSevs = (filters.severity || '').split(',').filter(Boolean);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onChangeFilters({ ...filters, q: localQ.trim(), page: 1 });
  };

  const resetAll = () => {
    setLocalQ('');
    onChangeFilters({
      page: 1,
      pageSize: 15,
      sort: 'published_desc',
      has_public_exploit: mode === 'exploits' ? true : undefined,
    });
  };

  const hasActiveFilters = Boolean(
    filters.q ||
      filters.severity ||
      filters.is_kev ||
      (mode !== 'exploits' && filters.has_public_exploit) ||
      filters.is_remotely_exploitable ||
      filters.is_solvable ||
      filters.poc_source ||
      filters.ecosystem ||
      filters.vendor ||
      filters.range ||
      filters.date_from ||
      filters.date_to ||
      filters.cvss_min ||
      filters.venn_region
  );

  return (
    <div className="space-y-4">
      {/* Aliyun AVD Style Faceted Search & Filter Card */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
        <form onSubmit={handleSearchSubmit} className="flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={localQ}
              onChange={(e) => setLocalQ(e.target.value)}
              placeholder="搜索 CVE-ID、厂商、组件名或 CWE..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100 transition-all"
            />
          </div>
          <button
            type="submit"
            className="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold rounded-lg shadow-2xs transition-colors cursor-pointer"
          >
            检索
          </button>
          <button
            type="button"
            onClick={() => setShowAdvancedFilters((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border transition-colors cursor-pointer ${
              showAdvancedFilters
                ? 'bg-indigo-50 border-indigo-200 text-indigo-700'
                : 'bg-white border-slate-200 text-slate-600 hover:bg-slate-50'
            }`}
          >
            <Filter className="w-3.5 h-3.5" />
            {showAdvancedFilters ? '收起筛选' : '高级筛选'}
          </button>
          {hasActiveFilters && (
            <button
              type="button"
              onClick={resetAll}
              className="inline-flex items-center gap-1 px-3 py-2 bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-medium rounded-lg transition-colors cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              重置
            </button>
          )}
        </form>

        {loadError && (
          <div className="bg-rose-50 border border-rose-200 text-rose-700 rounded-lg px-3.5 py-2 text-xs flex items-center justify-between gap-2">
            <span>漏洞列表加载失败：{loadError}</span>
            <button
              type="button"
              onClick={() => setRetryNonce((n) => n + 1)}
              className="px-2.5 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer"
            >
              重新加载
            </button>
          </div>
        )}

        {/* Time Range + Quick Sort Row (Always Visible) */}
        <div className="space-y-2.5 pt-2.5 border-t border-slate-100 text-xs">
          {/* Row 1: Time quick buttons + specific Day/Week/Month/Year picker */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-slate-400 font-medium flex items-center gap-1 mr-0.5">
                <Calendar className="w-3.5 h-3.5" /> 时间:
              </span>
              <div className="inline-flex items-center bg-slate-100 p-0.5 rounded-lg">
                {TIME_QUICK_FILTERS.map((t) => {
                  const active = filters.range === t.key;
                  return (
                    <button
                      key={t.label}
                      type="button"
                      onClick={() => applyTimeMode(t.key)}
                      className={`px-2.5 py-1 rounded-md font-semibold transition-all cursor-pointer ${
                        active
                          ? 'bg-indigo-600 text-white shadow-2xs'
                          : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {t.label}
                    </button>
                  );
                })}
              </div>

              {/* Specific Day Picker */}
              {filters.range === 'day' && (
                <input
                  type="date"
                  min="1999-01-01"
                  max="2026-12-31"
                  value={selectedDay}
                  onChange={(e) => {
                    const val = e.target.value;
                    if (!val) return;
                    setSelectedDay(val);
                    onChangeFilters({ ...filters, range: 'day', date_from: val, date_to: val, page: 1 });
                  }}
                  className="px-2.5 py-1 rounded-md border border-indigo-200 bg-indigo-50/50 text-indigo-800 font-mono font-semibold focus:outline-none focus:border-indigo-500"
                />
              )}

              {/* Specific Week Picker (Year + Week of Year) */}
              {filters.range === 'week' && (
                <div className="inline-flex items-center gap-1.5">
                  <select
                    value={selectedYear}
                    onChange={(e) => {
                      const yr = Number(e.target.value);
                      setSelectedYear(yr);
                      const weeks = buildWeeksForYear(yr);
                      const first = weeks[0];
                      if (first) {
                        setSelectedWeekKey(first.key);
                        onChangeFilters({ ...filters, range: 'week', date_from: first.from, date_to: first.to, page: 1 });
                      }
                    }}
                    className="px-2 py-1 rounded-md border border-indigo-200 bg-indigo-50/50 text-indigo-800 font-semibold focus:outline-none focus:border-indigo-500"
                  >
                    {YEARS_LIST.map((y) => (
                      <option key={y} value={y}>{y} 年</option>
                    ))}
                  </select>
                  <select
                    value={selectedWeekKey}
                    onChange={(e) => {
                      const key = e.target.value;
                      setSelectedWeekKey(key);
                      const picked = weeksInYear.find((w) => w.key === key);
                      if (picked) {
                        onChangeFilters({ ...filters, range: 'week', date_from: picked.from, date_to: picked.to, page: 1 });
                      }
                    }}
                    className="px-2.5 py-1 rounded-md border border-indigo-200 bg-indigo-50/50 text-indigo-800 font-mono font-semibold focus:outline-none focus:border-indigo-500"
                  >
                    {weeksInYear.map((w) => (
                      <option key={w.key} value={w.key}>{w.label}</option>
                    ))}
                  </select>
                </div>
              )}

              {/* Specific Month Picker (Year + Month) */}
              {filters.range === 'month' && (
                <div className="inline-flex items-center gap-1.5">
                  <select
                    value={selectedYear}
                    onChange={(e) => {
                      const yr = Number(e.target.value);
                      setSelectedYear(yr);
                      const { from, to } = getMonthRange(yr, selectedMonth);
                      onChangeFilters({ ...filters, range: 'month', date_from: from, date_to: to, page: 1 });
                    }}
                    className="px-2 py-1 rounded-md border border-indigo-200 bg-indigo-50/50 text-indigo-800 font-semibold focus:outline-none focus:border-indigo-500"
                  >
                    {YEARS_LIST.map((y) => (
                      <option key={y} value={y}>{y} 年</option>
                    ))}
                  </select>
                  <select
                    value={selectedMonth}
                    onChange={(e) => {
                      const m = Number(e.target.value);
                      setSelectedMonth(m);
                      const { from, to } = getMonthRange(selectedYear, m);
                      onChangeFilters({ ...filters, range: 'month', date_from: from, date_to: to, page: 1 });
                    }}
                    className="px-2.5 py-1 rounded-md border border-indigo-200 bg-indigo-50/50 text-indigo-800 font-semibold focus:outline-none focus:border-indigo-500"
                  >
                    {MONTHS_LIST.map((m) => (
                      <option key={m} value={m}>{pad2(m)} 月</option>
                    ))}
                  </select>
                </div>
              )}

              {/* Specific Year Picker */}
              {filters.range === 'year' && (
                <select
                  value={selectedYear}
                  onChange={(e) => {
                    const yr = Number(e.target.value);
                    setSelectedYear(yr);
                    onChangeFilters({
                      ...filters,
                      range: 'year',
                      date_from: `${yr}-01-01`,
                      date_to: `${yr}-12-31`,
                      page: 1,
                    });
                  }}
                  className="px-2.5 py-1 rounded-md border border-indigo-200 bg-indigo-50/50 text-indigo-800 font-semibold focus:outline-none focus:border-indigo-500"
                >
                  {YEARS_LIST.map((y) => (
                    <option key={y} value={y}>{y} 年度</option>
                  ))}
                </select>
              )}

              {/* Active exact date range badge */}
              {filters.date_from && filters.date_to && (
                <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-600 font-mono text-[11px]">
                  {filters.date_from === filters.date_to
                    ? filters.date_from
                    : `${filters.date_from} ~ ${filters.date_to}`}
                </span>
              )}
            </div>

            {/* Quick Sort */}
            <select
              value={filters.sort || 'published_desc'}
              onChange={(e) => onChangeFilters({ ...filters, sort: e.target.value, page: 1 })}
              className="px-2.5 py-1 rounded-md border border-slate-200 bg-white text-slate-700 focus:outline-none focus:border-indigo-500"
            >
              <option value="published_desc">按披露日期最新</option>
              <option value="updated_desc">按更新日期最新</option>
              <option value="cvss_desc">按CVSS评分降序</option>
              <option value="epss_desc">按EPSS概率降序</option>
            </select>
          </div>

          {/* Collapsible Advanced Filters (Vendor + Severity + Threat Intel + PoC/OSV) */}
          {showAdvancedFilters && (
            <div className="space-y-2.5 pt-2.5 border-t border-slate-100">
              {/* Vendor selector + Hot vendor quick chips */}
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-slate-400 font-medium flex items-center gap-1 mr-0.5">
                  <Building2 className="w-3.5 h-3.5" /> 厂商:
                </span>
                <select
                  value={filters.vendor || ''}
                  onChange={(e) =>
                    onChangeFilters({ ...filters, vendor: e.target.value || undefined, page: 1 })
                  }
                  className="px-2.5 py-1 rounded-md border border-slate-200 bg-white text-slate-700 font-medium focus:outline-none focus:border-indigo-500 max-w-[180px]"
                >
                  <option value="">全部厂商</option>
                  {vendorOptions.slice(0, 80).map((v) => (
                    <option key={v.vendor} value={v.vendor}>
                      {v.vendor} ({v.total.toLocaleString()})
                    </option>
                  ))}
                </select>
                {hotVendors.map((v) => {
                  const active = filters.vendor === v.vendor;
                  return (
                    <button
                      key={v.vendor}
                      type="button"
                      onClick={() =>
                        onChangeFilters({
                          ...filters,
                          vendor: active ? undefined : v.vendor,
                          page: 1,
                        })
                      }
                      className={`px-2 py-1 rounded-md font-medium border transition-colors cursor-pointer ${
                        active
                          ? 'bg-indigo-600 text-white border-indigo-600'
                          : 'bg-slate-50 text-slate-600 border-slate-200/80 hover:border-indigo-300 hover:bg-white'
                      }`}
                    >
                      {v.vendor.replace(' Corporation', '').replace(' Software Foundation', '')}
                    </button>
                  );
                })}
              </div>

              {/* Multi-Facet Filters (Severity / Intel / PoC / Ecosystem) */}
              <div className="flex flex-wrap items-center gap-y-2 gap-x-3">
                <div className="flex items-center gap-1.5">
                  <span className="text-slate-400 font-medium">等级:</span>
                  {SEVERITIES.map((s) => {
                    const active = selectedSevs.includes(s.key);
                    return (
                      <button
                        key={s.key}
                        onClick={() => toggleSeverity(s.key)}
                        className={`px-2.5 py-1 rounded-md font-medium border transition-colors cursor-pointer ${
                          active
                            ? 'bg-indigo-600 text-white border-indigo-600'
                            : 'bg-white text-slate-600 border-slate-200 hover:border-indigo-300'
                        }`}
                      >
                        {s.label}
                      </button>
                    );
                  })}
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    onClick={() => onChangeFilters({ ...filters, is_kev: !filters.is_kev, page: 1 })}
                    className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md font-medium border transition-colors cursor-pointer ${
                      filters.is_kev
                        ? 'bg-rose-600 text-white border-rose-600'
                        : 'bg-white text-slate-600 border-slate-200 hover:border-rose-300'
                    }`}
                  >
                    <ShieldAlert className="w-3.5 h-3.5" />
                    CISA KEV
                  </button>
                  {mode !== 'exploits' && (
                    <button
                      onClick={() =>
                        onChangeFilters({
                          ...filters,
                          has_public_exploit: !filters.has_public_exploit,
                          page: 1,
                        })
                      }
                      className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md font-medium border transition-colors cursor-pointer ${
                        filters.has_public_exploit
                          ? 'bg-emerald-600 text-white border-emerald-600'
                          : 'bg-white text-slate-600 border-slate-200 hover:border-emerald-300'
                      }`}
                    >
                      <Terminal className="w-3.5 h-3.5" />
                      含公开PoC
                    </button>
                  )}
                  <button
                    onClick={() =>
                      onChangeFilters({
                        ...filters,
                        is_remotely_exploitable: !filters.is_remotely_exploitable,
                        page: 1,
                      })
                    }
                    className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md font-medium border transition-colors cursor-pointer ${
                      filters.is_remotely_exploitable
                        ? 'bg-indigo-600 text-white border-indigo-600'
                        : 'bg-white text-slate-600 border-slate-200 hover:border-indigo-300'
                    }`}
                  >
                    <Globe className="w-3.5 h-3.5" />
                    远程利用
                  </button>
                  <button
                    onClick={() =>
                      onChangeFilters({ ...filters, is_solvable: !filters.is_solvable, page: 1 })
                    }
                    className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md font-medium border transition-colors cursor-pointer ${
                      filters.is_solvable
                        ? 'bg-sky-600 text-white border-sky-600'
                        : 'bg-white text-slate-600 border-slate-200 hover:border-sky-300'
                    }`}
                  >
                    <Wrench className="w-3.5 h-3.5" />
                    已有补丁
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={filters.poc_source || ''}
                    onChange={(e) =>
                      onChangeFilters({ ...filters, poc_source: e.target.value || undefined, page: 1 })
                    }
                    className="px-2.5 py-1 rounded-md border border-slate-200 bg-white text-slate-700 focus:outline-none focus:border-indigo-500"
                  >
                    <option value="">全部PoC证据源</option>
                    {POC_SOURCES.map((p) => (
                      <option key={p.value} value={p.value}>
                        {p.label}
                      </option>
                    ))}
                  </select>

                  <select
                    value={filters.ecosystem || ''}
                    onChange={(e) =>
                      onChangeFilters({ ...filters, ecosystem: e.target.value || undefined, page: 1 })
                    }
                    className="px-2.5 py-1 rounded-md border border-slate-200 bg-white text-slate-700 focus:outline-none focus:border-indigo-500"
                  >
                    <option value="">全部生态 (OSV)</option>
                    {ECOSYSTEMS.map((eco) => (
                      <option key={eco} value={eco}>
                        {eco}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Active context chips (Vendor / Venn Region) */}
        {(filters.vendor || filters.venn_region) && (
          <div className="flex flex-wrap items-center gap-2 text-xs pt-1">
            {filters.vendor && (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-indigo-50 text-indigo-700 font-medium">
                厂商筛选：{filters.vendor}
                <button
                  onClick={() => onChangeFilters({ ...filters, vendor: undefined, page: 1 })}
                  className="hover:text-indigo-900 font-bold cursor-pointer"
                >
                  ×
                </button>
              </span>
            )}
            {filters.venn_region && (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-purple-50 text-purple-700 font-medium">
                <Sparkles className="w-3 h-3" />
                韦恩图下钻区域：{filters.venn_region}
                <button
                  onClick={() => onChangeFilters({ ...filters, venn_region: undefined, page: 1 })}
                  className="hover:text-purple-900 font-bold cursor-pointer"
                >
                  ×
                </button>
              </span>
            )}
          </div>
        )}
      </div>

      {/* Compact Clickable Risk Summary Strip */}
      <div className={`bg-white rounded-xl border border-slate-200/80 px-3.5 py-2 shadow-2xs flex flex-wrap items-center gap-2 text-xs transition-opacity ${loading ? 'opacity-60' : ''}`}>
        <div className="inline-flex items-center gap-1.5 pr-2.5 border-r border-slate-200">
          <span className="text-slate-400">总数</span>
          <b className="font-mono text-sm text-slate-900">{summary.total.toLocaleString()}</b>
        </div>

        {(
          [
            { key: 'CRITICAL' as Severity, label: '超危', val: summary.critical, dot: 'bg-red-600', text: 'text-red-600', activeRing: 'border-red-400 bg-red-50' },
            { key: 'HIGH' as Severity, label: '高危', val: summary.high, dot: 'bg-orange-500', text: 'text-orange-600', activeRing: 'border-orange-400 bg-orange-50' },
            { key: 'MEDIUM' as Severity, label: '中危', val: summary.medium, dot: 'bg-amber-500', text: 'text-amber-600', activeRing: 'border-amber-400 bg-amber-50' },
            { key: 'LOW' as Severity, label: '低危', val: summary.low, dot: 'bg-sky-500', text: 'text-sky-600', activeRing: 'border-sky-400 bg-sky-50' },
          ]
        ).map((card) => {
          const isSelected = selectedSevs.includes(card.key);
          return (
            <button
              key={card.key}
              type="button"
              onClick={() => toggleSeverity(card.key)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border transition-all cursor-pointer ${
                isSelected ? card.activeRing : 'border-transparent hover:bg-slate-50'
              }`}
            >
              <span className={`w-2 h-2 rounded-full ${card.dot}`} />
              <span className="text-slate-600">{card.label}</span>
              <b className={`font-mono ${card.text}`}>{card.val.toLocaleString()}</b>
            </button>
          );
        })}

        <div className="h-4 w-px bg-slate-200 hidden sm:block" />

        <button
          type="button"
          onClick={() => onChangeFilters({ ...filters, is_kev: !filters.is_kev, page: 1 })}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border transition-all cursor-pointer ${
            filters.is_kev ? 'border-rose-400 bg-rose-50' : 'border-transparent hover:bg-slate-50'
          }`}
        >
          <ShieldAlert className="w-3.5 h-3.5 text-rose-600" />
          <span className="text-slate-600">KEV</span>
          <b className="font-mono text-rose-600">{summary.kev.toLocaleString()}</b>
        </button>

        <button
          type="button"
          onClick={() =>
            mode !== 'exploits' &&
            onChangeFilters({ ...filters, has_public_exploit: !filters.has_public_exploit, page: 1 })
          }
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border transition-all ${
            mode === 'exploits' ? 'cursor-default' : 'cursor-pointer'
          } ${
            filters.has_public_exploit || mode === 'exploits'
              ? 'border-emerald-400 bg-emerald-50'
              : 'border-transparent hover:bg-slate-50'
          }`}
        >
          <Terminal className="w-3.5 h-3.5 text-emerald-600" />
          <span className="text-slate-600">PoC</span>
          <b className="font-mono text-emerald-600">{summary.exploitable.toLocaleString()}</b>
        </button>
      </div>

      {/* Results Table */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between text-xs text-slate-500">
          <span>
            共检索到 <b className="text-slate-900 font-semibold">{total.toLocaleString()}</b> 条漏洞情报
          </span>
          <span>点击任意行查看OSV版本区间与分层PoC证据链</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50/80 border-b border-slate-200/80 text-[11px] font-semibold text-slate-500 uppercase tracking-wider">
                <th className="py-3 pl-5 pr-3">CVE/AVD编号</th>
                <th className="py-3 px-3">漏洞名称与受影响组件</th>
                <th className="py-3 px-3">等级</th>
                <th className="py-3 px-3">CVSS V3/V2</th>
                <th className="py-3 px-3">EPSS概率</th>
                <th className="py-3 px-3">威胁与PoC证据</th>
                <th className="py-3 pl-3 pr-5 text-right">披露/更新</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {loading ? (
                Array.from({ length: 8 }).map((_, idx) => (
                  <tr key={idx} className="animate-pulse">
                    <td colSpan={7} className="py-4 px-5">
                      <div className="h-4 bg-slate-100 rounded w-full" />
                    </td>
                  </tr>
                ))
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-16 text-center text-slate-400">
                    未找到符合当前筛选条件的漏洞记录，请尝试放宽筛选条件。
                  </td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr
                    key={item.cve_id}
                    onClick={() => onOpenDetail(item.cve_id)}
                    className="hover:bg-indigo-50/40 cursor-pointer transition-colors"
                  >
                    <td className="py-3.5 pl-5 pr-3 whitespace-nowrap align-top">
                      <div className="font-mono font-bold text-indigo-600">{item.cve_id}</div>
                      <div className="font-mono text-[11px] text-slate-400 mt-0.5">{item.avd_id}</div>
                    </td>
                    <td className="py-3.5 px-3 max-w-[360px] align-top">
                      <div className="font-semibold text-slate-800 line-clamp-1" title={item.title}>
                        {item.title}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 mt-1 text-[11px] text-slate-500">
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 font-medium">
                          {item.vendor} · {item.product}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-500">
                          {item.ecosystem}
                        </span>
                        {item.cwe_id && (
                          <span className="font-mono text-slate-400">{item.cwe_id}</span>
                        )}
                      </div>
                    </td>
                    <td className="py-3.5 px-3 whitespace-nowrap align-top">
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td className="py-3.5 px-3 whitespace-nowrap align-top">
                      <div className="font-mono font-bold text-slate-800">
                        {item.cvss_v3_score != null ? item.cvss_v3_score.toFixed(1) : '—'}
                        <span className="text-[10px] text-slate-400 font-normal ml-1">V3</span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-400 mt-0.5">
                        {item.cvss_v2_score != null ? item.cvss_v2_score.toFixed(1) : '—'}
                        <span className="text-[10px] ml-1">V2</span>
                      </div>
                    </td>
                    <td className="py-3.5 px-3 whitespace-nowrap align-top">
                      <div className="w-24">
                        <div className="flex items-center justify-between font-mono text-[11px] font-semibold text-slate-700 mb-1">
                          <span>{(item.epss_score * 100).toFixed(1)}%</span>
                          <span className="text-slate-400 font-normal">
                            P{Math.round(item.epss_percentile * 100)}
                          </span>
                        </div>
                        <div className="h-1.5 w-full bg-slate-100 rounded-full overflow-hidden">
                          <div
                            className={`h-full rounded-full ${
                              item.epss_score >= 0.7
                                ? 'bg-red-500'
                                : item.epss_score >= 0.3
                                ? 'bg-amber-500'
                                : 'bg-indigo-500'
                            }`}
                            style={{ width: `${Math.max(4, Math.round(item.epss_score * 100))}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="py-3.5 px-3 align-top">
                      <div className="flex flex-wrap gap-1 max-w-[180px]">
                        {item.is_kev === 1 && <KevBadge />}
                        {item.sources.includes('Nuclei Templates') && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-purple-50 text-purple-700 border border-purple-200">
                            Nuclei
                          </span>
                        )}
                        {item.sources.includes('Exploit-DB') && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-amber-50 text-amber-700 border border-amber-200">
                            Exploit-DB
                          </span>
                        )}
                        {item.sources.includes('PoC-in-GitHub') && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                            GitHub PoC
                          </span>
                        )}
                        {item.poc_count === 0 && (
                          <span className="text-[11px] text-slate-400">暂无公开利用</span>
                        )}
                      </div>
                    </td>
                    <td className="py-3.5 pl-3 pr-5 text-right whitespace-nowrap align-top font-mono text-[11px]">
                      <div className="text-slate-700">{item.published_date}</div>
                      <div className="text-slate-400 mt-0.5">更 {item.updated_date}</div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="px-5 py-3.5 border-t border-slate-100 flex items-center justify-between text-xs text-slate-600">
          <span>
            第 <b>{filters.page || 1}</b> / {totalPages} 页
          </span>
          <div className="flex items-center gap-2">
            <button
              disabled={(filters.page || 1) <= 1}
              onClick={() => onChangeFilters({ ...filters, page: (filters.page || 1) - 1 })}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
            >
              <ChevronLeft className="w-3.5 h-3.5" /> 上一页
            </button>
            <button
              disabled={(filters.page || 1) >= totalPages}
              onClick={() => onChangeFilters({ ...filters, page: (filters.page || 1) + 1 })}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
            >
              下一页 <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
