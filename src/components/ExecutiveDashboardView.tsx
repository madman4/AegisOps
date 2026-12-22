import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  Database,
  ExternalLink,
  FileSearch,
  Flame,
  Lock,
  Newspaper,
  Radar,
  Search,
  Shield,
  ShieldAlert,
  Siren,
  TrendingUp,
} from 'lucide-react';
import {
  fetchAgenticSocNoiseSim,
  fetchAgenticSocTickets,
  fetchAiOverview,
  fetchAlertsOverview,
  fetchAssetBusinessProfiles,
  fetchDataBaselines,
  fetchDataSecurityOverview,
  fetchEdrExposures,
  fetchEdrOverview,
  fetchHotIntelRankings,
  fetchSecurityEvents,
  fetchSoarIncidents,
  fetchSoarOverview,
  fetchSoarWorkOrders,
  fetchSyncSources,
  fetchUnifiedAuditEvents,
  type AgenticSocNoiseRun,
  type AgenticSocTicketsResponse,
  type AssetBusinessProfile,
  type DataBaselineCheck,
  type DataSecurityOverview,
  type HotIntelResponse,
  type SecurityEventItem,
  type SoarIncidentSummary,
  type SoarOverview,
  type SoarWorkOrderLedgerItem,
  type UnifiedAuditResponse,
} from '../api';
import {
  CRITICALITY_META,
  buildProfileLookup,
  evaluateExposureRisk,
} from '../utils/exposureScoring';
import type { DataSecuritySection } from './DataSecurityView';
import type { AiGeneratedRule, DashboardData, NavTab, SyncSource, TrendPoint } from '../types';
import { safeExternalUrl } from '../utils/safeUrl';
import { SeverityBadge } from './SeverityBadge';
import { RiskOperationsStrip } from './RiskOperationsStrip';
import { RiskDetailDrawer } from './RiskDetailDrawer';

/** Builds a clamped Catmull-Rom cubic Bezier SVG path so spikes never overshoot plot bounds. */
function buildSmoothSvgPath(points: Array<{ x: number; y: number }>, minY?: number, maxY?: number): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  const clampY = (val: number) => {
    let out = val;
    if (minY !== undefined) out = Math.max(minY, out);
    if (maxY !== undefined) out = Math.min(maxY, out);
    return out;
  };
  let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[i === 0 ? i : i - 1];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[i + 2 < points.length ? i + 2 : i + 1];
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = clampY(p1.y + (p2.y - p0.y) / 6);
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = clampY(p2.y - (p3.y - p1.y) / 6);
    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

interface ExecutiveDashboardViewProps {
  dashboardData: DashboardData | null;
  onNavigate: (tab: NavTab) => void;
  onOpenDataSecurity?: (section: DataSecuritySection) => void;
  onOpenAgenticSoc?: (tab: 'command' | 'audit') => void;
  onOpenMediaConfig?: () => void;
  onOpenCveDetail: (cveId: string) => void;
  onOpenSoarIncident: (incidentId: string) => void;
  onOpenSoarWorkOrders?: () => void;
  onOpenSecurityEvents?: (subView: 'duty' | 'audit') => void;
  onStartSoarIncident: (cveId: string) => Promise<void> | void;
  onStartCustomSoarIncident?: (title: string, severity?: 'critical' | 'high' | 'medium' | 'low') => Promise<void> | void;
}

const AUDIT_SCENARIO_LABELS: Record<string, { label: string; cls: string }> = {
  data_exfiltration: { label: '数据防泄漏', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
  privilege_abuse: { label: '特权与越权', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  db_risk_op: { label: '数据库高危', cls: 'bg-purple-50 text-purple-700 border-purple-200' },
  api_security: { label: 'API 异常', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  host_intrusion: { label: '主机入侵', cls: 'bg-red-100 text-red-800 border-red-300' },
};

export const ExecutiveDashboardView: React.FC<ExecutiveDashboardViewProps> = ({
  dashboardData,
  onNavigate,
  onOpenDataSecurity,
  onOpenAgenticSoc,
  onOpenMediaConfig,
  onOpenCveDetail,
  onOpenSoarIncident,
  onOpenSoarWorkOrders,
  onOpenSecurityEvents,
  onStartSoarIncident,
  onStartCustomSoarIncident,
}) => {
  const cachedSnap = useMemo(() => {
    try {
      const raw = sessionStorage.getItem('aegisops_exec_cache_v3');
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }, []);

  const [hotIntel, setHotIntel] = useState<HotIntelResponse | null>(cachedSnap?.hotIntel || null);
  const [soarOverview, setSoarOverview] = useState<SoarOverview | null>(cachedSnap?.soarOverview || null);
  const [incidents, setIncidents] = useState<SoarIncidentSummary[]>(cachedSnap?.incidents || []);
  const [aiRules, setAiRules] = useState<AiGeneratedRule[]>(cachedSnap?.aiRules || []);
  const [sources, setSources] = useState<SyncSource[]>(cachedSnap?.sources || []);
  const [edrOverview, setEdrOverview] = useState<Record<string, any> | null>(cachedSnap?.edrOverview || null);
  const [exposures, setExposures] = useState<Array<Record<string, any>>>(cachedSnap?.exposures || []);
  const [businessProfiles, setBusinessProfiles] = useState<AssetBusinessProfile[]>(cachedSnap?.businessProfiles || []);
  const [alertStats, setAlertStats] = useState(cachedSnap?.alertStats || { channels: 0, subscriptions: 0 });
  const [socTickets, setSocTickets] = useState<AgenticSocTicketsResponse | null>(cachedSnap?.socTickets || null);
  const [socNoise, setSocNoise] = useState<AgenticSocNoiseRun | null>(cachedSnap?.socNoise || null);
  const [dscOverview, setDscOverview] = useState<DataSecurityOverview | null>(cachedSnap?.dscOverview || null);
  const [dscBaselines, setDscBaselines] = useState<DataBaselineCheck[]>(cachedSnap?.dscBaselines || []);
  const [unifiedAudit, setUnifiedAudit] = useState<UnifiedAuditResponse | null>(cachedSnap?.unifiedAudit || null);
  const [soarWorkOrders, setSoarWorkOrders] = useState<SoarWorkOrderLedgerItem[]>(cachedSnap?.soarWorkOrders || []);
  const [openSecEvents, setOpenSecEvents] = useState<SecurityEventItem[]>(cachedSnap?.openSecEvents || []);
  const [loading, setLoading] = useState(!cachedSnap);
  const [launchingCve, setLaunchingCve] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(cachedSnap?.lastSyncedAt || null);
  const [hoveredTrendIdx, setHoveredTrendIdx] = useState<number | null>(null);
  const [intelTab, setIntelTab] = useState<'hot_vulns' | 'media'>('hot_vulns');
  const [woTab, setWoTab] = useState<'soar' | 'events' | 'audit'>('soar');
  const [woPage, setWoPage] = useState(1);

  useEffect(() => {
    let active = true;
    const persistSnap = (patch: Record<string, any>) => {
      try {
        const cur = JSON.parse(sessionStorage.getItem('aegisops_exec_cache_v3') || '{}');
        sessionStorage.setItem('aegisops_exec_cache_v3', JSON.stringify({ ...cur, ...patch }));
      } catch {
        // ignore storage quota errors
      }
    };

    // Progressive non-blocking loading: fast APIs paint immediately without waiting for slower ones
    const loadAll = (initial: boolean) => {
      if (initial && !cachedSnap) setLoading(true);

      fetchSoarOverview()
        .then((soarOv) => {
          if (!active || !soarOv) return;
          setSoarOverview(soarOv);
          persistSnap({ soarOverview: soarOv });
        })
        .catch(() => {});

      fetchSoarIncidents()
        .then((soarInc) => {
          if (!active) return;
          const list = soarInc?.items || [];
          setIncidents(list);
          persistSnap({ incidents: list });
        })
        .catch(() => {});

      fetchAiOverview()
        .then((ai) => {
          if (!active) return;
          const rules = ai?.rules || [];
          setAiRules(rules);
          persistSnap({ aiRules: rules });
        })
        .catch(() => {});

      fetchSyncSources()
        .then((sync) => {
          if (!active) return;
          const srcs = sync?.sources || [];
          setSources(srcs);
          persistSnap({ sources: srcs });
        })
        .catch(() => {});

      fetchEdrOverview()
        .then((edrOv) => {
          if (!active || !edrOv) return;
          setEdrOverview(edrOv);
          persistSnap({ edrOverview: edrOv });
        })
        .catch(() => {});

      fetchEdrExposures('all')
        .then((ex) => {
          if (!active) return;
          const items = ex?.items || ex?.exposures || (Array.isArray(ex) ? ex : []);
          setExposures(items);
          persistSnap({ exposures: items });
        })
        .catch(() => {});

      fetchAssetBusinessProfiles()
        .then((bp) => {
          if (!active || !bp?.items) return;
          setBusinessProfiles(bp.items);
          persistSnap({ businessProfiles: bp.items });
        })
        .catch(() => {});

      fetchAlertsOverview()
        .then((alert) => {
          if (!active) return;
          const st = {
            channels: (alert?.channels || []).filter((c) => c.enabled).length,
            subscriptions: (alert?.subscriptions || []).filter((s) => s.enabled).length,
          };
          setAlertStats(st);
          persistSnap({ alertStats: st });
        })
        .catch(() => {});

      fetchAgenticSocTickets(366)
        .then((t) => {
          if (!active || !t) return;
          setSocTickets(t);
          persistSnap({ socTickets: t });
        })
        .catch(() => {});

      fetchAgenticSocNoiseSim(1, false)
        .then((n) => {
          if (!active || !n) return;
          setSocNoise(n);
          persistSnap({ socNoise: n });
        })
        .catch(() => {});

      fetchDataSecurityOverview()
        .then((ov) => {
          if (!active || !ov) return;
          setDscOverview(ov);
          persistSnap({ dscOverview: ov });
        })
        .catch(() => {});

      fetchDataBaselines()
        .then((bs) => {
          if (!active || !bs?.items) return;
          setDscBaselines(bs.items);
          persistSnap({ dscBaselines: bs.items });
        })
        .catch(() => {});

      fetchUnifiedAuditEvents({ status: 'all' })
        .then((ua) => {
          if (!active || !ua) return;
          setUnifiedAudit(ua);
          persistSnap({ unifiedAudit: ua });
        })
        .catch(() => {});

      fetchSoarWorkOrders({ limit: 50 })
        .then((wo) => {
          if (!active || !wo?.items) return;
          setSoarWorkOrders(wo.items);
          persistSnap({ soarWorkOrders: wo.items });
        })
        .catch(() => {});

      fetchSecurityEvents({ status: 'open' })
        .then((se) => {
          if (!active || !se?.items) return;
          setOpenSecEvents(se.items);
          persistSnap({ openSecEvents: se.items });
        })
        .catch(() => {});

      fetchHotIntelRankings({ days: 365 })
        .then((hot) => {
          if (!active || !hot) return;
          setHotIntel(hot);
          const synced = (hot?.stats as any)?.lastRefreshedAt || new Date().toISOString();
          setLastSyncedAt(synced);
          persistSnap({ hotIntel: hot, lastSyncedAt: synced });
        })
        .catch(() => {})
        .finally(() => {
          if (active && initial) setLoading(false);
        });
    };

    loadAll(true);
    // Real-time SSE subscription: immediately sync frontend whenever backend updates media/hot-intel/settings
    let es: EventSource | null = null;
    try {
      es = new EventSource('/api/hot-intel/stream');
      es.addEventListener('hot_intel_updated', () => {
        if (active) loadAll(false);
      });
    } catch {
      // fallback to polling below if EventSource unavailable
    }
    const timer = setInterval(() => loadAll(false), 180_000);
    return () => {
      active = false;
      clearInterval(timer);
      if (es) es.close();
    };
  }, []);

  const aiStageCounts = useMemo(() => {
    let discovery = 0;
    let detection = 0;
    let protection = 0;
    for (const r of aiRules) {
      if (r.rule_type === 'waf_modsec') protection += 1;
      else if (r.rule_type === 'suricata' || r.rule_type === 'sigma') detection += 1;
      else discovery += 1;
    }
    return { total: aiRules.length, discovery, detection, protection };
  }, [aiRules]);

  const marqueeEntries = useMemo(() => {
    const cveItems = (hotIntel?.rankings || []).slice(0, 6).map((item) => ({
      kind: 'cve' as const,
      key: `cve-${item.cve_id}`,
      cve: item,
    }));
    const includeMedia = hotIntel?.settings?.include_media_in_marquee !== false;
    const mediaItems = includeMedia
      ? (hotIntel?.articles || []).slice(0, 4).map((art) => ({
          kind: 'media' as const,
          key: `media-${art.id}`,
          article: art,
        }))
      : [];
    return [...cveItems, ...mediaItems];
  }, [hotIntel]);

  const topHotVulns = (hotIntel?.rankings || []).slice(0, 6);
  const activeIncidents = incidents.slice(0, 4);
  const recentArticles = (hotIntel?.articles || []).slice(0, 4);

  const openSocTicketsCount = socTickets ? Math.max(0, Number(socTickets.total || 0) - Number(socTickets.resolved || 0)) : 0;
  const keptSocIntents = useMemo(() => (socNoise?.events || []).filter((e) => e.keep), [socNoise]);
  const totalNetEventsCount = (soarOverview?.active_incidents ?? 0) + openSocTicketsCount;

  const l3l4SensitiveCount = (dscOverview?.byLevel?.L3 ?? 0) + (dscOverview?.byLevel?.L4 ?? 0);
  const sortedBaselines = useMemo(() => {
    const rank: Record<string, number> = { fail: 0, warn: 1, pass: 2 };
    return [...dscBaselines].sort((a, b) => (rank[a.status] ?? 9) - (rank[b.status] ?? 9));
  }, [dscBaselines]);
  const baselineIssuesCount = useMemo(
    () => dscBaselines.filter((b) => b.status === 'fail' || b.status === 'warn').length,
    [dscBaselines]
  );
  const topAuditEvents = useMemo(() => {
    const items = unifiedAudit?.items || [];
    const rankStatus: Record<string, number> = { open: 0, investigating: 1, resolved: 2 };
    const rankSev: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
    return [...items]
      .sort((a, b) => (rankStatus[a.status] ?? 9) - (rankStatus[b.status] ?? 9) || (rankSev[a.severity] ?? 9) - (rankSev[b.severity] ?? 9))
      .slice(0, 5);
  }, [unifiedAudit]);

  const currentYear = new Date().getFullYear();
  const yearlyIncidents = useMemo(() => {
    if (!incidents.length) return soarOverview?.total_incidents ?? 0;
    const yr = String(currentYear);
    const matched = incidents.filter((i) => i.created_at && i.created_at.startsWith(yr)).length;
    return matched || soarOverview?.total_incidents || incidents.length;
  }, [incidents, soarOverview, currentYear]);

  const edrHosts = Number(edrOverview?.hosts ?? 0);
  const edrComponents = Number(edrOverview?.components ?? 0);
  const edrPortExposures = Number(edrOverview?.exposure?.all?.ports ?? 0);
  const edrUnfixedVulns = Number(edrOverview?.vulns?.unfixed ?? 0);
  const edrFixedVulns = Number(edrOverview?.vulns?.fixed ?? 0);
  const currentWeaknesses = edrPortExposures + edrUnfixedVulns;

  const soarTotalWo = Number(soarOverview?.total_work_orders ?? 0);
  const soarVerifiedWo = Number(soarOverview?.verified_work_orders ?? 0);
  const soarProtectedWo = Number(soarOverview?.protected_work_orders ?? 0);
  const soarOverdueWo = Number(soarOverview?.overdue_work_orders ?? 0);

  const totalRemediable = soarTotalWo + edrUnfixedVulns + edrFixedVulns;
  const totalFixed = soarVerifiedWo + edrFixedVulns;
  const remediationRate =
    totalRemediable > 0
      ? Math.round((totalFixed / totalRemediable) * 1000) / 10
      : soarOverview?.overall_progress ?? 0;

  const coveredRuleCves = useMemo(
    () => new Set(aiRules.map((r) => r.cve_id).filter(Boolean)).size,
    [aiRules]
  );

  const profileLookup = useMemo(() => buildProfileLookup(businessProfiles), [businessProfiles]);
  const assessedExposures = useMemo(
    () =>
      exposures
        .map((ex) => ({ ex, risk: evaluateExposureRisk(ex, profileLookup) }))
        .sort((a, b) => b.risk.compositeScore - a.risk.compositeScore),
    [exposures, profileLookup]
  );
  const p0ExposureCount = useMemo(
    () => assessedExposures.filter((x) => x.risk.priority === 'P0').length,
    [assessedExposures]
  );
  const p0OrP1ExposureCount = useMemo(
    () => assessedExposures.filter((x) => x.risk.priority === 'P0' || x.risk.priority === 'P1').length,
    [assessedExposures]
  );
  const coreExposureCount = useMemo(
    () => assessedExposures.filter((x) => x.risk.criticality === 'core').length,
    [assessedExposures]
  );
  const maskingRatePct =
    (dscOverview?.maskingTotal ?? 0) > 0
      ? Math.round(((dscOverview?.maskingActive ?? 0) / (dscOverview?.maskingTotal ?? 1)) * 100)
      : 100;

  const trendChart = useMemo(() => {
    const pts: TrendPoint[] = (dashboardData?.trendSeries || []).slice(-30);
    if (pts.length < 2) return null;
    const W = 680;
    const H = 220;
    const padL = 56;
    const padR = 20;
    const padT = 18;
    const padB = 28;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const rawMax = Math.max(10, ...pts.map((p) => Math.max(p.totalNew, p.highCritical)));
    const maxY = Math.ceil((rawMax * 1.08) / 10) * 10;

    const xFor = (i: number) => padL + (i / (pts.length - 1)) * plotW;
    const yFor = (v: number) => padT + plotH - (v / maxY) * plotH;

    const totalCoords = pts.map((p, i) => ({ x: xFor(i), y: yFor(p.totalNew) }));
    const highCoords = pts.map((p, i) => ({ x: xFor(i), y: yFor(p.highCritical) }));
    const totalLine = buildSmoothSvgPath(totalCoords, padT, padT + plotH);
    const highLine = buildSmoothSvgPath(highCoords, padT, padT + plotH);
    const baseY = (padT + plotH).toFixed(1);
    const totalArea = `${totalLine} L ${totalCoords[totalCoords.length - 1].x.toFixed(1)} ${baseY} L ${totalCoords[0].x.toFixed(1)} ${baseY} Z`;
    const highArea = `${highLine} L ${highCoords[highCoords.length - 1].x.toFixed(1)} ${baseY} L ${highCoords[0].x.toFixed(1)} ${baseY} Z`;

    const ticks = [0, Math.round(maxY / 3), Math.round((maxY * 2) / 3), maxY];
    return {
      pts,
      W,
      H,
      padL,
      padR,
      padT,
      padB,
      plotW,
      plotH,
      ticks,
      xFor,
      yFor,
      totalCoords,
      highCoords,
      totalLine,
      highLine,
      totalArea,
      highArea,
    };
  }, [dashboardData?.trendSeries]);

  const activeTrendIdx =
    trendChart && hoveredTrendIdx !== null && hoveredTrendIdx < trendChart.pts.length
      ? hoveredTrendIdx
      : trendChart
        ? trendChart.pts.length - 1
        : null;
  const activeTrendPoint = trendChart && activeTrendIdx !== null ? trendChart.pts[activeTrendIdx] : null;

  const woMitigatedOnly = Math.max(0, soarProtectedWo - soarVerifiedWo);
  const woRemainingOpen = Math.max(0, soarTotalWo - soarVerifiedWo - woMitigatedOnly);

  const syncedClock = lastSyncedAt
    ? new Date(lastSyncedAt).toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false })
    : '';

  const [selectedRiskId, setSelectedRiskId] = useState<string | null>(null);

  return (
    <div className="space-y-4">
      {/* P0 Risk-Driven Core Operations Strip: Transparent Metrics + Top Risks + Unified Inbox */}
      <RiskOperationsStrip
        onOpenRisk={(id) => setSelectedRiskId(id)}
        onNavigate={onNavigate}
        onOpenDataSecurity={onOpenDataSecurity}
        onOpenSecurityEvents={onOpenSecurityEvents}
      />

      <RiskDetailDrawer
        riskId={selectedRiskId}
        onClose={() => setSelectedRiskId(null)}
      />

      {/* 1. Heat-Driven & Live Media Real-Time Emergency Marquee Ticker */}
      {marqueeEntries.length > 0 && (
        <div className="bg-white rounded-xl border border-rose-200/80 px-3.5 py-2 shadow-2xs flex items-center gap-3 overflow-hidden">
          <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-rose-600 text-white text-[11px] font-bold shrink-0">
            <Flame className="w-3.5 h-3.5" />
            高热应急播报
          </div>
          <div className="flex-1 overflow-hidden relative">
            <div className="animate-vuln-marquee items-center gap-6 whitespace-nowrap">
              {[...marqueeEntries, ...marqueeEntries].map((entry, idx) =>
                entry.kind === 'cve' ? (
                  <button
                    key={`${entry.key}-${idx}`}
                    onClick={() => onOpenCveDetail(entry.cve.cve_id)}
                    className="inline-flex items-center gap-2 text-xs text-slate-700 hover:text-indigo-700 cursor-pointer"
                  >
                    <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 font-mono text-[10px] font-bold">
                      应急分 {entry.cve.emergency_score}
                    </span>
                    <span className="font-mono font-bold text-slate-900">{entry.cve.cve_id}</span>
                    {entry.cve.matched_components[0] && (
                      <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                        {entry.cve.matched_components[0]}
                      </span>
                    )}
                    <span className="max-w-[260px] truncate text-slate-700 font-semibold">{entry.cve.title}</span>
                  </button>
                ) : (
                  <a
                    key={`${entry.key}-${idx}`}
                    href={safeExternalUrl(entry.article.url) || '#'}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-2 text-xs text-slate-700 hover:text-indigo-700"
                  >
                    <span className="px-1.5 py-0.5 rounded bg-slate-800 text-white text-[10px] font-bold">
                      {entry.article.source_name}
                    </span>
                    <span className="max-w-[280px] truncate text-slate-800 font-semibold">{entry.article.title}</span>
                  </a>
                )
              )}
            </div>
          </div>
        </div>
      )}

      {/* 2. 4-Dimension Progressive KPI Bar (外部威胁 -> 风险治理 -> 检测事件 -> 防护趋势质量) */}
      <div className={`grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 transition-opacity ${loading ? 'opacity-70' : ''}`}>
        <button
          onClick={() => onNavigate('hot_intel')}
          className="text-left rounded-xl border border-rose-200/70 border-t-2 border-t-rose-500 bg-gradient-to-br from-rose-50/45 via-white to-white hover:border-rose-300 px-4 py-3 shadow-2xs transition-all cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <span className="px-1.5 py-0.5 rounded bg-rose-600 text-white font-mono text-[10px] font-bold">01</span>
              <span className="text-slate-700 font-bold">外部威胁</span>
            </span>
            <Flame className="w-4 h-4 text-rose-600" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="text-2xl font-extrabold text-rose-600 font-mono tabular-nums">
              {hotIntel?.stats.p0Immediate ?? 0}
            </span>
            <span className="text-[11px] font-semibold text-slate-500">P0 高热威胁</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-400 truncate">
            全网情报 {hotIntel?.articles?.length ?? 0} 篇 · 全量 CVE {dashboardData ? dashboardData.kpis.totalVulnerabilities.toLocaleString() : '—'}
          </div>
        </button>

        <button
          onClick={() => onNavigate('edr')}
          className="text-left rounded-xl border border-amber-200/70 border-t-2 border-t-amber-500 bg-gradient-to-br from-amber-50/45 via-white to-white hover:border-amber-300 px-4 py-3 shadow-2xs transition-all cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <span className="px-1.5 py-0.5 rounded bg-amber-600 text-white font-mono text-[10px] font-bold">02</span>
              <span className="text-slate-700 font-bold">风险治理</span>
            </span>
            <Radar className="w-4 h-4 text-amber-600" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="text-2xl font-extrabold text-amber-600 font-mono tabular-nums">
              {p0OrP1ExposureCount}
            </span>
            <span className="text-[11px] font-semibold text-slate-500">网安高优暴露</span>
            <span className="text-slate-300">|</span>
            <span className="text-lg font-extrabold text-sky-700 font-mono tabular-nums">
              {dscOverview?.baselineScore ?? 100}%
            </span>
            <span className="text-[11px] text-slate-500">数安基线</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-400 truncate">
            核心资产暴露 {coreExposureCount} · 弱点 {currentWeaknesses} · L3/L4 高敏 {l3l4SensitiveCount}
          </div>
        </button>

        <button
          onClick={() => (onOpenAgenticSoc ? onOpenAgenticSoc('command') : onNavigate('agentic_soc'))}
          className="text-left rounded-xl border border-indigo-200/70 border-t-2 border-t-indigo-500 bg-gradient-to-br from-indigo-50/45 via-white to-white hover:border-indigo-300 px-4 py-3 shadow-2xs transition-all cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <span className="px-1.5 py-0.5 rounded bg-indigo-600 text-white font-mono text-[10px] font-bold">03</span>
              <span className="text-slate-700 font-bold">检测事件</span>
            </span>
            <Siren className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="text-2xl font-extrabold text-slate-900 font-mono tabular-nums">
              {totalNetEventsCount}
            </span>
            <span className="text-[11px] font-semibold text-slate-500">活跃安全事件</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-400 truncate">
            SOAR 活跃 {soarOverview?.active_incidents ?? 0} · 年累计 {yearlyIncidents}
          </div>
        </button>

        <button
          onClick={() => onNavigate('trends')}
          title={`SOAR 已闭环工单 ${soarVerifiedWo}/${soarTotalWo} · 主机已治漏洞 ${edrFixedVulns}/${edrUnfixedVulns + edrFixedVulns}`}
          className="text-left rounded-xl border border-emerald-200/70 border-t-2 border-t-emerald-500 bg-gradient-to-br from-emerald-50/45 via-white to-white hover:border-emerald-300 px-4 py-3 shadow-2xs transition-all cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <span className="px-1.5 py-0.5 rounded bg-emerald-600 text-white font-mono text-[10px] font-bold">04</span>
              <span className="text-slate-700 font-bold">防护趋势质量</span>
            </span>
            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="text-2xl font-extrabold text-emerald-600 font-mono tabular-nums">
              {remediationRate}%
            </span>
            <span className="text-[11px] font-semibold text-slate-500">修复闭环率</span>
            <span className="text-slate-300">|</span>
            <span className="text-lg font-extrabold text-purple-700 font-mono tabular-nums">
              {aiStageCounts.total}
            </span>
            <span className="text-[11px] text-slate-500">AI防线规则</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-400 truncate">
            MTTR {soarOverview?.avg_mttr_hours ?? 0}h · SLA {soarOverview?.sla_rate ?? 100}% · 数安脱敏 {maskingRatePct}%
          </div>
        </button>
      </div>

      {/* 阶段 01 · 外部威胁情报合并TAB卡片 + 网安×数安核心联动链路 */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Compact Tabbed Threat Intel & Media Card */}
        <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-4 py-2.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <span className="px-1.5 py-0.5 rounded bg-rose-600 text-white font-mono font-bold text-[10px] mr-1">
                01
              </span>
              <button
                type="button"
                onClick={() => setIntelTab('hot_vulns')}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-bold cursor-pointer transition-colors ${
                  intelTab === 'hot_vulns'
                    ? 'bg-rose-50 text-rose-700 border border-rose-200'
                    : 'text-slate-500 hover:bg-slate-100 hover:text-slate-800 border border-transparent'
                }`}
              >
                <Flame className="w-3.5 h-3.5 text-rose-600" />
                高热漏洞 TOP 6
              </button>
              <button
                type="button"
                onClick={() => setIntelTab('media')}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-bold cursor-pointer transition-colors ${
                  intelTab === 'media'
                    ? 'bg-indigo-50 text-indigo-700 border border-indigo-200'
                    : 'text-slate-500 hover:bg-slate-100 hover:text-slate-800 border border-transparent'
                }`}
              >
                <Newspaper className="w-3.5 h-3.5 text-indigo-600" />
                安全媒体情报 ({hotIntel?.articles?.length ?? 0})
              </button>
            </div>
            <div className="flex items-center gap-2.5 text-xs">
              {intelTab === 'media' && (
                <span className="hidden sm:inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                  实时{syncedClock ? ` · ${syncedClock}` : ''}
                </span>
              )}
              {intelTab === 'media' && onOpenMediaConfig && (
                <button
                  type="button"
                  onClick={onOpenMediaConfig}
                  className="text-[11px] font-medium text-slate-500 hover:text-indigo-600 cursor-pointer"
                >
                  配置源
                </button>
              )}
              <button
                type="button"
                onClick={() => onNavigate('hot_intel')}
                className="inline-flex items-center gap-1 text-[11px] font-semibold text-indigo-600 hover:underline cursor-pointer"
              >
                全部热点研判 <ArrowRight className="w-3 h-3" />
              </button>
            </div>
          </div>

          {intelTab === 'hot_vulns' ? (
            <div className="divide-y divide-slate-100 flex-1">
              {topHotVulns.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">正在加载高热企业组件漏洞排行...</div>
              ) : (
                topHotVulns.map((item, idx) => (
                  <div key={item.cve_id} className="px-4 py-2 hover:bg-slate-50/70 flex items-center gap-2 text-xs">
                    <span className="font-mono font-bold text-slate-400 shrink-0 w-5">#{idx + 1}</span>
                    <button
                      onClick={() => onOpenCveDetail(item.cve_id)}
                      className="font-mono font-bold text-indigo-700 hover:underline cursor-pointer shrink-0"
                    >
                      {item.cve_id}
                    </button>
                    <span className="shrink-0">
                      <SeverityBadge severity={item.severity as any} compact />
                    </span>
                    {item.matched_components[0] && (
                      <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold shrink-0">
                        {item.matched_components[0]}
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={() => onOpenCveDetail(item.cve_id)}
                      title={item.title}
                      className="flex-1 min-w-0 text-left truncate font-bold text-slate-900 hover:text-indigo-700 cursor-pointer"
                    >
                      {item.title}
                    </button>
                    <span
                      className="font-mono text-[11px] text-slate-400 shrink-0 tabular-nums"
                      title={`披露时间：${item.published_date ? String(item.published_date).slice(0, 10) : '未知'}`}
                    >
                      {item.published_date ? String(item.published_date).slice(0, 10) : '—'}
                    </span>
                    <span
                      className="font-mono text-[11px] font-bold text-rose-600 shrink-0"
                      title={`炒作热度 ${item.hype_score} · 利用易度 ${item.exploit_ease_score} · 媒体提及 ${item.media_mentions} 篇`}
                    >
                      应急分 {item.emergency_score}
                    </span>
                    <button
                      disabled={launchingCve === item.cve_id}
                      onClick={async () => {
                        setLaunchingCve(item.cve_id);
                        try {
                          await onStartSoarIncident(item.cve_id);
                        } finally {
                          setLaunchingCve(null);
                        }
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-semibold shrink-0 cursor-pointer disabled:opacity-50"
                    >
                      <Siren className="w-3 h-3" />
                      {launchingCve === item.cve_id ? '立案中...' : '应急'}
                    </button>
                  </div>
                ))
              )}
            </div>
          ) : (
            <div className="divide-y divide-slate-100 flex-1">
              {recentArticles.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-400">暂无媒体文章，可前往「热点情报研判」一键拉取</div>
              ) : (
                recentArticles.map((art) => {
                  const href = safeExternalUrl(art.url);
                  return (
                    <div key={art.id} className="px-4 py-2 hover:bg-slate-50/70 flex items-start justify-between gap-3 text-xs">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5 mb-0.5">
                          <span className="px-1.5 py-0.5 rounded bg-slate-800 text-white text-[10px] font-bold">
                            {art.source_name}
                          </span>
                          {art.extracted_cves.slice(0, 2).map((cve) => (
                            <button
                              key={cve}
                              onClick={() => onOpenCveDetail(cve)}
                              className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 font-mono text-[10px] font-bold cursor-pointer"
                            >
                              {cve}
                            </button>
                          ))}
                          {art.matched_components.slice(0, 2).map((c) => (
                            <span key={c} className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                              {c}
                            </span>
                          ))}
                        </div>
                        {href ? (
                          <a
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="font-semibold text-slate-800 hover:text-indigo-700 line-clamp-1 inline-flex items-center gap-1"
                          >
                            {art.title} <ExternalLink className="w-3 h-3 text-slate-400 shrink-0" />
                          </a>
                        ) : (
                          <div className="font-semibold text-slate-800 line-clamp-1">{art.title}</div>
                        )}
                      </div>
                      <span className="font-mono text-[10px] text-slate-400 whitespace-nowrap pt-0.5">
                        {new Date(art.published_at).toLocaleDateString()}
                      </span>
                    </div>
                  );
                })
              )}
            </div>
          )}
        </div>

        {/* Right: Concrete Paginated Pending Work Orders Card */}
        {(() => {
          const pendingSoarWos = soarWorkOrders.filter(
            (w) => w.status !== 'verified' && w.status !== 'exempted'
          );
          const openAuditEvents = (unifiedAudit?.items || []).filter(
            (e) => e.status === 'open' || e.status === 'investigating'
          );
          const PAGE_SIZE = 5;
          const activeListLength =
            woTab === 'soar'
              ? pendingSoarWos.length
              : woTab === 'events'
              ? openSecEvents.length
              : openAuditEvents.length;
          const totalPages = Math.max(1, Math.ceil(activeListLength / PAGE_SIZE));
          const safePage = Math.min(woPage, totalPages);
          const startIdx = (safePage - 1) * PAGE_SIZE;
          const totalAllPending = pendingSoarWos.length + openSecEvents.length + openAuditEvents.length;

          return (
            <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
              <div className="px-4 py-2.5 border-b border-slate-100 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Siren className="w-4 h-4 text-rose-600" />
                  <span className="text-sm font-bold text-slate-900">待处理工单</span>
                  <span className="px-2 py-0.5 rounded-full bg-rose-50 text-rose-700 border border-rose-200 font-mono text-[10px] font-bold">
                    {totalAllPending}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    if (woTab === 'soar') {
                      if (onOpenSoarWorkOrders) onOpenSoarWorkOrders();
                      else onNavigate('soar');
                    } else if (woTab === 'events') {
                      if (onOpenSecurityEvents) onOpenSecurityEvents('duty');
                      else onNavigate('security_events');
                    } else {
                      if (onOpenSecurityEvents) onOpenSecurityEvents('audit');
                      else onNavigate('security_events');
                    }
                  }}
                  className="inline-flex items-center gap-1 text-[11px] font-semibold text-indigo-600 hover:underline cursor-pointer"
                >
                  全部待办 <ArrowRight className="w-3 h-3" />
                </button>
              </div>

              {/* 3 Category Switch Tabs */}
              <div className="px-3.5 py-2 bg-slate-50/70 border-b border-slate-100 flex items-center gap-1.5 text-[11px]">
                {(
                  [
                    ['soar', 'SOAR应急工单', pendingSoarWos.length],
                    ['events', '安全事件', openSecEvents.length],
                    ['audit', '风险审计', openAuditEvents.length],
                  ] as const
                ).map(([tk, tl, cnt]) => (
                  <button
                    key={tk}
                    type="button"
                    onClick={() => {
                      setWoTab(tk);
                      setWoPage(1);
                    }}
                    className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer transition-colors ${
                      woTab === tk
                        ? 'bg-slate-900 text-white shadow-2xs'
                        : 'text-slate-600 hover:bg-slate-200/70'
                    }`}
                  >
                    {tl} <span className="font-mono opacity-80">{cnt}</span>
                  </button>
                ))}
              </div>

              {/* Paginated List */}
              <div className="divide-y divide-slate-100 flex-1 min-h-[240px]">
                {woTab === 'soar' &&
                  (pendingSoarWos.length === 0 ? (
                    <div className="p-8 text-center text-xs text-slate-400">暂无待处理 SOAR 应急工单</div>
                  ) : (
                    pendingSoarWos.slice(startIdx, startIdx + PAGE_SIZE).map((wo) => (
                      <button
                        key={wo.id}
                        type="button"
                        onClick={() => onOpenSoarIncident(wo.incident_id)}
                        className="w-full text-left px-4 py-2 hover:bg-slate-50/80 flex items-start justify-between gap-2 text-xs cursor-pointer"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono font-bold text-indigo-700 text-[11px]">{wo.work_order_no}</span>
                            {wo.overdue && (
                              <span className="px-1 py-0.2 rounded bg-rose-100 text-rose-700 text-[9px] font-bold">超期</span>
                            )}
                            <span className="px-1.5 py-0.2 rounded bg-slate-100 text-slate-600 text-[10px]">
                              {wo.status_label || wo.status}
                            </span>
                          </div>
                          <div className="font-semibold text-slate-800 truncate mt-0.5">{wo.incident_title || wo.component || wo.hostname}</div>
                          <div className="text-[10px] text-slate-400 font-mono truncate">
                            {wo.hostname || wo.ip_address || '-'} · 负责人 {wo.owner || '待认领'}
                          </div>
                        </div>
                        <span className="text-[10px] font-semibold text-indigo-600 shrink-0 pt-1">处置 →</span>
                      </button>
                    ))
                  ))}

                {woTab === 'events' &&
                  (openSecEvents.length === 0 ? (
                    <div className="p-8 text-center text-xs text-slate-400">暂无待处置安全事件</div>
                  ) : (
                    openSecEvents.slice(startIdx, startIdx + PAGE_SIZE).map((ev) => (
                      <button
                        key={ev.id}
                        type="button"
                        onClick={() => (onOpenSecurityEvents ? onOpenSecurityEvents('duty') : onNavigate('security_events'))}
                        className="w-full text-left px-4 py-2 hover:bg-slate-50/80 flex items-start justify-between gap-2 text-xs cursor-pointer"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono font-bold text-slate-700 text-[11px]">{ev.event_no}</span>
                            <span
                              className={`px-1.5 py-0.2 rounded text-[9px] font-bold uppercase ${
                                ev.severity === 'critical' || ev.severity === 'high'
                                  ? 'bg-rose-100 text-rose-700'
                                  : 'bg-amber-100 text-amber-700'
                              }`}
                            >
                              {ev.severity}
                            </span>
                            <span className="text-[10px] text-slate-400">{ev.source_platform}</span>
                          </div>
                          <div className="font-semibold text-slate-800 truncate mt-0.5">{ev.title}</div>
                          <div className="text-[10px] text-slate-400 font-mono truncate">
                            {ev.asset_name || ev.dst_ip || '-'} · {ev.occurred_at ? String(ev.occurred_at).slice(5, 16).replace('T', ' ') : '-'}
                          </div>
                        </div>
                        <span className="text-[10px] font-semibold text-indigo-600 shrink-0 pt-1">值守 →</span>
                      </button>
                    ))
                  ))}

                {woTab === 'audit' &&
                  (openAuditEvents.length === 0 ? (
                    <div className="p-8 text-center text-xs text-slate-400">暂无待处置风险审计事件</div>
                  ) : (
                    openAuditEvents.slice(startIdx, startIdx + PAGE_SIZE).map((ev) => {
                      const scMeta = AUDIT_SCENARIO_LABELS[ev.scenario] || AUDIT_SCENARIO_LABELS.data_exfiltration;
                      return (
                        <button
                          key={ev.id}
                          type="button"
                          onClick={() => (onOpenSecurityEvents ? onOpenSecurityEvents('audit') : onNavigate('security_events'))}
                          className="w-full text-left px-4 py-2 hover:bg-slate-50/80 flex items-start justify-between gap-2 text-xs cursor-pointer"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className={`px-1.5 py-0.2 rounded border text-[9px] font-semibold ${scMeta.cls}`}>
                                {scMeta.label}
                              </span>
                              <span
                                className={`px-1.5 py-0.2 rounded text-[9px] font-bold uppercase ${
                                  ev.severity === 'critical' || ev.severity === 'high'
                                    ? 'bg-rose-100 text-rose-700'
                                    : 'bg-amber-100 text-amber-700'
                                }`}
                              >
                                {ev.severity}
                              </span>
                            </div>
                            <div className="font-semibold text-slate-800 truncate mt-0.5">{ev.detail || ev.event_type}</div>
                            <div className="text-[10px] text-slate-400 font-mono truncate">
                              {ev.asset_name} · {ev.actor || 'system'}
                            </div>
                          </div>
                          <span className="text-[10px] font-semibold text-indigo-600 shrink-0 pt-1">审计 →</span>
                        </button>
                      );
                    })
                  ))}
              </div>

              {/* Pagination Footer */}
              <div className="px-4 py-2 bg-slate-50/70 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-500">
                <button
                  type="button"
                  disabled={safePage <= 1}
                  onClick={() => setWoPage((p) => Math.max(1, p - 1))}
                  className="px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  上一页
                </button>
                <span className="font-mono">
                  第 <b className="text-slate-800">{safePage}</b> / {totalPages} 页 · 共 {activeListLength} 条
                </span>
                <button
                  type="button"
                  disabled={safePage >= totalPages}
                  onClick={() => setWoPage((p) => Math.min(totalPages, p + 1))}
                  className="px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  下一页
                </button>
              </div>
            </div>
          );
        })()}
      </div>

      {/* 阶段 02 · 风险治理（内部隐患发现：网安暴露面重要性评估 × 数安基线与高敏盘点） */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
          <div className="flex items-center gap-2 text-xs">
            <span className="px-2 py-0.5 rounded-md bg-amber-600 text-white font-mono font-bold text-[11px]">
              02 · 风险治理
            </span>
            <span className="font-bold text-slate-800">内部隐患发现与优先级评估（网安暴露面 × 数安基线合规）</span>
            <span className="text-slate-400 hidden sm:inline">结合资产重要性与可利用性收敛暴露面 · 治理数据安全基线与高敏资产风险</span>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('assets')}
            className="text-[11px] font-semibold text-indigo-600 hover:underline cursor-pointer"
          >
            管理资产业务属性与重要性 →
          </button>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Left: NetSec Exposure Governance prioritized by Asset Criticality x Exploitability */}
          <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <div className="flex items-center gap-2 flex-wrap">
                <Radar className="w-4 h-4 text-amber-600" />
                <span className="text-sm font-bold text-slate-900">暴露面风险</span>
                <span className="px-2 py-0.5 rounded-full bg-rose-50 text-rose-700 font-mono text-[10px] font-bold">
                  P0 立即治理 {p0ExposureCount} · 核心暴露 {coreExposureCount}
                </span>
              </div>
              <button
                onClick={() => onNavigate('edr')}
                className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-600 hover:underline cursor-pointer shrink-0"
              >
                暴露面治理台 <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="px-4 py-2 bg-slate-50/70 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600">
              <span>排序规则：<b className="text-slate-800">资产重要性 × 可利用性</b> 综合优先评分</span>
              <div className="flex items-center gap-2 font-mono">
                <span>公网暴露 <b className="text-rose-600">{assessedExposures.filter((x) => x.ex.scope === 'internet').length}</b></span>
                <span>待治漏洞 <b className="text-amber-600">{edrUnfixedVulns}</b></span>
              </div>
            </div>

            <div className="divide-y divide-slate-100 flex-1">
              {assessedExposures.slice(0, 5).map(({ ex, risk }, idx) => {
                const critMeta = CRITICALITY_META[risk.criticality];
                return (
                  <div key={ex.id || idx} className="px-4 py-2.5 hover:bg-slate-50/70 flex items-center justify-between gap-2 text-xs">
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${risk.priorityCls}`}>
                          {risk.priority} · {risk.compositeScore}分
                        </span>
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${critMeta.badgeCls}`}>
                          {risk.criticalityLabel}
                        </span>
                        <span className="font-mono font-bold text-slate-900">{ex.hostname || ex.ip}</span>
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${ex.scope === 'internet' ? 'bg-rose-100 text-rose-700' : 'bg-slate-100 text-slate-600'}`}>
                          {ex.scope === 'internet' ? '公网' : '内网'}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-600 truncate">
                        {ex.port ? <span className="font-mono font-bold text-amber-700 mr-1">:{ex.port}</span> : null}
                        {ex.issue || ex.reason || ex.component || ex.title || '-'}
                        <span className="text-slate-400"> · {risk.profile.business_system} · 可利用 {risk.exploitabilityScore}/10</span>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        if (ex.cve) {
                          onStartSoarIncident(String(ex.cve));
                        } else if (onStartCustomSoarIncident) {
                          onStartCustomSoarIncident(
                            `[暴露面${risk.priority}] ${ex.hostname} (${ex.ip}) ${ex.issue || ex.port || ''}`,
                            risk.priority === 'P0' ? 'critical' : 'high'
                          );
                        } else {
                          onNavigate('edr');
                        }
                      }}
                      className="shrink-0 inline-flex items-center gap-1 px-2 py-1 rounded-md bg-rose-50 hover:bg-rose-600 text-rose-700 hover:text-white border border-rose-200 text-[10px] font-semibold cursor-pointer transition-colors"
                    >
                      <Siren className="w-3 h-3" /> 处置
                    </button>
                  </div>
                );
              })}
              {assessedExposures.length === 0 && (
                <div className="p-8 text-center text-xs text-slate-400">正在汇总内外网暴露面与业务重要性评估...</div>
              )}
            </div>

            <div className="px-4 py-2.5 bg-slate-50/70 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600">
              <span>
                纳管主机 <b className="font-mono text-slate-900">{edrHosts}</b> · 指纹组件{' '}
                <b className="font-mono text-slate-900">{edrComponents}</b> · 暴露端口{' '}
                <b className="font-mono text-amber-600">{edrPortExposures}</b>
              </span>
              <button
                type="button"
                onClick={() => onNavigate('edr')}
                className="font-semibold text-indigo-600 hover:underline cursor-pointer"
              >
                待治/已治漏洞 {edrUnfixedVulns}/{edrFixedVulns} →
              </button>
            </div>
          </div>

          {/* Right: Data Security Baseline Compliance & Sensitive Assets */}
          <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <FileSearch className="w-4 h-4 text-sky-600" />
                <span className="text-sm font-bold text-slate-900">数安 · 基线合规与高敏资产</span>
                <span
                  className={`px-2 py-0.5 rounded-full font-mono text-[10px] font-bold ${
                    (dscOverview?.baselineScore ?? 100) >= 85
                      ? 'bg-emerald-50 text-emerald-700'
                      : 'bg-amber-50 text-amber-700'
                  }`}
                >
                  合规率 {dscOverview?.baselineScore ?? 100}% · 待整改 {baselineIssuesCount}
                </span>
              </div>
              <button
                onClick={() => (onOpenDataSecurity ? onOpenDataSecurity('baselines') : onNavigate('data_security'))}
                className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-600 hover:underline cursor-pointer"
              >
                基线与脱敏治理 <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="divide-y divide-slate-100 flex-1">
              {sortedBaselines.slice(0, 5).map((b) => (
                <div key={b.id} className="px-4 py-2.5 hover:bg-slate-50/70 flex items-start justify-between gap-3 text-xs">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                          b.status === 'fail'
                            ? 'bg-rose-100 text-rose-700'
                            : b.status === 'warn'
                            ? 'bg-amber-100 text-amber-700'
                            : 'bg-emerald-50 text-emerald-700'
                        }`}
                      >
                        {b.status === 'fail' ? '不合规' : b.status === 'warn' ? '告警' : '通过'}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          b.risk_level === 'high'
                            ? 'bg-rose-50 text-rose-700'
                            : b.risk_level === 'medium'
                            ? 'bg-orange-50 text-orange-700'
                            : 'bg-slate-100 text-slate-600'
                        }`}
                      >
                        {b.risk_level === 'high' ? '高危' : b.risk_level === 'medium' ? '中危' : '低危'}
                      </span>
                      <span className="font-bold text-slate-900">{b.title}</span>
                    </div>
                    <div className="text-[11px] text-slate-600 line-clamp-1">{b.detail}</div>
                    {b.status !== 'pass' && (
                      <div className="text-[10px] text-amber-700 truncate">整改建议：{b.remediation}</div>
                    )}
                  </div>
                  <span className="shrink-0 px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                    {b.check_domain || b.category}
                  </span>
                </div>
              ))}
              {sortedBaselines.length === 0 && (
                <div className="p-8 text-center text-xs text-slate-400">正在加载数据安全基线检查项...</div>
              )}
            </div>

            <div className="px-4 py-2.5 bg-slate-50/70 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600">
              <span>
                数据资产 <b className="font-mono text-slate-900">{dscOverview?.totalAssets ?? 0}</b> · L3/L4 高敏{' '}
                <b className="font-mono text-purple-700">{l3l4SensitiveCount}</b>（库表 {dscOverview?.byType?.db_table ?? 0} · API{' '}
                {dscOverview?.byType?.api_endpoint ?? 0} · 账号 {dscOverview?.byType?.account_data ?? 0}）
              </span>
              <button
                type="button"
                onClick={() => (onOpenDataSecurity ? onOpenDataSecurity('masking') : onNavigate('data_security'))}
                className="font-semibold text-indigo-600 hover:underline cursor-pointer"
              >
                加密脱敏 {dscOverview?.maskingActive ?? 0}/{dscOverview?.maskingTotal ?? 0} →
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* 阶段 03 · 检测事件（网安入侵检测 + SOAR 联动 + 数安跨场景风险审计） */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
          <div className="flex items-center gap-2 text-xs">
            <span className="px-2 py-0.5 rounded-md bg-indigo-600 text-white font-mono font-bold text-[11px]">
              03 · 检测事件
            </span>
            <span className="font-bold text-slate-800">安全事件与应急处置</span>
          </div>
          <span className="text-[11px] text-slate-400 font-mono">
            年累计应急事件 {yearlyIncidents}
          </span>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Network Security Events & SOAR Active Incidents */}
          <div className="xl:col-span-12 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Siren className="w-4 h-4 text-indigo-600" />
                <span className="text-sm font-bold text-slate-900">网安 · 网络安全事件与应急响应</span>
              </div>
              <div className="flex items-center gap-3 text-xs">
                <button
                  onClick={() => (onOpenAgenticSoc ? onOpenAgenticSoc('command') : onNavigate('agentic_soc'))}
                  className="font-semibold text-slate-600 hover:text-indigo-600 cursor-pointer"
                >
                  AgenticSOC →
                </button>
                <button
                  onClick={() => onNavigate('soar')}
                  className="inline-flex items-center gap-1 font-semibold text-indigo-600 hover:underline cursor-pointer"
                >
                  SOAR指挥台 <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            <div className="divide-y divide-slate-100">
              {activeIncidents.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-400 space-y-1.5">
                  <div>当前暂无活跃 SOAR 应急事件</div>
                  <div>点击上方高热漏洞或暴露风险即可启动全链路处置</div>
                </div>
              ) : (
                activeIncidents.map((inc) => (
                  <button
                    key={inc.id}
                    onClick={() => onOpenSoarIncident(inc.id)}
                    className="w-full text-left px-4 py-2.5 hover:bg-indigo-50/40 transition-colors cursor-pointer space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono font-bold text-indigo-700">{inc.incident_no}</span>
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-bold text-white"
                          style={{ backgroundColor: inc.severity_color }}
                        >
                          {inc.severity_label}
                        </span>
                      </div>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          inc.status === 'closed' ? 'bg-emerald-50 text-emerald-700' : 'bg-amber-50 text-amber-700'
                        }`}
                      >
                        {inc.status_label} · {inc.progress_pct}%
                      </span>
                    </div>
                    <div className="text-xs font-semibold text-slate-800 line-clamp-1">{inc.title}</div>
                    <div className="flex items-center justify-between text-[11px] text-slate-500">
                      <span>负责人：{inc.commander} · 工单 {inc.verified_work_orders}/{inc.total_work_orders}</span>
                      <span className="font-mono text-[10px] text-slate-400">{inc.cve_id || '自定义'}</span>
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      {/* 阶段 04 · 防护趋势质量（趋势研判 · 产品规则防线 · 修复与数安脱敏闭环质量） */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
          <div className="flex items-center gap-2 text-xs">
            <span className="px-2 py-0.5 rounded-md bg-emerald-600 text-white font-mono font-bold text-[11px]">
              04 · 防护趋势质量
            </span>
            <span className="font-bold text-slate-800">防护规则覆盖、漏洞修复质量与长期威胁趋势</span>
            <span className="text-slate-400 hidden sm:inline">覆盖漏洞修复率、MTTR、AI 三阶段规则防御、数据列加密/API 脱敏及多源告警联动</span>
          </div>
          <span className="text-[11px] text-slate-400 font-mono">
            AI 规则已覆盖 {coveredRuleCves} 个 CVE · 列加密/API脱敏 {dscOverview?.maskingActive ?? 0}/{dscOverview?.maskingTotal ?? 0}
          </span>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Defense Rules + Data Encryption/Masking + Remediation Quality + Sources */}
          <div className="xl:col-span-12 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3.5 flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <span className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-emerald-600" />
                防线能力与修复闭环质量
              </span>
              <button
                onClick={() => onNavigate('ai')}
                className="text-xs font-semibold text-indigo-600 hover:underline cursor-pointer"
              >
                AI规则工坊 →
              </button>
            </div>

            {/* 3-Stage Discovery -> Detection -> Protection Rules */}
            <div className="grid grid-cols-3 gap-2 text-xs">
              <button
                onClick={() => onNavigate('ai')}
                className="p-2.5 rounded-xl border border-sky-200/80 bg-sky-50/50 text-left cursor-pointer hover:bg-sky-50"
              >
                <div className="flex items-center gap-1 text-sky-800 font-bold">
                  <Search className="w-3.5 h-3.5" /> 01 发现规则
                </div>
                <div className="mt-1 text-lg font-extrabold font-mono text-sky-900">{aiStageCounts.discovery}</div>
                <div className="text-[10px] text-slate-500">Nuclei / Python</div>
              </button>
              <button
                onClick={() => onNavigate('ai')}
                className="p-2.5 rounded-xl border border-purple-200/80 bg-purple-50/50 text-left cursor-pointer hover:bg-purple-50"
              >
                <div className="flex items-center gap-1 text-purple-800 font-bold">
                  <Radar className="w-3.5 h-3.5" /> 02 检测规则
                </div>
                <div className="mt-1 text-lg font-extrabold font-mono text-purple-900">{aiStageCounts.detection}</div>
                <div className="text-[10px] text-slate-500">Suricata / Sigma</div>
              </button>
              <button
                onClick={() => onNavigate('ai')}
                className="p-2.5 rounded-xl border border-emerald-200/80 bg-emerald-50/50 text-left cursor-pointer hover:bg-emerald-50"
              >
                <div className="flex items-center gap-1 text-emerald-800 font-bold">
                  <Shield className="w-3.5 h-3.5" /> 03 防护规则
                </div>
                <div className="mt-1 text-lg font-extrabold font-mono text-emerald-900">{aiStageCounts.protection}</div>
                <div className="text-[10px] text-slate-500">WAF / ModSec</div>
              </button>
            </div>

            {/* Remediation Quality & Data Masking Progress */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
              <button
                type="button"
                onClick={() => onNavigate('soar')}
                className="p-3 rounded-xl border border-slate-200/80 bg-slate-50/60 hover:border-indigo-300 text-left space-y-1.5 cursor-pointer transition-colors"
              >
                <div className="flex items-center justify-between font-bold text-slate-800">
                  <span>SOAR 修复与 SLA</span>
                  <span className="font-mono text-emerald-600">{remediationRate}%</span>
                </div>
                <div className="h-2 w-full rounded-full overflow-hidden flex bg-slate-200">
                  {soarTotalWo > 0 && (
                    <>
                      <div
                        className="bg-emerald-500 h-full"
                        style={{ width: `${(soarVerifiedWo / soarTotalWo) * 100}%` }}
                        title={`已闭环验证 ${soarVerifiedWo}`}
                      />
                      <div
                        className="bg-sky-500 h-full"
                        style={{ width: `${(woMitigatedOnly / soarTotalWo) * 100}%` }}
                        title={`已防护待验证 ${woMitigatedOnly}`}
                      />
                      <div
                        className="bg-amber-400 h-full"
                        style={{ width: `${(woRemainingOpen / soarTotalWo) * 100}%` }}
                        title={`处置中/待认领 ${woRemainingOpen}`}
                      />
                    </>
                  )}
                </div>
                <div className="flex items-center justify-between text-[10px] text-slate-500 font-mono tabular-nums">
                  <span>闭环 {soarVerifiedWo}/{soarTotalWo}</span>
                  <span>SLA {soarOverview?.sla_rate ?? 100}%</span>
                  <span className={soarOverdueWo > 0 ? 'text-rose-600 font-bold' : ''}>MTTR {soarOverview?.avg_mttr_hours ?? 0}h</span>
                </div>
              </button>

              <button
                type="button"
                onClick={() => (onOpenDataSecurity ? onOpenDataSecurity('masking') : onNavigate('data_security'))}
                className="p-3 rounded-xl border border-slate-200/80 bg-slate-50/60 hover:border-purple-300 text-left space-y-1.5 cursor-pointer transition-colors"
              >
                <div className="flex items-center justify-between font-bold text-slate-800">
                  <span>数安 · 加密与动态脱敏</span>
                  <span className="font-mono text-purple-700">{maskingRatePct}%</span>
                </div>
                <div className="h-2 w-full rounded-full overflow-hidden bg-slate-200">
                  <div className="bg-purple-600 h-full transition-all" style={{ width: `${maskingRatePct}%` }} />
                </div>
                <div className="flex items-center justify-between text-[10px] text-slate-500 font-mono tabular-nums">
                  <span>策略 {dscOverview?.maskingActive ?? 0}/{dscOverview?.maskingTotal ?? 0}</span>
                  <span>基线 {dscOverview?.baselinePass ?? 0}/{dscOverview?.baselineTotal ?? 0}</span>
                </div>
              </button>
            </div>

            {/* 7 Official Sources & Alert Channels Status */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
              <div className="p-2.5 rounded-xl border border-slate-200/80 bg-slate-50/60 space-y-1.5">
                <div className="flex items-center justify-between font-bold text-slate-800">
                  <span className="inline-flex items-center gap-1.5">
                    <Database className="w-3.5 h-3.5 text-indigo-600" /> 官方漏洞数据源
                  </span>
                  <button onClick={() => onNavigate('sync')} className="text-[11px] text-indigo-600 font-semibold cursor-pointer">
                    管理 →
                  </button>
                </div>
                <div className="flex flex-wrap gap-1">
                  {sources.map((s) => (
                    <span
                      key={s.id}
                      className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                        s.enabled ? 'bg-emerald-50 text-emerald-700 border border-emerald-200/70' : 'bg-slate-200 text-slate-500'
                      }`}
                    >
                      {s.name}
                    </span>
                  ))}
                </div>
              </div>

              <div className="p-2.5 rounded-xl border border-slate-200/80 bg-slate-50/60 space-y-1.5">
                <div className="flex items-center justify-between font-bold text-slate-800">
                  <span className="inline-flex items-center gap-1.5">
                    <Bell className="w-3.5 h-3.5 text-amber-600" /> 多 IM 高危预警
                  </span>
                  <button onClick={() => onNavigate('alerts')} className="text-[11px] text-indigo-600 font-semibold cursor-pointer">
                    配置 →
                  </button>
                </div>
                <div className="text-[10px] text-slate-600 leading-relaxed">
                  已启用 <b className="font-mono text-slate-900">{alertStats.channels}</b> 通道 ·{' '}
                  <b className="font-mono text-slate-900">{alertStats.subscriptions}</b> 条策略，命中 P0/KEV 自动触发 SOAR 立案。
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
