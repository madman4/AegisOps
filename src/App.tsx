import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Compass,
  Database,
  Globe,
  LogOut,
  Menu,
  RefreshCw,
  Search,
  ShieldCheck,
  UserCheck,
  X,
} from 'lucide-react';
import {
  createOrchWorkItemApi,
  createSoarIncident,
  fetchCurrentUser,
  fetchDashboard,
  fetchSuggestions,
  fetchSystemMetrics,
  logoutAccount,
  setStoredToken,
  type SystemMetrics,
} from './api';
import { AegisLogoMark } from './components/AegisLogoMark';
import { LiveClock } from './components/LiveClock';
import { LoginPage } from './components/LoginPage';
import { KevBadge, SeverityBadge } from './components/SeverityBadge';
import { SidebarNav } from './components/SidebarNav';
import { UiFeedbackHost, toast } from './components/UiFeedback';

const AuthModal = lazy(() => import('./components/AuthModal').then((m) => ({ default: m.AuthModal })));
const AiCopilotDrawer = lazy(() => import('./components/AiCopilotDrawer').then((m) => ({ default: m.AiCopilotDrawer })));
const ExecutiveDashboardView = lazy(() => import('./components/ExecutiveDashboardView').then((m) => ({ default: m.ExecutiveDashboardView })));
const VulnDetailDrawer = lazy(() => import('./components/VulnDetailDrawer').then((m) => ({ default: m.VulnDetailDrawer })));
const AgenticSocView = lazy(() => import('./components/AgenticSocView').then((m) => ({ default: m.AgenticSocView })));
const AlertsView = lazy(() => import('./components/AlertsView').then((m) => ({ default: m.AlertsView })));
const AssetCenterView = lazy(() => import('./components/AssetCenterView').then((m) => ({ default: m.AssetCenterView })));
const DashboardView = lazy(() => import('./components/DashboardView').then((m) => ({ default: m.DashboardView })));
const DataSecurityView = lazy(() => import('./components/DataSecurityView').then((m) => ({ default: m.DataSecurityView })));
const DefenseRulesView = lazy(() => import('./components/DefenseRulesView').then((m) => ({ default: m.DefenseRulesView })));
const EdrGovernanceView = lazy(() => import('./components/EdrGovernanceView').then((m) => ({ default: m.EdrGovernanceView })));
const HotIntelView = lazy(() => import('./components/HotIntelView').then((m) => ({ default: m.HotIntelView })));
const SecurityAuditView = lazy(() => import('./components/SecurityAuditView').then((m) => ({ default: m.SecurityAuditView })));
const SecurityEventsView = lazy(() => import('./components/SecurityEventsView').then((m) => ({ default: m.SecurityEventsView })));
const SoarCenterView = lazy(() => import('./components/SoarCenterView').then((m) => ({ default: m.SoarCenterView })));
const SyncCenterView = lazy(() => import('./components/SyncCenterView').then((m) => ({ default: m.SyncCenterView })));
const VendorsView = lazy(() => import('./components/VendorsView').then((m) => ({ default: m.VendorsView })));
const VulnLibraryView = lazy(() => import('./components/VulnLibraryView').then((m) => ({ default: m.VulnLibraryView })));
import type { AgenticSocSection, AgenticSocSubTab } from './components/AgenticSocView';
import type { DataSecuritySection } from './components/DataSecurityView';
import type { DefenseRulesSubTab } from './components/DefenseRulesView';
import type { HotIntelSection } from './components/HotIntelView';
import type { SecurityEventsSubView } from './components/SecurityEventsView';
import { useI18n } from './i18n/I18nContext';
import type { AuthUser, DashboardData, NavTab, Severity, TimeRange, VulnFilterState } from './types';

const ATTACK_SURFACE_LABELS: Record<'vulns' | 'ports' | 'acl_audit' | 'weak_pass' | 'config_baseline', string> = {
  vulns: '漏洞管理',
  ports: '高危端口',
  acl_audit: 'ACL审计',
  config_baseline: '配置基线',
  weak_pass: '弱口令',
};

const AGENTIC_SOC_LABELS: Record<AgenticSocSection, string> = {
  command: '值守台',
  incidents: '事件调查',
  'asset-threat': '资产威胁',
  'detection-rules': '检测规则',
  settings: '接入设置',
};

const VALID_NAV_TABS: ReadonlySet<string> = new Set<NavTab>([
  'dashboard', 'hot_intel', 'trends', 'vulnerabilities', 'exploits', 'vendors', 'alerts',
  'soar', 'assets', 'edr', 'security_events', 'defense_rules', 'data_security',
  'agentic_soc', 'ai', 'sync', 'audit',
]);

const HOT_INTEL_LABELS: Record<HotIntelSection, string> = {
  featured: '精选',
  feed: '全部漏洞动态',
  rankings: '热点榜',
  daily: '漏洞报告',
  poc: 'POC 索引',
  src: 'SRC 情报',
};

const QUICK_NAV_COMMANDS: Array<{ id: string; label: string; keywords: string; tab: NavTab; hotSection?: HotIntelSection; hint: string }> = [
  { id: 'cmd-dashboard', label: '态势大盘', keywords: 'dashboard overview 驾驶舱 总览 大盘', tab: 'dashboard', hint: '总览' },
  { id: 'cmd-hot-featured', label: '情报精选', keywords: 'featured 精选 必看 情报', tab: 'hot_intel', hotSection: 'featured', hint: '情报' },
  { id: 'cmd-hot-feed', label: '全部漏洞动态', keywords: 'feed 动态 资讯 情报', tab: 'hot_intel', hotSection: 'feed', hint: '情报' },
  { id: 'cmd-hot-rankings', label: '热点榜 (热点情报)', keywords: 'hot rankings 热点 热点榜 聚簇', tab: 'hot_intel', hotSection: 'rankings', hint: '情报' },
  { id: 'cmd-hot-daily', label: '漏洞报告 (日/周/月报)', keywords: 'daily weekly monthly brief 报告 日报 周报 月报 日历', tab: 'hot_intel', hotSection: 'daily', hint: '情报' },
  { id: 'cmd-hot-poc', label: 'POC 索引', keywords: 'poc exploit 索引 github', tab: 'hot_intel', hotSection: 'poc', hint: '情报' },
  { id: 'cmd-hot-src', label: 'SRC 情报', keywords: 'src msrc cisa 通告', tab: 'hot_intel', hotSection: 'src', hint: '情报' },
  { id: 'cmd-vulns', label: '漏洞情报库', keywords: 'cve vuln 漏洞 情报库', tab: 'vulnerabilities', hint: '情报' },
  { id: 'cmd-trends', label: '漏洞趋势分析', keywords: 'trends 趋势 图表', tab: 'trends', hint: '情报' },
  { id: 'cmd-exploits', label: 'PoC 利用库', keywords: 'poc exploit 利用', tab: 'exploits', hint: '情报' },
  { id: 'cmd-vendors', label: '厂商与生态', keywords: 'vendors 厂商 生态', tab: 'vendors', hint: '情报' },
  { id: 'cmd-soar', label: 'SOAR 运营工作台', keywords: 'soar 编排 工单 应急 响应', tab: 'soar', hint: '响应' },
  { id: 'cmd-assets', label: '企业资产中心', keywords: 'assets 资产 主机 数据库 组织树', tab: 'assets', hint: '资产' },
  { id: 'cmd-edr', label: '暴露面与 EDR 治理', keywords: 'edr 暴露面 端口 弱口令 acl 基线', tab: 'edr', hint: '检测' },
  { id: 'cmd-events', label: '安全事件工作台', keywords: 'events 事件 告警 审计', tab: 'security_events', hint: '事件' },
  { id: 'cmd-rules', label: '防护规则与 AI 工坊', keywords: 'defense rules waf 防护 规则 ai', tab: 'defense_rules', hint: '防护' },
  { id: 'cmd-datasec', label: '数据安全中心', keywords: 'data security 数据 脱敏 血缘 分类分级 kms', tab: 'data_security', hint: '数据安全' },
  { id: 'cmd-agentic', label: 'AgenticSOC 智能值守', keywords: 'agentic soc 值守 调查', tab: 'agentic_soc', hint: 'SOC' },
  { id: 'cmd-alerts', label: '情报订阅中心', keywords: 'alerts rss agent llms 订阅 推送 预警 webhook', tab: 'alerts', hint: '情报' },
  { id: 'cmd-sync', label: '数据源与连接器配置', keywords: 'sync 数据源 同步 连接器', tab: 'sync', hint: '系统' },
  { id: 'cmd-audit', label: '账号权限与登录审计', keywords: 'audit 账号 权限 rbac 审计', tab: 'audit', hint: '系统' },
];

function readTabFromHash(): NavTab {
  if (typeof window === 'undefined') return 'dashboard';
  const raw = window.location.hash.replace(/^#\/?/, '').split('/')[0];
  return VALID_NAV_TABS.has(raw) ? (raw as NavTab) : 'dashboard';
}

export default function App() {
  const { lang, toggleLang } = useI18n();
  const [activeTab, setActiveTab] = useState<NavTab>(() => readTabFromHash());
  const [hotIntelSection, setHotIntelSection] = useState<HotIntelSection>('featured');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [defenseRulesTab, setDefenseRulesTab] = useState<DefenseRulesSubTab>('rules');
  const [defenseRulesTabNonce, setDefenseRulesTabNonce] = useState(0);
  const [securityEventsSubView, setSecurityEventsSubView] = useState<SecurityEventsSubView>('workbench');
  const [securityEventsSubViewNonce, setSecurityEventsSubViewNonce] = useState(0);
  const [assetItemNumber, setAssetItemNumber] = useState('');
  useEffect(() => {
    if (activeTab !== 'soar') setAssetItemNumber('');
  }, [activeTab]);
  const [soarSection, setSoarSection] = useState<'workbench' | 'command' | 'work_orders' | 'playbooks' | 'automation' | 'responders' | 'metrics'>('workbench');
  const [exposureSection, setExposureSection] = useState<'vulns' | 'ports' | 'acl_audit' | 'weak_pass' | 'config_baseline'>('vulns');
  const [assetJump, setAssetJump] = useState<{ query: string; nonce: number } | null>(null);
  const [assetSystemJump, setAssetSystemJump] = useState<string>('');
  const [dataSecSection, setDataSecSection] = useState<DataSecuritySection>('assets');
  const [agenticSocSection, setAgenticSocSection] = useState<AgenticSocSection>('command');
  const [agenticSocSubTab, setAgenticSocSubTab] = useState<AgenticSocSubTab | undefined>(undefined);
  const [syncInitialTab, setSyncInitialTab] = useState<'cve' | 'media'>('cve');
  const [timeRange, setTimeRange] = useState<TimeRange>('month');
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [dashboardLoading, setDashboardLoading] = useState(true);

  const [vulnFilters, setVulnFilters] = useState<VulnFilterState>({
    page: 1,
    pageSize: 15,
    sort: 'published_desc',
  });

  const [selectedCveId, setSelectedCveId] = useState<string | null>(null);
  const [activeSoarIncidentId, setActiveSoarIncidentId] = useState<string | null>(null);
  const [aiContext, setAiContext] = useState<{ cveId: string; poc: string }>({ cveId: '', poc: '' });
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [authChecked, setAuthChecked] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);

  const allowedModules = React.useMemo(() => {
    if (!currentUser) return ['*'];
    if (currentUser.role === 'admin') return ['*'];
    return currentUser.allowed_modules && currentUser.allowed_modules.length > 0
      ? currentUser.allowed_modules
      : ['*'];
  }, [currentUser]);

  const tabToModule = (tab: NavTab): string => {
    if (tab === 'dashboard') return 'overview';
    if (tab === 'hot_intel' || tab === 'trends' || tab === 'vulnerabilities' || tab === 'exploits' || tab === 'vendors' || tab === 'alerts') return 'intel';
    if (tab === 'soar') {
      if (soarSection === 'automation' || soarSection === 'metrics') return 'other';
      return 'soar';
    }
    if (tab === 'assets') return 'assets';
    if (tab === 'edr') return 'detect';
    if (tab === 'security_events') return 'events';
    if (tab === 'defense_rules' || tab === 'ai') return 'defense';
    if (tab === 'data_security') return 'data_sec';
    if (tab === 'sync' || tab === 'audit') return 'system';
    return 'other';
  };

  const moduleDefaultTab: Record<string, NavTab> = {
    overview: 'dashboard',
    intel: 'hot_intel',
    soar: 'soar',
    assets: 'assets',
    detect: 'edr',
    events: 'security_events',
    defense: 'defense_rules',
    data_sec: 'data_security',
    system: 'audit',
    other: 'agentic_soc',
  };

  useEffect(() => {
    if (!currentUser || allowedModules.includes('*')) return;
    const mod = tabToModule(activeTab);
    if (!allowedModules.includes(mod)) {
      const firstMod = allowedModules[0];
      if (firstMod && moduleDefaultTab[firstMod]) {
        setActiveTab(moduleDefaultTab[firstMod]);
      }
    }
  }, [activeTab, allowedModules, currentUser]);
  const [sysMetrics, setSysMetrics] = useState<SystemMetrics | null>(null);

  // Poll real-time system metrics (CPU, Memory, PG Storage Size, Online Users) every 10s when authenticated
  useEffect(() => {
    if (!currentUser) return;
    const load = () => {
      fetchSystemMetrics().then(setSysMetrics).catch(() => {});
    };
    load();
    const timer = setInterval(load, 10000);
    return () => clearInterval(timer);
  }, [currentUser]);

  // Restore logged-in session on page load
  useEffect(() => {
    fetchCurrentUser()
      .then((res) => {
        if (res.authenticated && res.user) setCurrentUser(res.user);
      })
      .catch(() => {})
      .finally(() => setAuthChecked(true));
  }, []);

  const handleLogout = async () => {
    try {
      await logoutAccount();
    } catch {
      // ignore
    }
    setStoredToken(null);
    setCurrentUser(null);
  };

  // Sync activeTab <-> URL hash so refresh, deep links, and Back/Forward work
  useEffect(() => {
    const targetHash = `#/${activeTab}`;
    if (window.location.hash !== targetHash) {
      window.history.pushState(null, '', targetHash);
    }
  }, [activeTab]);

  useEffect(() => {
    const onHashChange = () => {
      const next = readTabFromHash();
      setActiveTab((prev) => (prev === next ? prev : next));
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // Safe SOAR incident launcher with user-visible toast feedback & automatic Emergency Workbench sync
  const safeLaunchSoar = useCallback(
    async (
      params: { cve_id?: string; title?: string; severity?: 'critical' | 'high' | 'medium' | 'low'; trigger_source: string },
      opts?: { targetSection?: 'command' | 'workbench'; closeDrawer?: boolean }
    ) => {
      try {
        const res = await createSoarIncident({
          ...params,
          commander: currentUser?.username || 'admin',
        });
        const targetSec = opts?.targetSection || 'command';
        let syncedItemNo = '';
        try {
          const pbNote = res.playbook_run
            ? `已自动执行剧本「${res.playbook_run.playbook_name}」(${res.playbook_run.status})`
            : '已创建 SOAR 应急处置单';
          const orchRes = await createOrchWorkItemApi({
            title: params.title
              ? `${params.cve_id ? `${params.cve_id} ` : ''}${params.title}`.slice(0, 180)
              : res.incident.title || `${params.cve_id || res.incident.incident_no} 应急处置`,
            summary: `SOAR 处置单：${res.incident.incident_no} · 触发来源：${params.trigger_source} · ${pbNote}`,
            domain: 'security_incident',
            item_type: 'security_incident',
            severity: params.severity || 'high',
            source_system: 'SOAR 应急编排中心',
            source_ref_type: params.cve_id ? 'hot_intel' : '',
            source_ref_id: params.cve_id || res.incident.id,
            exploitable: true,
          });
          syncedItemNo = orchRes?.item?.item_no || '';
        } catch {
          // If user is not logged in as admin, SOAR incident is still created cleanly
        }
        if (opts?.closeDrawer) setSelectedCveId(null);
        setActiveSoarIncidentId(res.incident.id);
        if (syncedItemNo) setAssetItemNumber(syncedItemNo);
        setSoarSection(targetSec);
        setActiveTab('soar');
        toast.success(
          `已发起 SOAR 应急处置单 ${res.incident.incident_no}${syncedItemNo ? `（已同步至应急处置台 ${syncedItemNo}）` : ''}`
        );
      } catch (err) {
        toast.error(`启动 SOAR 处置失败：${err instanceof Error ? err.message : String(err)}`);
      }
    },
    [currentUser?.username]
  );

  // Global Instant Search & Command Palette state
  const [globalQuery, setGlobalQuery] = useState('');
  const [searchFocused, setSearchFocused] = useState(false);
  const [cmdActiveIdx, setCmdActiveIdx] = useState(0);
  const [suggestions, setSuggestions] = useState<{
    cves: Array<{
      cve_id: string;
      avd_id: string;
      title: string;
      severity: string;
      cvss_v3_score: number | null;
      is_kev: number;
      has_public_exploit: number;
    }>;
    vendors: Array<{ vendor: string; count: number }>;
  }>({ cves: [], vendors: [] });

  const matchedCommands = useMemo(() => {
    const q = globalQuery.trim().toLowerCase();
    if (!q) return QUICK_NAV_COMMANDS.slice(0, 6);
    return QUICK_NAV_COMMANDS.filter(
      (c) => c.label.toLowerCase().includes(q) || c.keywords.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q)
    ).slice(0, 6);
  }, [globalQuery]);

  const searchInputRef = useRef<HTMLInputElement>(null);
  const searchBoxRef = useRef<HTMLDivElement>(null);

  // Cmd/Ctrl + K shortcut & Escape dismissal
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
        setSearchFocused(true);
      } else if (e.key === 'Escape') {
        setSearchFocused(false);
        setSelectedCveId(null);
        setCopilotOpen(false);
        setAuthModalOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Close autocomplete on outside click
  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (searchBoxRef.current && !searchBoxRef.current.contains(e.target as Node)) {
        setSearchFocused(false);
      }
    };
    document.addEventListener('mousedown', onClick);
    return () => document.removeEventListener('mousedown', onClick);
  }, []);

  // Load legacy dashboard data ONLY when a view that actually uses it is active
  const needsDashboardData = activeTab === 'trends' || activeTab === 'vulnerabilities' || activeTab === 'exploits';
  useEffect(() => {
    if (!currentUser || !needsDashboardData) return;
    let active = true;
    setDashboardLoading(true);
    fetchDashboard(timeRange)
      .then((res) => {
        if (active) setDashboardData(res);
      })
      .catch((err) => {
        if (active) toast.error(`加载漏洞统计数据失败：${err instanceof Error ? err.message : String(err)}`);
      })
      .finally(() => {
        if (active) setDashboardLoading(false);
      });
    return () => {
      active = false;
    };
  }, [timeRange, currentUser, needsDashboardData]);

  // Debounced live search suggestions with stale-response cancellation
  useEffect(() => {
    const q = globalQuery.trim();
    setCmdActiveIdx(0);
    if (!q) {
      setSuggestions({ cves: [], vendors: [] });
      return;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      fetchSuggestions(q)
        .then((res) => {
          if (!cancelled) setSuggestions(res);
        })
        .catch(() => {});
    }, 160);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [globalQuery]);

  const handleGlobalSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = globalQuery.trim();
    setSearchFocused(false);
    setVulnFilters({ q, page: 1, pageSize: 15, sort: 'published_desc' });
    setActiveTab('vulnerabilities');
  };

  const handleDrillDown = (nextFilters: VulnFilterState) => {
    setVulnFilters({ page: 1, pageSize: 15, sort: 'published_desc', ...nextFilters });
    setActiveTab('vulnerabilities');
  };

  const handleSelectVendor = (vendor: string) => {
    setVulnFilters({ vendor, page: 1, pageSize: 15, sort: 'published_desc' });
    setActiveTab('vulnerabilities');
  };

  if (!authChecked) {
    return (
      <div className="min-h-screen w-full bg-[#0B1120] text-slate-400 flex items-center justify-center text-xs">
        <span className="inline-flex items-center gap-2">
          <RefreshCw className="w-4 h-4 animate-spin text-slate-500" />
          正在验证会话...
        </span>
      </div>
    );
  }

  if (!currentUser) {
    return <LoginPage onAuthenticated={(user) => setCurrentUser(user)} />;
  }

  const currentPageTitle =
    activeTab === 'dashboard' ? '态势大盘'
    : activeTab === 'security_events' ? '安全事件'
    : activeTab === 'defense_rules' ? '防护规则'
    : activeTab === 'agentic_soc' ? (agenticSocSection === 'command' ? 'AgenticSOC' : AGENTIC_SOC_LABELS[agenticSocSection])
    : activeTab === 'trends' ? '漏洞趋势'
    : activeTab === 'hot_intel' ? HOT_INTEL_LABELS[hotIntelSection]
    : activeTab === 'vulnerabilities' ? '漏洞情报库'
    : activeTab === 'exploits' ? 'PoC利用'
    : activeTab === 'vendors' ? '厂商与生态'
    : activeTab === 'soar' && (soarSection === 'workbench' || soarSection === 'command' || soarSection === 'work_orders') ? '运营工作台'
    : activeTab === 'soar' && soarSection === 'responders' ? '人员调度'
    : activeTab === 'soar' && soarSection === 'playbooks' ? '统一编排'
    : activeTab === 'soar' && (soarSection === 'automation' || soarSection === 'metrics') ? '执行监控'
    : activeTab === 'assets' ? '资产中心'
    : activeTab === 'edr' ? (exposureSection === 'config_baseline' ? '配置基线' : ATTACK_SURFACE_LABELS[exposureSection])
    : activeTab === 'data_security' && dataSecSection === 'assets' ? '数据资产'
    : activeTab === 'data_security' && dataSecSection === 'lineage' ? '数据血缘'
    : activeTab === 'data_security' && dataSecSection === 'catalog' ? '数据目录'
    : activeTab === 'data_security' && dataSecSection === 'classification' ? '分类分级'
    : activeTab === 'data_security' && dataSecSection === 'masking' ? '加密脱敏'
    : activeTab === 'data_security' && dataSecSection === 'baselines' ? '安全基线'
    : activeTab === 'alerts' ? '情报订阅'
    : activeTab === 'ai' ? 'AI规则工坊'
    : activeTab === 'sync' ? '数据源配置'
    : activeTab === 'audit' ? '账号与审计'
    : '';

  return (
    <div className="min-h-screen flex bg-[#F4F6FA] text-slate-900">
      {/* Alibaba Cloud-style Narrow Primary Icon Rail + 2nd/3rd-Level Drawer */}
      <SidebarNav
        activeTab={activeTab}
        hotIntelSection={hotIntelSection}
        soarSection={soarSection}
        exposureSection={exposureSection}
        securityEventsSubView={securityEventsSubView}
        defenseRulesTab={defenseRulesTab}
        dataSecSection={dataSecSection}
        agenticSocSection={agenticSocSection}
        sysMetrics={sysMetrics}
        allowedModules={allowedModules}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        onSelectTab={(tab) => setActiveTab(tab)}
        onSelectHotIntel={(sec) => {
          setHotIntelSection(sec);
          setActiveTab('hot_intel');
        }}
        onSelectSoar={(sec) => {
          setAssetItemNumber('');
          setSoarSection(sec);
          setActiveTab('soar');
        }}
        onSelectExposure={(sec) => {
          setExposureSection(sec);
          setActiveTab('edr');
        }}
        onSelectSecurityEvents={(sub) => {
          setSecurityEventsSubView(sub);
          setSecurityEventsSubViewNonce((n) => n + 1);
          setActiveTab('security_events');
        }}
        onSelectDefenseRules={(sub) => {
          setDefenseRulesTab(sub);
          setDefenseRulesTabNonce((n) => n + 1);
          setActiveTab('defense_rules');
        }}
        onSelectDataSecurity={(sec) => {
          setDataSecSection(sec);
          setActiveTab('data_security');
        }}
        onSelectAgenticSoc={(sec, subTab) => {
          setAgenticSocSection(sec);
          setAgenticSocSubTab(subTab);
          setActiveTab('agentic_soc');
        }}
      />

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Global Header Bar */}
        <header className="sticky top-0 z-30 h-14 bg-white/95 backdrop-blur-xs border-b border-slate-200/80 px-4 flex items-center justify-between gap-4">
          {/* Brand title + mobile menu toggle */}
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
              title="打开菜单"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="hidden lg:flex flex-col pr-2 border-r border-slate-200/80">
              <div className="text-sm font-extrabold tracking-tight text-slate-900 leading-none">
                Aegis<span className="text-indigo-600">Ops</span>
              </div>
              <div className="text-[10px] text-slate-400 font-medium mt-0.5 leading-none">基于风险驱动的安全运营平台</div>
            </div>
            <div className="lg:hidden flex items-center gap-2">
              <div className="w-7 h-7 rounded-lg bg-white border border-slate-200/90 shadow-2xs flex items-center justify-center">
                <AegisLogoMark className="w-5 h-5" />
              </div>
              <span className="font-bold text-sm">AegisOps</span>
            </div>
          </div>

          {/* Global Instant Search Box + Full Data Span Badge */}
          <div className="flex items-center gap-2.5 flex-1 min-w-0 max-w-2xl">
            <div ref={searchBoxRef} className="relative flex-1 min-w-[200px]">
              <form onSubmit={handleGlobalSearchSubmit} className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  ref={searchInputRef}
                  type="text"
                  value={globalQuery}
                  onFocus={() => setSearchFocused(true)}
                  onChange={(e) => setGlobalQuery(e.target.value)}
                  onKeyDown={(e) => {
                    if (!searchFocused || matchedCommands.length === 0) return;
                    if (e.key === 'ArrowDown') {
                      e.preventDefault();
                      setCmdActiveIdx((i) => (i + 1) % matchedCommands.length);
                    } else if (e.key === 'ArrowUp') {
                      e.preventDefault();
                      setCmdActiveIdx((i) => (i - 1 + matchedCommands.length) % matchedCommands.length);
                    } else if (e.key === 'Enter' && !globalQuery.trim()) {
                      e.preventDefault();
                      const chosen = matchedCommands[cmdActiveIdx];
                      if (chosen) {
                        setSearchFocused(false);
                        setActiveTab(chosen.tab);
                      }
                    }
                  }}
                  placeholder="⌘K 快速跳转模块 / 搜索CVE-ID/厂商/组件..."
                  className="w-full pl-9 pr-14 py-1.5 text-xs bg-slate-100/90 border border-slate-200/80 rounded-lg focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100 transition-all"
                />
                {globalQuery ? (
                  <button
                    type="button"
                    onClick={() => setGlobalQuery('')}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                ) : (
                  <kbd className="hidden sm:inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono text-slate-400 bg-white border border-slate-200 rounded absolute right-2 top-1/2 -translate-y-1/2">
                    ⌘K
                  </kbd>
                )}
              </form>

              {/* Live Command Palette & Autocomplete Dropdown */}
              {searchFocused && (
                <div className="absolute left-0 right-0 mt-1.5 bg-white rounded-xl border border-slate-200 shadow-xl overflow-hidden z-50 max-h-[70vh] overflow-y-auto">
                  <div className="divide-y divide-slate-100">
                    {matchedCommands.length > 0 && (
                      <div className="p-2">
                        <div className="px-2 py-1 text-[10px] font-semibold text-slate-400 uppercase flex items-center justify-between">
                          <span>快速跳转模块</span>
                          <span className="font-mono text-[9px]">↑↓ / Enter</span>
                        </div>
                        {matchedCommands.map((cmd, idx) => (
                          <button
                            key={cmd.id}
                            type="button"
                            onClick={() => {
                              setSearchFocused(false);
                              setGlobalQuery('');
                              if (cmd.hotSection) setHotIntelSection(cmd.hotSection);
                              setActiveTab(cmd.tab);
                            }}
                            className={`w-full px-2.5 py-1.5 rounded-lg flex items-center justify-between gap-2 text-left cursor-pointer transition-colors ${
                              idx === cmdActiveIdx ? 'bg-indigo-50 text-indigo-700' : 'hover:bg-slate-50 text-slate-700'
                            }`}
                          >
                            <span className="inline-flex items-center gap-2 text-xs font-medium">
                              <Compass className="w-3.5 h-3.5 text-indigo-500" />
                              {cmd.label}
                            </span>
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-500">{cmd.hint}</span>
                          </button>
                        ))}
                      </div>
                    )}
                    {globalQuery.trim().length > 0 && suggestions.cves.length > 0 && (
                      <div className="p-2">
                        <div className="px-2 py-1 text-[10px] font-semibold text-slate-400 uppercase">
                          匹配漏洞 (CVE)
                        </div>
                        {suggestions.cves.map((c) => (
                          <button
                            key={c.cve_id}
                            type="button"
                            onClick={() => {
                              setSearchFocused(false);
                              setSelectedCveId(c.cve_id);
                            }}
                            className="w-full px-2.5 py-2 rounded-lg hover:bg-indigo-50/70 flex items-center justify-between gap-2 text-left cursor-pointer"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <span className="font-mono text-xs font-bold text-indigo-600">
                                  {c.cve_id}
                                </span>
                                {c.is_kev === 1 && <KevBadge />}
                              </div>
                              <div className="text-xs text-slate-700 truncate mt-0.5">{c.title}</div>
                            </div>
                            <SeverityBadge severity={c.severity as Severity} compact />
                          </button>
                        ))}
                      </div>
                    )}
                    {globalQuery.trim().length > 0 && suggestions.vendors.length > 0 && (
                      <div className="p-2 bg-slate-50/60">
                        <div className="px-2 py-1 text-[10px] font-semibold text-slate-400 uppercase">
                          匹配厂商
                        </div>
                        <div className="flex flex-wrap gap-1.5 px-2 pb-1">
                          {suggestions.vendors.map((v) => (
                            <button
                              key={v.vendor}
                              type="button"
                              onClick={() => {
                                setSearchFocused(false);
                                handleSelectVendor(v.vendor);
                              }}
                              className="px-2.5 py-1 rounded-md bg-white border border-slate-200 hover:border-indigo-400 text-xs font-medium text-slate-700 cursor-pointer"
                            >
                              {v.vendor} <span className="text-slate-400">({v.count})</span>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}
                    {globalQuery.trim().length > 0 && suggestions.cves.length === 0 && suggestions.vendors.length === 0 && (
                      <div className="p-3 text-xs text-slate-400 text-center">
                        按回车键在全库中深度检索 “{globalQuery}”
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Right: Language Switcher + Live Natural Clock + User Auth Pill */}
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={toggleLang}
              data-no-i18n="true"
              title={lang === 'zh' ? 'Switch to English' : '切换为简体中文'}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 text-[11px] font-bold shadow-2xs transition-colors cursor-pointer"
            >
              <Globe className="w-3.5 h-3.5 text-indigo-600" />
              <span>{lang === 'zh' ? 'EN' : '中文'}</span>
            </button>

            <button
              type="button"
              onClick={() => setCopilotOpen(true)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 text-[11px] font-semibold transition-colors cursor-pointer"
              title="打开安全运维助手（证据驱动·人工审批）"
            >
              <span>安全助手</span>
            </button>

            <LiveClock />

            <div className="inline-flex items-center gap-1.5 pl-2.5 pr-1.5 py-1 rounded-lg bg-indigo-50 border border-indigo-200/80 text-xs">
              <button
                onClick={() => setActiveTab('audit')}
                className="inline-flex items-center gap-1.5 text-indigo-800 font-semibold hover:underline cursor-pointer"
                title="点击进入账号安全与登录审计中心"
              >
                <UserCheck className="w-3.5 h-3.5 text-indigo-600" />
                <span>{currentUser.username}</span>
                {currentUser.mfa_sms_enabled && (
                  <span className="px-1 py-0.5 rounded bg-emerald-100 text-emerald-700 text-[9px] font-bold">
                    MFA
                  </span>
                )}
              </button>
              <button
                onClick={handleLogout}
                title="退出登录"
                className="p-1 rounded hover:bg-indigo-100 text-slate-500 hover:text-rose-600 cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </header>

        {/* Main Workspace Container — Full-Width Edge-to-Edge */}
        {copilotOpen && (
          <Suspense fallback={null}>
            <AiCopilotDrawer open={copilotOpen} onClose={() => setCopilotOpen(false)} />
          </Suspense>
        )}
        <main className="flex-1 px-4 py-2.5 w-full space-y-2.5">
          {/* Compact inline title bar only for modules without their own built-in top toolbar title */}
          {(() => {
            const hasInlineTitle =
              activeTab === 'dashboard' ||
              activeTab === 'assets' ||
              activeTab === 'security_events' ||
              activeTab === 'soar' ||
              activeTab === 'hot_intel' ||
              (activeTab === 'edr' && (exposureSection === 'vulns' || exposureSection === 'ports' || exposureSection === 'weak_pass'));
            if (hasInlineTitle) return null;
            return (
              <div className="bg-white rounded-lg border border-slate-200 px-3.5 py-2 flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="text-sm font-bold text-slate-900">{currentPageTitle}</span>
                  {activeTab === 'trends' && dashboardData && (
                    <span className="text-[11px] text-slate-500">
                      统计周期：<b className="text-indigo-600 font-mono">{dashboardData.meta.calendarYear}（{dashboardData.meta.startDate} ~ {dashboardData.meta.endDate}）</b>
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {(activeTab === 'vulnerabilities' || activeTab === 'exploits') && dashboardData && (
                    <div
                      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded bg-indigo-50/90 border border-indigo-200/70 text-[11px] text-indigo-700 font-medium"
                      title="当前全库漏洞披露时间跨度"
                    >
                      <Database className="w-3 h-3 text-indigo-500" />
                      <span>漏洞范围:</span>
                      <b className="font-mono">
                        {dashboardData.meta.dataMinDate} ~ {dashboardData.meta.dataMaxDate}
                      </b>
                    </div>
                  )}
                  {activeTab === 'trends' && (
                    <button
                      onClick={() => setActiveTab('sync')}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 bg-white hover:border-indigo-300 text-[11px] font-medium text-slate-700 cursor-pointer"
                    >
                      <RefreshCw className="w-3 h-3 text-indigo-600" />
                      数据源同步状态
                    </button>
                  )}
                </div>
              </div>
            );
          })()}

          {/* Active View */}
          <Suspense
            fallback={
              <div className="bg-white rounded-xl border border-slate-200/80 p-5 space-y-4 animate-pulse">
                <div className="flex items-center justify-between">
                  <div className="h-5 w-44 bg-slate-200 rounded-md" />
                  <div className="h-7 w-28 bg-slate-100 rounded-lg" />
                </div>
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                  <div className="h-20 bg-slate-100 rounded-xl" />
                  <div className="h-20 bg-slate-100 rounded-xl" />
                  <div className="h-20 bg-slate-100 rounded-xl" />
                  <div className="h-20 bg-slate-100 rounded-xl" />
                </div>
                <div className="h-56 bg-slate-100 rounded-xl" />
              </div>
            }
          >
          {activeTab === 'dashboard' && (
            <ExecutiveDashboardView
              onNavigate={(tab) => {
                if (tab === 'soar') {
                  setSoarSection('command');
                }
                if (tab === 'ai') {
                  setDefenseRulesTab('ai_studio');
                  setDefenseRulesTabNonce((n) => n + 1);
                  setActiveTab('defense_rules');
                  return;
                }
                setActiveTab(tab);
              }}
              onOpenDataSecurity={(sec) => {
                setDataSecSection(sec);
                setActiveTab('data_security');
              }}
              onDrillToSystem={(systemName) => {
                setAssetSystemJump(systemName);
                setAssetJump(null);
                setActiveTab('assets');
              }}
              onOpenSoarIncident={(incId) => {
                setActiveSoarIncidentId(incId);
                setSoarSection('command');
                setActiveTab('soar');
              }}
            />
          )}

          {activeTab === 'trends' && (
            <DashboardView
              data={dashboardData}
              loading={dashboardLoading}
              timeRange={timeRange}
              onChangeTimeRange={setTimeRange}
              onOpenDetail={setSelectedCveId}
              onDrillDown={handleDrillDown}
            />
          )}

          {activeTab === 'hot_intel' && (
            <HotIntelView
              activeSection={hotIntelSection}
              onChangeSection={setHotIntelSection}
              onOpenCveDetail={setSelectedCveId}
              onStartSoarIncident={(cveId, title) =>
                safeLaunchSoar(
                  { cve_id: cveId, title, trigger_source: 'hot_intel_radar' },
                  { targetSection: 'command' }
                )
              }
            />
          )}

          {activeTab === 'vulnerabilities' && (
            <VulnLibraryView
              filters={vulnFilters}
              onChangeFilters={setVulnFilters}
              onOpenDetail={setSelectedCveId}
              mode="all"
            />
          )}

          {activeTab === 'exploits' && (
            <VulnLibraryView
              filters={vulnFilters}
              onChangeFilters={setVulnFilters}
              onOpenDetail={setSelectedCveId}
              mode="exploits"
            />
          )}

          {activeTab === 'vendors' && <VendorsView onSelectVendor={handleSelectVendor} />}

          {activeTab === 'soar' && (
            <SoarCenterView
              initialItemNumber={assetItemNumber}
              currentUser={currentUser}
              activeSection={soarSection}
              onChangeSection={section => { setAssetItemNumber(''); setSoarSection(section); }}
              initialIncidentId={activeSoarIncidentId}
              onOpenCveDetail={setSelectedCveId}
              onJumpToAiStudio={(cveId) => {
                setAiContext({ cveId, poc: '' });
                setDefenseRulesTab('ai_studio');
                setDefenseRulesTabNonce((n) => n + 1);
                setActiveTab('defense_rules');
              }}
              onJumpToEdr={() => {
                setActiveTab('assets');
              }}
              onJumpToAgenticSoc={() => {
                setAgenticSocSection('incidents');
                setAgenticSocSubTab('cases');
                setActiveTab('agentic_soc');
              }}
            />
          )}

          {activeTab === 'security_events' && (
            <SecurityEventsView
              commander={currentUser?.username || 'admin'}
              initialSubView={securityEventsSubView}
              subViewNonce={securityEventsSubViewNonce}
              onOpenCveDetail={setSelectedCveId}
              onOpenAsset={(assetKeyword) => {
                setAssetJump({ query: assetKeyword || '', nonce: Date.now() });
                setActiveTab('assets');
              }}
              onJumpToSoarIncident={(incId) => {
                setActiveSoarIncidentId(incId);
                setSoarSection('command');
                setActiveTab('soar');
              }}
              onLaunchSoar={(cveId, title, severity) =>
                safeLaunchSoar(
                  { cve_id: cveId || undefined, title: title || '统一风险审计处置工单', severity: severity || 'high', trigger_source: 'unified_risk_audit' },
                  { targetSection: 'command' }
                )
              }
            />
          )}

          {activeTab === 'defense_rules' && (
            <DefenseRulesView
              operator={currentUser?.username || 'admin'}
              initialSubTab={defenseRulesTab}
              tabNonce={defenseRulesTabNonce}
              initialAiCveId={aiContext.cveId}
              initialAiPoc={aiContext.poc}
              onOpenCveDetail={setSelectedCveId}
              onJumpToAiStudio={() => {
                setDefenseRulesTab('ai_studio');
                setDefenseRulesTabNonce((n) => n + 1);
              }}
              onJumpToSecurityEvents={() => setActiveTab('security_events')}
            />
          )}

          {activeTab === 'agentic_soc' && (
            <AgenticSocView
              activeSection={agenticSocSection}
              preferredSubTab={agenticSocSubTab}
              onChangeSection={(sec) => {
                setAgenticSocSection(sec);
                setAgenticSocSubTab(undefined);
              }}
              onJumpToAssets={() => setActiveTab('assets')}
              onJumpToExposure={() => {
                setExposureSection('ports');
                setActiveTab('edr');
              }}
              onLaunchSoar={(cveId, title, severity) =>
                safeLaunchSoar(
                  { cve_id: cveId || undefined, title: title || undefined, severity: severity || 'high', trigger_source: 'agentic_soc' },
                  { targetSection: 'command' }
                )
              }
            />
          )}

          {activeTab === 'assets' && (
            <AssetCenterView
              onHandleRisk={(number, archived) => {
                setAssetItemNumber(number);
                setSoarSection(archived ? 'work_orders' : 'workbench');
                setActiveTab('soar');
              }}
              onJumpToOpsCenter={() => {
                setSoarSection('workbench');
                setActiveTab('soar');
              }}
              initialSearchQuery={assetJump?.query}
              initialSearchNonce={assetJump?.nonce}
              initialSystemName={assetSystemJump}
              onLaunchSoar={(cveId, title, severity) =>
                safeLaunchSoar(
                  { cve_id: cveId || undefined, title: title || undefined, severity: severity || 'high', trigger_source: 'asset_center' },
                  { targetSection: 'command' }
                )
              }
            />
          )}

          {activeTab === 'edr' && (
            <EdrGovernanceView
              activeSection={exposureSection}
              onChangeSection={setExposureSection}
              onOpenAssetCenter={() => setActiveTab('assets')}
              onLaunchSoar={(cveId, title, severity) =>
                safeLaunchSoar(
                  { cve_id: cveId || undefined, title: title || undefined, severity: severity || 'high', trigger_source: 'edr_governance' },
                  { targetSection: 'command' }
                )
              }
            />
          )}

          {activeTab === 'data_security' && (
            <DataSecurityView
              activeSection={dataSecSection}
              onChangeSection={setDataSecSection}
              hideInPageTabs
              onOpenAgenticSocAudit={() => {
                setSecurityEventsSubView('audit');
                setSecurityEventsSubViewNonce((n) => n + 1);
                setActiveTab('security_events');
              }}
              onLaunchSoar={(cveId, title, severity) =>
                safeLaunchSoar(
                  { cve_id: cveId || undefined, title: title || undefined, severity: severity || 'high', trigger_source: 'data_security' },
                  { targetSection: 'command' }
                )
              }
            />
          )}

          {activeTab === 'alerts' && <AlertsView />}

          {activeTab === 'ai' && (
            <DefenseRulesView
              operator={currentUser?.username || 'admin'}
              initialSubTab="ai_studio"
              tabNonce={defenseRulesTabNonce}
              initialAiCveId={aiContext.cveId}
              initialAiPoc={aiContext.poc}
              onOpenCveDetail={setSelectedCveId}
              onJumpToAiStudio={() => {
                setDefenseRulesTab('ai_studio');
                setDefenseRulesTabNonce((n) => n + 1);
              }}
              onJumpToSecurityEvents={() => setActiveTab('security_events')}
            />
          )}

          {activeTab === 'sync' && <SyncCenterView initialTab={syncInitialTab} />}

          {activeTab === 'audit' && (
            <SecurityAuditView
              currentUser={currentUser}
              onUserUpdated={setCurrentUser}
              onOpenLogin={() => setAuthModalOpen(true)}
            />
          )}
          </Suspense>
        </main>
      </div>

      {/* Rich Slide-Over CVE Detail Drawer (lazy-loaded) */}
      {selectedCveId && (
        <Suspense fallback={null}>
          <VulnDetailDrawer
            cveId={selectedCveId}
            onClose={() => setSelectedCveId(null)}
            onStartSoarIncident={(cveId) =>
              safeLaunchSoar(
                { cve_id: cveId, trigger_source: 'tip_vuln_drawer' },
                { targetSection: 'command', closeDrawer: true }
              )
            }
            onOpenAsset={(assetKeyword) => {
              setSelectedCveId(null);
              setAssetJump({ query: assetKeyword || '', nonce: Date.now() });
              setActiveTab('assets');
            }}
            onJumpToSoarIncident={(incId) => {
              setSelectedCveId(null);
              setActiveSoarIncidentId(incId);
              setSoarSection('command');
              setActiveTab('soar');
            }}
            onGenerateAiRule={(cveId, poc) => {
              setSelectedCveId(null);
              setAiContext({ cveId, poc });
              setDefenseRulesTab('ai_studio');
              setDefenseRulesTabNonce((n) => n + 1);
              setActiveTab('defense_rules');
            }}
          />
        </Suspense>
      )}

      {/* User Login / Register Modal (lazy-loaded) */}
      {authModalOpen && (
        <Suspense fallback={null}>
          <AuthModal
            open={authModalOpen}
            onClose={() => setAuthModalOpen(false)}
            onAuthenticated={(user) => setCurrentUser(user)}
          />
        </Suspense>
      )}

      <UiFeedbackHost />
    </div>
  );
}
