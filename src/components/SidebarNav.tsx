import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Cpu,
  Database,
  Flame,
  HardDrive,
  LayoutDashboard,
  Lock,
  MemoryStick,
  Pin,
  PinOff,
  Radar,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Users,
  X,
} from 'lucide-react';
import type { SystemMetrics } from '../api';
import type { NavTab } from '../types';
import { AegisLogoMark } from './AegisLogoMark';
import type { AgenticSocSection, AgenticSocSubTab } from './AgenticSocView';
import type { DataSecuritySection } from './DataSecurityView';
import type { DefenseRulesSubTab } from './DefenseRulesView';
import type { HotIntelSection } from './HotIntelView';
import type { SecurityEventsSubView } from './SecurityEventsView';

type RailId =
  | 'overview'
  | 'intel'
  | 'soar'
  | 'assets'
  | 'detect'
  | 'events'
  | 'defense'
  | 'data_sec'
  | 'system'
  | 'other';

interface NavLeafItem {
  id: string;
  label: string;
  hint?: string;
  isActive: () => boolean;
  onClick: () => void;
}

interface NavDrawerGroup {
  id: string;
  label: string;
  hint?: string;
  isActive: () => boolean;
  onHeaderClick?: () => void;
  children: NavLeafItem[];
}

type DrawerEntry =
  | { kind: 'leaf'; item: NavLeafItem }
  | { kind: 'group'; group: NavDrawerGroup };

export interface SidebarNavProps {
  activeTab: NavTab;
  hotIntelSection: HotIntelSection;
  soarSection: 'workbench' | 'command' | 'work_orders' | 'playbooks' | 'automation' | 'responders' | 'metrics';
  exposureSection: 'vulns' | 'ports' | 'acl_audit' | 'weak_pass' | 'config_baseline';
  securityEventsSubView: SecurityEventsSubView;
  defenseRulesTab: DefenseRulesSubTab;
  dataSecSection: DataSecuritySection;
  agenticSocSection: AgenticSocSection;
  sysMetrics: SystemMetrics | null;
  allowedModules?: string[];
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
  onSelectTab: (tab: NavTab) => void;
  onSelectHotIntel: (section: HotIntelSection) => void;
  onSelectSoar: (section: 'workbench' | 'command' | 'work_orders' | 'playbooks' | 'automation' | 'responders' | 'metrics') => void;
  onSelectExposure: (section: 'vulns' | 'ports' | 'acl_audit' | 'weak_pass' | 'config_baseline') => void;
  onSelectSecurityEvents: (subView: SecurityEventsSubView) => void;
  onSelectDefenseRules: (subTab: DefenseRulesSubTab) => void;
  onSelectDataSecurity: (section: DataSecuritySection) => void;
  onSelectAgenticSoc: (section: AgenticSocSection, subTab?: AgenticSocSubTab) => void;
}

const RAIL_META: Array<{ id: RailId; label: string; title: string; icon: React.ReactNode; hasDrawer: boolean }> = [
  { id: 'overview', label: '总览', title: '态势大盘', icon: <LayoutDashboard className="w-[18px] h-[18px]" />, hasDrawer: false },
  { id: 'soar', label: '运营中心', title: '运营中心', icon: <Siren className="w-[18px] h-[18px]" />, hasDrawer: true },
  { id: 'assets', label: '资产中心', title: '资产中心', icon: <Server className="w-[18px] h-[18px]" />, hasDrawer: false },
  { id: 'detect', label: '弱点管理', title: '弱点管理', icon: <Radar className="w-[18px] h-[18px]" />, hasDrawer: true },
  { id: 'events', label: '安全事件', title: '安全事件', icon: <ShieldAlert className="w-[18px] h-[18px]" />, hasDrawer: true },
  { id: 'data_sec', label: '数据安全', title: '数据安全', icon: <Lock className="w-[18px] h-[18px]" />, hasDrawer: true },
  { id: 'defense', label: '规则防护', title: '规则防护', icon: <Shield className="w-[18px] h-[18px]" />, hasDrawer: true },
  { id: 'intel', label: '情报监测', title: '情报监测', icon: <Flame className="w-[18px] h-[18px]" />, hasDrawer: true },
  { id: 'system', label: '系统管理', title: '系统管理', icon: <Database className="w-[18px] h-[18px]" />, hasDrawer: true },
  { id: 'other', label: '其他', title: '其他', icon: <Activity className="w-[18px] h-[18px]" />, hasDrawer: true },
];

function resolveActiveRail(activeTab: NavTab, soarSection?: string): RailId {
  if (activeTab === 'dashboard') return 'overview';
  if (activeTab === 'hot_intel' || activeTab === 'trends' || activeTab === 'vulnerabilities' || activeTab === 'exploits' || activeTab === 'vendors' || activeTab === 'alerts') {
    return 'intel';
  }
  if (activeTab === 'soar') {
    if (soarSection === 'automation' || soarSection === 'metrics') {
      return 'other';
    }
    return 'soar';
  }
  if (activeTab === 'assets') return 'assets';
  if (activeTab === 'edr') return 'detect';
  if (activeTab === 'security_events') return 'events';
  if (activeTab === 'defense_rules' || activeTab === 'ai') return 'defense';
  if (activeTab === 'data_security') return 'data_sec';
  if (activeTab === 'sync' || activeTab === 'audit') return 'system';
  return 'other';
}

export const SidebarNav: React.FC<SidebarNavProps> = ({
  activeTab,
  hotIntelSection,
  soarSection,
  exposureSection,
  securityEventsSubView,
  defenseRulesTab,
  dataSecSection,
  agenticSocSection,
  sysMetrics,
  allowedModules,
  mobileOpen = false,
  onCloseMobile,
  onSelectTab,
  onSelectHotIntel,
  onSelectSoar,
  onSelectExposure,
  onSelectSecurityEvents,
  onSelectDefenseRules,
  onSelectDataSecurity,
  onSelectAgenticSoc,
}) => {
  const activeRail = resolveActiveRail(activeTab, soarSection);
  const [openRail, setOpenRail] = useState<RailId | null>(null);
  const [pinned, setPinned] = useState<boolean>(() => {
    try {
      return localStorage.getItem('aegisops_sidebar_pinned') === '1';
    } catch {
      return false;
    }
  });
  // 3rd-level groups default to expanded so 2nd+3rd levels are immediately visible in the drawer
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({
    vuln_trends: true,
    attack_surface: true,
    security_events: true,
    agentic_soc: true,
  });

  useEffect(() => {
    try {
      localStorage.setItem('aegisops_sidebar_pinned', pinned ? '1' : '0');
    } catch {
      // ignore storage errors
    }
  }, [pinned]);

  useEffect(() => {
    if (pinned && RAIL_META.find((r) => r.id === activeRail)?.hasDrawer) {
      setOpenRail(activeRail);
    }
  }, [activeRail, pinned]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (mobileOpen) onCloseMobile?.();
        else if (!pinned) setOpenRail(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [pinned, mobileOpen, onCloseMobile]);

  const navigateLeaf = (fn: () => void) => {
    fn();
    if (!pinned) setOpenRail(null);
    onCloseMobile?.();
  };

  const drawerEntriesMap = useMemo<Record<RailId, DrawerEntry[]>>(
    () => ({
      overview: [],
      assets: [],
      intel: [
        {
          kind: 'leaf',
          item: {
            id: 'hot_intel_featured',
            label: '精选',
            hint: '双维严选 · 今日必处置',
            isActive: () => activeTab === 'hot_intel' && hotIntelSection === 'featured',
            onClick: () => navigateLeaf(() => onSelectHotIntel('featured')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'hot_intel_feed',
            label: '全部漏洞动态',
            hint: '跨源去重实时资讯流',
            isActive: () => activeTab === 'hot_intel' && hotIntelSection === 'feed',
            onClick: () => navigateLeaf(() => onSelectHotIntel('feed')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'hot_intel_rankings',
            label: '热点榜',
            hint: '热点情报 · 事件聚簇',
            isActive: () => activeTab === 'hot_intel' && hotIntelSection === 'rankings',
            onClick: () => navigateLeaf(() => onSelectHotIntel('rankings')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'hot_intel_daily',
            label: '漏洞报告',
            hint: '日报 · 周报 · 月报 · 日历',
            isActive: () => activeTab === 'hot_intel' && hotIntelSection === 'daily',
            onClick: () => navigateLeaf(() => onSelectHotIntel('daily')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'hot_intel_poc',
            label: 'POC 索引',
            hint: '全局公开 PoC / Exploit',
            isActive: () => activeTab === 'hot_intel' && hotIntelSection === 'poc',
            onClick: () => navigateLeaf(() => onSelectHotIntel('poc')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'hot_intel_src',
            label: 'SRC 情报',
            hint: '国内外 SRC 官方通告',
            isActive: () => activeTab === 'hot_intel' && hotIntelSection === 'src',
            onClick: () => navigateLeaf(() => onSelectHotIntel('src')),
          },
        },
        {
          kind: 'group',
          group: {
            id: 'vuln_trends',
            label: '漏洞趋势',
            hint: '趋势大盘·情报库·厂商生态',
            isActive: () => activeTab === 'trends' || activeTab === 'vulnerabilities' || activeTab === 'vendors' || activeTab === 'exploits',
            children: [
              {
                id: 'trends',
                label: '趋势大盘',
                hint: 'CVE 全量趋势与多维分析',
                isActive: () => activeTab === 'trends',
                onClick: () => navigateLeaf(() => onSelectTab('trends')),
              },
              {
                id: 'vulnerabilities',
                label: '漏洞情报库',
                hint: '全量 CVE · PoC 与 KEV 检索',
                isActive: () => activeTab === 'vulnerabilities' || activeTab === 'exploits',
                onClick: () => navigateLeaf(() => onSelectTab('vulnerabilities')),
              },
              {
                id: 'vendors',
                label: '厂商与生态',
                hint: '厂商热力图 & OSV 生态',
                isActive: () => activeTab === 'vendors',
                onClick: () => navigateLeaf(() => onSelectTab('vendors')),
              },
            ],
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'alerts',
            label: '情报订阅',
            hint: '规则推送·RSS·Agent订阅',
            isActive: () => activeTab === 'alerts',
            onClick: () => navigateLeaf(() => onSelectTab('alerts')),
          },
        },
      ],
      soar: [
        {
          kind: 'leaf',
          item: {
            id: 'soar_workbench',
            label: '运营工作台',
            hint: '日常安全问题 · 应急响应 · 历史处理',
            isActive: () =>
              activeTab === 'soar' &&
              (soarSection === 'workbench' || soarSection === 'command' || soarSection === 'work_orders'),
            onClick: () => navigateLeaf(() => onSelectSoar('workbench')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'soar_playbooks',
            label: '统一编排',
            hint: '6步标准流程编排 · 角色与人员配置',
            isActive: () => activeTab === 'soar' && soarSection === 'playbooks',
            onClick: () => navigateLeaf(() => onSelectSoar('playbooks')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'soar_responders',
            label: '人员调度',
            hint: '组织 · 角色 · 值班表与自动派单',
            isActive: () => activeTab === 'soar' && soarSection === 'responders',
            onClick: () => navigateLeaf(() => onSelectSoar('responders')),
          },
        },
      ],
      detect: [
        {
          kind: 'group',
          group: {
            id: 'attack_surface',
            label: '暴露面管理',
            hint: '漏洞·端口·ACL·基线·弱口令',
            isActive: () => activeTab === 'edr',
            children: [
              {
                id: 'as_vulns',
                label: '漏洞管理',
                isActive: () => activeTab === 'edr' && exposureSection === 'vulns',
                onClick: () => navigateLeaf(() => onSelectExposure('vulns')),
              },
              {
                id: 'as_ports',
                label: '高危端口',
                isActive: () => activeTab === 'edr' && exposureSection === 'ports',
                onClick: () => navigateLeaf(() => onSelectExposure('ports')),
              },
              {
                id: 'as_acl',
                label: 'ACL审计',
                isActive: () => activeTab === 'edr' && exposureSection === 'acl_audit',
                onClick: () => navigateLeaf(() => onSelectExposure('acl_audit')),
              },
              {
                id: 'as_config_baseline',
                label: '配置基线',
                isActive: () => activeTab === 'edr' && exposureSection === 'config_baseline',
                onClick: () => navigateLeaf(() => onSelectExposure('config_baseline')),
              },
              {
                id: 'as_weak',
                label: '弱口令',
                isActive: () => activeTab === 'edr' && exposureSection === 'weak_pass',
                onClick: () => navigateLeaf(() => onSelectExposure('weak_pass')),
              },
            ],
          },
        },
      ],
      events: [
        {
          kind: 'leaf',
          item: {
            id: 'se_duty',
            label: '事件值守',
            hint: 'ATT&CK 研判·SOAR处置·告警流',
            isActive: () =>
              activeTab === 'security_events' &&
              (securityEventsSubView === 'duty' || securityEventsSubView === 'workbench' || securityEventsSubView === 'audit'),
            onClick: () => navigateLeaf(() => onSelectSecurityEvents('duty')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'se_api',
            label: 'API配置',
            hint: '外部告警接入',
            isActive: () => activeTab === 'security_events' && securityEventsSubView === 'api',
            onClick: () => navigateLeaf(() => onSelectSecurityEvents('api')),
          },
        },
      ],
      defense: [
        {
          kind: 'leaf',
          item: {
            id: 'dr_rules',
            label: '防护规则',
            hint: '防火墙·WAF·EDR·检测',
            isActive: () => activeTab === 'defense_rules' && defenseRulesTab === 'rules',
            onClick: () => navigateLeaf(() => onSelectDefenseRules('rules')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'dr_ai',
            label: 'AI规则工坊',
            hint: '生成·校验·测试·发布',
            isActive: () => (activeTab === 'defense_rules' && defenseRulesTab === 'ai_studio') || activeTab === 'ai',
            onClick: () => navigateLeaf(() => onSelectDefenseRules('ai_studio')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'dr_conn',
            label: 'API配置',
            hint: '设备下发连接器',
            isActive: () => activeTab === 'defense_rules' && defenseRulesTab === 'connectors',
            onClick: () => navigateLeaf(() => onSelectDefenseRules('connectors')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'dr_dispatch',
            label: '下发记录',
            hint: '推送与校验日志',
            isActive: () => activeTab === 'defense_rules' && defenseRulesTab === 'dispatches',
            onClick: () => navigateLeaf(() => onSelectDefenseRules('dispatches')),
          },
        },
      ],
      data_sec: [
        {
          kind: 'leaf',
          item: {
            id: 'ds_assets',
            label: '数据资产',
            isActive: () => activeTab === 'data_security' && dataSecSection === 'assets',
            onClick: () => navigateLeaf(() => onSelectDataSecurity('assets')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'ds_lineage',
            label: '数据血缘',
            isActive: () => activeTab === 'data_security' && dataSecSection === 'lineage',
            onClick: () => navigateLeaf(() => onSelectDataSecurity('lineage')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'ds_catalog',
            label: '数据目录',
            isActive: () => activeTab === 'data_security' && dataSecSection === 'catalog',
            onClick: () => navigateLeaf(() => onSelectDataSecurity('catalog')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'ds_classification',
            label: '分类分级',
            isActive: () => activeTab === 'data_security' && dataSecSection === 'classification',
            onClick: () => navigateLeaf(() => onSelectDataSecurity('classification')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'ds_masking',
            label: '加密脱敏',
            isActive: () => activeTab === 'data_security' && dataSecSection === 'masking',
            onClick: () => navigateLeaf(() => onSelectDataSecurity('masking')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'ds_baselines',
            label: '安全基线',
            isActive: () => activeTab === 'data_security' && dataSecSection === 'baselines',
            onClick: () => navigateLeaf(() => onSelectDataSecurity('baselines')),
          },
        },
      ],
      system: [
        {
          kind: 'leaf',
          item: {
            id: 'sync',
            label: '数据源配置',
            hint: '情报同步与连接器',
            isActive: () => activeTab === 'sync',
            onClick: () => navigateLeaf(() => onSelectTab('sync')),
          },
        },
        {
          kind: 'leaf',
          item: {
            id: 'audit',
            label: '账号与审计',
            hint: '账号·登录·操作审计',
            isActive: () => activeTab === 'audit',
            onClick: () => navigateLeaf(() => onSelectTab('audit')),
          },
        },
      ],
      other: [
        {
          kind: 'leaf',
          item: {
            id: 'other_automation',
            label: '执行监控',
            hint: 'R0-R4 审批 · 流程监控 · 运营度量',
            isActive: () => activeTab === 'soar' && (soarSection === 'automation' || soarSection === 'metrics'),
            onClick: () => navigateLeaf(() => onSelectSoar('automation')),
          },
        },
        {
          kind: 'group',
          group: {
            id: 'agentic_soc',
            label: 'AgenticSOC',
            hint: '值守·调查·资产·规则·设置',
            isActive: () => activeTab === 'agentic_soc',
            children: [
              {
                id: 'soc_command',
                label: '值守台',
                isActive: () => activeTab === 'agentic_soc' && agenticSocSection === 'command',
                onClick: () => navigateLeaf(() => onSelectAgenticSoc('command')),
              },
              {
                id: 'soc_incidents',
                label: '事件调查',
                isActive: () => activeTab === 'agentic_soc' && agenticSocSection === 'incidents',
                onClick: () => navigateLeaf(() => onSelectAgenticSoc('incidents')),
              },
              {
                id: 'soc_asset_threat',
                label: '资产威胁',
                isActive: () => activeTab === 'agentic_soc' && agenticSocSection === 'asset-threat',
                onClick: () => navigateLeaf(() => onSelectAgenticSoc('asset-threat')),
              },
              {
                id: 'soc_rules',
                label: '检测规则',
                isActive: () => activeTab === 'agentic_soc' && agenticSocSection === 'detection-rules',
                onClick: () => navigateLeaf(() => onSelectAgenticSoc('detection-rules')),
              },
              {
                id: 'soc_settings',
                label: '接入设置',
                isActive: () => activeTab === 'agentic_soc' && agenticSocSection === 'settings',
                onClick: () => navigateLeaf(() => onSelectAgenticSoc('settings')),
              },
            ],
          },
        },
      ],
    }),
    [
      activeTab,
      soarSection,
      exposureSection,
      securityEventsSubView,
      hotIntelSection,
      defenseRulesTab,
      dataSecSection,
      agenticSocSection,
      pinned,
    ]
  );

  const hoverCloseTimerRef = useRef<number | null>(null);

  const cancelHoverClose = () => {
    if (hoverCloseTimerRef.current !== null) {
      window.clearTimeout(hoverCloseTimerRef.current);
      hoverCloseTimerRef.current = null;
    }
  };

  const scheduleHoverClose = () => {
    if (pinned) return;
    cancelHoverClose();
    hoverCloseTimerRef.current = window.setTimeout(() => {
      setOpenRail(null);
      hoverCloseTimerRef.current = null;
    }, 160);
  };

  useEffect(() => {
    return () => cancelHoverClose();
  }, []);

  const handleRailHover = (rail: (typeof RAIL_META)[number]) => {
    cancelHoverClose();
    if (rail.hasDrawer) {
      setOpenRail(rail.id);
    } else if (!pinned) {
      setOpenRail(null);
    }
  };

  const handleRailClick = (rail: (typeof RAIL_META)[number]) => {
    if (!rail.hasDrawer) {
      if (rail.id === 'overview') onSelectTab('dashboard');
      else if (rail.id === 'assets') onSelectTab('assets');
      if (!pinned) setOpenRail(null);
      onCloseMobile?.();
      return;
    }
    const entries = drawerEntriesMap[rail.id] || [];
    const firstEntry = entries[0];
    const defaultLeaf =
      firstEntry?.kind === 'leaf'
        ? firstEntry.item
        : firstEntry?.kind === 'group'
        ? firstEntry.group.children[0]
        : null;
    if (defaultLeaf) {
      defaultLeaf.onClick();
      if (pinned) setOpenRail(rail.id);
      return;
    }
    if (openRail === rail.id && !pinned) {
      setOpenRail(null);
      return;
    }
    setOpenRail(rail.id);
  };

  const toggleGroup = (id: string) => {
    setExpandedGroups((p) => ({ ...p, [id]: !p[id] }));
  };

  const effectiveDrawerRail = openRail && RAIL_META.find((r) => r.id === openRail)?.hasDrawer ? openRail : null;
  const activeDrawerMeta = effectiveDrawerRail ? RAIL_META.find((r) => r.id === effectiveDrawerRail) : null;
  const activeDrawerEntries = effectiveDrawerRail ? drawerEntriesMap[effectiveDrawerRail] || [] : [];

  const renderDrawerPanel = (isMobileOverlay: boolean) => {
    if (!activeDrawerMeta) return null;
    return (
      <div className="flex flex-col h-full w-56 bg-white border-r border-slate-200/90">
        {/* Drawer Header */}
        <div className="h-14 px-3.5 border-b border-slate-100 flex items-center justify-between gap-2 shrink-0">
          <div className="min-w-0">
            <div className="text-xs font-extrabold text-slate-900 truncate">{activeDrawerMeta.label}</div>
            <div className="text-[10px] text-slate-400 truncate">{activeDrawerMeta.title}</div>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            {!isMobileOverlay && (
              <button
                type="button"
                onClick={() => setPinned((v) => !v)}
                title={pinned ? '取消固定（点击外侧自动收起）' : '固定菜单（常驻侧边展开）'}
                className={`p-1 rounded-md cursor-pointer transition-colors ${
                  pinned
                    ? 'bg-indigo-50 text-indigo-600'
                    : 'text-slate-400 hover:bg-slate-100 hover:text-slate-700'
                }`}
              >
                {pinned ? <Pin className="w-3.5 h-3.5" /> : <PinOff className="w-3.5 h-3.5" />}
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setPinned(false);
                setOpenRail(null);
                if (isMobileOverlay) onCloseMobile?.();
              }}
              title="收起菜单"
              className="p-1 rounded-md text-slate-400 hover:bg-slate-100 hover:text-slate-700 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* 2nd & 3rd Level Navigation Entries */}
        <div className="flex-1 overflow-y-auto px-2.5 py-3 space-y-1">
          {activeDrawerEntries.map((entry) => {
            if (entry.kind === 'leaf') {
              const isAct = entry.item.isActive();
              return (
                <button
                  key={entry.item.id}
                  type="button"
                  onClick={entry.item.onClick}
                  title={entry.item.hint}
                  className={`w-full text-left px-3 py-2 rounded-lg text-xs transition-colors cursor-pointer flex flex-col gap-0.5 ${
                    isAct
                      ? 'bg-blue-50 text-blue-700 font-bold border border-blue-100'
                      : 'text-slate-700 hover:bg-slate-50 hover:text-slate-900 border border-transparent'
                  }`}
                >
                  <span className="truncate leading-tight">{entry.item.label}</span>
                </button>
              );
            }

            const { group } = entry;
            const isOpen = expandedGroups[group.id] !== false;
            const groupAct = group.isActive();
            return (
              <div key={group.id} className="space-y-0.5 pt-0.5">
                <button
                  type="button"
                  onClick={() => toggleGroup(group.id)}
                  title={group.hint}
                  className={`w-full px-3 py-2 rounded-lg text-xs flex items-center justify-between gap-2 cursor-pointer transition-colors ${
                    groupAct
                      ? 'bg-indigo-50/70 text-indigo-700 font-bold'
                      : 'text-slate-700 hover:bg-slate-50 font-semibold'
                  }`}
                >
                  <span className="truncate">{group.label}</span>
                  {isOpen ? (
                    <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  ) : (
                    <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  )}
                </button>
                {isOpen && (
                  <div className="ml-3 pl-2.5 border-l-2 border-slate-100 space-y-0.5 py-0.5">
                    {group.children.map((child) => {
                      const cAct = child.isActive();
                      return (
                        <button
                          key={child.id}
                          type="button"
                          onClick={child.onClick}
                          title={child.hint}
                          className={`w-full text-left px-2.5 py-1.5 rounded-md text-[11px] transition-colors cursor-pointer truncate ${
                            cAct
                              ? 'bg-blue-600 text-white font-semibold shadow-2xs'
                              : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                          }`}
                        >
                          {child.label}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Full Real-Time System Metrics Footer inside Drawer */}
        <div className="p-3 m-2.5 rounded-xl bg-slate-50 border border-slate-200/80 space-y-2 shrink-0">
          <div className="grid grid-cols-2 gap-2">
            <div className="space-y-1">
              <div className="flex items-center justify-between text-[10px] text-slate-500">
                <span className="inline-flex items-center gap-1">
                  <Cpu className="w-3 h-3 text-indigo-500" /> CPU
                </span>
                <span className="font-mono font-bold text-slate-800">{sysMetrics ? `${sysMetrics.cpuPct}%` : '—'}</span>
              </div>
              <div className="h-1 bg-slate-200 rounded-full overflow-hidden">
                <div className="h-full bg-indigo-500 rounded-full" style={{ width: `${sysMetrics?.cpuPct ?? 0}%` }} />
              </div>
            </div>
            <div className="space-y-1">
              <div className="flex items-center justify-between text-[10px] text-slate-500">
                <span className="inline-flex items-center gap-1">
                  <MemoryStick className="w-3 h-3 text-sky-500" /> 内存
                </span>
                <span className="font-mono font-bold text-slate-800">{sysMetrics ? `${sysMetrics.memPct}%` : '—'}</span>
              </div>
              <div className="h-1 bg-slate-200 rounded-full overflow-hidden">
                <div className="h-full bg-sky-500 rounded-full" style={{ width: `${sysMetrics?.memPct ?? 0}%` }} />
              </div>
            </div>
          </div>
          <div className="pt-1.5 border-t border-slate-200/70 flex items-center justify-between text-[10px]">
            <span className="inline-flex items-center gap-1 text-slate-500">
              <HardDrive className="w-3 h-3 text-slate-400" />
              <span className="font-mono font-semibold text-slate-700">{sysMetrics?.dbSize ?? '—'}</span>
            </span>
            <span className="inline-flex items-center gap-1 text-emerald-700 font-mono font-semibold">
              <Users className="w-3 h-3 text-emerald-500" />
              {sysMetrics ? `${sysMetrics.onlineUsers} 在线` : '—'}
            </span>
          </div>
        </div>
      </div>
    );
  };

  const renderRailContent = () => (
    <div className="flex flex-col h-full w-[72px] shrink-0 bg-white border-r border-slate-200/80 select-none">
      {/* Top Brand Geometric Prism Emblem */}
      <div className="h-14 flex items-center justify-center border-b border-slate-100 shrink-0">
        <button
          type="button"
          onClick={() => {
            onSelectTab('dashboard');
            if (!pinned) setOpenRail(null);
            onCloseMobile?.();
          }}
          title="AegisOps · 基于风险驱动的安全运营平台"
          className="w-9 h-9 rounded-lg bg-white border border-slate-200/90 shadow-2xs hover:border-indigo-300 hover:bg-indigo-50/40 transition-colors flex items-center justify-center cursor-pointer"
        >
          <AegisLogoMark className="w-6 h-6" />
        </button>
      </div>

      {/* Primary Icon + Short Label Rail */}
      <nav className="flex-1 overflow-y-auto py-2.5 px-1 space-y-1">
        {RAIL_META.filter(
          (rail) => !allowedModules || allowedModules.includes('*') || allowedModules.includes(rail.id)
        ).map((rail) => {
          const isCurr = activeRail === rail.id;
          const isOpen = effectiveDrawerRail === rail.id;
          const highlighted = isCurr || isOpen;
          return (
            <button
              key={rail.id}
              type="button"
              onMouseEnter={() => handleRailHover(rail)}
              onClick={() => handleRailClick(rail)}
              title={rail.title}
              className="relative w-full py-1.5 px-0.5 flex flex-col items-center justify-center gap-1 rounded-lg cursor-pointer group transition-colors"
            >
              {isCurr && (
                <span className="absolute left-0 top-1/2 -translate-y-1/2 w-[3px] h-6 rounded-r bg-blue-600" />
              )}
              <span
                className={`w-9 h-8 rounded-lg flex items-center justify-center transition-colors ${
                  highlighted
                    ? 'bg-blue-50 text-blue-600'
                    : 'text-slate-600 group-hover:bg-slate-100 group-hover:text-slate-900'
                }`}
              >
                {rail.icon}
              </span>
              <span
                className={`text-[11px] leading-tight text-center tracking-tight ${
                  highlighted ? 'text-blue-600 font-bold' : 'text-slate-600 group-hover:text-slate-900 font-medium'
                }`}
              >
                {rail.label}
              </span>
            </button>
          );
        })}
      </nav>

      {/* Compact Live System Telemetry inside 72px Rail */}
      <div
        className="mx-1.5 my-2.5 p-2 rounded-lg bg-slate-50 border border-slate-200/80 text-center space-y-1 shrink-0"
        title={`CPU: ${sysMetrics?.cpuPct ?? '—'}% · 内存: ${sysMetrics?.memPct ?? '—'}% · DB存储: ${sysMetrics?.dbSize ?? '—'} · 在线: ${sysMetrics?.onlineUsers ?? '—'}`}
      >
        <div className="text-[10px] font-mono text-slate-600 leading-none">
          <span className="text-slate-400">C </span>
          <b className="text-slate-800">{sysMetrics ? `${sysMetrics.cpuPct}%` : '—'}</b>
        </div>
        <div className="text-[10px] font-mono text-slate-600 leading-none">
          <span className="text-slate-400">M </span>
          <b className="text-slate-800">{sysMetrics ? `${sysMetrics.memPct}%` : '—'}</b>
        </div>
        <div className="pt-1 border-t border-slate-200/70 flex items-center justify-center gap-1 text-[10px] font-mono font-bold text-emerald-700 leading-none">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
          <span>{sysMetrics ? sysMetrics.onlineUsers : '—'}</span>
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Sticky Narrow Rail + Docked or Floating 2nd/3rd-Level Drawer */}
      <div
        className="hidden lg:flex shrink-0 sticky top-0 h-screen z-40"
        onMouseEnter={cancelHoverClose}
        onMouseLeave={scheduleHoverClose}
      >
        {renderRailContent()}
        {effectiveDrawerRail && pinned && renderDrawerPanel(false)}
      </div>

      {/* Desktop Floating Overlay Drawer (when unpinned, opens on hover & auto-closes on mouse leave) */}
      {effectiveDrawerRail && !pinned && (
        <div
          className="hidden lg:block fixed left-[72px] top-0 bottom-0 z-40 shadow-xl"
          onMouseEnter={cancelHoverClose}
          onMouseLeave={scheduleHoverClose}
        >
          {renderDrawerPanel(false)}
        </div>
      )}

      {/* Mobile Slide-Over Rail + Drawer */}
      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div className="fixed inset-0 bg-slate-900/40" onClick={onCloseMobile} />
          <div className="relative z-10 flex h-full shadow-2xl">
            {renderRailContent()}
            {effectiveDrawerRail && renderDrawerPanel(true)}
          </div>
        </div>
      )}
    </>
  );
};
