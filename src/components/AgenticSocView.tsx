import React, { Component, Suspense, lazy, type ErrorInfo, type ReactNode, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ChevronDown,
  ChevronUp,
  RefreshCw,
  Siren,
} from 'lucide-react';
import { fetchAgenticSocHealth, fetchAgenticSocTicketsSummary } from '../api';
import GuidePet from '../agentic-soc/GuidePet';
import { AppProvider, quotaSnapshot, useApp } from '../agentic-soc/state';
import type { Page } from '../agentic-soc/types';

const AgentMesh = lazy(() => import('../agentic-soc/views/AgentMesh'));
const AssetRisk = lazy(() => import('../agentic-soc/views/AssetRisk'));
const Cases = lazy(() => import('../agentic-soc/views/Cases'));
const CommandCenter = lazy(() => import('../agentic-soc/views/CommandCenter'));
const DataPlane = lazy(() => import('../agentic-soc/views/DataPlane'));
const DetectionCode = lazy(() => import('../agentic-soc/views/DetectionCode'));
const DetectionModels = lazy(() => import('../agentic-soc/views/DetectionModels'));
const GuidePanel = lazy(() => import('../agentic-soc/views/Home'));
const KnowledgeGraph = lazy(() => import('../agentic-soc/views/KnowledgeGraph'));
const McpConfig = lazy(() => import('../agentic-soc/views/McpConfig'));
const NoiseReduction = lazy(() => import('../agentic-soc/views/NoiseReduction'));
const Notify = lazy(() => import('../agentic-soc/views/Notify'));
const Tenancy = lazy(() => import('../agentic-soc/views/Tenancy'));
const AssetToxicCombinationsPanel = lazy(() =>
  import('./AssetToxicCombinationsPanel').then((m) => ({ default: m.AssetToxicCombinationsPanel }))
);
const UnifiedRiskAuditPanel = lazy(() =>
  import('./UnifiedRiskAuditPanel').then((m) => ({ default: m.UnifiedRiskAuditPanel }))
);

export type AgenticSocSection =
  | 'command'
  | 'incidents'
  | 'asset-threat'
  | 'detection-rules'
  | 'settings';

export type AgenticSocSubTab =
  | 'command'
  | 'cases'
  | 'audit'
  | 'noise'
  | 'asset-risk'
  | 'graph'
  | 'toxic'
  | 'dac'
  | 'agents'
  | 'data'
  | 'models'
  | 'mcp'
  | 'notify'
  | 'tenancy';

interface AgenticSocViewProps {
  activeSection?: AgenticSocSection;
  preferredSubTab?: AgenticSocSubTab;
  onChangeSection?: (section: AgenticSocSection) => void;
  onLaunchSoar: (cveId: string, title: string, severity?: 'critical' | 'high' | 'medium' | 'low') => Promise<void> | void;
  onJumpToAssets?: () => void;
  onJumpToExposure?: () => void;
}

const SECTION_TABS: Record<
  AgenticSocSection,
  Array<{ key: AgenticSocSubTab; label: string; hint?: string }>
> = {
  command: [{ key: 'command', label: '值守台' }],
  incidents: [
    { key: 'cases', label: '安全事件与六岗调查', hint: '自动分诊 · 六岗调查 · 研判处置' },
    { key: 'audit', label: '统一风险审计', hint: '5场景统一日志接入与审计规则' },
    { key: 'noise', label: '四层日志降噪', hint: '静态检测 · 规则去重 · 滑动聚合 · 语义归并' },
  ],
  'asset-threat': [
    { key: 'asset-risk', label: '单资产威胁溯源与止血', hint: '单主机日志 → 告警 → 攻击故事 → 一键止血' },
    { key: 'graph', label: '组织拓扑与越权路径', hint: '多租户边界 · 资产权重 · 越权路径' },
    { key: 'toxic', label: '暴露与有毒组合', hint: '联动暴露面检测 + 资产中心 + SOC 入侵告警' },
  ],
  'detection-rules': [
    { key: 'dac', label: '风险检测模型 (DaC)', hint: '检测规则即代码与灰度发布' },
    { key: 'agents', label: '六岗智能体编排', hint: '协同岗位职责与推理模型绑定' },
  ],
  settings: [
    { key: 'data', label: '数据源管理 (OCSF)', hint: '日志数据源接入与连通探针' },
    { key: 'models', label: '大模型推理配置', hint: 'OpenAI 兼容推理服务配置' },
    { key: 'mcp', label: 'MCP 工具与护栏', hint: '受控工具调用与安全护栏' },
    { key: 'notify', label: '告警通道与工单', hint: '钉钉 / 邮件 / 短信与工单联动' },
    { key: 'tenancy', label: 'Token 与成本配额', hint: '大模型消耗与预算控制' },
  ],
};

function isNativeSocPage(tab: AgenticSocSubTab): tab is Exclude<AgenticSocSubTab, 'audit' | 'toxic'> {
  return tab !== 'audit' && tab !== 'toxic';
}

function defaultTabForSection(section: AgenticSocSection): AgenticSocSubTab {
  return SECTION_TABS[section][0].key;
}

function sectionHasTab(section: AgenticSocSection, tab?: AgenticSocSubTab): tab is AgenticSocSubTab {
  if (!tab) return false;
  return SECTION_TABS[section].some((item) => item.key === tab);
}

function mapPageToSectionAndTab(p: Page): { section: AgenticSocSection; tab: AgenticSocSubTab } {
  if (p === 'command' || p === 'command-v2') return { section: 'command', tab: 'command' };
  if (p === 'cases' || p === 'investigation') return { section: 'incidents', tab: 'cases' };
  if (p === 'noise') return { section: 'incidents', tab: 'noise' };
  if (p === 'asset-risk') return { section: 'asset-threat', tab: 'asset-risk' };
  if (p === 'graph') return { section: 'asset-threat', tab: 'graph' };
  if (p === 'dac') return { section: 'detection-rules', tab: 'dac' };
  if (p === 'agents') return { section: 'detection-rules', tab: 'agents' };
  if (p === 'data') return { section: 'settings', tab: 'data' };
  if (p === 'models') return { section: 'settings', tab: 'models' };
  if (p === 'mcp') return { section: 'settings', tab: 'mcp' };
  if (p === 'notify') return { section: 'settings', tab: 'notify' };
  return { section: 'settings', tab: 'tenancy' };
}

class SocErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('[AgenticSOC Render Error]', error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="bg-white rounded-xl border border-rose-200 p-8 text-center space-y-2 text-xs">
          <div className="text-sm font-bold text-rose-700">AgenticSOC 子视图加载异常</div>
          <div className="text-slate-600">{this.state.error.message}</div>
          <button
            type="button"
            onClick={() => this.setState({ error: null })}
            className="px-3 py-1.5 rounded-lg bg-indigo-600 text-white font-semibold cursor-pointer"
          >
            重试渲染
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

const AgenticSocInner: React.FC<AgenticSocViewProps> = ({
  activeSection = 'command',
  preferredSubTab,
  onChangeSection,
  onLaunchSoar,
  onJumpToAssets,
  onJumpToExposure,
}) => {
  const { state, dispatch } = useApp();
  const quota = quotaSnapshot(state);
  const initialTab: AgenticSocSubTab = sectionHasTab(activeSection, preferredSubTab)
    ? preferredSubTab
    : defaultTabForSection(activeSection);
  const [subTab, setSubTab] = useState<AgenticSocSubTab>(initialTab);
  const prevPageRef = useRef<Page>(state.page);
  const skipNextSyncRef = useRef<boolean>(false);

  const [health, setHealth] = useState<{ ok: boolean; latencyMs?: number; schemaVersion?: number } | null>(null);
  const [dutyStats, setDutyStats] = useState<{ open: number; total: number } | null>(null);
  const [loadingHealth, setLoadingHealth] = useState(false);

  const loadTelemetry = async () => {
    setLoadingHealth(true);
    try {
      const [h, t] = await Promise.all([
        fetchAgenticSocHealth().catch(() => ({ ok: false })),
        fetchAgenticSocTicketsSummary().catch(() => null),
      ]);
      setHealth(h);
      if (t) {
        const total = Number(t.total ?? 0);
        const resolved = Number(t.resolved ?? 0);
        setDutyStats({ open: Math.max(0, total - resolved), total });
      }
    } finally {
      setLoadingHealth(false);
    }
  };

  useEffect(() => {
    loadTelemetry();
  }, []);

  // Sync external sidebar section / deep-link preferredSubTab into local tab + AgenticSOC router
  useEffect(() => {
    const nextTab = sectionHasTab(activeSection, preferredSubTab)
      ? preferredSubTab
      : sectionHasTab(activeSection, subTab)
      ? subTab
      : defaultTabForSection(activeSection);

    if (nextTab !== subTab) {
      setSubTab(nextTab);
    }
    if (isNativeSocPage(nextTab)) {
      const mapped = mapPageToSectionAndTab(state.page);
      if (mapped.tab !== nextTab) {
        skipNextSyncRef.current = true;
        dispatch({ type: 'goto', page: nextTab });
      }
    }
  }, [activeSection, preferredSubTab]);

  // Sync internal AgenticSOC dispatches (e.g. CommandCenter -> cases, KnowledgeGraph -> asset-risk, Home -> models/data)
  useEffect(() => {
    if (prevPageRef.current !== state.page) {
      prevPageRef.current = state.page;
      if (skipNextSyncRef.current) {
        skipNextSyncRef.current = false;
        return;
      }
      const mapped = mapPageToSectionAndTab(state.page);
      setSubTab(mapped.tab);
      if (mapped.section !== activeSection) {
        onChangeSection?.(mapped.section);
      }
    }
  }, [state.page, activeSection, onChangeSection]);

  const handleSelectSubTab = (tab: AgenticSocSubTab) => {
    setSubTab(tab);
    if (isNativeSocPage(tab)) {
      const mapped = mapPageToSectionAndTab(state.page);
      if (mapped.tab !== tab) {
        skipNextSyncRef.current = true;
        dispatch({ type: 'goto', page: tab });
      }
    }
  };

  const guideOpen = state.guide.open;
  const guideDone = state.guide.skipped || (state.guide.dataOk && state.guide.modelOk);
  const activeCase = state.focusCase || state.cases.find((c) => c.id === state.selectedId) || state.cases[0];
  const tabsForCurrentSection = SECTION_TABS[activeSection];

  return (
    <div className="space-y-2">
      {/* Top Integrated AgenticSOC Telemetry & Quick Action Bar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-3.5 py-2 shadow-2xs space-y-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <div className="inline-flex items-center gap-1.5">
              <span className={`w-2 h-2 rounded-full ${health?.ok ? 'bg-emerald-500' : 'bg-amber-400'}`} />
              <span className="text-[11px] font-mono text-slate-500">
                {health?.ok ? `在线 · ${health.latencyMs ?? 0}ms` : '连接中'}
              </span>
            </div>

            {dutyStats && (
              <div className="inline-flex items-center gap-2 text-[11px] font-mono text-slate-500">
                <span>
                  待处置 <b className="text-rose-600">{dutyStats.open}</b>/{dutyStats.total}
                </span>
                <span>·</span>
                <span>
                  配额{' '}
                  <b className={quota.overall === 'ok' ? 'text-emerald-700' : quota.overall === 'warn' ? 'text-amber-700' : 'text-rose-700'}>
                    {quota.overall.toUpperCase()}
                  </b>
                </span>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => dispatch({ type: 'guide-toggle' })}
              className={`inline-flex items-center gap-1 px-2 py-1 rounded-lg border font-semibold cursor-pointer ${
                guideOpen
                  ? 'border-indigo-300 bg-indigo-50 text-indigo-700'
                  : 'border-slate-200 hover:bg-slate-50 text-slate-700'
              }`}
            >
              <GuidePet size={14} live={!guideOpen} />
              <span>引导</span>
              {!guideDone && <span className="w-1.5 h-1.5 rounded-full bg-rose-500" />}
              {guideOpen ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
            </button>

            <button
              type="button"
              onClick={() =>
                onLaunchSoar(
                  '',
                  activeCase
                    ? `[安全事件] ${activeCase.title} (${activeCase.asset || activeCase.id})`
                    : '[安全事件] 应急响应立案',
                  (activeCase?.severity as any) || 'high'
                )
              }
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer"
            >
              <Siren className="w-3.5 h-3.5" />
              转SOAR
            </button>

            <button
              type="button"
              onClick={loadTelemetry}
              className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingHealth ? 'animate-spin' : ''}`} />
              刷新
            </button>
          </div>
        </div>

        {/* Focused In-Page Tab Switcher for Consolidated Sections */}
        {tabsForCurrentSection.length > 1 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-100 text-xs">
            {tabsForCurrentSection.map((tab) => {
              const active = subTab === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  title={tab.hint}
                  onClick={() => handleSelectSubTab(tab.key)}
                  className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                    active
                      ? 'bg-indigo-600 text-white shadow-2xs'
                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Interactive Setup Guide Panel (from original AI SOC) */}
      <Suspense fallback={null}>
        <GuidePanel />
      </Suspense>

      {/* Main Content Area */}
      <Suspense
        fallback={
          <div className="bg-white/95 rounded-xl border border-slate-200/80 p-6 min-h-[320px] space-y-3 animate-pulse">
            <div className="h-5 w-48 bg-slate-200 rounded" />
            <div className="h-40 bg-slate-100 rounded-xl" />
          </div>
        }
      >
      {subTab === 'audit' ? (
        <UnifiedRiskAuditPanel onLaunchSoar={onLaunchSoar} />
      ) : subTab === 'toxic' ? (
        <div className="bg-white/95 rounded-xl border border-slate-200/80 p-3 shadow-2xs min-h-[640px] flex flex-col">
          <AssetToxicCombinationsPanel
            onLaunchSoar={onLaunchSoar}
            onJumpToAssets={onJumpToAssets}
            onJumpToExposure={onJumpToExposure}
          />
        </div>
      ) : (
        <div className="bg-white/95 rounded-xl border border-slate-200/80 p-3 shadow-2xs min-h-[640px] flex flex-col">
          {(state.page === 'command' || state.page === 'command-v2') && <CommandCenter />}
          {(state.page === 'cases' || state.page === 'investigation') && <Cases />}
          {state.page === 'graph' && <KnowledgeGraph />}
          {state.page === 'asset-risk' && <AssetRisk />}
          {state.page === 'agents' && <AgentMesh />}
          {state.page === 'models' && (
            <section>
              <h2 className="mb-3 text-base font-bold text-slate-900">大模型推理服务配置（Qwen3.5 / Jev）</h2>
              <DetectionModels connectionsOnly />
            </section>
          )}
          {state.page === 'dac' && <DetectionCode />}
          {state.page === 'noise' && <NoiseReduction />}
          {state.page === 'notify' && <Notify />}
          {state.page === 'tenancy' && <Tenancy />}
          {state.page === 'data' && <DataPlane />}
          {state.page === 'mcp' && <McpConfig />}
        </div>
      )}
      </Suspense>
    </div>
  );
};

export const AgenticSocView: React.FC<AgenticSocViewProps> = (props) => {
  return (
    <SocErrorBoundary>
      <AppProvider>
        <AgenticSocInner {...props} />
      </AppProvider>
    </SocErrorBoundary>
  );
};
