import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowRight,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileCheck2,
  GitMerge,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Siren,
  UserX,
} from 'lucide-react';
import {
  autoCorrelateAlertsApi,
  compensateWorkflowRunApi,
  createSoarIncident,
  decideApprovalApi,
  fetchAlertWorkbench,
  fetchAttackCoverageMatrix,
  fetchSoarIncidents,
  fetchUnifiedAlerts,
  requestWorkflowActionApi,
  rollbackWorkflowRunApi,
  verifyAlertStoppedApi,
  type AlertWorkbenchResponse,
  type AttackCoverageTactic,
  type UnifiedAlertItem,
} from '../api';
import type { SoarIncidentSummary } from '../types';

const SEV_CLS: Record<string, string> = {
  critical: 'bg-rose-100 text-rose-700 border-rose-200',
  high: 'bg-orange-100 text-orange-700 border-orange-200',
  medium: 'bg-amber-100 text-amber-700 border-amber-200',
  low: 'bg-sky-100 text-sky-700 border-sky-200',
};

const SEV_LABEL: Record<string, string> = {
  critical: '超危',
  high: '高危',
  medium: '中危',
  low: '低危',
};

const STATUS_LABEL: Record<string, { label: string; cls: string }> = {
  new: { label: '待研判', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  triaging: { label: '研判中', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  escalated: { label: '处置中', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
  closed: { label: '已闭环', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  false_positive: { label: '已误报', cls: 'bg-slate-100 text-slate-500 border-slate-200' },
};

const ACTION_LABEL: Record<string, string> = {
  host_isolate: '隔离主机',
  ip_block: '封禁攻击源 IP',
  prod_policy_change: '下发防护规则',
  account_disable: '禁用高危账号',
};

const RUN_STATUS_LABEL: Record<string, { label: string; cls: string }> = {
  pending: { label: '待审批', cls: 'bg-amber-50 text-amber-700' },
  approved: { label: '已批准', cls: 'bg-emerald-50 text-emerald-700' },
  rejected: { label: '已驳回', cls: 'bg-slate-100 text-slate-600' },
  succeeded: { label: '执行成功', cls: 'bg-emerald-50 text-emerald-700' },
  failed: { label: '执行失败', cls: 'bg-rose-50 text-rose-700' },
  precheck_failed: { label: '预检拦截', cls: 'bg-rose-50 text-rose-700' },
  rolled_back: { label: '已回滚', cls: 'bg-amber-50 text-amber-700' },
  manual_handoff: { label: '已转人工', cls: 'bg-sky-50 text-sky-700' },
};

const CONTAINMENT_ACTIONS = [
  {
    key: 'host_isolate',
    label: '隔离主机',
    desc: '阻断受感染主机东西向扩散',
    icon: Server,
  },
  {
    key: 'ip_block',
    label: '封禁攻击源 IP',
    desc: '在边界防火墙/WAF 阻断攻击源',
    icon: Ban,
  },
  {
    key: 'prod_policy_change',
    label: '下发防护规则',
    desc: '向 WAF/防火墙下发拦截策略',
    icon: ShieldBan,
  },
  {
    key: 'account_disable',
    label: '禁用高危账号',
    desc: '冻结异常账号并吊销活跃会话',
    icon: UserX,
  },
] as const;

type WorkbenchStep = 'triage' | 'contain' | 'verify';

interface SecurityEventWorkbenchProps {
  onOpenAsset?: (assetKeyword?: string) => void;
  onJumpToSoarIncident?: (incidentId: string) => void;
  commander?: string;
}

export const SecurityEventWorkbench: React.FC<SecurityEventWorkbenchProps> = ({
  onOpenAsset,
  onJumpToSoarIncident,
  commander = 'admin',
}) => {
  const [tactics, setTactics] = useState<AttackCoverageTactic[]>([]);
  const [coveredCount, setCoveredCount] = useState(0);
  const [showMatrix, setShowMatrix] = useState(true);
  const [alerts, setAlerts] = useState<UnifiedAlertItem[]>([]);
  const [soarIncidents, setSoarIncidents] = useState<SoarIncidentSummary[]>([]);
  const [soarLaunching, setSoarLaunching] = useState(false);
  const [noisePct, setNoisePct] = useState(0);
  const [selectedId, setSelectedId] = useState<string>('');
  const [wb, setWb] = useState<AlertWorkbenchResponse | null>(null);
  const [activeStep, setActiveStep] = useState<WorkbenchStep>('triage');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [verifyNote, setVerifyNote] = useState('');
  const [closeLinkedRisks, setCloseLinkedRisks] = useState(true);

  const loadList = useCallback(async () => {
    const [covRes, alRes, soarRes] = await Promise.all([
      fetchAttackCoverageMatrix().catch(() => ({ tactics: [], covered_tactics: 0, total_tactics: 0 })),
      fetchUnifiedAlerts().catch(() => ({
        items: [],
        stats: { dedupCount: 0, rawCount: 0, noiseReductionPct: 0, newCount: 0, escalatedCount: 0, suppressedCount: 0 },
      })),
      fetchSoarIncidents().catch(() => ({ items: [] as SoarIncidentSummary[] })),
    ]);
    setTactics(covRes.tactics || []);
    setCoveredCount(covRes.covered_tactics || 0);
    setAlerts(alRes.items || []);
    setSoarIncidents(soarRes.items || []);
    setNoisePct(alRes.stats?.noiseReductionPct || 0);
    if (!selectedId && alRes.items?.length) {
      setSelectedId(alRes.items[0].alert_id);
    }
  }, [selectedId]);

  const loadWorkbench = useCallback(async (id: string) => {
    if (!id) return;
    try {
      setWb(await fetchAlertWorkbench(id));
    } catch {
      setWb(null);
    }
  }, []);

  useEffect(() => {
    loadList();
  }, [loadList]);

  useEffect(() => {
    if (selectedId) loadWorkbench(selectedId);
  }, [selectedId, loadWorkbench]);

  const handleAutoCorrelate = async () => {
    setBusy(true);
    try {
      const res = await autoCorrelateAlertsApi();
      setNotice(`事件自动归并完成：合并 ${res.merged_count} 条同源同战术告警至 ${res.active_groups} 组安全事件`);
      await loadList();
      if (selectedId) await loadWorkbench(selectedId);
    } catch (e: any) {
      setNotice(`自动归并失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRequestAction = async (actionName: string) => {
    if (!wb) return;
    setBusy(true);
    const cnName = ACTION_LABEL[actionName] || actionName;
    try {
      const res = await requestWorkflowActionApi({
        action_name: actionName,
        action_risk_level: 'high',
        incident_id: wb.event.alert_id,
        target_asset_uuid: wb.affected_asset?.asset_uuid || wb.event.asset_uuid,
        input_params: {
          alert_id: wb.event.alert_id,
          target_ip: wb.event.src_ip || '198.51.100.55',
          hostname: wb.affected_asset?.display_name || wb.event.asset_name || 'target-host',
          account_name: 'compromised_svc_acct',
        },
      });
      if (res.blockedByPrecheck) {
        setNotice(`安全预检拦截：${res.run.error_detail}`);
      } else if (res.requiresApproval) {
        setNotice(`「${cnName}」已提交人工审批，批准后将自动执行`);
      } else {
        setNotice(`「${cnName}」已执行完成`);
      }
      await loadWorkbench(wb.event.alert_id);
    } catch (e: any) {
      setNotice(`触发处置动作失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleApprove = async (aprId: string, decision: 'approved' | 'rejected') => {
    if (!wb) return;
    setBusy(true);
    try {
      await decideApprovalApi(aprId, {
        decision,
        comment: decision === 'approved' ? '安全事件闭环审批通过' : '影响评估未通过，驳回',
      });
      setNotice(decision === 'approved' ? '审批通过并已完成自动执行' : '已驳回该处置动作');
      await loadWorkbench(wb.event.alert_id);
    } finally {
      setBusy(false);
    }
  };

  const handleCompensate = async (runId: string, mode: 'retry' | 'manual' | 'rollback') => {
    if (!wb) return;
    setBusy(true);
    try {
      if (mode === 'rollback') {
        await rollbackWorkflowRunApi(runId, '事件工作台触发安全回滚');
        setNotice('已回滚该动作并写入留痕证据');
      } else {
        await compensateWorkflowRunApi(runId, {
          mode,
          reason: mode === 'retry' ? '失败重试补偿' : '转人工值班介入处置',
        });
        setNotice(mode === 'retry' ? '已执行失败重试' : '已转人工值班处置并记录审计');
      }
      await loadWorkbench(wb.event.alert_id);
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyStop = async () => {
    if (!wb) return;
    if (!verifyNote.trim()) {
      setNotice('请填写验证结论（如：攻击源已阻断、近 15 分钟无新告警）');
      return;
    }
    setBusy(true);
    try {
      const res = await verifyAlertStoppedApi(wb.event.alert_id, {
        verification_note: verifyNote.trim(),
        close_linked_risks: closeLinkedRisks,
      });
      setVerifyNote('');
      setNotice(`处置验证完成并已留证${res.closed_risks > 0 ? `，同步闭环 ${res.closed_risks} 项关联风险` : ''}`);
      await loadList();
      await loadWorkbench(wb.event.alert_id);
    } catch (e: any) {
      setNotice(`验证关闭失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleLaunchEmbeddedSoar = async () => {
    if (!wb) return;
    setSoarLaunching(true);
    try {
      const targetName = wb.affected_asset?.display_name || wb.event.asset_name || wb.event.dst_ip || '';
      const sev =
        wb.event.severity === 'critical' || wb.event.severity === 'high' || wb.event.severity === 'medium'
          ? wb.event.severity
          : 'high';
      const title = `[安全事件] ${wb.event.title}${targetName ? ` (${targetName})` : ''}`;
      const res = await createSoarIncident({
        title,
        summary: `来源：事件值守 (${wb.event.alert_id}) · ATT&CK ${wb.event.attack_tactic_cn} · 攻击源 ${wb.event.src_ip || '未知'} -> 目标 ${targetName || '-'}`,
        severity: sev,
        commander,
        trigger_source: 'security_events_duty',
      });
      setNotice(`已启动 SOAR 应急编排（${res.incident.incident_no}），工单已自动下发`);
      await loadList();
      setActiveStep('contain');
    } catch (e: any) {
      setNotice(`启动 SOAR 编排失败：${e?.message || '请稍后重试'}`);
    } finally {
      setSoarLaunching(false);
    }
  };

  const pendingApprovalsCount = wb ? wb.approvals.filter((a) => a.status === 'pending').length : 0;

  const linkedSoarIncidents = React.useMemo(() => {
    if (!wb) return [];
    const target = (wb.affected_asset?.display_name || wb.event.asset_name || '').toLowerCase();
    const titleKey = (wb.event.title || '').slice(0, 12).toLowerCase();
    return soarIncidents.filter((inc) => {
      const t = (inc.title || '').toLowerCase();
      return (titleKey && t.includes(titleKey)) || (target && t.includes(target));
    });
  }, [wb, soarIncidents]);

  return (
    <div className="space-y-3.5 text-xs">
      {notice && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 flex items-center justify-between">
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice(null)} className="font-bold cursor-pointer">
            ✕
          </button>
        </div>
      )}

      {/* Compact Collapsible ATT&CK Coverage Bar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-600" />
            <span className="font-bold text-slate-900 text-sm">ATT&CK 战术检测覆盖</span>
            <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-mono text-[10px] font-bold">
              覆盖 {coveredCount}/{tactics.length}
            </span>
            <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px] font-bold">
              降噪 {noisePct}%
            </span>
            <button
              type="button"
              onClick={() => setShowMatrix((v) => !v)}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-slate-500 hover:bg-slate-100 hover:text-slate-800 cursor-pointer"
            >
              {showMatrix ? '收起矩阵' : '展开战术矩阵'}
              {showMatrix ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={handleAutoCorrelate}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
            >
              <GitMerge className="w-3.5 h-3.5" /> 自动归并
            </button>
            <button
              type="button"
              onClick={loadList}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" /> 刷新
            </button>
          </div>
        </div>

        {showMatrix && (
          <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-2 pt-2 border-t border-slate-100">
            {tactics.map((t) => (
              <div
                key={t.id}
                className={`rounded-lg border p-2 ${
                  t.alert_count > 0
                    ? 'bg-rose-50/70 border-rose-200'
                    : t.covered
                    ? 'bg-emerald-50/50 border-emerald-200/80'
                    : 'bg-slate-50 border-slate-200'
                }`}
              >
                <div className="flex items-center justify-between font-mono text-[10px] text-slate-500">
                  <span>{t.id}</span>
                  <span className={t.covered ? 'text-emerald-700 font-bold' : 'text-slate-400'}>
                    {t.covered ? `${t.rule_coverage_count}规则` : '未覆盖'}
                  </span>
                </div>
                <div className="font-bold text-slate-900 mt-0.5 truncate">{t.cn}</div>
                <div className="text-[10px] text-slate-500 mt-0.5">
                  事件 <b className={t.alert_count > 0 ? 'text-rose-600 font-mono' : 'font-mono'}>{t.alert_count}</b> · 命中 {t.raw_hits}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Main Split: Event Queue (Left) + Guided 3-Step Investigation & Response Console (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Left: Event Queue */}
        <div className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
            <span className="font-bold text-slate-900 text-sm">安全事件队列 ({alerts.length})</span>
            <span className="text-[10px] text-slate-400">按聚合时间排序</span>
          </div>
          <div className="divide-y divide-slate-100 max-h-[640px] overflow-y-auto">
            {alerts.map((al) => {
              const active = al.alert_id === selectedId;
              const st = STATUS_LABEL[al.triage_status] || { label: al.triage_status, cls: 'bg-slate-100 text-slate-600 border-slate-200' };
              return (
                <button
                  key={al.alert_id}
                  type="button"
                  onClick={() => setSelectedId(al.alert_id)}
                  className={`w-full text-left p-3.5 cursor-pointer transition-colors ${
                    active ? 'bg-indigo-50/70 border-l-4 border-l-indigo-600' : 'hover:bg-slate-50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <div className="flex items-center gap-1.5">
                      <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${SEV_CLS[al.severity] || SEV_CLS.medium}`}>
                        {SEV_LABEL[al.severity] || al.severity}
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-slate-100 font-mono text-[10px] text-slate-600">
                        {al.hit_count} 次命中
                      </span>
                    </div>
                    <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${st.cls}`}>
                      {st.label}
                    </span>
                  </div>
                  <div className="font-bold text-slate-900 mt-1.5 line-clamp-2 leading-snug">{al.title}</div>
                  <div className="mt-1.5 text-[10px] text-slate-500 flex items-center justify-between gap-2">
                    <span className="truncate">攻击源：{al.src_ip || '未知'}</span>
                    <span className="truncate text-slate-400">{al.asset_name || '-'}</span>
                  </div>
                </button>
              );
            })}
            {alerts.length === 0 && <div className="p-8 text-center text-slate-400">暂无安全事件</div>}
          </div>
        </div>

        {/* Right: Guided 3-Step Investigation Console */}
        <div className="xl:col-span-8 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          {!wb ? (
            <div className="p-12 text-center text-slate-400">请在左侧选择一条安全事件开始研判与处置</div>
          ) : (
            <>
              {/* Clean Event Summary Header */}
              <div className="px-5 py-4 border-b border-slate-100 space-y-2.5 bg-slate-50/40">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className={`px-2 py-0.5 rounded border font-bold text-[10px] ${SEV_CLS[wb.event.severity] || SEV_CLS.medium}`}>
                      {SEV_LABEL[wb.event.severity] || wb.event.severity}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200 font-semibold text-[10px]">
                      {wb.event.attack_tactic_cn} ({wb.event.attack_tactic_id})
                    </span>
                    {wb.event.attack_techniques.slice(0, 3).map((tech) => (
                      <span key={tech} className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px]">
                        {tech}
                      </span>
                    ))}
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={soarLaunching}
                      onClick={handleLaunchEmbeddedSoar}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-bold cursor-pointer disabled:opacity-50"
                    >
                      <Siren className="w-3.5 h-3.5" />
                      {soarLaunching ? '启动中...' : '一键启动 SOAR'}
                    </button>
                    <span
                      className={`px-2 py-0.5 rounded border text-[10px] font-bold ${
                        (STATUS_LABEL[wb.event.triage_status] || STATUS_LABEL.new).cls
                      }`}
                    >
                      {(STATUS_LABEL[wb.event.triage_status] || STATUS_LABEL.new).label}
                    </span>
                  </div>
                </div>

                <h3 className="text-base font-extrabold text-slate-900 leading-snug">{wb.event.title}</h3>

                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-600">
                  <span>
                    攻击源：<b className="font-mono text-rose-600">{wb.event.src_ip || '未知'}</b>
                  </span>
                  <span className="text-slate-300">→</span>
                  <span>
                    目标资产：
                    <button
                      type="button"
                      onClick={() => onOpenAsset?.(wb.affected_asset?.display_name || wb.event.asset_name || wb.event.dst_ip || '')}
                      title="点击跳转到资产中心查看该资产"
                      className="inline-flex items-center gap-1 font-mono font-bold text-indigo-600 hover:text-indigo-800 hover:underline cursor-pointer"
                    >
                      <span>{wb.affected_asset?.display_name || wb.event.asset_name || wb.event.dst_ip || '-'}</span>
                      <ArrowRight className="w-3 h-3" />
                    </button>
                  </span>
                  <span className="text-slate-400 font-mono ml-auto">{wb.event.alert_id}</span>
                </div>
              </div>

              {/* Guided 3-Step Flow Navigation Bar */}
              <div className="px-5 py-2.5 border-b border-slate-100 bg-white flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  {(
                    [
                      ['triage', '① 研判与影响', `${wb.linked_risks.length}风险`],
                      ['contain', '② 遏制与SOAR处置', linkedSoarIncidents.length > 0 ? `${linkedSoarIncidents.length}工单` : pendingApprovalsCount > 0 ? `${pendingApprovalsCount}待审` : `${wb.action_runs.length}执行`],
                      ['verify', '③ 验证与留证', `${wb.evidence_logs.length}证据`],
                    ] as Array<[WorkbenchStep, string, string]>
                  ).map(([step, label, badge], idx) => {
                    const active = activeStep === step;
                    return (
                      <React.Fragment key={step}>
                        <button
                          type="button"
                          onClick={() => setActiveStep(step)}
                          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                            active
                              ? 'bg-indigo-600 text-white shadow-2xs'
                              : 'bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-slate-900'
                          }`}
                        >
                          <span>{label}</span>
                          <span
                            className={`px-1.5 py-0.2 rounded text-[10px] font-mono ${
                              active ? 'bg-white/20 text-white' : 'bg-white text-slate-500'
                            }`}
                          >
                            {badge}
                          </span>
                        </button>
                        {idx < 2 && <ArrowRight className="w-3.5 h-3.5 text-slate-300 hidden sm:inline" />}
                      </React.Fragment>
                    );
                  })}
                </div>

                {activeStep === 'triage' && (
                  <button
                    type="button"
                    onClick={() => setActiveStep('contain')}
                    className="inline-flex items-center gap-1 text-indigo-600 hover:underline font-semibold cursor-pointer"
                  >
                    进入遏制处置 <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                )}
                {activeStep === 'contain' && (
                  <button
                    type="button"
                    onClick={() => setActiveStep('verify')}
                    className="inline-flex items-center gap-1 text-emerald-700 hover:underline font-semibold cursor-pointer"
                  >
                    进入效果验证 <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>

              {/* Step Content Area */}
              <div className="p-5">
                {activeStep === 'triage' && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {/* Affected Asset Card */}
                    <div className="rounded-xl border border-slate-200/80 p-4 space-y-3 bg-slate-50/40">
                      <div className="font-bold text-slate-900 flex items-center gap-1.5 text-xs">
                        <Server className="w-4 h-4 text-indigo-600" /> 受影响资产
                      </div>
                      {wb.affected_asset ? (
                        <div className="grid grid-cols-2 gap-2.5 text-[11px]">
                          <div className="bg-white rounded-lg border border-slate-200/70 p-2.5">
                            <div className="text-slate-400">资产名称</div>
                            <button
                              type="button"
                              onClick={() => onOpenAsset?.(wb.affected_asset?.display_name || '')}
                              title="点击跳转到资产中心"
                              className="font-bold text-indigo-600 hover:text-indigo-800 hover:underline mt-0.5 truncate inline-flex items-center gap-1 cursor-pointer max-w-full"
                            >
                              <span className="truncate">{wb.affected_asset.display_name}</span>
                              <ArrowRight className="w-3 h-3 shrink-0" />
                            </button>
                          </div>
                          <div className="bg-white rounded-lg border border-slate-200/70 p-2.5">
                            <div className="text-slate-400">重要级别</div>
                            <div className="font-bold text-indigo-700 mt-0.5">{wb.affected_asset.criticality}</div>
                          </div>
                          <div className="bg-white rounded-lg border border-slate-200/70 p-2.5">
                            <div className="text-slate-400">业务系统</div>
                            <div className="font-semibold text-slate-800 mt-0.5 truncate">{wb.affected_asset.business_system || '待归属'}</div>
                          </div>
                          <div className="bg-white rounded-lg border border-slate-200/70 p-2.5">
                            <div className="text-slate-400">责任人</div>
                            <div className="font-semibold text-slate-800 mt-0.5 truncate">{wb.affected_asset.owner_name || '待分配'}</div>
                          </div>
                          <div className="bg-white rounded-lg border border-slate-200/70 p-2.5">
                            <div className="text-slate-400">IP 地址</div>
                            <div className="font-mono font-semibold text-slate-800 mt-0.5">{wb.affected_asset.primary_ip || '-'}</div>
                          </div>
                          <div className="bg-white rounded-lg border border-slate-200/70 p-2.5">
                            <div className="text-slate-400">数据敏感级</div>
                            <div className="font-mono font-bold text-amber-700 mt-0.5">{wb.affected_asset.data_sensitivity_max}</div>
                          </div>
                        </div>
                      ) : (
                        <div className="rounded-lg bg-white border border-slate-200/70 p-4 flex items-center justify-between gap-2 text-slate-500">
                          <div>
                            目标资产：
                            <button
                              type="button"
                              onClick={() => onOpenAsset?.(wb.event.asset_name || wb.event.dst_ip || '')}
                              title="点击跳转到资产中心检索该资产"
                              className="inline-flex items-center gap-1 font-bold text-indigo-600 hover:text-indigo-800 hover:underline cursor-pointer"
                            >
                              <span>{wb.event.asset_name || wb.event.dst_ip || '查看资产目录'}</span>
                              <ArrowRight className="w-3.5 h-3.5" />
                            </button>
                          </div>
                          <button
                            type="button"
                            onClick={() => onOpenAsset?.(wb.event.asset_name || '')}
                            className="px-2.5 py-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold text-[11px] cursor-pointer shrink-0"
                          >
                            前往资产中心
                          </button>
                        </div>
                      )}
                    </div>

                    {/* Linked Risks & Detection Rules */}
                    <div className="rounded-xl border border-slate-200/80 p-4 space-y-3 bg-slate-50/40">
                      <div className="font-bold text-slate-900 flex items-center justify-between text-xs">
                        <span className="flex items-center gap-1.5">
                          <ShieldCheck className="w-4 h-4 text-rose-600" /> 关联风险与命中规则
                        </span>
                        <span className="text-[10px] text-slate-400">
                          {wb.linked_risks.length} 项风险 · {wb.linked_rules.length} 条规则
                        </span>
                      </div>

                      <div className="space-y-2">
                        {wb.linked_risks.slice(0, 4).map((r) => (
                          <div
                            key={r.risk_id}
                            className="rounded-lg bg-white border border-rose-200/80 px-3 py-2 flex items-center justify-between gap-2"
                          >
                            <div className="min-w-0">
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 font-bold mr-1.5">风险</span>
                              <span className="font-semibold text-slate-800 truncate">{r.title}</span>
                            </div>
                            <span className="font-mono text-rose-700 font-bold shrink-0">{r.priority} · {r.score}分</span>
                          </div>
                        ))}

                        {wb.linked_rules.slice(0, 3).map((rl) => (
                          <div
                            key={rl.id}
                            className="rounded-lg bg-white border border-slate-200/80 px-3 py-2 flex items-center justify-between gap-2"
                          >
                            <div className="min-w-0">
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 font-bold mr-1.5">
                                {rl.rule_class === 'prevention' ? '防护规则' : '检测规则'}
                              </span>
                              <span className="text-slate-700 truncate">{rl.name}</span>
                            </div>
                            <span className="text-[10px] font-semibold text-emerald-700 shrink-0">{rl.status}</span>
                          </div>
                        ))}

                        {wb.linked_risks.length === 0 && wb.linked_rules.length === 0 && (
                          <div className="rounded-lg bg-white border border-slate-200/70 p-4 text-center text-slate-400">
                            暂未关联其他风险或规则
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {activeStep === 'contain' && (
                  <div className="space-y-4">
                    {/* Embedded SOAR Response & Live Work Orders */}
                    <div className="rounded-xl border border-rose-200/80 bg-rose-50/30 p-3.5 space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="font-bold text-slate-900 flex items-center gap-1.5">
                          <Siren className="w-4 h-4 text-rose-600" />
                          <span>SOAR 应急编排与关联工单 ({linkedSoarIncidents.length})</span>
                        </div>
                        <button
                          type="button"
                          disabled={soarLaunching}
                          onClick={handleLaunchEmbeddedSoar}
                          className="inline-flex items-center gap-1 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-bold cursor-pointer disabled:opacity-50"
                        >
                          <Siren className="w-3.5 h-3.5" />
                          {soarLaunching ? '编排下发中...' : '启动 SOAR 应急编排'}
                        </button>
                      </div>

                      {linkedSoarIncidents.length === 0 ? (
                        <div className="rounded-lg bg-white border border-rose-100 px-3 py-2.5 text-[11px] text-slate-500">
                          当前事件尚未关联 SOAR 应急工单。点击右上角「启动 SOAR 应急编排」即可按内置「安全事件标准应急编排流程」自动派发 L1→L2→L3 处置工单。
                        </div>
                      ) : (
                        <div className="space-y-2">
                          {linkedSoarIncidents.slice(0, 3).map((inc) => (
                            <div
                              key={inc.id}
                              className="rounded-lg bg-white border border-slate-200/80 px-3 py-2.5 flex flex-wrap items-center justify-between gap-2"
                            >
                              <div className="min-w-0 flex-1 space-y-1">
                                <div className="flex items-center gap-1.5 text-[11px]">
                                  <span className="font-mono font-bold text-indigo-700">{inc.incident_no}</span>
                                  <span
                                    className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                                      inc.status === 'closed'
                                        ? 'bg-emerald-50 text-emerald-700'
                                        : 'bg-amber-50 text-amber-700'
                                    }`}
                                  >
                                    {inc.status_label} · {inc.progress_pct}%
                                  </span>
                                  <span className="text-slate-400">
                                    工单 {inc.verified_work_orders}/{inc.total_work_orders}
                                  </span>
                                </div>
                                <div className="font-semibold text-slate-800 truncate">{inc.title}</div>
                              </div>
                              {onJumpToSoarIncident && (
                                <button
                                  type="button"
                                  onClick={() => onJumpToSoarIncident(inc.id)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold text-[11px] cursor-pointer shrink-0"
                                >
                                  打开作战室 <ArrowRight className="w-3 h-3" />
                                </button>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* 4 Containment Action Cards */}
                    <div>
                      <div className="font-bold text-slate-800 mb-2">选择遏制动作（高风险动作自动进入人工审批）</div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                        {CONTAINMENT_ACTIONS.map((act) => {
                          const Icon = act.icon;
                          return (
                            <button
                              key={act.key}
                              type="button"
                              disabled={busy}
                              onClick={() => handleRequestAction(act.key)}
                              className="text-left p-3 rounded-xl border border-slate-200 hover:border-indigo-400 hover:bg-indigo-50/40 bg-white transition-all cursor-pointer disabled:opacity-50 space-y-1"
                            >
                              <div className="flex items-center gap-1.5 font-bold text-slate-900">
                                <Icon className="w-3.5 h-3.5 text-indigo-600" />
                                <span>{act.label}</span>
                              </div>
                              <div className="text-[10px] text-slate-500 leading-snug">{act.desc}</div>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Approvals & Action Runs Split */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="rounded-xl border border-slate-200/80 p-3.5 space-y-2 bg-slate-50/40">
                        <div className="font-bold text-slate-800">审批队列 ({wb.approvals.length})</div>
                        {wb.approvals.length === 0 ? (
                          <div className="p-4 text-center text-slate-400 bg-white rounded-lg border border-slate-200/60">
                            暂无审批记录，点击上方遏制动作发起
                          </div>
                        ) : (
                          wb.approvals.map((apr) => {
                            const st = RUN_STATUS_LABEL[apr.status] || { label: apr.status, cls: 'bg-slate-100 text-slate-600' };
                            return (
                              <div key={apr.id} className="rounded-lg bg-white border border-amber-200/80 p-2.5 flex items-center justify-between gap-2">
                                <div>
                                  <div className="font-bold text-slate-900">{ACTION_LABEL[apr.action_name] || apr.action_name}</div>
                                  <div className="text-[10px] text-slate-500 mt-0.5">
                                    申请人：{apr.requester} · <span className={`px-1.5 py-0.5 rounded font-semibold ${st.cls}`}>{st.label}</span>
                                  </div>
                                </div>
                                {apr.status === 'pending' && (
                                  <div className="flex items-center gap-1.5 shrink-0">
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => handleApprove(apr.id, 'approved')}
                                      className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer"
                                    >
                                      批准
                                    </button>
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => handleApprove(apr.id, 'rejected')}
                                      className="px-2 py-1 rounded-lg bg-slate-200 hover:bg-slate-300 text-slate-700 font-bold cursor-pointer"
                                    >
                                      驳回
                                    </button>
                                  </div>
                                )}
                              </div>
                            );
                          })
                        )}
                      </div>

                      <div className="rounded-xl border border-slate-200/80 p-3.5 space-y-2 bg-slate-50/40">
                        <div className="font-bold text-slate-800">执行实录与补偿 ({wb.action_runs.length})</div>
                        {wb.action_runs.length === 0 ? (
                          <div className="p-4 text-center text-slate-400 bg-white rounded-lg border border-slate-200/60">
                            暂无自动执行记录
                          </div>
                        ) : (
                          wb.action_runs.map((run) => {
                            const st = RUN_STATUS_LABEL[run.status] || { label: run.status, cls: 'bg-slate-100 text-slate-600' };
                            return (
                              <div key={run.id} className="rounded-lg bg-white border border-slate-200/80 p-2.5 flex flex-wrap items-center justify-between gap-2">
                                <div>
                                  <div className="font-bold text-slate-900">
                                    {ACTION_LABEL[run.action_name] || run.action_name}
                                    <span className={`ml-2 px-1.5 py-0.5 rounded text-[10px] font-bold ${st.cls}`}>{st.label}</span>
                                  </div>
                                  {run.error_detail && <div className="text-[10px] text-rose-600 mt-0.5">{run.error_detail}</div>}
                                </div>
                                <div className="flex items-center gap-1.5">
                                  {(run.status === 'failed' || run.status === 'precheck_failed') && (
                                    <>
                                      <button
                                        type="button"
                                        disabled={busy}
                                        onClick={() => handleCompensate(run.id, 'retry')}
                                        className="px-2 py-1 rounded bg-indigo-600 text-white text-[10px] font-bold cursor-pointer"
                                      >
                                        重试
                                      </button>
                                      <button
                                        type="button"
                                        disabled={busy}
                                        onClick={() => handleCompensate(run.id, 'manual')}
                                        className="inline-flex items-center gap-0.5 px-2 py-1 rounded bg-amber-100 text-amber-800 text-[10px] font-bold cursor-pointer"
                                      >
                                        <UserX className="w-3 h-3" /> 转人工
                                      </button>
                                    </>
                                  )}
                                  {run.status === 'succeeded' && (
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => handleCompensate(run.id, 'rollback')}
                                      className="inline-flex items-center gap-0.5 px-2 py-1 rounded bg-amber-100 hover:bg-amber-200 text-amber-800 text-[10px] font-bold cursor-pointer"
                                    >
                                      <RotateCcw className="w-3 h-3" /> 回滚
                                    </button>
                                  )}
                                </div>
                              </div>
                            );
                          })
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {activeStep === 'verify' && (
                  <div className="space-y-4">
                    <div className="rounded-xl border border-emerald-200 bg-emerald-50/40 p-4 space-y-3">
                      <div className="font-bold text-emerald-900 flex items-center gap-1.5">
                        <CheckCircle2 className="w-4 h-4 text-emerald-600" /> 处置效果验证与结案
                      </div>
                      <textarea
                        rows={2}
                        value={verifyNote}
                        onChange={(e) => setVerifyNote(e.target.value)}
                        placeholder="填写验证依据（例如：攻击源 IP 已拦截、受影响主机已复检无异常进程、近 15 分钟无新告警）"
                        className="w-full px-3 py-2 border border-emerald-200 rounded-lg bg-white focus:outline-none focus:border-emerald-500"
                      />
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <label className="inline-flex items-center gap-1.5 text-slate-600 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={closeLinkedRisks}
                            onChange={(e) => setCloseLinkedRisks(e.target.checked)}
                            className="accent-emerald-600"
                          />
                          同步验证并关闭该资产关联风险
                        </label>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={handleVerifyStop}
                          className="px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer disabled:opacity-50"
                        >
                          确认结案并留证
                        </button>
                      </div>
                    </div>

                    <div className="rounded-xl border border-slate-200/80 p-4 space-y-2.5">
                      <div className="font-bold text-slate-800 flex items-center gap-1.5">
                        <FileCheck2 className="w-4 h-4 text-indigo-600" /> 处置证据与审计留痕 ({wb.evidence_logs.length})
                      </div>
                      {wb.evidence_logs.length === 0 ? (
                        <div className="p-4 text-center text-slate-400">暂无处置留痕证据</div>
                      ) : (
                        <div className="divide-y divide-slate-100">
                          {wb.evidence_logs.slice(0, 10).map((log) => (
                            <div key={log.id} className="py-2 flex items-center justify-between gap-3 text-[11px]">
                              <div className="min-w-0">
                                <span className="font-bold text-slate-900">{log.actor}</span>
                                <span className="mx-1.5 text-slate-300">·</span>
                                <span className="text-slate-700">{log.detail}</span>
                              </div>
                              <span className="font-mono text-[10px] text-slate-400 shrink-0">
                                {new Date(log.created_at).toLocaleString()}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
