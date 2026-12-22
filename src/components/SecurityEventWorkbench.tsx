import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  GitMerge,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  UserX,
} from 'lucide-react';
import {
  autoCorrelateAlertsApi,
  compensateWorkflowRunApi,
  decideApprovalApi,
  fetchAlertWorkbench,
  fetchAttackCoverageMatrix,
  fetchUnifiedAlerts,
  requestWorkflowActionApi,
  rollbackWorkflowRunApi,
  verifyAlertStoppedApi,
  type AlertWorkbenchResponse,
  type AttackCoverageTactic,
  type UnifiedAlertItem,
} from '../api';

const SEV_CLS: Record<string, string> = {
  critical: 'bg-rose-100 text-rose-700 border-rose-200',
  high: 'bg-orange-100 text-orange-700 border-orange-200',
  medium: 'bg-amber-100 text-amber-700 border-amber-200',
  low: 'bg-sky-100 text-sky-700 border-sky-200',
};

export const SecurityEventWorkbench: React.FC = () => {
  const [tactics, setTactics] = useState<AttackCoverageTactic[]>([]);
  const [coveredCount, setCoveredCount] = useState(0);
  const [alerts, setAlerts] = useState<UnifiedAlertItem[]>([]);
  const [noisePct, setNoisePct] = useState(0);
  const [selectedId, setSelectedId] = useState<string>('');
  const [wb, setWb] = useState<AlertWorkbenchResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [verifyNote, setVerifyNote] = useState('');
  const [closeLinkedRisks, setCloseLinkedRisks] = useState(true);

  const loadList = useCallback(async () => {
    const [covRes, alRes] = await Promise.all([
      fetchAttackCoverageMatrix().catch(() => ({ tactics: [], covered_tactics: 0, total_tactics: 0 })),
      fetchUnifiedAlerts().catch(() => ({ items: [], stats: { dedupCount: 0, rawCount: 0, noiseReductionPct: 0, newCount: 0, escalatedCount: 0, suppressedCount: 0 } })),
    ]);
    setTactics(covRes.tactics || []);
    setCoveredCount(covRes.covered_tactics || 0);
    setAlerts(alRes.items || []);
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
        setNotice(`高风险动作「${actionName}」已提交人工审批 (${res.approval?.id})，批准后自动执行`);
      } else {
        setNotice(`动作「${actionName}」执行完成 (${res.run.status})`);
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
      await decideApprovalApi(aprId, { decision, comment: decision === 'approved' ? '安全事件闭环审批通过' : '影响评估未通过，驳回' });
      setNotice(decision === 'approved' ? '审批通过并完成自动化执行' : '已驳回该处置动作');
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
        setNotice('已回滚该自动化动作并写入留痕证据');
      } else {
        await compensateWorkflowRunApi(runId, { mode, reason: mode === 'retry' ? '失败重试补偿' : '转人工值班介入处置' });
        setNotice(mode === 'retry' ? '已执行失败重试补偿' : '已转人工值班处置并记录审计');
      }
      await loadWorkbench(wb.event.alert_id);
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyStop = async () => {
    if (!wb) return;
    if (!verifyNote.trim()) {
      setNotice('请填写处置效果验证结论（如攻击源已阻断、近15分钟无新告警）');
      return;
    }
    setBusy(true);
    try {
      const res = await verifyAlertStoppedApi(wb.event.alert_id, {
        verification_note: verifyNote.trim(),
        close_linked_risks: closeLinkedRisks,
      });
      setVerifyNote('');
      setNotice(`处置验证完成并留存证据${res.closed_risks > 0 ? `，同步闭环 ${res.closed_risks} 项关联风险` : ''}`);
      await loadList();
      await loadWorkbench(wb.event.alert_id);
    } catch (e: any) {
      setNotice(`验证关闭失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      {notice && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 flex items-center justify-between">
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice(null)} className="font-bold cursor-pointer">✕</button>
        </div>
      )}

      {/* MITRE ATT&CK Detection Coverage Matrix */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-600" />
            <span className="font-bold text-slate-900 text-sm">MITRE ATT&CK 战术检测覆盖矩阵</span>
            <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-mono text-[10px] font-bold">
              覆盖 {coveredCount}/{tactics.length} 战术
            </span>
            <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px] font-bold">
              告警降噪率 {noisePct}%
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={handleAutoCorrelate}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
            >
              <GitMerge className="w-3.5 h-3.5" /> 事件自动归并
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
        <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-2">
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
      </div>

      {/* Main Split: Correlated Security Events List -> 5-Stage Closed-Loop Workbench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-900">
            归并后安全事件队列 ({alerts.length})
          </div>
          <div className="divide-y divide-slate-100 max-h-[680px] overflow-y-auto">
            {alerts.map((al) => {
              const active = al.alert_id === selectedId;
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
                    <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold uppercase ${SEV_CLS[al.severity] || SEV_CLS.medium}`}>
                      {al.severity}
                    </span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-100 font-mono text-[10px] text-slate-700">
                      聚合 {al.hit_count} 次
                    </span>
                    <span className="text-[10px] font-semibold text-indigo-700 ml-auto">{al.triage_status}</span>
                  </div>
                  <div className="font-bold text-slate-900 mt-1 line-clamp-2">{al.title}</div>
                  <div className="mt-1 text-[10px] text-slate-500 flex flex-wrap gap-x-3">
                    <span>战术: {al.mitre_tactic || 'Discovery'}</span>
                    <span className="font-mono">源IP: {al.src_ip || '-'}</span>
                  </div>
                </button>
              );
            })}
            {alerts.length === 0 && <div className="p-8 text-center text-slate-400">暂无安全事件</div>}
          </div>
        </div>

        {/* Right: 5-Stage Closed Loop (事件 -> 影响资产 -> 关联风险 -> 处置动作 -> 效果验证) */}
        <div className="xl:col-span-8 space-y-3">
          {!wb ? (
            <div className="bg-white rounded-xl border border-slate-200/80 p-10 text-center text-slate-400">
              请在左侧选择一条安全事件查看全链路研判与受控处置闭环
            </div>
          ) : (
            <>
              {/* Stage 1: 事件与 MITRE ATT&CK 映射 */}
              <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="px-2 py-0.5 rounded bg-slate-900 text-white font-bold text-[10px]">01 安全事件 · ATT&CK</span>
                    <span className={`px-2 py-0.5 rounded border font-bold text-[10px] uppercase ${SEV_CLS[wb.event.severity] || SEV_CLS.medium}`}>
                      {wb.event.severity}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200 font-mono text-[10px] font-bold">
                      {wb.event.attack_tactic_id} · {wb.event.attack_tactic_cn}
                    </span>
                  </div>
                  <span className="font-mono text-[10px] text-slate-400">{wb.event.alert_id}</span>
                </div>
                <h3 className="text-sm font-extrabold text-slate-900">{wb.event.title}</h3>
                <div className="flex flex-wrap gap-1.5">
                  {wb.event.attack_techniques.map((tech) => (
                    <span key={tech} className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px]">
                      {tech}
                    </span>
                  ))}
                  <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-600 font-mono text-[10px]">
                    攻击源: {wb.event.src_ip || '未知'} → 目标: {wb.event.dst_ip || wb.event.asset_name || '-'}
                  </span>
                </div>
              </div>

              {/* Stage 2 & 3: 影响资产 + 关联风险与检测规则 */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-1.5">
                  <div className="font-bold text-slate-900 flex items-center gap-1.5">
                    <Server className="w-3.5 h-3.5 text-indigo-600" /> 02 影响资产上下文
                  </div>
                  {wb.affected_asset ? (
                    <div className="space-y-1 text-[11px] text-slate-600">
                      <div className="font-bold text-slate-900">{wb.affected_asset.display_name} ({wb.affected_asset.criticality})</div>
                      <div>UUID: <code className="font-mono text-indigo-700">{wb.affected_asset.asset_uuid.slice(0, 18)}…</code></div>
                      <div>业务系统: {wb.affected_asset.business_system || '待归属'} · 责任人: {wb.affected_asset.owner_name || '待分配'}</div>
                      <div>IP: {wb.affected_asset.primary_ip || '-'} · 敏感级别: {wb.affected_asset.data_sensitivity_max}</div>
                    </div>
                  ) : (
                    <div className="text-slate-400">资产：{wb.event.asset_name || '未绑定统一资产 UUID'}</div>
                  )}
                </div>

                <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-1.5">
                  <div className="font-bold text-slate-900 flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-rose-600" /> 03 关联风险 ({wb.linked_risks.length}) 与检测规则 ({wb.linked_rules.length})
                  </div>
                  <div className="space-y-1 max-h-28 overflow-y-auto">
                    {wb.linked_risks.slice(0, 3).map((r) => (
                      <div key={r.risk_id} className="text-[11px] bg-rose-50/50 border border-rose-100 rounded px-2 py-1 flex items-center justify-between gap-2">
                        <span className="truncate font-semibold text-slate-800">{r.title}</span>
                        <span className="font-mono text-rose-700 font-bold shrink-0">{r.priority}/{r.score}</span>
                      </div>
                    ))}
                    {wb.linked_rules.slice(0, 2).map((rl) => (
                      <div key={rl.id} className="text-[11px] bg-slate-50 border border-slate-200/70 rounded px-2 py-1 flex items-center justify-between gap-2">
                        <span className="truncate text-slate-700">[{rl.rule_class || 'rule'}] {rl.name}</span>
                        <span className="font-mono text-[10px] text-emerald-700 shrink-0">{rl.status}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* Stage 4: 受控处置动作（审批 + 自动执行 + 失败补偿重试/回滚/转人工） */}
              <div className="bg-white rounded-xl border border-amber-200 p-4 shadow-2xs space-y-3">
                <div className="font-bold text-slate-900">04 处置动作与高风险审批（自动执行 + 失败补偿/回滚/转人工）</div>
                <div className="flex flex-wrap gap-2">
                  {[
                    ['host_isolate', '隔离主机'],
                    ['ip_block', '封禁攻击源 IP'],
                    ['prod_policy_change', '下发 WAF/FW 防护规则'],
                    ['account_disable', '禁用高危账号'],
                  ].map(([act, label]) => (
                    <button
                      key={act}
                      type="button"
                      disabled={busy}
                      onClick={() => handleRequestAction(act)}
                      className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-semibold cursor-pointer disabled:opacity-50"
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {wb.approvals.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[11px] font-semibold text-slate-500">审批队列 ({wb.approvals.length})</div>
                    {wb.approvals.map((apr) => (
                      <div key={apr.id} className="rounded-lg bg-amber-50/50 border border-amber-200/80 p-2.5 flex items-center justify-between gap-2">
                        <div>
                          <span className="font-mono font-bold text-slate-900">{apr.action_name}</span>
                          <span className="ml-2 px-1.5 py-0.5 rounded bg-white border font-mono text-[10px]">{apr.status}</span>
                          <span className="ml-2 text-[10px] text-slate-500">申请人: {apr.requester}</span>
                        </div>
                        {apr.status === 'pending' && (
                          <div className="flex items-center gap-1.5">
                            <button type="button" disabled={busy} onClick={() => handleApprove(apr.id, 'approved')} className="px-2.5 py-1 rounded bg-emerald-600 text-white font-bold cursor-pointer">
                              批准执行
                            </button>
                            <button type="button" disabled={busy} onClick={() => handleApprove(apr.id, 'rejected')} className="px-2.5 py-1 rounded bg-slate-200 text-slate-700 font-bold cursor-pointer">
                              驳回
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {wb.action_runs.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[11px] font-semibold text-slate-500">执行实录与失败补偿 ({wb.action_runs.length})</div>
                    {wb.action_runs.map((run) => (
                      <div key={run.id} className="rounded-lg bg-slate-50 border border-slate-200 p-2.5 flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <span className="font-mono font-bold text-slate-900">{run.action_name}</span>
                          <span className="ml-2 px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px] font-bold">{run.status}</span>
                          {run.error_detail && <span className="ml-2 text-rose-600">{run.error_detail}</span>}
                        </div>
                        <div className="flex items-center gap-1.5">
                          {(run.status === 'failed' || run.status === 'precheck_failed') && (
                            <>
                              <button type="button" disabled={busy} onClick={() => handleCompensate(run.id, 'retry')} className="px-2 py-1 rounded bg-indigo-600 text-white text-[10px] font-bold cursor-pointer">
                                重试
                              </button>
                              <button type="button" disabled={busy} onClick={() => handleCompensate(run.id, 'manual')} className="inline-flex items-center gap-0.5 px-2 py-1 rounded bg-amber-100 text-amber-800 text-[10px] font-bold cursor-pointer">
                                <UserX className="w-3 h-3" /> 转人工
                              </button>
                            </>
                          )}
                          {run.status === 'succeeded' && (
                            <button type="button" disabled={busy} onClick={() => handleCompensate(run.id, 'rollback')} className="inline-flex items-center gap-0.5 px-2 py-1 rounded bg-amber-100 hover:bg-amber-200 text-amber-800 text-[10px] font-bold cursor-pointer">
                              <RotateCcw className="w-3 h-3" /> 回滚
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Stage 5: 处置效果验证与证据留存 */}
              <div className="bg-white rounded-xl border border-emerald-200 p-4 shadow-2xs space-y-2.5">
                <div className="font-bold text-emerald-900 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4 text-emerald-600" /> 05 效果验证与证据留存（验证攻击停止与风险消除）
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    value={verifyNote}
                    onChange={(e) => setVerifyNote(e.target.value)}
                    placeholder="填写验证依据（如：攻击源 IP 已拦截、近15分钟无异常连接、关联漏洞已加虚拟补丁）*"
                    className="flex-1 min-w-[260px] px-3 py-1.5 border border-emerald-200 rounded-lg"
                  />
                  <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer">
                    <input type="checkbox" checked={closeLinkedRisks} onChange={(e) => setCloseLinkedRisks(e.target.checked)} className="accent-emerald-600" />
                    同步验证关闭关联风险
                  </label>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleVerifyStop}
                    className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer disabled:opacity-50"
                  >
                    确认验证并留存关闭
                  </button>
                </div>

                {wb.evidence_logs.length > 0 && (
                  <div className="pt-2 border-t border-slate-100 space-y-1">
                    <div className="text-[11px] font-semibold text-slate-500">执行与审计留痕证据 ({wb.evidence_logs.length})</div>
                    {wb.evidence_logs.slice(0, 6).map((log) => (
                      <div key={log.id} className="text-[11px] flex items-center justify-between text-slate-600">
                        <span><b className="text-slate-900">{log.actor}</b> · {log.detail} ({log.result})</span>
                        <span className="font-mono text-[10px] text-slate-400">{new Date(log.created_at).toLocaleString()}</span>
                      </div>
                    ))}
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
