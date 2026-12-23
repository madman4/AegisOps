import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  Info,
  RotateCcw,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  decideApprovalApi,
  fetchControlledAutomationConfig,
  fetchUnifiedRiskDetail,
  requestWorkflowActionApi,
  rollbackWorkflowRunApi,
  saveControlledAutomationConfigApi,
  testControlledEndpointApi,
  updateUnifiedRiskStatus,
  type ApprovalRecordItem,
  type ControlledAutomationConfig,
  type PlatformAuditLogItem,
  type ScoringModelSpec,
  type UnifiedAssetItem,
  type UnifiedRiskItem,
  type WorkflowActionRunItem,
} from '../api';

interface RiskDetailDrawerProps {
  riskId: string | null;
  onClose: () => void;
  onUpdated?: () => void;
}

const LEVEL_BADGE: Record<string, string> = {
  critical: 'bg-rose-100 text-rose-700 border-rose-200',
  high: 'bg-orange-100 text-orange-700 border-orange-200',
  medium: 'bg-amber-100 text-amber-700 border-amber-200',
  low: 'bg-slate-100 text-slate-600 border-slate-200',
};

const STATUS_LABEL: Record<string, string> = {
  open: '待处置 Open',
  triaging: '研判中',
  assigned: '已派单',
  mitigating: '修复中',
  pending_verification: '待复测验证',
  accepted_exception: '例外接受',
  reopened: '已重开',
  closed: '已验证关闭',
};

export const RiskDetailDrawer: React.FC<RiskDetailDrawerProps> = ({ riskId, onClose, onUpdated }) => {
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [showFormulaTip, setShowFormulaTip] = useState(false);

  const [risk, setRisk] = useState<UnifiedRiskItem | null>(null);
  const [asset, setAsset] = useState<UnifiedAssetItem | null>(null);
  const [approvals, setApprovals] = useState<ApprovalRecordItem[]>([]);
  const [actionRuns, setActionRuns] = useState<WorkflowActionRunItem[]>([]);
  const [auditHistory, setAuditHistory] = useState<PlatformAuditLogItem[]>([]);
  const [scoringModel, setScoringModel] = useState<ScoringModelSpec | null>(null);

  const [verifySummary, setVerifySummary] = useState('');
  const [exceptionReason, setExceptionReason] = useState('');
  const [exceptionDate, setExceptionDate] = useState('');
  const [showAutoConfig, setShowAutoConfig] = useState(false);
  const [autoConfig, setAutoConfig] = useState<ControlledAutomationConfig | null>(null);

  const loadAutoConfig = useCallback(async () => {
    try {
      const res = await fetchControlledAutomationConfig();
      setAutoConfig(res.config);
    } catch {
      // ignore
    }
  }, []);

  const loadDetail = useCallback(async () => {
    if (!riskId) return;
    setLoading(true);
    try {
      const res = await fetchUnifiedRiskDetail(riskId);
      setRisk(res.risk);
      setAsset(res.asset);
      setApprovals(res.approvals || []);
      setActionRuns(res.actionRuns || []);
      setAuditHistory(res.auditHistory || []);
      setScoringModel(res.scoringModel);
    } catch (e: any) {
      setNotice(`加载风险详情失败：${e?.message}`);
    } finally {
      setLoading(false);
    }
  }, [riskId]);

  useEffect(() => {
    setNotice(null);
    setVerifySummary('');
    setExceptionReason('');
    if (riskId) {
      loadDetail();
      loadAutoConfig();
    }
  }, [riskId, loadDetail, loadAutoConfig]);

  const handleSaveAutoConfig = async () => {
    if (!autoConfig) return;
    setBusy(true);
    try {
      const res = await saveControlledAutomationConfigApi(autoConfig);
      setAutoConfig(res.config);
      setNotice('工单审批流与自动化处置接口配置已保存生效');
    } catch (e: any) {
      setNotice(`保存接口配置失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleTestAutoUrl = async (url: string, authHeaderName?: string, authToken?: string) => {
    setBusy(true);
    try {
      const res = await testControlledEndpointApi({ url, auth_header_name: authHeaderName, auth_token: authToken });
      setNotice(`接口探测结果：${res.message}`);
    } catch (e: any) {
      setNotice(`探测失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  if (!riskId) return null;

  const handleRequestHighRiskAction = async (actionName: string) => {
    if (!risk) return;
    setBusy(true);
    try {
      const res = await requestWorkflowActionApi({
        action_name: actionName,
        action_risk_level: 'high',
        risk_id: risk.risk_id,
        target_asset_uuid: risk.asset_uuid,
        input_params: {
          target_ip: asset?.primary_ip || '10.20.30.40',
          hostname: asset?.display_name || risk.asset_name || 'target-host',
          risk_id: risk.risk_id,
        },
      });
      if (res.blockedByPrecheck) {
        setNotice(`预检拦截：${res.run.error_detail}`);
      } else if (res.requiresApproval) {
        setNotice(`已发起高风险动作「${actionName}」审批单 (${res.approval?.id})，需审批通过后方可执行`);
      } else {
        setNotice(`动作状态：${res.run.status}`);
      }
      await loadDetail();
      onUpdated?.();
    } catch (e: any) {
      setNotice(`发起动作失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDecideApproval = async (id: string, decision: 'approved' | 'rejected') => {
    setBusy(true);
    try {
      const {run} = await decideApprovalApi(id, {
        decision,
        comment: decision === 'approved' ? '安全运营复核通过，批准执行' : '评估影响面过大，驳回执行',
      });
      setNotice(decision === 'rejected' ? '审批已驳回' : run?.error_detail || (run?.status === 'pending_verification' ? '已提交至外部系统，等待验证' : '审批已记录，请核对执行状态'));
      await loadDetail();
      onUpdated?.();
    } catch (e: any) {
      setNotice(`审批操作失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (runId: string) => {
    setBusy(true);
    try {
      await rollbackWorkflowRunApi(runId, '风险详情页触发安全回滚');
      setNotice('已回滚该自动化动作并写入统一审计日志');
      await loadDetail();
      onUpdated?.();
    } catch (e: any) {
      setNotice(`回滚失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyClose = async () => {
    if (!risk) return;
    if (!verifySummary.trim()) {
      setNotice('关闭风险前必须填写复测验证依据（如复扫结果、补丁版本或策略回读确认）');
      return;
    }
    setBusy(true);
    try {
      await updateUnifiedRiskStatus(risk.risk_id, {
        status: 'closed',
        verification_evidence: { summary: verifySummary.trim(), verified_at: new Date().toISOString() },
      });
      setNotice('已附复测验证证据关闭该风险');
      await loadDetail();
      onUpdated?.();
    } catch (e: any) {
      setNotice(`关闭失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleAcceptException = async () => {
    if (!risk) return;
    if (!exceptionReason.trim() || !exceptionDate) {
      setNotice('风险例外接受需同时填写审批原因与到期日期');
      return;
    }
    setBusy(true);
    try {
      await updateUnifiedRiskStatus(risk.risk_id, {
        status: 'accepted_exception',
        exception_reason: exceptionReason.trim(),
        exception_expires_at: new Date(exceptionDate).toISOString(),
      });
      setNotice('已记录风险例外接受，到期后系统将自动重开');
      await loadDetail();
      onUpdated?.();
    } catch (e: any) {
      setNotice(`例外审批失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-xs flex justify-end">
      <div className="bg-white w-full max-w-2xl h-full shadow-2xl border-l border-slate-200 flex flex-col text-xs">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between bg-slate-50/80">
          <div className="flex items-center gap-2 min-w-0">
            <ShieldAlert className="w-4 h-4 text-rose-600 shrink-0" />
            <span className="font-bold text-sm text-slate-900 truncate">统一风险详情</span>
            <span className="font-mono text-[10px] text-slate-400">{riskId}</span>
          </div>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-slate-700 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {notice && (
            <div className="px-3 py-2 rounded-lg bg-indigo-50 border border-indigo-200 text-indigo-900 flex items-center justify-between">
              <span>{notice}</span>
              <button type="button" onClick={() => setNotice(null)} className="font-bold cursor-pointer">✕</button>
            </div>
          )}

          {loading || !risk ? (
            <div className="py-12 text-center text-slate-400">正在加载统一风险上下文...</div>
          ) : (
            <>
              {/* Title & Core Meta */}
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className={`px-2 py-0.5 rounded border font-bold text-[10px] uppercase ${LEVEL_BADGE[risk.risk_level] || LEVEL_BADGE.medium}`}>
                    {risk.risk_level} · {risk.priority}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-semibold text-[10px]">
                    {STATUS_LABEL[risk.status] || risk.status}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px]">
                    {risk.risk_type}
                  </span>
                  {risk.cve_id && (
                    <span className="px-2 py-0.5 rounded bg-rose-50 text-rose-700 font-mono text-[10px] font-bold">
                      {risk.cve_id}
                    </span>
                  )}
                </div>
                <h2 className="text-base font-extrabold text-slate-900 leading-snug">{risk.title}</h2>
                <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500">
                  <span>资产：<b className="text-slate-800">{risk.asset_name || '未绑定'}</b></span>
                  <span>业务系统：<b className="text-slate-800">{risk.business_system || '待归属'}</b></span>
                  <span>责任人：<b className="text-slate-800">{risk.owner_name || '待分配'}</b></span>
                  {risk.due_at && (
                    <span className="inline-flex items-center gap-1">
                      <Clock className="w-3 h-3" /> 期限：{new Date(risk.due_at).toLocaleDateString()}
                    </span>
                  )}
                </div>
              </div>

              {/* Risk Score = f(T, A, E, B, C) with Unified Info Tooltip */}
              <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 space-y-2.5">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5">
                    <span className="font-bold text-slate-900">统一风险评分与因子分解</span>
                    <button
                      type="button"
                      onClick={() => setShowFormulaTip((v) => !v)}
                      className="text-indigo-600 hover:text-indigo-800 cursor-pointer"
                      title="查看 Risk = f(T, A, E, B, C) 统一评分说明"
                    >
                      <Info className="w-3.5 h-3.5" />
                    </button>
                    <span className="text-[10px] text-slate-500 font-mono">
                      ({risk.scoring_explanation_json?.profile_label || risk.scoring_profile})
                    </span>
                  </div>
                  <div className="font-mono text-xl font-extrabold text-rose-600">
                    {risk.score} <span className="text-[11px] font-normal text-slate-400">/ 100</span>
                  </div>
                </div>

                {showFormulaTip && scoringModel && (
                  <div className="p-2.5 rounded-lg bg-white border border-indigo-200 text-[11px] space-y-1.5">
                    <div className="font-mono font-bold text-indigo-700">{scoringModel.formula}</div>
                    <div className="text-slate-600">{scoringModel.summary}</div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-1 pt-1">
                      {scoringModel.variables.map((v) => (
                        <div key={v.key} className="text-slate-600">
                          <b className="text-slate-900 font-mono">{v.key}</b> ({v.name})：{v.desc}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-5 gap-2">
                  {[
                    { k: 'T 威胁', v: risk.factor_t, cls: 'bg-rose-500' },
                    { k: 'A 资产', v: risk.factor_a, cls: 'bg-orange-500' },
                    { k: 'E 暴露', v: risk.factor_e, cls: 'bg-amber-500' },
                    { k: 'B 业务', v: risk.factor_b, cls: 'bg-indigo-500' },
                    { k: 'C 防护折减', v: risk.factor_c, cls: 'bg-emerald-500' },
                  ].map((f) => (
                    <div key={f.k} className="bg-white rounded-lg border border-slate-200/70 p-2">
                      <div className="text-[10px] text-slate-500">{f.k}</div>
                      <div className="font-mono font-bold text-slate-900 mt-0.5">{f.v}</div>
                      <div className="h-1 rounded-full bg-slate-100 mt-1 overflow-hidden">
                        <div className={`h-full ${f.cls}`} style={{ width: `${Math.min(100, f.v)}%` }} />
                      </div>
                    </div>
                  ))}
                </div>

                {(risk.scoring_explanation_json?.notes || []).length > 0 && (
                  <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-slate-600">
                    {(risk.scoring_explanation_json?.notes || []).map((n, i) => (
                      <li key={i}>{n}</li>
                    ))}
                  </ul>
                )}
              </div>

              {/* Linked Unified Asset Context */}
              {asset && (
                <div className="rounded-xl border border-slate-200/80 p-3.5 space-y-1.5">
                  <div className="font-bold text-slate-900">关联统一资产主数据</div>
                  <div className="grid grid-cols-2 gap-1.5 text-[11px] text-slate-600">
                    <div>UUID：<code className="font-mono text-indigo-700">{asset.asset_uuid.slice(0, 18)}…</code></div>
                    <div>类型与等级：{asset.asset_type} · <b>{asset.criticality}</b></div>
                    <div>主 IP：{asset.primary_ip || '-'}</div>
                    <div>公网暴露：{asset.internet_exposed ? '是' : '否'} · 敏感级别：{asset.data_sensitivity_max}</div>
                  </div>
                </div>
              )}

              {/* Evidence & Existing Controls */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="rounded-xl border border-slate-200/80 p-3 space-y-1.5">
                  <div className="font-bold text-slate-900">多源证据 ({risk.evidence_json?.length || 0})</div>
                  {(risk.evidence_json || []).map((ev, i) => (
                    <div key={i} className="text-[11px] bg-slate-50 p-2 rounded border border-slate-200/60">
                      <span className="font-mono text-indigo-700">{ev.source}</span>：{ev.detail}
                    </div>
                  ))}
                </div>
                <div className="rounded-xl border border-slate-200/80 p-3 space-y-1.5">
                  <div className="font-bold text-slate-900">现有防护覆盖 ({risk.existing_controls_json?.length || 0})</div>
                  {(risk.existing_controls_json || []).length === 0 ? (
                    <div className="text-[11px] text-slate-400">暂未命中已验证生效的防护策略</div>
                  ) : (
                    (risk.existing_controls_json || []).map((c) => (
                      <div key={c.id} className="text-[11px] bg-emerald-50/70 text-emerald-800 p-2 rounded border border-emerald-200/70">
                        [{c.product_type}] {c.name} ({c.status})
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Remediation Advice */}
              <div className="rounded-xl border border-slate-200/80 p-3 space-y-1">
                <div className="font-bold text-slate-900">治理建议</div>
                <div className="text-slate-600 leading-relaxed">{risk.remediation_advice}</div>
              </div>

              {/* Controlled High-Risk Action & Approval Gate */}
              <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-bold text-slate-900 flex items-center gap-1.5">
                    <ShieldCheck className="w-4 h-4 text-amber-600" /> 受控自动化处置（高风险动作须审批 + 预检 + 可回滚）
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowAutoConfig((v) => !v)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-white border border-slate-200 hover:bg-slate-100 text-slate-700 text-[11px] font-semibold cursor-pointer"
                  >
                    <Settings2 className="w-3.5 h-3.5 text-indigo-600" />
                    {showAutoConfig ? '收起接口配置' : '工单审批流与处置接口配置'}
                  </button>
                </div>

                {/* Status Summary of External ITSM + Executors */}
                {autoConfig && !showAutoConfig && (
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-600">
                    <span className="px-2 py-0.5 rounded bg-white border border-slate-200">
                      审批流：{autoConfig.approval_integration.enabled && autoConfig.approval_integration.create_ticket_url
                        ? `已对接 ${autoConfig.approval_integration.system_name}`
                        : '平台内审批（可配置对接 ITSM/飞书/钉钉/Jira）'}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-white border border-slate-200">
                      外部处置接口：{Object.values(autoConfig.action_executors || {}).filter((e) => e.enabled && e.execute_url).length} / 4 已启用
                    </span>
                  </div>
                )}

                {/* Inline External ITSM Approval + Action Executor Configuration Panel */}
                {showAutoConfig && autoConfig && (
                  <div className="bg-white rounded-lg border border-slate-200 p-3 space-y-3 text-[11px]">
                    <div className="space-y-2 pb-2.5 border-b border-slate-100">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-slate-900">1. 外部工单系统审批流对接（高风险动作自动发起审批单 + 回调放行）</span>
                        <label className="inline-flex items-center gap-1.5 cursor-pointer font-semibold text-slate-700">
                          <input
                            type="checkbox"
                            checked={autoConfig.approval_integration.enabled}
                            onChange={(e) =>
                              setAutoConfig((prev) =>
                                prev ? { ...prev, approval_integration: { ...prev.approval_integration, enabled: e.target.checked } } : prev
                              )
                            }
                          />
                          启用外部审批流
                        </label>
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                        <select
                          value={autoConfig.approval_integration.system_type}
                          onChange={(e) =>
                            setAutoConfig((prev) =>
                              prev
                                ? { ...prev, approval_integration: { ...prev.approval_integration, system_type: e.target.value as any } }
                                : prev
                            )
                          }
                          className="px-2 py-1.5 border border-slate-200 rounded bg-white"
                        >
                          <option value="itsm_http">自建 ITSM HTTP 接口</option>
                          <option value="feishu_approval">飞书审批</option>
                          <option value="dingtalk_approval">钉钉审批</option>
                          <option value="jira">Jira Service Management</option>
                          <option value="servicenow">ServiceNow</option>
                        </select>
                        <input
                          value={autoConfig.approval_integration.system_name}
                          onChange={(e) =>
                            setAutoConfig((prev) =>
                              prev ? { ...prev, approval_integration: { ...prev.approval_integration, system_name: e.target.value } } : prev
                            )
                          }
                          placeholder="工单系统名称"
                          className="px-2 py-1.5 border border-slate-200 rounded"
                        />
                        <input
                          value={autoConfig.approval_integration.callback_token}
                          onChange={(e) =>
                            setAutoConfig((prev) =>
                              prev ? { ...prev, approval_integration: { ...prev.approval_integration, callback_token: e.target.value } } : prev
                            )
                          }
                          placeholder="审批回调鉴权 X-Callback-Token"
                          className="px-2 py-1.5 border border-slate-200 rounded font-mono"
                        />
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <input
                          value={autoConfig.approval_integration.create_ticket_url}
                          onChange={(e) =>
                            setAutoConfig((prev) =>
                              prev
                                ? { ...prev, approval_integration: { ...prev.approval_integration, create_ticket_url: e.target.value } }
                                : prev
                            )
                          }
                          placeholder="发起审批单 POST URL，例如 https://itsm.corp.local/api/v1/approvals"
                          className="flex-1 min-w-[220px] px-2 py-1.5 border border-slate-200 rounded font-mono"
                        />
                        <input
                          type="password"
                          value={autoConfig.approval_integration.auth_token}
                          onChange={(e) =>
                            setAutoConfig((prev) =>
                              prev ? { ...prev, approval_integration: { ...prev.approval_integration, auth_token: e.target.value } } : prev
                            )
                          }
                          placeholder="Authorization Token（可选）"
                          className="w-44 px-2 py-1.5 border border-slate-200 rounded font-mono"
                        />
                        <button
                          type="button"
                          disabled={busy || !autoConfig.approval_integration.create_ticket_url}
                          onClick={() =>
                            handleTestAutoUrl(
                              autoConfig.approval_integration.create_ticket_url,
                              autoConfig.approval_integration.auth_header_name,
                              autoConfig.approval_integration.auth_token
                            )
                          }
                          className="px-2.5 py-1.5 rounded bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold cursor-pointer disabled:opacity-50"
                        >
                          测试连通
                        </button>
                      </div>
                      <div className="text-[10px] text-slate-500 font-mono bg-slate-50 px-2 py-1 rounded border border-slate-200/70">
                        审批结果回调接口：POST /api/approvals/:approvalId/callback（Header: X-Callback-Token，Body: &#123;"decision":"approved"|"rejected","approver":"zhangsan","comment":"..."&#125;）
                      </div>
                    </div>

                    <div className="space-y-2">
                      <div className="font-bold text-slate-900">2. 高风险处置与回滚执行接口（审批通过后自动调用，回滚时自动触发回滚接口）</div>
                      {Object.entries(autoConfig.action_executors || {}).map(([actKey, execItem]) => (
                        <div key={actKey} className="p-2 rounded border border-slate-200 bg-slate-50/50 space-y-1.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-bold text-slate-800">
                              {execItem.product_name} <code className="text-slate-400 font-mono">({actKey})</code>
                            </span>
                            <label className="inline-flex items-center gap-1 cursor-pointer text-slate-700 font-semibold">
                              <input
                                type="checkbox"
                                checked={execItem.enabled}
                                onChange={(e) =>
                                  setAutoConfig((prev) =>
                                    prev
                                      ? {
                                          ...prev,
                                          action_executors: {
                                            ...prev.action_executors,
                                            [actKey]: { ...execItem, enabled: e.target.checked },
                                          },
                                        }
                                      : prev
                                  )
                                }
                              />
                              启用
                            </label>
                          </div>
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                            <input
                              value={execItem.execute_url}
                              onChange={(e) =>
                                setAutoConfig((prev) =>
                                  prev
                                    ? {
                                        ...prev,
                                        action_executors: {
                                          ...prev.action_executors,
                                          [actKey]: { ...execItem, execute_url: e.target.value },
                                        },
                                      }
                                    : prev
                                )
                              }
                              placeholder="执行接口 POST URL（审批通过后调用）"
                              className="px-2 py-1 border border-slate-200 rounded bg-white font-mono"
                            />
                            <input
                              value={execItem.rollback_url}
                              onChange={(e) =>
                                setAutoConfig((prev) =>
                                  prev
                                    ? {
                                        ...prev,
                                        action_executors: {
                                          ...prev.action_executors,
                                          [actKey]: { ...execItem, rollback_url: e.target.value },
                                        },
                                      }
                                    : prev
                                )
                              }
                              placeholder="回滚接口 POST URL（一键回滚时调用）"
                              className="px-2 py-1 border border-slate-200 rounded bg-white font-mono"
                            />
                          </div>
                        </div>
                      ))}
                    </div>

                    <div className="flex justify-end gap-2 pt-1">
                      <button
                        type="button"
                        onClick={() => setShowAutoConfig(false)}
                        className="px-3 py-1.5 rounded border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                      >
                        取消
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={handleSaveAutoConfig}
                        className="px-3.5 py-1.5 rounded bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
                      >
                        保存接口配置
                      </button>
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleRequestHighRiskAction('ip_block')}
                    className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-semibold cursor-pointer disabled:opacity-50"
                  >
                    申请边界 IP 封禁
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleRequestHighRiskAction('host_isolate')}
                    className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                  >
                    申请主机网络隔离
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleRequestHighRiskAction('prod_policy_change')}
                    className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                  >
                    申请生产防护策略下发
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleRequestHighRiskAction('account_disable')}
                    className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                  >
                    申请高危账号禁用
                  </button>
                </div>

                {approvals.length > 0 && (
                  <div className="space-y-1.5 pt-1">
                    <div className="text-[11px] font-semibold text-slate-600">关联审批单 ({approvals.length})</div>
                    {approvals.map((apr) => (
                      <div key={apr.id} className="bg-white rounded-lg border border-slate-200 p-2.5 flex flex-wrap items-center justify-between gap-2">
                        <div className="space-y-0.5">
                          <div className="font-bold text-slate-900 flex flex-wrap items-center gap-1.5">
                            <span>{apr.action_name}</span>
                            <span className="font-mono text-indigo-700">{apr.status}</span>
                            {apr.external_ticket_id && (
                              <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px]">
                                ITSM单号: {apr.external_ticket_id}
                              </span>
                            )}
                          </div>
                          <div className="text-[10px] text-slate-500">
                            申请人: {apr.requester} {apr.approver ? `· 审批人: ${apr.approver}` : ''}
                            {apr.external_dispatch_json?.message ? ` · ${apr.external_dispatch_json.message}` : ''}
                          </div>
                        </div>
                        {apr.status === 'pending' && (
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleDecideApproval(apr.id, 'approved')}
                              className="px-2.5 py-1 rounded bg-emerald-600 text-white font-bold cursor-pointer"
                            >
                              批准执行
                            </button>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleDecideApproval(apr.id, 'rejected')}
                              className="px-2.5 py-1 rounded bg-slate-200 text-slate-700 font-bold cursor-pointer"
                            >
                              驳回
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {actionRuns.length > 0 && (
                  <div className="space-y-1.5 pt-1">
                    <div className="text-[11px] font-semibold text-slate-600">自动化执行与回滚记录 ({actionRuns.length})</div>
                    {actionRuns.map((run) => (
                      <div key={run.id} className="bg-white rounded-lg border border-slate-200 p-2.5 flex items-center justify-between gap-2">
                        <div className="space-y-0.5">
                          <div className="font-mono font-bold text-slate-800">{run.action_name} → {run.status}</div>
                          {run.verification_result_json?.note && (
                            <div className="text-[10px] text-slate-500">{String(run.verification_result_json.note)}</div>
                          )}
                          {run.verification_result_json?.rollback_dispatch?.note && (
                            <div className="text-[10px] text-amber-700">
                              回滚：{String(run.verification_result_json.rollback_dispatch.note)}
                            </div>
                          )}
                          {run.error_detail && <div className="text-[10px] text-rose-600">{run.error_detail}</div>}
                        </div>
                        {run.status === 'succeeded' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleRollback(run.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-100 hover:bg-amber-200 text-amber-800 font-bold cursor-pointer"
                          >
                            <RotateCcw className="w-3 h-3" /> 一键回滚
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Verification-Gated Close & Exception Approval */}
              {risk.status !== 'closed' && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="rounded-xl border border-emerald-200 bg-emerald-50/40 p-3 space-y-2">
                    <div className="font-bold text-emerald-900 flex items-center gap-1">
                      <CheckCircle2 className="w-3.5 h-3.5" /> 复测验证关闭（必须附证据）
                    </div>
                    <input
                      value={verifySummary}
                      onChange={(e) => setVerifySummary(e.target.value)}
                      placeholder="输入复扫报告/补丁版本/策略回读依据*"
                      className="w-full px-2.5 py-1.5 border border-emerald-200 rounded-lg bg-white"
                    />
                    <button
                      type="button"
                      disabled={busy}
                      onClick={handleVerifyClose}
                      className="w-full py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer disabled:opacity-50"
                    >
                      验证通过并关闭风险
                    </button>
                  </div>

                  <div className="rounded-xl border border-slate-200 p-3 space-y-2">
                    <div className="font-bold text-slate-900">例外审批（到期自动重开）</div>
                    <input
                      value={exceptionReason}
                      onChange={(e) => setExceptionReason(e.target.value)}
                      placeholder="例外原因（如业务窗口受限）*"
                      className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                    />
                    <input
                      type="date"
                      value={exceptionDate}
                      onChange={(e) => setExceptionDate(e.target.value)}
                      className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                    />
                    <button
                      type="button"
                      disabled={busy}
                      onClick={handleAcceptException}
                      className="w-full py-1.5 rounded-lg bg-slate-800 hover:bg-slate-900 text-white font-bold cursor-pointer disabled:opacity-50"
                    >
                      提交例外接受
                    </button>
                  </div>
                </div>
              )}

              {/* Audit History */}
              {auditHistory.length > 0 && (
                <div className="rounded-xl border border-slate-200/80 p-3 space-y-1.5">
                  <div className="font-bold text-slate-900">操作审计历史 ({auditHistory.length})</div>
                  {auditHistory.map((h) => (
                    <div key={h.id} className="text-[11px] flex items-center justify-between text-slate-600 border-b border-slate-100 pb-1 last:border-0">
                      <span><b className="text-slate-800">{h.actor}</b> · {h.detail}</span>
                      <span className="font-mono text-[10px] text-slate-400">{new Date(h.created_at).toLocaleString()}</span>
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
