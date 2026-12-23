import React, { useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock,
  Plug,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  fetchAutomationMonitor,
  resumeOrchWorkflowRunApi,
  type AutomationMonitorResponse,
} from '../api';

export const AutomationMonitorView: React.FC = () => {
  const [data, setData] = useState<AutomationMonitorResponse | null>(null);
  const [tab, setTab] = useState<'runs' | 'approvals' | 'actions' | 'connectors'>('runs');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const load = async () => {
    try {
      setData(await fetchAutomationMonitor());
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleResume = async (runId: string) => {
    setBusyId(runId);
    try {
      const res = await resumeOrchWorkflowRunApi(runId);
      setToast(`流程 ${res.run.run_no} · ${res.run.node_logs_json.at(-1)?.output || res.run.status}`);
      await load();
    } catch (e) {
      setToast(`放行失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusyId(null);
    }
  };

  const s = data?.summary;

  return (
    <div className="space-y-4 text-xs">
      {/* Summary KPIs */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        {[
          { label: '运行中 / 待审批流程', value: s?.running_workflows ?? 0, tone: 'text-blue-700' },
          { label: '待人工安全审批', value: s?.waiting_approvals ?? 0, tone: 'text-amber-700' },
          { label: '动作执行成功', value: s?.succeeded_actions ?? 0, tone: 'text-emerald-700' },
          { label: '动作执行失败', value: s?.failed_actions ?? 0, tone: (s?.failed_actions ?? 0) > 0 ? 'text-rose-600' : 'text-slate-700' },
          { label: '连接器 (真实 / 总计)', value: `${s?.real_connectors ?? 0} / ${s?.active_connectors ?? 0}`, tone: 'text-slate-800' },
        ].map((k) => (
          <div key={k.label} className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs">
            <div className="text-[11px] text-slate-500">{k.label}</div>
            <div className={`text-xl font-bold mt-1 font-mono ${k.tone}`}>{k.value}</div>
          </div>
        ))}
      </div>

      {/* R0-R4 Action Risk Matrix Banner */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
        <div className="flex items-center justify-between">
          <div className="font-bold text-slate-900 flex items-center gap-1.5 text-sm">
            <ShieldCheck className="w-4 h-4 text-blue-700" />
            统一动作风险分级与审批门禁（R0–R4 · 高风险不可绕过）
          </div>
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> 刷新监控
          </button>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-5 gap-2">
          {Object.values(data?.risk_matrix || {}).map((rm) => (
            <div key={rm.level} className="p-2.5 rounded-lg border border-slate-200 bg-slate-50/60 space-y-1">
              <div className="font-bold text-slate-900">{rm.label}</div>
              <div className="text-[11px] text-slate-600 leading-snug">{rm.description}</div>
            </div>
          ))}
        </div>
      </div>

      {toast && (
        <div className="px-4 py-2 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-900 flex items-center justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="cursor-pointer">×</button>
        </div>
      )}

      {/* Main Monitor Tabs */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-4 py-2.5 border-b border-slate-100 flex flex-wrap items-center gap-1.5">
          {[
            { key: 'runs', label: `流程执行实例 (${data?.workflow_runs.length || 0})`, icon: <Activity className="w-3.5 h-3.5" /> },
            { key: 'approvals', label: `安全审批记录 (${data?.approvals.length || 0})`, icon: <ShieldAlert className="w-3.5 h-3.5" /> },
            { key: 'actions', label: `自动化动作台账 (${data?.action_runs.length || 0})`, icon: <Clock className="w-3.5 h-3.5" /> },
            { key: 'connectors', label: `标准化连接器 (${data?.connectors.length || 0})`, icon: <Plug className="w-3.5 h-3.5" /> },
          ].map((t) => (
            <button
              key={t.key}
              type="button"
              onClick={() => setTab(t.key as typeof tab)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                tab === t.key ? 'bg-blue-700 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {t.icon}
              {t.label}
            </button>
          ))}
        </div>

        <div className="p-4">
          {tab === 'runs' && (
            <div className="space-y-2.5">
              {(data?.workflow_runs || []).length === 0 ? (
                <div className="text-slate-400 py-6 text-center">暂无流程执行实例，可在「预案与流程编排」中运行任意预案。</div>
              ) : (
                data!.workflow_runs.map((r) => (
                  <div key={r.id} className="p-3.5 rounded-lg border border-slate-200 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-mono font-bold text-blue-700 mr-2">{r.run_no}</span>
                        <span className="font-semibold text-slate-900">{r.workflow_name}</span>
                        <span className="ml-2 text-[10px] text-slate-400">v{r.workflow_version} · 触发人：{r.started_by}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                            r.status === 'succeeded'
                              ? 'bg-emerald-50 text-emerald-700'
                              : r.status === 'waiting_approval'
                              ? 'bg-amber-50 text-amber-800'
                              : 'bg-rose-50 text-rose-700'
                          }`}
                        >
                          {{waiting_task:'等待人工办理',waiting_approval:'待审批',dispatched:'已分派',simulated:'仅预览',blocked:'未执行',succeeded:'已完成',failed:'失败',running:'运行中',paused:'暂停',rolled_back:'已回滚'}[r.status] || r.status}
                        </span>
                        {(r.status === 'waiting_approval' || r.status === 'waiting_task') && (
                          <button
                            type="button"
                            disabled={busyId === r.id}
                            onClick={() => handleResume(r.id)}
                            className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-semibold cursor-pointer"
                          >
                            {busyId === r.id ? '处理中...' : r.status === 'waiting_task' ? '检查任务并续跑' : '提交审批'}
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {(r.node_logs_json || []).map((nl, idx) => (
                        <span
                          key={idx}
                          className={`px-2 py-0.5 rounded text-[10px] border ${
                            nl.status === 'succeeded'
                              ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                              : 'bg-amber-50 border-amber-200 text-amber-800'
                          }`}
                        >
                          {nl.label} ({nl.risk_level}) · {nl.output}
                        </span>
                      ))}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {tab === 'approvals' && (
            <div className="space-y-2">
              {(data?.approvals || []).length === 0 ? (
                <div className="text-slate-400 py-6 text-center">暂无审批记录</div>
              ) : (
                data!.approvals.map((a: any) => (
                  <div key={a.id} className="p-3 rounded-lg border border-slate-200 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-slate-900">
                        {a.action_name} <span className="font-mono text-amber-700">({a.action_risk_level})</span>
                      </div>
                      <div className="text-[11px] text-slate-500">
                        申请人：{a.requester} · 审批人：{a.approver || '待审批'} · {a.comment}
                      </div>
                    </div>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${a.status === 'approved' ? 'bg-emerald-50 text-emerald-700' : 'bg-amber-50 text-amber-800'}`}>
                      {a.status}
                    </span>
                  </div>
                ))
              )}
            </div>
          )}

          {tab === 'actions' && (
            <div className="space-y-2">
              {(data?.action_runs || []).length === 0 ? (
                <div className="text-slate-400 py-6 text-center">暂无自动化动作记录</div>
              ) : (
                data!.action_runs.map((ar: any) => (
                  <div key={ar.id} className="p-3 rounded-lg border border-slate-200 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                        {ar.action_name}
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 font-mono text-[10px]">
                          {ar.action_risk_level}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500">
                        执行人：{ar.executor} · 适配器：{ar.verification_result_json?.adapter || '平台内建'}
                      </div>
                    </div>
                    <span className="px-2 py-0.5 rounded bg-blue-50 text-blue-700 font-semibold text-[10px]">
                      {ar.status}
                    </span>
                  </div>
                ))
              )}
            </div>
          )}

          {tab === 'connectors' && (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {(data?.connectors || []).map((c: any) => (
                <div key={c.id} className="p-3.5 rounded-lg border border-slate-200 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-slate-900">{c.name}</span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        c.adapter_mode === 'real_http'
                          ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                          : 'bg-amber-50 text-amber-800 border border-amber-200'
                      }`}
                    >
                      {c.adapter_mode === 'real_http' ? '真实 HTTP 接口' : '模拟适配器 (Mock)'}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 font-mono truncate">
                    {c.endpoint_url || '未配置外部 Endpoint，当前使用标准 Mock 适配器'}
                  </div>
                  <div className="text-[10px] text-slate-400">
                    类别：{c.category} · 状态：{c.enabled ? '已启用' : '已停用'}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
