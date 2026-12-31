import React, { useState } from 'react';
import { Bot, Play, ShieldAlert, Sparkles, X } from 'lucide-react';
import {
  requestWorkflowActionApi,
  runAiCopilotApi,
  type CopilotAnalysisResult,
} from '../api';

interface AiCopilotDrawerProps {
  open: boolean;
  onClose: () => void;
}

const TASKS: Array<{
  key: 'risk_explain' | 'attack_chain_correlate' | 'alert_summary' | 'intel_triage' | 'exec_report';
  label: string;
  placeholder: string;
}> = [
  { key: 'risk_explain', label: '高危风险解释与处置', placeholder: '例如：请解释当前最高优先级风险及推荐整改步骤' },
  { key: 'attack_chain_correlate', label: '跨模块攻击链关联', placeholder: '例如：关联网络告警与数据安全风险并映射 ATT&CK 阶段' },
  { key: 'alert_summary', label: '告警摘要与归并', placeholder: '例如：梳理当前收件箱高频告警并给出降噪建议' },
  { key: 'intel_triage', label: '情报与资产影响', placeholder: '例如：结合最新高热 CVE 评估企业核心资产影响面' },
  { key: 'exec_report', label: '运营周期简报', placeholder: '例如：基于真实口径生成本周安全运营与风险闭环简报' },
];

export const AiCopilotDrawer: React.FC<AiCopilotDrawerProps> = ({ open, onClose }) => {
  const [taskType, setTaskType] = useState<'risk_explain' | 'attack_chain_correlate' | 'alert_summary' | 'intel_triage' | 'exec_report'>('risk_explain');
  const [question, setQuestion] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<CopilotAnalysisResult | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (!open) return null;

  const handleAnalyze = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await runAiCopilotApi({ task_type: taskType, question: question.trim() });
      setResult(res);
    } catch (e: any) {
      setNotice(`AI Copilot 研判失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleTriggerPlaybook = async (actionName: string, riskLevel: 'low' | 'high') => {
    setBusy(true);
    try {
      const targetHint = question.trim().match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)?.[0] || '';
      const res = await requestWorkflowActionApi({
        action_name: actionName,
        action_risk_level: riskLevel,
        input_params: {
          ...(targetHint ? { target_ip: targetHint } : {}),
          question_context: question.trim().slice(0, 120),
          source: 'ai_copilot_recommendation',
        },
      });
      if (res.requiresApproval) {
        setNotice(`已提交高风险动作「${actionName}」至统一待办审批中心 (${res.approval?.id})，须经人工审批后执行。`);
      } else {
        setNotice(`已执行低风险动作「${actionName}」(${res.run.status}) 并写入审计日志。`);
      }
    } catch (e: any) {
      setNotice(`触发剧本失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="AegisOps AI Security Copilot"
      onClick={onClose}
      className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-xs flex justify-end"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="bg-white w-full max-w-xl h-full shadow-2xl border-l border-slate-200 flex flex-col text-xs"
      >
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between bg-slate-50/80">
          <div className="flex items-center gap-2">
            <Bot className="w-4 h-4 text-violet-600" />
            <span className="font-bold text-sm text-slate-900">AegisOps AI Security Copilot</span>
            <span className="px-2 py-0.5 rounded bg-violet-50 text-violet-700 text-[10px] font-bold">证据驱动 · 人工把关</span>
          </div>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-slate-700 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          <div className="px-3 py-2 rounded-lg bg-amber-50 border border-amber-200 text-[11px] text-amber-900 flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
            <span>
              AI 输出严格引用真实数据库对象并标注置信度；高风险响应动作与生产策略变更必须经人工审批与预检，绝不允许 AI 默认自主执行。
            </span>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {TASKS.map((t) => (
              <button
                key={t.key}
                type="button"
                onClick={() => setTaskType(t.key)}
                className={`px-2.5 py-1.5 rounded-lg font-semibold cursor-pointer ${
                  taskType === t.key ? 'bg-violet-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className="space-y-2">
            <textarea
              rows={2}
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder={TASKS.find((t) => t.key === taskType)?.placeholder}
              className="w-full px-3 py-2 border border-slate-200 rounded-xl"
            />
            <button
              type="button"
              disabled={busy}
              onClick={handleAnalyze}
              className="w-full py-2 rounded-xl bg-violet-600 hover:bg-violet-700 text-white font-bold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5" />
              {busy ? '正在基于实时底座数据研判...' : '生成证据化 AI 研判'}
            </button>
          </div>

          {notice && (
            <div className="px-3 py-2 rounded-lg bg-indigo-50 border border-indigo-200 text-indigo-900">{notice}</div>
          )}

          {result && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-50 border border-slate-200/80 rounded-xl px-3.5 py-2.5">
                <span className="font-mono text-[11px] text-slate-600">引擎：{result.engine}</span>
                <span className="font-mono font-bold text-violet-700">置信度 {result.confidence}%</span>
              </div>

              <div className="rounded-xl border border-slate-200/80 p-3.5 space-y-1.5">
                <div className="font-bold text-slate-900">研判结论摘要</div>
                <p className="text-slate-700 leading-relaxed">{result.summary}</p>
              </div>

              {result.evidence_refs.length > 0 && (
                <div className="rounded-xl border border-slate-200/80 p-3.5 space-y-1.5">
                  <div className="font-bold text-slate-900">引用真实数据依据 ({result.evidence_refs.length})</div>
                  <div className="flex flex-wrap gap-1.5">
                    {result.evidence_refs.map((ref) => (
                      <span key={`${ref.type}-${ref.id}`} className="px-2 py-0.5 rounded bg-indigo-50 border border-indigo-200 font-mono text-[10px] text-indigo-700">
                        [{ref.type}] {ref.id.slice(0, 14)} · {ref.label.slice(0, 28)}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {result.report_markdown && (
                <div className="rounded-xl border border-slate-200/80 bg-slate-900 text-slate-100 p-3.5 font-mono text-[11px] whitespace-pre-wrap leading-relaxed max-h-64 overflow-y-auto">
                  {result.report_markdown}
                </div>
              )}

              {result.recommended_playbooks.length > 0 && (
                <div className="rounded-xl border border-slate-200/80 p-3.5 space-y-2">
                  <div className="font-bold text-slate-900">推荐响应剧本（人工确认触发）</div>
                  {result.recommended_playbooks.map((pb) => (
                    <div key={pb.action_name} className="flex items-center justify-between gap-2 bg-slate-50 rounded-lg px-3 py-2 border border-slate-200/70">
                      <div>
                        <div className="font-semibold text-slate-900">{pb.label}</div>
                        <div className="text-[10px] text-slate-500 font-mono">
                          action: {pb.action_name} · {pb.requires_approval ? '须审批' : '低风险直行'}
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleTriggerPlaybook(pb.action_name, pb.risk_level)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer shrink-0"
                      >
                        <Play className="w-3 h-3" /> {pb.requires_approval ? '提交审批' : '执行'}
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
