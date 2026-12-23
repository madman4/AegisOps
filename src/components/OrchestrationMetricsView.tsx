import React, { useEffect, useState } from 'react';
import { BarChart3, Bot, RefreshCw, Sparkles } from 'lucide-react';
import {
  fetchUnifiedOrchMetrics,
  runAiCopilotApi,
  type UnifiedOrchMetricsResponse,
} from '../api';

export const OrchestrationMetricsView: React.FC = () => {
  const [data, setData] = useState<UnifiedOrchMetricsResponse | null>(null);
  const [aiQuestion, setAiQuestion] = useState('基于当前全域安全运营事项与编排执行数据，输出运营短板分析、预案推荐及复盘改进建议。');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiReport, setAiReport] = useState<string | null>(null);

  const load = async () => {
    try {
      setData(await fetchUnifiedOrchMetrics());
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleRunAiReview = async () => {
    setAiLoading(true);
    try {
      const res = await runAiCopilotApi({
        task_type: 'exec_report',
        question: aiQuestion,
      });
      setAiReport(res.report_markdown || res.summary || '已完成 AI 辅助复盘分析。');
    } catch (e) {
      setAiReport(`AI 分析调用失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs flex flex-wrap items-center justify-between gap-2">
        <div className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
          <BarChart3 className="w-4 h-4 text-blue-700" />
          跨安全域统一运营度量体系
          <span className="text-[11px] font-normal text-slate-400">（统计窗口：{data?.window || '近 30 天'} · 全量基于真实数据库聚合）</span>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" /> 刷新指标
        </button>
      </div>

      {/* 5 Metric Domains */}
      <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
        {Object.entries(data?.domains || {}).map(([key, block]) => (
          <div key={key} className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <div className="flex items-center justify-between border-b border-slate-100 pb-2">
              <div className="font-bold text-slate-900 text-sm">{block.title}</div>
              <span className="text-[10px] font-mono text-slate-400">{block.source}</span>
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              {block.metrics.map((m) => (
                <div key={m.label} className="p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                  <div className="text-[11px] text-slate-500">{m.label}</div>
                  <div className="text-lg font-bold text-slate-900 font-mono mt-1">
                    {m.value}
                    {m.unit && <span className="text-[11px] font-normal text-slate-400 ml-1">{m.unit}</span>}
                  </div>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      {/* AI Assisted Operational Review & Playbook Recommendation */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
        <div className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
          <Bot className="w-4 h-4 text-blue-700" />
          AI 辅助运营研判、预案推荐与复盘报告
          <span className="text-[11px] font-normal text-slate-400">（仅提供辅助分析与草稿，不绕过高风险审批机制）</span>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={aiQuestion}
            onChange={(e) => setAiQuestion(e.target.value)}
            className="flex-1 min-w-[260px] px-3 py-1.5 rounded-lg border border-slate-200"
          />
          <button
            type="button"
            disabled={aiLoading}
            onClick={handleRunAiReview}
            className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            {aiLoading ? 'AI 分析中...' : '生成 AI 运营复盘与建议'}
          </button>
        </div>
        {aiReport && (
          <pre className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 text-[11px] text-slate-800 whitespace-pre-wrap leading-relaxed font-sans max-h-[320px] overflow-y-auto">
            {aiReport}
          </pre>
        )}
      </div>
    </div>
  );
};
