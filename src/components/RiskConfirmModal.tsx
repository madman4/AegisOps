import React, { useEffect, useState } from 'react';
import { AlertTriangle, X } from 'lucide-react';

interface RiskConfirmModalProps {
  open: boolean;
  title: string;
  description: string;
  impactItems?: string[];
  confirmLabel?: string;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: () => Promise<void> | void;
}

export const RiskConfirmModal: React.FC<RiskConfirmModalProps> = ({
  open,
  title,
  description,
  impactItems = [
    '请确认已完成语法校验、冲突检测或样本预览，避免测试不完整导致业务中断',
    '变更操作将实时写入平台统一审计日志并记录操作人、目标对象与执行结果',
  ],
  confirmLabel = '确认已知风险并执行',
  busy = false,
  onCancel,
  onConfirm,
}) => {
  const [checked, setChecked] = useState(false);

  useEffect(() => {
    if (open) setChecked(false);
  }, [open]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/50 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="bg-white rounded-2xl border border-amber-200 shadow-2xl w-full max-w-md overflow-hidden text-xs">
        <div className="px-5 py-3.5 bg-amber-50 border-b border-amber-200/80 flex items-center justify-between">
          <div className="flex items-center gap-2 text-amber-900 font-bold text-sm">
            <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
            <span>{title}</span>
          </div>
          <button type="button" onClick={onCancel} className="text-amber-700 hover:text-amber-950 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-3">
          <p className="text-slate-700 leading-relaxed">{description}</p>
          <div className="rounded-xl bg-rose-50/60 border border-rose-200/70 p-3 space-y-1.5 text-[11px] text-rose-900">
            <div className="font-bold">业务影响与前置核验提醒：</div>
            <ul className="list-disc pl-4 space-y-1">
              {impactItems.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>

          <label className="flex items-start gap-2 pt-1 cursor-pointer select-none text-slate-700 font-semibold">
            <input
              type="checkbox"
              checked={checked}
              onChange={(e) => setChecked(e.target.checked)}
              className="mt-0.5 accent-rose-600 cursor-pointer"
            />
            <span>我已核实前置测试与影响范围，确认执行该下发 / 启动任务</span>
          </label>
        </div>

        <div className="px-5 py-3 border-t border-slate-100 bg-slate-50 flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="px-3.5 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-700 font-semibold cursor-pointer"
          >
            取消
          </button>
          <button
            type="button"
            disabled={!checked || busy}
            onClick={onConfirm}
            className="px-4 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-bold cursor-pointer disabled:opacity-40"
          >
            {busy ? '执行中...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
};
