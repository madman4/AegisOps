import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';

export type ToastType = 'success' | 'error' | 'info' | 'warning';

interface ToastItem {
  id: number;
  type: ToastType;
  message: string;
}

interface ConfirmState {
  title: string;
  message: string;
  confirmText: string;
  cancelText: string;
  danger?: boolean;
  resolve: (ok: boolean) => void;
}

interface PromptState {
  title: string;
  message: string;
  defaultValue: string;
  placeholder: string;
  confirmText: string;
  cancelText: string;
  resolve: (value: string | null) => void;
}

type Listener = {
  onToast: (t: ToastItem) => void;
  onConfirm: (c: ConfirmState) => void;
  onPrompt: (p: PromptState) => void;
};

let seq = 1;
const listeners = new Set<Listener>();

function emitToast(type: ToastType, message: string) {
  const item: ToastItem = { id: seq++, type, message: String(message || '') };
  listeners.forEach((l) => l.onToast(item));
}

export const toast = {
  success: (msg: string) => emitToast('success', msg),
  error: (msg: string) => emitToast('error', msg),
  info: (msg: string) => emitToast('info', msg),
  warning: (msg: string) => emitToast('warning', msg),
};

export function confirmDialog(
  message: string,
  options?: { title?: string; confirmText?: string; cancelText?: string; danger?: boolean }
): Promise<boolean> {
  if (listeners.size === 0) {
    return Promise.resolve(typeof window !== 'undefined' ? window.confirm(message) : false);
  }
  return new Promise<boolean>((resolve) => {
    const state: ConfirmState = {
      title: options?.title || '请确认操作',
      message,
      confirmText: options?.confirmText || '确认',
      cancelText: options?.cancelText || '取消',
      danger: options?.danger ?? /删除|移除|销毁|清空|注销|断开/.test(message),
      resolve,
    };
    listeners.forEach((l) => l.onConfirm(state));
  });
}

export function promptDialog(
  message: string,
  defaultValue = '',
  options?: { title?: string; placeholder?: string; confirmText?: string; cancelText?: string }
): Promise<string | null> {
  if (listeners.size === 0) {
    return Promise.resolve(typeof window !== 'undefined' ? window.prompt(message, defaultValue) : null);
  }
  return new Promise<string | null>((resolve) => {
    const state: PromptState = {
      title: options?.title || '请输入信息',
      message,
      defaultValue,
      placeholder: options?.placeholder || '',
      confirmText: options?.confirmText || '确定',
      cancelText: options?.cancelText || '取消',
      resolve,
    };
    listeners.forEach((l) => l.onPrompt(state));
  });
}

export const UiFeedbackHost: React.FC = () => {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [confirmState, setConfirmState] = useState<ConfirmState | null>(null);
  const [promptState, setPromptState] = useState<PromptState | null>(null);
  const [promptValue, setPromptValue] = useState('');
  const promptInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const listener: Listener = {
      onToast: (t) => {
        setToasts((prev) => [...prev.slice(-4), t]);
        setTimeout(() => {
          setToasts((prev) => prev.filter((x) => x.id !== t.id));
        }, 3800);
      },
      onConfirm: (c) => setConfirmState(c),
      onPrompt: (p) => {
        setPromptValue(p.defaultValue || '');
        setPromptState(p);
      },
    };
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }, []);

  useEffect(() => {
    if (promptState) {
      setTimeout(() => promptInputRef.current?.focus(), 20);
    }
  }, [promptState]);

  useEffect(() => {
    if (!confirmState && !promptState) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        if (confirmState) {
          confirmState.resolve(false);
          setConfirmState(null);
        } else if (promptState) {
          promptState.resolve(null);
          setPromptState(null);
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [confirmState, promptState]);

  const iconFor = (type: ToastType) => {
    if (type === 'success') return <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />;
    if (type === 'error') return <XCircle className="w-4 h-4 text-rose-500 shrink-0" />;
    if (type === 'warning') return <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0" />;
    return <Info className="w-4 h-4 text-sky-500 shrink-0" />;
  };

  return (
    <>
      {/* Toast Stack */}
      <div
        aria-live="polite"
        className="fixed top-4 right-4 z-[9999] flex flex-col gap-2 pointer-events-none max-w-sm w-full"
      >
        {toasts.map((t) => (
          <div
            key={t.id}
            className="pointer-events-auto flex items-start gap-2.5 px-3.5 py-2.5 rounded-xl bg-white/95 backdrop-blur-md border border-slate-200/90 shadow-lg shadow-slate-900/10 text-xs text-slate-800 animate-in fade-in slide-in-from-top-2 duration-150"
          >
            <span className="mt-0.5">{iconFor(t.type)}</span>
            <span className="flex-1 leading-relaxed break-words">{t.message}</span>
            <button
              type="button"
              onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}
              className="text-slate-400 hover:text-slate-600 p-0.5 rounded"
              aria-label="关闭通知"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        ))}
      </div>

      {/* Confirm Modal */}
      {confirmState && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-[9998] bg-slate-900/45 backdrop-blur-[2px] flex items-center justify-center p-4"
          onClick={() => {
            confirmState.resolve(false);
            setConfirmState(null);
          }}
        >
          <div
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl max-w-md w-full p-5 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start gap-3">
              <div className={`w-9 h-9 rounded-xl flex items-center justify-center shrink-0 ${confirmState.danger ? 'bg-rose-50 text-rose-600' : 'bg-blue-50 text-blue-600'}`}>
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div className="space-y-1">
                <h3 className="text-sm font-semibold text-slate-900">{confirmState.title}</h3>
                <p className="text-xs text-slate-600 leading-relaxed whitespace-pre-wrap">{confirmState.message}</p>
              </div>
            </div>
            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => {
                  confirmState.resolve(false);
                  setConfirmState(null);
                }}
                className="px-3.5 py-1.5 rounded-lg text-xs font-medium text-slate-600 hover:bg-slate-100 border border-slate-200 transition-colors"
              >
                {confirmState.cancelText}
              </button>
              <button
                type="button"
                autoFocus
                onClick={() => {
                  confirmState.resolve(true);
                  setConfirmState(null);
                }}
                className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold text-white transition-colors ${
                  confirmState.danger
                    ? 'bg-rose-600 hover:bg-rose-700'
                    : 'bg-blue-600 hover:bg-blue-700'
                }`}
              >
                {confirmState.confirmText}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Prompt Modal */}
      {promptState && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-[9998] bg-slate-900/45 backdrop-blur-[2px] flex items-center justify-center p-4"
          onClick={() => {
            promptState.resolve(null);
            setPromptState(null);
          }}
        >
          <form
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl max-w-md w-full p-5 space-y-4"
            onClick={(e) => e.stopPropagation()}
            onSubmit={(e) => {
              e.preventDefault();
              promptState.resolve(promptValue);
              setPromptState(null);
            }}
          >
            <div className="space-y-1.5">
              <h3 className="text-sm font-semibold text-slate-900">{promptState.title}</h3>
              <p className="text-xs text-slate-600 leading-relaxed whitespace-pre-wrap">{promptState.message}</p>
            </div>
            <input
              ref={promptInputRef}
              type="text"
              value={promptValue}
              onChange={(e) => setPromptValue(e.target.value)}
              placeholder={promptState.placeholder}
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500 text-slate-800"
            />
            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => {
                  promptState.resolve(null);
                  setPromptState(null);
                }}
                className="px-3.5 py-1.5 rounded-lg text-xs font-medium text-slate-600 hover:bg-slate-100 border border-slate-200 transition-colors"
              >
                {promptState.cancelText}
              </button>
              <button
                type="submit"
                className="px-3.5 py-1.5 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 transition-colors"
              >
                {promptState.confirmText}
              </button>
            </div>
          </form>
        </div>
      )}
    </>
  );
};
