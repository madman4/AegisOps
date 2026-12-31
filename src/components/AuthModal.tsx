import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  KeyRound,
  ShieldCheck,
  UserPlus,
  X,
} from 'lucide-react';
import {
  fetchCaptcha,
  loginWithPassword,
  registerAccount,
  setStoredToken,
} from '../api';
import type { AuthUser } from '../types';

interface AuthModalProps {
  open: boolean;
  onClose: () => void;
  onAuthenticated: (user: AuthUser) => void;
}

type AuthMode = 'login' | 'register';

export const AuthModal: React.FC<AuthModalProps> = ({ open, onClose, onAuthenticated }) => {
  const [mode, setMode] = useState<AuthMode>('login');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Graphic Captcha
  const [captchaId, setCaptchaId] = useState('');
  const [captchaSvg, setCaptchaSvg] = useState('');
  const [captchaCode, setCaptchaCode] = useState('');

  // Login fields
  const [account, setAccount] = useState('');
  const [password, setPassword] = useState('');

  // Register fields
  const [regUsername, setRegUsername] = useState('');
  const [regPassword, setRegPassword] = useState('');
  const [regConfirmPassword, setRegConfirmPassword] = useState('');

  const refreshCaptcha = () => {
    fetchCaptcha()
      .then((res) => {
        setCaptchaId(res.captchaId);
        setCaptchaSvg(res.svg);
        setCaptchaCode('');
      })
      .catch(() => {});
  };

  useEffect(() => {
    if (!open) return;
    setError(null);
    refreshCaptcha();
  }, [open, mode]);

  if (!open) return null;

  const completeAuth = (token: string, user: AuthUser) => {
    setStoredToken(token);
    onAuthenticated(user);
    onClose();
  };

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await loginWithPassword({
        account: account.trim(),
        password,
        captchaId,
        captchaCode: captchaCode.trim(),
      });
      completeAuth(res.token, res.user);
    } catch (e: any) {
      setError(e?.message || '登录失败');
      refreshCaptcha();
    } finally {
      setLoading(false);
    }
  };

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (regPassword !== regConfirmPassword) {
      setError('两次输入的密码不一致，请重新确认');
      return;
    }
    setLoading(true);
    try {
      const res = await registerAccount({
        username: regUsername.trim(),
        password: regPassword,
        captchaId,
        captchaCode: captchaCode.trim(),
      });
      completeAuth(res.token, res.user);
    } catch (e: any) {
      setError(e?.message || '注册失败');
      refreshCaptcha();
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="AegisOps 账号认证"
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-md overflow-hidden"
      >
        {/* Header */}
        <div className="px-6 py-4 bg-white border-b border-slate-200 text-slate-900 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-indigo-50 border border-indigo-100 flex items-center justify-center">
              <ShieldCheck className="w-4 h-4 text-indigo-600" />
            </div>
            <div>
              <h2 className="text-sm font-bold">AegisOps 账号认证</h2>
              <p className="text-[11px] text-slate-500">账号注册与安全登录 · 图形验证码 · 登录审计</p>
            </div>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-700 cursor-pointer">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Mode Tabs */}
        <div className="grid grid-cols-2 border-b border-slate-100 bg-slate-50/70 text-xs font-semibold">
          {[
            { id: 'login', label: '账号登录', icon: <KeyRound className="w-3.5 h-3.5" /> },
            { id: 'register', label: '注册新账号', icon: <UserPlus className="w-3.5 h-3.5" /> },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setMode(t.id as AuthMode)}
              className={`py-3 flex items-center justify-center gap-1.5 border-b-2 transition-colors cursor-pointer ${
                mode === t.id
                  ? 'border-indigo-600 text-indigo-700 bg-white'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              {t.icon}
              <span>{t.label}</span>
            </button>
          ))}
        </div>

        <div className="p-6 space-y-4 text-xs">
          {error && (
            <div className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 flex items-center gap-2 font-medium">
              <AlertCircle className="w-4 h-4 text-rose-600 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {mode === 'login' ? (
            <form onSubmit={handleLoginSubmit} className="space-y-3.5">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">用户名</label>
                <input
                  required
                  value={account}
                  onChange={(e) => setAccount(e.target.value)}
                  placeholder="请输入用户名（初始管理员：admin）"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">登录密码</label>
                <input
                  required
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="请输入登录密码"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">图形验证码</label>
                <div className="flex items-center gap-2">
                  <input
                    required
                    maxLength={4}
                    value={captchaCode}
                    onChange={(e) => setCaptchaCode(e.target.value)}
                    placeholder="输入右侧4位字符"
                    className="flex-1 px-3 py-2 border border-slate-200 rounded-lg font-mono uppercase focus:outline-none focus:border-indigo-500"
                  />
                  <button
                    type="button"
                    onClick={refreshCaptcha}
                    title="点击刷新验证码"
                    className="border border-slate-200 rounded-lg overflow-hidden shrink-0 hover:border-indigo-400 cursor-pointer"
                    dangerouslySetInnerHTML={{ __html: captchaSvg }}
                  />
                </div>
              </div>
              <button
                disabled={loading}
                type="submit"
                className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
              >
                {loading ? '正在验证登录...' : '立即登录'}
              </button>
              <div className="text-[11px] text-slate-400 text-center">
                初始管理员：<span className="font-mono text-slate-600">admin / Admin@2026</span>，或点击上方注册新账号
              </div>
            </form>
          ) : (
            <form onSubmit={handleRegisterSubmit} className="space-y-3.5">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">用户名 *</label>
                <input
                  required
                  minLength={3}
                  maxLength={24}
                  value={regUsername}
                  onChange={(e) => setRegUsername(e.target.value)}
                  placeholder="3~24位字母、数字、下划线或连字符，如sec_ops01"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">设置密码（至少8位）*</label>
                <input
                  required
                  type="password"
                  minLength={8}
                  value={regPassword}
                  onChange={(e) => setRegPassword(e.target.value)}
                  placeholder="建议包含大小写字母、数字与符号"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">确认密码 *</label>
                <input
                  required
                  type="password"
                  minLength={8}
                  value={regConfirmPassword}
                  onChange={(e) => setRegConfirmPassword(e.target.value)}
                  placeholder="再次输入密码"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">图形验证码 *</label>
                <div className="flex items-center gap-2">
                  <input
                    required
                    maxLength={4}
                    value={captchaCode}
                    onChange={(e) => setCaptchaCode(e.target.value)}
                    placeholder="输入右侧4位字符"
                    className="flex-1 px-3 py-2 border border-slate-200 rounded-lg font-mono uppercase focus:outline-none focus:border-indigo-500"
                  />
                  <button
                    type="button"
                    onClick={refreshCaptcha}
                    title="点击刷新验证码"
                    className="border border-slate-200 rounded-lg overflow-hidden shrink-0 hover:border-indigo-400 cursor-pointer"
                    dangerouslySetInnerHTML={{ __html: captchaSvg }}
                  />
                </div>
              </div>
              <button
                disabled={loading}
                type="submit"
                className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
              >
                {loading ? '正在创建账号...' : '注册账号并登录'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
};
