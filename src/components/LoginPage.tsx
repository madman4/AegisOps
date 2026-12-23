import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  UserPlus,
} from 'lucide-react';
import {
  fetchCaptcha,
  loginWithPassword,
  registerAccount,
  setStoredToken,
} from '../api';
import type { AuthUser } from '../types';

interface LoginPageProps {
  onAuthenticated: (user: AuthUser) => void;
}

type Mode = 'login' | 'register';

export const LoginPage: React.FC<LoginPageProps> = ({ onAuthenticated }) => {
  const [mode, setMode] = useState<Mode>('login');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [captchaId, setCaptchaId] = useState('');
  const [captchaSvg, setCaptchaSvg] = useState('');
  const [captchaCode, setCaptchaCode] = useState('');

  const [account, setAccount] = useState('');
  const [password, setPassword] = useState('');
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
    setError(null);
    refreshCaptcha();
  }, [mode]);

  const handleLogin = async (e: React.FormEvent) => {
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
      setStoredToken(res.token);
      onAuthenticated(res.user);
    } catch (err: any) {
      setError(err?.message || '登录失败，请核对账号、密码与验证码');
      refreshCaptcha();
    } finally {
      setLoading(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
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
      setStoredToken(res.token);
      onAuthenticated(res.user);
    } catch (err: any) {
      setError(err?.message || '注册失败，请稍后重试');
      refreshCaptcha();
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-full bg-[#F8FAFC] text-slate-800 flex flex-col items-center justify-center p-4">
      <div className="w-full max-w-[400px] rounded-2xl border border-slate-200/90 bg-white shadow-sm p-7 sm:p-8">
        {/* Compact Brand Header */}
        <div className="flex flex-col items-center text-center mb-6">
          <div className="w-10 h-10 rounded-xl bg-indigo-600 flex items-center justify-center text-white shadow-xs mb-3">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div className="text-lg font-bold tracking-tight text-slate-900 leading-none">
            Aegis<span className="text-indigo-600">Ops</span>
          </div>
          <div className="text-xs text-slate-500 mt-1.5">基于风险驱动的安全运营平台</div>
        </div>

        {/* Mode Tabs */}
        <div className="grid grid-cols-2 rounded-lg bg-slate-100 p-1 mb-5 text-xs font-medium">
          <button
            type="button"
            onClick={() => setMode('login')}
            className={`py-1.5 rounded-md inline-flex items-center justify-center gap-1.5 transition-all cursor-pointer ${
              mode === 'login'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-500 hover:text-slate-700'
            }`}
          >
            <KeyRound className="w-3.5 h-3.5" /> 登录
          </button>
          <button
            type="button"
            onClick={() => setMode('register')}
            className={`py-1.5 rounded-md inline-flex items-center justify-center gap-1.5 transition-all cursor-pointer ${
              mode === 'register'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-500 hover:text-slate-700'
            }`}
          >
            <UserPlus className="w-3.5 h-3.5" /> 注册
          </button>
        </div>

        {error && (
          <div className="mb-4 px-3 py-2.5 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-rose-500 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {mode === 'login' ? (
          <form onSubmit={handleLogin} className="space-y-4 text-xs">
            <label className="block space-y-1.5">
              <span className="text-slate-600 font-medium">账号</span>
              <input
                required
                autoComplete="username"
                value={account}
                onChange={(e) => setAccount(e.target.value)}
                placeholder="请输入用户名"
                className="w-full px-3.5 py-2.5 rounded-lg bg-white border border-slate-200 text-slate-900 placeholder-slate-400 focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15 transition-all"
              />
            </label>

            <label className="block space-y-1.5">
              <span className="text-slate-600 font-medium">密码</span>
              <input
                required
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="请输入密码"
                className="w-full px-3.5 py-2.5 rounded-lg bg-white border border-slate-200 text-slate-900 placeholder-slate-400 focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15 transition-all"
              />
            </label>

            <div className="space-y-1.5">
              <span className="text-slate-600 font-medium block">验证码</span>
              <div className="flex items-center gap-2.5">
                <input
                  required
                  value={captchaCode}
                  onChange={(e) => setCaptchaCode(e.target.value)}
                  placeholder="输入右侧字符"
                  className="flex-1 px-3.5 py-2.5 rounded-lg bg-white border border-slate-200 text-slate-900 placeholder-slate-400 font-mono tracking-widest focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15 transition-all"
                />
                <button
                  type="button"
                  onClick={refreshCaptcha}
                  title="点击刷新验证码"
                  className="h-[40px] w-28 rounded-lg bg-slate-50 border border-slate-200 overflow-hidden flex items-center justify-center shrink-0 cursor-pointer hover:border-slate-300 transition-colors"
                >
                  {captchaSvg ? (
                    <div
                      className="w-full h-full flex items-center justify-center"
                      dangerouslySetInnerHTML={{ __html: captchaSvg }}
                    />
                  ) : (
                    <RefreshCw className="w-4 h-4 text-slate-400 animate-spin" />
                  )}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full mt-2 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-medium text-xs transition-colors cursor-pointer disabled:opacity-60"
            >
              {loading ? '正在验证...' : '登录'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleRegister} className="space-y-4 text-xs">
            <label className="block space-y-1.5">
              <span className="text-slate-600 font-medium">用户名</span>
              <input
                required
                value={regUsername}
                onChange={(e) => setRegUsername(e.target.value)}
                placeholder="3-32 位字母、数字或下划线"
                className="w-full px-3.5 py-2.5 rounded-lg bg-white border border-slate-200 text-slate-900 placeholder-slate-400 focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15 transition-all"
              />
            </label>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="block space-y-1.5">
                <span className="text-slate-600 font-medium">密码</span>
                <input
                  required
                  type="password"
                  value={regPassword}
                  onChange={(e) => setRegPassword(e.target.value)}
                  placeholder="至少 6 位"
                  className="w-full px-3.5 py-2.5 rounded-lg bg-white border border-slate-200 text-slate-900 placeholder-slate-400 focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15 transition-all"
                />
              </label>
              <label className="block space-y-1.5">
                <span className="text-slate-600 font-medium">确认密码</span>
                <input
                  required
                  type="password"
                  value={regConfirmPassword}
                  onChange={(e) => setRegConfirmPassword(e.target.value)}
                  placeholder="再次输入"
                  className="w-full px-3.5 py-2.5 rounded-lg bg-white border border-slate-200 text-slate-900 placeholder-slate-400 focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15 transition-all"
                />
              </label>
            </div>

            <div className="space-y-1.5">
              <span className="text-slate-600 font-medium block">验证码</span>
              <div className="flex items-center gap-2.5">
                <input
                  required
                  value={captchaCode}
                  onChange={(e) => setCaptchaCode(e.target.value)}
                  placeholder="输入右侧字符"
                  className="flex-1 px-3.5 py-2.5 rounded-lg bg-white border border-slate-200 text-slate-900 placeholder-slate-400 font-mono tracking-widest focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15 transition-all"
                />
                <button
                  type="button"
                  onClick={refreshCaptcha}
                  title="点击刷新验证码"
                  className="h-[40px] w-28 rounded-lg bg-slate-50 border border-slate-200 overflow-hidden flex items-center justify-center shrink-0 cursor-pointer hover:border-slate-300 transition-colors"
                >
                  {captchaSvg ? (
                    <div
                      className="w-full h-full flex items-center justify-center"
                      dangerouslySetInnerHTML={{ __html: captchaSvg }}
                    />
                  ) : (
                    <RefreshCw className="w-4 h-4 text-slate-400 animate-spin" />
                  )}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full mt-2 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-medium text-xs transition-colors cursor-pointer disabled:opacity-60"
            >
              {loading ? '正在注册...' : '注册并进入'}
            </button>
          </form>
        )}
      </div>

      <div className="mt-5 flex items-center gap-1.5 text-[11px] text-slate-400">
        <Lock className="w-3 h-3" />
        <span>受控访问 · 登录行为已纳入安全审计</span>
      </div>
    </div>
  );
};
