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
    <div
      className="min-h-screen w-full bg-[#0B1120] text-slate-200 flex items-center justify-center p-4 sm:p-6"
      style={{
        backgroundImage:
          'linear-gradient(rgba(148,163,184,0.045) 1px, transparent 1px), linear-gradient(90deg, rgba(148,163,184,0.045) 1px, transparent 1px)',
        backgroundSize: '32px 32px',
      }}
    >
      <div className="w-full max-w-4xl rounded-2xl border border-slate-800/90 bg-[#0F172A]/95 shadow-2xl overflow-hidden grid grid-cols-1 md:grid-cols-12">
        {/* Left: Calm, Understated Brand & Platform Overview */}
        <div className="hidden md:flex md:col-span-5 flex-col justify-between p-9 border-r border-slate-800/80 bg-[#0D1424]">
          <div className="space-y-8">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-slate-800/90 border border-slate-700/80 flex items-center justify-center text-slate-200">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <div className="text-lg font-bold tracking-tight text-slate-100 leading-none">
                  Aegis<span className="text-slate-400">Ops</span>
                </div>
                <div className="text-[11px] text-slate-500 mt-1 leading-none">神盾安全运营平台</div>
              </div>
            </div>

            <div className="space-y-3">
              <h1 className="text-xl font-semibold text-slate-100 leading-snug tracking-tight">
                统一安全运营与
                <br />
                应急处置工作台
              </h1>
              <p className="text-xs text-slate-400 leading-relaxed">
                面向企业安全运营团队，收敛情报感知、攻击面与代码审计治理、事件值守响应及数据安全合规能力。
              </p>
            </div>

            <div className="space-y-3.5 pt-2 border-t border-slate-800/80 text-xs text-slate-400">
              <div className="flex items-start gap-2.5">
                <span className="w-1.5 h-1.5 rounded-full bg-slate-500 mt-1.5 shrink-0" />
                <span>漏洞情报与代码审计统一治理</span>
              </div>
              <div className="flex items-start gap-2.5">
                <span className="w-1.5 h-1.5 rounded-full bg-slate-500 mt-1.5 shrink-0" />
                <span>安全事件值守与 SOAR 闭环处置</span>
              </div>
              <div className="flex items-start gap-2.5">
                <span className="w-1.5 h-1.5 rounded-full bg-slate-500 mt-1.5 shrink-0" />
                <span>数据资产分类分级与血缘审计</span>
              </div>
            </div>
          </div>

          <div className="pt-8 border-t border-slate-800/70 flex items-center gap-2 text-[11px] text-slate-500">
            <Lock className="w-3.5 h-3.5 shrink-0 text-slate-500" />
            <span>受控访问 · 全部登录行为均纳入平台安全审计</span>
          </div>
        </div>

        {/* Right: Authentication Form */}
        <div className="md:col-span-7 p-7 sm:p-10 bg-[#111827]/90 flex flex-col justify-center">
          <div className="md:hidden flex items-center gap-2.5 mb-6">
            <div className="w-8 h-8 rounded-lg bg-slate-800 border border-slate-700 flex items-center justify-center text-slate-200">
              <ShieldCheck className="w-4 h-4" />
            </div>
            <div>
              <div className="text-sm font-bold text-slate-100 leading-none">AegisOps</div>
              <div className="text-[10px] text-slate-500 mt-0.5">神盾安全运营平台</div>
            </div>
          </div>

          <div className="mb-6">
            <h2 className="text-lg font-semibold text-slate-100">
              {mode === 'login' ? '身份验证' : '创建平台账号'}
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              {mode === 'login' ? '请登录后访问平台全部功能与运营数据' : '注册后即可进入受控安全运营控制台'}
            </p>
          </div>

          {/* Mode Tabs */}
          <div className="flex items-center gap-6 border-b border-slate-800 mb-6 text-xs font-medium">
            <button
              type="button"
              onClick={() => setMode('login')}
              className={`pb-2.5 border-b-2 inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                mode === 'login'
                  ? 'border-slate-200 text-slate-100'
                  : 'border-transparent text-slate-500 hover:text-slate-300'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" /> 账号登录
            </button>
            <button
              type="button"
              onClick={() => setMode('register')}
              className={`pb-2.5 border-b-2 inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                mode === 'register'
                  ? 'border-slate-200 text-slate-100'
                  : 'border-transparent text-slate-500 hover:text-slate-300'
              }`}
            >
              <UserPlus className="w-3.5 h-3.5" /> 注册账号
            </button>
          </div>

          {error && (
            <div className="mb-4 px-3.5 py-2.5 rounded-lg bg-rose-950/60 border border-rose-800/70 text-rose-200 text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {mode === 'login' ? (
            <form onSubmit={handleLogin} className="space-y-4 text-xs">
              <label className="block space-y-1.5">
                <span className="text-slate-300 font-medium">账号 / 用户名</span>
                <input
                  required
                  autoComplete="username"
                  value={account}
                  onChange={(e) => setAccount(e.target.value)}
                  placeholder="请输入管理员或运营账号"
                  className="w-full px-3.5 py-2.5 rounded-lg bg-[#0B1120] border border-slate-700/80 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-slate-400 transition-colors"
                />
              </label>

              <label className="block space-y-1.5">
                <span className="text-slate-300 font-medium">密码</span>
                <input
                  required
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="请输入登录密码"
                  className="w-full px-3.5 py-2.5 rounded-lg bg-[#0B1120] border border-slate-700/80 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-slate-400 transition-colors"
                />
              </label>

              <div className="space-y-1.5">
                <span className="text-slate-300 font-medium block">图形验证码</span>
                <div className="flex items-center gap-2.5">
                  <input
                    required
                    value={captchaCode}
                    onChange={(e) => setCaptchaCode(e.target.value)}
                    placeholder="输入右侧字符"
                    className="flex-1 px-3.5 py-2.5 rounded-lg bg-[#0B1120] border border-slate-700/80 text-slate-100 placeholder-slate-500 font-mono tracking-widest focus:outline-none focus:border-slate-400"
                  />
                  <button
                    type="button"
                    onClick={refreshCaptcha}
                    title="点击刷新验证码"
                    className="h-[40px] w-28 rounded-lg bg-slate-100 border border-slate-700 overflow-hidden flex items-center justify-center shrink-0 cursor-pointer hover:opacity-90"
                  >
                    {captchaSvg ? (
                      <div
                        className="w-full h-full flex items-center justify-center"
                        dangerouslySetInnerHTML={{ __html: captchaSvg }}
                      />
                    ) : (
                      <RefreshCw className="w-4 h-4 text-slate-500 animate-spin" />
                    )}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full mt-2 py-2.5 rounded-lg bg-slate-100 hover:bg-white text-slate-900 font-semibold text-xs transition-colors cursor-pointer disabled:opacity-60"
              >
                {loading ? '正在验证...' : '登录平台'}
              </button>
            </form>
          ) : (
            <form onSubmit={handleRegister} className="space-y-4 text-xs">
              <label className="block space-y-1.5">
                <span className="text-slate-300 font-medium">用户名</span>
                <input
                  required
                  value={regUsername}
                  onChange={(e) => setRegUsername(e.target.value)}
                  placeholder="请输入 3-32 位字母/数字/下划线"
                  className="w-full px-3.5 py-2.5 rounded-lg bg-[#0B1120] border border-slate-700/80 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-slate-400"
                />
              </label>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="block space-y-1.5">
                  <span className="text-slate-300 font-medium">设置密码</span>
                  <input
                    required
                    type="password"
                    value={regPassword}
                    onChange={(e) => setRegPassword(e.target.value)}
                    placeholder="至少 6 位"
                    className="w-full px-3.5 py-2.5 rounded-lg bg-[#0B1120] border border-slate-700/80 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-slate-400"
                  />
                </label>
                <label className="block space-y-1.5">
                  <span className="text-slate-300 font-medium">确认密码</span>
                  <input
                    required
                    type="password"
                    value={regConfirmPassword}
                    onChange={(e) => setRegConfirmPassword(e.target.value)}
                    placeholder="再次输入密码"
                    className="w-full px-3.5 py-2.5 rounded-lg bg-[#0B1120] border border-slate-700/80 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-slate-400"
                  />
                </label>
              </div>

              <div className="space-y-1.5">
                <span className="text-slate-300 font-medium block">图形验证码</span>
                <div className="flex items-center gap-2.5">
                  <input
                    required
                    value={captchaCode}
                    onChange={(e) => setCaptchaCode(e.target.value)}
                    placeholder="输入右侧字符"
                    className="flex-1 px-3.5 py-2.5 rounded-lg bg-[#0B1120] border border-slate-700/80 text-slate-100 placeholder-slate-500 font-mono tracking-widest focus:outline-none focus:border-slate-400"
                  />
                  <button
                    type="button"
                    onClick={refreshCaptcha}
                    title="点击刷新验证码"
                    className="h-[40px] w-28 rounded-lg bg-slate-100 border border-slate-700 overflow-hidden flex items-center justify-center shrink-0 cursor-pointer hover:opacity-90"
                  >
                    {captchaSvg ? (
                      <div
                        className="w-full h-full flex items-center justify-center"
                        dangerouslySetInnerHTML={{ __html: captchaSvg }}
                      />
                    ) : (
                      <RefreshCw className="w-4 h-4 text-slate-500 animate-spin" />
                    )}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full mt-2 py-2.5 rounded-lg bg-slate-100 hover:bg-white text-slate-900 font-semibold text-xs transition-colors cursor-pointer disabled:opacity-60"
              >
                {loading ? '正在注册...' : '注册并进入平台'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
};
