import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  KeyRound,
  LogIn,
  RefreshCw,
  Search,
  UserCheck,
  Users,
} from 'lucide-react';
import { fetchLoginAuditLogs, fetchPlatformAuditLogs, type PlatformAuditLogItem } from '../api';
import type { AuthUser, LoginAuditLog } from '../types';

interface SecurityAuditViewProps {
  currentUser: AuthUser | null;
  onUserUpdated: (user: AuthUser) => void;
  onOpenLogin: () => void;
}

const METHOD_LABELS: Record<string, string> = {
  password: '账号密码登录',
  register: '注册新账号',
  logout: '退出登录',
};

export const SecurityAuditView: React.FC<SecurityAuditViewProps> = ({
  currentUser,
  onOpenLogin,
}) => {
  const [logs, setLogs] = useState<LoginAuditLog[]>([]);
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [stats, setStats] = useState({
    today_events: 0,
    total_failed: 0,
    active_sessions: 0,
    total_users: 0,
    mfa_users: 0,
  });
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState('');
  const [methodFilter, setMethodFilter] = useState('');
  const [searchQ, setSearchQ] = useState('');
  const [auditTab, setAuditTab] = useState<'login' | 'platform'>('login');
  const [platformLogs, setPlatformLogs] = useState<PlatformAuditLogItem[]>([]);
  const [platformModule, setPlatformModule] = useState('all');

  const loadAudit = () => {
    setLoading(true);
    Promise.all([
      fetchLoginAuditLogs({ status: statusFilter, method: methodFilter, q: searchQ.trim() }),
      fetchPlatformAuditLogs({ module: platformModule, limit: 120 }).catch(() => ({ items: [] })),
    ])
      .then(([res, pRes]) => {
        setLogs(res.logs);
        setStats(res.stats);
        setUsers(res.users);
        setPlatformLogs(pRes.items || []);
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadAudit();
  }, [statusFilter, methodFilter, platformModule]);

  return (
    <div className="space-y-4">
      {/* Top 4 Security Audit KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5">
        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>今日认证与访问事件</span>
            <Activity className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-2 text-2xl font-extrabold text-slate-900 font-mono">{stats.today_events}</div>
          <div className="text-[11px] text-slate-400 mt-1">全链路实时留痕审计</div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>异常/失败登录告警</span>
            <AlertTriangle className="w-4 h-4 text-rose-600" />
          </div>
          <div className="mt-2 text-2xl font-extrabold text-rose-600 font-mono">{stats.total_failed}</div>
          <div className="text-[11px] text-slate-400 mt-1">含密码错误、图形验证码失效等</div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>当前活跃登录会话</span>
            <KeyRound className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="mt-2 text-2xl font-extrabold text-slate-900 font-mono">{stats.active_sessions}</div>
          <div className="text-[11px] text-slate-400 mt-1">SHA-256令牌摘要安全存储</div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>平台已注册账号</span>
            <Users className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-2 text-2xl font-extrabold text-slate-900 font-mono">{stats.total_users}</div>
          <div className="text-[11px] text-slate-400 mt-1">scrypt加盐哈希存储凭证</div>
        </div>
      </div>

      {/* Current Account Status Card */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-5 shadow-2xs flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <div className="w-11 h-11 rounded-xl bg-indigo-50 text-indigo-600 flex items-center justify-center">
            <UserCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-bold text-slate-900">
                {currentUser ? `当前登录账号：${currentUser.username}` : '尚未登录账号'}
              </h3>
              {currentUser && (
                <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-bold uppercase">
                  {currentUser.role}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              {currentUser
                ? `账号状态：正常活跃 · 最近登录：${currentUser.last_login_at ? new Date(currentUser.last_login_at).toLocaleString() : '刚刚'} · 所有登录与注册行为均自动记录至下方安全审计表`
                : '请点击右侧按钮登录已有账号或注册新账号，系统将自动记录完整登录与访问审计轨迹。'}
            </p>
          </div>
        </div>

        {!currentUser && (
          <button
            onClick={onOpenLogin}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer"
          >
            <LogIn className="w-4 h-4" /> 登录/注册账号
          </button>
        )}
      </div>

      {/* Registered Users Summary */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
        <h3 className="text-xs font-bold text-slate-800 flex items-center gap-1.5 mb-3">
          <Users className="w-4 h-4 text-indigo-600" /> 平台注册账号清单 ({users.length})
        </h3>
        <div className="flex flex-wrap gap-2.5 text-xs">
          {users.map((u) => (
            <div
              key={u.id}
              className="px-3 py-2 rounded-lg border border-slate-200 bg-slate-50/70 flex items-center gap-2.5"
            >
              <span className="font-bold text-slate-800">{u.username}</span>
              <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold uppercase">
                {u.role}
              </span>
              <span className="font-mono text-[10px] text-slate-400">
                {u.last_login_at ? `最近登录 ${new Date(u.last_login_at).toLocaleDateString()}` : '尚未登录'}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Audit View Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs text-xs">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setAuditTab('login')}
            className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
              auditTab === 'login' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
            }`}
          >
            登录与账号审计 ({logs.length})
          </button>
          <button
            type="button"
            onClick={() => setAuditTab('platform')}
            className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
              auditTab === 'platform' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
            }`}
          >
            统一平台操作与自动化审计 ({platformLogs.length})
          </button>
        </div>
        {auditTab === 'platform' && (
          <select
            value={platformModule}
            onChange={(e) => setPlatformModule(e.target.value)}
            className="px-2.5 py-1 border border-slate-200 rounded-lg bg-slate-50"
          >
            <option value="all">全部模块</option>
            <option value="unified_assets">统一资产</option>
            <option value="unified_risks">统一风险</option>
            <option value="unified_alerts">统一告警</option>
            <option value="soar_workflow">自动化工作流</option>
            <option value="soar_approval">高风险审批</option>
          </select>
        )}
      </div>

      {auditTab === 'platform' ? (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-900">
            统一平台操作、审批与自动化执行审计 ({platformLogs.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-200/80">
                <tr>
                  <th className="py-2.5 px-4">时间</th>
                  <th className="py-2.5 px-4">操作人</th>
                  <th className="py-2.5 px-4">模块</th>
                  <th className="py-2.5 px-4">动作</th>
                  <th className="py-2.5 px-4">对象 ID</th>
                  <th className="py-2.5 px-4">结果</th>
                  <th className="py-2.5 px-4">详情</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {platformLogs.map((pl) => (
                  <tr key={pl.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                      {new Date(pl.created_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-4 font-semibold text-slate-900">{pl.actor}</td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-indigo-700">{pl.module}</td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-800">{pl.action}</td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-500">{pl.target_id || '-'}</td>
                    <td className="py-2.5 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          pl.result === 'success'
                            ? 'bg-emerald-50 text-emerald-700'
                            : pl.result === 'denied'
                            ? 'bg-amber-50 text-amber-700'
                            : 'bg-rose-50 text-rose-700'
                        }`}
                      >
                        {pl.result}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-slate-600">{pl.detail}</td>
                  </tr>
                ))}
                {platformLogs.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-slate-400">暂无平台操作与自动化审计记录</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
      /* Login Access Audit Log Table */
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-slate-900">登录与访问安全审计日志 (login_audit_logs)</h3>
            <p className="text-[11px] text-slate-400">完整记录账号注册、密码登录、验证码失败告警及登出行为</p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                loadAudit();
              }}
              className="relative"
            >
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={searchQ}
                onChange={(e) => setSearchQ(e.target.value)}
                placeholder="搜索账号/IP/详情..."
                className="pl-8 pr-3 py-1.5 border border-slate-200 rounded-lg text-xs focus:outline-none focus:border-indigo-500"
              />
            </form>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white text-xs"
            >
              <option value="">全部状态</option>
              <option value="SUCCESS">SUCCESS (成功)</option>
              <option value="FAILED">FAILED (失败告警)</option>
            </select>
            <select
              value={methodFilter}
              onChange={(e) => setMethodFilter(e.target.value)}
              className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white text-xs"
            >
              <option value="">全部认证方式</option>
              {Object.entries(METHOD_LABELS).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
            <button
              onClick={loadAudit}
              className="p-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-600 cursor-pointer"
              title="刷新日志"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
              <tr>
                <th className="py-2.5 px-5">时间</th>
                <th className="py-2.5 px-3">用户名</th>
                <th className="py-2.5 px-3">认证方式</th>
                <th className="py-2.5 px-3">结果状态</th>
                <th className="py-2.5 px-3">来源IP</th>
                <th className="py-2.5 px-5">审计详情</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-slate-400">
                    暂无登录审计记录，点击右上角「登录/注册」即可自动生成完整安全审计轨迹。
                  </td>
                </tr>
              ) : (
                logs.map((l) => (
                  <tr key={l.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-5 font-mono text-slate-500 whitespace-nowrap">
                      {new Date(l.created_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 font-semibold text-slate-800 whitespace-nowrap">
                      {l.username || '—'}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-medium">
                        {METHOD_LABELS[l.auth_method] || l.auth_method}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                          l.status === 'SUCCESS'
                            ? 'bg-emerald-50 text-emerald-700'
                            : 'bg-rose-50 text-rose-700'
                        }`}
                      >
                        {l.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-600 whitespace-nowrap">{l.ip_address}</td>
                    <td className="py-2.5 px-5 text-slate-600 max-w-md truncate" title={l.detail}>
                      {l.detail}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
      )}
    </div>
  );
};
