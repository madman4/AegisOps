import React, { useEffect, useState } from 'react';
import { confirmDialog } from './UiFeedback';
import {
  Activity,
  AlertTriangle,
  KeyRound,
  LogIn,
  Plus,
  RefreshCw,
  Search,
  Settings2,
  ShieldCheck,
  Trash2,
  UserCheck,
  Users,
  X,
} from 'lucide-react';
import {
  createAuthUser,
  deleteAuthUser,
  fetchAuthUsers,
  fetchLoginAuditLogs,
  fetchPlatformAuditLogs,
  updateUserPermissions,
  type ModuleCatalogItem,
  type PlatformAuditLogItem,
} from '../api';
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
  onUserUpdated,
  onOpenLogin,
}) => {
  const [logs, setLogs] = useState<LoginAuditLog[]>([]);
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [moduleCatalog, setModuleCatalog] = useState<ModuleCatalogItem[]>([]);
  const [rolePresets, setRolePresets] = useState<Record<string, { label: string; modules: string[] }>>({});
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
  const [auditTab, setAuditTab] = useState<'permissions' | 'login' | 'platform'>('permissions');
  const [platformLogs, setPlatformLogs] = useState<PlatformAuditLogItem[]>([]);
  const [platformModule, setPlatformModule] = useState('all');

  // Permission & User Modal States
  const [permBusy, setPermBusy] = useState(false);
  const [permMsg, setPermMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [editingUser, setEditingUser] = useState<AuthUser | null>(null);
  const [editRole, setEditRole] = useState('analyst');
  const [editStatus, setEditStatus] = useState<'ACTIVE' | 'DISABLED'>('ACTIVE');
  const [editModules, setEditModules] = useState<string[]>([]);
  const [editNewPassword, setEditNewPassword] = useState('');

  const [createOpen, setCreateOpen] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState('secops');
  const [newModules, setNewModules] = useState<string[]>(['overview', 'intel', 'soar', 'assets', 'detect', 'events', 'defense']);

  const loadAudit = () => {
    setLoading(true);
    Promise.all([
      fetchLoginAuditLogs({ status: statusFilter, method: methodFilter, q: searchQ.trim() }),
      fetchPlatformAuditLogs({ module: platformModule, limit: 120 }).catch(() => ({ items: [] })),
      fetchAuthUsers().catch(() => ({ users: [], modules: [], role_presets: {} })),
    ])
      .then(([res, pRes, uRes]) => {
        setLogs(res.logs);
        setStats(res.stats);
        setUsers(uRes.users?.length ? uRes.users : res.users);
        if (uRes.modules?.length) setModuleCatalog(uRes.modules);
        if (uRes.role_presets) setRolePresets(uRes.role_presets);
        setPlatformLogs(pRes.items || []);
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadAudit();
  }, [statusFilter, methodFilter, platformModule]);

  const moduleLabelMap = Object.fromEntries(moduleCatalog.map((m) => [m.key, m.label]));

  const openEditPermissions = (u: AuthUser) => {
    setPermMsg(null);
    setEditingUser(u);
    setEditRole(u.role || 'analyst');
    setEditStatus(u.status === 'DISABLED' ? 'DISABLED' : 'ACTIVE');
    const mods = u.role === 'admin' || u.allowed_modules?.includes('*')
      ? moduleCatalog.map((m) => m.key)
      : u.allowed_modules || ['overview'];
    setEditModules(mods);
    setEditNewPassword('');
  };

  const toggleModuleInList = (list: string[], key: string, setter: (v: string[]) => void) => {
    if (list.includes(key)) {
      setter(list.filter((k) => k !== key));
    } else {
      setter([...list, key]);
    }
  };

  const handleApplyRolePreset = (role: string, target: 'edit' | 'create') => {
    const preset = rolePresets[role];
    const mods = !preset || preset.modules.includes('*')
      ? moduleCatalog.map((m) => m.key)
      : [...preset.modules];
    if (target === 'edit') {
      setEditRole(role);
      setEditModules(mods);
    } else {
      setNewRole(role);
      setNewModules(mods);
    }
  };

  const handleSavePermissions = async () => {
    if (!editingUser) return;
    setPermBusy(true);
    setPermMsg(null);
    try {
      const payloadModules =
        editRole === 'admin' || (moduleCatalog.length > 0 && editModules.length === moduleCatalog.length)
          ? ['*']
          : editModules.length > 0
          ? editModules
          : ['overview'];
      const res = await updateUserPermissions(editingUser.id, {
        role: editRole,
        status: editStatus,
        allowed_modules: payloadModules,
        new_password: editNewPassword.trim() || undefined,
      });
      if (currentUser && res.user.id === currentUser.id) {
        onUserUpdated(res.user);
      }
      setEditingUser(null);
      setPermMsg({ ok: true, text: `已更新账号「${res.user.username}」的模块访问权限` });
      loadAudit();
    } catch (e: any) {
      setPermMsg({ ok: false, text: e?.message || '权限更新失败' });
    } finally {
      setPermBusy(false);
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setPermBusy(true);
    setPermMsg(null);
    try {
      const payloadModules =
        newRole === 'admin' || (moduleCatalog.length > 0 && newModules.length === moduleCatalog.length)
          ? ['*']
          : newModules.length > 0
          ? newModules
          : ['overview'];
      const res = await createAuthUser({
        username: newUsername.trim(),
        password: newPassword,
        role: newRole,
        status: 'ACTIVE',
        allowed_modules: payloadModules,
      });
      setCreateOpen(false);
      setNewUsername('');
      setNewPassword('');
      setPermMsg({ ok: true, text: `已创建账号「${res.user.username}」并授予对应模块权限` });
      loadAudit();
    } catch (err: any) {
      setPermMsg({ ok: false, text: err?.message || '创建账号失败' });
    } finally {
      setPermBusy(false);
    }
  };

  const handleDeleteUser = async (u: AuthUser) => {
    if (!(await confirmDialog(`确认删除账号「${u.username}」？删除后该账号会话将立即失效。`, { danger: true }))) return;
    setPermBusy(true);
    setPermMsg(null);
    try {
      await deleteAuthUser(u.id);
      setPermMsg({ ok: true, text: `已删除账号「${u.username}」` });
      loadAudit();
    } catch (err: any) {
      setPermMsg({ ok: false, text: err?.message || '删除失败' });
    } finally {
      setPermBusy(false);
    }
  };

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

      {/* Audit & RBAC View Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs text-xs">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setAuditTab('permissions')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
              auditTab === 'permissions' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5" /> 权限管理 ({users.length})
          </button>
          <button
            type="button"
            onClick={() => setAuditTab('login')}
            className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
              auditTab === 'login' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
            }`}
          >
            登录审计 ({logs.length})
          </button>
          <button
            type="button"
            onClick={() => setAuditTab('platform')}
            className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
              auditTab === 'platform' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
            }`}
          >
            操作审计 ({platformLogs.length})
          </button>
        </div>
        {auditTab === 'permissions' && (
          <button
            type="button"
            onClick={() => {
              setPermMsg(null);
              setCreateOpen(true);
            }}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> 新增账号
          </button>
        )}
        {auditTab === 'platform' && (
          <select
            value={platformModule}
            onChange={(e) => setPlatformModule(e.target.value)}
            className="px-2.5 py-1 border border-slate-200 rounded-lg bg-slate-50"
          >
            <option value="all">全部模块</option>
            <option value="rbac_permissions">权限管理</option>
            <option value="unified_assets">统一资产</option>
            <option value="unified_risks">统一风险</option>
            <option value="unified_alerts">统一告警</option>
            <option value="soar_workflow">自动化工作流</option>
            <option value="soar_approval">风险审批</option>
          </select>
        )}
      </div>

      {permMsg && (
        <div
          className={`px-4 py-2.5 rounded-xl border text-xs font-medium ${
            permMsg.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-rose-50 border-rose-200 text-rose-700'
          }`}
        >
          {permMsg.text}
        </div>
      )}

      {auditTab === 'permissions' ? (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-slate-900">账号与模块权限</h3>
              <p className="text-[11px] text-slate-400">按角色或逐模块授权访问范围，修改后立即对侧边栏与路由生效</p>
            </div>
            <button
              type="button"
              onClick={loadAudit}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 刷新
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-200/80">
                <tr>
                  <th className="py-2.5 px-4">账号</th>
                  <th className="py-2.5 px-4">角色</th>
                  <th className="py-2.5 px-4">状态</th>
                  <th className="py-2.5 px-4">已授权模块</th>
                  <th className="py-2.5 px-4">最近登录</th>
                  <th className="py-2.5 px-4 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {users.map((u) => {
                  const isAll = u.role === 'admin' || u.allowed_modules?.includes('*');
                  const mods = u.allowed_modules || [];
                  const roleLabel = rolePresets[u.role]?.label || u.role;
                  return (
                    <tr key={u.id} className="hover:bg-slate-50/70">
                      <td className="py-3 px-4 font-bold text-slate-900">
                        {u.username}
                        {currentUser?.id === u.id && (
                          <span className="ml-1.5 px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-600 text-[10px] font-semibold">当前</span>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-semibold text-[11px]">
                          {roleLabel}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            u.status === 'DISABLED' ? 'bg-rose-50 text-rose-700' : 'bg-emerald-50 text-emerald-700'
                          }`}
                        >
                          {u.status === 'DISABLED' ? '已禁用' : '启用'}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        {isAll ? (
                          <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-semibold text-[11px]">
                            全部模块
                          </span>
                        ) : (
                          <div className="flex flex-wrap gap-1 max-w-md">
                            {mods.map((k) => (
                              <span
                                key={k}
                                className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-medium"
                              >
                                {moduleLabelMap[k] || k}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                        {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : '尚未登录'}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                        <button
                          type="button"
                          onClick={() => openEditPermissions(u)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer"
                        >
                          <Settings2 className="w-3.5 h-3.5" /> 授权
                        </button>
                        {currentUser?.id !== u.id && (
                          <button
                            type="button"
                            disabled={permBusy}
                            onClick={() => handleDeleteUser(u)}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 font-semibold cursor-pointer disabled:opacity-50"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Edit Permissions Modal */}
          {editingUser && (
            <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4">
              <div className="w-full max-w-lg rounded-2xl bg-white border border-slate-200 shadow-xl overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
                  <div className="font-bold text-sm text-slate-900">配置账号权限 · {editingUser.username}</div>
                  <button type="button" onClick={() => setEditingUser(null)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                    <X className="w-4 h-4" />
                  </button>
                </div>
                <div className="p-5 space-y-4 text-xs">
                  <div className="grid grid-cols-2 gap-3">
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">角色模板</span>
                      <select
                        value={editRole}
                        onChange={(e) => handleApplyRolePreset(e.target.value, 'edit')}
                        className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white"
                      >
                        {Object.entries(rolePresets).map(([k, v]) => (
                          <option key={k} value={k}>{v.label} ({k})</option>
                        ))}
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">账号状态</span>
                      <select
                        value={editStatus}
                        onChange={(e) => setEditStatus(e.target.value as 'ACTIVE' | 'DISABLED')}
                        className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white"
                      >
                        <option value="ACTIVE">启用</option>
                        <option value="DISABLED">禁用（立即注销会话）</option>
                      </select>
                    </label>
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-700">可访问模块</span>
                      {editRole !== 'admin' && (
                        <div className="flex items-center gap-2 text-[11px]">
                          <button
                            type="button"
                            onClick={() => setEditModules(moduleCatalog.map((m) => m.key))}
                            className="text-indigo-600 hover:underline cursor-pointer"
                          >
                            全选
                          </button>
                          <button
                            type="button"
                            onClick={() => setEditModules(['overview'])}
                            className="text-slate-500 hover:underline cursor-pointer"
                          >
                            仅总览
                          </button>
                        </div>
                      )}
                    </div>
                    {editRole === 'admin' ? (
                      <div className="p-3 rounded-lg bg-indigo-50 text-indigo-700">
                        超级管理员默认拥有全平台所有模块的完整访问权限。
                      </div>
                    ) : (
                      <div className="grid grid-cols-2 gap-2">
                        {moduleCatalog.map((m) => {
                          const checked = editModules.includes(m.key);
                          return (
                            <label
                              key={m.key}
                              className={`flex items-start gap-2 p-2.5 rounded-lg border cursor-pointer transition-colors ${
                                checked ? 'border-indigo-300 bg-indigo-50/50' : 'border-slate-200 hover:bg-slate-50'
                              }`}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleModuleInList(editModules, m.key, setEditModules)}
                                className="mt-0.5 accent-indigo-600"
                              />
                              <div className="min-w-0">
                                <div className="font-semibold text-slate-900">{m.label}</div>
                                <div className="text-[10px] text-slate-500 truncate">{m.desc}</div>
                              </div>
                            </label>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  <label className="block space-y-1">
                    <span className="font-semibold text-slate-700">重置密码（可选，留空不修改）</span>
                    <input
                      type="password"
                      value={editNewPassword}
                      onChange={(e) => setEditNewPassword(e.target.value)}
                      placeholder="输入至少 6 位新密码"
                      className="w-full px-3 py-2 rounded-lg border border-slate-200"
                    />
                  </label>
                </div>
                <div className="px-5 py-3 border-t border-slate-100 flex justify-end gap-2 bg-slate-50/60">
                  <button type="button" onClick={() => setEditingUser(null)} className="px-3.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-700 cursor-pointer">
                    取消
                  </button>
                  <button
                    type="button"
                    disabled={permBusy}
                    onClick={handleSavePermissions}
                    className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                  >
                    {permBusy ? '保存中...' : '保存权限'}
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Create User Modal */}
          {createOpen && (
            <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4">
              <form onSubmit={handleCreateUser} className="w-full max-w-lg rounded-2xl bg-white border border-slate-200 shadow-xl overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
                  <div className="font-bold text-sm text-slate-900">新增平台账号与模块授权</div>
                  <button type="button" onClick={() => setCreateOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                    <X className="w-4 h-4" />
                  </button>
                </div>
                <div className="p-5 space-y-4 text-xs">
                  <div className="grid grid-cols-2 gap-3">
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">用户名</span>
                      <input
                        required
                        value={newUsername}
                        onChange={(e) => setNewUsername(e.target.value)}
                        placeholder="如 sec_ops_01"
                        className="w-full px-3 py-2 rounded-lg border border-slate-200"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">初始密码</span>
                      <input
                        required
                        type="password"
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                        placeholder="至少 6 位"
                        className="w-full px-3 py-2 rounded-lg border border-slate-200"
                      />
                    </label>
                  </div>

                  <label className="block space-y-1">
                    <span className="font-semibold text-slate-700">角色模板</span>
                    <select
                      value={newRole}
                      onChange={(e) => handleApplyRolePreset(e.target.value, 'create')}
                      className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white"
                    >
                      {Object.entries(rolePresets).map(([k, v]) => (
                        <option key={k} value={k}>{v.label} ({k})</option>
                      ))}
                    </select>
                  </label>

                  {newRole !== 'admin' && (
                    <div className="space-y-2">
                      <span className="font-semibold text-slate-700">授权模块</span>
                      <div className="grid grid-cols-2 gap-2">
                        {moduleCatalog.map((m) => {
                          const checked = newModules.includes(m.key);
                          return (
                            <label
                              key={m.key}
                              className={`flex items-start gap-2 p-2.5 rounded-lg border cursor-pointer ${
                                checked ? 'border-indigo-300 bg-indigo-50/50' : 'border-slate-200 hover:bg-slate-50'
                              }`}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleModuleInList(newModules, m.key, setNewModules)}
                                className="mt-0.5 accent-indigo-600"
                              />
                              <div className="min-w-0">
                                <div className="font-semibold text-slate-900">{m.label}</div>
                                <div className="text-[10px] text-slate-500 truncate">{m.desc}</div>
                              </div>
                            </label>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
                <div className="px-5 py-3 border-t border-slate-100 flex justify-end gap-2 bg-slate-50/60">
                  <button type="button" onClick={() => setCreateOpen(false)} className="px-3.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-700 cursor-pointer">
                    取消
                  </button>
                  <button
                    type="submit"
                    disabled={permBusy}
                    className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                  >
                    {permBusy ? '创建中...' : '创建并授权'}
                  </button>
                </div>
              </form>
            </div>
          )}
        </div>
      ) : auditTab === 'platform' ? (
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
            <h3 className="text-sm font-bold text-slate-900">登录审计日志</h3>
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
