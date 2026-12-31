import React, { useEffect, useState } from 'react';
import { confirmDialog } from './UiFeedback';
import {
  Building2,
  CalendarClock,
  Edit3,
  Plus,
  Route,
  Shield,
  Trash2,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import {
  bindDispatchStaffApi,
  deleteDispatchStaffApi,
  fetchDispatchDirectory,
  fetchAuthUsers,
  resolveAutoDispatchApi,
  saveDispatchOrgApi,
  saveDispatchRoleApi,
  saveDispatchStaffApi,
  toggleDispatchScheduleApi,
  type DispatchDirectoryResponse,
} from '../api';

export const DispatchScheduleView: React.FC<{ isAdmin: boolean }> = ({ isAdmin }) => {
  const [accounts, setAccounts] = useState<string[]>([]);
  useEffect(() => {
    if (!isAdmin) return;
    void fetchAuthUsers().then(({ users }) => setAccounts(users.filter(user =>
      user.status === 'ACTIVE' && (user.role === 'admin' || user.allowed_modules?.some(key => key === '*' || key === 'soar'))
    ).map(user => user.username))).catch(() => setToast('登录账号加载失败'));
  }, [isAdmin]);
  const [dir, setDir] = useState<DispatchDirectoryResponse | null>(null);
  const [tab, setTab] = useState<'people' | 'orgs' | 'router'>('people');
  const [toast, setToast] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Staff Add/Edit Modal
  const [staffModalOpen, setStaffModalOpen] = useState(false);
  const [staffForm, setStaffForm] = useState({
    id: '',
    username: '',
    display_name: '',
    org_unit_code: 'ORG_SOC',
    role_codes: ['L2_RESPONDER'] as string[],
    skills: '漏洞应急, SOAR处置',
    contact: '',
    is_oncall: true,
    shift_label: '主值班 (7×24)',
    backup_staff_name: '张伟',
    escalation_minutes: 30,
  });

  // Org Add/Edit Modal
  const [orgModalOpen, setOrgModalOpen] = useState(false);
  const [orgForm, setOrgForm] = useState({
    id: '',
    code: '',
    name: '',
    lead_name: '',
    business_systems: '',
    description: '',
  });

  // Role Add/Edit Modal
  const [roleModalOpen, setRoleModalOpen] = useState(false);
  const [roleForm, setRoleForm] = useState({
    id: '',
    code: '',
    name: '',
    tier: 'L2',
    org_unit_code: 'ORG_SOC',
    description: '',
  });

  // Bind Staff to Org or Role Modal
  const [bindModal, setBindModal] = useState<{
    mode: 'org' | 'role';
    target_code: string;
    target_name: string;
    staff_ids: string[];
  } | null>(null);

  // Auto-dispatch routing test state
  const [simBusiness, setSimBusiness] = useState('上海市卫生健康数据融合平台');
  const [simDomain, setSimDomain] = useState('data_security');
  const [simSeverity, setSimSeverity] = useState('critical');
  const [simResult, setSimResult] = useState<Awaited<ReturnType<typeof resolveAutoDispatchApi>> | null>(null);

  const load = async () => {
    try {
      setDir(await fetchDispatchDirectory());
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const openNewStaff = () => {
    setStaffForm({
      id: '',
      username: '',
      display_name: '',
      org_unit_code: dir?.org_units?.[0]?.code || 'ORG_SOC',
      role_codes: [dir?.roles?.[0]?.code || 'L2_RESPONDER'],
      skills: '漏洞应急, SOAR处置',
      contact: '',
      is_oncall: true,
      shift_label: '主值班 (7×24)',
      backup_staff_name: dir?.staff?.[0]?.display_name || '张伟',
      escalation_minutes: 30,
    });
    setStaffModalOpen(true);
  };

  const openEditStaff = (st: DispatchDirectoryResponse['staff'][number]) => {
    const sch = dir?.schedules.find((s) => s.staff_name === st.display_name);
    setStaffForm({
      id: st.id,
      username: st.username,
      display_name: st.display_name,
      org_unit_code: st.org_unit_code || 'ORG_SOC',
      role_codes: st.role_codes_json?.length ? [...st.role_codes_json] : ['L2_RESPONDER'],
      skills: (st.skills_json || []).join(', '),
      contact: st.contact || '',
      is_oncall: Boolean(sch),
      shift_label: sch?.shift_label || '主值班 (7×24)',
      backup_staff_name: sch?.backup_staff_name || '张伟',
      escalation_minutes: sch?.escalation_minutes || 30,
    });
    setStaffModalOpen(true);
  };

  const handleSaveStaff = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!staffForm.display_name.trim()) return;
    setBusy(true);
    try {
      await saveDispatchStaffApi({
        id: staffForm.id || undefined,
        username: staffForm.username,
        display_name: staffForm.display_name,
        org_unit_code: staffForm.org_unit_code,
        role_codes: staffForm.role_codes.length ? staffForm.role_codes : ['L2_RESPONDER'],
        skills: staffForm.skills,
        contact: staffForm.contact,
        is_oncall: staffForm.is_oncall,
        shift_label: staffForm.shift_label,
        backup_staff_name: staffForm.backup_staff_name,
        escalation_minutes: staffForm.escalation_minutes,
      });
      setStaffModalOpen(false);
      setToast(`已保存人员「${staffForm.display_name}」的组织、角色与值班绑定`);
      await load();
    } catch (err) {
      setToast(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteStaff = async (id: string, name: string) => {
    if (!(await confirmDialog(`确认移除人员「${name}」及其值班安排吗？`, { danger: true }))) return;
    try {
      await deleteDispatchStaffApi(id);
      setToast(`已移除人员「${name}」`);
      await load();
    } catch (err) {
      setToast(`移除失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleToggleSchedule = async (id: string, nextActive: boolean) => {
    try {
      await toggleDispatchScheduleApi(id, nextActive);
      await load();
    } catch {
      // ignore
    }
  };

  const handleSaveOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!orgForm.name.trim()) return;
    setBusy(true);
    try {
      await saveDispatchOrgApi({
        id: orgForm.id || undefined,
        code: orgForm.code || undefined,
        name: orgForm.name,
        lead_name: orgForm.lead_name,
        business_systems: orgForm.business_systems,
        description: orgForm.description,
      });
      setOrgModalOpen(false);
      setToast(`已保存组织「${orgForm.name}」与业务系统映射`);
      await load();
    } catch (err) {
      setToast(`保存组织失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveRole = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!roleForm.name.trim()) return;
    setBusy(true);
    try {
      await saveDispatchRoleApi({
        id: roleForm.id || undefined,
        code: roleForm.code || undefined,
        name: roleForm.name,
        tier: roleForm.tier,
        org_unit_code: roleForm.org_unit_code,
        description: roleForm.description,
      });
      setRoleModalOpen(false);
      setToast(`已保存责任角色「${roleForm.name}」`);
      await load();
    } catch (err) {
      setToast(`保存角色失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmBind = async () => {
    if (!bindModal) return;
    setBusy(true);
    try {
      await bindDispatchStaffApi({
        mode: bindModal.mode,
        target_code: bindModal.target_code,
        staff_ids: bindModal.staff_ids,
      });
      setToast(`已更新「${bindModal.target_name}」绑定成员（共 ${bindModal.staff_ids.length} 人）`);
      setBindModal(null);
      await load();
    } catch (err) {
      setToast(`绑定失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSimulate = async () => {
    try {
      setSimResult(
        await resolveAutoDispatchApi({
          business_system: simBusiness,
          domain: simDomain,
          severity: simSeverity,
        })
      );
    } catch {
      // ignore
    }
  };

  const orgNameMap = new Map((dir?.org_units || []).map((o) => [o.code, o.name]));
  const roleNameMap = new Map((dir?.roles || []).map((r) => [r.code, `${r.tier}·${r.name}`]));

  return (
    <div className="space-y-4 text-xs">
      {/* Unified Header Bar */}
      <div className="bg-white rounded-lg border border-slate-200 px-3.5 py-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-bold text-slate-900 text-sm pr-1.5 border-r border-slate-200">人员调度</span>
          {[
            { key: 'people', label: `人员与值班 (${dir?.staff.length || 0})`, icon: <Users className="w-3.5 h-3.5" /> },
            { key: 'orgs', label: `组织·业务·角色绑定 (${dir?.org_units.length || 0})`, icon: <Building2 className="w-3.5 h-3.5" /> },
            { key: 'router', label: '自动派单测试', icon: <Route className="w-3.5 h-3.5" /> },
          ].map((t) => (
            <button
              key={t.key}
              type="button"
              onClick={() => setTab(t.key as typeof tab)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                tab === t.key ? 'bg-blue-700 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {t.icon}
              {t.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          {tab === 'orgs' ? (
            <>
              <button
                type="button"
                onClick={() => {
                  setRoleForm({ id: '', code: '', name: '', tier: 'L2', org_unit_code: dir?.org_units?.[0]?.code || 'ORG_SOC', description: '' });
                  setRoleModalOpen(true);
                }}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-blue-200 bg-blue-50 hover:bg-blue-100 text-blue-700 font-semibold cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> 新增角色
              </button>
              <button
                type="button"
                onClick={() => {
                  setOrgForm({ id: '', code: '', name: '', lead_name: dir?.staff?.[0]?.display_name || '', business_systems: '', description: '' });
                  setOrgModalOpen(true);
                }}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> 新增组织映射
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={openNewStaff}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> 新增人员 / 值班
            </button>
          )}
        </div>
      </div>

      {toast && (
        <div className="px-4 py-2 rounded-lg bg-blue-50 border border-blue-200 text-blue-900 flex items-center justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="cursor-pointer">×</button>
        </div>
      )}

      {/* TAB 1: Unified People + On-Call Schedule Management */}
      {tab === 'people' && (
        <div className="space-y-4">
          <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <div className="font-bold text-slate-900 flex items-center gap-1.5 text-sm">
              <CalendarClock className="w-4 h-4 text-blue-700" />
              当前值班表 ({dir?.schedules.length || 0})
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5">
              {(dir?.schedules || []).map((s) => (
                <div key={s.id} className="p-3 rounded-lg border border-slate-200 flex items-start justify-between gap-2">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="font-bold text-slate-900 text-sm">{s.staff_name}</span>
                      <span className="px-1.5 py-0.5 rounded bg-blue-50 text-blue-700 font-mono text-[10px] font-semibold">
                        {roleNameMap.get(s.role_code) || s.role_code}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-600">{orgNameMap.get(s.org_unit_code) || s.org_unit_code} · {s.shift_label}</div>
                    <div className="text-[10px] text-slate-400">
                      超时 {s.escalation_minutes}m 升级 → {s.backup_staff_name}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleToggleSchedule(s.id, !s.active)}
                    className={`px-2 py-0.5 rounded-full text-[10px] font-semibold cursor-pointer shrink-0 ${
                      s.active
                        ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                        : 'bg-slate-100 text-slate-500 border border-slate-200'
                    }`}
                  >
                    {s.active ? '值守中' : '已暂停'}
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <span className="font-bold text-slate-900 text-sm">人员花名册</span>
              <span className="text-[11px] text-slate-400">共 {dir?.staff.length || 0} 人</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-100">
                    <th className="py-2.5 px-4">姓名</th>
                    <th className="py-2.5 px-3">归属组织</th>
                    <th className="py-2.5 px-3">绑定角色</th>
                    <th className="py-2.5 px-3">技能标签</th>
                    <th className="py-2.5 px-3">联系方式</th>
                    <th className="py-2.5 px-4 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {(dir?.staff || []).map((st) => (
                    <tr key={st.id} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-4 font-bold text-slate-900">
                        <div>{st.display_name}</div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-1">
                          {st.account_linked || accounts.includes(st.username) ? (
                            <span
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 text-[10px] font-mono font-semibold"
                              title={`可用此账号登录系统直接接收个人待办（初始密码：${st.default_password_hint || 'Aegis@2026'}）`}
                            >
                              账号: {st.username} · 已打通
                            </span>
                          ) : (
                            <span className="text-[10px] font-normal text-amber-600">未关联账号</span>
                          )}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-700 font-medium">{orgNameMap.get(st.org_unit_code) || st.org_unit_code}</td>
                      <td className="py-2.5 px-3">
                        <div className="flex flex-wrap gap-1">
                          {(st.role_codes_json || []).map((rc) => (
                            <span key={rc} className="px-1.5 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-100 text-[10px] font-medium">
                              {roleNameMap.get(rc) || rc}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="flex flex-wrap gap-1">
                          {(st.skills_json || []).map((sk) => (
                            <span key={sk} className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px]">
                              {sk}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-500 font-mono text-[11px]">{st.contact || '—'}</td>
                      <td className="py-2.5 px-4 text-right space-x-1 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => openEditStaff(st)}
                          className="inline-flex items-center gap-0.5 px-2 py-1 rounded text-blue-700 hover:bg-blue-50 cursor-pointer text-[11px] font-medium"
                        >
                          <Edit3 className="w-3 h-3" /> 编辑绑定
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteStaff(st.id, st.display_name)}
                          className="inline-flex items-center gap-0.5 px-2 py-1 rounded text-rose-600 hover:bg-rose-50 cursor-pointer text-[11px]"
                        >
                          <Trash2 className="w-3 h-3" /> 移除
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Bidirectionally Linked Org + Business Systems + Roles + Staff */}
      {tab === 'orgs' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Left: Org Units & Business Systems with Bound Staff */}
          <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <div className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
              <Building2 className="w-4 h-4 text-blue-700" /> 组织与业务系统归属（已关联组织成员）
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {(dir?.org_units || []).map((o) => {
                const orgMembers = (dir?.staff || []).filter((s) => s.org_unit_code === o.code);
                return (
                  <div key={o.id} className="p-3.5 rounded-lg border border-slate-200 space-y-2 flex flex-col justify-between">
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-bold text-slate-900 text-sm">{o.name}</span>
                        <span className="font-mono text-[10px] text-slate-400">{o.code}</span>
                      </div>
                      <div className="text-[11px] text-slate-600">
                        负责人：<strong className="text-slate-800">{o.lead_name || '未指定'}</strong> · {o.description}
                      </div>
                      <div className="space-y-1 pt-1">
                        <div className="text-[10px] text-slate-400 font-semibold">负责业务系统：</div>
                        <div className="flex flex-wrap gap-1">
                          {(o.business_systems_json || []).length === 0 ? (
                            <span className="text-[10px] text-slate-400">未绑定业务系统</span>
                          ) : (
                            (o.business_systems_json || []).map((bs) => (
                              <span key={bs} className="px-2 py-0.5 rounded bg-blue-50 text-blue-700 text-[10px] font-medium">
                                {bs}
                              </span>
                            ))
                          )}
                        </div>
                      </div>
                      <div className="space-y-1 pt-1">
                        <div className="text-[10px] text-slate-400 font-semibold">绑定成员 ({orgMembers.length} 人)：</div>
                        <div className="flex flex-wrap gap-1">
                          {orgMembers.length === 0 ? (
                            <span className="text-[10px] text-amber-600">暂未绑定人员，请点击下方绑定</span>
                          ) : (
                            orgMembers.map((m) => (
                              <span key={m.id} className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-800 border border-emerald-200 text-[10px] font-semibold">
                                {m.display_name}
                              </span>
                            ))
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 pt-2 border-t border-slate-100">
                      <button
                        type="button"
                        onClick={() =>
                          setBindModal({
                            mode: 'org',
                            target_code: o.code,
                            target_name: o.name,
                            staff_ids: orgMembers.map((m) => m.id),
                          })
                        }
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-blue-50 hover:bg-blue-100 text-blue-700 text-[11px] font-semibold cursor-pointer"
                      >
                        <UserPlus className="w-3 h-3" /> 绑定人员
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setOrgForm({
                            id: o.id,
                            code: o.code,
                            name: o.name,
                            lead_name: o.lead_name || '',
                            business_systems: (o.business_systems_json || []).join(', '),
                            description: o.description || '',
                          });
                          setOrgModalOpen(true);
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 hover:bg-slate-50 text-slate-700 text-[11px] font-medium cursor-pointer"
                      >
                        <Edit3 className="w-3 h-3" /> 编辑业务映射
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right: Roles with Bound Staff & On-Call Indicator */}
          <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <div className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
              <Shield className="w-4 h-4 text-blue-700" /> 责任角色与人员绑定
            </div>
            <div className="space-y-2.5">
              {(dir?.roles || []).map((r) => {
                const roleMembers = (dir?.staff || []).filter((s) => (s.role_codes_json || []).includes(r.code));
                const activeOnCall = (dir?.schedules || []).find((sc) => sc.active && sc.role_code === r.code);
                return (
                  <div key={r.id} className="p-3 rounded-lg border border-slate-200 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <span className="font-bold text-slate-900">{r.name}</span>
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 font-mono text-[10px] font-bold">{r.tier}</span>
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          setBindModal({
                            mode: 'role',
                            target_code: r.code,
                            target_name: r.name,
                            staff_ids: roleMembers.map((m) => m.id),
                          })
                        }
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-blue-50 hover:bg-blue-100 text-blue-700 text-[10px] font-semibold cursor-pointer"
                      >
                        <UserPlus className="w-3 h-3" /> 绑定成员 ({roleMembers.length})
                      </button>
                    </div>
                    <div className="text-[11px] text-slate-500">
                      归属组织：{orgNameMap.get(r.org_unit_code) || r.org_unit_code} · {r.description}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {roleMembers.length === 0 ? (
                        <span className="text-[10px] text-amber-600">暂未绑定角色成员</span>
                      ) : (
                        roleMembers.map((m) => (
                          <span key={m.id} className="px-2 py-0.5 rounded bg-blue-50 text-blue-800 border border-blue-100 text-[10px] font-semibold">
                            {m.display_name}
                            {activeOnCall?.staff_name === m.display_name ? ' (值班)' : ''}
                          </span>
                        ))
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Auto-Dispatch Routing Test */}
      {tab === 'router' && (
        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
          <div className="font-bold text-slate-900 flex items-center gap-1.5 text-sm">
            <Route className="w-4 h-4 text-blue-700" />
            自动派单路由验证（业务系统 + 安全域 → 组织 → 责任角色 → 当前值班人）
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
            <input
              value={simBusiness}
              onChange={(e) => setSimBusiness(e.target.value)}
              placeholder="输入业务系统名称..."
              className="sm:col-span-5 px-3 py-1.5 rounded-lg border border-slate-200"
            />
            <select
              value={simDomain}
              onChange={(e) => setSimDomain(e.target.value)}
              className="sm:col-span-3 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white"
            >
              <option value="risk_governance">风险治理域</option>
              <option value="security_incident">安全事件域</option>
              <option value="rule_protection">规则防护域</option>
              <option value="data_security">数据安全域</option>
            </select>
            <select
              value={simSeverity}
              onChange={(e) => setSimSeverity(e.target.value)}
              className="sm:col-span-2 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white"
            >
              <option value="critical">严重</option>
              <option value="high">高危</option>
              <option value="medium">中危</option>
            </select>
            <button
              type="button"
              onClick={handleSimulate}
              className="sm:col-span-2 px-3 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
            >
              测试路由
            </button>
          </div>
          {simResult && (
            <div className="p-3 rounded-lg bg-blue-50 border border-blue-200 text-blue-900 space-y-1">
              <div className="font-semibold">
                命中值班责任人：{simResult.assignee}（备选升级：{simResult.backup_assignee} · 超时 {simResult.escalation_minutes} 分钟升级）
              </div>
              <div className="text-[11px] text-blue-800">{simResult.route_trace.join(' → ')}</div>
            </div>
          )}
        </div>
      )}

      {/* Add / Edit Staff Modal */}
      {staffModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-xl border border-slate-200 shadow-2xl w-full max-w-md overflow-hidden text-xs">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
              <span className="font-bold text-sm text-slate-900">{staffForm.id ? '编辑人员与组织角色绑定' : '新增人员 / 值班配置'}</span>
              <button onClick={() => setStaffModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleSaveStaff} className="p-4 space-y-3">
              {isAdmin && <label className="block text-[11px] font-semibold text-slate-700">
                登录账号（用于接收个人和角色待办）
                <select className="mt-1 w-full rounded-lg border border-slate-200 px-2.5 py-1.5"
                  value={staffForm.username} onChange={e => setStaffForm({ ...staffForm, username: e.target.value })}>
                  <option value="">暂不绑定</option>
                  {staffForm.username && !accounts.includes(staffForm.username) &&
                    <option value={staffForm.username}>{staffForm.username}（无可用运营账号）</option>}
                  {accounts.map(name => <option key={name} value={name}
                    disabled={dir?.staff.some(person => person.id !== staffForm.id && person.username === name)}>
                    {name}
                  </option>)}
                </select>
              </label>}
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">姓名 *</label>
                  <input
                    required
                    value={staffForm.display_name}
                    onChange={(e) => setStaffForm({ ...staffForm, display_name: e.target.value })}
                    placeholder="如：赵强"
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">联系方式</label>
                  <input
                    value={staffForm.contact}
                    onChange={(e) => setStaffForm({ ...staffForm, contact: e.target.value })}
                    placeholder="邮箱或手机号"
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200"
                  />
                </div>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">归属组织</label>
                <select
                  value={staffForm.org_unit_code}
                  onChange={(e) => setStaffForm({ ...staffForm, org_unit_code: e.target.value })}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white"
                >
                  {(dir?.org_units || []).map((o) => (
                    <option key={o.code} value={o.code}>{o.name}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">绑定责任角色（可多选）</label>
                <div className="flex flex-wrap gap-1.5 p-2 rounded-lg border border-slate-200 bg-slate-50">
                  {(dir?.roles || []).map((r) => {
                    const checked = staffForm.role_codes.includes(r.code);
                    return (
                      <button
                        key={r.code}
                        type="button"
                        onClick={() =>
                          setStaffForm((prev) => ({
                            ...prev,
                            role_codes: checked
                              ? prev.role_codes.filter((c) => c !== r.code)
                              : [...prev.role_codes, r.code],
                          }))
                        }
                        className={`px-2 py-1 rounded border text-[11px] font-medium cursor-pointer ${
                          checked ? 'bg-blue-700 text-white border-blue-700' : 'bg-white text-slate-600 border-slate-200'
                        }`}
                      >
                        [{r.tier}] {r.name}
                      </button>
                    );
                  })}
                </div>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">技能标签（逗号分隔）</label>
                <input
                  value={staffForm.skills}
                  onChange={(e) => setStaffForm({ ...staffForm, skills: e.target.value })}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
              </div>
              <label className="flex items-center gap-2 text-slate-700 font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={staffForm.is_oncall}
                  onChange={(e) => setStaffForm({ ...staffForm, is_oncall: e.target.checked })}
                />
                加入当前值班表
              </label>
              {staffForm.is_oncall && (
                <div className="grid grid-cols-2 gap-2 p-2.5 rounded-lg bg-slate-50 border border-slate-200">
                  <input
                    value={staffForm.shift_label}
                    onChange={(e) => setStaffForm({ ...staffForm, shift_label: e.target.value })}
                    placeholder="班次说明"
                    className="px-2 py-1 rounded border border-slate-200 bg-white"
                  />
                  <select
                    value={staffForm.backup_staff_name}
                    onChange={(e) => setStaffForm({ ...staffForm, backup_staff_name: e.target.value })}
                    className="px-2 py-1 rounded border border-slate-200 bg-white"
                  >
                    <option value="张伟">超时升级人：张伟</option>
                    {(dir?.staff || []).map((s) => (
                      <option key={s.id} value={s.display_name}>超时升级人：{s.display_name}</option>
                    ))}
                  </select>
                </div>
              )}
              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button type="button" onClick={() => setStaffModalOpen(false)} className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer">
                  取消
                </button>
                <button type="submit" disabled={busy} className="px-4 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer">
                  {busy ? '保存中...' : '保存'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add / Edit Org Mapping Modal */}
      {orgModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-xl border border-slate-200 shadow-2xl w-full max-w-md overflow-hidden text-xs">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
              <span className="font-bold text-sm text-slate-900">{orgForm.id ? '编辑组织与业务系统映射' : '新增组织与业务系统映射'}</span>
              <button onClick={() => setOrgModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleSaveOrg} className="p-4 space-y-3">
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">组织/团队名称 *</label>
                <input
                  required
                  value={orgForm.name}
                  onChange={(e) => setOrgForm({ ...orgForm, name: e.target.value })}
                  placeholder="如：支付研发运维组"
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">团队负责人（从花名册选择）</label>
                <select
                  value={orgForm.lead_name}
                  onChange={(e) => setOrgForm({ ...orgForm, lead_name: e.target.value })}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white"
                >
                  <option value="">请选择负责人...</option>
                  {(dir?.staff || []).map((s) => (
                    <option key={s.id} value={s.display_name}>{s.display_name} ({s.org_unit_code})</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">负责业务系统（逗号分隔）</label>
                <input
                  value={orgForm.business_systems}
                  onChange={(e) => setOrgForm({ ...orgForm, business_systems: e.target.value })}
                  placeholder="如：支付网关, 账务中心, 上海市卫生健康数据融合平台"
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">职责说明</label>
                <input
                  value={orgForm.description}
                  onChange={(e) => setOrgForm({ ...orgForm, description: e.target.value })}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button type="button" onClick={() => setOrgModalOpen(false)} className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer">
                  取消
                </button>
                <button type="submit" disabled={busy} className="px-4 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer">
                  保存
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add Role Modal */}
      {roleModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-xl border border-slate-200 shadow-2xl w-full max-w-md overflow-hidden text-xs">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
              <span className="font-bold text-sm text-slate-900">新增责任角色</span>
              <button onClick={() => setRoleModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleSaveRole} className="p-4 space-y-3">
              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2">
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">角色名称 *</label>
                  <input
                    required
                    value={roleForm.name}
                    onChange={(e) => setRoleForm({ ...roleForm, name: e.target.value })}
                    placeholder="如：变更审批负责人"
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">层级</label>
                  <select
                    value={roleForm.tier}
                    onChange={(e) => setRoleForm({ ...roleForm, tier: e.target.value })}
                    className="w-full px-2 py-1.5 rounded-lg border border-slate-200 bg-white"
                  >
                    <option value="L1">L1</option>
                    <option value="L2">L2</option>
                    <option value="L3">L3</option>
                    <option value="BIZ">业务侧</option>
                    <option value="APPROVER">审批</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">归属组织</label>
                <select
                  value={roleForm.org_unit_code}
                  onChange={(e) => setRoleForm({ ...roleForm, org_unit_code: e.target.value })}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white"
                >
                  {(dir?.org_units || []).map((o) => (
                    <option key={o.code} value={o.code}>{o.name}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">职责说明</label>
                <input
                  value={roleForm.description}
                  onChange={(e) => setRoleForm({ ...roleForm, description: e.target.value })}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button type="button" onClick={() => setRoleModalOpen(false)} className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer">
                  取消
                </button>
                <button type="submit" disabled={busy} className="px-4 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer">
                  保存
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Bind Staff to Org / Role Modal */}
      {bindModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-xl border border-slate-200 shadow-2xl w-full max-w-md overflow-hidden text-xs">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
              <span className="font-bold text-sm text-slate-900">
                为「{bindModal.target_name}」绑定人员
              </span>
              <button onClick={() => setBindModal(null)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-4 space-y-3">
              <div className="text-[11px] text-slate-500">
                {bindModal.mode === 'org'
                  ? '勾选人员后，所选人员将归属至该组织并同步更新值班组织：'
                  : '勾选/取消勾选人员，即时赋予或移除该责任角色：'}
              </div>
              <div className="space-y-1.5 max-h-64 overflow-y-auto">
                {(dir?.staff || []).map((st) => {
                  const checked = bindModal.staff_ids.includes(st.id);
                  return (
                    <label
                      key={st.id}
                      className={`flex items-center justify-between px-3 py-2 rounded-lg border cursor-pointer ${
                        checked ? 'bg-blue-50 border-blue-300' : 'bg-white border-slate-200 hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) =>
                            setBindModal((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    staff_ids: e.target.checked
                                      ? [...prev.staff_ids, st.id]
                                      : prev.staff_ids.filter((id) => id !== st.id),
                                  }
                                : null
                            )
                          }
                        />
                        <span className="font-semibold text-slate-900">{st.display_name}</span>
                      </div>
                      <span className="text-[10px] text-slate-500">{orgNameMap.get(st.org_unit_code) || st.org_unit_code}</span>
                    </label>
                  );
                })}
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button type="button" onClick={() => setBindModal(null)} className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer">
                  取消
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleConfirmBind}
                  className="px-4 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
                >
                  {busy ? '保存中...' : '保存绑定'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
