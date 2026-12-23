import React, { useEffect, useState } from 'react';
import { Building2, CalendarClock, Route, Shield, Users } from 'lucide-react';
import {
  fetchDispatchDirectory,
  resolveAutoDispatchApi,
  type DispatchDirectoryResponse,
} from '../api';

export const DispatchScheduleView: React.FC = () => {
  const [dir, setDir] = useState<DispatchDirectoryResponse | null>(null);
  const [tab, setTab] = useState<'orgs' | 'roles' | 'staff' | 'schedules'>('schedules');
  const [simBusiness, setSimBusiness] = useState('上海市卫生健康数据融合平台');
  const [simDomain, setSimDomain] = useState('data_security');
  const [simSeverity, setSimSeverity] = useState('critical');
  const [simResult, setSimResult] = useState<Awaited<ReturnType<typeof resolveAutoDispatchApi>> | null>(null);

  useEffect(() => {
    void fetchDispatchDirectory().then(setDir).catch(() => {});
  }, []);

  const handleSimulate = async () => {
    try {
      const res = await resolveAutoDispatchApi({
        business_system: simBusiness,
        domain: simDomain,
        severity: simSeverity,
      });
      setSimResult(res);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-4 text-xs">
      {/* Live Auto-Dispatch Routing Simulator */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
        <div className="flex items-center justify-between">
          <div className="font-bold text-slate-900 flex items-center gap-1.5 text-sm">
            <Route className="w-4 h-4 text-blue-700" />
            自动派单路由引擎（事项 → 资产/业务系统 → 组织部门 → 责任角色 → 值班表）
          </div>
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
            测试路由派单
          </button>
        </div>
        {simResult && (
          <div className="p-3 rounded-lg bg-blue-50 border border-blue-200 text-blue-900 space-y-1">
            <div className="font-semibold">
              命中值班责任人：{simResult.assignee}（备选升级人：{simResult.backup_assignee} · 超时 {simResult.escalation_minutes} 分钟自动升级）
            </div>
            <div className="text-[11px] text-blue-800">{simResult.route_trace.join(' → ')}</div>
          </div>
        )}
      </div>

      {/* Decoupled 4-Layer Directory Tabs */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-4 py-2.5 border-b border-slate-100 flex flex-wrap items-center gap-1.5">
          {[
            { key: 'schedules', label: `值班表 (${dir?.schedules.length || 0})`, icon: <CalendarClock className="w-3.5 h-3.5" /> },
            { key: 'orgs', label: `组织与业务映射 (${dir?.org_units.length || 0})`, icon: <Building2 className="w-3.5 h-3.5" /> },
            { key: 'roles', label: `责任角色 (${dir?.roles.length || 0})`, icon: <Shield className="w-3.5 h-3.5" /> },
            { key: 'staff', label: `人员与技能标签 (${dir?.staff.length || 0})`, icon: <Users className="w-3.5 h-3.5" /> },
          ].map((t) => (
            <button
              key={t.key}
              type="button"
              onClick={() => setTab(t.key as typeof tab)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                tab === t.key ? 'bg-blue-700 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {t.icon}
              {t.label}
            </button>
          ))}
        </div>

        <div className="p-4">
          {tab === 'schedules' && (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {(dir?.schedules || []).map((s) => (
                <div key={s.id} className="p-3.5 rounded-lg border border-slate-200 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-blue-700">{s.role_code}</span>
                    <span className="px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 text-[10px] font-semibold">值守中</span>
                  </div>
                  <div className="font-bold text-slate-900 text-sm">主值班：{s.staff_name}</div>
                  <div className="text-[11px] text-slate-600">班次：{s.shift_label}</div>
                  <div className="text-[11px] text-slate-500">
                    超时升级：{s.escalation_minutes} 分钟 → {s.backup_staff_name}
                  </div>
                </div>
              ))}
            </div>
          )}

          {tab === 'orgs' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {(dir?.org_units || []).map((o) => (
                <div key={o.id} className="p-3.5 rounded-lg border border-slate-200 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-900">{o.name}</span>
                    <span className="font-mono text-[10px] text-slate-400">{o.code}</span>
                  </div>
                  <div className="text-[11px] text-slate-600">负责人：{o.lead_name} · {o.description}</div>
                  <div className="flex flex-wrap gap-1 pt-1">
                    {(o.business_systems_json || []).map((bs) => (
                      <span key={bs} className="px-2 py-0.5 rounded bg-blue-50 text-blue-700 text-[10px] font-medium">
                        {bs}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}

          {tab === 'roles' && (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {(dir?.roles || []).map((r) => (
                <div key={r.id} className="p-3.5 rounded-lg border border-slate-200 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-900">{r.name}</span>
                    <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-mono text-[10px] font-bold">{r.tier}</span>
                  </div>
                  <div className="text-[11px] text-slate-500">{r.description}</div>
                  <div className="flex flex-wrap gap-1">
                    {(r.required_skills_json || []).map((sk) => (
                      <span key={sk} className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">{sk}</span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}

          {tab === 'staff' && (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {(dir?.staff || []).map((st) => (
                <div key={st.id} className="p-3.5 rounded-lg border border-slate-200 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-900">{st.display_name}</span>
                    <span className="font-mono text-[10px] text-slate-400">{st.org_unit_code}</span>
                  </div>
                  <div className="text-[11px] text-slate-500">{st.contact}</div>
                  <div className="flex flex-wrap gap-1">
                    {(st.skills_json || []).map((sk) => (
                      <span key={sk} className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px]">{sk}</span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
