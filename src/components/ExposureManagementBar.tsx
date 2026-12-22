import React, { useEffect, useState } from 'react';
import { Globe, KeyRound, Layers, ShieldAlert, Sliders, Users } from 'lucide-react';
import { fetchExposureManagementOverview, type ExposureManagementOverview } from '../api';

interface ExposureManagementBarProps {
  activeSection: 'vulns' | 'ports' | 'acl_audit' | 'weak_pass';
  onChangeSection?: (section: 'vulns' | 'ports' | 'acl_audit' | 'weak_pass') => void;
}

export const ExposureManagementBar: React.FC<ExposureManagementBarProps> = ({
  activeSection,
  onChangeSection,
}) => {
  const [data, setData] = useState<ExposureManagementOverview | null>(null);
  const [expandedPillar, setExpandedPillar] = useState<'none' | 'config' | 'identity'>('none');

  useEffect(() => {
    fetchExposureManagementOverview()
      .then(setData)
      .catch(() => setData(null));
  }, [activeSection]);

  if (!data) return null;

  return (
    <div className="space-y-3 text-xs">
      <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-indigo-600" />
            <span className="font-bold text-sm text-slate-900">暴露面管理（EASM）</span>
            <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px] font-bold">
              外部暴露 · CAASM · 漏洞管理 · 配置评估 · 身份暴露
            </span>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-5 gap-2.5">
          <button
            type="button"
            onClick={() => onChangeSection?.('ports')}
            className="text-left rounded-xl border border-slate-200/80 hover:border-rose-300 bg-slate-50/50 p-3 cursor-pointer"
          >
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>外部攻击面</span>
              <Globe className="w-3.5 h-3.5 text-rose-600" />
            </div>
            <div className="mt-1 text-lg font-extrabold font-mono text-slate-900">
              {data.easm.exposed_assets} <span className="text-[10px] font-normal text-slate-400">暴露资产</span>
            </div>
            <div className="text-[10px] text-rose-600">高危端口 {data.easm.high_risk_ports} 项</div>
          </button>

          <div className="rounded-xl border border-slate-200/80 bg-slate-50/50 p-3">
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>CAASM 资产关联</span>
              <Layers className="w-3.5 h-3.5 text-indigo-600" />
            </div>
            <div className="mt-1 text-lg font-extrabold font-mono text-slate-900">
              {data.caasm.total_assets} <span className="text-[10px] font-normal text-slate-400">统一资产</span>
            </div>
            <div className="text-[10px] text-slate-500">
              关系边 {data.caasm.relations_count} · 待归属 {data.caasm.unowned_assets}
            </div>
          </div>

          <button
            type="button"
            onClick={() => onChangeSection?.('vulns')}
            className="text-left rounded-xl border border-slate-200/80 hover:border-orange-300 bg-slate-50/50 p-3 cursor-pointer"
          >
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>Vulnerability 漏洞管理</span>
              <ShieldAlert className="w-3.5 h-3.5 text-orange-600" />
            </div>
            <div className="mt-1 text-lg font-extrabold font-mono text-orange-600">
              {data.vuln_mgmt.open_vulns} <span className="text-[10px] font-normal text-slate-400">待修漏洞</span>
            </div>
            <div className="text-[10px] text-slate-500">高/超危 {data.vuln_mgmt.critical_high} 项</div>
          </button>

          <button
            type="button"
            onClick={() => setExpandedPillar((p) => (p === 'config' ? 'none' : 'config'))}
            className={`text-left rounded-xl border p-3 cursor-pointer ${
              expandedPillar === 'config' ? 'border-amber-500 bg-amber-50/60' : 'border-slate-200/80 hover:border-amber-300 bg-slate-50/50'
            }`}
          >
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>Configuration 配置评估</span>
              <Sliders className="w-3.5 h-3.5 text-amber-600" />
            </div>
            <div className="mt-1 text-lg font-extrabold font-mono text-amber-700">
              {data.config_assess.acl_alerts + data.config_assess.baseline_issues} <span className="text-[10px] font-normal text-slate-400">项风险</span>
            </div>
            <div className="text-[10px] text-slate-500">
              ACL {data.config_assess.acl_alerts} · 基线 {data.config_assess.baseline_issues}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setExpandedPillar((p) => (p === 'identity' ? 'none' : 'identity'))}
            className={`text-left rounded-xl border p-3 cursor-pointer ${
              expandedPillar === 'identity' ? 'border-purple-500 bg-purple-50/60' : 'border-slate-200/80 hover:border-purple-300 bg-slate-50/50'
            }`}
          >
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>Identity 身份权限暴露</span>
              <Users className="w-3.5 h-3.5 text-purple-600" />
            </div>
            <div className="mt-1 text-lg font-extrabold font-mono text-purple-700">
              {data.identity_exposure.privileged_no_mfa + data.identity_exposure.weak_passwords}{' '}
              <span className="text-[10px] font-normal text-slate-400">暴露点</span>
            </div>
            <div className="text-[10px] text-slate-500">
              特权无MFA {data.identity_exposure.privileged_no_mfa} · 弱口令 {data.identity_exposure.weak_passwords}
            </div>
          </button>
        </div>

        {/* Drilldown for Configuration Assessment */}
        {expandedPillar === 'config' && (
          <div className="pt-2 border-t border-slate-100 space-y-1.5">
            <div className="font-bold text-slate-800">配置风险评估明细（ACL 过粗策略 + 数据安全基线）</div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
              {data.config_assess.items.map((item) => (
                <div key={item.id} className="p-2.5 rounded-lg bg-amber-50/50 border border-amber-200/70 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <span className="px-1.5 py-0.5 rounded bg-white border border-amber-200 text-[10px] font-bold text-amber-800 mr-1.5">{item.kind}</span>
                    <span className="font-semibold text-slate-900">{item.title}</span>
                    <div className="text-[10px] text-slate-500 mt-0.5">资产: {item.asset}</div>
                  </div>
                </div>
              ))}
              {data.config_assess.items.length === 0 && <div className="text-slate-400">暂无配置风险项</div>}
            </div>
          </div>
        )}

        {/* Drilldown for Identity Exposure */}
        {expandedPillar === 'identity' && (
          <div className="pt-2 border-t border-slate-100 space-y-1.5">
            <div className="font-bold text-slate-800 flex items-center gap-1.5">
              <KeyRound className="w-3.5 h-3.5 text-purple-600" /> 身份与特权暴露清单（共纳管 {data.identity_exposure.total_identities} 个统一身份）
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
              {data.identity_exposure.identities.map((idItem) => (
                <div key={idItem.identity_uuid} className="p-2.5 rounded-lg bg-slate-50 border border-slate-200/80 flex items-center justify-between gap-2">
                  <div>
                    <div className="font-bold text-slate-900">{idItem.account_name}</div>
                    <div className="text-[10px] text-slate-500">{idItem.department} · {idItem.privilege_level}</div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      idItem.mfa_enabled ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-50 text-rose-700'
                    }`}
                  >
                    {idItem.mfa_enabled ? 'MFA已启用' : '未启用MFA'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
