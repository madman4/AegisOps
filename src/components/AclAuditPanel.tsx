import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  CalendarClock,
  CheckCircle2,
  Copy,
  PowerOff,
  RefreshCw,
  Search,
  ServerOff,
  ShieldAlert,
  Siren,
  Upload,
  X,
} from 'lucide-react';
import {
  decommissionBusinessSystemApi,
  fetchAclAuditOverview,
  importAndAuditAclPolicies,
  restoreBusinessSystemApi,
  runAclAuditNow,
  updateAclAlertStatusApi,
  updateDefenseRule,
  type AclAuditOverviewResponse,
  type DefenseRuleItem,
} from '../api';

interface AclAuditPanelProps {
  onLaunchSoar: (cveOrTitle: string, title?: string, severity?: 'critical' | 'high' | 'medium' | 'low') => void;
}

const FLAG_BADGE_MAP: Record<string, { label: string; cls: string }> = {
  over_permissive: { label: '过粗', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
  redundant: { label: '冗余/遮蔽', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  expired: { label: '过期/临期', cls: 'bg-purple-50 text-purple-700 border-purple-200' },
  asset_offline: { label: '资产/业务下线', cls: 'bg-orange-50 text-orange-800 border-orange-300' },
  dispatch_failed: { label: '下发失败', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
};

const SEV_CLS: Record<string, string> = {
  critical: 'bg-rose-600 text-white',
  high: 'bg-orange-100 text-orange-700',
  medium: 'bg-amber-100 text-amber-700',
  low: 'bg-slate-100 text-slate-600',
  none: 'bg-emerald-50 text-emerald-700',
};

function fmtDate(val?: string | null) {
  if (!val) return '长期';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

export const AclAuditPanel: React.FC<AclAuditPanelProps> = ({ onLaunchSoar }) => {
  const [data, setData] = useState<AclAuditOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [issueType, setIssueType] = useState('all');
  const [riskLevel, setRiskLevel] = useState('all');
  const [q, setQ] = useState('');
  const [toast, setToast] = useState('');

  // Decommission modal
  const [decommOpen, setDecommOpen] = useState(false);
  const [decommSystem, setDecommSystem] = useState('');
  const [decommReason, setDecommReason] = useState('');

  // Import audit modal
  const [importOpen, setImportOpen] = useState(false);
  const [importModel, setImportModel] = useState<'acl-first-match' | 'application-form' | 'sg-union'>('acl-first-match');
  const [importTicket, setImportTicket] = useState('');
  const [importText, setImportText] = useState('');

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(''), 3500);
  };

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetchAclAuditOverview({ issue_type: issueType, risk_level: riskLevel, q: q.trim() || undefined });
      setData(res);
    } catch (e: any) {
      showToast(`加载 ACL 审计失败：${e?.message}`);
    } finally {
      setLoading(false);
    }
  }, [issueType, riskLevel, q]);

  useEffect(() => {
    loadAll();
  }, [issueType, riskLevel]);

  const handleRunAudit = async () => {
    setBusy(true);
    try {
      const r = await runAclAuditNow();
      await loadAll();
      showToast(`全量 ACL 审计完成：共 ${r.audit.total_firewall} 条策略，发现 ${r.audit.risk_policy_count} 条风险策略（${r.audit.finding_count} 项问题）`);
    } finally {
      setBusy(false);
    }
  };

  const handleDisableRule = async (r: DefenseRuleItem) => {
    setBusy(true);
    try {
      await updateDefenseRule(r.id, { status: 'disabled' });
      await loadAll();
      showToast(`已停用策略 ${r.rule_code}`);
    } finally {
      setBusy(false);
    }
  };

  const handleExtend90Days = async (r: DefenseRuleItem) => {
    setBusy(true);
    try {
      const next = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
      await updateDefenseRule(r.id, { expires_at: next });
      await loadAll();
      showToast(`已将策略 ${r.rule_code} 续期 90 天`);
    } finally {
      setBusy(false);
    }
  };

  const stats = data?.stats;
  const unreadAlerts = (data?.alerts || []).filter((a) => a.status === 'unread');
  const policies = data?.policies || [];

  return (
    <div className="space-y-3 text-xs">
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 px-3.5 py-2 rounded-lg bg-slate-900 text-white text-xs font-medium shadow-lg">
          {toast}
        </div>
      )}

      {/* Automatic Asset/System Mutation Alerts Banner */}
      {unreadAlerts.length > 0 && (
        <div className="bg-amber-50 border border-amber-300 rounded-xl p-3 space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-bold text-amber-900 flex items-center gap-1.5">
              <Bell className="w-4 h-4 text-amber-600" />
              资产/业务异动自动审计提示（{unreadAlerts.length} 条未读）
            </span>
          </div>
          <div className="space-y-1.5">
            {unreadAlerts.slice(0, 4).map((al) => (
              <div key={al.id} className="bg-white/80 rounded-lg border border-amber-200 px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                <span className="text-amber-950 font-medium">{al.summary}</span>
                <div className="flex items-center gap-1.5 shrink-0">
                  {al.business_system && (
                    <button
                      type="button"
                      onClick={() => {
                        setQ(al.business_system);
                        setIssueType('asset_offline');
                      }}
                      className="px-2 py-0.5 rounded bg-amber-100 hover:bg-amber-200 text-amber-900 font-semibold cursor-pointer"
                    >
                      查看受影响策略
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={async () => {
                      await updateAclAlertStatusApi(al.id, 'acknowledged');
                      await loadAll();
                    }}
                    className="px-2 py-0.5 rounded border border-amber-300 text-amber-800 hover:bg-amber-100 cursor-pointer"
                  >
                    已阅
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 5 KPI Summary Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-2.5">
        {[
          { key: 'all', label: '防火墙策略总数', val: stats?.total_firewall ?? 0, sub: `合规 ${stats?.compliant_count ?? 0}`, cls: 'text-slate-900' },
          { key: 'over_permissive', label: '过粗 / 高危暴露', val: stats?.by_category.over_permissive ?? 0, sub: '点击筛选', cls: 'text-rose-600' },
          { key: 'redundant', label: '冗余 / 遮蔽策略', val: stats?.by_category.redundant ?? 0, sub: '点击筛选', cls: 'text-amber-600' },
          { key: 'expired', label: '过期 / 临期策略', val: stats?.by_category.expired ?? 0, sub: '14天内到期', cls: 'text-purple-700' },
          { key: 'asset_offline', label: '资产/业务下线孤儿', val: stats?.by_category.asset_offline ?? 0, sub: `已下线业务 ${stats?.decommissioned_systems_count ?? 0}`, cls: 'text-orange-700' },
        ].map((c) => {
          const active = issueType === c.key;
          return (
            <button
              key={c.key}
              type="button"
              onClick={() => setIssueType(active && c.key !== 'all' ? 'all' : c.key)}
              className={`bg-white rounded-xl border p-3 text-left cursor-pointer transition-all ${
                active ? 'border-indigo-500 ring-2 ring-indigo-100' : 'border-slate-200/80 hover:border-indigo-300'
              }`}
            >
              <div className="text-[11px] font-semibold text-slate-500">{c.label}</div>
              <div className={`text-2xl font-extrabold font-mono tabular-nums mt-0.5 ${c.cls}`}>{c.val}</div>
              <div className="text-[10px] text-slate-400 mt-0.5">{c.sub}</div>
            </button>
          );
        })}
      </div>

      {/* Toolbar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadAll()}
              placeholder="搜索策略编号、申请单号、业务系统、IP..."
              className="pl-8 pr-3 py-1.5 border border-slate-200 rounded-lg w-64 bg-slate-50 focus:bg-white focus:outline-none focus:border-indigo-500"
            />
          </div>
          <select
            value={riskLevel}
            onChange={(e) => setRiskLevel(e.target.value)}
            className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50"
          >
            <option value="all">全部风险等级</option>
            <option value="critical">严重 (Critical)</option>
            <option value="high">高危 (High)</option>
            <option value="medium">中危 (Medium)</option>
            <option value="low">低危 (Low)</option>
            <option value="none">合规 (None)</option>
          </select>
          <button type="button" onClick={loadAll} className="px-2.5 py-1.5 rounded-lg bg-slate-900 text-white font-semibold cursor-pointer">
            筛选
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setImportOpen(true)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-700 font-semibold hover:bg-indigo-100 cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" /> 导入策略申请单审计
          </button>
          <button
            type="button"
            onClick={() => setDecommOpen(true)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-orange-200 bg-orange-50 text-orange-800 font-semibold hover:bg-orange-100 cursor-pointer"
          >
            <ServerOff className="w-3.5 h-3.5" /> 业务系统下线审计
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleRunAudit}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy || loading ? 'animate-spin' : ''}`} /> 立即全量审计
          </button>
        </div>
      </div>

      {/* Policies Audit Table */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-slate-50 border-b border-slate-200/80 text-[11px] text-slate-500 font-semibold">
              <tr>
                <th className="py-2.5 px-4">策略编号 / 名称 / 版本</th>
                <th className="py-2.5 px-3">策略申请单</th>
                <th className="py-2.5 px-3">五元组 (源 → 目的 : 端口)</th>
                <th className="py-2.5 px-3">关联业务 / 资产</th>
                <th className="py-2.5 px-3">到期时间</th>
                <th className="py-2.5 px-3">审计风险诊断</th>
                <th className="py-2.5 px-4 text-right">治理操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {policies.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                    当前筛选条件下暂无防火墙 ACL 策略
                  </td>
                </tr>
              ) : (
                policies.map((p) => {
                  const flags = Array.isArray(p.risk_flags_json) ? p.risk_flags_json : [];
                  const expired = p.expires_at ? new Date(p.expires_at).getTime() < Date.now() : false;
                  return (
                    <tr key={p.id} className="hover:bg-slate-50/70 align-top">
                      <td className="py-2.5 px-4 max-w-[230px]">
                        <div className="font-mono text-[10px] text-slate-500 flex items-center gap-1.5">
                          <span className="font-bold text-indigo-700">{p.rule_code}</span>
                          <span>v{p.version}</span>
                          {p.status === 'disabled' && (
                            <span className="px-1 py-0.2 rounded bg-slate-200 text-slate-600">已停用</span>
                          )}
                        </div>
                        <div className="font-semibold text-slate-900 mt-0.5 leading-snug">{p.name}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                        <div className="font-semibold text-slate-800">{p.ticket_no || '-'}</div>
                        <div className="text-[10px] text-slate-400 font-sans">{p.applicant || '-'}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px]">
                        <div className="text-slate-800">
                          {p.src_cidr || '-'} → {p.dst_cidr || '-'}
                        </div>
                        <div className="text-[10px] text-slate-500">
                          {String(p.protocol || 'tcp').toUpperCase()} : <span className="text-amber-700 font-bold">{p.dst_ports || '-'}</span>
                          <span className="ml-1.5 px-1 rounded bg-slate-100 text-slate-600">{p.action}</span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 max-w-[180px]">
                        <div className="font-medium text-slate-800 truncate">{p.business_system || '-'}</div>
                        <div className="text-[10px] font-mono text-slate-500 truncate">{p.asset_refs || '-'}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                        <span className={expired ? 'text-rose-600 font-bold' : 'text-slate-700'}>
                          {fmtDate(p.expires_at)}
                        </span>
                        {expired && <div className="text-[10px] text-rose-500">已过期</div>}
                      </td>
                      <td className="py-2.5 px-3 max-w-[260px]">
                        {flags.length === 0 ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold text-[10px]">
                            <CheckCircle2 className="w-3 h-3" /> 合规
                          </span>
                        ) : (
                          <div className="space-y-1">
                            <span className={`inline-block px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${SEV_CLS[p.risk_level || 'medium']}`}>
                              {p.risk_level}
                            </span>
                            <div className="flex flex-wrap gap-1">
                              {flags.map((fl, i) => {
                                const bm = FLAG_BADGE_MAP[fl.category] || FLAG_BADGE_MAP.over_permissive;
                                return (
                                  <span key={i} className={`px-1.5 py-0.5 rounded border text-[10px] font-medium ${bm.cls}`} title={fl.message}>
                                    {fl.message}
                                  </span>
                                );
                              })}
                            </div>
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                        {p.status !== 'disabled' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleDisableRule(p)}
                            className="inline-flex items-center gap-0.5 px-2 py-1 rounded border border-slate-200 hover:bg-slate-100 text-slate-700 font-semibold cursor-pointer"
                          >
                            <PowerOff className="w-3 h-3" /> 停用
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleExtend90Days(p)}
                          className="inline-flex items-center gap-0.5 px-2 py-1 rounded border border-indigo-200 bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer"
                        >
                          <CalendarClock className="w-3 h-3" /> 续期
                        </button>
                        <button
                          type="button"
                          onClick={() => onLaunchSoar(p.cve_id || '', `ACL风险策略整改：${p.rule_code} ${p.name}`, 'high')}
                          className="inline-flex items-center gap-0.5 px-2 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer"
                        >
                          <Siren className="w-3 h-3" /> SOAR
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Decommissioned Business Systems List */}
      {(data?.decommissioned_systems || []).length > 0 && (
        <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 space-y-2">
          <div className="font-bold text-slate-800 flex items-center gap-1.5">
            <AlertTriangle className="w-4 h-4 text-orange-600" />
            已下线业务系统（自动绑定 ACL 孤儿回收审计）
          </div>
          <div className="flex flex-wrap gap-2">
            {(data?.decommissioned_systems || []).map((ds) => (
              <div key={ds.business_system} className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-orange-50 border border-orange-200 text-orange-900">
                <span className="font-bold">{ds.business_system}</span>
                <span className="text-[10px] text-orange-700">{ds.reason || '已下线'}</span>
                <button
                  type="button"
                  onClick={async () => {
                    await restoreBusinessSystemApi(ds.business_system);
                    await loadAll();
                    showToast(`已恢复业务系统「${ds.business_system}」`);
                  }}
                  className="text-[10px] font-semibold text-indigo-700 hover:underline cursor-pointer"
                >
                  恢复
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Business System Decommission Modal */}
      {decommOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!decommSystem.trim()) return;
              setBusy(true);
              try {
                const res = await decommissionBusinessSystemApi({ business_system: decommSystem.trim(), reason: decommReason.trim() });
                setDecommSystem('');
                setDecommReason('');
                setDecommOpen(false);
                await loadAll();
                showToast(res.alert?.summary || `已标记业务系统下线并完成 ACL 审计`);
              } finally {
                setBusy(false);
              }
            }}
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-md p-5 space-y-3"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
                <ServerOff className="w-4 h-4 text-orange-600" /> 业务系统下线 ACL 绑定审计
              </h3>
              <button type="button" onClick={() => setDecommOpen(false)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-[11px] text-slate-500">
              标记业务系统下线后，系统会自动将归属主机标为离线，并立即审计所有关联防火墙 ACL 策略、生成待回收提示。
            </p>
            <label className="block space-y-1">
              <span className="font-semibold text-slate-700">业务系统名称 *</span>
              <input
                required
                value={decommSystem}
                onChange={(e) => setDecommSystem(e.target.value)}
                placeholder="例如：订单交易系统"
                className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
              />
            </label>
            <label className="block space-y-1">
              <span className="font-semibold text-slate-700">下线原因 / 变更单号</span>
              <input
                value={decommReason}
                onChange={(e) => setDecommReason(e.target.value)}
                placeholder="例如：CHG-2026-0999 老系统迁移下线"
                className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
              />
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setDecommOpen(false)} className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer">
                取消
              </button>
              <button type="submit" disabled={busy} className="px-4 py-1.5 rounded-lg bg-orange-600 hover:bg-orange-700 text-white font-semibold cursor-pointer">
                确认下线并审计
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Import Policy / Application Form Audit Modal */}
      {importOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4 text-indigo-600" /> 导入防火墙策略 / 申请单执行合规审计
              </h3>
              <button type="button" onClick={() => setImportOpen(false)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="font-semibold text-slate-700">策略模型</span>
                <select
                  value={importModel}
                  onChange={(e) => setImportModel(e.target.value as any)}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                >
                  <option value="acl-first-match">ACL 首条匹配 (防火墙设备导出)</option>
                  <option value="application-form">网络策略申请单 (仅查过粗/合并)</option>
                  <option value="sg-union">云安全组 (并集放行)</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="font-semibold text-slate-700">默认申请单号</span>
                <input
                  value={importTicket}
                  onChange={(e) => setImportTicket(e.target.value)}
                  placeholder="CHG-2026-1001"
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              </label>
            </div>
            <div className="flex items-center justify-between text-[11px] text-slate-500">
              <span>支持 CSV（中英文表头：源地址,目的地址,端口,协议,动作,申请单号,业务系统,关联资产,到期时间）或 JSON 数组</span>
              <button
                type="button"
                onClick={() =>
                  setImportText(
                    '策略编号,源地址,目的地址,端口,协议,动作,申请单号,业务系统,关联资产,到期时间,说明\nFW-IMP-01,0.0.0.0/0,10.10.5.0/24,3389,tcp,allow,CHG-2026-0912,财务系统,fin-app-01,2026-10-01,临时远程调试'
                  )
                }
                className="inline-flex items-center gap-0.5 text-indigo-600 hover:underline cursor-pointer shrink-0 ml-2"
              >
                <Copy className="w-3 h-3" /> 填入示例
              </button>
            </div>
            <textarea
              rows={6}
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder="粘贴 CSV 或 JSON 防火墙策略内容..."
              className="w-full p-2.5 rounded-lg border border-slate-200 bg-slate-50 font-mono text-[11px]"
            />
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setImportOpen(false)} className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer">
                取消
              </button>
              <button
                type="button"
                disabled={busy || !importText.trim()}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await importAndAuditAclPolicies({
                      content: importText,
                      policy_model: importModel,
                      default_ticket_no: importTicket.trim(),
                    });
                    setImportText('');
                    setImportOpen(false);
                    await loadAll();
                    showToast(`已导入 ${res.imported} 条策略并完成合规审计（风险策略 ${res.audit.risk_policy_count} 条）`);
                  } catch (err: any) {
                    showToast(`导入失败：${err?.message}`);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
              >
                导入并立即审计
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
