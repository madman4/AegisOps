import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import echarts from '../utils/echarts';
import { confirmDialog } from './UiFeedback';
import {
  Building2,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Database,
  Layers,
  Network,
  Plus,
  RefreshCw,
  Search,
  Send,
  Server,
  Users,
  X,
} from 'lucide-react';
import {
  deleteOrgBusinessSystemApi,
  dispatchSystemRiskToOpsApi,
  fetchOrgAssetNodeDetail,
  fetchOrgAssetTree,
  upsertOrgBusinessSystemApi,
  type OrgAssetNodeDetailResponse,
  type OrgAssetTreeResponse,
  type OrgBusinessSystemNode,
} from '../api';

interface OrgAssetTreeViewProps {
  initialSystemName?: string;
  onJumpToOpsCenter?: () => void;
}

const DJBH_STATUS_META: Record<string, { label: string; cls: string }> = {
  passed: { label: '已通过', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  testing: { label: '测评中', cls: 'bg-amber-50 text-amber-800 border-amber-200' },
  not_started: { label: '未测评', cls: 'bg-slate-100 text-slate-600 border-slate-200' },
  expired: { label: '已超期', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
};

const NETSEC_SUBTYPE_LABEL: Record<string, string> = {
  vuln: '漏洞',
  baseline: '基线',
  weak_password: '弱口令',
  high_risk_port: '高危端口',
  acl: 'ACL',
};

const SEV_BADGE: Record<string, string> = {
  critical: 'bg-rose-600 text-white',
  high: 'bg-orange-500 text-white',
  medium: 'bg-amber-100 text-amber-800',
  low: 'bg-slate-100 text-slate-600',
};

type AssetMapTab = 'hosts' | 'databases' | 'ports' | 'accounts';
type RiskPillarFilter = 'all' | 'djbh' | 'netsec' | 'datasec';

export const OrgAssetTreeView: React.FC<OrgAssetTreeViewProps> = ({
  initialSystemName = '',
  onJumpToOpsCenter,
}) => {
  const [tree, setTree] = useState<OrgAssetTreeResponse | null>(null);
  const [detail, setDetail] = useState<OrgAssetNodeDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [expandedOrgs, setExpandedOrgs] = useState<Record<string, boolean>>({});
  const [expandedDepts, setExpandedDepts] = useState<Record<string, boolean>>({});
  const [scope, setScope] = useState<{ org_name: string; dept_name: string; system_name: string }>({
    org_name: '',
    dept_name: '',
    system_name: initialSystemName,
  });

  // System execution view states
  const [assetTab, setAssetTab] = useState<AssetMapTab>('hosts');
  const [riskFilter, setRiskFilter] = useState<RiskPillarFilter>('all');
  const [dispatchBusyId, setDispatchBusyId] = useState<string | null>(null);

  // Add/Edit System modal
  const [modalOpen, setModalOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [form, setForm] = useState({
    id: '',
    org_name: '数智科技集团',
    dept_name: '核心交易与支付部',
    system_name: '',
    system_code: '',
    owner: '于灏',
    djbh_level: '三级',
    djbh_status: 'passed',
  });

  const trendChartRef = useRef<HTMLDivElement | null>(null);

  const loadTree = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetchOrgAssetTree();
      setTree(res);
      const nextOrgs: Record<string, boolean> = {};
      const nextDepts: Record<string, boolean> = {};
      for (const o of res.organizations) {
        nextOrgs[o.org_name] = true;
        for (const d of o.departments) {
          nextDepts[`${o.org_name}::${d.dept_name}`] = true;
        }
      }
      setExpandedOrgs((prev) => (Object.keys(prev).length ? prev : nextOrgs));
      setExpandedDepts((prev) => (Object.keys(prev).length ? prev : nextDepts));
    } catch (e) {
      setToast(`加载失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadDetail = useCallback(async (sc: { org_name: string; dept_name: string; system_name: string }) => {
    try {
      const res = await fetchOrgAssetNodeDetail(sc);
      setDetail(res);
    } catch {
      setDetail(null);
    }
  }, []);

  useEffect(() => {
    void loadTree();
  }, [loadTree]);

  useEffect(() => {
    if (initialSystemName && tree) {
      const found = tree.systems.find((s) => s.system_name === initialSystemName);
      if (found) {
        setScope({ org_name: found.org_name, dept_name: found.dept_name, system_name: found.system_name });
      }
    }
  }, [initialSystemName, tree]);

  useEffect(() => {
    void loadDetail(scope);
  }, [scope, loadDetail]);

  // Render dual-axis trend chart in Management Summary View
  useEffect(() => {
    if (!trendChartRef.current || detail?.perspective !== 'management') return;
    const trend = detail.management_summary?.trend || [];
    const chart = echarts.init(trendChartRef.current);
    chart.setOption({
      tooltip: { trigger: 'axis' },
      legend: { top: 0, right: 0, textStyle: { fontSize: 11, color: '#64748b' }, itemWidth: 10, itemHeight: 8 },
      grid: { left: 36, right: 38, top: 28, bottom: 22 },
      xAxis: {
        type: 'category',
        data: trend.map((t) => t.date),
        axisLine: { lineStyle: { color: '#e2e8f0' } },
        axisLabel: { fontSize: 10, color: '#64748b' },
      },
      yAxis: [
        {
          type: 'value',
          minInterval: 1,
          axisLabel: { fontSize: 10, color: '#64748b' },
          splitLine: { lineStyle: { color: '#f1f5f9' } },
        },
        {
          type: 'value',
          minInterval: 1,
          axisLabel: { fontSize: 10, color: '#2563eb' },
          splitLine: { show: false },
        },
      ],
      series: [
        {
          name: '周期新增',
          type: 'bar',
          barMaxWidth: 12,
          itemStyle: { color: '#f97316', borderRadius: [3, 3, 0, 0] },
          data: trend.map((t) => t.new_risks),
        },
        {
          name: '周期关闭',
          type: 'bar',
          barMaxWidth: 12,
          itemStyle: { color: '#10b981', borderRadius: [3, 3, 0, 0] },
          data: trend.map((t) => t.closed_risks),
        },
        {
          name: '未关闭存量',
          type: 'line',
          yAxisIndex: 1,
          smooth: true,
          symbolSize: 5,
          lineStyle: { width: 2, color: '#2563eb' },
          itemStyle: { color: '#2563eb' },
          data: trend.map((t) => t.open_backlog),
        },
      ],
    });
    const onResize = () => chart.resize();
    const ro = new ResizeObserver(onResize);
    ro.observe(trendChartRef.current);
    window.addEventListener('resize', onResize);
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', onResize);
      chart.dispose();
    };
  }, [detail]);

  const filteredOrgs = useMemo(() => {
    if (!tree) return [];
    const q = search.trim().toLowerCase();
    if (!q) return tree.organizations;
    return tree.organizations
      .map((o) => ({
        ...o,
        departments: o.departments
          .map((d) => ({
            ...d,
            systems: d.systems.filter(
              (s) =>
                s.system_name.toLowerCase().includes(q) ||
                s.dept_name.toLowerCase().includes(q) ||
                s.org_name.toLowerCase().includes(q)
            ),
          }))
          .filter((d) => d.systems.length > 0 || d.dept_name.toLowerCase().includes(q)),
      }))
      .filter((o) => o.departments.length > 0 || o.org_name.toLowerCase().includes(q));
  }, [tree, search]);

  const selectedSystem: OrgBusinessSystemNode | null = useMemo(() => {
    if (!scope.system_name || !tree) return null;
    return tree.systems.find((s) => s.system_name === scope.system_name) || null;
  }, [scope.system_name, tree]);

  const systemRisks = useMemo(() => {
    if (!detail) return [];
    const all = [
      ...(detail.risks_djbh || []).map((r) => ({ ...r, pillar: 'djbh' })),
      ...(detail.risks_netsec || []).map((r) => ({ ...r, pillar: 'netsec' })),
      ...(detail.risks_datasec || []).map((r) => ({ ...r, pillar: 'datasec' })),
    ];
    if (riskFilter === 'all') return all;
    return all.filter((r) => r.pillar === riskFilter);
  }, [detail, riskFilter]);

  const openEditSystem = (sys?: OrgBusinessSystemNode) => {
    if (sys) {
      setForm({
        id: sys.id,
        org_name: sys.org_name,
        dept_name: sys.dept_name,
        system_name: sys.system_name,
        system_code: sys.system_code,
        owner: sys.owner,
        djbh_level: sys.djbh_level,
        djbh_status: sys.djbh_status,
      });
    } else {
      setForm({
        id: '',
        org_name: scope.org_name || '数智科技集团',
        dept_name: scope.dept_name || '核心交易与支付部',
        system_name: '',
        system_code: '',
        owner: '运维负责人',
        djbh_level: '三级',
        djbh_status: 'testing',
      });
    }
    setModalOpen(true);
  };

  const handleSaveSystem = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.system_name.trim()) return;
    setSaving(true);
    try {
      const res = await upsertOrgBusinessSystemApi(form);
      setModalOpen(false);
      setToast(`已保存「${res.system.system_name}」`);
      await loadTree();
      setScope({
        org_name: res.system.org_name,
        dept_name: res.system.dept_name,
        system_name: res.system.system_name,
      });
    } catch (err) {
      setToast(`保存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteSystem = async (sys: OrgBusinessSystemNode) => {
    if (!(await confirmDialog(`确定移除「${sys.system_name}」？`, { danger: true }))) return;
    try {
      await deleteOrgBusinessSystemApi(sys.id);
      setToast(`已移除「${sys.system_name}」`);
      setScope({ org_name: sys.org_name, dept_name: sys.dept_name, system_name: '' });
      await loadTree();
    } catch (err) {
      setToast(`删除失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleDispatchRisk = async (r: { id: string; title: string; pillar: string; subtype: string; severity: string; owner: string }) => {
    setDispatchBusyId(r.id);
    try {
      const res = await dispatchSystemRiskToOpsApi({
        title: r.title,
        pillar: r.pillar,
        subtype: r.subtype,
        severity: r.severity,
        system_name: scope.system_name || selectedSystem?.system_name || '核心业务系统',
        dept_name: scope.dept_name || selectedSystem?.dept_name || '安全运营中心',
        owner: r.owner,
      });
      setToast(`已下发至运营中心（${res.item.item_no}），已自动匹配编排流程`);
      await loadDetail(scope);
    } catch (err) {
      setToast(`下发失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setDispatchBusyId(null);
    }
  };

  const mgmt = detail?.management_summary;
  const openDist = mgmt?.open_distribution;
  const distTotal = Math.max(1, openDist?.total_open || 0);

  return (
    <div className="space-y-3 text-xs">
      {toast && (
        <div className="px-4 py-2 rounded-lg bg-blue-50 border border-blue-200 text-blue-900 flex items-center justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="cursor-pointer font-bold">×</button>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3.5">
        {/* ==================== 左侧：极简三级树（组织 → 部门 → 应用系统） ==================== */}
        <div className="xl:col-span-3 bg-white rounded-xl border border-slate-200/80 shadow-2xs flex flex-col overflow-hidden">
          <div className="px-3 py-2.5 border-b border-slate-100 flex items-center justify-between gap-2">
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索组织 / 部门 / 系统"
                className="w-full pl-7 pr-2 py-1.5 rounded-lg border border-slate-200 text-xs focus:outline-none focus:border-blue-500"
              />
            </div>
            <button
              type="button"
              onClick={() => openEditSystem()}
              className="p-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white cursor-pointer shrink-0"
              title="新增系统"
            >
              <Plus className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => void loadTree()}
              className="p-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-600 cursor-pointer shrink-0"
              title="刷新"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>

          <div className="p-2 overflow-y-auto max-h-[680px] space-y-1">
            {/* Root All */}
            <button
              type="button"
              onClick={() => setScope({ org_name: '', dept_name: '', system_name: '' })}
              className={`w-full px-2.5 py-1.5 rounded-lg flex items-center justify-between text-left cursor-pointer ${
                !scope.org_name && !scope.dept_name && !scope.system_name
                  ? 'bg-blue-50 text-blue-800 font-bold border border-blue-200'
                  : 'hover:bg-slate-50 text-slate-700 font-semibold border border-transparent'
              }`}
            >
              <span className="inline-flex items-center gap-1.5 truncate">
                <Layers className="w-3.5 h-3.5 text-blue-600 shrink-0" />
                全部组织
              </span>
              {(tree?.compliance_summary.open_issues || 0) > 0 && (
                <span className="px-1.5 py-0.5 rounded-full bg-rose-50 text-rose-700 font-mono text-[10px] font-bold">
                  {tree?.compliance_summary.open_issues}
                </span>
              )}
            </button>

            {filteredOrgs.map((org) => {
              const orgOpen = expandedOrgs[org.org_name] !== false;
              const orgSelected = scope.org_name === org.org_name && !scope.dept_name && !scope.system_name;
              return (
                <div key={org.org_name} className="space-y-0.5">
                  <div
                    onClick={() => setScope({ org_name: org.org_name, dept_name: '', system_name: '' })}
                    className={`px-2 py-1.5 rounded-lg flex items-center justify-between gap-1 cursor-pointer ${
                      orgSelected
                        ? 'bg-blue-50 text-blue-800 font-bold border border-blue-200'
                        : 'hover:bg-slate-50 text-slate-800 font-semibold border border-transparent'
                    }`}
                  >
                    <div className="flex items-center gap-1 min-w-0">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setExpandedOrgs((p) => ({ ...p, [org.org_name]: !orgOpen }));
                        }}
                        className="p-0.5 text-slate-400 hover:text-slate-700 cursor-pointer"
                      >
                        {orgOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                      </button>
                      <Building2 className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
                      <span className="truncate">{org.org_name}</span>
                    </div>
                    {(org.high_risk_open || 0) > 0 && (
                      <span className="px-1.5 py-0.5 rounded-full bg-rose-50 text-rose-700 font-mono text-[10px] font-bold shrink-0">
                        {org.high_risk_open}
                      </span>
                    )}
                  </div>

                  {orgOpen && (
                    <div className="ml-3.5 pl-2 border-l border-slate-200 space-y-0.5">
                      {org.departments.map((dept) => {
                        const dKey = `${org.org_name}::${dept.dept_name}`;
                        const deptOpen = expandedDepts[dKey] !== false;
                        const deptSelected =
                          scope.org_name === org.org_name && scope.dept_name === dept.dept_name && !scope.system_name;
                        return (
                          <div key={dKey} className="space-y-0.5">
                            <div
                              onClick={() =>
                                setScope({ org_name: org.org_name, dept_name: dept.dept_name, system_name: '' })
                              }
                              className={`px-2 py-1.5 rounded-lg flex items-center justify-between gap-1 cursor-pointer ${
                                deptSelected
                                  ? 'bg-blue-50 text-blue-800 font-bold border border-blue-200'
                                  : 'hover:bg-slate-50 text-slate-700 font-medium border border-transparent'
                              }`}
                            >
                              <div className="flex items-center gap-1 min-w-0">
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setExpandedDepts((p) => ({ ...p, [dKey]: !deptOpen }));
                                  }}
                                  className="p-0.5 text-slate-400 hover:text-slate-700 cursor-pointer"
                                >
                                  {deptOpen ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                                </button>
                                <span className="truncate">{dept.dept_name}</span>
                              </div>
                              {(dept.high_risk_open || 0) > 0 && (
                                <span className="px-1.5 py-0.5 rounded-full bg-rose-50 text-rose-700 font-mono text-[10px] font-bold shrink-0">
                                  {dept.high_risk_open}
                                </span>
                              )}
                            </div>

                            {deptOpen && (
                              <div className="ml-3.5 pl-2 border-l border-slate-100 space-y-0.5">
                                {dept.systems.map((sys) => {
                                  const sysSelected = scope.system_name === sys.system_name;
                                  return (
                                    <button
                                      key={sys.id}
                                      type="button"
                                      onClick={() =>
                                        setScope({
                                          org_name: sys.org_name,
                                          dept_name: sys.dept_name,
                                          system_name: sys.system_name,
                                        })
                                      }
                                      className={`w-full px-2 py-1.5 rounded-lg flex items-center justify-between gap-1.5 text-left cursor-pointer ${
                                        sysSelected
                                          ? 'bg-blue-700 text-white font-semibold'
                                          : 'hover:bg-slate-50 text-slate-700'
                                      }`}
                                    >
                                      <span className="truncate flex-1">{sys.system_name}</span>
                                      {(sys.high_risk_open || 0) > 0 && (
                                        <span
                                          className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono font-bold shrink-0 ${
                                            sysSelected ? 'bg-rose-500 text-white' : 'bg-rose-50 text-rose-700'
                                          }`}
                                        >
                                          {sys.high_risk_open}
                                        </span>
                                      )}
                                    </button>
                                  );
                                })}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* ==================== 右侧：动态双视角（组织/部门管理汇总 vs 应用系统执行闭环） ==================== */}
        <div className="xl:col-span-9 space-y-3">
          {/* Breadcrumb */}
          <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <button
                type="button"
                onClick={() => setScope({ org_name: '', dept_name: '', system_name: '' })}
                className="text-blue-700 hover:underline font-semibold cursor-pointer"
              >
                全部组织
              </button>
              {scope.org_name && (
                <>
                  <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
                  <button
                    type="button"
                    onClick={() => setScope({ org_name: scope.org_name, dept_name: '', system_name: '' })}
                    className="text-blue-700 hover:underline font-semibold cursor-pointer"
                  >
                    {scope.org_name}
                  </button>
                </>
              )}
              {scope.dept_name && (
                <>
                  <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
                  <button
                    type="button"
                    onClick={() => setScope({ org_name: scope.org_name, dept_name: scope.dept_name, system_name: '' })}
                    className="text-blue-700 hover:underline font-semibold cursor-pointer"
                  >
                    {scope.dept_name}
                  </button>
                </>
              )}
              {scope.system_name && (
                <>
                  <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
                  <span className="font-bold text-slate-900">{scope.system_name}</span>
                  {selectedSystem && (
                    <span
                      className={`ml-1 px-1.5 py-0.5 rounded border text-[10px] font-semibold ${
                        (DJBH_STATUS_META[selectedSystem.djbh_status] || DJBH_STATUS_META.testing).cls
                      }`}
                    >
                      等保{selectedSystem.djbh_level} · {(DJBH_STATUS_META[selectedSystem.djbh_status] || DJBH_STATUS_META.testing).label}
                    </span>
                  )}
                </>
              )}
            </div>

            {selectedSystem && (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => openEditSystem(selectedSystem)}
                  className="px-2.5 py-1 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
                >
                  编辑
                </button>
                <button
                  type="button"
                  onClick={() => handleDeleteSystem(selectedSystem)}
                  className="px-2.5 py-1 rounded-lg border border-rose-200 text-rose-600 hover:bg-rose-50 font-semibold cursor-pointer"
                >
                  删除
                </button>
              </div>
            )}
          </div>

          {/* ==================== 视角 A：组织 / 部门管理汇总视角 ==================== */}
          {detail?.perspective !== 'system' && mgmt && (
            <>
              {/* 1. 顶部 4 项 KPI 卡片（统一格式：未处理/总数 · 解决率 · 同环比） */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                {[
                  {
                    label: '业务系统总数',
                    ratio: `${mgmt.kpis.systems.unhandled} / ${mgmt.kpis.systems.total}`,
                    sub: '风险系统 / 总数',
                    rate: `健康率 ${mgmt.kpis.systems.rate}%`,
                    delta: mgmt.kpis.systems.delta,
                    accent: 'border-l-blue-600',
                    numCls: 'text-slate-900',
                  },
                  {
                    label: '等保通过情况',
                    ratio: `${mgmt.kpis.djbh.passed} / ${mgmt.kpis.djbh.total}`,
                    sub: `未通过 ${mgmt.kpis.djbh.unhandled}`,
                    rate: `通过率 ${mgmt.kpis.djbh.rate}%`,
                    delta: mgmt.kpis.djbh.delta,
                    accent: 'border-l-emerald-600',
                    numCls: 'text-emerald-700',
                  },
                  {
                    label: '当前未闭环风险',
                    ratio: `${mgmt.kpis.open_risks.unhandled} / ${mgmt.kpis.open_risks.total}`,
                    sub: mgmt.kpis.open_risks.overdue > 0 ? `超期 ${mgmt.kpis.open_risks.overdue}` : '无超期',
                    overdueAlert: mgmt.kpis.open_risks.overdue > 0,
                    rate: `解决率 ${mgmt.kpis.open_risks.rate}%`,
                    delta: mgmt.kpis.open_risks.delta,
                    accent: 'border-l-rose-600',
                    numCls: 'text-rose-600',
                  },
                  {
                    label: '高危风险按期修复率',
                    ratio: `${mgmt.kpis.high_ontime.unhandled} / ${mgmt.kpis.high_ontime.total}`,
                    sub: '未修复 / 高危总数',
                    rate: `按期率 ${mgmt.kpis.high_ontime.rate}%`,
                    delta: mgmt.kpis.high_ontime.delta,
                    accent: 'border-l-amber-500',
                    numCls: 'text-slate-900',
                  },
                ].map((c) => (
                  <div
                    key={c.label}
                    className={`bg-white rounded-xl border border-slate-200/80 border-l-4 ${c.accent} px-3.5 py-3 shadow-2xs`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="text-[11px] font-semibold text-slate-500">{c.label}</span>
                      {(c as any).overdueAlert && (
                        <span className="px-1.5 py-0.5 rounded bg-rose-600 text-white text-[10px] font-bold">
                          {c.sub}
                        </span>
                      )}
                    </div>
                    <div className={`text-xl font-bold font-mono tabular-nums mt-1 ${c.numCls}`}>{c.ratio}</div>
                    <div className="mt-1.5 flex items-center justify-between text-[11px]">
                      <span className="font-semibold text-slate-700">{c.rate}</span>
                      <span className="font-mono text-slate-400">{c.delta}</span>
                    </div>
                  </div>
                ))}
              </div>

              {/* 2. 中部：双轴趋势图 + 三类未闭环风险占比 */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
                <div className="lg:col-span-8 bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs">
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
                    <span className="font-bold text-slate-900">风险变化趋势</span>
                    <span className="text-[10px] text-slate-400">左轴：新增/关闭（柱） · 右轴：未关闭存量（线）</span>
                  </div>
                  <div ref={trendChartRef} className="w-full h-48" />
                </div>

                <div className="lg:col-span-4 bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs flex flex-col justify-between">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-900">未闭环风险分布</span>
                    <span className="font-mono font-bold text-slate-700">{openDist?.total_open || 0}</span>
                  </div>
                  <div className="space-y-3 my-2">
                    {[
                      { label: '等保合规', count: openDist?.djbh || 0, bar: 'bg-emerald-600' },
                      { label: '网络安全', count: openDist?.netsec || 0, bar: 'bg-blue-600' },
                      { label: '数据安全', count: openDist?.datasec || 0, bar: 'bg-amber-500' },
                    ].map((row) => {
                      const pct = openDist?.total_open ? Math.round((row.count / distTotal) * 100) : 0;
                      return (
                        <div key={row.label} className="space-y-1">
                          <div className="flex items-center justify-between text-[11px]">
                            <span className="font-semibold text-slate-700">{row.label}</span>
                            <span className="font-mono font-bold text-slate-900">
                              {row.count} <span className="text-slate-400 font-normal">({pct}%)</span>
                            </span>
                          </div>
                          <div className="h-2 rounded-full bg-slate-100 overflow-hidden">
                            <div className={`h-full rounded-full ${row.bar}`} style={{ width: `${pct}%` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                  <div />
                </div>
              </div>

              {/* 3. 底部核心：业务系统治理矩阵表（按高危/超期降序，点击行直达系统执行视角） */}
              <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
                <div className="px-4 py-2.5 border-b border-slate-100 flex items-center justify-between">
                  <span className="font-bold text-slate-900">业务系统治理矩阵</span>
                  <span className="font-mono text-[11px] text-slate-500">{detail?.systems.length || 0} 个系统</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-100">
                      <tr>
                        <th className="py-2 px-3">系统名称</th>
                        <th className="py-2 px-3">等保状态</th>
                        <th className="py-2 px-3">等保问题</th>
                        <th className="py-2 px-3">网安风险（漏/基/弱/口）</th>
                        <th className="py-2 px-3">数安风险（风险/审计）</th>
                        <th className="py-2 px-3 w-32">处置进度</th>
                        <th className="py-2 px-3 text-right">超期数</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {(detail?.systems || []).map((sys) => {
                        const djbh = DJBH_STATUS_META[sys.djbh_status] || DJBH_STATUS_META.testing;
                        const djbhRes = sys.djbh_issues?.resolved || 0;
                        const djbhTot = sys.djbh_issues?.total || 0;
                        return (
                          <tr
                            key={sys.id}
                            onClick={() =>
                              setScope({
                                org_name: sys.org_name,
                                dept_name: sys.dept_name,
                                system_name: sys.system_name,
                              })
                            }
                            className="hover:bg-blue-50/50 cursor-pointer transition-colors"
                          >
                            <td className="py-2.5 px-3">
                              <div className="font-semibold text-blue-700 hover:underline">{sys.system_name}</div>
                              <div className="text-[10px] text-slate-400">{sys.dept_name} · {sys.owner}</div>
                            </td>
                            <td className="py-2.5 px-3">
                              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${djbh.cls}`}>
                                {sys.djbh_level}·{djbh.label}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 font-mono">
                              <span className="text-emerald-700 font-bold">{djbhRes}</span>
                              <span className="text-slate-400">/</span>
                              <span className="text-slate-800 font-bold">{djbhTot}</span>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[11px] text-slate-700">
                              {sys.netsec.vulns}/{sys.netsec.baselines}/{sys.netsec.weak_passwords}/{sys.netsec.high_risk_ports}
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[11px] text-slate-700">
                              {sys.datasec.data_risks}/{sys.datasec.audit_events}
                            </td>
                            <td className="py-2.5 px-3">
                              <div className="flex items-center gap-2">
                                <div className="flex-1 h-1.5 rounded-full bg-slate-100 overflow-hidden">
                                  <div
                                    className="h-full rounded-full bg-blue-600"
                                    style={{ width: `${sys.resolve_rate}%` }}
                                  />
                                </div>
                                <span className="font-mono text-[10px] font-bold text-slate-700 w-8 text-right">
                                  {sys.resolve_rate}%
                                </span>
                              </div>
                            </td>
                            <td className="py-2.5 px-3 text-right font-mono font-bold">
                              {(sys.overdue_count || 0) > 0 ? (
                                <span className="px-1.5 py-0.5 rounded bg-rose-600 text-white text-[10px]">
                                  {sys.overdue_count}
                                </span>
                              ) : (
                                <span className="text-slate-400">0</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}

          {/* ==================== 视角 B：应用系统执行视角（资产映射 + 风险处置闭环） ==================== */}
          {detail?.perspective === 'system' && (
            <>
              {/* 1. 轻量化资产映射 Tab（主机含中间件与组件包 / 数据库 / 端口 / 账号） */}
              <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
                <div className="px-3 py-2 border-b border-slate-100 flex flex-wrap items-center gap-1">
                  {(
                    [
                      [
                        'hosts',
                        `主机 (${detail.hosts.length})${detail.middlewares.length + detail.packages.length > 0 ? ` · ${detail.middlewares.length + detail.packages.length} 组件` : ''}`,
                        <Server className="w-3.5 h-3.5" />,
                      ],
                      ['databases', `数据库 (${detail.databases.length})`, <Database className="w-3.5 h-3.5" />],
                      ['ports', `端口 (${detail.ports.length})`, <Network className="w-3.5 h-3.5" />],
                      ['accounts', `账号 (${detail.accounts.length})`, <Users className="w-3.5 h-3.5" />],
                    ] as Array<[AssetMapTab, string, React.ReactNode]>
                  ).map(([k, label, icon]) => (
                    <button
                      key={k}
                      type="button"
                      onClick={() => setAssetTab(k)}
                      className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold cursor-pointer ${
                        assetTab === k ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                      }`}
                    >
                      {icon}
                      {label}
                    </button>
                  ))}
                </div>

                <div className="overflow-x-auto max-h-64 overflow-y-auto">
                  {assetTab === 'hosts' && (
                    <table className="w-full text-left border-collapse">
                      <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-100">
                        <tr>
                          <th className="py-2 px-3">主机名</th>
                          <th className="py-2 px-3">IP</th>
                          <th className="py-2 px-3">操作系统</th>
                          <th className="py-2 px-3">中间件 / 组件包</th>
                          <th className="py-2 px-3">负责人</th>
                          <th className="py-2 px-3">状态</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {detail.hosts.length === 0 ? (
                          <tr><td colSpan={6} className="py-6 text-center text-slate-400">暂无关联主机</td></tr>
                        ) : (
                          detail.hosts.map((h) => {
                            const hostMws = detail.middlewares.filter(
                              (c) => c.host === h.hostname || (h.ip_address && c.ip === h.ip_address)
                            );
                            const hostPkgs = detail.packages.filter(
                              (c) => c.host === h.hostname || (h.ip_address && c.ip === h.ip_address)
                            );
                            return (
                              <tr key={h.id} className="hover:bg-slate-50 align-top">
                                <td className="py-2 px-3 font-semibold text-slate-900 whitespace-nowrap">{h.hostname}</td>
                                <td className="py-2 px-3 font-mono text-slate-600 whitespace-nowrap">{h.ip_address || '-'}</td>
                                <td className="py-2 px-3 text-slate-600 whitespace-nowrap">{h.os_name || '-'}</td>
                                <td className="py-2 px-3">
                                  {hostMws.length === 0 && hostPkgs.length === 0 ? (
                                    <span className="text-slate-400 text-[11px]">-</span>
                                  ) : (
                                    <div className="flex flex-wrap gap-1">
                                      {hostMws.map((m, idx) => (
                                        <span
                                          key={`mw-${idx}-${m.name}`}
                                          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 border border-indigo-200/70 text-[10.5px] font-medium"
                                          title="中间件"
                                        >
                                          <span>{m.name}</span>
                                          {m.version && <span className="font-mono text-indigo-500">{m.version}</span>}
                                        </span>
                                      ))}
                                      {hostPkgs.map((p, idx) => (
                                        <span
                                          key={`pkg-${idx}-${p.name}`}
                                          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200/80 text-[10.5px] font-medium"
                                          title="组件包"
                                        >
                                          <span>{p.name}</span>
                                          {p.version && <span className="font-mono text-slate-500">{p.version}</span>}
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                </td>
                                <td className="py-2 px-3 text-slate-700 whitespace-nowrap">{h.owner || '-'}</td>
                                <td className="py-2 px-3 whitespace-nowrap">
                                  <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">
                                    {h.status || 'online'}
                                  </span>
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  )}

                  {assetTab === 'databases' && (
                    <table className="w-full text-left border-collapse">
                      <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-100">
                        <tr>
                          <th className="py-2 px-3">数据库</th>
                          <th className="py-2 px-3">引擎/版本</th>
                          <th className="py-2 px-3">地址:端口</th>
                          <th className="py-2 px-3">负责人</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {detail.databases.length === 0 ? (
                          <tr><td colSpan={4} className="py-6 text-center text-slate-400">暂无关联数据库</td></tr>
                        ) : (
                          detail.databases.map((d) => (
                            <tr key={d.id} className="hover:bg-slate-50">
                              <td className="py-2 px-3 font-semibold text-slate-900">{d.name}</td>
                              <td className="py-2 px-3 text-slate-600">{d.engine} {d.version}</td>
                              <td className="py-2 px-3 font-mono text-slate-600">{d.host}:{d.port}</td>
                              <td className="py-2 px-3 text-slate-700">{d.owner || '-'}</td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  )}

                  {assetTab === 'ports' && (
                    <table className="w-full text-left border-collapse">
                      <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-100">
                        <tr>
                          <th className="py-2 px-3">端口</th>
                          <th className="py-2 px-3">服务</th>
                          <th className="py-2 px-3">资产</th>
                          <th className="py-2 px-3">风险</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {detail.ports.length === 0 ? (
                          <tr><td colSpan={4} className="py-6 text-center text-slate-400">暂无端口记录</td></tr>
                        ) : (
                          detail.ports.map((p, i) => (
                            <tr key={`${p.host}-${p.port}-${i}`} className="hover:bg-slate-50">
                              <td className="py-2 px-3 font-mono font-bold text-slate-900">{p.port}</td>
                              <td className="py-2 px-3 text-slate-600">{p.protocol}/{p.service}</td>
                              <td className="py-2 px-3 font-mono text-slate-600">{p.host} ({p.ip})</td>
                              <td className="py-2 px-3">
                                {p.high_risk ? (
                                  <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 text-[10px] font-semibold">高危</span>
                                ) : (
                                  <span className="text-slate-400">常规</span>
                                )}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  )}

                  {assetTab === 'accounts' && (
                    <table className="w-full text-left border-collapse">
                      <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-100">
                        <tr>
                          <th className="py-2 px-3">账号</th>
                          <th className="py-2 px-3">类型</th>
                          <th className="py-2 px-3">权限</th>
                          <th className="py-2 px-3">状态</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {detail.accounts.length === 0 ? (
                          <tr><td colSpan={4} className="py-6 text-center text-slate-400">暂无关联账号</td></tr>
                        ) : (
                          detail.accounts.map((a, i) => (
                            <tr key={`${a.account}-${i}`} className="hover:bg-slate-50">
                              <td className="py-2 px-3 font-semibold text-slate-900">{a.account}</td>
                              <td className="py-2 px-3 text-slate-600">{a.type}</td>
                              <td className="py-2 px-3 text-slate-600">{a.privilege}</td>
                              <td className="py-2 px-3"><span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">{a.status}</span></td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>

              {/* 2. 风险处置闭环（合规 / 网安 / 数安 + 一键「下发处置」与「复测验收」） */}
              <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
                <div className="px-3.5 py-2.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
                  <span className="font-bold text-slate-900">风险处置闭环</span>
                  <div className="flex items-center gap-1">
                    {(
                      [
                        ['all', `全部 (${detail.risks_djbh.length + detail.risks_netsec.length + detail.risks_datasec.length})`],
                        ['djbh', `等保合规 (${detail.risks_djbh.length})`],
                        ['netsec', `网络安全 (${detail.risks_netsec.length})`],
                        ['datasec', `数据安全 (${detail.risks_datasec.length})`],
                      ] as Array<[RiskPillarFilter, string]>
                    ).map(([k, label]) => (
                      <button
                        key={k}
                        type="button"
                        onClick={() => setRiskFilter(k)}
                        className={`px-2.5 py-1 rounded-md text-[11px] font-semibold cursor-pointer ${
                          riskFilter === k ? 'bg-blue-700 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="overflow-x-auto max-h-80 overflow-y-auto">
                  <table className="w-full text-left border-collapse">
                    <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-100">
                      <tr>
                        <th className="py-2 px-3">风险项</th>
                        <th className="py-2 px-3">分类</th>
                        <th className="py-2 px-3">等级</th>
                        <th className="py-2 px-3">责任人</th>
                        <th className="py-2 px-3">状态</th>
                        <th className="py-2 px-3 text-right">操作</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {systemRisks.length === 0 ? (
                        <tr><td colSpan={6} className="py-8 text-center text-slate-400">暂无风险项</td></tr>
                      ) : (
                        systemRisks.map((r) => (
                          <tr key={`${r.pillar}-${r.id}`} className="hover:bg-slate-50">
                            <td className="py-2 px-3 font-semibold text-slate-900 max-w-xs truncate" title={r.title}>
                              {r.title}
                            </td>
                            <td className="py-2 px-3">
                              <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-medium">
                                {NETSEC_SUBTYPE_LABEL[r.subtype] || r.subtype}
                              </span>
                            </td>
                            <td className="py-2 px-3">
                              <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${SEV_BADGE[r.severity] || SEV_BADGE.high}`}>
                                {r.severity}
                              </span>
                            </td>
                            <td className="py-2 px-3 text-slate-700">{r.owner}</td>
                            <td className="py-2 px-3">
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                                  r.is_closed ? 'bg-emerald-50 text-emerald-700' : 'bg-amber-50 text-amber-800'
                                }`}
                              >
                                {r.is_closed ? '已闭环' : r.status}
                              </span>
                            </td>
                            <td className="py-2 px-3 text-right whitespace-nowrap space-x-1.5">
                              {!r.is_closed && !r.work_item_id && (
                                <button
                                  type="button"
                                  disabled={dispatchBusyId === r.id}
                                  onClick={() => handleDispatchRisk(r)}
                                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-blue-700 hover:bg-blue-800 text-white text-[10px] font-semibold cursor-pointer disabled:opacity-50"
                                >
                                  <Send className="w-2.5 h-2.5" />
                                  {dispatchBusyId === r.id ? '下发中' : '下发处置'}
                                </button>
                              )}
                              {onJumpToOpsCenter && (
                                <button
                                  type="button"
                                  onClick={onJumpToOpsCenter}
                                  className="inline-flex items-center gap-1 px-2 py-1 rounded border border-emerald-200 bg-emerald-50 hover:bg-emerald-100 text-emerald-700 text-[10px] font-semibold cursor-pointer"
                                >
                                  <CheckCircle2 className="w-2.5 h-2.5" />
                                  复测验收
                                </button>
                              )}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Add / Edit System Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveSystem}
            className="bg-white rounded-xl border border-slate-200 shadow-xl w-full max-w-md p-5 space-y-3 text-xs"
          >
            <div className="flex items-center justify-between border-b border-slate-100 pb-2">
              <span className="font-bold text-slate-900 text-sm">
                {form.id ? '编辑应用系统' : '新增应用系统'}
              </span>
              <button type="button" onClick={() => setModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">组织 *</label>
                <input required value={form.org_name} onChange={(e) => setForm({ ...form, org_name: e.target.value })} className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200" />
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">部门 *</label>
                <input required value={form.dept_name} onChange={(e) => setForm({ ...form, dept_name: e.target.value })} className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200" />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">应用系统 *</label>
                <input required value={form.system_name} onChange={(e) => setForm({ ...form, system_name: e.target.value })} className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200" />
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">负责人</label>
                <input value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200" />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">等保定级</label>
                <select value={form.djbh_level} onChange={(e) => setForm({ ...form, djbh_level: e.target.value })} className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white">
                  <option value="三级">等保三级</option>
                  <option value="二级">等保二级</option>
                  <option value="四级">等保四级</option>
                  <option value="一级">等保一级</option>
                  <option value="未定级">未定级</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">等保状态</label>
                <select value={form.djbh_status} onChange={(e) => setForm({ ...form, djbh_status: e.target.value })} className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white">
                  <option value="passed">已通过</option>
                  <option value="testing">测评中</option>
                  <option value="not_started">未测评</option>
                  <option value="expired">已超期</option>
                </select>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setModalOpen(false)} className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer">取消</button>
              <button type="submit" disabled={saving} className="px-4 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer disabled:opacity-50">
                {saving ? '保存中...' : '保存'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
