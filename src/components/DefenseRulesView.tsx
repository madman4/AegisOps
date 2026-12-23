import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  Copy,
  Edit3,
  Flame,
  History,
  Laptop,
  Plug,
  Plus,
  Power,
  RefreshCw,
  Search,
  Send,
  Shield,
  Trash2,
  X,
} from 'lucide-react';
import {
  checkDefensePolicyConflict,
  createDefenseConnector,
  createDefenseRule,
  deleteDefenseConnector,
  deleteDefenseRule,
  dispatchDefenseRules,
  fetchDefenseRules,
  fetchSecurityEvents,
  reclaimExpiredDefensePolicies,
  runDefensePolicyCanary,
  syncDefenseRulesFromAi,
  testDefenseConnector,
  updateDefenseConnector,
  updateDefenseRule,
  verifyDefensePolicyReadback,
  type DefenseProductConnector,
  type DefenseProductType,
  type DefenseRuleDispatchLog,
  type DefenseRuleItem,
  type DefenseRuleStatus,
  type DefenseRulesOverviewResponse,
  type SecurityEventItem,
  type SecurityEventSeverity,
} from '../api';

import { AiStudioView } from './AiStudioView';
import { RiskConfirmModal } from './RiskConfirmModal';

export type DefenseRulesSubTab = 'rules' | 'ai_studio' | 'connectors' | 'dispatches';

interface DefenseRulesViewProps {
  onOpenCveDetail: (cveId: string) => void;
  onJumpToAiStudio: () => void;
  onJumpToSecurityEvents: () => void;
  initialSubTab?: DefenseRulesSubTab;
  tabNonce?: number;
  initialAiCveId?: string;
  initialAiPoc?: string;
  operator?: string;
}

const PRODUCT_META: Record<
  DefenseProductType,
  { label: string; short: string; badge: string; icon: React.ReactNode; template: string }
> = {
  firewall: {
    label: '防火墙',
    short: 'FW',
    badge: 'bg-orange-50 text-orange-700 border-orange-200',
    icon: <Flame className="w-4 h-4 text-orange-500" />,
    template: 'permit tcp 10.20.1.10/32 10.10.2.20/32 eq 443 log comment "CHG-XXXX-YYYY"',
  },
  waf: {
    label: 'WAF',
    short: 'WAF',
    badge: 'bg-indigo-50 text-indigo-700 border-indigo-200',
    icon: <Shield className="w-4 h-4 text-indigo-500" />,
    template: 'SecRule REQUEST_URI "@contains /vulnerable" "id:920001,phase:1,deny,status:403,msg:\'Virtual Patch\'"',
  },
  edr: {
    label: 'EDR',
    short: 'EDR',
    badge: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    icon: <Laptop className="w-4 h-4 text-emerald-500" />,
    template: '{"rule":"custom_edr_detect","proc_name":["sh","bash"],"action":"alert_and_isolate","cve":"CVE-XXXX-YYYY"}',
  },
  siem_detection: {
    label: '安全事件检测模型',
    short: '检测模型',
    badge: 'bg-sky-50 text-sky-700 border-sky-200',
    icon: <Activity className="w-4 h-4 text-sky-500" />,
    template: 'title: Custom Detection Model\nlogsource:\n  category: webserver\ndetection:\n  selection:\n    status: 500\n  condition: selection\nlevel: high',
  },
};

const ACTION_LABELS: Record<string, string> = {
  allow: '放行',
  permit: '放行',
  block: '阻断',
  drop: '丢弃',
  virtual_patch: '虚拟补丁',
  alert: '告警',
  isolate: '隔离',
  rate_limit: '限流',
};

const STATUS_META: Record<DefenseRuleStatus, { label: string; cls: string }> = {
  deployed: { label: '生效中', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  draft: { label: '草稿/待发', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  disabled: { label: '已停用', cls: 'bg-slate-100 text-slate-600 border-slate-200' },
  failed: { label: '下发失败', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
};

const SEV_META: Record<SecurityEventSeverity, { label: string; cls: string }> = {
  critical: { label: '严重', cls: 'text-rose-700 bg-rose-50 border-rose-200' },
  high: { label: '高危', cls: 'text-orange-700 bg-orange-50 border-orange-200' },
  medium: { label: '中危', cls: 'text-amber-700 bg-amber-50 border-amber-200' },
  low: { label: '低危', cls: 'text-sky-700 bg-sky-50 border-sky-200' },
};

function fmtDate(val?: string | null) {
  if (!val) return '—';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function fmtTime(val?: string | null) {
  if (!val) return '—';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function expiryState(val?: string | null): 'expired' | 'soon' | 'ok' | 'none' {
  if (!val) return 'none';
  const ms = new Date(val).getTime();
  if (Number.isNaN(ms)) return 'none';
  const diff = ms - Date.now();
  if (diff < 0) return 'expired';
  if (diff <= 14 * 24 * 3600 * 1000) return 'soon';
  return 'ok';
}

export const DefenseRulesView: React.FC<DefenseRulesViewProps> = ({
  onOpenCveDetail,
  onJumpToAiStudio,
  onJumpToSecurityEvents,
  initialSubTab = 'rules',
  tabNonce = 0,
  initialAiCveId = '',
  initialAiPoc = '',
  operator = 'admin',
}) => {
  const [subTab, setSubTab] = useState<DefenseRulesSubTab>(initialSubTab);

  useEffect(() => {
    if (initialSubTab) setSubTab(initialSubTab);
  }, [initialSubTab, tabNonce]);
  const [data, setData] = useState<DefenseRulesOverviewResponse | null>(null);
  const [secEvents, setSecEvents] = useState<SecurityEventItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState('');

  // Filters & selection
  const [productFilter, setProductFilter] = useState<'all' | DefenseProductType>('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [ruleClassFilter, setRuleClassFilter] = useState<'all' | 'detection' | 'prevention'>('all');
  const [pendingDispatchIds, setPendingDispatchIds] = useState<string[] | null>(null);
  const [riskOnly, setRiskOnly] = useState(false);
  const [q, setQ] = useState('');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  // Rule modal
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<DefenseRuleItem | null>(null);
  const [ruleForm, setRuleForm] = useState({
    product_type: 'waf' as DefenseProductType,
    name: '',
    action: 'block',
    severity: 'high' as SecurityEventSeverity,
    target_scope: '全网默认策略组',
    connector_id: '',
    ticket_no: '',
    applicant: '',
    business_system: '',
    asset_refs: '',
    src_cidr: '',
    dst_cidr: '',
    dst_ports: '',
    protocol: 'tcp',
    policy_direction: 'inbound',
    policy_model: 'acl-first-match',
    expires_at: '',
    cve_id: '',
    event_id: '',
    event_title: '',
    rule_content: '',
    description: '',
  });

  // Connector modal
  const [connModalOpen, setConnModalOpen] = useState(false);
  const [editingConn, setEditingConn] = useState<DefenseProductConnector | null>(null);
  const [connForm, setConnForm] = useState({
    product_type: 'waf' as DefenseProductType,
    name: '',
    vendor: '',
    api_url: '',
    http_method: 'POST',
    auth_type: 'bearer',
    auth_header: 'Authorization',
    auth_secret: '',
    timeout_ms: 8000,
    enabled: true,
  });

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(''), 3200);
  };

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [res, evRes] = await Promise.all([
        fetchDefenseRules({
          product_type: productFilter !== 'all' ? productFilter : undefined,
          status: statusFilter !== 'all' ? statusFilter : undefined,
          risk_only: riskOnly || undefined,
          q: q.trim() || undefined,
        }),
        fetchSecurityEvents().catch(() => ({ items: [] as SecurityEventItem[] })),
      ]);
      setData(res);
      setSecEvents(evRes.items || []);
    } catch (e: any) {
      showToast(`加载失败：${e?.message || '网络异常'}`);
    } finally {
      setLoading(false);
    }
  }, [productFilter, statusFilter, riskOnly, q]);

  useEffect(() => {
    loadAll();
  }, [productFilter, statusFilter, riskOnly]);

  const rules = data?.items || [];
  const connectors = data?.connectors || [];
  const dispatches: DefenseRuleDispatchLog[] = data?.recent_dispatches || [];

  const allSelected = useMemo(
    () => rules.length > 0 && rules.every((r) => selectedIds.includes(r.id)),
    [rules, selectedIds]
  );

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleSelectAll = () => {
    if (allSelected) setSelectedIds([]);
    else setSelectedIds(rules.map((r) => r.id));
  };

  const handleDispatch = (ids: string[]) => {
    if (!ids.length) return;
    setPendingDispatchIds(ids);
  };

  const executeDispatchConfirmed = async () => {
    if (!pendingDispatchIds || !pendingDispatchIds.length) return;
    setBusy(true);
    try {
      const res = await dispatchDefenseRules({ rule_ids: pendingDispatchIds, operator });
      const okCnt = res.results.filter((r) => r.status !== 'failed').length;
      const failCnt = res.results.length - okCnt;
      setSelectedIds([]);
      setPendingDispatchIds(null);
      await loadAll();
      showToast(`下发完成：生效/校验就绪 ${okCnt} 条${failCnt ? `，失败 ${failCnt} 条` : ''}`);
    } catch (e: any) {
      showToast(`下发失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSyncAi = async () => {
    setBusy(true);
    try {
      const res = await syncDefenseRulesFromAi();
      await loadAll();
      showToast(`已从 AI 工坊同步：新增 ${res.imported} 条，跳过已存在 ${res.skipped} 条`);
    } catch (e: any) {
      showToast(`同步失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const openAddRule = () => {
    setEditingRule(null);
    const defaultType: DefenseProductType = productFilter !== 'all' ? productFilter : 'waf';
    setRuleForm({
      product_type: defaultType,
      name: '',
      action: defaultType === 'waf' ? 'virtual_patch' : defaultType === 'firewall' ? 'allow' : 'block',
      severity: 'high',
      target_scope: '全网默认策略组',
      connector_id: connectors.find((c) => c.product_type === defaultType)?.id || '',
      ticket_no: '',
      applicant: operator,
      business_system: '',
      asset_refs: '',
      src_cidr: defaultType === 'firewall' ? '10.20.1.10/32' : '',
      dst_cidr: defaultType === 'firewall' ? '10.10.2.20/32' : '',
      dst_ports: defaultType === 'firewall' ? '443' : '',
      protocol: 'tcp',
      policy_direction: 'inbound',
      policy_model: 'acl-first-match',
      expires_at: new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString().slice(0, 10),
      cve_id: '',
      event_id: '',
      event_title: '',
      rule_content: PRODUCT_META[defaultType].template,
      description: '',
    });
    setRuleModalOpen(true);
  };

  const openEditRule = (rule: DefenseRuleItem) => {
    setEditingRule(rule);
    setRuleForm({
      product_type: rule.product_type,
      name: rule.name,
      action: rule.action,
      severity: rule.severity,
      target_scope: rule.target_scope || '',
      connector_id: rule.connector_id || '',
      ticket_no: rule.ticket_no || '',
      applicant: rule.applicant || '',
      business_system: rule.business_system || '',
      asset_refs: rule.asset_refs || '',
      src_cidr: rule.src_cidr || '',
      dst_cidr: rule.dst_cidr || '',
      dst_ports: rule.dst_ports || '',
      protocol: rule.protocol || 'tcp',
      policy_direction: rule.policy_direction || 'inbound',
      policy_model: rule.policy_model || 'acl-first-match',
      expires_at: rule.expires_at ? String(rule.expires_at).slice(0, 10) : '',
      cve_id: rule.cve_id || '',
      event_id: rule.event_id || '',
      event_title: rule.event_title || '',
      rule_content: rule.rule_content,
      description: rule.description || '',
    });
    setRuleModalOpen(true);
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const payload = {
        ...ruleForm,
        expires_at: ruleForm.expires_at ? `${ruleForm.expires_at}T23:59:59Z` : null,
      };
      if (editingRule) {
        await updateDefenseRule(editingRule.id, payload);
        showToast('策略/规则已更新（版本号已递增并重新审计）');
      } else {
        await createDefenseRule({ ...payload, created_by: operator });
        showToast('策略/规则已创建并完成合规审计');
      }
      setRuleModalOpen(false);
      await loadAll();
    } catch (err: any) {
      showToast(`保存失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const openAddConn = () => {
    setEditingConn(null);
    setConnForm({
      product_type: productFilter !== 'all' ? productFilter : 'waf',
      name: '',
      vendor: '',
      api_url: '',
      http_method: 'POST',
      auth_type: 'bearer',
      auth_header: 'Authorization',
      auth_secret: '',
      timeout_ms: 8000,
      enabled: true,
    });
    setConnModalOpen(true);
  };

  const openEditConn = (conn: DefenseProductConnector) => {
    setEditingConn(conn);
    setConnForm({
      product_type: conn.product_type,
      name: conn.name,
      vendor: conn.vendor || '',
      api_url: conn.api_url || '',
      http_method: conn.http_method || 'POST',
      auth_type: conn.auth_type || 'bearer',
      auth_header: conn.auth_header || 'Authorization',
      auth_secret: '',
      timeout_ms: conn.timeout_ms || 8000,
      enabled: conn.enabled,
    });
    setConnModalOpen(true);
  };

  const handleSaveConn = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      if (editingConn) {
        await updateDefenseConnector(editingConn.id, connForm);
        showToast('已更新产品 API 连接器');
      } else {
        await createDefenseConnector(connForm);
        showToast('已新增产品 API 连接器');
      }
      setConnModalOpen(false);
      await loadAll();
    } catch (err: any) {
      showToast(`保存失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080';

  return (
    <div className="space-y-3">
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 px-3.5 py-2 rounded-lg bg-slate-900 text-white text-xs font-medium shadow-lg">
          {toast}
        </div>
      )}

      {/* 4 Product Statistics Cards: Total / Active / Risk / Linked CVEs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        {(['firewall', 'waf', 'edr', 'siem_detection'] as DefenseProductType[]).map((pt) => {
          const meta = PRODUCT_META[pt];
          const b = data?.stats?.[pt] || {
            total: 0,
            deployed: 0,
            draft: 0,
            disabled: 0,
            failed: 0,
            risk_count: 0,
            expired_count: 0,
            linked_cves: 0,
            linked_events: 0,
          };
          const active = productFilter === pt;
          return (
            <button
              key={pt}
              onClick={() => {
                setProductFilter(active ? 'all' : pt);
                setSubTab('rules');
              }}
              className={`bg-white rounded-xl border p-3.5 text-left transition-all cursor-pointer ${
                active ? 'border-indigo-500 ring-2 ring-indigo-100' : 'border-slate-200/80 hover:border-indigo-300'
              }`}
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="w-7 h-7 rounded-lg bg-slate-50 border border-slate-200/80 flex items-center justify-center">
                    {meta.icon}
                  </span>
                  <span className="text-xs font-bold text-slate-800">{meta.label}</span>
                </div>
                <div className="text-right">
                  <div className="text-xl font-extrabold text-slate-900 tabular-nums leading-none">{b.total}</div>
                  <div className="text-[10px] text-slate-400">总条数</div>
                </div>
              </div>
              <div className="mt-2.5 pt-2 border-t border-slate-100 grid grid-cols-3 gap-1 text-[11px]">
                <div>
                  <span className="text-slate-400">生效 </span>
                  <b className="text-emerald-600 tabular-nums">{b.deployed}</b>
                </div>
                <div>
                  <span className="text-slate-400">风险 </span>
                  <b className={`tabular-nums ${b.risk_count > 0 ? 'text-rose-600' : 'text-slate-500'}`}>
                    {b.risk_count}
                  </b>
                </div>
                <div>
                  <span className="text-slate-400">CVE </span>
                  <b className="text-indigo-600 tabular-nums">{b.linked_cves}</b>
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {/* 7-Stage Policy Lifecycle & Detection vs Prevention Distinction Banner */}
      <RiskConfirmModal
        open={Boolean(pendingDispatchIds && pendingDispatchIds.length > 0)}
        title="策略下发二次风险确认"
        description={`即将向安全防护设备下发 ${pendingDispatchIds?.length || 0} 条策略规则。若未完成冲突检测或灰度测试，可能导致生产业务误拦截或访问中断。`}
        impactItems={[
          '请确认已对该策略执行「冲突检测」与「灰度演练」',
          '生产阻断类策略 (Prevention Rules) 生效后请立即执行「状态回读」核验',
          '本次下发将写入统一平台审计日志，异常时可通过版本历史回滚',
        ]}
        confirmLabel="确认风险并下发策略"
        busy={busy}
        onCancel={() => setPendingDispatchIds(null)}
        onConfirm={executeDispatchConfirmed}
      />
      <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-bold text-slate-900 mr-1">规则类型区分：</span>
            {(
              [
                ['all', '全部规则'],
                ['detection', 'Detection Rules（检测规则 · 识别异常/行为）'],
                ['prevention', 'Prevention Rules（防护规则 · WAF/FW/EDR 阻断）'],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => {
                  setRuleClassFilter(k);
                  if (k === 'detection') setProductFilter('siem_detection');
                  else if (k === 'prevention') setProductFilter('all');
                  else setProductFilter('all');
                }}
                className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                  ruleClassFilter === k ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <span className="text-[11px] text-slate-400">检测与防护统一管理，执行逻辑与效果评估严格分离</span>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-7 gap-1.5 text-[11px]">
          {[
            ['1. 策略创建', '模板 / 人工 / AI生成'],
            ['2. 策略审核', '风险评估 / 冲突 / 审批'],
            ['3. 策略测试', '模拟验证 / 灰度测试'],
            ['4. 策略发布', 'API 下发 / 批量发布'],
            ['5. 策略监控', '回读生效 / 执行效果'],
            ['6. 策略回收', '过期检查 / 自动撤销'],
            ['7. 策略审计', '变更留痕 / 版本责任人'],
          ].map(([title, desc]) => (
            <div key={title} className="rounded-lg bg-slate-50 border border-slate-200/80 px-2.5 py-1.5">
              <div className="font-bold text-slate-800">{title}</div>
              <div className="text-[10px] text-slate-500 mt-0.5">{desc}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Sub-Tabs & Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-white border border-slate-200/80 rounded-xl px-3.5 py-2.5">
        <div className="flex items-center gap-1.5 flex-wrap">
          <button
            onClick={() => setSubTab('rules')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer ${
              subTab === 'rules' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <Shield className="w-3.5 h-3.5" />
            规则库
          </button>
          <button
            onClick={() => setSubTab('ai_studio')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer ${
              subTab === 'ai_studio' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <Bot className="w-3.5 h-3.5" />
            AI规则工坊
          </button>
          <button
            onClick={() => setSubTab('connectors')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer ${
              subTab === 'connectors' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <Plug className="w-3.5 h-3.5" />
            API配置 ({data?.stats?.summary.connectors_configured ?? 0}/{data?.stats?.summary.connectors_total ?? 0})
          </button>
          <button
            onClick={() => setSubTab('dispatches')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer ${
              subTab === 'dispatches' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            <History className="w-3.5 h-3.5" />
            下发审计记录
          </button>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            onClick={handleSyncAi}
            disabled={busy}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-50 hover:bg-slate-100 border border-slate-200 text-xs font-medium text-slate-700 cursor-pointer"
          >
            <Bot className="w-3.5 h-3.5 text-indigo-600" />
            从AI工坊同步
          </button>
          <button
            onClick={async () => {
              setBusy(true);
              try {
                const res = await reclaimExpiredDefensePolicies();
                setToast(`已自动回收过期策略 ${res.reclaimed} 条`);
                await loadAll();
              } finally {
                setBusy(false);
              }
            }}
            disabled={busy}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-amber-50 hover:bg-amber-100 border border-amber-200 text-xs font-medium text-amber-800 cursor-pointer"
          >
            回收过期策略
          </button>
          {selectedIds.length === 1 && (
            <>
              <button
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await checkDefensePolicyConflict(selectedIds[0]);
                    setToast(`冲突检测完成：发现 ${res.conflicts.length} 项问题`);
                    await loadAll();
                  } finally {
                    setBusy(false);
                  }
                }}
                disabled={busy}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-xs font-semibold text-slate-700 cursor-pointer"
              >
                冲突检测
              </button>
              <button
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await runDefensePolicyCanary(selectedIds[0]);
                    setToast(`灰度演练通过：命中 ${res.simulation.matched_samples} 条样本`);
                    await loadAll();
                  } finally {
                    setBusy(false);
                  }
                }}
                disabled={busy}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-xs font-semibold text-indigo-700 cursor-pointer"
              >
                灰度演练
              </button>
              <button
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await verifyDefensePolicyReadback(selectedIds[0]);
                    setToast(`策略状态回读完成：${res.readback_status}`);
                    await loadAll();
                  } finally {
                    setBusy(false);
                  }
                }}
                disabled={busy}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-50 hover:bg-emerald-100 text-xs font-semibold text-emerald-700 cursor-pointer"
              >
                状态回读
              </button>
            </>
          )}
          {selectedIds.length > 0 && (
            <button
              onClick={() => handleDispatch(selectedIds)}
              disabled={busy}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" />
              批量下发 ({selectedIds.length})
            </button>
          )}
          <button
            onClick={subTab === 'connectors' ? openAddConn : openAddRule}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            {subTab === 'connectors' ? '新增API配置' : '新增规则'}
          </button>
          <button
            onClick={loadAll}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs text-slate-700 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
        </div>
      </div>

      {subTab === 'ai_studio' && (
        <AiStudioView
          embedded
          initialCveId={initialAiCveId}
          initialPoc={initialAiPoc}
          onRulePublished={() => {
            loadAll();
            showToast('AI 规则已发布至防护规则中心，可切换至「规则库与集中下发」审核下发');
          }}
        />
      )}

      {subTab === 'rules' && (
        <div className="bg-white border border-slate-200/80 rounded-xl overflow-hidden">
          <div className="px-3.5 py-2.5 border-b border-slate-100 flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 flex-wrap">
              {(['all', 'firewall', 'waf', 'edr', 'siem_detection'] as const).map((k) => (
                <button
                  key={k}
                  onClick={() => setProductFilter(k)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer ${
                    productFilter === k ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  }`}
                >
                  {k === 'all' ? '全部产品' : PRODUCT_META[k].label}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setRiskOnly((v) => !v)}
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-semibold border cursor-pointer ${
                riskOnly
                  ? 'bg-rose-600 text-white border-rose-600'
                  : 'bg-rose-50 text-rose-700 border-rose-200 hover:bg-rose-100'
              }`}
            >
              <AlertTriangle className="w-3 h-3" /> 仅看风险策略 ({data?.stats?.summary.risk_count ?? 0})
            </button>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-2.5 py-1 text-xs bg-slate-50 border border-slate-200 rounded-md"
            >
              <option value="all">全部状态</option>
              <option value="deployed">生效中</option>
              <option value="draft">草稿/待发</option>
              <option value="failed">下发失败</option>
              <option value="disabled">已停用</option>
            </select>
            <div className="relative flex-1 min-w-[200px] ml-auto">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && loadAll()}
                placeholder="搜索编号、名称、申请单号、业务系统、CVE..."
                className="w-full pl-8 pr-3 py-1 text-xs bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:bg-white focus:border-indigo-500"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-slate-50 border-b border-slate-200/80 text-[11px] text-slate-500 font-semibold">
                <tr>
                  <th className="px-3 py-2 w-8">
                    <input type="checkbox" checked={allSelected} onChange={toggleSelectAll} />
                  </th>
                  <th className="px-3 py-2">策略名称 / 编号 / 版本</th>
                  <th className="px-3 py-2">策略申请单 / 业务资产</th>
                  <th className="px-3 py-2">关联漏洞(CVE) / 事件</th>
                  <th className="px-3 py-2">动作 / 风险审计</th>
                  <th className="px-3 py-2">创建 / 下发 / 到期时间</th>
                  <th className="px-3 py-2">状态</th>
                  <th className="px-3 py-2 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {rules.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-10 text-center text-slate-400">
                      暂无匹配防护策略
                    </td>
                  </tr>
                ) : (
                  rules.map((r) => {
                    const pm = PRODUCT_META[r.product_type] || PRODUCT_META.siem_detection;
                    const sm = STATUS_META[r.status] || STATUS_META.draft;
                    const svm = SEV_META[r.severity] || SEV_META.high;
                    const flags = Array.isArray(r.risk_flags_json) ? r.risk_flags_json : [];
                    const expSt = expiryState(r.expires_at);
                    return (
                      <tr key={r.id} className="hover:bg-slate-50/70 align-top">
                        <td className="px-3 py-2.5">
                          <input
                            type="checkbox"
                            checked={selectedIds.includes(r.id)}
                            onChange={() => toggleSelect(r.id)}
                          />
                        </td>
                        <td className="px-3 py-2.5 max-w-[260px]">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${pm.badge}`}>
                              {pm.short}
                            </span>
                            <span className="font-mono text-[10px] text-slate-500 font-bold">{r.id.startsWith('dr_seed_') && '【预置样例】'}{r.rule_code}</span>
                            <span className="px-1 py-0.2 rounded bg-slate-100 font-mono text-[10px] text-slate-600">
                              v{r.version}
                            </span>
                          </div>
                          <div className="font-semibold text-slate-900 mt-1 leading-snug">{r.name}</div>
                          {r.product_type === 'firewall' && (r.src_cidr || r.dst_cidr) && (
                            <div className="font-mono text-[10px] text-slate-500 mt-0.5">
                              {r.src_cidr || 'any'} → {r.dst_cidr || 'any'} :{r.dst_ports || 'any'}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2.5 max-w-[190px]">
                          <div className="font-mono text-[11px] font-semibold text-indigo-700">
                            {r.ticket_no || '—'}
                          </div>
                          <div className="text-[10px] text-slate-600 truncate">{r.business_system || r.target_scope}</div>
                          {r.asset_refs && <div className="text-[10px] font-mono text-slate-400 truncate">{r.asset_refs}</div>}
                        </td>
                        <td className="px-3 py-2.5 max-w-[210px]">
                          <div className="flex flex-wrap gap-1">
                            {r.cve_id ? (
                              <button
                                onClick={() => onOpenCveDetail(r.cve_id)}
                                className="px-1.5 py-0.5 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-mono text-[10px] font-bold cursor-pointer"
                                title={r.cve_title || '查看漏洞详情'}
                              >
                                {r.cve_id}
                              </button>
                            ) : (
                              <span className="text-[10px] text-slate-400">未关联CVE</span>
                            )}
                          </div>
                          {r.event_title && (
                            <button
                              onClick={onJumpToSecurityEvents}
                              className="text-[10px] text-sky-700 hover:underline mt-0.5 block truncate max-w-full text-left cursor-pointer"
                            >
                              事件：{r.event_title}
                            </button>
                          )}
                        </td>
                        <td className="px-3 py-2.5 max-w-[200px]">
                          <div className="flex items-center gap-1 flex-wrap">
                            <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-medium">
                              {ACTION_LABELS[r.action] || r.action}
                            </span>
                            <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${svm.cls}`}>
                              {svm.label}
                            </span>
                          </div>
                          {flags.length > 0 ? (
                            <div className="mt-1 flex flex-wrap gap-1">
                              {flags.slice(0, 2).map((fl, i) => (
                                <span
                                  key={i}
                                  title={fl.message}
                                  className="px-1.5 py-0.5 rounded bg-rose-50 border border-rose-200 text-rose-700 text-[10px] font-medium truncate max-w-[180px]"
                                >
                                  {fl.message}
                                </span>
                              ))}
                              {flags.length > 2 && (
                                <span className="text-[10px] text-rose-600 font-semibold">+{flags.length - 2}项</span>
                              )}
                            </div>
                          ) : (
                            <div className="mt-1 text-[10px] text-emerald-700 font-medium">合规无风险</div>
                          )}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[10px] whitespace-nowrap space-y-0.5 text-slate-600">
                          <div>
                            <span className="text-slate-400">创建 </span>
                            {fmtDate(r.created_at)}
                          </div>
                          <div>
                            <span className="text-slate-400">下发 </span>
                            {fmtTime(r.last_dispatched_at)}
                          </div>
                          <div
                            className={
                              expSt === 'expired'
                                ? 'text-rose-600 font-bold'
                                : expSt === 'soon'
                                ? 'text-amber-600 font-bold'
                                : ''
                            }
                          >
                            <span className="text-slate-400 font-normal">到期 </span>
                            {fmtDate(r.expires_at)}
                            {expSt === 'expired' ? ' (过期)' : expSt === 'soon' ? ' (临期)' : ''}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap">
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${sm.cls}`}>
                            {sm.label}
                          </span>
                          <div className="text-[10px] text-slate-500 mt-0.5">{r.connector_name || '默认预留接口'}</div>
                        </td>
                        <td className="px-3 py-2.5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            <button
                              disabled={busy}
                              onClick={() => handleDispatch([r.id])}
                              className="px-2 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-semibold cursor-pointer"
                            >
                              下发
                            </button>
                            <button
                              onClick={async () => {
                                await updateDefenseRule(r.id, {
                                  status: r.status === 'disabled' ? 'deployed' : 'disabled',
                                });
                                await loadAll();
                              }}
                              className="p-1.5 rounded hover:bg-slate-100 text-slate-500 cursor-pointer"
                              title={r.status === 'disabled' ? '启用' : '停用'}
                            >
                              <Power className="w-3.5 h-3.5" />
                            </button>
                            <button
                              onClick={() => openEditRule(r)}
                              className="p-1.5 rounded hover:bg-slate-100 text-slate-500 cursor-pointer"
                              title="编辑"
                            >
                              <Edit3 className="w-3.5 h-3.5" />
                            </button>
                            <button
                              onClick={async () => {
                                await deleteDefenseRule(r.id);
                                await loadAll();
                                showToast('已删除规则');
                              }}
                              className="p-1.5 rounded hover:bg-rose-50 text-slate-400 hover:text-rose-600 cursor-pointer"
                              title="删除"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'connectors' && (
        <div className="space-y-3">
          <div className="bg-indigo-50/70 border border-indigo-200/80 rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div>
              <span className="font-bold text-indigo-800">外部产品拉取接口（预留）：</span>
              <code className="font-mono text-indigo-700 ml-1">
                {origin}/api/defense-rules/export?product_type=waf&status=deployed
              </code>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() =>
                  navigator.clipboard
                    ?.writeText(`${origin}/api/defense-rules/export?product_type=waf&status=deployed`)
                    .then(() => showToast('已复制规则导出接口'))
                }
                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-white border border-indigo-200 text-indigo-700 text-[11px] font-medium cursor-pointer"
              >
                <Copy className="w-3 h-3" /> 复制地址
              </button>
              <button
                onClick={onJumpToAiStudio}
                className="text-[11px] font-semibold text-indigo-700 hover:underline cursor-pointer"
              >
                前往 AI 规则工坊 →
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
            {connectors.map((c) => {
              const pm = PRODUCT_META[c.product_type] || PRODUCT_META.siem_detection;
              return (
                <div key={c.id} className="bg-white border border-slate-200/80 rounded-xl p-4 space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${pm.badge}`}>{pm.short}</span>
                        <span className="text-sm font-bold text-slate-900">{c.name}</span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                            c.is_configured ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-600'
                          }`}
                        >
                          {c.is_configured ? '已配置API' : '预留接口'}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500 mt-1">
                        厂商：{c.vendor || '通用'} · 方法：<code className="font-mono">{c.http_method}</code> · 认证：{c.auth_type}
                        {c.has_secret ? ` (${c.auth_secret_masked})` : ''}
                      </div>
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        onClick={() => openEditConn(c)}
                        className="p-1.5 rounded hover:bg-slate-100 text-slate-500 cursor-pointer"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={async () => {
                          await deleteDefenseConnector(c.id);
                          await loadAll();
                          showToast('已删除连接器');
                        }}
                        className="p-1.5 rounded hover:bg-rose-50 text-slate-400 hover:text-rose-600 cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  <div className="text-[11px] font-mono bg-slate-50 border border-slate-200/70 rounded-lg px-2.5 py-1.5 text-slate-700 truncate">
                    {c.api_url || '（尚未填写远端 API 地址，当前下发执行预留校验）'}
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-slate-500">
                    <span className="truncate">{c.last_test_message || '未测试'}</span>
                    <button
                      disabled={busy}
                      onClick={async () => {
                        setBusy(true);
                        try {
                          const r = await testDefenseConnector(c.id);
                          await loadAll();
                          showToast(r.message);
                        } finally {
                          setBusy(false);
                        }
                      }}
                      className="shrink-0 px-2.5 py-1 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer"
                    >
                      连通测试
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {subTab === 'dispatches' && (
        <div className="bg-white border border-slate-200/80 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-slate-50 border-b border-slate-200/80 text-[11px] text-slate-500 font-semibold">
                <tr>
                  <th className="px-3 py-2">时间</th>
                  <th className="px-3 py-2">产品</th>
                  <th className="px-3 py-2">规则 / CVE</th>
                  <th className="px-3 py-2">连接器 / 模式</th>
                  <th className="px-3 py-2">状态 / HTTP</th>
                  <th className="px-3 py-2">返回摘要</th>
                  <th className="px-3 py-2">操作人</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {dispatches.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                      暂无下发审计记录
                    </td>
                  </tr>
                ) : (
                  dispatches.map((d) => (
                    <tr key={d.id} className="hover:bg-slate-50/60">
                      <td className="px-3 py-2 font-mono text-[11px] whitespace-nowrap">{fmtTime(d.dispatched_at)}</td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${(PRODUCT_META[d.product_type] || PRODUCT_META.siem_detection).badge}`}>
                          {(PRODUCT_META[d.product_type] || PRODUCT_META.siem_detection).short}
                        </span>
                      </td>
                      <td className="px-3 py-2 max-w-[220px]">
                        <div className="font-mono text-[10px] text-slate-500">{d.rule_code}</div>
                        <div className="truncate font-medium text-slate-800">{d.rule_name}</div>
                        {d.cve_id && <span className="font-mono text-[10px] text-indigo-600">{d.cve_id}</span>}
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <div className="text-slate-800">{d.connector_name}</div>
                        <div className="text-[10px] text-slate-400">{d.dispatch_mode === 'api_push' ? '真实API推送' : '预留校验'}</div>
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                            d.status === 'failed' ? 'bg-rose-50 text-rose-700' : 'bg-emerald-50 text-emerald-700'
                          }`}
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          {d.status}
                          {d.http_status ? ` · ${d.http_status}` : ''}
                        </span>
                        <div className="text-[10px] text-slate-400 font-mono">{d.latency_ms}ms</div>
                      </td>
                      <td className="px-3 py-2 max-w-[280px] truncate text-[11px] text-slate-600">{d.response_preview}</td>
                      <td className="px-3 py-2 text-[11px] text-slate-500">{d.operator}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Rule Modal with Full Lifecycle & Firewall 5-Tuple Fields */}
      {ruleModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveRule}
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-2xl p-5 space-y-3 max-h-[90vh] overflow-y-auto"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">
                {editingRule ? `编辑防护策略 (${editingRule.rule_code} · v${editingRule.version})` : '新增防护策略 / 规则'}
              </h3>
              <button type="button" onClick={() => setRuleModalOpen(false)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">产品类型</span>
                <select
                  value={ruleForm.product_type}
                  onChange={(e) => {
                    const pt = e.target.value as DefenseProductType;
                    setRuleForm((p) => ({
                      ...p,
                      product_type: pt,
                      connector_id: connectors.find((c) => c.product_type === pt)?.id || '',
                    }));
                  }}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                >
                  {(['firewall', 'waf', 'edr', 'siem_detection'] as DefenseProductType[]).map((pt) => (
                    <option key={pt} value={pt}>
                      {PRODUCT_META[pt].label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">目标连接器</span>
                <select
                  value={ruleForm.connector_id}
                  onChange={(e) => setRuleForm((p) => ({ ...p, connector_id: e.target.value }))}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                >
                  <option value="">自动匹配同产品连接器</option>
                  {connectors.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name}
                    </option>
                  ))}
                </select>
              </label>
              <label className="col-span-2 space-y-1">
                <span className="text-slate-600 font-medium">策略/规则名称 *</span>
                <input
                  required
                  value={ruleForm.name}
                  onChange={(e) => setRuleForm((p) => ({ ...p, name: e.target.value }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>

              {/* Lifecycle & Policy Request Metadata */}
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">策略申请流程单号</span>
                <input
                  value={ruleForm.ticket_no}
                  onChange={(e) => setRuleForm((p) => ({ ...p, ticket_no: e.target.value }))}
                  placeholder="例如：CHG-2026-0812"
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">申请人</span>
                <input
                  value={ruleForm.applicant}
                  onChange={(e) => setRuleForm((p) => ({ ...p, applicant: e.target.value }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">关联业务系统</span>
                <input
                  value={ruleForm.business_system}
                  onChange={(e) => setRuleForm((p) => ({ ...p, business_system: e.target.value }))}
                  placeholder="例如：订单交易系统"
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">策略到期时间</span>
                <input
                  type="date"
                  value={ruleForm.expires_at}
                  onChange={(e) => setRuleForm((p) => ({ ...p, expires_at: e.target.value }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              </label>
              <label className="col-span-2 space-y-1">
                <span className="text-slate-600 font-medium">关联资产（主机名或 IP，逗号分隔，异动时自动触发 ACL 审计）</span>
                <input
                  value={ruleForm.asset_refs}
                  onChange={(e) => setRuleForm((p) => ({ ...p, asset_refs: e.target.value }))}
                  placeholder="例如：order-db-prod-01,10.10.2.15"
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              </label>

              {/* Firewall 5-Tuple Fields */}
              {ruleForm.product_type === 'firewall' && (
                <>
                  <label className="space-y-1">
                    <span className="text-slate-600 font-medium">源地址 (CIDR/IP)</span>
                    <input
                      value={ruleForm.src_cidr}
                      onChange={(e) => setRuleForm((p) => ({ ...p, src_cidr: e.target.value }))}
                      placeholder="10.20.1.10/32 或 0.0.0.0/0"
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-slate-600 font-medium">目的地址 (CIDR/IP)</span>
                    <input
                      value={ruleForm.dst_cidr}
                      onChange={(e) => setRuleForm((p) => ({ ...p, dst_cidr: e.target.value }))}
                      placeholder="10.10.2.20/32"
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-slate-600 font-medium">目的端口</span>
                    <input
                      value={ruleForm.dst_ports}
                      onChange={(e) => setRuleForm((p) => ({ ...p, dst_ports: e.target.value }))}
                      placeholder="443 或 80,443 或 any"
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-slate-600 font-medium">协议 / 策略模型</span>
                    <div className="flex gap-1.5">
                      <select
                        value={ruleForm.protocol}
                        onChange={(e) => setRuleForm((p) => ({ ...p, protocol: e.target.value }))}
                        className="w-24 px-2 py-1.5 border border-slate-200 rounded-lg"
                      >
                        <option value="tcp">TCP</option>
                        <option value="udp">UDP</option>
                        <option value="any">ANY</option>
                      </select>
                      <select
                        value={ruleForm.policy_model}
                        onChange={(e) => setRuleForm((p) => ({ ...p, policy_model: e.target.value }))}
                        className="flex-1 px-2 py-1.5 border border-slate-200 rounded-lg"
                      >
                        <option value="acl-first-match">ACL首条匹配</option>
                        <option value="application-form">策略申请单</option>
                        <option value="sg-union">云安全组</option>
                      </select>
                    </div>
                  </label>
                </>
              )}

              <label className="space-y-1">
                <span className="text-slate-600 font-medium">处置动作</span>
                <select
                  value={ruleForm.action}
                  onChange={(e) => setRuleForm((p) => ({ ...p, action: e.target.value }))}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                >
                  {Object.entries(ACTION_LABELS).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">风险等级</span>
                <select
                  value={ruleForm.severity}
                  onChange={(e) => setRuleForm((p) => ({ ...p, severity: e.target.value as SecurityEventSeverity }))}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                >
                  <option value="critical">严重</option>
                  <option value="high">高危</option>
                  <option value="medium">中危</option>
                  <option value="low">低危</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">关联 CVE 编号</span>
                <input
                  value={ruleForm.cve_id}
                  onChange={(e) => setRuleForm((p) => ({ ...p, cve_id: e.target.value.toUpperCase() }))}
                  placeholder="例如：CVE-2025-24813"
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">关联安全事件</span>
                <select
                  value={ruleForm.event_id}
                  onChange={(e) => {
                    const ev = secEvents.find((x) => x.id === e.target.value);
                    setRuleForm((p) => ({
                      ...p,
                      event_id: e.target.value,
                      event_title: ev ? ev.title : '',
                      cve_id: !p.cve_id && ev?.cve_id ? ev.cve_id : p.cve_id,
                    }));
                  }}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                >
                  <option value="">不关联</option>
                  {secEvents.map((ev) => (
                    <option key={ev.id} value={ev.id}>
                      [{ev.event_no}] {ev.title.slice(0, 32)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="col-span-2 space-y-1">
                <span className="text-slate-600 font-medium">生效范围 / 策略组</span>
                <input
                  value={ruleForm.target_scope}
                  onChange={(e) => setRuleForm((p) => ({ ...p, target_scope: e.target.value }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
              <label className="col-span-2 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-slate-600 font-medium">规则内容 *</span>
                  <button
                    type="button"
                    onClick={() => setRuleForm((p) => ({ ...p, rule_content: PRODUCT_META[p.product_type].template }))}
                    className="text-[11px] text-indigo-600 hover:underline cursor-pointer"
                  >
                    填充模板
                  </button>
                </div>
                <textarea
                  required
                  rows={4}
                  value={ruleForm.rule_content}
                  onChange={(e) => setRuleForm((p) => ({ ...p, rule_content: e.target.value }))}
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono text-[11px] bg-slate-50"
                />
              </label>
              <label className="col-span-2 space-y-1">
                <span className="text-slate-600 font-medium">说明备注</span>
                <input
                  value={ruleForm.description}
                  onChange={(e) => setRuleForm((p) => ({ ...p, description: e.target.value }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
            </div>
            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setRuleModalOpen(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-200 text-xs text-slate-600 cursor-pointer"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={busy}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer"
              >
                保存策略
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Connector Modal */}
      {connModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveConn}
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg p-5 space-y-3"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">{editingConn ? '编辑产品 API 配置' : '新增产品 API 配置'}</h3>
              <button type="button" onClick={() => setConnModalOpen(false)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">产品类型</span>
                <select
                  value={connForm.product_type}
                  onChange={(e) => setConnForm((p) => ({ ...p, product_type: e.target.value as DefenseProductType }))}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                >
                  {(['firewall', 'waf', 'edr', 'siem_detection'] as DefenseProductType[]).map((pt) => (
                    <option key={pt} value={pt}>
                      {PRODUCT_META[pt].label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">厂商</span>
                <input
                  value={connForm.vendor}
                  onChange={(e) => setConnForm((p) => ({ ...p, vendor: e.target.value }))}
                  placeholder="例如：ModSecurity / 飞塔 / 华为"
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
              <label className="col-span-2 space-y-1">
                <span className="text-slate-600 font-medium">连接器名称 *</span>
                <input
                  required
                  value={connForm.name}
                  onChange={(e) => setConnForm((p) => ({ ...p, name: e.target.value }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
              <label className="col-span-2 space-y-1">
                <span className="text-slate-600 font-medium">下发 API URL（留空则保持预留校验模式）</span>
                <input
                  value={connForm.api_url}
                  onChange={(e) => setConnForm((p) => ({ ...p, api_url: e.target.value }))}
                  placeholder="https://fw.example.com/api/v1/policies"
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">HTTP 方法</span>
                <select
                  value={connForm.http_method}
                  onChange={(e) => setConnForm((p) => ({ ...p, http_method: e.target.value }))}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                >
                  <option value="POST">POST</option>
                  <option value="PUT">PUT</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">认证方式</span>
                <select
                  value={connForm.auth_type}
                  onChange={(e) => setConnForm((p) => ({ ...p, auth_type: e.target.value }))}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                >
                  <option value="bearer">Bearer Token</option>
                  <option value="api_key">API Key</option>
                  <option value="basic">Basic Auth</option>
                  <option value="none">无认证</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">认证头</span>
                <input
                  value={connForm.auth_header}
                  onChange={(e) => setConnForm((p) => ({ ...p, auth_header: e.target.value }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-600 font-medium">超时 (ms)</span>
                <input
                  type="number"
                  value={connForm.timeout_ms}
                  onChange={(e) => setConnForm((p) => ({ ...p, timeout_ms: Number(e.target.value) || 8000 }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
              <label className="col-span-2 space-y-1">
                <span className="text-slate-600 font-medium">认证密钥 / Token（留空保持不变）</span>
                <input
                  type="password"
                  value={connForm.auth_secret}
                  onChange={(e) => setConnForm((p) => ({ ...p, auth_secret: e.target.value }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
            </div>
            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setConnModalOpen(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-200 text-xs text-slate-600 cursor-pointer"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={busy}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer"
              >
                保存配置
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
