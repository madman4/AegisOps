import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRightLeft,
  Ban,
  Bot,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Eye,
  ExternalLink,
  FileSpreadsheet,
  GitBranch,
  Inbox,
  Play,
  Plus,
  Radar,
  Radio,
  RefreshCw,
  Search,
  Send,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Trash2,
  User,
  Users,
  UserX,
  X,
} from 'lucide-react';
import {
  appendSoarTimelineNote,
  createIncidentChatGroup,
  createSoarAsset,
  createSoarIncident,
  delegateSoarWorkOrderApi,
  deleteSoarAsset,
  dispatchSoarBattleReport,
  dispatchSoarWorkOrderExternal,
  fetchAgenticSocTickets,
  fetchDataAssets,
  fetchIncidentEdrImpact,
  fetchSoarAssets,
  fetchSoarImApps,
  fetchSoarIncidentDetail,
  fetchSoarIncidentLoop,
  fetchSoarIncidents,
  fetchSoarOverview,
  fetchSoarPlaybooks,
  fetchSoarResponders,
  fetchUnifiedAuditEvents,
  inviteIncidentChatGroup,
  linkSoarAiRule,
  runIncidentEdrAction,
  runIncidentPlaybook,
  saveSoarImApp,
  syncIncidentEdrWorkOrders,
  triggerSoarIncidentLoopStageApi,
  triggerSoarSlaCheck,
  updateSoarIncidentStatus,
  updateSoarWorkOrder,
  type AgenticSocTicketSummary,
  type DataRiskEvent,
  type DataSecurityAsset,
  type SoarAsset,
  type SoarEdrImpact,
  type SoarImApp,
  type SoarIncidentDetail,
  type SoarIncidentLoopData,
  type SoarIncidentSummary,
  type SoarLinkedRule,
  type SoarOverview,
  type SoarPlaybook,
  type SoarResponder,
  type SoarTimelineEvent,
  type SoarWorkOrder,
} from '../api';
import type { AuthUser } from '../types';
import { SoarPlaybookManager, SoarResponderManager } from './SoarPlaybookManager';
import { SoarWorkOrdersView } from './SoarWorkOrdersView';
import { SecDeptTicketModal } from './SecDeptTicketModal';
import { OrchestrationWorkbench } from './OrchestrationWorkbench';
import { WorkflowDesignerView } from './WorkflowDesignerView';
import { DispatchScheduleView } from './DispatchScheduleView';
import { AutomationMonitorView } from './AutomationMonitorView';
import { OrchestrationMetricsView } from './OrchestrationMetricsView';

export type SoarSection =
  | 'workbench'
  | 'command'
  | 'work_orders'
  | 'playbooks'
  | 'automation'
  | 'responders'
  | 'metrics';

interface SoarCenterViewProps {
  initialItemNumber?: string;
  currentUser: AuthUser | null;
  activeSection: SoarSection;
  onChangeSection: (section: SoarSection) => void;
  initialIncidentId?: string | null;
  onOpenCveDetail: (cveId: string) => void;
  onJumpToAiStudio: (cveId: string) => void;
  onJumpToEdr?: () => void;
  onJumpToAgenticSoc?: () => void;
}

type RuleCategory = 'discovery' | 'detection' | 'protection';

interface RuleMetaInfo {
  category: RuleCategory;
  categoryLabel: string;
  products: string;
  badgeCls: string;
}

const RULE_TYPE_META: Record<string, RuleMetaInfo> = {
  nuclei: {
    category: 'discovery',
    categoryLabel: '发现规则',
    products: 'Nuclei 漏洞与暴露面扫描',
    badgeCls: 'bg-sky-50 text-sky-700 border-sky-200',
  },
  python_audit: {
    category: 'discovery',
    categoryLabel: '发现规则',
    products: 'Python 暴露与合规排查脚本',
    badgeCls: 'bg-sky-50 text-sky-700 border-sky-200',
  },
  suricata: {
    category: 'detection',
    categoryLabel: '检测规则',
    products: 'Suricata / Snort IDS / NDR 流量分析',
    badgeCls: 'bg-purple-50 text-purple-700 border-purple-200',
  },
  sigma: {
    category: 'detection',
    categoryLabel: '检测规则',
    products: 'Sigma / AgenticSOC / SIEM 入侵检测',
    badgeCls: 'bg-purple-50 text-purple-700 border-purple-200',
  },
  waf_modsec: {
    category: 'protection',
    categoryLabel: '防护规则',
    products: 'ModSecurity / Nginx WAF / 云WAF',
    badgeCls: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  },
};

function getRuleMeta(ruleType: string): RuleMetaInfo {
  return (
    RULE_TYPE_META[ruleType] || {
      category: 'discovery',
      categoryLabel: '发现规则',
      products: ruleType,
      badgeCls: 'bg-slate-100 text-slate-700 border-slate-200',
    }
  );
}

const TIMELINE_CATEGORY_META: Record<string, { label: string; dot: string; badge: string }> = {
  incident: { label: '事件流转', dot: 'bg-rose-500 ring-rose-100', badge: 'bg-rose-50 text-rose-700' },
  asset: { label: '资产碰撞', dot: 'bg-indigo-500 ring-indigo-100', badge: 'bg-indigo-50 text-indigo-700' },
  defense: { label: '防护发布', dot: 'bg-emerald-500 ring-emerald-100', badge: 'bg-emerald-50 text-emerald-700' },
  remediation: { label: '工单处置', dot: 'bg-sky-500 ring-sky-100', badge: 'bg-sky-50 text-sky-700' },
  notification: { label: '战报协同', dot: 'bg-purple-500 ring-purple-100', badge: 'bg-purple-50 text-purple-700' },
  sla: { label: 'SLA催办', dot: 'bg-amber-500 ring-amber-100', badge: 'bg-amber-50 text-amber-700' },
  command: { label: '指挥反馈', dot: 'bg-slate-700 ring-slate-200', badge: 'bg-slate-100 text-slate-700' },
};

type ResponseCategory =
  | 'web_attack'
  | 'host_system'
  | 'acl_policy'
  | 'port_exposure'
  | 'weak_password'
  | 'data_security';

interface ResponseCategoryProfile {
  label: string;
  badgeCls: string;
  guidance: string;
  protectionSubtitle: string;
  protectionBtnLabel: string;
  statusLabels: Record<SoarWorkOrder['status'], string>;
  nextActions: Record<
    SoarWorkOrder['status'],
    Array<{ status: SoarWorkOrder['status']; label: string; cls: string; defaultNote: string }>
  >;
}

const RESPONSE_PROFILES: Record<ResponseCategory, ResponseCategoryProfile> = {
  web_attack: {
    label: 'Web 攻击 / Web 应用漏洞',
    badgeCls: 'bg-sky-50 text-sky-700 border-sky-200',
    guidance: '建议流程：认领排查 → 下发 WAF 虚拟补丁拦截 → 应用升级/代码修复 → 复测闭环',
    protectionSubtitle: 'Web 防护阻断：ModSecurity / 云 WAF 虚拟补丁下发与拦截验证',
    protectionBtnLabel: '下发WAF防护',
    statusLabels: {
      unclaimed: '待认领',
      claimed: '排查中',
      waf_patched: 'WAF已防护',
      upgraded: '已升级修复',
      verified: '已复测闭环',
      exempted: '已豁免',
    },
    nextActions: {
      unclaimed: [
        { status: 'claimed', label: '认领排查', cls: 'bg-indigo-600 text-white hover:bg-indigo-700', defaultNote: '已认领 Web 攻击/漏洞排查' },
        { status: 'waf_patched', label: 'WAF防护', cls: 'bg-sky-600 text-white hover:bg-sky-700', defaultNote: '已下发 WAF 虚拟补丁规则拦截攻击流量' },
      ],
      claimed: [
        { status: 'waf_patched', label: 'WAF防护', cls: 'bg-sky-600 text-white hover:bg-sky-700', defaultNote: '已下发 WAF 虚拟补丁规则拦截攻击流量' },
        { status: 'upgraded', label: '补丁升级', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已完成 Web 组件升级或代码修复' },
      ],
      waf_patched: [
        { status: 'upgraded', label: '补丁升级', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已完成 Web 组件升级或代码修复' },
        { status: 'verified', label: '复测闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: 'WAF 拦截与 Web 复测通过，闭环' },
      ],
      upgraded: [
        { status: 'verified', label: '复测闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: 'Web 漏洞修复复测通过，闭环' },
      ],
      verified: [],
      exempted: [],
    },
  },
  host_system: {
    label: '主机系统 / EDR 漏洞与入侵',
    badgeCls: 'bg-indigo-50 text-indigo-700 border-indigo-200',
    guidance: '建议流程：认领排查 → EDR 终端检测/隔离 → 系统补丁或 Ansible 修复 → 复测闭环（不适用 WAF）',
    protectionSubtitle: '终端检测与修复：EDR 进程查杀/主机隔离 · Ansible 软件包补丁修复',
    protectionBtnLabel: 'EDR检测/修复',
    statusLabels: {
      unclaimed: '待认领',
      claimed: '排查中',
      waf_patched: 'EDR已检测/隔离',
      upgraded: '已补丁/EDR修复',
      verified: '已复测闭环',
      exempted: '已豁免',
    },
    nextActions: {
      unclaimed: [
        { status: 'claimed', label: '认领排查', cls: 'bg-indigo-600 text-white hover:bg-indigo-700', defaultNote: '已认领主机系统漏洞/入侵排查' },
        { status: 'waf_patched', label: 'EDR检测/隔离', cls: 'bg-sky-600 text-white hover:bg-sky-700', defaultNote: '已触发 EDR 全盘检测/主机微隔离' },
      ],
      claimed: [
        { status: 'waf_patched', label: 'EDR检测/隔离', cls: 'bg-sky-600 text-white hover:bg-sky-700', defaultNote: '已触发 EDR 全盘检测/主机微隔离' },
        { status: 'upgraded', label: '系统修复/打补丁', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已通过系统补丁或 EDR/Ansible 完成主机修复' },
      ],
      waf_patched: [
        { status: 'upgraded', label: '系统修复/打补丁', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已通过系统补丁或 EDR/Ansible 完成主机修复' },
        { status: 'verified', label: '复测闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: 'EDR 复扫无风险，主机闭环' },
      ],
      upgraded: [
        { status: 'verified', label: '复测闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: '主机漏洞与基线复测通过，闭环' },
      ],
      verified: [],
      exempted: [],
    },
  },
  acl_policy: {
    label: '防火墙 ACL 合规治理',
    badgeCls: 'bg-amber-50 text-amber-800 border-amber-200',
    guidance: '建议流程：认领核查 → 收敛过粗网段/端口 ACL → 清理冗余/过期/孤儿策略 → 策略复核闭环（仅处置 ACL 本身）',
    protectionSubtitle: '防火墙策略治理：收敛 Any-to-Any / 宽网段 ACL · 清理过期或孤儿策略',
    protectionBtnLabel: '收敛ACL策略',
    statusLabels: {
      unclaimed: '待核查',
      claimed: '核查中',
      waf_patched: '已收敛ACL策略',
      upgraded: '已下线/清理策略',
      verified: '策略复核闭环',
      exempted: '已审批豁免',
    },
    nextActions: {
      unclaimed: [
        { status: 'claimed', label: '认领核查', cls: 'bg-indigo-600 text-white hover:bg-indigo-700', defaultNote: '已认领防火墙 ACL 合规核查' },
        { status: 'waf_patched', label: '收敛ACL策略', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已将过粗 ACL 收敛为最小权限源目网段与端口' },
      ],
      claimed: [
        { status: 'waf_patched', label: '收敛ACL策略', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已将过粗 ACL 收敛为最小权限源目网段与端口' },
        { status: 'upgraded', label: '清理/下线策略', cls: 'bg-slate-700 text-white hover:bg-slate-800', defaultNote: '已清理冗余/过期/下线资产关联的防火墙策略' },
      ],
      waf_patched: [
        { status: 'verified', label: '复核闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: '防火墙策略变更已复核生效，闭环' },
      ],
      upgraded: [
        { status: 'verified', label: '复核闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: '过期/冗余策略清理完毕并复核通过，闭环' },
      ],
      verified: [],
      exempted: [],
    },
  },
  port_exposure: {
    label: '高危端口 / 服务暴露',
    badgeCls: 'bg-orange-50 text-orange-700 border-orange-200',
    guidance: '建议流程：认领排查 → 防火墙/安全组收敛端口 → 关闭或下架非必要服务 → 端口复测闭环',
    protectionSubtitle: '边界访问控制：安全组/防火墙封堵高危端口 · 关闭或下架暴露服务',
    protectionBtnLabel: '收敛暴露端口',
    statusLabels: {
      unclaimed: '待认领',
      claimed: '排查中',
      waf_patched: '已收敛端口访问',
      upgraded: '已关闭/下架服务',
      verified: '端口复测闭环',
      exempted: '已豁免',
    },
    nextActions: {
      unclaimed: [
        { status: 'claimed', label: '认领排查', cls: 'bg-indigo-600 text-white hover:bg-indigo-700', defaultNote: '已认领高危端口暴露排查' },
        { status: 'waf_patched', label: '收敛端口策略', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已通过防火墙/安全组限制该高危端口访问源 IP' },
      ],
      claimed: [
        { status: 'waf_patched', label: '收敛端口策略', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已通过防火墙/安全组限制该高危端口访问源 IP' },
        { status: 'upgraded', label: '关闭/下架服务', cls: 'bg-rose-600 text-white hover:bg-rose-700', defaultNote: '已关闭非必要端口监听或下架服务' },
      ],
      waf_patched: [
        { status: 'verified', label: '端口复测闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: '端口探测复测不可达，闭环' },
      ],
      upgraded: [
        { status: 'verified', label: '端口复测闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: '服务下架后端口复测已关闭，闭环' },
      ],
      verified: [],
      exempted: [],
    },
  },
  weak_password: {
    label: '弱口令 / 账号凭证风险',
    badgeCls: 'bg-rose-50 text-rose-700 border-rose-200',
    guidance: '建议流程：人工认领 → 修改强口令 / 禁用或下架风险账号 → 复测闭环（直接人工处置，不适用 WAF）',
    protectionSubtitle: '身份凭证治理：人工强制修改强口令 · 禁用/下架默认或弱口令账号',
    protectionBtnLabel: '修改口令/禁用',
    statusLabels: {
      unclaimed: '待处置',
      claimed: '处置中',
      waf_patched: '已修改强口令',
      upgraded: '已禁用/下架账号',
      verified: '已复测闭环',
      exempted: '已豁免',
    },
    nextActions: {
      unclaimed: [
        { status: 'claimed', label: '认领处置', cls: 'bg-indigo-600 text-white hover:bg-indigo-700', defaultNote: '已认领弱口令/凭证风险人工处置' },
        { status: 'waf_patched', label: '已修改口令', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已人工重置为高强度随机口令并通知责任人' },
        { status: 'upgraded', label: '禁用/下架', cls: 'bg-rose-600 text-white hover:bg-rose-700', defaultNote: '已禁用涉事弱口令账号或下架相关服务' },
      ],
      claimed: [
        { status: 'waf_patched', label: '已修改口令', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已人工重置为高强度随机口令' },
        { status: 'upgraded', label: '禁用/下架', cls: 'bg-rose-600 text-white hover:bg-rose-700', defaultNote: '已禁用涉事弱口令账号或下架相关服务' },
      ],
      waf_patched: [
        { status: 'verified', label: '复测闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: '口令强度复核通过，弱口令风险闭环' },
      ],
      upgraded: [
        { status: 'verified', label: '复测闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: '账号禁用/下架已核验生效，闭环' },
      ],
      verified: [],
      exempted: [],
    },
  },
  data_security: {
    label: '数据安全 / 外泄与权限审计',
    badgeCls: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    guidance: '建议流程：认领研判 → 吊销异常访问权限/阻断外传 → 脱敏加密与基线加固 → 审计复核闭环',
    protectionSubtitle: '数据安全防护：吊销异常会话/账号权限 · 启用列加密与动态脱敏策略',
    protectionBtnLabel: '阻断并加固',
    statusLabels: {
      unclaimed: '待研判',
      claimed: '研判中',
      waf_patched: '已阻断/吊销权限',
      upgraded: '已脱敏/基线加固',
      verified: '审计复核闭环',
      exempted: '已豁免',
    },
    nextActions: {
      unclaimed: [
        { status: 'claimed', label: '认领研判', cls: 'bg-indigo-600 text-white hover:bg-indigo-700', defaultNote: '已认领数据安全风险研判' },
        { status: 'waf_patched', label: '阻断/吊销权限', cls: 'bg-rose-600 text-white hover:bg-rose-700', defaultNote: '已吊销异常数据访问权限并阻断外传通道' },
      ],
      claimed: [
        { status: 'waf_patched', label: '阻断/吊销权限', cls: 'bg-rose-600 text-white hover:bg-rose-700', defaultNote: '已吊销异常数据访问权限并阻断外传通道' },
        { status: 'upgraded', label: '脱敏/基线加固', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已完成敏感字段加密脱敏与数据安全基线加固' },
      ],
      waf_patched: [
        { status: 'upgraded', label: '脱敏/基线加固', cls: 'bg-amber-600 text-white hover:bg-amber-700', defaultNote: '已完成敏感字段加密脱敏与数据安全基线加固' },
        { status: 'verified', label: '审计复核闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: '数据访问日志复核无异常，闭环' },
      ],
      upgraded: [
        { status: 'verified', label: '审计复核闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700', defaultNote: '数据安全加固验收通过，闭环' },
      ],
      verified: [],
      exempted: [],
    },
  },
};

function classifyResponseCategory(
  inc?: Pick<SoarIncidentSummary, 'title' | 'trigger_source' | 'cve_id' | 'summary'> | null,
  wo?: Pick<SoarWorkOrder, 'component' | 'hostname'> | null
): ResponseCategory {
  const text = `${inc?.title || ''} ${inc?.summary || ''} ${inc?.trigger_source || ''} ${wo?.component || ''}`.toLowerCase();
  if (/acl|防火墙策略|过粗策略|冗余策略|过期策略|孤儿策略|any-to-any|security.?group|firewall.?policy/i.test(text)) {
    return 'acl_policy';
  }
  if (/弱口令|weak.?pass|默认口令|空密码|密码泄露|凭证暴露|brute|爆破|暴破|credential/i.test(text)) {
    return 'weak_password';
  }
  if (/端口暴露|高危端口|port.?expos|暴露端口|:\d{2,5}\b|5432|6379|3306|3389|27017/i.test(text) && !/webshell|sql|xss|http|waf/i.test(text)) {
    return 'port_exposure';
  }
  if (/数据安全|外传|外泄|脱敏|分类分级|drop\s+table|高敏数据|data_security|dlp|数据基线/i.test(text)) {
    return 'data_security';
  }
  if (/webshell|sql\s*注|xss|ssrf|csrf|waf|nginx|apache|tomcat|spring|drupal|weblogic|fortiweb|vite|teamcity|axis|roller|http|web\s|api|portal|ingress|struts|fastjson/i.test(text)) {
    return 'web_attack';
  }
  return 'host_system';
}

type IncidentKind = 'vuln' | 'soc';

function classifyIncidentKind(inc: Pick<SoarIncidentSummary, 'cve_id' | 'trigger_source' | 'title'>): IncidentKind {
  const src = (inc.trigger_source || '').toLowerCase();
  if (src.includes('soc') || src.includes('agentic') || src.includes('audit') || src.includes('data_security')) {
    return 'soc';
  }
  if (!inc.cve_id) {
    const t = inc.title || '';
    if (/soc|agentic|统一审计|ssh|暴破|webshell|反弹|外传|外泄|越权|入侵|勒索|提权|安全事件|drop\s+table|高敏数据|异常访问|c2/i.test(t)) {
      return 'soc';
    }
  }
  return 'vuln';
}

const SOC_SCENARIO_PRESETS = [
  {
    key: 'ssh_brute',
    label: 'SSH 暴力破解成功入侵',
    severity: 'critical' as const,
    title: '[SOC安全事件] SSH 暴力破解成功入侵处置',
    summary: '检测到外部异常IP高频SSH爆破后登录成功，需立即封禁源IP、核查sudo提权与持久化后门。',
  },
  {
    key: 'webshell',
    label: 'Webshell / 反弹 Shell 执行',
    severity: 'critical' as const,
    title: '[SOC安全事件] Webshell 植入与反弹 Shell 入侵处置',
    summary: '检测到Web容器异常子进程执行及外联反弹Shell行为，需隔离主机并清理恶意落盘文件。',
  },
  {
    key: 'data_exfil',
    label: '高敏数据异常批量外传',
    severity: 'high' as const,
    title: '[SOC安全事件] L4 高敏数据表异常批量导出处置',
    summary: '数据风险审计捕获核心数据库敏感表异常大批量拉取，需核查账号授权并阻断数据外泄链路。',
  },
  {
    key: 'priv_ddl',
    label: '特权账号越权 / 删库风险',
    severity: 'critical' as const,
    title: '[SOC安全事件] 特权账号异常越权与高危DDL操作处置',
    summary: '检测到非变更窗口特权账号高危数据库/系统操作，需立即吊销会话并回溯操作审计日志。',
  },
];

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export const SoarCenterView: React.FC<SoarCenterViewProps> = ({
  currentUser,
  activeSection,
  initialItemNumber,
  onChangeSection,
  initialIncidentId,
  onOpenCveDetail,
  onJumpToAiStudio,
  onJumpToEdr,
  onJumpToAgenticSoc,
}) => {
  const [playbookMode, setPlaybookMode] = useState<'playbooks' | 'itsm'>('playbooks');
  const [warRoomTab, setWarRoomTab] = useState<'workorders' | 'defense' | 'collab'>('workorders');
  const [edrImpact, setEdrImpact] = useState<SoarEdrImpact | null>(null);
  const [incidentLoop, setIncidentLoop] = useState<SoarIncidentLoopData | null>(null);
  const [loopBusyStage, setLoopBusyStage] = useState<'discovery' | 'detection' | 'protection' | null>(null);
  const [edrBusy, setEdrBusy] = useState(false);
  const [imApps, setImApps] = useState<SoarImApp[]>([]);
  const [groupMembers, setGroupMembers] = useState<string[]>([]);
  const [groupAppCfgOpen, setGroupAppCfgOpen] = useState(false);
  const [groupAppForm, setGroupAppForm] = useState({ app_id: '', app_secret: '' });
  const [groupBusy, setGroupBusy] = useState(false);
  const [overview, setOverview] = useState<SoarOverview | null>(null);
  const [incidents, setIncidents] = useState<SoarIncidentSummary[]>([]);
  const [incidentKindFilter, setIncidentKindFilter] = useState<'all' | 'vuln' | 'soc'>('all');
  const [playbooks, setPlaybooks] = useState<SoarPlaybook[]>([]);
  const [responders, setResponders] = useState<SoarResponder[]>([]);
  const [runPlaybookId, setRunPlaybookId] = useState<string>('');
  const [launchModalOpen, setLaunchModalOpen] = useState(false);
  const [launchMode, setLaunchMode] = useState<'vuln' | 'soc'>('vuln');
  const [launchForm, setLaunchForm] = useState({
    cve_id: '',
    title: '',
    summary: '',
    socTarget: '',
    severity: 'critical' as 'critical' | 'high' | 'medium' | 'low',
    commander: currentUser?.username || 'admin',
    sla_hours: 4,
    playbook_id: '',
  });
  const [socContainmentTarget, setSocContainmentTarget] = useState('');
  const [socImportOpen, setSocImportOpen] = useState(false);
  const [orchRoleView, setOrchRoleView] = useState<'admin' | 'executor'>('admin');
  const [secTicketOpen, setSecTicketOpen] = useState(false);
  const [delegateWo, setDelegateWo] = useState<SoarWorkOrder | null>(null);
  const [delegateOwner, setDelegateOwner] = useState('');
  const [delegateReason, setDelegateReason] = useState('');
  const [delegating, setDelegating] = useState(false);
  const [socImportLoading, setSocImportLoading] = useState(false);
  const [socImportTickets, setSocImportTickets] = useState<AgenticSocTicketSummary[]>([]);
  const [socImportAudits, setSocImportAudits] = useState<DataRiskEvent[]>([]);
  const [socImportingId, setSocImportingId] = useState<string | null>(null);
  const [apiAssets, setApiAssets] = useState<DataSecurityAsset[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(initialIncidentId || null);
  const [detail, setDetail] = useState<SoarIncidentDetail | null>(null);
  const [timelines, setTimelines] = useState<SoarTimelineEvent[]>([]);
  const [sseConnected, setSseConnected] = useState(false);

  const [quickCve, setQuickCve] = useState('');
  const [creating, setCreating] = useState(false);
  const [noteInput, setNoteInput] = useState('');
  const [imPreviewTab, setImPreviewTab] = useState<'feishu' | 'dingtalk' | 'wecom'>('feishu');
  const [previewRule, setPreviewRule] = useState<SoarLinkedRule | null>(null);
  const [copiedRuleId, setCopiedRuleId] = useState<string | null>(null);
  const [selectedWo, setSelectedWo] = useState<SoarWorkOrder | null>(null);
  const [woNoteDraft, setWoNoteDraft] = useState('');
  const [toast, setToast] = useState<string | null>(null);
  const showToast = (msg: string) => setToast(msg);
  const [busyMsg, setBusyMsg] = useState<string | null>(null);

  // Enterprise Assets State
  const [assets, setAssets] = useState<SoarAsset[]>([]);
  const [assetForm, setAssetForm] = useState({
    hostname: '',
    ip_address: '',
    business_unit: '核心业务线',
    owner: '于灏',
    vendor: '',
    product: '',
    version: '',
    ecosystem: 'General / CNA',
    edr_status: 'online' as 'online' | 'offline',
    waf_protected: false,
  });

  const actorName = currentUser?.username || 'admin';

  const loadListAndOverview = async (keepSelected?: string | null) => {
    try {
      const [ov, incRes] = await Promise.all([fetchSoarOverview(), fetchSoarIncidents()]);
      setOverview(ov);
      setIncidents(incRes.items);
      const target = keepSelected ?? selectedId ?? initialIncidentId ?? incRes.items[0]?.id ?? null;
      if (target) {
        setSelectedId(target);
      } else if (incRes.items[0]) {
        setSelectedId(incRes.items[0].id);
      }
    } catch {
      // ignore
    }
  };

  const currentIncident = React.useRef(selectedId);
  currentIncident.current = selectedId;
  const loadDetail = async (id: string) => {
    try {
      const d = await fetchSoarIncidentDetail(id);
      if (id !== currentIncident.current) return;
      setDetail(d);
      setTimelines(d.timelines);
      if (selectedWo) {
        const refreshed = d.work_orders.find((w) => w.id === selectedWo.id) || null;
        setSelectedWo(refreshed);
      }
    } catch {
      if (id === currentIncident.current) setToast('事件加载失败，请刷新或重新选择事件');
    }
  };

  const handleDelegateWorkOrder = async () => {
    if (!delegateWo || !delegateOwner.trim()) return;
    setDelegating(true);
    try {
      await delegateSoarWorkOrderApi(delegateWo.id, {
        owner: delegateOwner.trim(),
        reason: delegateReason.trim() || undefined,
      });
      setToast(`工单 ${delegateWo.work_order_no} 已转派给「${delegateOwner.trim()}」`);
      setDelegateWo(null);
      setDelegateOwner('');
      setDelegateReason('');
      if (selectedId) await loadDetail(selectedId);
    } catch (e) {
      setToast(`转派失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setDelegating(false);
    }
  };

  const loadIncidentLoop = useCallback(async (d: SoarIncidentDetail | null) => {
    if (!d) {
      setIncidentLoop(null);
      return;
    }
    try {
      const hostnames = (d.work_orders || []).map((w) => w.hostname).filter(Boolean).join(',');
      const ips = (d.work_orders || []).map((w) => w.ip_address).filter(Boolean).join(',');
      const res = await fetchSoarIncidentLoop({
        incident_id: d.incident.id,
        cve_id: d.incident.cve_id || '',
        hostnames,
        ips,
      });
      setIncidentLoop(res);
    } catch {
      setIncidentLoop(null);
    }
  }, []);

  const handleTriggerLoopStage = async (stage: 'discovery' | 'detection' | 'protection') => {
    if (!detail) return;
    setLoopBusyStage(stage);
    try {
      const firstWo = detail.work_orders?.[0];
      const cat = classifyResponseCategory(detail.incident, firstWo);
      const res = await triggerSoarIncidentLoopStageApi({
        stage,
        incident_id: detail.incident.id,
        cve_id: detail.incident.cve_id || '',
        category: cat,
        target_ip: firstWo?.ip_address || '',
        hostname: firstWo?.hostname || '',
      });
      setToast(res.message || '阶段联动执行完成');
      await loadIncidentLoop(detail);
      if (selectedId) {
        await loadDetail(selectedId);
      }
    } catch (err: any) {
      setToast(`阶段联动失败：${err?.message}`);
    } finally {
      setLoopBusyStage(null);
    }
  };

  useEffect(() => {
    loadIncidentLoop(detail);
  }, [detail?.incident.id, detail?.work_orders?.length, loadIncidentLoop]);

  const loadPlaybooksAndResponders = async () => {
    try {
      const [pbRes, respRes] = await Promise.all([fetchSoarPlaybooks(), fetchSoarResponders()]);
      setPlaybooks(pbRes.items);
      setResponders(respRes.items);
      const defPb = pbRes.items.find((p) => p.is_default) || pbRes.items[0];
      if (defPb && !runPlaybookId) setRunPlaybookId(defPb.id);
      if (defPb) {
        setLaunchForm((prev) => ({
          ...prev,
          playbook_id: prev.playbook_id || defPb.id,
          commander: prev.commander === 'admin' && defPb.commander_name ? defPb.commander_name : prev.commander,
          sla_hours: defPb.sla_hours || prev.sla_hours,
        }));
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadListAndOverview(initialIncidentId || undefined);
    loadPlaybooksAndResponders();
    fetchSoarImApps()
      .then((r) => setImApps(r.items || []))
      .catch(() => {});
    fetchDataAssets({ asset_type: 'api_endpoint' })
      .then((r) => setApiAssets(r.items || []))
      .catch(() => {});
  }, [initialIncidentId]);

  useEffect(() => {
    if (responders.length > 0 && groupMembers.length === 0) {
      setGroupMembers(responders.filter((r) => r.on_call).map((r) => r.name));
    }
  }, [responders]);

  useEffect(() => {
    const cfg = imApps.find((a) => a.platform === imPreviewTab);
    setGroupAppForm({ app_id: cfg?.app_id || '', app_secret: '' });
  }, [imPreviewTab, imApps]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      setTimelines([]);
      setEdrImpact(null);
      return;
    }
    setDetail(null);
    setTimelines([]);
    loadDetail(selectedId);
    fetchIncidentEdrImpact(selectedId)
      .then(setEdrImpact)
      .catch(() => setEdrImpact(null));

    const es = new EventSource(`/soar/api/v1/incidents/${encodeURIComponent(selectedId)}/timeline/stream`);
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);
    es.addEventListener('timeline', (ev) => {
      try {
        const parsed: SoarTimelineEvent = JSON.parse((ev as MessageEvent).data);
        setTimelines((prev) => {
          if (prev.some((x) => x.sequence_no === parsed.sequence_no)) return prev;
          return [...prev, parsed];
        });
      } catch {
        // ignore
      }
    });
    return () => {
      es.close();
      setSseConnected(false);
    };
  }, [selectedId]);

  const exposedApis = useMemo(
    () => apiAssets.filter((a) => !a.masking_policy || /未|无|none/i.test(a.masking_policy)),
    [apiAssets]
  );

  // Group AI rules & live posture into 3 ordered stages: 01 Discovery -> 02 Detection -> 03 Protection
  const ruleStages = useMemo(() => {
    const all = detail?.linked_rules || [];
    const byCat: Record<RuleCategory, SoarLinkedRule[]> = {
      discovery: [],
      detection: [],
      protection: [],
    };
    for (const r of all) {
      byCat[getRuleMeta(r.rule_type).category].push(r);
    }
    return {
      total: all.length,
      stages: [
        {
          key: 'discovery' as RuleCategory,
          step: '01',
          title: '发现阶段',
          subtitle: '暴露面识别：漏洞 · 高危端口 · 弱口令/弱流量 · 裸露API接口 (Nuclei·Python)',
          icon: <Search className="w-4 h-4 text-sky-600" />,
          headerBg: 'bg-sky-50/80 border-sky-200/80',
          titleCls: 'text-sky-900',
          countCls: 'bg-sky-100 text-sky-700',
          btnLabel: '关联发现规则',
          items: byCat.discovery,
        },
        {
          key: 'detection' as RuleCategory,
          step: '02',
          title: '检测阶段',
          subtitle: '入侵行为检测：Suricata IDS / NDR流量分析 · Sigma SIEM · AgenticSOC',
          icon: <Radar className="w-4 h-4 text-purple-600" />,
          headerBg: 'bg-purple-50/80 border-purple-200/80',
          titleCls: 'text-purple-900',
          countCls: 'bg-purple-100 text-purple-700',
          btnLabel: '部署检测规则',
          items: byCat.detection,
        },
        {
          key: 'protection' as RuleCategory,
          step: '03',
          title: '防护与处置阶段',
          subtitle: RESPONSE_PROFILES[classifyResponseCategory(detail?.incident)].protectionSubtitle,
          icon: <Shield className="w-4 h-4 text-emerald-600" />,
          headerBg: 'bg-emerald-50/80 border-emerald-200/80',
          titleCls: 'text-emerald-900',
          countCls: 'bg-emerald-100 text-emerald-700',
          btnLabel: RESPONSE_PROFILES[classifyResponseCategory(detail?.incident)].protectionBtnLabel,
          items: byCat.protection,
        },
      ],
    };
  }, [detail?.linked_rules, detail?.incident]);

  const incidentCounts = useMemo(() => {
    let vuln = 0;
    let soc = 0;
    for (const inc of incidents) {
      if (classifyIncidentKind(inc) === 'soc') soc += 1;
      else vuln += 1;
    }
    return { all: incidents.length, vuln, soc };
  }, [incidents]);

  const filteredIncidents = useMemo(() => {
    if (incidentKindFilter === 'all') return incidents;
    return incidents.filter((inc) => classifyIncidentKind(inc) === incidentKindFilter);
  }, [incidents, incidentKindFilter]);

  const handleQuickCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = quickCve.trim();
    // If input is empty, open the full Launch Incident modal instead of doing nothing!
    if (!raw) {
      setLaunchModalOpen(true);
      return;
    }
    const isCve = /^CVE-\d{4}-\d{4,}$/i.test(raw);
    setCreating(true);
    setToast(null);
    try {
      const res = await createSoarIncident(
        isCve
          ? {
              cve_id: raw.toUpperCase(),
              commander: actorName,
              trigger_source: 'soar_manual',
              playbook_id: runPlaybookId || undefined,
            }
          : {
              title: raw.startsWith('[SOC') ? raw : `[SOC安全事件] ${raw}`,
              severity: 'high',
              commander: actorName,
              trigger_source: 'agentic_soc',
              playbook_id: runPlaybookId || undefined,
            }
      );
      setQuickCve('');
      const pbNote = res.playbook_run ? ` · 已执行剧本「${res.playbook_run.playbook_name}」(${res.playbook_run.status})` : '';
      setToast(
        res.reused
          ? `该漏洞已存在活跃应急事件 ${res.incident.incident_no}，已为您切换定位`
          : `已成功立案 ${res.incident.incident_no}（${isCve ? '漏洞应急' : 'SOC安全事件'}）${pbNote}`
      );
      await loadListAndOverview(res.incident.id);
      await loadDetail(res.incident.id);
    } catch (err: any) {
      setToast(`立案失败：${err?.message}`);
    } finally {
      setCreating(false);
    }
  };

  const handleLaunchModalSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (launchMode === 'soc') {
      if (!launchForm.title.trim()) {
        setToast('请填写 SOC 安全事件标题或选择预设攻击场景');
        return;
      }
    } else if (!launchForm.cve_id.trim() && !launchForm.title.trim()) {
      setToast('请至少填写 CVE 编号或应急事件标题');
      return;
    }
    setCreating(true);
    setToast(null);
    try {
      const combinedSummary =
        launchMode === 'soc'
          ? [
              launchForm.socTarget.trim() ? `攻击源/受影响资产：${launchForm.socTarget.trim()}` : '',
              launchForm.summary.trim(),
            ]
              .filter(Boolean)
              .join(' ｜ ')
          : launchForm.summary.trim();

      const res = await createSoarIncident({
        cve_id: launchMode === 'vuln' && launchForm.cve_id.trim() ? launchForm.cve_id.trim().toUpperCase() : undefined,
        title: launchForm.title.trim() || undefined,
        summary: combinedSummary || undefined,
        severity: launchForm.severity,
        commander: launchForm.commander || actorName,
        sla_hours: Number(launchForm.sla_hours) || 4,
        playbook_id: launchForm.playbook_id || undefined,
        trigger_source: launchMode === 'soc' ? 'agentic_soc' : 'soar_modal',
      });
      setLaunchModalOpen(false);
      setLaunchForm((prev) => ({ ...prev, cve_id: '', title: '', summary: '', socTarget: '' }));
      const pbNote = res.playbook_run ? ` · 编排执行结果：${res.playbook_run.status}` : '';
      setToast(
        res.reused
          ? `该事件已存在活跃响应 ${res.incident.incident_no}，已切换至该事件`
          : `已立案 ${res.incident.incident_no}（${launchMode === 'soc' ? 'SOC安全事件' : '漏洞应急'}）${pbNote}`
      );
      onChangeSection('command');
      await loadListAndOverview(res.incident.id);
      await loadDetail(res.incident.id);
    } catch (err: any) {
      setToast(`立案失败：${err?.message}`);
    } finally {
      setCreating(false);
    }
  };

  const handleOpenSocImport = async () => {
    setSocImportOpen(true);
    setSocImportLoading(true);
    try {
      const [ticketRes, auditRes] = await Promise.all([
        fetchAgenticSocTickets(366).catch(() => null),
        fetchUnifiedAuditEvents({ status: 'open' }).catch(() => null),
      ]);
      const openTickets = (ticketRes?.tickets || []).filter((t) => (t.status || '').toLowerCase() !== 'resolved');
      setSocImportTickets(openTickets.slice(0, 12));
      setSocImportAudits((auditRes?.items || []).slice(0, 12));
    } finally {
      setSocImportLoading(false);
    }
  };

  const handleImportSocEvent = async (item: {
    importKey: string;
    title: string;
    summary: string;
    severity: string;
    triggerSource: string;
  }) => {
    setSocImportingId(item.importKey);
    try {
      const normalizedSev = (['critical', 'high', 'medium', 'low'].includes((item.severity || '').toLowerCase())
        ? item.severity.toLowerCase()
        : 'high') as 'critical' | 'high' | 'medium' | 'low';
      const res = await createSoarIncident({
        title: item.title,
        summary: item.summary,
        severity: normalizedSev,
        commander: actorName,
        trigger_source: item.triggerSource,
        playbook_id: runPlaybookId || undefined,
      });
      setSocImportOpen(false);
      onChangeSection('command');
      await loadListAndOverview(res.incident.id);
      await loadDetail(res.incident.id);
      setToast(`已将 SOC 事件导入应急响应作战室：${res.incident.incident_no}`);
    } catch (err: any) {
      setToast(`导入 SOC 事件失败：${err?.message}`);
    } finally {
      setSocImportingId(null);
    }
  };

  const handleSocContainmentAction = async (actionLabel: string, defaultSummary: string) => {
    if (!detail) return;
    const target = socContainmentTarget.trim();
    const targetText = target ? `目标对象：${target}；` : '';
    setBusyMsg(`soc-act-${actionLabel}`);
    try {
      await appendSoarTimelineNote(detail.incident.id, {
        title: `SOC快速遏制：${actionLabel}${target ? ` (${target})` : ''}`,
        summary: `${targetText}${defaultSummary} 操作人：${actorName}`,
        level: 'warning',
        actor_name: actorName,
      });
      await Promise.all([loadListAndOverview(detail.incident.id), loadDetail(detail.incident.id)]);
      setToast(`已执行 SOC 遏制动作「${actionLabel}」并写入作战室时间线`);
    } catch (err: any) {
      setToast(`执行 SOC 遏制动作失败：${err?.message}`);
    } finally {
      setBusyMsg(null);
    }
  };

  const handleLaunchFromIncidentCard = async (inc: SoarIncidentSummary) => {
    setSelectedId(inc.id);
    setBusyMsg(`launch-${inc.id}`);
    setToast(null);
    try {
      let pbList = playbooks;
      if (!pbList.length) {
        const pbRes = await fetchSoarPlaybooks();
        pbList = pbRes.items || [];
        setPlaybooks(pbList);
      }
      const kind = classifyIncidentKind(inc);
      const matchedPb =
        (kind === 'soc'
          ? pbList.find((p) => p.enabled && /SOC|入侵|安全事件/i.test(p.name))
          : pbList.find((p) => p.enabled && /漏洞/i.test(p.name))) ||
        pbList.find((p) => p.enabled && p.is_default) ||
        pbList.find((p) => p.enabled) ||
        pbList[0];

      if (!matchedPb) {
        setToast(`已定位至 ${inc.incident_no}，但当前暂无可用编排策略，请先在「应急流程编排」创建`);
        return;
      }
      setRunPlaybookId(matchedPb.id);
      const res = await runIncidentPlaybook(inc.id, {
        playbook_id: matchedPb.id,
        actor_name: actorName,
      });
      await Promise.all([loadListAndOverview(inc.id), loadDetail(inc.id)]);
      const refLabel = inc.cve_id ? `${inc.cve_id} · ${inc.title}` : inc.title;
      setToast(
        `已自动匹配「${kind === 'soc' ? 'SOC安全事件' : '漏洞应急'}」编排策略「${res.run.playbook_name}」并自动执行（引用：${refLabel}），结果：${res.run.status}`
      );
    } catch (err: any) {
      setToast(`启动应急响应失败：${err?.message}`);
    } finally {
      setBusyMsg(null);
    }
  };

  const handleRunPlaybookNow = async () => {
    if (!selectedId || !runPlaybookId) {
      setToast('请先选择一个应急编排剧本');
      return;
    }
    setBusyMsg('run-pb');
    try {
      const res = await runIncidentPlaybook(selectedId, {
        playbook_id: runPlaybookId,
        actor_name: actorName,
      });
      await Promise.all([loadListAndOverview(selectedId), loadDetail(selectedId)]);
      setToast(`编排剧本「${res.run.playbook_name}」执行完成：${res.run.status}`);
    } catch (err: any) {
      setToast(`执行编排失败：${err?.message}`);
    } finally {
      setBusyMsg(null);
    }
  };

  const handleWorkOrderTransition = async (wo: SoarWorkOrder, nextStatus: SoarWorkOrder['status'], customNote?: string) => {
    setBusyMsg(wo.id);
    try {
      await updateSoarWorkOrder(wo.id, {
        status: nextStatus,
        note: customNote !== undefined ? customNote : wo.note,
        actor_name: actorName,
      });
      if (selectedWo && selectedWo.id === wo.id && (nextStatus === 'verified' || nextStatus === 'exempted')) {
        setSelectedWo(null);
      }
      if (selectedId) {
        await Promise.all([loadListAndOverview(selectedId), loadDetail(selectedId)]);
      }
    } catch (err: any) {
      setToast(`更新工单失败：${err?.message}`);
    } finally {
      setBusyMsg(null);
    }
  };

  const handleIncidentStatus = async (status: 'triage' | 'remediating' | 'verifying' | 'closed') => {
    if (!selectedId) return;
    setBusyMsg('inc-status');
    try {
      await updateSoarIncidentStatus(selectedId, { status, actor_name: actorName });
      await Promise.all([loadListAndOverview(selectedId), loadDetail(selectedId)]);
      setToast(
        status === 'remediating'
          ? '事件已重新激活，原已验证工单已退回「已认领排查」待重新复测'
          : `事件状态已更新为「${status === 'closed' ? '已闭环' : status}」`
      );
    } finally {
      setBusyMsg(null);
    }
  };

  const handleLinkRule = async (rule: SoarLinkedRule) => {
    if (!selectedId) return;
    setBusyMsg(rule.id);
    try {
      const res = await linkSoarAiRule(selectedId, {
        rule_id: rule.id,
        rule_title: rule.title,
        rule_type: rule.rule_type,
        apply_waf_patch: rule.rule_type === 'waf_modsec',
        actor_name: actorName,
      });
      await Promise.all([loadListAndOverview(selectedId), loadDetail(selectedId)]);
      setToast(
        `已关联${getRuleMeta(rule.rule_type).categoryLabel}「${rule.title}」` +
          (res.patched_count ? `，并同步标记 ${res.patched_count} 项工单为WAF虚拟补丁已防护` : '')
      );
    } finally {
      setBusyMsg(null);
    }
  };

  const handleDispatchBattleReport = async () => {
    if (!selectedId) return;
    setBusyMsg('dispatch');
    try {
      const res = await dispatchSoarBattleReport(selectedId, {
        platforms: ['feishu', 'dingtalk', 'wecom'],
        actor_name: actorName,
      });
      await loadDetail(selectedId);
      setToast(`已下发多IM实时战报 (Rev.${res.revision})：${res.results.map((r) => r.message).join('；')}`);
    } catch (err: any) {
      setToast(`战报下发失败：${err?.message}`);
    } finally {
      setBusyMsg(null);
    }
  };

  const handleAppendNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedId || !noteInput.trim()) return;
    try {
      await appendSoarTimelineNote(selectedId, {
        title: noteInput.trim(),
        summary: `由 ${actorName} 反馈应急处置进展`,
        actor_name: actorName,
      });
      setNoteInput('');
    } catch {
      // ignore
    }
  };

  const handleSlaCheck = async () => {
    try {
      const res = await triggerSoarSlaCheck();
      setToast(`SLA巡检完成：发现 ${res.overdue_work_orders} 项超期工单，已向 ${res.incidents_reminded} 个事件写入催办时间线`);
      if (selectedId) await loadDetail(selectedId);
    } catch {
      // ignore
    }
  };

  const handleAddAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await createSoarAsset(assetForm);
      setAssetForm({
        hostname: '',
        ip_address: '',
        business_unit: '核心业务线',
        owner: '于灏',
        vendor: '',
        product: '',
        version: '',
        ecosystem: 'General / CNA',
        edr_status: 'online',
        waf_protected: false,
      });
      const r = await fetchSoarAssets();
      setAssets(r.items);
      loadListAndOverview(selectedId);
      setToast('企业资产已入库，后续漏洞立案将自动参与组件版本碰撞');
    } catch (err: any) {
      setToast(`新增资产失败：${err?.message}`);
    }
  };

  return (
    <div className="space-y-4">
      {/* Top 5 SOAR KPI Cards removed from daily/emergency/history unified views */}
      {false && (
      <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3">
        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>活跃应急事件</span>
            <Siren className="w-4 h-4 text-rose-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-slate-900 font-mono">
            {overview?.active_incidents ?? 0}
            <span className="text-xs font-normal text-slate-400 ml-1.5">/ 共 {overview?.total_incidents ?? 0}</span>
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>工单闭环进度</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-emerald-600 font-mono">
            {overview?.overall_progress ?? 0}%
            <span className="text-xs font-normal text-slate-400 ml-1.5">
              ({overview?.verified_work_orders ?? 0}/{overview?.total_work_orders ?? 0})
            </span>
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>纳管企业资产</span>
            <Server className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-slate-900 font-mono">
            {overview?.total_assets ?? 0}
            <span className="text-xs font-normal text-slate-400 ml-1.5">台/组件</span>
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>SLA达标率</span>
            <AlertTriangle className="w-4 h-4 text-amber-500" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-slate-900 font-mono">
            {overview?.sla_rate ?? 100}%
            <span className="text-xs font-normal text-rose-500 ml-1.5">超期 {overview?.overdue_work_orders ?? 0}</span>
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>平均修复MTTR</span>
            <Clock className="w-4 h-4 text-sky-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-slate-900 font-mono">
            {overview?.avg_mttr_hours ?? 0}
            <span className="text-xs font-normal text-slate-400 ml-1">小时</span>
          </div>
        </div>
      </div>
      )}

      {/* Streamlined In-Page View Switcher: 日常安全问题 / 应急响应事件 / 历史处理事件 */}
      {(activeSection === 'workbench' || activeSection === 'command' || activeSection === 'work_orders') && (
      <div className="bg-white rounded-lg border border-slate-200 px-3.5 py-2 flex flex-wrap items-center justify-between gap-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-bold text-slate-900 text-sm pr-1.5 border-r border-slate-200">运营工作台</span>
          {(
            [
              ['workbench', '日常安全问题'],
              ['command', '应急响应事件'],
              ['work_orders', '历史处理事件'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => onChangeSection(key)}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                activeSection === key
                  ? key === 'command'
                    ? 'bg-rose-600 text-white shadow-2xs'
                    : 'bg-blue-700 text-white shadow-2xs'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {currentUser?.role === 'admin' ? (
            <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setOrchRoleView('admin')}
                className={`px-2 py-1 rounded-md font-semibold cursor-pointer ${
                  orchRoleView === 'admin' ? 'bg-slate-900 text-white' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                管理员视角
              </button>
              <button
                type="button"
                onClick={() => setOrchRoleView('executor')}
                className={`px-2 py-1 rounded-md font-semibold cursor-pointer ${
                  orchRoleView === 'executor' ? 'bg-blue-700 text-white' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {activeSection === 'work_orders' ? '我的办理' : '我的待办'}
              </button>
            </div>
          ) : (
            <span className="text-[11px] font-semibold text-blue-700 px-1.5">
              {currentUser?.username} · {activeSection === 'work_orders' ? '我的办理' : '我的待办'}
            </span>
          )}
          {currentUser?.role === 'admin' && orchRoleView === 'admin' && (
            <button
              type="button"
              onClick={() => onChangeSection('playbooks')}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-blue-200 bg-blue-50 hover:bg-blue-100 text-blue-700 font-semibold cursor-pointer"
            >
              配置编排
            </button>
          )}
          <button
            type="button"
            onClick={() => setSecTicketOpen(true)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-blue-200 bg-blue-50 hover:bg-blue-100 text-blue-700 font-semibold cursor-pointer"
          >
            <FileSpreadsheet className="w-3.5 h-3.5" /> 安全部工单
          </button>
          <button
            type="button"
            onClick={handleOpenSocImport}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-slate-50 hover:bg-slate-100 text-slate-700 font-semibold cursor-pointer"
          >
            <Inbox className="w-3.5 h-3.5" /> SOC事件
          </button>
          <button
            type="button"
            onClick={handleSlaCheck}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> SLA巡检
          </button>
        </div>
      </div>
      )}

      {(activeSection === 'automation' || activeSection === 'metrics') && (
      <div className="bg-white rounded-lg border border-slate-200 px-3.5 py-2 flex flex-wrap items-center gap-2 text-xs">
        <span className="font-bold text-slate-900 text-sm pr-1.5 border-r border-slate-200">执行监控</span>
        {(
          [
            ['automation', '自动化执行与审批监控'],
            ['metrics', '跨安全域运营度量与 AI 复盘'],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => onChangeSection(key)}
            className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
              activeSection === key
                ? 'bg-blue-700 text-white shadow-2xs'
                : 'bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-slate-900'
            }`}
          >
            {label}
          </button>
        ))}
      </div>
      )}

      {toast && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 text-xs font-medium flex items-center justify-between gap-2">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="text-indigo-500 hover:text-indigo-800 cursor-pointer">×</button>
        </div>
      )}

      {activeSection === 'workbench' || activeSection === 'command' || activeSection === 'work_orders' ? (
        <OrchestrationWorkbench
          initialItemNumber={initialItemNumber}
          key={activeSection === 'command' ? 'emergency' : activeSection === 'work_orders' ? 'history' : 'daily'}
          bucket={activeSection === 'command' ? 'emergency' : activeSection === 'work_orders' ? 'history' : 'daily'}
          currentUser={currentUser}
          roleView={orchRoleView}
          onChangeRoleView={setOrchRoleView}
          onOpenSecDeptTicket={() => setSecTicketOpen(true)}
          onOpenPlaybooks={() => onChangeSection('playbooks')}
        />
      ) : activeSection === '__legacy_disabled__' as any ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Left: Incident List */}
          <div className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-slate-100 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-slate-800">应急响应事件列表 ({filteredIncidents.length})</span>
                <span className="text-[11px] text-slate-400">漏洞 + SOC 双轨联动</span>
              </div>
              <div className="flex items-center gap-1 text-[11px]">
                {(
                  [
                    ['all', `全部 (${incidentCounts.all})`],
                    ['vuln', `漏洞应急 (${incidentCounts.vuln})`],
                    ['soc', `SOC安全事件 (${incidentCounts.soc})`],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    type="button"
                    onClick={() => setIncidentKindFilter(k)}
                    className={`px-2 py-1 rounded-md font-semibold cursor-pointer transition-colors ${
                      incidentKindFilter === k
                        ? k === 'soc'
                          ? 'bg-purple-600 text-white'
                          : 'bg-indigo-600 text-white'
                        : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <div className="divide-y divide-slate-100 max-h-[820px] overflow-y-auto">
              {filteredIncidents.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400 space-y-2">
                  <Siren className="w-8 h-8 text-slate-300 mx-auto" />
                  <div>当前筛选下暂无应急响应事件</div>
                  <div>可在上方输入CVE编号或SOC事件标题，或点击「引入 SOC 事件」从 AgenticSOC 导入</div>
                </div>
              ) : (
                filteredIncidents.map((inc) => {
                  const active = inc.id === selectedId;
                  const kind = classifyIncidentKind(inc);
                  const launchingThis = busyMsg === `launch-${inc.id}`;
                  return (
                    <div
                      key={inc.id}
                      role="button"
                      tabIndex={0}
                      onClick={() => setSelectedId(inc.id)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedId(inc.id);
                        }
                      }}
                      className={`w-full text-left p-3.5 transition-colors cursor-pointer ${
                        active ? 'bg-indigo-50/70 border-l-4 border-l-indigo-600' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="font-mono font-bold text-indigo-700">{inc.incident_no}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${
                              kind === 'soc'
                                ? 'bg-purple-50 text-purple-700 border-purple-200'
                                : 'bg-indigo-50 text-indigo-700 border-indigo-200'
                            }`}
                          >
                            {kind === 'soc' ? 'SOC安全事件' : '漏洞应急'}
                          </span>
                        </div>
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-bold text-white shrink-0"
                          style={{ backgroundColor: inc.severity_color }}
                        >
                          {inc.severity_label}
                        </span>
                      </div>
                      <div className="mt-1 text-xs font-semibold text-slate-800 line-clamp-2">{inc.title}</div>
                      <div className="mt-2 flex items-center justify-between gap-2 text-[11px] text-slate-500">
                        <span className="font-mono truncate">{inc.cve_id || (kind === 'soc' ? 'SOC 安全事件' : '自定义漏洞事件')}</span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <span
                            className={`px-1.5 py-0.5 rounded font-semibold ${
                              inc.status === 'closed'
                                ? 'bg-emerald-50 text-emerald-700'
                                : 'bg-amber-50 text-amber-700'
                            }`}
                          >
                            {inc.status_label} · {inc.progress_pct}%
                          </span>
                          {inc.status !== 'closed' && (
                            <button
                              type="button"
                              disabled={launchingThis}
                              onClick={(e) => {
                                e.stopPropagation();
                                handleLaunchFromIncidentCard(inc);
                              }}
                              title={`自动引用 ${inc.cve_id || inc.incident_no} 启动应急响应编排`}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-rose-600 hover:bg-rose-700 text-white text-[10px] font-bold cursor-pointer disabled:opacity-50"
                            >
                              <Siren className="w-3 h-3" />
                              {launchingThis ? '启动中...' : '启动应急响应'}
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="mt-1.5 h-1.5 bg-slate-100 rounded-full overflow-hidden">
                        <div
                          className={`h-full rounded-full ${inc.status === 'closed' ? 'bg-emerald-500' : 'bg-indigo-600'}`}
                          style={{ width: `${inc.progress_pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Right: Active Incident War Room */}
          <div className="xl:col-span-8 space-y-4">
            {!detail ? (
              <div className="bg-white rounded-xl border border-slate-200/80 p-12 text-center text-xs text-slate-400">
                请在左侧选择一条应急响应事件，或输入CVE编号/SOC安全事件发起新立案。
              </div>
            ) : (
              <>
                {/* War Room Header */}
                <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-bold text-indigo-700">{detail.incident.incident_no}</span>
                        {(() => {
                          const detailKind = classifyIncidentKind(detail.incident);
                          return (
                            <span
                              className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                                detailKind === 'soc'
                                  ? 'bg-purple-50 text-purple-700 border-purple-200'
                                  : 'bg-indigo-50 text-indigo-700 border-indigo-200'
                              }`}
                            >
                              {detailKind === 'soc' ? 'SOC安全事件' : '漏洞应急'}
                            </span>
                          );
                        })()}
                        <span
                          className="px-2 py-0.5 rounded text-[10px] font-bold text-white"
                          style={{ backgroundColor: detail.incident.severity_color }}
                        >
                          {detail.incident.severity_label}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[11px] font-semibold">
                          {detail.incident.status_label}
                        </span>
                        {detail.incident.cve_id && (
                          <button
                            onClick={() => onOpenCveDetail(detail.incident.cve_id!)}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 hover:bg-indigo-100 text-[11px] font-mono font-bold cursor-pointer"
                          >
                            {detail.incident.cve_id} <ExternalLink className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                      <h3 className="mt-1.5 text-sm font-bold text-slate-900">{detail.incident.title}</h3>
                      <div className="mt-1 text-[11px] text-slate-500 flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span>负责人：<b>{detail.incident.commander}</b></span>
                        <span>· 来源：{detail.incident.trigger_source}</span>
                        <span>· SLA截止：<span className="font-mono">{formatDateTime(detail.incident.sla_deadline_at)}</span></span>
                        {(() => {
                          const cat = classifyResponseCategory(detail.incident);
                          const prof = RESPONSE_PROFILES[cat];
                          return (
                            <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${prof.badgeCls}`}>
                              处置分类：{prof.label}
                            </span>
                          );
                        })()}
                      </div>
                      <div className="mt-1.5 px-2.5 py-1.5 rounded-lg bg-slate-50 border border-slate-200 text-[11px] text-slate-600">
                        {RESPONSE_PROFILES[classifyResponseCategory(detail.incident)].guidance}
                      </div>
                      {detail.incident.summary && classifyIncidentKind(detail.incident) === 'soc' && (
                        <div className="mt-1.5 px-2.5 py-1.5 rounded-lg bg-purple-50/70 border border-purple-200/70 text-[11px] text-purple-900">
                          {detail.incident.summary}
                        </div>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-xs">
                      {detail.incident.cve_id && (
                        <button
                          onClick={() => onJumpToAiStudio(detail.incident.cve_id!)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer"
                        >
                          <Bot className="w-3.5 h-3.5" /> AI生成规则
                        </button>
                      )}
                      {detail.incident.status !== 'closed' ? (
                        <>
                          <span
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-700 text-[11px] font-semibold"
                            title="全部处置工单状态变更为「已验证」或「豁免」后，系统将自动结案闭环并归档 MTTR"
                          >
                            <ShieldCheck className="w-3.5 h-3.5" /> 工单全验后自动结案
                          </span>
                          <button
                            disabled={busyMsg === 'inc-status'}
                            onClick={() => handleIncidentStatus('closed')}
                            title="异常/误报场景可人工提前强制结案"
                            className="px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-slate-600 font-semibold cursor-pointer disabled:opacity-50"
                          >
                            手动结案
                          </button>
                        </>
                      ) : (
                        <button
                          disabled={busyMsg === 'inc-status'}
                          onClick={() => handleIncidentStatus('remediating')}
                          className="px-2.5 py-1.5 rounded-lg border border-amber-300 bg-amber-50 text-amber-800 hover:bg-amber-100 font-semibold cursor-pointer"
                        >
                          重新激活排查
                        </button>
                      )}
                    </div>
                  </div>
                  {/* SOC Rapid Containment Bar (hidden when incident is already closed) */}
                  {classifyIncidentKind(detail.incident) === 'soc' && detail.incident.status !== 'closed' && (
                    <div className="pt-2.5 border-t border-purple-100 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-bold text-purple-800 flex items-center gap-1">
                          <ShieldAlert className="w-3.5 h-3.5" /> SOC 安全事件快速遏制：
                        </span>
                        <input
                          value={socContainmentTarget}
                          onChange={(e) => setSocContainmentTarget(e.target.value)}
                          placeholder="遏制目标（源IP / 主机 / 账号，选填）"
                          className="px-2.5 py-1 border border-purple-200 rounded-lg font-mono text-[11px] w-56 focus:outline-none focus:border-purple-500 bg-purple-50/40"
                        />
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          disabled={!!busyMsg}
                          onClick={() => handleSocContainmentAction('封禁攻击源 IP', '已下发边界防火墙/WAF源IP阻断策略并记录审计。')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 font-semibold cursor-pointer disabled:opacity-50"
                        >
                          <Ban className="w-3 h-3" /> 封禁攻击源 IP
                        </button>
                        <button
                          type="button"
                          disabled={!!busyMsg}
                          onClick={() => handleSocContainmentAction('隔离受影响主机', '已触发受影响主机网络微隔离以防止横向移动。')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-50 hover:bg-amber-100 text-amber-800 border border-amber-200 font-semibold cursor-pointer disabled:opacity-50"
                        >
                          <ShieldAlert className="w-3 h-3" /> 隔离受影响主机
                        </button>
                        <button
                          type="button"
                          disabled={!!busyMsg}
                          onClick={() => handleSocContainmentAction('吊销异常会话', '已强制注销异常登录账号Token与SSH/API活跃会话。')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-purple-50 hover:bg-purple-100 text-purple-700 border border-purple-200 font-semibold cursor-pointer disabled:opacity-50"
                        >
                          <UserX className="w-3 h-3" /> 吊销异常会话
                        </button>
                        <button
                          type="button"
                          disabled={!!busyMsg}
                          onClick={() => handleSocContainmentAction('阻断外联 / 查杀进程', '已阻断可疑C2外联通道并终止恶意持久化进程。')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-800 border border-slate-200 font-semibold cursor-pointer disabled:opacity-50"
                        >
                          <Activity className="w-3 h-3" /> 阻断外联 / 查杀进程
                        </button>
                      </div>
                    </div>
                  )}
                  {/* Real Playbook Execution Logs */}
                  {detail.playbook_runs && detail.playbook_runs.length > 0 && (
                    <div className="pt-2.5 border-t border-slate-100 space-y-1.5 text-[11px]">
                      <div className="flex items-center justify-between text-slate-500">
                        <span className="font-bold text-slate-700">
                          最近编排执行实录：{detail.playbook_runs[0].playbook_name}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded font-bold text-[10px] ${
                            detail.playbook_runs[0].status === 'SUCCESS'
                              ? 'bg-emerald-100 text-emerald-700'
                              : detail.playbook_runs[0].status === 'PARTIAL'
                              ? 'bg-amber-100 text-amber-800'
                              : 'bg-rose-100 text-rose-700'
                          }`}
                        >
                          {detail.playbook_runs[0].status} · {formatDateTime(detail.playbook_runs[0].executed_at)}
                        </span>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                        {detail.playbook_runs[0].step_results.map((sr) => (
                          <div
                            key={sr.id}
                            className={`px-2.5 py-1.5 rounded-lg border flex items-start justify-between gap-2 ${
                              sr.status === 'OK'
                                ? 'bg-emerald-50/50 border-emerald-200/70'
                                : sr.status === 'FAILED'
                                ? 'bg-rose-50/60 border-rose-200/80'
                                : 'bg-slate-50 border-slate-200/70'
                            }`}
                          >
                            <div className="min-w-0">
                              <div className="font-semibold text-slate-800 flex flex-wrap items-center gap-1.5">
                                <span>{sr.name}</span>
                                {sr.target_role && (
                                  <span className="px-1.5 py-0.5 rounded bg-indigo-100 text-indigo-700 text-[10px] font-semibold">
                                    {sr.target_role}
                                  </span>
                                )}
                                {sr.resolved_assignees && sr.resolved_assignees.length > 0 && (
                                  <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px]">
                                    {sr.resolved_assignees.join('、')}
                                  </span>
                                )}
                              </div>
                              <div className="text-[10px] text-slate-600 break-words">{sr.detail}</div>
                            </div>
                            <span
                              className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-bold shrink-0 ${
                                sr.status === 'OK'
                                  ? 'bg-emerald-600 text-white'
                                  : sr.status === 'FAILED'
                                  ? 'bg-rose-600 text-white'
                                  : 'bg-slate-200 text-slate-600'
                              }`}
                            >
                              {sr.status} {sr.duration_ms ? `${sr.duration_ms}ms` : ''}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* Focused 3-Tab War Room Switcher */}
                <div className="bg-white rounded-xl border border-slate-200/80 p-1.5 shadow-2xs flex flex-wrap items-center gap-1 text-xs">
                  <button
                    type="button"
                    onClick={() => setWarRoomTab('workorders')}
                    className={`px-3.5 py-1.5 rounded-lg font-semibold transition-colors cursor-pointer ${
                      warRoomTab === 'workorders'
                        ? 'bg-indigo-600 text-white shadow-2xs'
                        : 'text-slate-600 hover:bg-slate-100'
                    }`}
                  >
                    处置与工单 ({detail.work_orders.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setWarRoomTab('defense')}
                    className={`px-3.5 py-1.5 rounded-lg font-semibold transition-colors cursor-pointer ${
                      warRoomTab === 'defense'
                        ? 'bg-indigo-600 text-white shadow-2xs'
                        : 'text-slate-600 hover:bg-slate-100'
                    }`}
                  >
                    发现·检测·防护 ({ruleStages.total + (incidentLoop ? (incidentLoop.discovery.counts.vulns + incidentLoop.discovery.counts.ports + incidentLoop.discovery.counts.weakPasswords + incidentLoop.discovery.counts.riskyAcls + incidentLoop.discovery.counts.exposedApis + incidentLoop.detection.totalRuleCount + incidentLoop.detection.openAlertCount + incidentLoop.protection.totalRuleCount + incidentLoop.protection.actionRuns.length) : ((edrImpact?.exposures?.length || 0) + (edrImpact?.matched_vulns?.length || 0) + exposedApis.length))})
                  </button>
                  <button
                    type="button"
                    onClick={() => setWarRoomTab('collab')}
                    className={`px-3.5 py-1.5 rounded-lg font-semibold transition-colors cursor-pointer ${
                      warRoomTab === 'collab'
                        ? 'bg-indigo-600 text-white shadow-2xs'
                        : 'text-slate-600 hover:bg-slate-100'
                    }`}
                  >
                    协同与时间线 ({timelines.length})
                  </button>
                </div>

                {/* Tab 1: Affected Assets & Work Orders */}
                {warRoomTab === 'workorders' && (
                <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-slate-800">
                        受影响资产与处置工单 ({detail.work_orders.length})
                      </span>
                      {edrImpact?.connected && (
                        <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">
                          资产中心已联通 · {edrImpact.total_edr_hosts ?? 0} 主机 / 命中 {edrImpact.matched_hosts.length} 台
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {(edrImpact?.matched_vulns || []).some((v) => v.fixable) && (
                        <button
                          disabled={edrBusy}
                          onClick={async () => {
                            if (!selectedId || !edrImpact) return;
                            const ruleIds = edrImpact.matched_vulns
                              .filter((v) => v.fixable && (v.rule_id || v.id))
                              .map((v) => String(v.rule_id || v.id));
                            setEdrBusy(true);
                            try {
                              await runIncidentEdrAction(selectedId, {
                                action: 'fix',
                                rule_ids: ruleIds,
                                actor_name: actorName,
                              });
                              await loadDetail(selectedId);
                              showToast(`已触发 Ansible 一键修复（${ruleIds.length} 条可修复规则）`);
                            } catch (e: any) {
                              showToast(`一键修复失败：${e?.message}`);
                            } finally {
                              setEdrBusy(false);
                            }
                          }}
                          className="px-2.5 py-1 rounded-md bg-emerald-600 hover:bg-emerald-700 text-white font-semibold text-[11px] cursor-pointer disabled:opacity-40"
                        >
                          Ansible一键修复
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                        <tr>
                          <th className="py-2 px-4">工单号/主机</th>
                          <th className="py-2 px-3">业务线/责任人</th>
                          <th className="py-2 px-3">命中组件</th>
                          <th className="py-2 px-3">处置状态</th>
                          <th className="py-2 px-4 text-right">操作与流转</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {detail.work_orders.map((wo) => (
                          <tr key={wo.id} className="hover:bg-slate-50/70">
                            <td className="py-2.5 px-4">
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedWo(wo);
                                  setWoNoteDraft(wo.note || '');
                                }}
                                className="text-left group cursor-pointer"
                              >
                                <div className="font-mono font-bold text-indigo-700 group-hover:underline">
                                  {wo.work_order_no}
                                </div>
                                <div className="text-[11px] text-slate-500 font-mono">
                                  {wo.hostname} ({wo.ip_address})
                                </div>
                                {wo.external_ticket_id && (
                                  <div className="text-[10px] font-mono text-purple-700 mt-0.5">
                                    外部单号：{wo.external_ticket_system} · {wo.external_ticket_id}
                                  </div>
                                )}
                              </button>
                            </td>
                            <td className="py-2.5 px-3">
                              <div className="font-medium text-slate-800">{wo.business_unit}</div>
                              <div className="text-[11px] text-slate-400">{wo.owner}</div>
                            </td>
                            <td className="py-2.5 px-3 text-slate-600">{wo.component}</td>
                            <td className="py-2.5 px-3">
                              {(() => {
                                const cat = classifyResponseCategory(detail.incident, wo);
                                const prof = RESPONSE_PROFILES[cat];
                                return (
                                  <span
                                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                                      wo.status === 'verified' || wo.status === 'exempted'
                                        ? 'bg-emerald-50 text-emerald-700'
                                        : wo.status === 'waf_patched' || wo.status === 'upgraded'
                                        ? 'bg-sky-50 text-sky-700'
                                        : wo.overdue
                                        ? 'bg-rose-50 text-rose-700'
                                        : 'bg-amber-50 text-amber-700'
                                    }`}
                                  >
                                    {prof.statusLabels[wo.status] || wo.status_label}
                                    {wo.overdue && wo.status !== 'verified' && wo.status !== 'exempted' ? ' (超期)' : ''}
                                  </span>
                                );
                              })()}
                            </td>
                            <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                              {RESPONSE_PROFILES[classifyResponseCategory(detail.incident, wo)].nextActions[wo.status].map((act) => (
                                <button
                                  key={act.status}
                                  disabled={busyMsg === wo.id}
                                  onClick={() => handleWorkOrderTransition(wo, act.status, wo.note || act.defaultNote)}
                                  className={`px-2 py-1 rounded text-[11px] font-semibold cursor-pointer disabled:opacity-50 ${act.cls}`}
                                >
                                  {act.label}
                                </button>
                              ))}
                              {wo.status !== 'verified' && wo.status !== 'exempted' && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setDelegateWo(wo);
                                    setDelegateOwner(wo.owner || '');
                                    setDelegateReason('');
                                  }}
                                  className="inline-flex items-center gap-0.5 px-2 py-1 rounded text-[11px] font-semibold border border-blue-200 bg-blue-50 text-blue-700 hover:bg-blue-100 cursor-pointer"
                                  title="委派 / 转派给其他处置人"
                                >
                                  <ArrowRightLeft className="w-3 h-3" /> 转派
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedWo(wo);
                                  setWoNoteDraft(wo.note || '');
                                }}
                                className="inline-flex items-center gap-0.5 px-2 py-1 rounded text-[11px] font-semibold border border-slate-200 text-slate-700 hover:bg-slate-100 cursor-pointer"
                              >
                                <Eye className="w-3 h-3" /> 详情
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
                )}

                {/* Tab 2: Real 3-Stage Discovery -> Detection -> Protection Loop */}
                {warRoomTab === 'defense' && (() => {
                  const disc = incidentLoop?.discovery;
                  const det = incidentLoop?.detection;
                  const prot = incidentLoop?.protection;
                  const discTotal =
                    (disc?.counts.vulns || 0) +
                    (disc?.counts.ports || 0) +
                    (disc?.counts.weakPasswords || 0) +
                    (disc?.counts.riskyAcls || 0) +
                    (disc?.counts.exposedApis || 0) +
                    (edrImpact?.exposures?.length || 0);
                  const detTotal = (det?.totalRuleCount || 0) + (det?.openAlertCount || 0);
                  const protTotal = (prot?.totalRuleCount || 0) + (prot?.actionRuns?.length || 0);
                  const curCat = classifyResponseCategory(detail.incident, detail.work_orders?.[0]);
                  const curProf = RESPONSE_PROFILES[curCat];
                  return (
                <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-bold text-slate-800 flex items-center gap-1.5">
                      <Bot className="w-4 h-4 text-indigo-600" />
                      发现 → 检测 → 防护 实战闭环（暴露面发现 {discTotal} · 检测规则与告警 {detTotal} · 防护策略与处置 {protTotal}）
                    </span>
                    <div className="flex items-center gap-3">
                      {incidentLoop?.refreshedAt && (
                        <span className="font-mono text-[10px] text-slate-400">
                          实时联动：{new Date(incidentLoop.refreshedAt).toLocaleTimeString('zh-CN')}
                        </span>
                      )}
                      {detail.incident.cve_id && (
                        <button
                          type="button"
                          onClick={() => onJumpToAiStudio(detail.incident.cve_id!)}
                          className="text-indigo-600 hover:underline font-semibold cursor-pointer"
                        >
                          前往规则工坊生成 →
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
                    {ruleStages.stages.map((st) => (
                      <div
                        key={st.key}
                        className="rounded-lg border border-slate-200 overflow-hidden flex flex-col bg-slate-50/40"
                      >
                        <div className={`px-3.5 py-2.5 border-b ${st.headerBg}`}>
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5">
                              <span className="font-mono text-[10px] font-extrabold text-slate-400">{st.step}</span>
                              {st.icon}
                              <span className={`text-xs font-bold ${st.titleCls}`}>{st.title}</span>
                            </div>
                            <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold font-mono ${st.countCls}`}>
                              {st.key === 'discovery'
                                ? `${discTotal + st.items.length} 项`
                                : st.key === 'detection'
                                ? `${detTotal + st.items.length} 条`
                                : `${protTotal + st.items.length} 条`}
                            </span>
                          </div>
                          <div className="text-[10px] text-slate-500 mt-1">{st.subtitle}</div>
                        </div>

                        <div className="p-2.5 space-y-2 flex-1">
                          {/* Stage 01: Real Exposure Surface Discovery */}
                          {st.key === 'discovery' && (
                            <div className="p-2.5 rounded-lg border border-slate-200 bg-white space-y-2">
                              <div className="flex items-center justify-between gap-1">
                                <span className="text-[11px] font-bold text-slate-900">
                                  真实暴露面台账联动{disc?.scoped ? '（已命中本事件资产）' : '（全局活跃暴露）'}
                                </span>
                                <button
                                  type="button"
                                  disabled={loopBusyStage === 'discovery'}
                                  onClick={() => handleTriggerLoopStage('discovery')}
                                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700 text-[10px] font-semibold cursor-pointer disabled:opacity-50"
                                >
                                  <RefreshCw className={`w-3 h-3 ${loopBusyStage === 'discovery' ? 'animate-spin' : ''}`} />
                                  复扫刷新
                                </button>
                              </div>
                              <div className="flex flex-wrap gap-1 text-[10px]">
                                <span className="px-1.5 py-0.5 rounded bg-slate-50 border border-slate-200 text-slate-700 font-semibold">
                                  漏洞 {(disc?.counts.vulns || 0) + (edrImpact?.matched_vulns?.length || 0)}
                                </span>
                                <span className="px-1.5 py-0.5 rounded bg-rose-50 border border-rose-200 text-rose-700 font-semibold">
                                  高危端口 {disc?.counts.ports || 0}
                                </span>
                                <span className="px-1.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-800 font-semibold">
                                  弱口令 {disc?.counts.weakPasswords || 0}
                                </span>
                                <span className="px-1.5 py-0.5 rounded bg-orange-50 border border-orange-200 text-orange-700 font-semibold">
                                  风险ACL {disc?.counts.riskyAcls || 0}
                                </span>
                                <span className="px-1.5 py-0.5 rounded bg-indigo-50 border border-indigo-200 text-indigo-700 font-semibold">
                                  高敏API {disc?.counts.exposedApis || 0}
                                </span>
                              </div>
                              {(disc?.findings?.length || 0) > 0 || (disc?.exposedApis?.length || 0) > 0 ? (
                                <div className="space-y-1 max-h-44 overflow-y-auto">
                                  {(disc?.findings || []).slice(0, 5).map((f) => (
                                    <div
                                      key={f.id}
                                      className="px-2 py-1 rounded bg-slate-50 border border-slate-200/80 flex items-center justify-between gap-1.5 text-[10px]"
                                    >
                                      <span className="font-mono text-slate-800 truncate" title={f.title}>
                                        [{f.category}] {f.asset_name} · {f.title}
                                      </span>
                                      <span className="px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 font-bold uppercase shrink-0">
                                        {f.severity}
                                      </span>
                                    </div>
                                  ))}
                                  {(disc?.exposedApis || []).slice(0, 2).map((api) => (
                                    <div
                                      key={api.id}
                                      className="px-2 py-1 rounded bg-slate-50 border border-slate-200/80 flex items-center justify-between gap-1.5 text-[10px]"
                                    >
                                      <span className="font-mono text-slate-800 truncate">API · {api.name}</span>
                                      <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 font-bold shrink-0">
                                        {api.sensitivity_level}
                                      </span>
                                    </div>
                                  ))}
                                </div>
                              ) : (
                                <div className="text-[10px] text-slate-400">暂无活跃暴露项，可点击右上角「复扫刷新」同步</div>
                              )}
                              {onJumpToEdr && (
                                <button
                                  type="button"
                                  onClick={onJumpToEdr}
                                  className="text-[10px] text-indigo-600 hover:underline font-semibold cursor-pointer"
                                >
                                  前往暴露面管理台账 →
                                </button>
                              )}
                            </div>
                          )}

                          {/* Stage 02: Real Detection Rules + Real Captured Security Alerts */}
                          {st.key === 'detection' && (
                            <div className="p-2.5 rounded-lg border border-slate-200 bg-white space-y-2">
                              <div className="flex items-center justify-between gap-1">
                                <span className="text-[11px] font-bold text-slate-900">
                                  真实检测规则与入侵告警联动
                                </span>
                                <button
                                  type="button"
                                  disabled={loopBusyStage === 'detection'}
                                  onClick={() => handleTriggerLoopStage('detection')}
                                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700 text-[10px] font-semibold cursor-pointer disabled:opacity-50"
                                >
                                  <Radar className="w-3 h-3" />
                                  {loopBusyStage === 'detection' ? '归并中...' : '关联检测'}
                                </button>
                              </div>
                              <div className="flex flex-wrap gap-1 text-[10px] font-mono">
                                <span className="px-1.5 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-700 font-semibold">
                                  生效检测规则 {det?.activeRuleCount || 0}/{det?.totalRuleCount || 0}
                                </span>
                                <span className="px-1.5 py-0.5 rounded bg-rose-50 border border-rose-200 text-rose-700 font-semibold">
                                  捕获告警 {det?.openAlertCount || 0} 条
                                </span>
                              </div>
                              {(det?.alerts?.length || 0) > 0 || (det?.rules?.length || 0) > 0 ? (
                                <div className="space-y-1 max-h-44 overflow-y-auto">
                                  {(det?.alerts || []).slice(0, 4).map((a) => (
                                    <div
                                      key={a.alert_id}
                                      className="px-2 py-1 rounded bg-rose-50/50 border border-rose-200/70 flex items-center justify-between gap-1.5 text-[10px]"
                                    >
                                      <span className="text-slate-800 truncate" title={a.title}>
                                        [告警] {a.title}
                                      </span>
                                      <span className="px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 font-bold uppercase shrink-0">
                                        {a.severity}
                                      </span>
                                    </div>
                                  ))}
                                  {(det?.rules || []).slice(0, 3).map((r) => (
                                    <div
                                      key={r.id}
                                      className="px-2 py-1 rounded bg-slate-50 border border-slate-200/80 flex items-center justify-between gap-1.5 text-[10px]"
                                    >
                                      <span className="font-mono text-slate-700 truncate" title={r.name}>
                                        [规则] {r.name}
                                      </span>
                                      <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold shrink-0">
                                        {r.status}
                                      </span>
                                    </div>
                                  ))}
                                </div>
                              ) : (
                                <div className="text-[10px] text-slate-400">暂未匹配到检测规则或入侵告警</div>
                              )}
                              {onJumpToAgenticSoc && (
                                <button
                                  type="button"
                                  onClick={onJumpToAgenticSoc}
                                  className="inline-flex items-center gap-1 text-[10px] text-indigo-600 hover:underline font-semibold cursor-pointer"
                                >
                                  前往安全事件与检测中心 →
                                </button>
                              )}
                            </div>
                          )}

                          {/* Stage 03: Real Protection Rules + Controlled Remediation Runs */}
                          {st.key === 'protection' && (() => {
                            const wos = detail.work_orders || [];
                            const protectedCount = wos.filter((w) =>
                              ['waf_patched', 'upgraded', 'verified'].includes(w.status)
                            ).length;
                            const allProtected = wos.length > 0 && protectedCount === wos.length;
                            const partialProtected = protectedCount > 0 || (prot?.deployedRuleCount || 0) > 0 || (prot?.succeededRunCount || 0) > 0;
                            return (
                              <div className="p-2.5 rounded-lg border border-slate-200 bg-white space-y-2">
                                <div className="flex items-center justify-between gap-1">
                                  <span className="text-[11px] font-bold text-slate-900">
                                    防护策略与受控处置联动
                                  </span>
                                  {detail.incident.status !== 'closed' && (
                                    <button
                                      type="button"
                                      disabled={loopBusyStage === 'protection'}
                                      onClick={() => handleTriggerLoopStage('protection')}
                                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-indigo-600 hover:bg-indigo-700 text-white text-[10px] font-semibold cursor-pointer disabled:opacity-50"
                                    >
                                      <Shield className="w-3 h-3" />
                                      {loopBusyStage === 'protection' ? '发起中...' : curProf.protectionBtnLabel}
                                    </button>
                                  )}
                                </div>
                                <div className="flex flex-wrap gap-1 text-[10px] font-mono">
                                  <span className="px-1.5 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-700 font-semibold">
                                    生效防护规则 {prot?.deployedRuleCount || 0}/{prot?.totalRuleCount || 0}
                                  </span>
                                  <span className="px-1.5 py-0.5 rounded bg-slate-50 border border-slate-200 text-slate-700 font-semibold">
                                    工单处置 {protectedCount}/{wos.length}
                                  </span>
                                  <span
                                    className={`px-1.5 py-0.5 rounded font-bold ${
                                      allProtected
                                        ? 'bg-emerald-600 text-white'
                                        : partialProtected
                                        ? 'bg-amber-50 text-amber-800 border border-amber-200'
                                        : 'bg-rose-50 text-rose-700 border border-rose-200'
                                    }`}
                                  >
                                    {allProtected ? '已闭环' : partialProtected ? '防护中' : '待下发'}
                                  </span>
                                </div>
                                {(prot?.rules?.length || 0) > 0 || (prot?.actionRuns?.length || 0) > 0 ? (
                                  <div className="space-y-1 max-h-44 overflow-y-auto">
                                    {(prot?.actionRuns || []).slice(0, 3).map((run) => (
                                      <div
                                        key={run.id}
                                        className="px-2 py-1 rounded bg-indigo-50/50 border border-indigo-200/70 flex items-center justify-between gap-1.5 text-[10px]"
                                      >
                                        <span className="font-mono text-slate-800 truncate">
                                          [处置] {run.action_name}
                                        </span>
                                        <span className="px-1.5 py-0.5 rounded bg-white border border-indigo-200 text-indigo-700 font-bold shrink-0">
                                          {run.status}
                                        </span>
                                      </div>
                                    ))}
                                    {(prot?.rules || []).slice(0, 4).map((r) => (
                                      <div
                                        key={r.id}
                                        className="px-2 py-1 rounded bg-slate-50 border border-slate-200/80 flex items-center justify-between gap-1.5 text-[10px]"
                                      >
                                        <span className="font-mono text-slate-700 truncate" title={r.name}>
                                          [{r.product_type.toUpperCase()}] {r.name}
                                        </span>
                                        <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold shrink-0">
                                          {r.status}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                ) : (
                                  <div className="text-[10px] text-slate-400">
                                    暂无已关联防护策略或自动化处置记录，可点击右上角「{curProf.protectionBtnLabel}」发起受控审批处置
                                  </div>
                                )}
                              </div>
                            );
                          })()}

                          {st.items.length === 0 ? (
                            <div className="py-3 px-3 text-center text-[10px] text-slate-400 border border-dashed border-slate-200 rounded-lg bg-white/60">
                              暂无额外 AI 生成的{st.title}规则
                              {detail.incident.cve_id && (
                                <button
                                  type="button"
                                  onClick={() => onJumpToAiStudio(detail.incident.cve_id!)}
                                  className="ml-1.5 text-indigo-600 hover:underline font-semibold cursor-pointer"
                                >
                                  去工坊生成 →
                                </button>
                              )}
                            </div>
                          ) : (
                            st.items.map((r) => {
                              const meta = getRuleMeta(r.rule_type);
                              return (
                                <div
                                  key={r.id}
                                  className="p-2.5 rounded-lg border border-slate-200/80 bg-white space-y-2 shadow-2xs"
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-1">
                                    <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                                      {meta.products}
                                    </span>
                                    <span className="font-mono text-[10px] text-slate-400">{r.rule_type}</span>
                                  </div>
                                  <div className="text-xs font-semibold text-slate-800 leading-snug whitespace-normal break-words">
                                    {r.title}
                                  </div>
                                  <div className="flex items-center justify-between gap-1.5 pt-1 border-t border-slate-100">
                                    <button
                                      type="button"
                                      onClick={() => setPreviewRule(r)}
                                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 hover:bg-slate-50 text-slate-700 text-[11px] font-semibold cursor-pointer"
                                    >
                                      <Eye className="w-3 h-3" /> 查看规则
                                    </button>
                                    {r.linked ? (
                                      <span className="px-2 py-1 rounded bg-emerald-100 text-emerald-700 text-[10px] font-bold">
                                        已关联发布
                                      </span>
                                    ) : (
                                      <button
                                        disabled={busyMsg === r.id}
                                        onClick={() => handleLinkRule(r)}
                                        className="px-2 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                                      >
                                        {st.btnLabel}
                                      </button>
                                    )}
                                  </div>
                                </div>
                              );
                            })
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
                  );
                })()}

                {/* Tab 3: Live SSE Visual Timeline + Real IM Chat Group */}
                {warRoomTab === 'collab' && (
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                  {/* Visual Timeline (7 cols) */}
                  <div className="lg:col-span-7 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs flex flex-col">
                    <div className="flex items-center justify-between pb-3 border-b border-slate-100 text-xs">
                      <span className="font-bold text-slate-800 flex items-center gap-1.5">
                        <Activity className="w-4 h-4 text-indigo-600" />
                        实时作战时间线 (SSE)
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 text-[10px] font-semibold px-2 py-0.5 rounded-full ${
                          sseConnected ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'
                        }`}
                      >
                        <Radio className="w-3 h-3" /> {sseConnected ? '实时流已连接' : '连接中'}
                      </span>
                    </div>

                    <div className="flex-1 max-h-[380px] overflow-y-auto py-4 px-1">
                      <ol className="relative border-l-2 border-slate-200 ml-2.5 space-y-4">
                        {timelines.map((ev) => {
                          const cat = TIMELINE_CATEGORY_META[ev.category] || TIMELINE_CATEGORY_META.command;
                          return (
                            <li key={ev.sequence_no} className="ml-5 relative">
                              <span
                                className={`absolute -left-[27px] top-1.5 w-3 h-3 rounded-full ring-4 ${cat.dot}`}
                              />
                              <div className="rounded-xl border border-slate-200/80 bg-slate-50/50 p-3 space-y-1.5">
                                {/* Top Meta: Exact Timestamp + Owner + Category */}
                                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span className="inline-flex items-center gap-1 font-mono font-bold text-slate-700 bg-white border border-slate-200 px-2 py-0.5 rounded-md">
                                      <Clock className="w-3 h-3 text-indigo-500" />
                                      {formatDateTime(ev.occurred_at)}
                                    </span>
                                    <span className="inline-flex items-center gap-1 font-semibold text-indigo-700 bg-indigo-50 px-2 py-0.5 rounded-md">
                                      <User className="w-3 h-3" />
                                      {ev.actor?.name || 'System'}
                                    </span>
                                  </div>
                                  <div className="flex items-center gap-1.5">
                                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${cat.badge}`}>
                                      {cat.label}
                                    </span>
                                    <span className="font-mono text-[10px] text-slate-400">#{ev.sequence_no}</span>
                                  </div>
                                </div>
                                {/* Main Progress Feedback */}
                                <div className="text-xs font-bold text-slate-900 leading-snug">{ev.title}</div>
                                {ev.summary && (
                                  <div className="text-[11px] text-slate-600 leading-relaxed bg-white/80 rounded-lg px-2.5 py-1.5 border border-slate-100">
                                    {ev.summary}
                                  </div>
                                )}
                              </div>
                            </li>
                          );
                        })}
                      </ol>
                    </div>

                    {detail.incident.status === 'closed' ? (
                      <div className="pt-3 border-t border-slate-100 text-[11px] text-emerald-700 bg-emerald-50/70 border border-emerald-200 rounded-lg px-3 py-2 flex items-center gap-1.5">
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                        <span>当前应急事件已完成处置并结案归档，无需继续填写处置进展。</span>
                      </div>
                    ) : (
                      <form onSubmit={handleAppendNote} className="pt-3 border-t border-slate-100 flex gap-2">
                        <input
                          value={noteInput}
                          onChange={(e) => setNoteInput(e.target.value)}
                          placeholder={`以「${actorName}」身份反馈应急进展并实时广播...`}
                          className="flex-1 px-3 py-1.5 border border-slate-200 rounded-lg text-xs focus:outline-none focus:border-indigo-500"
                        />
                        <button
                          type="submit"
                          className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer"
                        >
                          提交进展
                        </button>
                      </form>
                    )}
                  </div>

                  {/* Real IM Incident Chat Group Creation & Member Invite (5 cols) */}
                  <div className="lg:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs flex flex-col gap-3 text-xs">
                    <div className="flex items-center justify-between pb-2.5 border-b border-slate-100">
                      <span className="font-bold text-slate-800 flex items-center gap-1.5">
                        <Users className="w-4 h-4 text-indigo-600" />
                        应急作战群（一键拉群 / 加人进群）
                      </span>
                      <button
                        type="button"
                        onClick={() => setGroupAppCfgOpen((v) => !v)}
                        className="text-[11px] text-indigo-600 hover:underline font-semibold cursor-pointer"
                      >
                        {groupAppCfgOpen ? '收起凭证' : '配置应用凭证'}
                      </button>
                    </div>

                    {/* Platform Selector */}
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1 text-[11px]">
                        {(['feishu', 'dingtalk', 'wecom'] as const).map((p) => {
                          const appItem = imApps.find((a) => a.platform === p);
                          return (
                            <button
                              key={p}
                              type="button"
                              onClick={() => setImPreviewTab(p)}
                              className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer flex items-center gap-1 ${
                                imPreviewTab === p
                                  ? 'bg-indigo-600 text-white'
                                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                              }`}
                            >
                              <span>{p === 'feishu' ? '飞书' : p === 'dingtalk' ? '钉钉' : '企业微信'}</span>
                              {appItem?.has_secret && (
                                <span
                                  className={`w-1.5 h-1.5 rounded-full ${
                                    imPreviewTab === p ? 'bg-emerald-300' : 'bg-emerald-500'
                                  }`}
                                />
                              )}
                            </button>
                          );
                        })}
                      </div>
                      <span className="text-[10px] text-slate-400">
                        {imApps.find((a) => a.platform === imPreviewTab)?.has_secret
                          ? '已配置应用凭证'
                          : '未配置 AppID/Secret'}
                      </span>
                    </div>

                    {/* Inline Real IM App Credentials Config */}
                    {groupAppCfgOpen && (
                      <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 space-y-2">
                        <div className="text-[10px] text-slate-500">
                          配置企业自建应用凭证（{imPreviewTab === 'feishu' ? '飞书 AppID / AppSecret' : imPreviewTab === 'dingtalk' ? '钉钉 AppKey / AppSecret' : '企微 CorpID / CorpSecret'}），用于调用官方 OpenAPI 真实建群与拉人：
                        </div>
                        <input
                          value={groupAppForm.app_id}
                          onChange={(e) => setGroupAppForm((f) => ({ ...f, app_id: e.target.value }))}
                          placeholder={imPreviewTab === 'feishu' ? 'App ID (cli_xxx)' : imPreviewTab === 'dingtalk' ? 'AppKey' : 'CorpID'}
                          className="w-full px-2.5 py-1.5 border border-slate-200 rounded-md bg-white font-mono text-[11px]"
                        />
                        <input
                          type="password"
                          value={groupAppForm.app_secret}
                          onChange={(e) => setGroupAppForm((f) => ({ ...f, app_secret: e.target.value }))}
                          placeholder={
                            imApps.find((a) => a.platform === imPreviewTab)?.has_secret
                              ? `已保存 (${imApps.find((a) => a.platform === imPreviewTab)?.secret_masked})，留空不变`
                              : 'AppSecret / CorpSecret'
                          }
                          className="w-full px-2.5 py-1.5 border border-slate-200 rounded-md bg-white font-mono text-[11px]"
                        />
                        <button
                          type="button"
                          disabled={groupBusy}
                          onClick={async () => {
                            setGroupBusy(true);
                            try {
                              await saveSoarImApp(imPreviewTab, groupAppForm);
                              const refreshed = await fetchSoarImApps();
                              setImApps(refreshed.items || []);
                              setGroupAppCfgOpen(false);
                              showToast(`已保存 ${imPreviewTab} 建群应用凭证`);
                            } catch (e: any) {
                              showToast(`保存凭证失败：${e?.message}`);
                            } finally {
                              setGroupBusy(false);
                            }
                          }}
                          className="w-full py-1.5 rounded-md bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                        >
                          保存应用凭证
                        </button>
                      </div>
                    )}

                    {/* Select War Room Members by Role */}
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold text-slate-700">
                        勾选拉入应急群的人员（按角色 · 共选 {groupMembers.length} 人）：
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {responders.map((r) => {
                          const picked = groupMembers.includes(r.name);
                          return (
                            <button
                              key={r.id}
                              type="button"
                              onClick={() =>
                                setGroupMembers((prev) =>
                                  prev.includes(r.name) ? prev.filter((n) => n !== r.name) : [...prev, r.name]
                                )
                              }
                              className={`px-2 py-1 rounded-lg border text-[11px] font-medium transition-colors cursor-pointer ${
                                picked
                                  ? 'bg-indigo-50 border-indigo-400 text-indigo-800 font-semibold'
                                  : 'bg-white border-slate-200 text-slate-600 hover:border-slate-300'
                              }`}
                            >
                              {r.name}
                              <span className="ml-1 text-[10px] text-slate-400">{r.role}</span>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Existing Created Groups for This Incident */}
                    {(detail.chat_groups || []).length > 0 && (
                      <div className="space-y-1.5 pt-1 border-t border-slate-100">
                        <div className="text-[11px] font-semibold text-emerald-700">已建立的应急作战群：</div>
                        {(detail.chat_groups || []).map((g) => (
                          <div
                            key={g.id}
                            className="p-2.5 rounded-lg bg-emerald-50/70 border border-emerald-200/80 space-y-1.5"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-bold text-slate-900 truncate">{g.chat_name}</span>
                              <span className="px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-800 text-[10px] font-mono shrink-0">
                                {g.platform}
                              </span>
                            </div>
                            <div className="text-[10px] text-slate-600 font-mono truncate">
                              群ID: {g.chat_id} · 群成员 {g.members.length} 人（{g.members.map((m) => m.name).join('、')}）
                            </div>
                            <button
                              type="button"
                              disabled={groupBusy || groupMembers.length === 0}
                              onClick={async () => {
                                if (!selectedId) return;
                                setGroupBusy(true);
                                try {
                                  await inviteIncidentChatGroup(selectedId, {
                                    group_id: g.id,
                                    member_names: groupMembers,
                                    actor_name: actorName,
                                  });
                                  await loadDetail(selectedId);
                                  showToast(`已邀请选定人员加入应急群「${g.chat_name}」`);
                                } catch (e: any) {
                                  showToast(`拉人进群失败：${e?.message}`);
                                } finally {
                                  setGroupBusy(false);
                                }
                              }}
                              className="w-full py-1 rounded-md bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                            >
                              拉选定人员进群
                            </button>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Action Button: Create New Group */}
                    <button
                      type="button"
                      disabled={groupBusy || groupMembers.length === 0}
                      onClick={async () => {
                        if (!selectedId) return;
                        setGroupBusy(true);
                        try {
                          const r = await createIncidentChatGroup(selectedId, {
                            platform: imPreviewTab,
                            member_names: groupMembers,
                            actor_name: actorName,
                          });
                          await loadDetail(selectedId);
                          showToast(`已创建 ${r.group.platform} 应急作战群（群ID: ${r.group.chat_id}）`);
                        } catch (e: any) {
                          showToast(`一键拉群失败：${e?.message}`);
                        } finally {
                          setGroupBusy(false);
                        }
                      }}
                      className="mt-auto w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                      <Send className="w-3.5 h-3.5" />
                      {groupBusy ? '正在调用 IM 接口...' : `一键拉 ${imPreviewTab === 'feishu' ? '飞书' : imPreviewTab === 'dingtalk' ? '钉钉' : '企业微信'} 应急群`}
                    </button>
                  </div>
                </div>
                )}
              </>
            )}
          </div>
        </div>
      ) : activeSection === 'playbooks' ? (
        <div className="space-y-4">
          <WorkflowDesignerView />
          <details className="bg-white rounded-xl border border-slate-200/80 p-3 shadow-2xs">
            <summary className="text-xs font-semibold text-slate-700 cursor-pointer">
              经典 SOAR 线性剧本与外部 ITSM 工单连接器配置（向下兼容）
            </summary>
            <div className="mt-3">
              <SoarPlaybookManager
                playbooks={playbooks}
                responders={responders}
                initialMode={playbookMode}
                onReload={loadPlaybooksAndResponders}
                onNotify={setToast}
              />
            </div>
          </details>
        </div>
      ) : activeSection === 'automation' ? (
        <AutomationMonitorView />
      ) : activeSection === 'metrics' ? (
        <OrchestrationMetricsView />
      ) : (
        <DispatchScheduleView isAdmin={currentUser?.role === 'admin'} />
      )}

      {/* Launch Emergency Incident Modal (Dual-Mode: CVE Vulnerability + SOC Security Incident) */}
      {launchModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden text-xs">
            <div className="px-5 py-3.5 bg-white border-b border-slate-200 text-slate-900 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold flex items-center gap-1.5">
                  <Siren className="w-4 h-4 text-rose-600" /> 发起应急响应立案（漏洞 / SOC 安全事件）
                </h3>
                <p className="text-[11px] text-slate-500">
                  支持 CVE 漏洞应急碰撞与安全事件双轨响应
                </p>
              </div>
              <button onClick={() => setLaunchModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleLaunchModalSubmit} className="p-5 space-y-3.5">
              <div className="grid grid-cols-2 gap-1.5 p-1 bg-slate-100 rounded-xl">
                <button
                  type="button"
                  onClick={() => setLaunchMode('vuln')}
                  className={`py-1.5 rounded-lg font-bold cursor-pointer transition-colors ${
                    launchMode === 'vuln' ? 'bg-white text-indigo-700 shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  漏洞应急立案 (CVE)
                </button>
                <button
                  type="button"
                  onClick={() => setLaunchMode('soc')}
                  className={`py-1.5 rounded-lg font-bold cursor-pointer transition-colors ${
                    launchMode === 'soc' ? 'bg-white text-purple-700 shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  SOC 安全事件立案
                </button>
              </div>

              {launchMode === 'vuln' ? (
                <>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">关联CVE编号（推荐，自动拉取CVSS/OSV/AI规则）</label>
                    <input
                      value={launchForm.cve_id}
                      onChange={(e) => setLaunchForm({ ...launchForm, cve_id: e.target.value })}
                      placeholder="例如 CVE-2025-24813 或 CVE-2026-142748"
                      className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">应急事件标题（填了CVE时可留空自动生成）</label>
                    <input
                      value={launchForm.title}
                      onChange={(e) => setLaunchForm({ ...launchForm, title: e.target.value })}
                      placeholder="如：核心网关Tomcat紧急漏洞应急排查"
                      className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                    />
                  </div>
                </>
              ) : (
                <>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1.5">快速选择 SOC 典型攻击/风险场景预设</label>
                    <div className="grid grid-cols-2 gap-1.5">
                      {SOC_SCENARIO_PRESETS.map((preset) => (
                        <button
                          key={preset.key}
                          type="button"
                          onClick={() =>
                            setLaunchForm((prev) => ({
                              ...prev,
                              title: preset.title,
                              summary: preset.summary,
                              severity: preset.severity,
                            }))
                          }
                          className="text-left px-2.5 py-1.5 rounded-lg border border-purple-200/80 bg-purple-50/50 hover:bg-purple-100/70 text-purple-900 font-semibold cursor-pointer transition-colors"
                        >
                          {preset.label}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">SOC 安全事件标题</label>
                    <input
                      value={launchForm.title}
                      onChange={(e) => setLaunchForm({ ...launchForm, title: e.target.value })}
                      placeholder="例如：[SOC安全事件] 生产数据库服务器异常SSH登录与越权导出"
                      className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-purple-500"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">攻击源 IP / 受影响资产（选填）</label>
                    <input
                      value={launchForm.socTarget}
                      onChange={(e) => setLaunchForm({ ...launchForm, socTarget: e.target.value })}
                      placeholder="例如：185.220.101.4 -> prod-db-01 / 账号 ops_backup"
                      className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-purple-500"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">研判摘要与处置要点（选填）</label>
                    <textarea
                      rows={2}
                      value={launchForm.summary}
                      onChange={(e) => setLaunchForm({ ...launchForm, summary: e.target.value })}
                      placeholder="描述检测命中依据、潜在横向影响与遏制建议..."
                      className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-purple-500"
                    />
                  </div>
                </>
              )}

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">事件严重等级</label>
                  <select
                    value={launchForm.severity}
                    onChange={(e) => setLaunchForm({ ...launchForm, severity: e.target.value as any })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="critical">P0 超危 (Critical)</option>
                    <option value="high">P1 高危 (High)</option>
                    <option value="medium">P2 中危 (Medium)</option>
                    <option value="low">P3 低危 (Low)</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">SLA处置时限（小时）</label>
                  <input
                    type="number"
                    min={1}
                    max={720}
                    value={launchForm.sla_hours}
                    onChange={(e) => setLaunchForm({ ...launchForm, sla_hours: Number(e.target.value) })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">应急负责人</label>
                  <select
                    value={launchForm.commander}
                    onChange={(e) => setLaunchForm({ ...launchForm, commander: e.target.value })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value={actorName}>{actorName} (当前用户)</option>
                    {responders.map((r) => (
                      <option key={r.id} value={r.name}>
                        {r.name} · {r.role}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">自动执行编排剧本</label>
                  <select
                    value={launchForm.playbook_id}
                    onChange={(e) => setLaunchForm({ ...launchForm, playbook_id: e.target.value })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="">不自动执行剧本</option>
                    {playbooks
                      .filter((p) => p.enabled)
                      .map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name}
                        </option>
                      ))}
                  </select>
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setLaunchModalOpen(false)}
                  className="px-4 py-2 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                >
                  取消
                </button>
                <button
                  disabled={creating}
                  type="submit"
                  className={`px-5 py-2 rounded-lg text-white font-bold cursor-pointer disabled:opacity-50 ${
                    launchMode === 'soc' ? 'bg-purple-600 hover:bg-purple-700' : 'bg-rose-600 hover:bg-rose-700'
                  }`}
                >
                  {creating
                    ? '正在立案并执行编排...'
                    : launchMode === 'soc'
                    ? '确认启动 SOC 事件应急'
                    : '确认启动漏洞应急响应'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Import Open SOC & Unified Audit Events Modal */}
      {socImportOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-2xl overflow-hidden text-xs">
            <div className="px-5 py-3.5 bg-white border-b border-slate-200 text-slate-900 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold flex items-center gap-1.5">
                  <Inbox className="w-4 h-4 text-indigo-600" /> 从安全事件引入待处置工单
                </h3>
                <p className="text-[11px] text-slate-500">
                  将待处置的安全告警拉入作战室立案并流转处置
                </p>
              </div>
              <button onClick={() => setSocImportOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-5 max-h-[70vh] overflow-y-auto space-y-4">
              {socImportLoading ? (
                <div className="py-10 text-center text-slate-400">正在拉取 AgenticSOC 工单与风险审计事件...</div>
              ) : (
                <>
                  <div className="space-y-2">
                    <div className="font-bold text-slate-800 flex items-center justify-between">
                      <span>AgenticSOC 待处置安全工单 ({socImportTickets.length})</span>
                      <span className="text-[11px] font-normal text-slate-400">/agentic-soc/api/v1/incident-tickets</span>
                    </div>
                    {socImportTickets.length === 0 ? (
                      <div className="p-4 rounded-xl bg-slate-50 text-slate-400 text-center">暂无未闭环的 AgenticSOC 安全工单</div>
                    ) : (
                      <div className="space-y-1.5">
                        {socImportTickets.map((t) => (
                          <div
                            key={t.id}
                            className="p-3 rounded-xl border border-slate-200/80 hover:border-purple-300 bg-slate-50/40 flex items-center justify-between gap-3"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <span className="font-mono font-bold text-purple-700">{t.id}</span>
                                <span className="px-1.5 py-0.5 rounded bg-purple-100 text-purple-800 text-[10px] font-bold uppercase">
                                  {t.severity}
                                </span>
                                <span className="text-[10px] text-slate-400">{t.status || 'open'}</span>
                              </div>
                              <div className="mt-1 font-semibold text-slate-800 truncate">{t.title}</div>
                            </div>
                            <button
                              type="button"
                              disabled={socImportingId === `t-${t.id}`}
                              onClick={() =>
                                handleImportSocEvent({
                                  importKey: `t-${t.id}`,
                                  title: `[AgenticSOC ${t.id}] ${t.title}`,
                                  summary: `来源 AgenticSOC 工单 ${t.id}，责任人：${t.assignee || '未指派'}，首次发现：${t.first_seen_at}`,
                                  severity: t.severity || 'high',
                                  triggerSource: 'agentic_soc',
                                })
                              }
                              className="px-3 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-700 text-white font-semibold shrink-0 cursor-pointer disabled:opacity-50"
                            >
                              {socImportingId === `t-${t.id}` ? '导入中...' : '转入 SOAR 立案'}
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="space-y-2 pt-2 border-t border-slate-100">
                    <div className="font-bold text-slate-800 flex items-center justify-between">
                      <span>统一风险审计开放事件 ({socImportAudits.length})</span>
                      <span className="text-[11px] font-normal text-slate-400">/api/data-security/unified-audit</span>
                    </div>
                    {socImportAudits.length === 0 ? (
                      <div className="p-4 rounded-xl bg-slate-50 text-slate-400 text-center">暂无待处置的风险审计告警</div>
                    ) : (
                      <div className="space-y-1.5">
                        {socImportAudits.map((ev) => (
                          <div
                            key={ev.id}
                            className="p-3 rounded-xl border border-slate-200/80 hover:border-indigo-300 bg-slate-50/40 flex items-center justify-between gap-3"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <span className="px-1.5 py-0.5 rounded bg-rose-100 text-rose-800 text-[10px] font-bold uppercase">
                                  {ev.severity}
                                </span>
                                <span className="font-mono text-[11px] font-semibold text-slate-700">{ev.asset_name}</span>
                                <span className="text-[10px] text-slate-400">
                                  {ev.actor} @ {ev.source_ip}
                                </span>
                              </div>
                              <div className="mt-1 font-semibold text-slate-800 truncate">{ev.event_type}</div>
                              <div className="text-[11px] text-slate-500 truncate">{ev.detail}</div>
                            </div>
                            <button
                              type="button"
                              disabled={socImportingId === `a-${ev.id}`}
                              onClick={() =>
                                handleImportSocEvent({
                                  importKey: `a-${ev.id}`,
                                  title: `[统一审计 · ${ev.scenario}] ${ev.event_type} (${ev.asset_name})`,
                                  summary: `账号 ${ev.actor} 从 ${ev.source_ip} 触发审计规则：${ev.detail}`,
                                  severity: ev.severity || 'high',
                                  triggerSource: 'unified_risk_audit',
                                })
                              }
                              className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold shrink-0 cursor-pointer disabled:opacity-50"
                            >
                              {socImportingId === `a-${ev.id}` ? '导入中...' : '转入 SOAR 立案'}
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Work Order Detail Modal */}
      {selectedWo && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-xl overflow-hidden text-xs">
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between">
              <div>
                <div className="font-mono font-bold text-sm">{selectedWo.work_order_no} · 工单处置详情</div>
                <div className="text-[11px] text-slate-300 mt-0.5">
                  {selectedWo.hostname} ({selectedWo.ip_address}) · {selectedWo.business_unit}
                </div>
              </div>
              <button onClick={() => setSelectedWo(null)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-5 space-y-4">
              <div className="grid grid-cols-2 gap-3 bg-slate-50 p-3.5 rounded-xl border border-slate-200/80">
                <div>
                  <span className="text-slate-400">当前状态：</span>
                  <b className="text-indigo-700">
                    {RESPONSE_PROFILES[classifyResponseCategory(detail?.incident, selectedWo)].statusLabels[selectedWo.status] || selectedWo.status_label}
                  </b>
                </div>
                <div>
                  <span className="text-slate-400">资产责任人：</span>
                  <b className="text-slate-800">{selectedWo.owner}</b>
                </div>
                <div className="col-span-2">
                  <span className="text-slate-400">命中组件版本：</span>
                  <b className="text-slate-800 font-mono">{selectedWo.component}</b>
                </div>
                <div>
                  <span className="text-slate-400">派单时间：</span>
                  <span className="font-mono text-slate-700">{formatDateTime(selectedWo.created_at)}</span>
                </div>
                <div>
                  <span className="text-slate-400">SLA截止：</span>
                  <span className="font-mono text-rose-600 font-semibold">{formatDateTime(selectedWo.due_at)}</span>
                </div>
                <div>
                  <span className="text-slate-400">认领时间：</span>
                  <span className="font-mono text-slate-700">{formatDateTime(selectedWo.claimed_at)}</span>
                </div>
                <div>
                  <span className="text-slate-400">修复/防护时间：</span>
                  <span className="font-mono text-slate-700">{formatDateTime(selectedWo.fixed_at)}</span>
                </div>
                <div className="col-span-2">
                  <span className="text-slate-400">复测验证时间：</span>
                  <span className="font-mono text-emerald-700 font-semibold">{formatDateTime(selectedWo.verified_at)}</span>
                </div>
              </div>

              {(() => {
                const woCat = classifyResponseCategory(detail?.incident, selectedWo);
                const woProf = RESPONSE_PROFILES[woCat];
                const isWoClosed = selectedWo.status === 'verified' || selectedWo.status === 'exempted';
                const modalStatuses: Array<SoarWorkOrder['status']> =
                  woCat === 'acl_policy'
                    ? ['claimed', 'waf_patched', 'upgraded', 'verified', 'exempted']
                    : ['claimed', 'waf_patched', 'upgraded', 'verified', 'exempted'];
                return (
                  <>
                    {isWoClosed ? (
                      <div className="p-3 rounded-lg bg-emerald-50/70 border border-emerald-200 text-emerald-800 space-y-1">
                        <div className="font-bold flex items-center gap-1.5">
                          <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                          工单已处置完成（{woProf.statusLabels[selectedWo.status] || selectedWo.status_label}），无需继续填写
                        </div>
                        {selectedWo.note && (
                          <div className="text-[11px] text-slate-700 bg-white/80 rounded px-2.5 py-1.5 border border-emerald-100">
                            处置记录：{selectedWo.note}
                          </div>
                        )}
                      </div>
                    ) : (
                      <div>
                        <label className="block font-semibold text-slate-700 mb-1">
                          处置进展与复测备注（{woProf.label}）
                        </label>
                        <textarea
                          rows={3}
                          value={woNoteDraft}
                          onChange={(e) => setWoNoteDraft(e.target.value)}
                          placeholder={woProf.guidance}
                          className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                        />
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100">
                      <div className="flex flex-wrap gap-1.5">
                        {!isWoClosed &&
                          modalStatuses.map((st) => (
                            <button
                              key={st}
                              type="button"
                              disabled={busyMsg === selectedWo.id}
                              onClick={() => handleWorkOrderTransition(selectedWo, st, woNoteDraft)}
                              className={`px-2.5 py-1.5 rounded-lg font-semibold cursor-pointer ${
                                selectedWo.status === st
                                  ? 'bg-indigo-600 text-white'
                                  : 'bg-slate-100 text-slate-700 hover:bg-indigo-50 hover:text-indigo-700'
                              }`}
                            >
                              {woProf.statusLabels[st]}
                            </button>
                          ))}
                        {!isWoClosed &&
                          selectedWo.external_sync_status !== 'synced' &&
                          selectedWo.external_sync_status !== 'closed_remote' && (
                            <button
                              type="button"
                              disabled={busyMsg === selectedWo.id}
                              onClick={async () => {
                                setBusyMsg(selectedWo.id);
                                try {
                                  const res = await dispatchSoarWorkOrderExternal(selectedWo.id, { actor_name: actorName });
                                  if (selectedId) await loadDetail(selectedId);
                                  setToast(`已推送至外部工单系统：${res.dispatch?.external_ticket_id || 'OK'}`);
                                } catch (err: any) {
                                  setToast(err?.message || '请先在「应急流程编排 → 工单系统集成」配置外部工单连接器');
                                } finally {
                                  setBusyMsg(null);
                                }
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-900 text-white font-semibold cursor-pointer disabled:opacity-50"
                            >
                              <Send className="w-3 h-3" /> 推送至外部工单系统
                            </button>
                          )}
                      </div>
                      <button
                        type="button"
                        onClick={() => setSelectedWo(null)}
                        className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                      >
                        关闭
                      </button>
                    </div>
                  </>
                );
              })()}
            </div>
          </div>
        </div>
      )}

      {/* AI Rule Full Code Preview Modal */}
      {previewRule && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-2xl overflow-hidden text-xs">
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${getRuleMeta(previewRule.rule_type).badgeCls}`}>
                    {getRuleMeta(previewRule.rule_type).categoryLabel}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-white/15 text-slate-100 text-[10px]">
                    适用产品：{getRuleMeta(previewRule.rule_type).products}
                  </span>
                </div>
                <div className="font-bold text-sm leading-snug">{previewRule.title}</div>
              </div>
              <button onClick={() => setPreviewRule(null)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-5 space-y-3">
              {previewRule.explanation && (
                <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-900 leading-relaxed">
                  {previewRule.explanation}
                </div>
              )}
              <div className="relative">
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard?.writeText(previewRule.content || '');
                    setCopiedRuleId(previewRule.id);
                    setTimeout(() => setCopiedRuleId(null), 1500);
                  }}
                  className="absolute right-3 top-3 inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-100 text-[11px] font-semibold cursor-pointer"
                >
                  {copiedRuleId === previewRule.id ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  {copiedRuleId === previewRule.id ? '已复制' : '复制规则'}
                </button>
                <pre className="p-4 rounded-xl bg-slate-950 text-slate-100 font-mono text-[11px] max-h-[380px] overflow-auto leading-relaxed whitespace-pre-wrap break-all">
                  {previewRule.content || '# 规则内容为空'}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
      <SecDeptTicketModal
        open={secTicketOpen}
        onClose={() => setSecTicketOpen(false)}
        onImported={async (incidentId, incidentNo, woCount) => {
          setToast(
            `已引入安全部工单，自动生成应急事件 ${incidentNo} 及 ${woCount} 项可委派处置工单`
          );
          await loadListAndOverview(incidentId);
          await loadDetail(incidentId);
          onChangeSection('command');
        }}
      />

      {delegateWo && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-xl border border-slate-200 shadow-xl w-full max-w-md overflow-hidden text-xs">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
              <div className="flex items-center gap-2 font-bold text-slate-900 text-sm">
                <ArrowRightLeft className="w-4 h-4 text-blue-700" />
                工单转派 / 委派处理
              </div>
              <button
                type="button"
                onClick={() => setDelegateWo(null)}
                className="text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-4 space-y-3">
              <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-[11px] space-y-1">
                <div className="font-mono font-bold text-slate-800">{delegateWo.work_order_no}</div>
                <div className="text-slate-600">
                  主机：{delegateWo.hostname} ({delegateWo.ip_address}) · 组件：{delegateWo.component}
                </div>
                <div className="text-slate-500">当前处置人：{delegateWo.owner || '未指派'}</div>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">
                  新处置人（接手人姓名或账号） *
                </label>
                <input
                  value={delegateOwner}
                  onChange={(e) => setDelegateOwner(e.target.value)}
                  placeholder="例如：于灏 / 韦鹏飞 / 张伟"
                  className="w-full px-3 py-1.5 rounded-lg border border-slate-200 text-xs focus:outline-none focus:border-blue-500"
                />
                {responders.length > 0 && (
                  <div className="flex flex-wrap gap-1 mt-1.5">
                    {responders.slice(0, 6).map((r) => (
                      <button
                        key={r.id}
                        type="button"
                        onClick={() => setDelegateOwner(r.name)}
                        className="px-2 py-0.5 rounded bg-slate-100 hover:bg-blue-50 hover:text-blue-700 text-[10px] text-slate-600 cursor-pointer"
                      >
                        {r.name}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">转派说明（可选）</label>
                <input
                  value={delegateReason}
                  onChange={(e) => setDelegateReason(e.target.value)}
                  placeholder="例如：由应用运维组接手升级 Kibana 并复验"
                  className="w-full px-3 py-1.5 rounded-lg border border-slate-200 text-xs focus:outline-none focus:border-blue-500"
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setDelegateWo(null)}
                  className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="button"
                  disabled={delegating || !delegateOwner.trim()}
                  onClick={handleDelegateWorkOrder}
                  className="px-4 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer disabled:opacity-50"
                >
                  {delegating ? '转派中...' : '确认转派'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
