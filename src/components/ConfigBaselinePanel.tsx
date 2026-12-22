import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Database,
  Download,
  RefreshCw,
  Shield,
  ShieldAlert,
  Siren,
  Sliders,
  Trash2,
  Upload,
  Webhook,
  X,
} from 'lucide-react';
import {
  deleteAttackSurfaceFinding,
  fetchAclAuditOverview,
  fetchAttackSurfaceFindings,
  fetchDataBaselines,
  ingestAttackSurfaceFindings,
  runAclAuditNow,
  triggerBaselineScan,
  type AclAuditFinding,
  type AttackSurfaceFinding,
  type DataBaselineCheck,
} from '../api';

interface ConfigBaselinePanelProps {
  onLaunchSoar?: (title: string, severity?: string) => void;
}

interface UnifiedBaselineRow {
  id: string;
  findingId?: string;
  plane: 'netsec' | 'datasec';
  source: 'system' | 'scanner_api' | 'manual_upload';
  sourceLabel: string;
  domain: string;
  title: string;
  asset: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'pass' | 'fail' | 'warning';
  detail: string;
  recommendation: string;
}

const SEV_BADGE: Record<string, string> = {
  critical: 'bg-rose-100 text-rose-700 border-rose-200',
  high: 'bg-orange-100 text-orange-700 border-orange-200',
  medium: 'bg-amber-100 text-amber-700 border-amber-200',
  low: 'bg-slate-100 text-slate-600 border-slate-200',
};

const SEV_LABEL: Record<string, string> = {
  critical: '超危',
  high: '高危',
  medium: '中危',
  low: '低危',
};

const STATUS_BADGE: Record<string, string> = {
  pass: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  fail: 'bg-rose-50 text-rose-700 border-rose-200',
  warning: 'bg-amber-50 text-amber-700 border-amber-200',
};

const STATUS_LABEL: Record<string, string> = {
  pass: '合规',
  fail: '不合规',
  warning: '告警',
};

const CSV_TEMPLATE = [
  '基线分类,检查域,基线项,关联资产,风险等级,合规状态,问题描述,修复建议',
  '网络安全基线,SSH加固,禁止 root 密码直接远程登录,prod-app-01 (10.20.1.11),high,fail,sshd_config 中 PermitRootLogin 为 yes,修改 PermitRootLogin no 并仅允许密钥登录',
  '网络安全基线,防火墙访问控制,禁止公网放通 3306 数据库端口,border-fw-01,critical,fail,存在 0.0.0.0/0 -> 3306 允许策略,收窄源地址至内网应用网段',
  '数据安全基线,密钥管理,核心业务表列加密密钥定期轮转,orders_db.payment_records,medium,warning,KMS 密钥已超过 180 天未轮转,在 KMS 启用 90 天自动轮转策略',
].join('\n');

const JSON_SAMPLE = JSON.stringify(
  {
    category: 'config_baseline',
    source_type: 'scanner_api',
    scanner_name: '基线核查工具',
    items: [
      {
        plane: 'netsec',
        domain: 'SSH加固',
        title: 'SSH 空密码登录检查未通过',
        asset: 'prod-web-02',
        asset_ip: '10.20.1.22',
        severity: 'high',
        status: 'fail',
        detail: 'PermitEmptyPasswords 未显式设置为 no',
        recommendation: '配置 PermitEmptyPasswords no 并重载 sshd',
      },
      {
        plane: 'datasec',
        domain: '加密脱敏',
        title: '敏感证件号导出接口缺少动态脱敏',
        asset: 'api-user-export',
        severity: 'high',
        status: 'fail',
        detail: '接口响应直接返回明文 18 位身份证号',
        recommendation: '接入动态脱敏规则保留前 6 后 4 位',
      },
    ],
  },
  null,
  2
);

const UPLOAD_SCHEMA_SPEC = [
  { cn: '基线分类', en: 'plane', required: '选填', values: '网络安全基线 / netsec、数据安全基线 / datasec（默认 netsec）' },
  { cn: '检查域', en: 'domain', required: '选填', values: '如：防火墙访问控制、SSH加固、端口暴露、身份认证、密钥管理、加密脱敏' },
  { cn: '基线项', en: 'title', required: '必填', values: '配置基线核查项名称或问题描述标题' },
  { cn: '关联资产', en: 'asset / asset_ip', required: '必填', values: '主机名、IP、防火墙设备名、数据库表或 API 名称' },
  { cn: '风险等级', en: 'severity', required: '选填', values: 'critical(超危) / high(高危) / medium(中危) / low(低危)，默认 high' },
  { cn: '合规状态', en: 'status', required: '选填', values: 'fail(不合规) / warning(告警) / pass(合规)，默认 fail' },
  { cn: '问题描述', en: 'detail', required: '选填', values: '具体不合规配置值或核查证据' },
  { cn: '修复建议', en: 'recommendation', required: '选填', values: '标准加固命令或整改措施' },
];

function normalizeSev(raw?: string): 'critical' | 'high' | 'medium' | 'low' {
  const s = String(raw || '').toLowerCase();
  if (s === 'critical' || s === 'p0' || s.includes('超危') || s.includes('严重')) return 'critical';
  if (s === 'high' || s === 'p1' || s.includes('高')) return 'high';
  if (s === 'medium' || s === 'p2' || s.includes('中')) return 'medium';
  return 'low';
}

function inferPlane(rawPlane?: string, domain?: string, title?: string): 'netsec' | 'datasec' {
  const txt = `${rawPlane || ''} ${domain || ''} ${title || ''}`.toLowerCase();
  if (/datasec|data_sec|数安|数据安全|脱敏|加密|密钥|分类分级|血缘|dlp|kms|tde/.test(txt)) {
    return 'datasec';
  }
  return 'netsec';
}

function inferComplianceStatus(rawStatus?: string): 'pass' | 'fail' | 'warning' {
  const s = String(rawStatus || '').toLowerCase();
  if (/pass|fixed|compliant|合规|通过|已修复/.test(s)) return 'pass';
  if (/warn|告警|警告/.test(s)) return 'warning';
  return 'fail';
}

export const ConfigBaselinePanel: React.FC<ConfigBaselinePanelProps> = ({ onLaunchSoar }) => {
  const [dataBaselines, setDataBaselines] = useState<DataBaselineCheck[]>([]);
  const [aclFindings, setAclFindings] = useState<AclAuditFinding[]>([]);
  const [portFindings, setPortFindings] = useState<AttackSurfaceFinding[]>([]);
  const [weakFindings, setWeakFindings] = useState<AttackSurfaceFinding[]>([]);
  const [importedBaselines, setImportedBaselines] = useState<AttackSurfaceFinding[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);

  const [planeFilter, setPlaneFilter] = useState<'all' | 'netsec' | 'datasec'>('all');
  const [sevFilter, setSevFilter] = useState<'all' | 'critical' | 'high' | 'medium' | 'low'>('all');
  const [onlyNonCompliant, setOnlyNonCompliant] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);

  // API & Manual Upload Modals
  const [apiModalOpen, setApiModalOpen] = useState(false);
  const [uploadModalOpen, setUploadModalOpen] = useState(false);
  const [uploadScannerName, setUploadScannerName] = useState('手工基线核查报告');
  const [uploadContent, setUploadContent] = useState('');
  const [uploading, setUploading] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [dbRes, aclRes, portsRes, weakRes, impRes] = await Promise.all([
        fetchDataBaselines().catch(() => ({ items: [] })),
        fetchAclAuditOverview().catch(() => ({ findings: [] as AclAuditFinding[] })),
        fetchAttackSurfaceFindings({ category: 'port_acl', status: 'open', limit: 60 }).catch(() => ({ items: [] })),
        fetchAttackSurfaceFindings({ category: 'weak_pass', status: 'open', limit: 60 }).catch(() => ({ items: [] })),
        fetchAttackSurfaceFindings({ category: 'config_baseline', limit: 200 }).catch(() => ({ items: [] })),
      ]);
      setDataBaselines(dbRes.items || []);
      setAclFindings((aclRes as any).findings || []);
      setPortFindings(portsRes.items || []);
      setWeakFindings(weakRes.items || []);
      setImportedBaselines(impRes.items || []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleRescan = async () => {
    setScanning(true);
    setMsg(null);
    try {
      await Promise.all([
        triggerBaselineScan().catch(() => null),
        runAclAuditNow().catch(() => null),
      ]);
      await loadAll();
      setMsg({ ok: true, text: '已完成网络安全基线与数据安全基线全量复检' });
    } finally {
      setScanning(false);
    }
  };

  const handleDownloadCsvTemplate = () => {
    const blob = new Blob([`\uFEFF${CSV_TEMPLATE}`], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegisops_config_baseline_template.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleFileSelected = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      setUploadContent(String(reader.result || ''));
    };
    reader.readAsText(file, 'utf-8');
  };

  const handleManualUpload = async () => {
    if (!uploadContent.trim()) {
      setMsg({ ok: false, text: '请先选择 CSV/JSON 文件或粘贴报告内容' });
      return;
    }
    setUploading(true);
    setMsg(null);
    try {
      const res = await ingestAttackSurfaceFindings({
        category: 'config_baseline',
        source_type: 'manual_upload',
        scanner_name: uploadScannerName.trim() || '手工基线报告',
        content: uploadContent.trim(),
      });
      setUploadModalOpen(false);
      setUploadContent('');
      setMsg({
        ok: true,
        text: `解析成功（${res.format_detected || '自动识别'}）：新增 ${res.inserted} 条，更新 ${res.updated} 条配置基线记录`,
      });
      await loadAll();
    } catch (e: any) {
      setMsg({ ok: false, text: e?.message || '报告解析失败，请核对字段格式' });
    } finally {
      setUploading(false);
    }
  };

  const handleDeleteFinding = async (findingId: string) => {
    if (!window.confirm('确认删除该条导入的配置基线记录？')) return;
    try {
      await deleteAttackSurfaceFinding(findingId);
      setMsg({ ok: true, text: '已删除该条配置基线记录' });
      await loadAll();
    } catch (e: any) {
      setMsg({ ok: false, text: e?.message || '删除失败' });
    }
  };

  const rows = useMemo<UnifiedBaselineRow[]>(() => {
    const list: UnifiedBaselineRow[] = [];

    // 1. API对接与手工上传的配置基线记录
    importedBaselines.forEach((f) => {
      const raw = (f.raw_json || {}) as Record<string, any>;
      const rawPlane = raw.plane || raw['基线分类'] || f.acl_policy;
      const domain = raw.domain || raw['检查域'] || f.service_name || '外部基线核查';
      const rawStatus = raw.status || raw['合规状态'] || (f.status === 'fixed' ? 'pass' : 'fail');
      const srcType = f.source_type === 'manual_upload' ? 'manual_upload' : 'scanner_api';
      list.push({
        id: `imp-${f.id}`,
        findingId: f.id,
        plane: inferPlane(rawPlane, domain, f.title),
        source: srcType,
        sourceLabel: srcType === 'manual_upload' ? '手工上传' : 'API对接',
        domain,
        title: f.title,
        asset: f.asset_ip ? `${f.asset_name} (${f.asset_ip})` : f.asset_name,
        severity: normalizeSev(f.severity),
        status: inferComplianceStatus(rawStatus),
        detail: f.detail || '',
        recommendation: f.remediation || '',
      });
    });

    // 2. 网络安全基线：防火墙 ACL 过粗/冗余/过期/孤儿策略
    aclFindings.forEach((f, idx) => {
      list.push({
        id: `acl-${f.rule_id || idx}-${f.finding_type}`,
        plane: 'netsec',
        source: 'system',
        sourceLabel: '系统巡检',
        domain: '防火墙访问控制',
        title: f.title || f.rule_name || '防火墙策略合规异常',
        asset: f.asset_ref || f.business_system || '边界防火墙',
        severity: normalizeSev(f.severity),
        status: normalizeSev(f.severity) === 'critical' || normalizeSev(f.severity) === 'high' ? 'fail' : 'warning',
        detail: f.detail || f.reason || '策略存在过粗放通、冗余或过期风险',
        recommendation: f.recommendation || '按最小权限原则收窄源/目的网段与端口，清理过期冗余策略',
      });
    });

    // 3. 网络安全基线：高危端口公网/内网暴露基线
    portFindings.slice(0, 20).forEach((p) => {
      list.push({
        id: `port-${p.id}`,
        plane: 'netsec',
        source: 'system',
        sourceLabel: '系统巡检',
        domain: '端口暴露基线',
        title: p.title || `高危端口暴露 :${p.port || ''}`,
        asset: p.asset_ip || p.asset_name || '未知主机',
        severity: normalizeSev(p.severity),
        status: 'fail',
        detail: p.detail || `服务 ${p.service_name || '-'} 监听端口 ${p.port || '-'}`,
        recommendation: p.remediation || '关闭非必要监听端口或通过安全组/防火墙限制来源 IP 访问',
      });
    });

    // 4. 网络安全基线：弱口令与认证加固基线
    weakFindings.slice(0, 20).forEach((w) => {
      list.push({
        id: `weak-${w.id}`,
        plane: 'netsec',
        source: 'system',
        sourceLabel: '系统巡检',
        domain: '认证口令基线',
        title: w.title || '存在弱口令或默认凭据风险',
        asset: w.asset_ip || w.asset_name || '未知主机',
        severity: normalizeSev(w.severity),
        status: 'fail',
        detail: w.detail || `组件 ${w.service_name || '-'} 存在弱口令/未授权风险`,
        recommendation: w.remediation || '立即修改强口令并启用多因素认证或密钥登录',
      });
    });

    if (aclFindings.length === 0) {
      list.push({
        id: 'netsec-acl-default-pass',
        plane: 'netsec',
        source: 'system',
        sourceLabel: '系统巡检',
        domain: '防火墙访问控制',
        title: '边界防火墙默认拒绝与最小权限策略检查',
        asset: '全网边界策略',
        severity: 'low',
        status: 'pass',
        detail: '当前未检出高危全通或过期孤儿策略',
        recommendation: '保持定期策略审计与变更复核',
      });
    }
    if (portFindings.length === 0) {
      list.push({
        id: 'netsec-port-default-pass',
        plane: 'netsec',
        source: 'system',
        sourceLabel: '系统巡检',
        domain: '端口暴露基线',
        title: '公网高危管理端口（22/3389/6379/3306）收敛检查',
        asset: '纳管主机资产',
        severity: 'low',
        status: 'pass',
        detail: '未发现待处置的高危暴露端口',
        recommendation: '持续开启周期性端口巡检',
      });
    }

    // 5. 数据安全基线：全部数据安全合规检查项
    dataBaselines.forEach((b) => {
      const st = b.status === 'pass' ? 'pass' : b.status === 'warning' ? 'warning' : 'fail';
      list.push({
        id: `dsc-${b.id}`,
        plane: 'datasec',
        source: 'system',
        sourceLabel: '系统巡检',
        domain: b.domain || '数据安全基线',
        title: b.title || b.check_code,
        asset: b.affected_assets || '平台数据资产',
        severity: normalizeSev(b.risk_level),
        status: st,
        detail: b.detail || b.description || '',
        recommendation: b.remediation || '按数据安全基线规范完成加密、脱敏或权限整改',
      });
    });

    return list;
  }, [importedBaselines, aclFindings, portFindings, weakFindings, dataBaselines]);

  const filtered = useMemo(() => {
    return rows.filter((r) => {
      if (planeFilter !== 'all' && r.plane !== planeFilter) return false;
      if (sevFilter !== 'all' && r.severity !== sevFilter) return false;
      if (onlyNonCompliant && r.status === 'pass') return false;
      return true;
    });
  }, [rows, planeFilter, sevFilter, onlyNonCompliant]);

  const stats = useMemo(() => {
    const total = rows.length;
    const netsec = rows.filter((r) => r.plane === 'netsec').length;
    const datasec = rows.filter((r) => r.plane === 'datasec').length;
    const nonCompliant = rows.filter((r) => r.status !== 'pass').length;
    const passCount = total - nonCompliant;
    const rate = total > 0 ? Math.round((passCount / total) * 100) : 100;
    return { total, netsec, datasec, nonCompliant, rate };
  }, [rows]);

  const apiEndpoint = `${typeof window !== 'undefined' ? window.location.origin : ''}/api/attack-surface/ingest`;
  const curlExample = `curl -X POST '${apiEndpoint}' \\\n  -H 'Content-Type: application/json' \\\n  -H 'Authorization: Bearer <ADMIN_TOKEN>' \\\n  -d '${JSON_SAMPLE.replace(/\n/g, ' ')}'`;

  return (
    <div className="space-y-4 text-xs">
      {/* Top 5 KPIs — All Clickable Drilldowns */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <button
          type="button"
          onClick={() => {
            setPlaneFilter('all');
            setOnlyNonCompliant(false);
          }}
          className="text-left rounded-xl border border-indigo-200/70 border-l-4 border-l-indigo-500 bg-gradient-to-br from-indigo-50/50 via-white to-white hover:border-indigo-400 px-4 py-3 shadow-2xs cursor-pointer transition-all"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>总基线项</span>
            <Sliders className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold font-mono text-indigo-700">{stats.total}</div>
        </button>
        <button
          type="button"
          onClick={() => {
            setPlaneFilter('netsec');
            setOnlyNonCompliant(false);
          }}
          className="text-left rounded-xl border border-sky-200/70 border-l-4 border-l-sky-500 bg-gradient-to-br from-sky-50/50 via-white to-white hover:border-sky-400 px-4 py-3 shadow-2xs cursor-pointer transition-all"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>网络安全基线</span>
            <Shield className="w-4 h-4 text-sky-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold font-mono text-sky-700">{stats.netsec}</div>
        </button>
        <button
          type="button"
          onClick={() => {
            setPlaneFilter('datasec');
            setOnlyNonCompliant(false);
          }}
          className="text-left rounded-xl border border-purple-200/70 border-l-4 border-l-purple-500 bg-gradient-to-br from-purple-50/50 via-white to-white hover:border-purple-400 px-4 py-3 shadow-2xs cursor-pointer transition-all"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>数据安全基线</span>
            <Database className="w-4 h-4 text-purple-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold font-mono text-purple-700">{stats.datasec}</div>
        </button>
        <button
          type="button"
          onClick={() => {
            setPlaneFilter('all');
            setOnlyNonCompliant(true);
          }}
          className="text-left rounded-xl border border-rose-200/70 border-l-4 border-l-rose-500 bg-gradient-to-br from-rose-50/50 via-white to-white hover:border-rose-400 px-4 py-3 shadow-2xs cursor-pointer transition-all"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>不合规风险</span>
            <AlertTriangle className="w-4 h-4 text-rose-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold font-mono text-rose-600">{stats.nonCompliant}</div>
        </button>
        <button
          type="button"
          onClick={() => {
            setPlaneFilter('all');
            setOnlyNonCompliant(false);
          }}
          className="text-left rounded-xl border border-emerald-200/70 border-l-4 border-l-emerald-500 bg-gradient-to-br from-emerald-50/50 via-white to-white hover:border-emerald-400 px-4 py-3 shadow-2xs col-span-2 lg:col-span-1 cursor-pointer transition-all"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>综合合规率</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold font-mono text-emerald-600">{stats.rate}%</div>
        </button>
      </div>

      {/* Filter & Action Toolbar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              ['all', `全部基线 (${stats.total})`],
              ['netsec', `网络安全基线 (${stats.netsec})`],
              ['datasec', `数据安全基线 (${stats.datasec})`],
            ] as const
          ).map(([k, label]) => (
            <button
              key={k}
              type="button"
              onClick={() => setPlaneFilter(k)}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                planeFilter === k ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value as any)}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 bg-slate-50"
          >
            <option value="all">全部等级</option>
            <option value="critical">超危</option>
            <option value="high">高危</option>
            <option value="medium">中危</option>
            <option value="low">低危</option>
          </select>

          <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-slate-50 cursor-pointer">
            <input
              type="checkbox"
              checked={onlyNonCompliant}
              onChange={(e) => setOnlyNonCompliant(e.target.checked)}
              className="accent-indigo-600"
            />
            <span>仅看不合规</span>
          </label>

          <button
            type="button"
            onClick={() => setApiModalOpen(true)}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-sky-200 bg-sky-50 hover:bg-sky-100 text-sky-700 font-semibold cursor-pointer"
          >
            <Webhook className="w-3.5 h-3.5" /> API对接
          </button>

          <button
            type="button"
            onClick={() => setUploadModalOpen(true)}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-amber-200 bg-amber-50 hover:bg-amber-100 text-amber-800 font-semibold cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" /> 手工上传
          </button>

          <button
            type="button"
            disabled={scanning}
            onClick={handleRescan}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
            {scanning ? '巡检中...' : '全量重检'}
          </button>
        </div>
      </div>

      {msg && (
        <div
          className={`px-4 py-2 rounded-xl border font-medium flex items-center justify-between ${
            msg.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-rose-50 border-rose-200 text-rose-700'
          }`}
        >
          <span>{msg.text}</span>
          <button type="button" onClick={() => setMsg(null)} className="font-bold cursor-pointer">
            ✕
          </button>
        </div>
      )}

      {/* Unified Baseline Table */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
          <div className="font-bold text-sm text-slate-900 flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-amber-600" />
            配置基线明细 ({filtered.length})
          </div>
          <span className="text-[11px] text-slate-400">支持系统自动巡检、外部基线核查工具 API 推送与 CSV/JSON 手工上传解析</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-200/80">
              <tr>
                <th className="py-2.5 px-4">基线分类</th>
                <th className="py-2.5 px-4">来源</th>
                <th className="py-2.5 px-4">检查域</th>
                <th className="py-2.5 px-4">基线项与详情</th>
                <th className="py-2.5 px-4">关联资产</th>
                <th className="py-2.5 px-4">风险等级</th>
                <th className="py-2.5 px-4">合规状态</th>
                <th className="py-2.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-slate-400">正在加载网络安全与数据安全基线...</td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-slate-400">当前筛选条件下暂无基线记录</td>
                </tr>
              ) : (
                filtered.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded font-semibold text-[10px] ${
                          row.plane === 'netsec' ? 'bg-sky-50 text-sky-700' : 'bg-purple-50 text-purple-700'
                        }`}
                      >
                        {row.plane === 'netsec' ? '网络安全基线' : '数据安全基线'}
                      </span>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${
                          row.source === 'manual_upload'
                            ? 'bg-amber-50 text-amber-800 border-amber-200'
                            : row.source === 'scanner_api'
                            ? 'bg-sky-50 text-sky-700 border-sky-200'
                            : 'bg-slate-50 text-slate-600 border-slate-200'
                        }`}
                      >
                        {row.sourceLabel}
                      </span>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap text-slate-600 font-medium">{row.domain}</td>
                    <td className="py-3 px-4 max-w-md">
                      <div className="font-semibold text-slate-900">{row.title}</div>
                      {row.detail && <div className="text-[11px] text-slate-500 mt-0.5 line-clamp-1">{row.detail}</div>}
                      {row.status !== 'pass' && row.recommendation && (
                        <div className="text-[10px] text-indigo-600 mt-0.5 line-clamp-1">建议：{row.recommendation}</div>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-700 whitespace-nowrap">{row.asset}</td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${SEV_BADGE[row.severity]}`}>
                        {SEV_LABEL[row.severity]}
                      </span>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${STATUS_BADGE[row.status]}`}>
                        {STATUS_LABEL[row.status]}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                      {row.status !== 'pass' && onLaunchSoar && (
                        <button
                          type="button"
                          onClick={() => onLaunchSoar(`[配置基线] ${row.title} (${row.asset})`, row.severity)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-50 hover:bg-rose-600 text-rose-700 hover:text-white border border-rose-200 text-[11px] font-semibold cursor-pointer transition-colors"
                        >
                          <Siren className="w-3 h-3" /> 转SOAR
                        </button>
                      )}
                      {row.findingId && (
                        <button
                          type="button"
                          onClick={() => handleDeleteFinding(row.findingId!)}
                          title="删除该条导入记录"
                          className="inline-flex items-center px-2 py-1 rounded-lg bg-slate-100 hover:bg-rose-100 text-slate-600 hover:text-rose-700 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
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

      {/* API Integration Modal */}
      {apiModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-2xl bg-white border border-slate-200 shadow-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <div className="font-bold text-sm text-slate-900 flex items-center gap-1.5">
                <Webhook className="w-4 h-4 text-sky-600" /> 配置基线 API 推送对接说明
              </div>
              <button type="button" onClick={() => setApiModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-4 max-h-[75vh] overflow-y-auto">
              <div className="rounded-lg bg-slate-50 border border-slate-200 p-3 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[10px] text-slate-400">推送接口（POST JSON）</div>
                  <div className="font-mono font-bold text-indigo-700 truncate">{apiEndpoint}</div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard?.writeText(apiEndpoint);
                    setMsg({ ok: true, text: '已复制 API 推送地址' });
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-white border border-slate-200 hover:bg-slate-100 text-slate-700 font-semibold cursor-pointer shrink-0"
                >
                  <Copy className="w-3.5 h-3.5" /> 复制
                </button>
              </div>

              <div>
                <div className="font-bold text-slate-800 mb-1.5">标准 JSON 报文示例（category 固定传 config_baseline）</div>
                <pre className="p-3 rounded-lg bg-slate-900 text-slate-100 font-mono text-[11px] overflow-x-auto leading-relaxed">
                  {JSON_SAMPLE}
                </pre>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="font-bold text-slate-800">cURL 推送测试命令</span>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(curlExample);
                      setMsg({ ok: true, text: '已复制 cURL 命令' });
                    }}
                    className="inline-flex items-center gap-1 text-indigo-600 hover:underline font-semibold cursor-pointer"
                  >
                    <Copy className="w-3 h-3" /> 复制命令
                  </button>
                </div>
                <pre className="p-3 rounded-lg bg-slate-100 text-slate-800 font-mono text-[10px] overflow-x-auto whitespace-pre-wrap break-all">
                  {curlExample}
                </pre>
              </div>
            </div>
            <div className="px-5 py-3 border-t border-slate-100 flex justify-end bg-slate-50/60">
              <button
                type="button"
                onClick={() => setApiModalOpen(false)}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
              >
                关闭
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Manual Upload & Field Specification Modal */}
      {uploadModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4">
          <div className="w-full max-w-3xl rounded-2xl bg-white border border-slate-200 shadow-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <div className="font-bold text-sm text-slate-900 flex items-center gap-1.5">
                <Upload className="w-4 h-4 text-amber-600" /> 配置基线报告手工上传与自动解析
              </div>
              <button type="button" onClick={() => setUploadModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-4 max-h-[76vh] overflow-y-auto">
              {/* Standardized Field Format Definition */}
              <div className="rounded-xl border border-indigo-200/80 bg-indigo-50/30 p-3.5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-bold text-slate-900">手工上传标准字段格式定义（支持 CSV / JSON / JSONL，中英文表头自动识别）</span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handleDownloadCsvTemplate}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-semibold cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" /> 下载 CSV 模板
                    </button>
                    <button
                      type="button"
                      onClick={() => setUploadContent(CSV_TEMPLATE)}
                      className="px-2.5 py-1 rounded-lg bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 text-[11px] font-semibold cursor-pointer"
                    >
                      填入 CSV 示例
                    </button>
                    <button
                      type="button"
                      onClick={() => setUploadContent(JSON_SAMPLE)}
                      className="px-2.5 py-1 rounded-lg bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 text-[11px] font-semibold cursor-pointer"
                    >
                      填入 JSON 示例
                    </button>
                  </div>
                </div>
                <div className="overflow-x-auto bg-white rounded-lg border border-slate-200/80">
                  <table className="w-full text-left border-collapse text-[11px]">
                    <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                      <tr>
                        <th className="py-1.5 px-3">中文列名</th>
                        <th className="py-1.5 px-3">英文字段</th>
                        <th className="py-1.5 px-3">必填</th>
                        <th className="py-1.5 px-3">取值说明</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {UPLOAD_SCHEMA_SPEC.map((f) => (
                        <tr key={f.en}>
                          <td className="py-1.5 px-3 font-semibold text-slate-800">{f.cn}</td>
                          <td className="py-1.5 px-3 font-mono text-indigo-700">{f.en}</td>
                          <td className="py-1.5 px-3">
                            <span className={f.required === '必填' ? 'text-rose-600 font-bold' : 'text-slate-400'}>
                              {f.required}
                            </span>
                          </td>
                          <td className="py-1.5 px-3 text-slate-600">{f.values}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">报告来源名称</span>
                  <input
                    value={uploadScannerName}
                    onChange={(e) => setUploadScannerName(e.target.value)}
                    placeholder="如：等保基线核查工具 / 人工巡检表"
                    className="w-full px-3 py-2 rounded-lg border border-slate-200"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">选择本地报告文件（.csv / .json / .jsonl）</span>
                  <input
                    type="file"
                    accept=".csv,.json,.jsonl,.txt"
                    onChange={handleFileSelected}
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-slate-50 text-[11px]"
                  />
                </label>
              </div>

              <label className="block space-y-1">
                <span className="font-semibold text-slate-700">报告内容预览 / 直接粘贴</span>
                <textarea
                  rows={7}
                  value={uploadContent}
                  onChange={(e) => setUploadContent(e.target.value)}
                  placeholder="选择文件后将自动加载到此处，或直接粘贴标准 CSV / JSON 文本..."
                  className="w-full px-3 py-2 rounded-lg border border-slate-200 font-mono text-[11px] focus:outline-none focus:border-indigo-500"
                />
              </label>
            </div>

            <div className="px-5 py-3 border-t border-slate-100 flex justify-end gap-2 bg-slate-50/60">
              <button
                type="button"
                onClick={() => setUploadModalOpen(false)}
                className="px-3.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-700 cursor-pointer"
              >
                取消
              </button>
              <button
                type="button"
                disabled={uploading}
                onClick={handleManualUpload}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
              >
                {uploading ? '解析导入中...' : '解析并导入基线'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
