import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  KeyRound,
  Play,
  Radar,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Siren,
  Trash2,
  Upload,
  Wrench,
  X,
} from 'lucide-react';
import {
  deleteAttackSurfaceFinding,
  fetchAssetBusinessProfiles,
  fetchAttackSurfaceFindings,
  fetchEdrExposures,
  fetchEdrHostDetail,
  fetchEdrHosts,
  fetchEdrJobs,
  fetchEdrOverview,
  fetchEdrVulns,
  ingestAttackSurfaceFindings,
  ingestCodeAuditFindings,
  triggerEdrVulnFix,
  triggerEdrVulnIgnore,
  triggerEdrVulnRollback,
  triggerEdrVulnScan,
  updateAttackSurfaceFindingStatus,
  type AssetBusinessProfile,
  type AssetCriticality,
  type AttackSurfaceCategory,
  type AttackSurfaceFinding,
} from '../api';
import {
  CRITICALITY_META,
  ENVIRONMENT_META,
  buildProfileLookup,
  evaluateExposureRisk,
  evaluateVulnRisk,
} from '../utils/exposureScoring';
import { AclAuditPanel } from './AclAuditPanel';
import { ConfigBaselinePanel } from './ConfigBaselinePanel';

export type AttackSurfaceSection = 'vulns' | 'ports' | 'acl_audit' | 'weak_pass' | 'config_baseline';

interface EdrGovernanceViewProps {
  activeSection: AttackSurfaceSection;
  onChangeSection?: (section: AttackSurfaceSection) => void;
  onOpenAssetCenter?: () => void;
  onLaunchSoar: (cveOrTitle: string, title?: string, severity?: 'critical' | 'high' | 'medium' | 'low') => void;
}

const ASSET_TYPE_LABELS: Record<string, string> = {
  host: '主机',
  database: '数据库',
  container: '容器',
  web: '网站',
  code_repo: '代码仓库',
};

const SECTION_TO_CATEGORY: Record<AttackSurfaceSection, AttackSurfaceCategory> = {
  vulns: 'vuln',
  ports: 'port_acl',
  acl_audit: 'port_acl',
  config_baseline: 'port_acl',
  weak_pass: 'weak_pass',
};

const SECTION_LABELS: Record<AttackSurfaceSection, string> = {
  vulns: '漏洞',
  ports: '高危端口',
  acl_audit: 'ACL审计',
  config_baseline: '配置基线',
  weak_pass: '弱口令',
};

const SOURCE_BADGE: Record<string, { label: string; cls: string }> = {
  edr: { label: 'EDR对接', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
  scanner_api: { label: '扫描工具', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  code_audit_api: { label: '代码审计', cls: 'bg-violet-50 text-violet-700 border-violet-200' },
  manual_upload: { label: '手工上传', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
};

function isWeakPassExposure(ex: Record<string, any>): boolean {
  const k = String(ex.kind || ex.type || '').toLowerCase();
  if (k === 'port' || k === 'acl') return false;
  const detail = `${ex.issue || ''} ${ex.reason || ''} ${ex.component || ''} ${ex.title || ''} ${ex.detail || ''}`.toLowerCase();
  return k.includes('weak') || k.includes('pass') || k.includes('auth') || /弱口令|密码|未授权|password|unauth|no auth/.test(detail);
}

export const EdrGovernanceView: React.FC<EdrGovernanceViewProps> = ({
  activeSection,
  onChangeSection,
  onOpenAssetCenter,
  onLaunchSoar,
}) => {
  const [overview, setOverview] = useState<Record<string, any> | null>(null);
  const [vulns, setVulns] = useState<Array<Record<string, any>>>([]);
  const [assetCounts, setAssetCounts] = useState<Array<{ id: string; label: string; count: number }>>([]);
  const [jobs, setJobs] = useState<Array<Record<string, any>>>([]);
  const [hosts, setHosts] = useState<Array<Record<string, any>>>([]);
  const [exposures, setExposures] = useState<Array<Record<string, any>>>([]);
  const [findings, setFindings] = useState<AttackSurfaceFinding[]>([]);
  const [findingCounts, setFindingCounts] = useState<Record<AttackSurfaceCategory, { total: number; open: number }>>({
    vuln: { total: 0, open: 0 },
    port_acl: { total: 0, open: 0 },
    weak_pass: { total: 0, open: 0 }, config_baseline: { total: 0, open: 0 },
  });
  const [businessProfiles, setBusinessProfiles] = useState<AssetBusinessProfile[]>([]);

  const [selectedExposure, setSelectedExposure] = useState<Record<string, any> | null>(null);
  const [selectedExposureHost, setSelectedExposureHost] = useState<Record<string, any> | null>(null);
  const [expDetailLoading, setExpDetailLoading] = useState(false);

  const [vulnType, setVulnType] = useState('all');
  const [vulnAssetType, setVulnAssetType] = useState<'all' | 'host' | 'database' | 'container' | 'web' | 'code_repo'>('all');
  const [sourceFilter, setSourceFilter] = useState<'all' | 'edr' | 'scanner_api' | 'code_audit_api' | 'manual_upload'>('all');
  const [expScope, setExpScope] = useState('');
  const [expCriticality, setExpCriticality] = useState<'all' | AssetCriticality>('all');

  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingestTab, setIngestTab] = useState<'api' | 'code_audit' | 'upload'>('api');
  const [scannerName, setScannerName] = useState('');
  const [uploadText, setUploadText] = useState('');
  const [manualForm, setManualForm] = useState({
    asset_name: '',
    asset_ip: '',
    port: '',
    service_name: '',
    acl_policy: '',
    username: '',
    cve_id: '',
    cwe_id: '',
    rule_id: '',
    repo_name: '',
    file_path: '',
    line_number: '',
    title: '',
    severity: 'high' as 'critical' | 'high' | 'medium' | 'low',
    scope: 'internal' as 'internal' | 'internet',
  });

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice((prev) => (prev === msg ? null : prev)), 5000);
  };

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, vl, jb, hs, ex, bp, asf] = await Promise.all([
        fetchEdrOverview().catch(() => null),
        fetchEdrVulns({ type: vulnType, asset_type: vulnAssetType === 'code_repo' ? 'all' : vulnAssetType }).catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrJobs().catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrHosts().catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrExposures(expScope).catch(() => ({ items: [] } as Record<string, any>)),
        fetchAssetBusinessProfiles().catch(() => ({ items: [] as AssetBusinessProfile[] })),
        fetchAttackSurfaceFindings({ sync_edr: true }).catch(() => ({
          items: [] as AttackSurfaceFinding[],
          counts: { vuln: { total: 0, open: 0 }, port_acl: { total: 0, open: 0 }, weak_pass: { total: 0, open: 0 }, config_baseline: { total: 0, open: 0 } },
        })),
      ]);
      setOverview(ov);
      setVulns(vl?.items || vl?.vulns || (Array.isArray(vl) ? vl : []));
      if (Array.isArray(vl?.asset_counts)) setAssetCounts(vl.asset_counts);
      setJobs(jb?.items || jb?.jobs || (Array.isArray(jb) ? jb : []));
      setHosts(hs?.items || hs?.hosts || (Array.isArray(hs) ? hs : []));
      setExposures(ex?.items || ex?.exposures || (Array.isArray(ex) ? ex : []));
      setBusinessProfiles(bp?.items || []);
      setFindings(asf?.items || []);
      if (asf?.counts) setFindingCounts(asf.counts);
    } finally {
      setLoading(false);
    }
  }, [vulnType, vulnAssetType, expScope]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && ingestOpen) setIngestOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [ingestOpen]);

  useEffect(() => {
    setSourceFilter('all');
    setSelectedExposure(null);
    setSelectedExposureHost(null);
    setIngestOpen(false);
  }, [activeSection]);

  const profileLookup = useMemo(() => buildProfileLookup(businessProfiles), [businessProfiles]);

  const portEdrExposures = useMemo(
    () => exposures.filter((ex) => !isWeakPassExposure(ex)),
    [exposures]
  );
  const weakEdrExposures = useMemo(
    () => exposures.filter((ex) => isWeakPassExposure(ex)),
    [exposures]
  );

  const vulnFindings = useMemo(() => findings.filter((f) => f.category === 'vuln'), [findings]);
  const portFindings = useMemo(() => findings.filter((f) => f.category === 'port_acl'), [findings]);
  const weakFindings = useMemo(() => findings.filter((f) => f.category === 'weak_pass'), [findings]);

  const totalVulnCount = vulnFindings.filter((f) => f.status === 'open').length || findingCounts.vuln.open;
  const totalPortCount = portEdrExposures.length + findingCounts.port_acl.open;
  const totalWeakCount = weakEdrExposures.length + findingCounts.weak_pass.open;

  const unifiedVulnRows = useMemo(
    () =>
      vulnFindings.filter((f) => {
        if (sourceFilter !== 'all' && f.source_type !== sourceFilter) return false;
        if (vulnAssetType !== 'all' && f.asset_type !== vulnAssetType) return false;
        return true;
      }),
    [vulnFindings, sourceFilter, vulnAssetType]
  );

  const scoredVulns = useMemo(
    () =>
      vulns
        .map((v) => ({ v, risk: evaluateVulnRisk(v, profileLookup) }))
        .sort((a, b) => b.risk.compositeScore - a.risk.compositeScore),
    [vulns, profileLookup]
  );

  const vulnKpis = useMemo(() => {
    const allItems: Array<{
      severity: string;
      status: string;
      exposed: boolean;
      assetKey: string;
      source: string;
    }> = [];

    for (const { v } of scoredVulns) {
      allItems.push({
        severity: String(v.severity || 'high').toLowerCase(),
        status: String(v.status || 'open').toLowerCase(),
        exposed: Boolean(v.public_ip || String(v.exposure_scope || v.scope || '').toLowerCase() === 'internet'),
        assetKey: String(v.hostname || v.host_id || v.ip || 'edr-host'),
        source: 'edr',
      });
    }
    for (const f of vulnFindings) {
      allItems.push({
        severity: String(f.severity || 'high').toLowerCase(),
        status: String(f.status || 'open').toLowerCase(),
        exposed: String(f.scope || '').toLowerCase() === 'internet',
        assetKey: String(f.asset_name || f.asset_ip || f.repo_name || f.id),
        source: String(f.source_type || 'scanner_api'),
      });
    }

    const total = allItems.length;
    const fixed = allItems.filter((x) => x.status === 'fixed' || x.status === 'closed' || x.status === 'verified').length;
    const ignored = allItems.filter((x) => x.status === 'ignored').length;
    const openItems = allItems.filter((x) => x.status !== 'fixed' && x.status !== 'closed' && x.status !== 'verified' && x.status !== 'ignored');
    const open = openItems.length;
    const critOpen = openItems.filter((x) => x.severity === 'critical').length;
    const highOpen = openItems.filter((x) => x.severity === 'high').length;
    const medLowOpen = Math.max(0, open - critOpen - highOpen);
    const exposedOpen = openItems.filter((x) => x.exposed).length;
    const affectedAssets = new Set(openItems.map((x) => x.assetKey)).size;
    const fixRate = total > 0 ? Math.round((fixed / total) * 100) : null;
    const edrCnt = allItems.filter((x) => x.source === 'edr').length;
    const scannerCnt = allItems.filter((x) => x.source === 'scanner_api').length;
    const codeCnt = allItems.filter((x) => x.source === 'code_audit_api').length;
    const manualCnt = allItems.filter((x) => x.source === 'manual_upload').length;

    return {
      total,
      open,
      fixed,
      ignored,
      critOpen,
      highOpen,
      medLowOpen,
      exposedOpen,
      affectedAssets,
      fixRate,
      edrCnt,
      scannerCnt,
      codeCnt,
      manualCnt,
    };
  }, [scoredVulns, vulnFindings]);

  const scoredPorts = useMemo(
    () =>
      portEdrExposures
        .map((ex) => ({ ex, risk: evaluateExposureRisk(ex, profileLookup) }))
        .sort((a, b) => b.risk.compositeScore - a.risk.compositeScore),
    [portEdrExposures, profileLookup]
  );

  const scoredWeakEdr = useMemo(
    () =>
      weakEdrExposures
        .map((ex) => ({ ex, risk: evaluateExposureRisk(ex, profileLookup) }))
        .sort((a, b) => b.risk.compositeScore - a.risk.compositeScore),
    [weakEdrExposures, profileLookup]
  );

  const handleScan = async () => {
    setBusy(true);
    try {
      await triggerEdrVulnScan();
      await loadAll();
      showToast('已触发 EDR 实时复扫');
    } catch (e: any) {
      showToast(`复扫失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleFixRule = async (ruleId: string, title: string) => {
    setBusy(true);
    try {
      const r = await triggerEdrVulnFix({ rule_ids: [ruleId] });
      await loadAll();
      showToast(`已下发修复「${title}」：${JSON.stringify(r).slice(0, 80)}`);
    } catch (e: any) {
      showToast(`修复失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleIgnoreRule = async (ruleId: string) => {
    setBusy(true);
    try {
      await triggerEdrVulnIgnore({ rule_ids: [ruleId] });
      await loadAll();
      showToast(`已忽略规则 ${ruleId}`);
    } catch (e: any) {
      showToast(`操作失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (jobId: string) => {
    setBusy(true);
    try {
      await triggerEdrVulnRollback(jobId);
      await loadAll();
      showToast(`已回滚任务 ${jobId}`);
    } catch (e: any) {
      showToast(`回滚失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const openExposureDetail = async (ex: Record<string, any>) => {
    setSelectedExposure(ex);
    setSelectedExposureHost(null);
    const hid = ex.host_id ?? ex.id;
    if (hid) {
      setExpDetailLoading(true);
      try {
        const hDetail = await fetchEdrHostDetail(String(ex.host_id || ex.hostname));
        setSelectedExposureHost(hDetail);
      } catch {
        setSelectedExposureHost(null);
      } finally {
        setExpDetailLoading(false);
      }
    }
  };

  const hostOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080';
  const activeCat = SECTION_TO_CATEGORY[activeSection];

  const apiCurlExample =
    activeCat === 'vuln'
      ? `curl -X POST ${hostOrigin}/api/attack-surface/ingest -H 'Content-Type: application/json' -d '{"category":"vuln","source_type":"scanner_api","scanner_name":"Nuclei/Trivy","items":[{"asset":"web-01","ip":"10.18.0.6","cve":"CVE-2025-24813","title":"Apache Tomcat Partial PUT RCE","severity":"critical"}]}'`
      : activeCat === 'port_acl'
      ? `curl -X POST ${hostOrigin}/api/attack-surface/ingest -H 'Content-Type: application/json' -d '{"category":"port_acl","source_type":"scanner_api","scanner_name":"Nmap/Fscan","items":[{"asset":"db-01","ip":"10.18.0.2","port":"6379","service":"redis","acl_policy":"0.0.0.0/0 放行","scope":"internet","severity":"critical"}]}'`
      : `curl -X POST ${hostOrigin}/api/attack-surface/ingest -H 'Content-Type: application/json' -d '{"category":"weak_pass","source_type":"scanner_api","scanner_name":"Hydra/Fscan","items":[{"asset":"cache-01","ip":"10.18.0.5","port":"6379","service":"redis","username":"default","title":"Redis 空口令未授权","severity":"critical"}]}'`;

  const codeAuditCurlExample = `curl -X POST ${hostOrigin}/api/attack-surface/code-audit/ingest -H 'Content-Type: application/json' -d '{"scanner_name":"Semgrep/CodeQL/SonarQube","items":[{"repo_name":"aegisops-backend","file_path":"server/auth.js","line_number":42,"rule_id":"js.sql-injection","cwe_id":"CWE-89","title":"潜在 SQL 注入风险","severity":"high","language":"javascript"}]}'`;

  const handleTestCodeAuditPush = async () => {
    setBusy(true);
    try {
      const sarifSample = {
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'Semgrep SAST',
                rules: [
                  {
                    id: 'javascript.express.security.sqli',
                    shortDescription: { text: '检测到未参数化 SQL 拼接（SQL 注入风险）' },
                    properties: { tags: ['CWE-89'], 'security-severity': '8.8' },
                  },
                ],
              },
            },
            results: [
              {
                ruleId: 'javascript.express.security.sqli',
                level: 'error',
                message: { text: '用户输入直接拼接到 SQL 查询字符串中' },
                properties: { repo_name: 'payment-api', language: 'javascript' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'payment-api/src/routes/order.js' },
                      region: { startLine: 84, snippet: { text: "db.query('SELECT * FROM orders WHERE id=' + req.query.id)" } },
                    },
                  },
                ],
              },
            ],
          },
        ],
      };
      const r = await ingestCodeAuditFindings({
        source_type: 'code_audit_api',
        scanner_name: 'Semgrep SAST',
        content: JSON.stringify(sarifSample),
      });
      setIngestOpen(false);
      await loadAll();
      showToast(`代码审计接口测试入库 ${r.ingested} 条（${r.formatDetected}）`);
    } catch (err: any) {
      showToast(`代码审计推送失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleFileImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setUploadText(text);
    if (!scannerName) setScannerName(file.name.replace(/\.[^.]+$/, ''));
    e.target.value = '';
  };

  const handleSubmitUpload = async () => {
    if (!uploadText.trim()) return;
    setBusy(true);
    try {
      const res = await ingestAttackSurfaceFindings({
        category: activeCat,
        source_type: 'manual_upload',
        scanner_name: scannerName.trim() || '手工报告',
        format: 'auto',
        content: uploadText,
      });
      setUploadText('');
      setIngestOpen(false);
      await loadAll();
      showToast(`已导入 ${res.ingested} 条（${res.formatDetected}）`);
    } catch (e: any) {
      showToast(`导入失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleManualAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!manualForm.asset_name.trim()) return;
    setBusy(true);
    try {
      await ingestAttackSurfaceFindings({
        category: activeCat,
        source_type: 'manual_upload',
        scanner_name: scannerName.trim() || '人工录入',
        items: [
          {
            ...manualForm,
            line_number: Number(manualForm.line_number || 0) || 0,
            asset_type: manualForm.file_path || manualForm.repo_name ? 'code_repo' : 'host',
          },
        ],
      });
      setManualForm({
        asset_name: '',
        asset_ip: '',
        port: '',
        service_name: '',
        acl_policy: '',
        username: '',
        cve_id: '',
        cwe_id: '',
        rule_id: '',
        repo_name: '',
        file_path: '',
        line_number: '',
        title: '',
        severity: 'high',
        scope: 'internal',
      });
      setIngestOpen(false);
      await loadAll();
      showToast('已录入 1 条记录');
    } catch (err: any) {
      showToast(`录入失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleTestApiPush = async () => {
    setBusy(true);
    try {
      const item =
        activeCat === 'vuln'
          ? { asset: 'web-edge-01', ip: '10.18.0.6', cve: 'CVE-2025-24813', title: 'Tomcat Partial PUT 漏洞', severity: 'critical', scope: 'internet' }
          : activeCat === 'port_acl'
          ? { asset: 'redis-prod-01', ip: '10.18.0.5', port: '6379', service: 'redis', acl_policy: '0.0.0.0/0 放行', scope: 'internet', severity: 'critical' }
          : { asset: 'ssh-jump-01', ip: '10.18.0.9', port: '22', service: 'ssh', username: 'root', title: 'SSH 弱口令 (root/123456)', scope: 'internal', severity: 'critical' };
      const r = await ingestAttackSurfaceFindings({
        category: activeCat,
        source_type: 'scanner_api',
        scanner_name: activeCat === 'vuln' ? 'Nuclei' : activeCat === 'port_acl' ? 'Nmap' : 'Hydra',
        items: [item],
      });
      setIngestOpen(false);
      await loadAll();
      showToast(`接口测试入库 ${r.ingested} 条`);
    } catch (err: any) {
      showToast(`测试失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const sevBadgeCls = (sev: string) => {
    const s = String(sev || 'high').toLowerCase();
    if (s === 'critical') return 'bg-rose-100 text-rose-700';
    if (s === 'high') return 'bg-orange-100 text-orange-700';
    if (s === 'medium') return 'bg-amber-100 text-amber-700';
    return 'bg-slate-100 text-slate-600';
  };

  const statusBtn = (f: AttackSurfaceFinding) => (
    <div className="inline-flex items-center gap-1">
      {f.status !== 'fixed' && (
        <button
          type="button"
          onClick={async () => {
            await updateAttackSurfaceFindingStatus(f.id, 'fixed');
            await loadAll();
          }}
          className="px-2 py-1 rounded border border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100 text-[11px] font-semibold cursor-pointer"
        >
          已修复
        </button>
      )}
      {f.status !== 'ignored' && (
        <button
          type="button"
          onClick={async () => {
            await updateAttackSurfaceFindingStatus(f.id, 'ignored');
            await loadAll();
          }}
          className="px-2 py-1 rounded border border-slate-200 text-slate-500 hover:bg-slate-100 text-[11px] cursor-pointer"
        >
          忽略
        </button>
      )}
      <button
        type="button"
        onClick={async () => {
          await deleteAttackSurfaceFinding(f.id);
          await loadAll();
        }}
        className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer"
      >
        <Trash2 className="w-3.5 h-3.5" />
      </button>
    </div>
  );

  return (
    <div className="space-y-3.5">
      {notice && (
        <div className="px-4 py-2 rounded-xl bg-indigo-50 border border-indigo-200 text-xs text-indigo-800 flex items-center justify-between">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)} className="text-indigo-500 hover:text-indigo-800 font-bold cursor-pointer">
            ✕
          </button>
        </div>
      )}

      {/* Dedicated ACL Audit Submenu (strictly ACL-only metrics & rules) */}
      {activeSection === 'acl_audit' && <AclAuditPanel onLaunchSoar={onLaunchSoar} />}

      {/* Dedicated Config & Security Baseline Submenu (NetSec + DataSec Baselines) */}
      {activeSection === 'config_baseline' && (
        <ConfigBaselinePanel
          onLaunchSoar={(title, sev) =>
            onLaunchSoar(title, title, sev as 'critical' | 'high' | 'medium' | 'low')
          }
        />
      )}

      {/* Active Submenu Summary & Source Filter Bar (strictly scoped to vulns / ports / weak_pass) */}
      {activeSection !== 'acl_audit' && activeSection !== 'config_baseline' && (
      <div className="bg-white rounded-lg border border-slate-200 px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-bold text-slate-900 text-sm pr-1.5 border-r border-slate-200">
            {activeSection === 'vulns' ? '漏洞管理' : activeSection === 'ports' ? '高危端口' : '弱口令'}
          </span>
          <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-50 border border-indigo-200/80 text-indigo-700 font-semibold">
            {activeSection === 'vulns' && (
              <>
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>漏洞总数</span>
                <span className="font-mono font-bold tabular-nums">{totalVulnCount}</span>
              </>
            )}
            {activeSection === 'ports' && (
              <>
                <Radar className="w-3.5 h-3.5" />
                <span>高危端口</span>
                <span className="font-mono font-bold tabular-nums">{totalPortCount}</span>
              </>
            )}
            {activeSection === 'weak_pass' && (
              <>
                <KeyRound className="w-3.5 h-3.5" />
                <span>弱口令风险</span>
                <span className="font-mono font-bold tabular-nums">{totalWeakCount}</span>
              </>
            )}
          </div>

          <div className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-[11px]">
            {(activeSection === 'weak_pass'
              ? ([
                  ['all', '全部'],
                  ...(weakEdrExposures.length > 0 ? [['edr', 'EDR'] as const] : []),
                  ['scanner_api', '工具接口'],
                  ['manual_upload', '手工上传'],
                ] as ReadonlyArray<readonly ['all' | 'edr' | 'scanner_api' | 'code_audit_api' | 'manual_upload', string]>)
              : activeSection === 'vulns'
              ? ([
                  ['all', '全部'],
                  ['edr', 'EDR'],
                  ['scanner_api', '扫描工具'],
                  ['code_audit_api', '代码审计'],
                  ['manual_upload', '手工上传'],
                ] as const)
              : ([
                  ['all', '全部'],
                  ['edr', 'EDR'],
                  ['scanner_api', '工具接口'],
                  ['manual_upload', '手工上传'],
                ] as const)
            ).map(([sf, sl]) => (
              <button
                key={sf}
                type="button"
                onClick={() => setSourceFilter(sf)}
                className={`px-2 py-1 rounded font-semibold cursor-pointer ${
                  sourceFilter === sf ? 'bg-slate-900 text-white' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {sl}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setIngestTab('api');
              setIngestOpen(true);
            }}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" /> 接入 / 上传报告
          </button>
          {(activeSection === 'vulns' || activeSection === 'ports') && (
            <button
              type="button"
              disabled={busy}
              onClick={handleScan}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
            >
              <Radar className="w-3.5 h-3.5 text-indigo-600" /> 复扫
            </button>
          )}
          <button
            type="button"
            onClick={loadAll}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 刷新
          </button>
        </div>
      </div>
      )}

      {/* Vulnerability Management Core KPI Cards */}
      {activeSection === 'vulns' && (
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 text-xs">
          <button
            type="button"
            onClick={() => { setSourceFilter('all'); setVulnAssetType('all'); }}
            className="text-left rounded-lg border border-slate-200/80 bg-white hover:border-blue-400 px-2.5 py-2 cursor-pointer transition-colors"
          >
            <div className="flex items-center justify-between gap-1">
              <span className="text-[11px] font-semibold text-slate-500 truncate">未修复 / 总数</span>
              <span className="text-[10px] font-semibold text-emerald-700 font-mono shrink-0">
                {vulnKpis.fixRate == null ? '—' : `${vulnKpis.fixRate}%`}
              </span>
            </div>
            <div className="mt-1 flex items-baseline gap-1 font-mono">
              <span className="text-base font-extrabold text-slate-900">{vulnKpis.open}</span>
              <span className="text-[11px] text-slate-400">/ {vulnKpis.total}</span>
            </div>
            <div className="mt-1 h-1 rounded-full bg-slate-100 overflow-hidden">
              <div className="h-full rounded-full bg-emerald-500" style={{ width: `${vulnKpis.fixRate ?? 0}%` }} />
            </div>
          </button>

          <div className="rounded-lg border border-slate-200/80 bg-white px-2.5 py-2">
            <div className="flex items-center justify-between gap-1">
              <span className="text-[11px] font-semibold text-slate-500 truncate">严重 / 高危</span>
              {vulnKpis.critOpen > 0 && (
                <span className="px-1 py-0.2 rounded bg-rose-50 text-rose-700 text-[10px] font-bold shrink-0">
                  严重 {vulnKpis.critOpen}
                </span>
              )}
            </div>
            <div className="mt-1 font-mono">
              <span className={`text-base font-extrabold ${vulnKpis.critOpen + vulnKpis.highOpen > 0 ? 'text-rose-600' : 'text-slate-900'}`}>
                {vulnKpis.critOpen + vulnKpis.highOpen}
              </span>
            </div>
            <div className="mt-0.5 text-[10px] text-slate-400 truncate">
              高危 {vulnKpis.highOpen} · 中低 {vulnKpis.medLowOpen}
            </div>
          </div>

          <div className="rounded-lg border border-slate-200/80 bg-white px-2.5 py-2">
            <div className="flex items-center justify-between gap-1">
              <span className="text-[11px] font-semibold text-slate-500 truncate">互联网暴露</span>
              <span className={`px-1 py-0.2 rounded text-[10px] font-semibold shrink-0 ${vulnKpis.exposedOpen > 0 ? 'bg-orange-50 text-orange-700' : 'bg-emerald-50 text-emerald-700'}`}>
                {vulnKpis.exposedOpen > 0 ? '优先' : '安全'}
              </span>
            </div>
            <div className="mt-1 font-mono">
              <span className={`text-base font-extrabold ${vulnKpis.exposedOpen > 0 ? 'text-orange-600' : 'text-slate-900'}`}>
                {vulnKpis.exposedOpen}
              </span>
            </div>
            <div className="mt-0.5 text-[10px] text-slate-400 truncate">公网可达未闭环</div>
          </div>

          <div className="rounded-lg border border-slate-200/80 bg-white px-2.5 py-2">
            <div className="text-[11px] font-semibold text-slate-500 truncate">受影响资产</div>
            <div className="mt-1 flex items-baseline gap-1 font-mono">
              <span className="text-base font-extrabold text-indigo-700">{vulnKpis.affectedAssets}</span>
              <span className="text-[10px] text-slate-400">项</span>
            </div>
            <div className="mt-0.5 text-[10px] text-slate-400 truncate">主机 / 应用 / 代码库</div>
          </div>

          <button
            type="button"
            onClick={() => setSourceFilter(sourceFilter === 'code_audit_api' ? 'all' : 'code_audit_api')}
            className="text-left rounded-lg border border-slate-200/80 bg-white hover:border-blue-400 px-2.5 py-2 cursor-pointer transition-colors"
          >
            <div className="text-[11px] font-semibold text-slate-500 truncate">来源分布</div>
            <div className="mt-1 flex items-baseline gap-1 font-mono text-xs font-bold text-slate-900">
              <span>EDR {vulnKpis.edrCnt}</span>
              <span className="text-slate-300">/</span>
              <span>扫描 {vulnKpis.scannerCnt}</span>
            </div>
            <div className="mt-0.5 text-[10px] text-slate-400 truncate">
              审计 {vulnKpis.codeCnt} · 上传 {vulnKpis.manualCnt}
            </div>
          </button>

          <div className="rounded-lg border border-slate-200/80 bg-white px-2.5 py-2">
            <div className="text-[11px] font-semibold text-slate-500 truncate">已处置闭环</div>
            <div className="mt-1 flex items-baseline gap-1 font-mono">
              <span className="text-base font-extrabold text-emerald-700">{vulnKpis.fixed}</span>
              <span className="text-[10px] text-slate-400">已修复</span>
            </div>
            <div className="mt-0.5 text-[10px] text-slate-400 truncate">
              忽略 / 例外 {vulnKpis.ignored}
            </div>
          </div>
        </div>
      )}

      {/* SECTION 1: 漏洞 (统一数据库表字段: EDR + 漏洞扫描 + 代码审计 + 手工上传) */}
      {activeSection === 'vulns' && (
        <div className="space-y-3 text-xs">
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-bold text-slate-800 mr-1">统一漏洞库 ({unifiedVulnRows.length})</span>
                <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-500 text-[10px] font-mono">
                  表: attack_surface_findings
                </span>
                {(
                  [
                    ['all', '全部资产'],
                    ['host', '主机'],
                    ['database', '数据库'],
                    ['container', '容器'],
                    ['web', '网站'],
                    ['code_repo', '代码仓库'],
                  ] as const
                ).map(([ak, al]) => (
                  <button
                    key={ak}
                    type="button"
                    onClick={() => setVulnAssetType(ak)}
                    className={`px-2 py-0.5 rounded font-semibold cursor-pointer text-[11px] ${
                      vulnAssetType === ak ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                    }`}
                  >
                    {al}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setIngestTab('code_audit');
                    setIngestOpen(true);
                  }}
                  className="text-[11px] text-violet-700 font-semibold hover:underline cursor-pointer"
                >
                  + 接入代码审计API
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setIngestTab('upload');
                    setIngestOpen(true);
                  }}
                  className="text-[11px] text-indigo-600 font-semibold hover:underline cursor-pointer"
                >
                  + 上传报告(SARIF/JSON/CSV)
                </button>
              </div>
            </div>

            {unifiedVulnRows.length === 0 ? (
              <div className="p-8 text-center text-slate-400">
                当前筛选下暂无漏洞记录，支持 EDR 自动同步、扫描工具 API、代码审计 API（SARIF/Semgrep/SonarQube）与手工报告上传
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                    <tr>
                      <th className="py-2 px-4">漏洞标题 / CVE · CWE · 规则ID</th>
                      <th className="py-2 px-3">资产 / 代码位置</th>
                      <th className="py-2 px-3">资产类型</th>
                      <th className="py-2 px-3">来源工具</th>
                      <th className="py-2 px-3">等级</th>
                      <th className="py-2 px-3">状态</th>
                      <th className="py-2 px-4 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {unifiedVulnRows.map((f) => {
                      const sb = SOURCE_BADGE[f.source_type] || SOURCE_BADGE.scanner_api;
                      const isEdrFixable = f.source_type === 'edr' && Boolean((f.raw_json as any)?.fixable) && f.rule_id;
                      return (
                        <tr key={f.id} className="hover:bg-slate-50/70">
                          <td className="py-2.5 px-4 max-w-[340px]">
                            <div className="font-bold text-slate-900 truncate" title={f.title}>{f.title}</div>
                            <div className="flex flex-wrap items-center gap-1.5 mt-0.5 text-[10px] font-mono">
                              {f.cve_id && <span className="text-indigo-600 font-semibold">{f.cve_id}</span>}
                              {f.cwe_id && (
                                <span className="px-1 py-0.2 rounded bg-violet-50 text-violet-700 border border-violet-200">
                                  {f.cwe_id}
                                </span>
                              )}
                              {f.rule_id && <span className="text-slate-500 truncate max-w-[180px]">{f.rule_id}</span>}
                              {!f.cve_id && !f.cwe_id && !f.rule_id && <span className="text-slate-400">{f.service_name || '-'}</span>}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 font-mono max-w-[240px]">
                            <div className="font-semibold text-slate-800 truncate">{f.repo_name || f.asset_name}</div>
                            {f.file_path ? (
                              <div className="text-[10px] text-violet-700 truncate" title={`${f.file_path}${f.line_number ? `:${f.line_number}` : ''}`}>
                                {f.file_path}{f.line_number ? `:${f.line_number}` : ''}
                              </div>
                            ) : f.asset_ip ? (
                              <div className="text-[10px] text-slate-500">{f.asset_ip}</div>
                            ) : null}
                          </td>
                          <td className="py-2.5 px-3">
                            <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                              {ASSET_TYPE_LABELS[f.asset_type] || f.asset_type}
                            </span>
                          </td>
                          <td className="py-2.5 px-3">
                            <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${sb.cls}`}>{sb.label}</span>
                            <div className="text-[10px] text-slate-500 mt-0.5 truncate max-w-[110px]">{f.scanner_name}</div>
                          </td>
                          <td className="py-2.5 px-3">
                            <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${sevBadgeCls(f.severity)}`}>{f.severity}</span>
                          </td>
                          <td className="py-2.5 px-3 text-[11px] font-semibold">
                            {f.status === 'fixed' ? (
                              <span className="text-emerald-700">已修复</span>
                            ) : f.status === 'ignored' ? (
                              <span className="text-slate-400">已忽略</span>
                            ) : (
                              <span className="text-rose-600">待处置</span>
                            )}
                          </td>
                          <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                            <button
                              type="button"
                              onClick={() => onLaunchSoar(f.cve_id || '', `${f.repo_name || f.asset_name} ${f.title}`, f.severity)}
                              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-semibold cursor-pointer"
                            >
                              <Siren className="w-3 h-3" /> SOAR
                            </button>
                            {isEdrFixable && (
                              <button
                                disabled={busy}
                                onClick={() => handleFixRule(String(f.rule_id), f.title)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-semibold cursor-pointer"
                              >
                                <Wrench className="w-3 h-3" /> 修复
                              </button>
                            )}
                            {statusBtn(f)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {jobs.length > 0 && (
            <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2 text-xs">
              <div className="font-bold text-slate-800 flex items-center gap-1.5">
                <Wrench className="w-4 h-4 text-emerald-600" /> 修复与回滚记录 ({jobs.length})
              </div>
              <div className="divide-y divide-slate-100">
                {jobs.slice(0, 5).map((j) => (
                  <div key={j.id} className="py-1.5 flex items-center justify-between gap-2">
                    <div>
                      <span className="font-mono font-bold text-slate-800">{j.id}</span>
                      <span className="ml-2 text-slate-600">{j.summary || j.action}</span>
                      <span className="ml-2 px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-mono">{j.status}</span>
                    </div>
                    {j.can_rollback && (
                      <button
                        disabled={busy}
                        onClick={() => handleRollback(String(j.id))}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-amber-300 bg-amber-50 text-amber-800 font-semibold cursor-pointer"
                      >
                        <RotateCcw className="w-3 h-3" /> 回滚
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* SECTION 2: 高危端口 */}
      {activeSection === 'ports' && (() => {
        const edrList =
          sourceFilter === 'all' || sourceFilter === 'edr'
            ? scoredPorts.filter(({ risk }) => expCriticality === 'all' || risk.criticality === expCriticality)
            : [];
        const extList =
          sourceFilter === 'all' || sourceFilter === 'scanner_api' || sourceFilter === 'manual_upload'
            ? portFindings.filter((f) => sourceFilter === 'all' || f.source_type === sourceFilter)
            : [];
        const selectedRisk = selectedExposure ? evaluateExposureRisk(selectedExposure, profileLookup) : null;

        return (
          <div className="space-y-3 text-xs">
            <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2 shadow-2xs flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                {[
                  ['', '全部位置'],
                  ['internet', '公网'],
                  ['internal', '内网'],
                ].map(([sc, label]) => (
                  <button
                    key={sc}
                    onClick={() => setExpScope(sc)}
                    className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                      expScope === sc ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
                <span className="text-slate-300 mx-1">|</span>
                {(['all', 'core', 'important', 'normal', 'edge'] as const).map((ck) => (
                  <button
                    key={ck}
                    type="button"
                    onClick={() => setExpCriticality(ck)}
                    className={`px-2 py-0.5 rounded border font-semibold cursor-pointer text-[11px] ${
                      expCriticality === ck ? 'bg-indigo-600 text-white border-indigo-600' : 'bg-slate-50 text-slate-600 border-slate-200'
                    }`}
                  >
                    {ck === 'all' ? '全部重要性' : CRITICALITY_META[ck].label}
                  </button>
                ))}
              </div>
              {onOpenAssetCenter && (
                <button
                  type="button"
                  onClick={onOpenAssetCenter}
                  className="text-[11px] font-semibold text-indigo-600 hover:underline cursor-pointer"
                >
                  资产重要性配置 →
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              <div className={`${selectedExposure ? 'xl:col-span-7' : 'xl:col-span-12'} space-y-3`}>
                {/* Tool Scan / Uploaded Port & ACL Findings */}
                {extList.length > 0 && (
                  <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
                    <div className="px-4 py-2.5 border-b border-slate-100 font-bold text-slate-800">
                      工具探测与上传高危端口 ({extList.length})
                    </div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left">
                        <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                          <tr>
                            <th className="py-2 px-4">资产 / IP</th>
                            <th className="py-2 px-3">端口 / 服务</th>
                            <th className="py-2 px-3">ACL 策略</th>
                            <th className="py-2 px-3">来源</th>
                            <th className="py-2 px-3">等级</th>
                            <th className="py-2 px-4 text-right">操作</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {extList.map((f) => {
                            const sb = SOURCE_BADGE[f.source_type] || SOURCE_BADGE.scanner_api;
                            return (
                              <tr key={f.id} className="hover:bg-slate-50/70">
                                <td className="py-2.5 px-4 font-mono">
                                  <div className="font-bold text-slate-900">{f.asset_name}</div>
                                  <div className="text-[10px] text-slate-500">{f.asset_ip || '-'} · {f.scope === 'internet' ? '公网' : '内网'}</div>
                                </td>
                                <td className="py-2.5 px-3">
                                  {f.port && (
                                    <span className="px-1.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-800 font-mono font-bold mr-1">
                                      :{f.port}
                                    </span>
                                  )}
                                  <span className="font-semibold text-slate-800">{f.service_name || f.title}</span>
                                </td>
                                <td className="py-2.5 px-3 text-slate-600">{f.acl_policy || '-'}</td>
                                <td className="py-2.5 px-3">
                                  <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${sb.cls}`}>{sb.label}</span>
                                  <span className="ml-1 text-[10px] text-slate-500">{f.scanner_name}</span>
                                </td>
                                <td className="py-2.5 px-3">
                                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${sevBadgeCls(f.severity)}`}>{f.severity}</span>
                                </td>
                                <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                                  <button
                                    type="button"
                                    onClick={() => onLaunchSoar('', `${f.asset_name} 高危端口/ACL :${f.port}`, f.severity)}
                                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-semibold cursor-pointer"
                                  >
                                    <Siren className="w-3 h-3" /> SOAR
                                  </button>
                                  {statusBtn(f)}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* EDR Exposure Ports */}
                <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
                  <div className="px-4 py-2.5 border-b border-slate-100 font-bold text-slate-800">
                    EDR 暴露端口与优先级 ({edrList.length})
                  </div>
                  {edrList.length === 0 ? (
                    <div className="p-6 text-center text-slate-400">暂无记录</div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left">
                        <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                          <tr>
                            <th className="py-2 px-4">主机 / IP</th>
                            <th className="py-2 px-3">业务属性</th>
                            <th className="py-2 px-3">位置</th>
                            <th className="py-2 px-3">端口与服务</th>
                            <th className="py-2 px-3">优先级</th>
                            <th className="py-2 px-4 text-right">操作</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {edrList.slice(0, 60).map(({ ex, risk }, idx) => {
                            const critMeta = CRITICALITY_META[risk.criticality];
                            const envMeta = ENVIRONMENT_META[risk.profile.environment];
                            return (
                              <tr
                                key={ex.id || idx}
                                onClick={() => openExposureDetail(ex)}
                                className="cursor-pointer hover:bg-slate-50/70"
                              >
                                <td className="py-2.5 px-4 font-mono">
                                  <div className="font-bold text-slate-900">{ex.hostname || '-'}</div>
                                  <div className="text-[11px] text-slate-500">{ex.ip || '-'}</div>
                                </td>
                                <td className="py-2.5 px-3">
                                  <div className="flex flex-wrap items-center gap-1">
                                    <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${critMeta.badgeCls}`}>{risk.criticalityLabel}</span>
                                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${envMeta.cls}`}>{envMeta.label}</span>
                                  </div>
                                </td>
                                <td className="py-2.5 px-3">
                                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${ex.scope === 'internet' ? 'bg-rose-100 text-rose-700' : 'bg-slate-100 text-slate-600'}`}>
                                    {ex.scope === 'internet' ? '公网' : '内网'}
                                  </span>
                                </td>
                                <td className="py-2.5 px-3">
                                  {ex.port && (
                                    <span className="px-1.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-800 font-mono font-bold mr-1">
                                      :{ex.port}
                                    </span>
                                  )}
                                  <span className="font-semibold text-slate-900">{ex.issue || ex.component || ex.title || '-'}</span>
                                </td>
                                <td className="py-2.5 px-3 whitespace-nowrap">
                                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${risk.priorityCls}`}>
                                    {risk.priority} · {risk.compositeScore}
                                  </span>
                                </td>
                                <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onLaunchSoar('', `${ex.hostname} (${ex.ip}) 端口暴露 :${ex.port}`, 'high');
                                    }}
                                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-semibold cursor-pointer"
                                  >
                                    <Siren className="w-3 h-3" /> SOAR
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>

              {selectedExposure && selectedRisk && (
                <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
                  <div className="flex items-start justify-between gap-2 pb-2 border-b border-slate-100">
                    <div>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${selectedRisk.priorityCls}`}>
                        {selectedRisk.priorityLabel} · {selectedRisk.compositeScore}分
                      </span>
                      <div className="font-mono font-bold text-slate-900 text-sm mt-1">{selectedExposure.hostname}</div>
                      <div className="font-mono text-[11px] text-slate-500">{selectedExposure.ip}</div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedExposure(null);
                        setSelectedExposureHost(null);
                      }}
                      className="text-slate-400 hover:text-slate-700 font-bold cursor-pointer"
                    >
                      ✕
                    </button>
                  </div>
                  <div className="grid grid-cols-3 gap-2 text-[11px]">
                    <div className="p-2 rounded bg-slate-50 border border-slate-100">
                      <div className="text-slate-400">重要性</div>
                      <div className="font-bold text-slate-900">{selectedRisk.criticalityLabel}</div>
                    </div>
                    <div className="p-2 rounded bg-slate-50 border border-slate-100">
                      <div className="text-slate-400">可利用性</div>
                      <div className="font-mono font-bold text-rose-600">{selectedRisk.exploitabilityScore}/10</div>
                    </div>
                    <div className="p-2 rounded bg-slate-50 border border-slate-100">
                      <div className="text-slate-400">SLA</div>
                      <div className="font-mono font-bold text-indigo-700">{selectedRisk.slaHint}</div>
                    </div>
                  </div>
                  <div className="space-y-1">
                    <div className="font-bold text-slate-800">主机组件指纹</div>
                    {expDetailLoading ? (
                      <div className="text-slate-400 py-2">加载中...</div>
                    ) : (
                      <div className="space-y-1 max-h-[220px] overflow-y-auto">
                        {(selectedExposureHost?.components || selectedExposureHost?.items || []).map((c: any, idx: number) => (
                          <div key={idx} className="p-2 rounded bg-slate-50 flex items-center justify-between">
                            <span className="font-bold text-slate-800">
                              {c.name || c.software} <span className="font-mono text-indigo-600">{c.version || ''}</span>
                            </span>
                            {c.ports && <span className="font-mono text-amber-700">:{c.ports}</span>}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        );
      })()}

      {/* SECTION 3: 弱口令 (工具扫描报告接口 + 人工上传 + EDR检测) */}
      {activeSection === 'weak_pass' && (() => {
        const extList =
          sourceFilter === 'all' || sourceFilter === 'scanner_api' || sourceFilter === 'manual_upload'
            ? weakFindings.filter((f) => sourceFilter === 'all' || f.source_type === sourceFilter)
            : [];
        const edrList = sourceFilter === 'all' || sourceFilter === 'edr' ? scoredWeakEdr : [];

        return (
          <div className="space-y-3 text-xs">
            <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-100 flex items-center justify-between">
                <span className="font-bold text-slate-800">弱口令风险清单 ({extList.length + edrList.length})</span>
                <button
                  type="button"
                  onClick={() => {
                    setIngestTab('upload');
                    setIngestOpen(true);
                  }}
                  className="text-[11px] text-indigo-600 font-semibold hover:underline cursor-pointer"
                >
                  + 上传弱口令报告
                </button>
              </div>
              {extList.length === 0 && edrList.length === 0 ? (
                <div className="p-8 text-center text-slate-400">暂无弱口令记录，支持工具接口推送或上传 JSON/CSV 报告</div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left">
                    <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                      <tr>
                        <th className="py-2 px-4">资产 / IP</th>
                        <th className="py-2 px-3">服务 / 端口</th>
                        <th className="py-2 px-3">风险描述 / 弱账号</th>
                        <th className="py-2 px-3">来源</th>
                        <th className="py-2 px-3">等级</th>
                        <th className="py-2 px-4 text-right">操作</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {extList.map((f) => {
                        const sb = SOURCE_BADGE[f.source_type] || SOURCE_BADGE.scanner_api;
                        return (
                          <tr key={f.id} className="hover:bg-slate-50/70">
                            <td className="py-2.5 px-4 font-mono">
                              <div className="font-bold text-slate-900">{f.asset_name}</div>
                              <div className="text-[10px] text-slate-500">{f.asset_ip || '-'}</div>
                            </td>
                            <td className="py-2.5 px-3 font-mono">
                              {f.service_name || '-'} {f.port ? <span className="text-amber-700 font-bold">:{f.port}</span> : ''}
                            </td>
                            <td className="py-2.5 px-3">
                              <div className="font-bold text-slate-900">{f.title}</div>
                              {f.username && (
                                <span className="inline-flex items-center gap-1 mt-0.5 px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 font-mono text-[10px] font-bold">
                                  <KeyRound className="w-3 h-3" /> {f.username}
                                </span>
                              )}
                            </td>
                            <td className="py-2.5 px-3">
                              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${sb.cls}`}>{sb.label}</span>
                              <span className="ml-1 text-[10px] text-slate-500">{f.scanner_name}</span>
                            </td>
                            <td className="py-2.5 px-3">
                              <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${sevBadgeCls(f.severity)}`}>{f.severity}</span>
                            </td>
                            <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                              <button
                                type="button"
                                onClick={() => onLaunchSoar('', `${f.asset_name} 弱口令：${f.title}`, f.severity)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-semibold cursor-pointer"
                              >
                                <Siren className="w-3 h-3" /> SOAR
                              </button>
                              {statusBtn(f)}
                            </td>
                          </tr>
                        );
                      })}
                      {edrList.map(({ ex, risk }, idx) => (
                        <tr key={`edr-wp-${ex.id || idx}`} className="hover:bg-slate-50/70">
                          <td className="py-2.5 px-4 font-mono">
                            <div className="font-bold text-slate-900">{ex.hostname || '-'}</div>
                            <div className="text-[10px] text-slate-500">{ex.ip || '-'}</div>
                          </td>
                          <td className="py-2.5 px-3 font-mono">
                            {ex.component || '-'} {ex.port ? <span className="text-amber-700 font-bold">:{ex.port}</span> : ''}
                          </td>
                          <td className="py-2.5 px-3 font-semibold text-slate-900">{ex.issue || ex.reason || ex.title || '-'}</td>
                          <td className="py-2.5 px-3">
                            <span className="px-1.5 py-0.5 rounded border text-[10px] font-semibold bg-indigo-50 text-indigo-700 border-indigo-200">
                              EDR对接
                            </span>
                          </td>
                          <td className="py-2.5 px-3">
                            <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${risk.priorityCls}`}>{risk.priority}</span>
                          </td>
                          <td className="py-2.5 px-4 text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => onLaunchSoar('', `${ex.hostname} 弱口令/认证风险：${ex.issue || ex.port}`, 'critical')}
                              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-semibold cursor-pointer"
                            >
                              <Siren className="w-3 h-3" /> SOAR
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        );
      })()}

      {/* Unified Ingest / Upload Modal */}
      {ingestOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs"
          onClick={() => setIngestOpen(false)}
        >
          <div
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-2xl overflow-hidden text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between">
              <h3 className="text-sm font-bold flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4 text-indigo-400" />
                接入 / 上传报告 · {SECTION_LABELS[activeSection]}
              </h3>
              <button type="button" onClick={() => setIngestOpen(false)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="px-5 pt-3 border-b border-slate-100 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => setIngestTab('api')}
                className={`px-3 py-1.5 rounded-t-lg font-semibold border-b-2 cursor-pointer ${
                  ingestTab === 'api' ? 'border-indigo-600 text-indigo-700 bg-indigo-50/50' : 'border-transparent text-slate-500'
                }`}
              >
                工具扫描报告 API
              </button>
              {activeCat === 'vuln' && (
                <button
                  type="button"
                  onClick={() => setIngestTab('code_audit')}
                  className={`px-3 py-1.5 rounded-t-lg font-semibold border-b-2 cursor-pointer ${
                    ingestTab === 'code_audit' ? 'border-violet-600 text-violet-700 bg-violet-50/60' : 'border-transparent text-slate-500'
                  }`}
                >
                  代码审计工具 API (SARIF/Semgrep/SonarQube)
                </button>
              )}
              <button
                type="button"
                onClick={() => setIngestTab('upload')}
                className={`px-3 py-1.5 rounded-t-lg font-semibold border-b-2 cursor-pointer ${
                  ingestTab === 'upload' ? 'border-indigo-600 text-indigo-700 bg-indigo-50/50' : 'border-transparent text-slate-500'
                }`}
              >
                手工上传报告 / 录入
              </button>
            </div>

            {ingestTab === 'code_audit' ? (
              <div className="p-5 space-y-3">
                <div className="text-[11px] text-slate-600">
                  支持直接推送 <b>SARIF 2.1.0</b>（CodeQL / Semgrep / Checkmarx / Fortify / Snyk）、<b>Semgrep JSON</b>、<b>SonarQube JSON</b> 及通用 JSON 数组，自动归入统一漏洞库表。
                </div>
                <div className="p-3 rounded-lg bg-slate-900 text-violet-300 font-mono text-[11px] break-all">
                  {codeAuditCurlExample}
                </div>
                <div className="flex items-center justify-between pt-2 border-t border-slate-100">
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(codeAuditCurlExample);
                      showToast('已复制代码审计 API 示例');
                    }}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 text-slate-700 font-semibold cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" /> 复制 Curl
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleTestCodeAuditPush}
                    className="inline-flex items-center gap-1 px-4 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-700 text-white font-bold cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" /> 模拟代码审计推送 (SARIF)
                  </button>
                </div>
              </div>
            ) : ingestTab === 'api' ? (
              <div className="p-5 space-y-3">
                <div className="p-3 rounded-lg bg-slate-900 text-sky-300 font-mono text-[11px] break-all">
                  {apiCurlExample}
                </div>
                <div className="flex items-center justify-between pt-2 border-t border-slate-100">
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(apiCurlExample);
                      showToast('已复制接口示例');
                    }}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 text-slate-700 font-semibold cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" /> 复制 Curl
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleTestApiPush}
                    className="inline-flex items-center gap-1 px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" /> 测试工具接口推送
                  </button>
                </div>
              </div>
            ) : (
              <div className="p-5 space-y-4">
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      value={scannerName}
                      onChange={(e) => setScannerName(e.target.value)}
                      placeholder={
                        activeCat === 'vuln'
                          ? '工具/来源名称（如 Nuclei / Trivy / OpenVAS）'
                          : activeCat === 'port_acl'
                          ? '工具/来源名称（如 Nmap / Masscan / Fscan）'
                          : '工具/来源名称（如 Hydra / Fscan / 弱口令扫描器）'
                      }
                      className="flex-1 px-3 py-1.5 border border-slate-200 rounded-lg"
                    />
                    <label className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-700 font-semibold cursor-pointer hover:bg-indigo-100">
                      <Upload className="w-3.5 h-3.5" /> 选择文件 (SARIF/JSON/CSV{activeCat === 'port_acl' ? '/XML' : ''})
                      <input type="file" accept=".json,.jsonl,.sarif,.csv,.xml,.txt" onChange={handleFileImport} className="hidden" />
                    </label>
                  </div>
                  <textarea
                    rows={5}
                    value={uploadText}
                    onChange={(e) => setUploadText(e.target.value)}
                    placeholder={
                      activeCat === 'port_acl'
                        ? '粘贴 Nmap XML、JSON 或 CSV 报告内容...'
                        : activeCat === 'weak_pass'
                        ? '粘贴 Hydra/Fscan JSON 或 CSV 报告（列: 主机,IP,端口,服务,账号,标题,等级）...'
                        : '粘贴 SARIF 2.1.0、Semgrep JSON、SonarQube JSON、Nuclei JSON/JSONL、Trivy JSON 或 CSV 漏洞/代码审计报告...'
                    }
                    className="w-full p-2.5 rounded-lg bg-slate-50 border border-slate-200 font-mono text-[11px]"
                  />
                  <div className="flex justify-end">
                    <button
                      type="button"
                      disabled={busy || !uploadText.trim()}
                      onClick={handleSubmitUpload}
                      className="inline-flex items-center gap-1 px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> 解析并导入
                    </button>
                  </div>
                </div>

                <form onSubmit={handleManualAdd} className="pt-3 border-t border-slate-100 space-y-2">
                  <div className="font-bold text-slate-700">或快捷单条录入</div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                    <input
                      required
                      value={manualForm.asset_name}
                      onChange={(e) => setManualForm((p) => ({ ...p, asset_name: e.target.value }))}
                      placeholder="资产/主机 *"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
                    />
                    <input
                      value={manualForm.asset_ip}
                      onChange={(e) => setManualForm((p) => ({ ...p, asset_ip: e.target.value }))}
                      placeholder="IP"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                    {activeCat === 'vuln' ? (
                      <input
                        value={manualForm.service_name}
                        onChange={(e) => setManualForm((p) => ({ ...p, service_name: e.target.value }))}
                        placeholder="组件/服务"
                        className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
                      />
                    ) : (
                      <input
                        value={manualForm.port}
                        onChange={(e) => setManualForm((p) => ({ ...p, port: e.target.value }))}
                        placeholder="端口"
                        className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                      />
                    )}
                    {activeCat === 'vuln' ? (
                      <input
                        value={manualForm.cve_id}
                        onChange={(e) => setManualForm((p) => ({ ...p, cve_id: e.target.value }))}
                        placeholder="CVE 编号"
                        className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                      />
                    ) : activeCat === 'port_acl' ? (
                      <input
                        value={manualForm.acl_policy}
                        onChange={(e) => setManualForm((p) => ({ ...p, acl_policy: e.target.value }))}
                        placeholder="ACL 策略"
                        className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
                      />
                    ) : (
                      <input
                        value={manualForm.username}
                        onChange={(e) => setManualForm((p) => ({ ...p, username: e.target.value }))}
                        placeholder="弱口令账号"
                        className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                      />
                    )}
                    {activeCat === 'vuln' && (
                      <>
                        <input
                          value={manualForm.repo_name}
                          onChange={(e) => setManualForm((p) => ({ ...p, repo_name: e.target.value }))}
                          placeholder="代码仓库(可选)"
                          className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                        />
                        <input
                          value={manualForm.file_path}
                          onChange={(e) => setManualForm((p) => ({ ...p, file_path: e.target.value }))}
                          placeholder="文件路径(可选)"
                          className="col-span-2 px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                        />
                        <input
                          value={manualForm.cwe_id}
                          onChange={(e) => setManualForm((p) => ({ ...p, cwe_id: e.target.value }))}
                          placeholder="CWE编号(可选)"
                          className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                        />
                      </>
                    )}
                    <input
                      value={manualForm.title}
                      onChange={(e) => setManualForm((p) => ({ ...p, title: e.target.value }))}
                      placeholder="标题/风险描述"
                      className="col-span-2 px-2.5 py-1.5 border border-slate-200 rounded-lg"
                    />
                    <select
                      value={manualForm.severity}
                      onChange={(e) => setManualForm((p) => ({ ...p, severity: e.target.value as any }))}
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                    >
                      <option value="critical">严重</option>
                      <option value="high">高危</option>
                      <option value="medium">中危</option>
                      <option value="low">低危</option>
                    </select>
                    <button
                      type="submit"
                      disabled={busy}
                      className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-semibold cursor-pointer"
                    >
                      录入
                    </button>
                  </div>
                </form>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
