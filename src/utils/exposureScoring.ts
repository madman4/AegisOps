import type {
  AssetBusinessProfile,
  AssetCriticality,
  AssetEnvironment,
  AssetSensitivity,
} from '../api';

export const CRITICALITY_META: Record<
  AssetCriticality,
  {
    label: string;
    weight: number;
    score: number;
    badgeCls: string;
    dotCls: string;
  }
> = {
  core: {
    label: '核心级',
    weight: 1.35,
    score: 95,
    badgeCls: 'bg-rose-100 text-rose-800 border-rose-200',
    dotCls: 'bg-rose-600',
  },
  important: {
    label: '重要级',
    weight: 1.0,
    score: 72,
    badgeCls: 'bg-amber-100 text-amber-800 border-amber-200',
    dotCls: 'bg-amber-500',
  },
  normal: {
    label: '一般级',
    weight: 0.72,
    score: 48,
    badgeCls: 'bg-sky-100 text-sky-800 border-sky-200',
    dotCls: 'bg-sky-500',
  },
  edge: {
    label: '边缘/测试',
    weight: 0.45,
    score: 25,
    badgeCls: 'bg-slate-100 text-slate-600 border-slate-200',
    dotCls: 'bg-slate-400',
  },
};

export const ENVIRONMENT_META: Record<AssetEnvironment, { label: string; cls: string }> = {
  prod: { label: '生产', cls: 'bg-rose-50 text-rose-700 border-rose-200/80' },
  staging: { label: '预发', cls: 'bg-amber-50 text-amber-700 border-amber-200/80' },
  test: { label: '测试', cls: 'bg-sky-50 text-sky-700 border-sky-200/80' },
  dev: { label: '开发', cls: 'bg-slate-100 text-slate-600 border-slate-200' },
};

export function buildProfileLookup(profiles: AssetBusinessProfile[]): Map<string, AssetBusinessProfile> {
  const map = new Map<string, AssetBusinessProfile>();
  for (const p of profiles) {
    const k1 = String(p.asset_key || '').trim().toLowerCase();
    const k2 = String(p.hostname || '').trim().toLowerCase();
    const k3 = String(p.ip_address || '').trim().toLowerCase();
    if (k1) map.set(k1, p);
    if (k2) map.set(k2, p);
    if (k3) map.set(k3, p);
  }
  return map;
}

export function inferBusinessProfile(
  hostname: string,
  ip = '',
  businessUnit = ''
): AssetBusinessProfile {
  const text = `${hostname} ${ip} ${businessUnit}`.toLowerCase();
  let criticality: AssetCriticality = 'important';
  let environment: AssetEnvironment = 'prod';
  let data_sensitivity: AssetSensitivity = 'L2';
  let business_system = '默认业务系统';

  if (/postgres|pg|mysql|auth|pay|order|gateway|sso|core|console/.test(text)) {
    criticality = 'core';
    data_sensitivity = /postgres|mysql|db|auth|pay/.test(text) ? 'L4' : 'L3';
    business_system = /postgres|mysql|db/.test(text)
      ? '核心数据中台'
      : /soar|aegis|vuln/.test(text)
      ? 'AegisOps 安全运营核心'
      : '核心生产应用';
  } else if (/redis|backend|api|soar|edr|frontend|nginx/.test(text)) {
    criticality = 'important';
    data_sensitivity = 'L3';
    business_system = 'AegisOps 核心服务';
  } else if (/test|dev|sandbox|demo|qa/.test(text)) {
    criticality = 'edge';
    environment = /dev/.test(text) ? 'dev' : 'test';
    data_sensitivity = 'L1';
    business_system = '研发测试环境';
  } else if (/staging|pre|uat/.test(text)) {
    criticality = 'normal';
    environment = 'staging';
    data_sensitivity = 'L2';
  }

  return {
    asset_key: (hostname || ip || 'unknown').trim().toLowerCase(),
    hostname: hostname || ip || '-',
    ip_address: ip || '',
    business_unit: businessUnit || '核心业务线',
    business_system,
    criticality,
    environment,
    data_sensitivity,
    owner: '运维值班',
    tags_json: [],
  };
}

export function resolveAssetBusinessProfile(
  hostname: string,
  ip: string,
  lookup: Map<string, AssetBusinessProfile>,
  fallbackUnit = ''
): AssetBusinessProfile & { tags: string[] } {
  const h = String(hostname || '').trim().toLowerCase();
  const i = String(ip || '').trim().toLowerCase();
  const base = (h && lookup.get(h)) || (i && lookup.get(i)) || inferBusinessProfile(hostname, ip, fallbackUnit);
  const tags = Array.isArray(base.tags_json) ? base.tags_json.filter(Boolean) : [];
  return { ...base, tags };
}

export interface ExposureRiskAssessment {
  profile: AssetBusinessProfile;
  criticality: AssetCriticality;
  criticalityLabel: string;
  criticalityScore: number;
  exploitabilityScore: number;
  exploitabilityLevel: '极易利用' | '较易利用' | '中等可利用' | '低可利用';
  exploitFactors: string[];
  compositeScore: number;
  priority: 'P0' | 'P1' | 'P2' | 'P3';
  priorityLabel: string;
  priorityCls: string;
  slaHint: string;
}

export function evaluateExposureRisk(
  ex: Record<string, any>,
  lookup: Map<string, AssetBusinessProfile>
): ExposureRiskAssessment {
  const profile = resolveAssetBusinessProfile(
    String(ex.hostname || ''),
    String(ex.ip || ex.ip_address || '') ,
    lookup
  );
  const critMeta = CRITICALITY_META[profile.criticality] || CRITICALITY_META.important;

  // Calculate Exploitability (0 - 100) from concrete runtime signals
  let expScore = 25;
  const factors: string[] = [];
  const scope = String(ex.scope || '').toLowerCase();
  const kind = String(ex.kind || ex.type || '').toLowerCase();
  const detail = `${ex.issue || ''} ${ex.reason || ''} ${ex.component || ''} ${ex.title || ''} ${ex.detail || ''} ${ex.port || ''}`.toLowerCase();
  const sev = String(ex.severity || 'high').toLowerCase();

  if (scope === 'internet') {
    expScore += 30;
    factors.push('公网直接可达');
  } else {
    expScore += 10;
    factors.push('内网横向可达');
  }

  if (kind.includes('weak') || /weak|pass|auth|unauth|弱口令|未授权|nopass|免密/.test(detail)) {
    expScore += 28;
    factors.push('弱口令/未授权认证绕过');
  }
  if (ex.cve || kind.includes('vuln')) {
    expScore += 22;
    factors.push(ex.cve ? `关联CVE (${ex.cve})` : '已知漏洞可触发');
  }
  if (kind.includes('port') || /\b(22|23|3389|445|6379|5432|3306|27017|9200|8080|8000)\b/.test(detail)) {
    expScore += 12;
    factors.push(`高危服务端口${ex.port ? ` :${ex.port}` : ''}`);
  }
  if (ex.running) {
    expScore += 8;
    factors.push('进程实时监听中');
  }
  if (sev === 'critical') expScore += 10;
  else if (sev === 'medium') expScore -= 8;
  else if (sev === 'low') expScore -= 15;

  const exploitabilityScore = Math.max(10, Math.min(100, Math.round(expScore)));
  const exploitabilityLevel =
    exploitabilityScore >= 80
      ? '极易利用'
      : exploitabilityScore >= 60
      ? '较易利用'
      : exploitabilityScore >= 40
      ? '中等可利用'
      : '低可利用';

  // Combine Asset Criticality × Exploitability + Environment / Data Sensitivity adjustment
  const envBonus = profile.environment === 'prod' ? 6 : profile.environment === 'staging' ? 0 : -10;
  const sensBonus = profile.data_sensitivity === 'L4' ? 8 : profile.data_sensitivity === 'L3' ? 4 : 0;
  const rawComposite =
    (critMeta.score * 0.45 + exploitabilityScore * 0.55) * (0.78 + critMeta.weight * 0.22) + envBonus + sensBonus;
  const compositeScore = Math.max(10, Math.min(100, Math.round(rawComposite)));

  let priority: 'P0' | 'P1' | 'P2' | 'P3' = 'P2';
  let priorityLabel = 'P2 计划治理';
  let priorityCls = 'bg-amber-100 text-amber-800 border-amber-200';
  let slaHint = '72小时内完成ACL收口或升级';

  if (compositeScore >= 82 || (profile.criticality === 'core' && exploitabilityScore >= 72)) {
    priority = 'P0';
    priorityLabel = 'P0 立即治理';
    priorityCls = 'bg-rose-600 text-white border-rose-700';
    slaHint = '2小时内阻断暴露/隔离并整改';
  } else if (compositeScore >= 65) {
    priority = 'P1';
    priorityLabel = 'P1 优先治理';
    priorityCls = 'bg-orange-100 text-orange-800 border-orange-200';
    slaHint = '24小时内限制访问源并修补';
  } else if (compositeScore < 42) {
    priority = 'P3';
    priorityLabel = 'P3 持续观察';
    priorityCls = 'bg-slate-100 text-slate-600 border-slate-200';
    slaHint = '纳入常规变更窗口治理';
  }

  return {
    profile,
    criticality: profile.criticality,
    criticalityLabel: critMeta.label,
    criticalityScore: critMeta.score,
    exploitabilityScore,
    exploitabilityLevel,
    exploitFactors: factors,
    compositeScore,
    priority,
    priorityLabel,
    priorityCls,
    slaHint,
  };
}

export function evaluateVulnRisk(
  v: Record<string, any>,
  lookup: Map<string, AssetBusinessProfile>
): {
  criticality: AssetCriticality;
  criticalityLabel: string;
  exploitabilityScore: number;
  exploitabilityLabel: string;
  compositeScore: number;
  priority: 'P0' | 'P1' | 'P2' | 'P3';
  priorityCls: string;
} {
  const sampleHost = String(
    v.hostname || (Array.isArray(v.hosts) ? v.hosts[0]?.hostname || v.hosts[0] : '') || ''
  );
  const profile = resolveAssetBusinessProfile(sampleHost, String(v.ip || ''), lookup);
  const critMeta = CRITICALITY_META[profile.criticality] || CRITICALITY_META.important;

  const sev = String(v.severity || 'high').toLowerCase();
  const hasCve = Boolean(v.cve || (Array.isArray(v.cves) && v.cves.length > 0));
  let expScore = sev === 'critical' ? 78 : sev === 'high' ? 62 : sev === 'medium' ? 42 : 25;
  if (hasCve) expScore += 12;
  if (v.fixable) expScore += 5;
  const hostHits = Number(v.affected_hosts ?? v.host_count ?? v.hits ?? 1);
  if (hostHits >= 3) expScore += 8;

  const exploitabilityScore = Math.max(15, Math.min(100, expScore));
  const exploitabilityLabel =
    exploitabilityScore >= 80 ? '高可利用' : exploitabilityScore >= 55 ? '中可利用' : '低可利用';
  const compositeScore = Math.max(
    10,
    Math.min(100, Math.round(critMeta.score * 0.42 + exploitabilityScore * 0.58))
  );

  const priority: 'P0' | 'P1' | 'P2' | 'P3' =
    compositeScore >= 80 ? 'P0' : compositeScore >= 62 ? 'P1' : compositeScore >= 42 ? 'P2' : 'P3';
  const priorityCls =
    priority === 'P0'
      ? 'bg-rose-600 text-white'
      : priority === 'P1'
      ? 'bg-orange-100 text-orange-800'
      : priority === 'P2'
      ? 'bg-amber-100 text-amber-800'
      : 'bg-slate-100 text-slate-600';

  return {
    criticality: profile.criticality,
    criticalityLabel: critMeta.label,
    exploitabilityScore,
    exploitabilityLabel,
    compositeScore,
    priority,
    priorityCls,
  };
}
