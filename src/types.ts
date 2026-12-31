export type TimeRange = 'day' | 'week' | 'month' | 'quarter' | 'year';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type NavTab = 'dashboard' | 'agentic_soc' | 'security_events' | 'defense_rules' | 'trends' | 'hot_intel' | 'vulnerabilities' | 'vendors' | 'exploits' | 'soar' | 'assets' | 'edr' | 'data_security' | 'alerts' | 'ai' | 'sync' | 'audit';

export interface RingItem {
  key: Severity;
  name: string;
  count: number;
  pct: number;
}

export interface RingData {
  total: number;
  breakdown: RingItem[];
}

export interface TrendPoint {
  label: string;
  totalNew: number;
  totalUpdated: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  highCritical: number;
  exploitable: number;
}

export interface DimensionItem {
  name: string;
  value: number;
  key?: string;
}

export interface PriorityVuln {
  cve_id: string;
  avd_id: string;
  title: string;
  severity: Severity;
  cvss_v3_score: number | null;
  epss_score: number;
  is_kev: number;
  exploit_maturity: string;
  vendor: string;
  product: string;
  published_date: string;
  poc_count: number;
}

export interface DashboardData {
  meta: {
    range: TimeRange;
    label: string;
    calendarYear: number;
    calendarMonth: string;
    monthStart: string;
    startDate: string;
    endDate: string;
    dynamicStartDate: string;
    dynamicLabel: string;
    dataMinDate: string;
    dataMaxDate: string;
  };
  kpis: {
    totalVulnerabilities: number;
    periodNew: number;
    periodNewDelta: number;
    dailyHighCriticalAvg: number;
    todayHighCritical: number;
    periodHighCritical: number;
    highCriticalDelta: number;
    dailyUpdatedAvg: number;
    todayUpdated: number;
    periodUpdated: number;
    updatedDelta: number;
    periodKev: number;
    totalKev: number;
    periodExploitable: number;
  };
  venn: {
    onlySolvable: number;
    onlyExploit: number;
    onlyRemote: number;
    solvableAndExploit: number;
    solvableAndRemote: number;
    exploitAndRemote: number;
    allThree: number;
    totalSolvable: number;
    totalExploit: number;
    totalRemote: number;
  };
  priorityReport: PriorityVuln[];
  overviewRings: {
    preNvd: RingData;
    newVulns: RingData;
    updatedVulns: RingData;
  };
  trendSeries: TrendPoint[];
  dimensions: {
    severity: DimensionItem[];
    cvssV3: DimensionItem[];
    cvssV2: DimensionItem[];
    epss: DimensionItem[];
    pocChain: DimensionItem[];
    cweTop: DimensionItem[];
    ecosystem: DimensionItem[];
  };
}

export interface VulnerabilityItem {
  cve_id: string;
  avd_id: string;
  title: string;
  severity: Severity;
  cvss_v3_score: number | null;
  cvss_v2_score: number | null;
  cwe_id: string | null;
  cwe_name: string | null;
  vendor: string;
  product: string;
  ecosystem: string;
  published_date: string;
  updated_date: string;
  state: string;
  is_solvable: number;
  is_remotely_exploitable: number;
  has_public_exploit: number;
  is_kev: number;
  epss_score: number;
  epss_percentile: number;
  exploit_maturity: string;
  poc_count: number;
  sources: string[];
}

export interface OsvAffected {
  id: number;
  cve_id: string;
  osv_id: string;
  ecosystem: string;
  package_name: string;
  introduced_version: string;
  fixed_version: string;
  affected_range: string;
}

export interface PocEvidence {
  id: number;
  cve_id: string;
  source: string;
  tier: number;
  ref_id: string;
  title: string;
  url: string;
  stars: number;
  verified: number;
  snippet: string;
  created_at: string;
}

export interface CveCorrelationSummary {
  cveId: string;
  matchTokens: string[];
  matchedAssets: Array<{
    id: string;
    source: string;
    name: string;
    ip: string;
    business_system: string;
    owner: string;
    criticality: string;
    asset_type: string;
    internet_exposed: boolean;
  }>;
  matchedEvents: Array<{
    id: string;
    event_no: string;
    title: string;
    severity: string;
    status: string;
    asset_name: string;
    soar_incident_id: string | null;
    soar_incident_no: string | null;
    occurred_at: string;
    source: string;
  }>;
  matchedIncidents: Array<{
    id: string;
    incident_no: string;
    title: string;
    severity: string;
    status: string;
    commander: string;
    created_at: string;
  }>;
  matchedDefenseRules: Array<{
    id: number | string;
    rule_code: string;
    product_type: string;
    name: string;
    action: string;
    status: string;
  }>;
}

export interface VulnerabilityDetail extends VulnerabilityItem {
  description: string;
  cvss_v3_vector: string | null;
  cvss_v2_vector: string | null;
  kev_date_added: string | null;
  kev_due_date: string | null;
  kev_ransomware: string | null;
  remediation: string;
  references: string[];
  osvAffected: OsvAffected[];
  pocEvidences: PocEvidence[];
  correlation?: CveCorrelationSummary;
}

export interface VulnFilterState {
  q?: string;
  severity?: string;
  is_kev?: boolean;
  has_public_exploit?: boolean;
  is_remotely_exploitable?: boolean;
  is_solvable?: boolean;
  poc_source?: string;
  ecosystem?: string;
  vendor?: string;
  cvss_min?: string;
  venn_region?: string;
  range?: TimeRange | '';
  date_from?: string;
  date_to?: string;
  sort?: string;
  page?: number;
  pageSize?: number;
}

export interface VendorSummary {
  vendor: string;
  total: number;
  critical: number;
  high: number;
  kev: number;
  exploitable: number;
  avgCvss: number;
  latestDate: string;
}

export interface SyncSource {
  id: string;
  name: string;
  category: string;
  sync_method: string;
  source_url: string;
  cron_expr: string;
  enabled: boolean;
  headers_json?: Record<string, string>;
  record_count: number;
  last_sync_at: string | null;
  status: string;
  description: string;
}

export interface SyncLog {
  id: number;
  source_id: string;
  status: string;
  fetched_count: number;
  matched_count: number;
  message: string;
  duration_ms: number;
  created_at: string;
}

export type AlertChannelType = 'dingtalk' | 'feishu' | 'wecom' | 'sms' | 'email';

export interface AlertChannel {
  id: string;
  name: string;
  channel_type: AlertChannelType;
  config_json: Record<string, any>;
  enabled: boolean;
  last_test_at: string | null;
  last_test_status: string | null;
  created_at: string;
}

export interface AlertSubscription {
  id: string;
  name: string;
  enabled: boolean;
  severities: Severity[];
  only_kev: boolean;
  only_public_poc: boolean;
  min_cvss: number;
  min_epss: number;
  vendor_keywords: string[];
  channel_ids: string[];
  notify_freq: string;
  created_at: string;
}

export interface AlertLog {
  id: number;
  subscription_id: string | null;
  channel_id: string | null;
  channel_type: string;
  cve_id: string;
  title: string;
  status: string;
  response_detail: string;
  payload_preview: string;
  created_at: string;
}

export interface AiChannel {
  id: string;
  name: string;
  provider: string;
  base_url: string;
  has_api_key?: boolean;
  api_key_masked?: string;
  api_key?: string;
  model_name: string;
  temperature: number;
  is_default: boolean;
  enabled: boolean;
  created_at: string;
}

export interface AiGeneratedRule {
  id: string;
  cve_id: string | null;
  ai_channel_id: string | null;
  rule_type: 'waf_modsec' | 'suricata' | 'nuclei' | 'python_audit' | 'sigma';
  title: string;
  input_poc: string | null;
  generated_code: string;
  explanation: string;
  mode: 'live_ai' | 'builtin_engine';
  created_at: string;
}

export interface AuthUser {
  id: string;
  username: string;
  phone: string | null;
  phone_raw_bound: boolean;
  wechat_bound: boolean;
  wechat_nickname: string | null;
  role: string;
  allowed_modules?: string[];
  mfa_sms_enabled: boolean;
  status: string;
  last_login_at: string | null;
  created_at: string;
}

export interface LoginAuditLog {
  id: number;
  user_id: string | null;
  username: string | null;
  phone: string | null;
  auth_method: string;
  status: string;
  ip_address: string;
  user_agent: string;
  detail: string;
  created_at: string;
}
