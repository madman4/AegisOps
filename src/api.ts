import type {
  AiChannel,
  AiGeneratedRule,
  AlertChannel,
  AlertLog,
  AlertSubscription,
  AuthUser,
  DashboardData,
  LoginAuditLog,
  SyncLog,
  SyncSource,
  TimeRange,
  VendorSummary,
  VulnFilterState,
  VulnerabilityDetail,
  VulnerabilityItem,
} from './types';

const TOKEN_STORAGE_KEY = 'vulnhub_auth_token';

export function getStoredToken(): string {
  return localStorage.getItem(TOKEN_STORAGE_KEY) || '';
}

export function setStoredToken(token: string | null) {
  if (token) localStorage.setItem(TOKEN_STORAGE_KEY, token);
  else localStorage.removeItem(TOKEN_STORAGE_KEY);
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init?.headers || {});
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const res = await fetch(url, { ...init, headers });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.error) msg = errBody.error;
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return res.json();
}

export function fetchDashboard(range: TimeRange): Promise<DashboardData> {
  return fetchJson<DashboardData>(`/api/dashboard?range=${encodeURIComponent(range)}`);
}

export interface VulnListSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  kev: number;
  exploitable: number;
}

export function fetchVulnerabilities(filters: VulnFilterState): Promise<{
  total: number;
  summary?: VulnListSummary;
  page: number;
  pageSize: number;
  totalPages: number;
  items: VulnerabilityItem[];
}> {
  const params = new URLSearchParams();
  if (filters.q) params.set('q', filters.q);
  if (filters.severity) params.set('severity', filters.severity);
  if (filters.is_kev) params.set('is_kev', '1');
  if (filters.has_public_exploit) params.set('has_public_exploit', '1');
  if (filters.is_remotely_exploitable) params.set('is_remotely_exploitable', '1');
  if (filters.is_solvable) params.set('is_solvable', '1');
  if (filters.poc_source) params.set('poc_source', filters.poc_source);
  if (filters.ecosystem) params.set('ecosystem', filters.ecosystem);
  if (filters.vendor) params.set('vendor', filters.vendor);
  if (filters.cvss_min) params.set('cvss_min', filters.cvss_min);
  if (filters.venn_region) params.set('venn_region', filters.venn_region);
  if (filters.range) params.set('range', filters.range);
  if (filters.date_from) params.set('date_from', filters.date_from);
  if (filters.date_to) params.set('date_to', filters.date_to);
  if (filters.sort) params.set('sort', filters.sort);
  params.set('page', String(filters.page || 1));
  params.set('pageSize', String(filters.pageSize || 15));

  return fetchJson(`/api/vulnerabilities?${params.toString()}`);
}

export function fetchSuggestions(q: string): Promise<{
  cves: Array<{
    cve_id: string;
    avd_id: string;
    title: string;
    severity: string;
    cvss_v3_score: number | null;
    is_kev: number;
    has_public_exploit: number;
  }>;
  vendors: Array<{ vendor: string; count: number }>;
}> {
  return fetchJson(`/api/vulnerabilities/suggest?q=${encodeURIComponent(q)}`);
}

export function fetchVulnerabilityDetail(cveId: string): Promise<VulnerabilityDetail> {
  return fetchJson<VulnerabilityDetail>(`/api/vulnerabilities/${encodeURIComponent(cveId)}`);
}

export interface VendorRiskSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  kev: number;
}

export function fetchVendors(params?: {
  range?: string;
  date_from?: string;
  date_to?: string;
}): Promise<{
  vendors: VendorSummary[];
  ecosystems: Array<{ ecosystem: string; count: number }>;
  summary?: VendorRiskSummary;
}> {
  const qs = new URLSearchParams();
  if (params?.range) qs.set('range', params.range);
  if (params?.date_from) qs.set('date_from', params.date_from);
  if (params?.date_to) qs.set('date_to', params.date_to);
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/vendors${suffix}`);
}

export function fetchSyncSources(): Promise<{ sources: SyncSource[]; logs: SyncLog[] }> {
  return fetchJson('/api/sync/sources');
}

export function createSyncSource(payload: Partial<SyncSource>): Promise<{ source: SyncSource }> {
  return fetchJson('/api/sync/sources', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateSyncSource(id: string, payload: Partial<SyncSource>): Promise<{ source: SyncSource }> {
  return fetchJson(`/api/sync/sources/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSyncSource(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/sync/sources/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function triggerSyncSource(
  sourceId = 'all',
  mode: 'auto' | 'full' | 'incremental' = 'auto'
): Promise<{
  ok: boolean;
  syncedAt: string;
  results: Array<{
    id: string;
    status: string;
    fetched?: number;
    matched?: number;
    durationMs?: number;
    note?: string;
    message?: string;
  }>;
  sources: SyncSource[];
  logs: SyncLog[];
}> {
  return fetchJson('/api/sync/trigger', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sourceId, mode }),
  });
}

// Alerts API
export function fetchAlertsOverview(): Promise<{
  channels: AlertChannel[];
  subscriptions: AlertSubscription[];
  logs: AlertLog[];
}> {
  return fetchJson('/api/alerts/overview');
}

export function createAlertChannel(payload: Partial<AlertChannel>): Promise<{ channel: AlertChannel }> {
  return fetchJson('/api/alerts/channels', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateAlertChannel(id: string, payload: Partial<AlertChannel>): Promise<{ channel: AlertChannel }> {
  return fetchJson(`/api/alerts/channels/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteAlertChannel(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/alerts/channels/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function testAlertChannel(id: string): Promise<{ ok: boolean; result: any }> {
  return fetchJson(`/api/alerts/channels/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

export function createAlertSubscription(payload: Partial<AlertSubscription>): Promise<{ subscription: AlertSubscription }> {
  return fetchJson('/api/alerts/subscriptions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateAlertSubscription(id: string, payload: Partial<AlertSubscription>): Promise<{ subscription: AlertSubscription }> {
  return fetchJson(`/api/alerts/subscriptions/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteAlertSubscription(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/alerts/subscriptions/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function dispatchAlertSubscription(id: string): Promise<{ ok: boolean; matchedCount: number; dispatches: any[] }> {
  return fetchJson(`/api/alerts/subscriptions/${encodeURIComponent(id)}/dispatch`, { method: 'POST' });
}

// AI Channels & Rule Generation API
export function fetchAiOverview(): Promise<{ channels: AiChannel[]; rules: AiGeneratedRule[] }> {
  return fetchJson('/api/ai/overview');
}

export function createAiChannel(payload: Partial<AiChannel>): Promise<{ channel: AiChannel }> {
  return fetchJson('/api/ai/channels', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateAiChannel(id: string, payload: Partial<AiChannel>): Promise<{ channel: AiChannel }> {
  return fetchJson(`/api/ai/channels/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteAiChannel(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/ai/channels/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export interface AiTestResult {
  ok: boolean;
  httpStatus: number;
  durationMs: number;
  endpoint: string;
  model?: string;
  reply?: string;
  errorCategory?: string;
  rawError?: string;
}

export function testAiChannel(id: string): Promise<AiTestResult> {
  return fetchJson(`/api/ai/channels/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

export function testAiChannelDraft(payload: {
  id?: string | null;
  provider: string;
  base_url: string;
  api_key: string;
  model_name: string;
}): Promise<AiTestResult> {
  return fetchJson('/api/ai/channels/test-draft', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function generateAiRule(payload: {
  cveId?: string;
  aiChannelId?: string;
  ruleType: string;
  inputPoc?: string;
  forceRegenerate?: boolean;
}): Promise<{ ok: boolean; reused?: boolean; rule: AiGeneratedRule }> {
  return fetchJson('/api/ai/generate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export interface AiRuleValidationCheck {
  name: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
}

export interface AiRuleValidationResult {
  ok: boolean;
  valid: boolean;
  rule_type: string;
  score: number;
  summary: string;
  checks: AiRuleValidationCheck[];
  errors: string[];
  warnings: string[];
  simulation: {
    ran: boolean;
    matched: boolean;
    verdict: string;
    matched_patterns: string[];
    tested_patterns: number;
  };
}

export function validateAiRule(payload: {
  rule_type: string;
  code: string;
  sample_payload?: string;
}): Promise<AiRuleValidationResult> {
  return fetchJson('/api/ai/validate-rule', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteAiRule(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/ai/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

// Auth & Login Audit API
export function fetchCaptcha(): Promise<{ captchaId: string; svg: string }> {
  return fetchJson('/api/auth/captcha');
}

export function registerAccount(payload: {
  username: string;
  password: string;
  captchaId: string;
  captchaCode: string;
}): Promise<{ ok: boolean; token: string; user: AuthUser }> {
  return fetchJson('/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function loginWithPassword(payload: {
  account: string;
  password: string;
  captchaId: string;
  captchaCode: string;
}): Promise<{
  ok: boolean;
  token: string;
  user: AuthUser;
}> {
  return fetchJson('/api/auth/login/password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchCurrentUser(): Promise<{ authenticated: boolean; user: AuthUser | null }> {
  return fetchJson('/api/auth/me');
}

export function logoutAccount(): Promise<{ ok: boolean }> {
  return fetchJson('/api/auth/logout', { method: 'POST' });
}

export function fetchLoginAuditLogs(params?: {
  status?: string;
  method?: string;
  q?: string;
}): Promise<{
  logs: LoginAuditLog[];
  stats: {
    today_events: number;
    total_failed: number;
    active_sessions: number;
    total_users: number;
    mfa_users: number;
  };
  users: AuthUser[];
}> {
  const qs = new URLSearchParams();
  if (params?.status) qs.set('status', params.status);
  if (params?.method) qs.set('method', params.method);
  if (params?.q) qs.set('q', params.q);
  return fetchJson(`/api/auth/audit-logs?${qs.toString()}`);
}

export interface SystemMetrics {
  cpuPct: number;
  memPct: number;
  memUsedGb: number;
  memTotalGb: number;
  dbSize: string;
  onlineUsers: number;
}

export function fetchSystemMetrics(): Promise<SystemMetrics> {
  return fetchJson('/api/system/metrics');
}

// =========================================================================
// SOAR Emergency Response API (proxied via /soar/ -> FastAPI :8000)
// =========================================================================
export interface SoarOverview {
  total_incidents: number;
  active_incidents: number;
  closed_incidents: number;
  total_assets: number;
  total_work_orders: number;
  verified_work_orders: number;
  protected_work_orders: number;
  overdue_work_orders: number;
  overall_progress: number;
  avg_mttr_hours: number;
  sla_rate: number;
}

export interface SoarIncidentSummary {
  id: string;
  tenant_id: string;
  incident_no: string;
  cve_id: string | null;
  title: string;
  summary: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  severity_label: string;
  severity_color: string;
  status: 'triage' | 'remediating' | 'verifying' | 'closed';
  status_label: string;
  commander: string;
  trigger_source: string;
  sla_deadline_at: string | null;
  closed_at: string | null;
  linked_rule_count: number;
  total_work_orders: number;
  verified_work_orders: number;
  overdue_work_orders: number;
  progress_pct: number;
  created_at: string | null;
}

export interface SoarWorkOrder {
  id: string;
  incident_id: string;
  work_order_no: string;
  asset_id: string | null;
  hostname: string;
  ip_address: string;
  business_unit: string;
  owner: string;
  component: string;
  status: 'unclaimed' | 'claimed' | 'waf_patched' | 'upgraded' | 'verified' | 'exempted';
  status_label: string;
  overdue: boolean;
  due_at: string | null;
  claimed_at: string | null;
  fixed_at: string | null;
  verified_at: string | null;
  note: string;
  external_ticket_system?: string;
  external_ticket_id?: string;
  external_ticket_url?: string;
  external_sync_status?: 'unsynced' | 'synced' | 'failed' | 'closed_remote' | string;
  external_synced_at?: string | null;
  created_at: string | null;
}

export interface SoarWorkOrderLedgerItem extends SoarWorkOrder {
  incident_no: string;
  incident_title: string;
  incident_severity: string;
  incident_severity_label: string;
  incident_severity_color: string;
  incident_status: string;
  cve_id: string | null;
}

export interface SoarWorkOrdersLedgerResponse {
  items: SoarWorkOrderLedgerItem[];
  stats: {
    total: number;
    open: number;
    verified: number;
    overdue: number;
    synced_external: number;
  };
  business_units: string[];
}

export interface SoarTicketConnector {
  id: string;
  name: string;
  platform: 'jira' | 'servicenow' | 'feishu_approval' | 'dingtalk_oa' | 'zentao' | 'custom_rest';
  base_url: string;
  auth_type: 'none' | 'bearer' | 'basic' | 'api_key';
  auth_username: string;
  has_secret: boolean;
  secret_masked: string;
  auth_header: string;
  project_key: string;
  issue_type: string;
  custom_headers_json: Record<string, string>;
  payload_template: string;
  enabled: boolean;
  is_default: boolean;
  last_test_status: string;
  last_test_message: string;
  created_at: string | null;
  updated_at: string | null;
}

export interface SoarTimelineEvent {
  id: string;
  incident_id: string;
  sequence_no: number;
  category: string;
  action_type: string;
  level: string;
  title: string;
  summary: string | null;
  actor: { type?: string; name?: string };
  occurred_at: string;
}

export interface SoarLinkedRule {
  id: string;
  cve_id: string;
  rule_type: string;
  title: string;
  content?: string;
  explanation?: string;
  mode: string;
  linked: boolean;
  created_at: string | null;
}

export interface SoarResponder {
  id: string;
  name: string;
  role: string;
  business_unit: string;
  phone: string;
  email: string;
  im_user_id: string;
  on_call: boolean;
  created_at: string | null;
}

export interface SoarPlaybookStep {
  id: string;
  name: string;
  type: 'role_assign' | 'asset_match' | 'edr_scan_fix' | 'ai_rule_bind' | 'itsm_ticket' | 'im_webhook' | 'http_callback';
  target_role?: string;
  assignees?: string[];
  enabled: boolean;
  config: Record<string, any>;
}

export interface SoarPlaybook {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  is_default: boolean;
  trigger_severities: string[];
  commander_name: string;
  sla_hours: number;
  steps_json: SoarPlaybookStep[];
  created_at: string | null;
  updated_at: string | null;
}

export interface SoarPlaybookRun {
  id: string;
  playbook_id: string | null;
  playbook_name: string;
  status: 'SUCCESS' | 'PARTIAL' | 'FAILED';
  step_results: Array<{
    id: string;
    name: string;
    type: string;
    target_role?: string;
    resolved_assignees?: string[];
    status: string;
    http_status?: number;
    duration_ms: number;
    detail: string;
  }>;
  executed_by: string;
  executed_at: string | null;
}

export interface SoarImApp {
  platform: 'feishu' | 'dingtalk' | 'wecom';
  app_id: string;
  has_secret: boolean;
  secret_masked: string;
  enabled: boolean;
}

export interface SoarChatGroup {
  id: string;
  platform: 'feishu' | 'dingtalk' | 'wecom';
  chat_id: string;
  chat_name: string;
  members: Array<{ name: string; role: string; im_user_id: string }>;
  created_by: string;
  created_at: string | null;
}

export interface SoarIncidentDetail {
  incident: SoarIncidentSummary & { linked_rule_ids: string[]; battle_report_revision: number };
  tip_cve: Record<string, any> | null;
  osv_affected: Array<{ ecosystem: string; package_name: string; affected_range: string; fixed_version: string }>;
  work_orders: SoarWorkOrder[];
  timelines: SoarTimelineEvent[];
  linked_rules: SoarLinkedRule[];
  playbook_runs?: SoarPlaybookRun[];
  chat_groups?: SoarChatGroup[];
  battle_report: Record<string, any>;
  im_cards: Record<string, { content_type: string; supports_in_place_update: boolean; payload: Record<string, any> }>;
}

export interface SoarAsset {
  id: string;
  hostname: string;
  ip_address: string;
  business_unit: string;
  owner: string;
  vendor: string;
  product: string;
  version: string;
  ecosystem: string;
  edr_status: 'online' | 'offline';
  waf_protected: boolean;
  created_at: string | null;
}

export function fetchSoarOverview(): Promise<SoarOverview> {
  return fetchJson('/soar/api/v1/overview');
}

export function fetchSoarIncidents(params?: { status?: string; cve_id?: string }): Promise<{ items: SoarIncidentSummary[] }> {
  const qs = new URLSearchParams();
  if (params?.status) qs.set('status', params.status);
  if (params?.cve_id) qs.set('cve_id', params.cve_id);
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/soar/api/v1/incidents${suffix}`);
}

export function createSoarIncident(payload: {
  cve_id?: string;
  title?: string;
  summary?: string;
  severity?: 'critical' | 'high' | 'medium' | 'low';
  commander?: string;
  trigger_source?: string;
  sla_hours?: number;
  playbook_id?: string;
}): Promise<{
  ok: boolean;
  reused: boolean;
  incident: { id: string; incident_no: string; cve_id: string | null; title: string };
  playbook_run?: SoarPlaybookRun | null;
}> {
  return fetchJson('/soar/api/v1/incidents', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchSoarIncidentDetail(incidentId: string): Promise<SoarIncidentDetail> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}`);
}

export function updateSoarIncidentStatus(
  incidentId: string,
  payload: { status: 'triage' | 'remediating' | 'verifying' | 'closed'; note?: string; actor_name?: string }
): Promise<{ ok: boolean; status: string }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/status`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function linkSoarAiRule(
  incidentId: string,
  payload: { rule_id: string; rule_title: string; rule_type: string; apply_waf_patch?: boolean; actor_name?: string }
): Promise<{ ok: boolean; patched_count: number }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/link-rule`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateSoarWorkOrder(
  workOrderId: string,
  payload: { status: SoarWorkOrder['status']; note?: string; actor_name?: string }
): Promise<{ ok: boolean; work_order: SoarWorkOrder; incident_status: string }> {
  return fetchJson(`/soar/api/v1/work-orders/${encodeURIComponent(workOrderId)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function appendSoarTimelineNote(
  incidentId: string,
  payload: { title: string; summary?: string; level?: 'info' | 'warning' | 'error' | 'critical'; actor_name?: string }
): Promise<SoarTimelineEvent> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/timeline/events`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ category: 'command', action_type: 'commander.note', ...payload }),
  });
}

export function dispatchSoarBattleReport(
  incidentId: string,
  payload: { platforms?: Array<'dingtalk' | 'feishu' | 'wecom'>; actor_name?: string }
): Promise<{ ok: boolean; revision: number; results: Array<{ platform: string; ok: boolean; message: string }> }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/battle-report/dispatch`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchSoarAssets(): Promise<{ items: SoarAsset[] }> {
  return fetchJson('/soar/api/v1/assets');
}

export function createSoarAsset(payload: Omit<SoarAsset, 'id' | 'created_at'>): Promise<{ ok: boolean; asset: SoarAsset }> {
  return fetchJson('/soar/api/v1/assets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSoarAsset(assetId: string): Promise<{ ok: boolean }> {
  return fetchJson(`/soar/api/v1/assets/${encodeURIComponent(assetId)}`, { method: 'DELETE' });
}

export function triggerSoarSlaCheck(): Promise<{ ok: boolean; overdue_work_orders: number; incidents_reminded: number }> {
  return fetchJson('/soar/api/v1/sla/check', { method: 'POST' });
}

export function fetchSoarResponders(): Promise<{ items: SoarResponder[] }> {
  return fetchJson('/soar/api/v1/responders');
}

export function createSoarResponder(payload: Omit<SoarResponder, 'id' | 'created_at'>): Promise<{ ok: boolean; responder: SoarResponder }> {
  return fetchJson('/soar/api/v1/responders', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSoarResponder(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/soar/api/v1/responders/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchSoarPlaybooks(): Promise<{ items: SoarPlaybook[] }> {
  return fetchJson('/soar/api/v1/playbooks');
}

export function createSoarPlaybook(payload: Omit<SoarPlaybook, 'id' | 'created_at' | 'updated_at'>): Promise<{ ok: boolean; playbook: SoarPlaybook }> {
  return fetchJson('/soar/api/v1/playbooks', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateSoarPlaybook(id: string, payload: Omit<SoarPlaybook, 'id' | 'created_at' | 'updated_at'>): Promise<{ ok: boolean; playbook: SoarPlaybook }> {
  return fetchJson(`/soar/api/v1/playbooks/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSoarPlaybook(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/soar/api/v1/playbooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function runIncidentPlaybook(
  incidentId: string,
  payload: { playbook_id: string; actor_name?: string }
): Promise<{ ok: boolean; run: SoarPlaybookRun }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/run-playbook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchSoarWorkOrders(params?: {
  q?: string;
  status?: string;
  overdue?: boolean;
  external_sync?: string;
  business_unit?: string;
  limit?: number;
}): Promise<SoarWorkOrdersLedgerResponse> {
  const qs = new URLSearchParams();
  if (params?.q) qs.set('q', params.q);
  if (params?.status) qs.set('status', params.status);
  if (params?.overdue) qs.set('overdue', 'true');
  if (params?.external_sync) qs.set('external_sync', params.external_sync);
  if (params?.business_unit) qs.set('business_unit', params.business_unit);
  if (params?.limit) qs.set('limit', String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/soar/api/v1/work-orders${suffix}`);
}

export function dispatchSoarWorkOrderExternal(
  workOrderId: string,
  payload: { connector_id?: string; priority_override?: string; extra_note?: string; actor_name?: string }
): Promise<{ ok: boolean; dispatch: Record<string, any>; work_order: SoarWorkOrder }> {
  return fetchJson(`/soar/api/v1/work-orders/${encodeURIComponent(workOrderId)}/dispatch-external`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchSoarTicketConnectors(): Promise<{ items: SoarTicketConnector[] }> {
  return fetchJson('/soar/api/v1/ticket-connectors');
}

export function createSoarTicketConnector(payload: {
  name: string;
  platform: SoarTicketConnector['platform'];
  base_url: string;
  auth_type: SoarTicketConnector['auth_type'];
  auth_username?: string;
  auth_secret?: string;
  auth_header?: string;
  project_key?: string;
  issue_type?: string;
  custom_headers_json?: Record<string, string>;
  payload_template?: string;
  enabled?: boolean;
  is_default?: boolean;
}): Promise<{ ok: boolean; connector: SoarTicketConnector }> {
  return fetchJson('/soar/api/v1/ticket-connectors', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateSoarTicketConnector(
  id: string,
  payload: {
    name: string;
    platform: SoarTicketConnector['platform'];
    base_url: string;
    auth_type: SoarTicketConnector['auth_type'];
    auth_username?: string;
    auth_secret?: string;
    auth_header?: string;
    project_key?: string;
    issue_type?: string;
    custom_headers_json?: Record<string, string>;
    payload_template?: string;
    enabled?: boolean;
    is_default?: boolean;
  }
): Promise<{ ok: boolean; connector: SoarTicketConnector }> {
  return fetchJson(`/soar/api/v1/ticket-connectors/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSoarTicketConnector(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/soar/api/v1/ticket-connectors/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function testSoarTicketConnector(id: string): Promise<{
  ok: boolean;
  result: { ok: boolean; http_status: number; latency_ms: number; message: string };
  connector: SoarTicketConnector;
}> {
  return fetchJson(`/soar/api/v1/ticket-connectors/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

export function fetchSoarImApps(): Promise<{ items: SoarImApp[] }> {
  return fetchJson('/soar/api/v1/im-apps');
}

export function saveSoarImApp(
  platform: 'feishu' | 'dingtalk' | 'wecom',
  payload: { app_id: string; app_secret?: string; enabled?: boolean }
): Promise<{ ok: boolean }> {
  return fetchJson(`/soar/api/v1/im-apps/${encodeURIComponent(platform)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function createIncidentChatGroup(
  incidentId: string,
  payload: { platform: 'feishu' | 'dingtalk' | 'wecom'; group_name?: string; member_names: string[]; actor_name?: string }
): Promise<{ ok: boolean; group: SoarChatGroup }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/chat-group/create`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function inviteIncidentChatGroup(
  incidentId: string,
  payload: { group_id: string; member_names: string[]; actor_name?: string }
): Promise<{ ok: boolean; members: SoarChatGroup['members'] }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/chat-group/invite`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

// =========================================================================
// EDR / CNAPP Runtime Asset Discovery & Vulnerability Governance API
// =========================================================================
export interface SoarEdrImpact {
  connected: boolean;
  error?: string;
  overview?: Record<string, any> | null;
  total_edr_hosts?: number;
  matched_vulns: Array<Record<string, any>>;
  matched_hosts: Array<{
    host_id: string;
    hit_id: string;
    rule_id: string;
    hostname: string;
    ip: string;
    os: string;
    component: string;
    version: string;
    pid: number | null;
    ports: string;
    severity: string;
    fixable: boolean;
    status: string;
    public_exposed: boolean;
  }>;
  exposures?: Array<Record<string, any>>;
  recent_jobs: Array<Record<string, any>>;
}

export function fetchIncidentEdrImpact(incidentId: string): Promise<SoarEdrImpact> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/edr-impact`);
}

export function syncIncidentEdrWorkOrders(
  incidentId: string,
  actorName?: string
): Promise<{ ok: boolean; created: number; matched_hosts: number }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/edr-sync-workorders`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ actor_name: actorName }),
  });
}

export function runIncidentEdrAction(
  incidentId: string,
  payload: { action: 'scan' | 'fix' | 'rollback'; rule_ids?: string[]; hit_ids?: string[]; job_id?: string; actor_name?: string }
): Promise<{ ok: boolean; action: string; result: any }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/edr-action`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchEdrOverview(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/overview');
}

export function fetchEdrMetrics(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/inventory/metrics');
}

export function fetchEdrHosts(q = ''): Promise<Record<string, any>> {
  const qs = q ? `?q=${encodeURIComponent(q)}` : '';
  return fetchJson(`/edr/api/hosts${qs}`);
}

export function fetchEdrHostDetail(hostId: string): Promise<Record<string, any>> {
  return fetchJson(`/edr/api/hosts/${encodeURIComponent(hostId)}`);
}

export function deleteEdrHost(hostId: string): Promise<Record<string, any>> {
  return fetchJson(`/edr/api/hosts/${encodeURIComponent(hostId)}`, { method: 'DELETE' });
}

export function fetchEdrSoftware(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/software');
}

export function fetchEdrVulns(params?: { type?: string; status?: string; asset_type?: string }): Promise<Record<string, any>> {
  const qs = new URLSearchParams();
  if (params?.type && params.type !== 'all') qs.set('type', params.type);
  if (params?.status && params.status !== 'all') qs.set('status', params.status);
  if (params?.asset_type && params.asset_type !== 'all') qs.set('asset_type', params.asset_type);
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/edr/api/vulns${s}`);
}

export function fetchEdrJobs(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/vulns/jobs');
}

export function triggerEdrVulnScan(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/vulns/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
}

export function triggerEdrVulnFix(payload: { rule_ids?: string[]; hit_ids?: string[] }): Promise<Record<string, any>> {
  return fetchJson('/edr/api/vulns/fix', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function triggerEdrVulnIgnore(payload: { rule_ids?: string[]; hit_ids?: string[] }): Promise<Record<string, any>> {
  return fetchJson('/edr/api/vulns/ignore', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function triggerEdrVulnRollback(jobId: string): Promise<Record<string, any>> {
  return fetchJson('/edr/api/vulns/rollback', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ job_id: jobId }),
  });
}

export function fetchEdrExposures(scope = ''): Promise<Record<string, any>> {
  const qs = scope ? `?scope=${encodeURIComponent(scope)}` : '';
  return fetchJson(`/edr/api/exposures${qs}`);
}

export function fetchEdrConnectors(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/connectors');
}

export function createEdrConnector(payload: Record<string, any>): Promise<Record<string, any>> {
  return fetchJson('/edr/api/connectors', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function testEdrConnector(id: string): Promise<Record<string, any>> {
  return fetchJson(`/edr/api/connectors/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

export function runEdrConnector(id: string): Promise<Record<string, any>> {
  return fetchJson(`/edr/api/connectors/${encodeURIComponent(id)}/run`, { method: 'POST' });
}

export function deleteEdrConnector(id: string): Promise<Record<string, any>> {
  return fetchJson(`/edr/api/connectors/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export async function uploadEdrSnapshot(file: File): Promise<Record<string, any>> {
  const form = new FormData();
  form.append('file', file);
  const token = getStoredToken();
  const headers: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
  const res = await fetch('/edr/api/ingest', { method: 'POST', headers, body: form });
  if (!res.ok) {
    throw new Error(`Upload failed (${res.status})`);
  }
  return res.json();
}

// =========================================================================
// Hot Threat Intelligence Radar (Media Hype + Exploit Ease + 90+ Enterprise Components)
// =========================================================================
export interface HotIntelItem {
  cve_id: string;
  avd_id: string;
  title: string;
  severity: string;
  cvss_v3_score: number | null;
  epss_score: number;
  is_kev: number;
  has_public_exploit: number;
  exploit_maturity: string;
  poc_count: number;
  github_stars: number;
  vendor: string;
  product: string;
  published_date: string;
  matched_components: string[];
  media_mentions: number;
  media_sources: string[];
  click_count: number;
  hype_score: number;
  exploit_ease_score: number;
  exploit_difficulty: { label: string; color: string };
  emergency_score: number;
  priority_tier: 'P0_IMMEDIATE' | 'P1_WATCH' | 'P2_BASELINE';
  act_today?: boolean;
  has_working_poc?: boolean;
  action_verdict?: string;
  action_reason?: string;
  dual_score?: {
    exploitability: number;
    momentum: number;
    passed_dual_gate: boolean;
  };
  related_articles?: Array<{
    title: string;
    url: string;
    source_name: string;
    published_at: string;
  }>;
  ai_verdict: string | null;
  ai_exploit_difficulty: string | null;
  ai_summary: string | null;
  ai_analyzed_at: string | null;
}

export interface IntelArticle {
  id: string;
  source_domain: string;
  source_name: string;
  title: string;
  url: string;
  summary: string;
  published_at: string;
  extracted_cves: string[];
  matched_components: string[];
  hype_keywords: string[];
  duplicate_count?: number;
  merged_sources?: string[];
}

export interface IntelEventCluster {
  cluster_id: string;
  title: string;
  primary_cve: string | null;
  cves: string[];
  components: string[];
  sources: string[];
  source_count: number;
  article_count: number;
  state: 'in_wild' | 'poc_released' | 'breaking' | 'tracking';
  act_today: boolean;
  has_working_poc: boolean;
  is_kev: boolean;
  severity: string;
  emergency_score: number;
  latest_at: string;
  articles: Array<{
    id: string;
    title: string;
    url: string;
    source_name: string;
    published_at: string;
    duplicate_count?: number;
  }>;
}

export interface DailyIntelBrief {
  date: string;
  generated_at: string;
  summary: {
    total_ranked: number;
    act_today_count: number;
    working_poc_count: number;
    cluster_count: number;
  };
  act_today_items: HotIntelItem[];
  new_poc_items: HotIntelItem[];
  top_clusters: IntelEventCluster[];
  component_breakdown: Array<{ component: string; count: number }>;
  markdown: string;
}

export interface HotIntelMediaFeed {
  id: string;
  domain: string;
  name: string;
  url: string;
  weight: number;
  enabled: boolean;
  last_synced_at?: string | null;
  last_status?: string;
  last_count?: number;
  last_error?: string;
}

export interface HotIntelBroadcastSettings {
  enabled: boolean;
  interval_minutes: number;
  include_media_in_marquee: boolean;
}

export interface PocIndexItem {
  id: number;
  cve_id: string;
  source: string;
  tier: number;
  ref_id: string | null;
  poc_title: string | null;
  url: string | null;
  stars: number;
  verified: number;
  snippet: string | null;
  created_at: string | null;
  vuln_title: string | null;
  severity: string | null;
  cvss_v3_score: number | null;
  epss_score: number | null;
  is_kev: number | null;
  vendor: string | null;
  product: string | null;
  published_date: string | null;
  matched_components: string[];
}

export interface PocIndexResponse {
  items: PocIndexItem[];
  total?: number;
  page?: number;
  pageSize?: number;
  totalPages?: number;
  stats: {
    totalPocs: number;
    verifiedCount: number;
    totalCves: number;
    topStars: number;
    sources: Array<{ source: string; count: number }>;
  };
}

export interface SrcPortalEntry {
  id: string;
  name: string;
  region: string;
  url: string;
  scope: string;
  badge: string;
}

export interface SrcChangeEvent {
  id: string | number;
  kind: 'new' | 'changed' | 'gone';
  name: string;
  source_key: string;
  source_label: string;
  url: string;
  created_at: string;
  change_summary: string;
}

export interface SrcProjectItem {
  id: string | number;
  source_key: string;
  source_label: string;
  name: string;
  url: string;
  status: string;
  reward_min: number | null;
  reward_max: number | null;
  industry: string;
  note: string;
  is_new: boolean;
  changed_at: string | null;
}

export interface SrcIntelResponse {
  source: string;
  scheduleNote: string;
  tab: 'changes' | 'butian' | 'vulbox' | 'self';
  counts: {
    changes: number;
    butian: number;
    vulbox: number;
    self: number;
  };
  events: SrcChangeEvent[];
  projects: SrcProjectItem[];
  industries: Array<{ name: string; count: number }>;
  directory?: SrcPortalEntry[];
}

export interface VulnDynamicsFeedResponse {
  items: IntelArticle[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  stats: {
    totalDeduped: number;
    dedupedSaved: number;
    cveCount: number;
  };
}

export interface HotIntelResponse {
  featured?: HotIntelItem[];
  rankings: HotIntelItem[];
  articles: IntelArticle[];
  clusters?: IntelEventCluster[];
  feeds: HotIntelMediaFeed[];
  settings?: HotIntelBroadcastSettings;
  componentGroups: Array<{ category: string; items: string[] }>;
  stats: {
    mediaSources: number;
    totalArticles: number;
    matchedHotVulns: number;
    featuredCount?: number;
    p0Immediate: number;
    actToday?: number;
    workingPoc?: number;
    clusterCount?: number;
    dedupedSaved?: number;
    totalComponents: number;
    lastRefreshedAt?: string | null;
  };
}

export interface VulnHotFeedItem {
  id: string;
  title: string;
  originalTitle?: string;
  summary: string;
  reason?: string;
  category: 'exploited' | 'poc' | 'advisory' | 'supply-chain' | 'incident' | string;
  score: number | null;
  selected: boolean;
  sourceName: string;
  url: string;
  vulnhotUrl?: string;
  publishedAt: string;
  cves: string[];
}

export interface VulnHotItemsResponse {
  source: 'vulnhot_live' | 'local_fallback';
  mode: 'selected' | 'all';
  window: '24h' | '7d';
  generatedAt: string;
  total: number;
  items: VulnHotFeedItem[];
}

export interface VulnHotTopicItem {
  rank: number;
  id: string;
  title: string;
  summary?: string;
  reason?: string;
  category?: string;
  score?: number | null;
  sourceName: string;
  sourceCount: number;
  sourceNames: string[];
  latestAt: string;
  url: string;
  storyUrl?: string;
  cves: string[];
  isEventHot?: boolean;
}

export interface VulnHotTopicsResponse {
  source: 'vulnhot_live' | 'local_fallback';
  generatedAt: string;
  count: number;
  items: VulnHotTopicItem[];
}

export interface VulnHotBriefResponse {
  source: 'vulnhot_live' | 'local_fallback';
  period: 'daily' | 'weekly' | 'monthly';
  date: string;
  generatedAt: string;
  lead: { title: string; leadParagraph?: string; summary?: string } | null;
  overview: string;
  sections: Array<{
    label: string;
    items: Array<{
      title: string;
      summary: string;
      sourceName: string;
      url: string;
      cves: string[];
    }>;
  }>;
  markdown: string;
}

export function fetchVulnHotItems(params?: {
  mode?: 'selected' | 'all';
  window?: '24h' | '7d';
  category?: string;
  q?: string;
  limit?: number;
}): Promise<VulnHotItemsResponse> {
  const qs = new URLSearchParams();
  if (params?.mode) qs.set('mode', params.mode);
  if (params?.window) qs.set('window', params.window);
  if (params?.category) qs.set('category', params.category);
  if (params?.q) qs.set('q', params.q);
  if (params?.limit) qs.set('limit', String(params.limit));
  return fetchJson(`/api/hot-intel/vulnhot/items?${qs.toString()}`);
}

export function fetchVulnHotTopics(): Promise<VulnHotTopicsResponse> {
  return fetchJson('/api/hot-intel/vulnhot/hot-topics');
}

export interface VulnHotArchiveItem {
  key: string;
  label: string;
  periodStart: string;
  periodEnd: string;
  headline: string;
  generatedAt: string;
}

export interface VulnHotArchiveResponse {
  source: 'vulnhot_live' | 'local_fallback';
  period: 'daily' | 'weekly' | 'monthly';
  count: number;
  items: VulnHotArchiveItem[];
}

export function fetchVulnHotBrief(
  period: 'daily' | 'weekly' | 'monthly' = 'daily',
  key?: string
): Promise<VulnHotBriefResponse> {
  const qs = new URLSearchParams({ period });
  if (key) qs.set('key', key);
  return fetchJson(`/api/hot-intel/vulnhot/brief?${qs.toString()}`);
}

export function fetchVulnHotBriefArchive(
  period: 'daily' | 'weekly' | 'monthly' = 'daily'
): Promise<VulnHotArchiveResponse> {
  return fetchJson(`/api/hot-intel/vulnhot/brief-archive?period=${period}`);
}

export function fetchDailyIntelBrief(days = 30): Promise<DailyIntelBrief> {
  return fetchJson(`/api/hot-intel/daily-brief?days=${days}`);
}

export function fetchVulnDynamicsFeed(params?: {
  source?: string;
  q?: string;
  has_cve?: boolean;
  page?: number;
  pageSize?: number;
}): Promise<VulnDynamicsFeedResponse> {
  const qs = new URLSearchParams();
  if (params?.source) qs.set('source', params.source);
  if (params?.q) qs.set('q', params.q);
  if (params?.has_cve) qs.set('has_cve', 'true');
  if (params?.page) qs.set('page', String(params.page));
  if (params?.pageSize) qs.set('pageSize', String(params.pageSize));
  return fetchJson(`/api/hot-intel/feed?${qs.toString()}`);
}

export function fetchPocIndex(params?: {
  q?: string;
  source?: string;
  verified?: boolean;
  sort?: 'recommended' | 'stars' | 'latest' | 'cvss';
  page?: number;
  pageSize?: number;
  limit?: number;
}): Promise<PocIndexResponse> {
  const qs = new URLSearchParams();
  if (params?.q) qs.set('q', params.q);
  if (params?.source) qs.set('source', params.source);
  if (params?.verified) qs.set('verified', 'true');
  if (params?.sort) qs.set('sort', params.sort);
  if (params?.page) qs.set('page', String(params.page));
  if (params?.pageSize) qs.set('pageSize', String(params.pageSize));
  if (params?.limit) qs.set('limit', String(params.limit));
  return fetchJson(`/api/hot-intel/poc-index?${qs.toString()}`);
}

export function fetchSrcIntelFeed(params?: {
  tab?: 'changes' | 'butian' | 'vulbox' | 'self';
  q?: string;
  industry?: string;
  limit?: number;
}): Promise<SrcIntelResponse> {
  const qs = new URLSearchParams();
  if (params?.tab) qs.set('tab', params.tab);
  if (params?.q) qs.set('q', params.q);
  if (params?.industry) qs.set('industry', params.industry);
  if (params?.limit) qs.set('limit', String(params.limit));
  return fetchJson(`/api/hot-intel/src-intel?${qs.toString()}`);
}

export function fetchHotIntelRankings(params?: {
  category?: string;
  component?: string;
  days?: number;
  source?: string;
}): Promise<HotIntelResponse> {
  const qs = new URLSearchParams();
  if (params?.category) qs.set('category', params.category);
  if (params?.component) qs.set('component', params.component);
  if (params?.days) qs.set('days', String(params.days));
  if (params?.source) qs.set('source', params.source);
  return fetchJson(`/api/hot-intel/rankings?${qs.toString()}`);
}

export function fetchHotIntelConfig(): Promise<{
  feeds: HotIntelMediaFeed[];
  settings: HotIntelBroadcastSettings;
  lastRefreshedAt: string | null;
}> {
  return fetchJson('/api/hot-intel/config');
}

export function saveHotIntelBroadcastSettings(
  patch: Partial<HotIntelBroadcastSettings>
): Promise<{ ok: boolean; settings: HotIntelBroadcastSettings }> {
  return fetchJson('/api/hot-intel/settings', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(patch),
  });
}

export function createHotIntelFeed(payload: {
  name: string;
  domain?: string;
  url: string;
  weight?: number;
  enabled?: boolean;
}): Promise<{ ok: boolean; feed: HotIntelMediaFeed }> {
  return fetchJson('/api/hot-intel/feeds', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateHotIntelFeed(
  id: string,
  payload: Partial<HotIntelMediaFeed>
): Promise<{ ok: boolean; feed: HotIntelMediaFeed }> {
  return fetchJson(`/api/hot-intel/feeds/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteHotIntelFeed(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/hot-intel/feeds/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function refreshHotIntelMedia(): Promise<{
  ok: boolean;
  totalInserted: number;
  lastRefreshedAt?: string | null;
  sources: Array<{ id: string; name: string; ok: boolean; count: number; error?: string; ms: number }>;
}> {
  return fetchJson('/api/hot-intel/refresh', { method: 'POST' });
}

export function trackHotIntelClick(cveId: string): Promise<{ ok: boolean; click_count: number }> {
  return fetchJson(`/api/hot-intel/${encodeURIComponent(cveId)}/click`, { method: 'POST' });
}

export function analyzeHotIntelWithAi(cveId: string): Promise<{
  ok: boolean;
  cve_id: string;
  mode: string;
  ai_verdict: string;
  ai_exploit_difficulty: string;
  ai_summary: string;
}> {
  return fetchJson(`/api/hot-intel/${encodeURIComponent(cveId)}/ai-analyze`, { method: 'POST' });
}

// =========================================================================
// AgenticSOC (Native Unified API Client under /agentic-soc/api/*)
// =========================================================================
export interface AgenticSocTicketSummary {
  id: string;
  title: string;
  severity: string;
  status?: string;
  assignee: string | null;
  first_seen_at: string;
  created_at?: string;
  acknowledged_at?: string | null;
  resolved_at: string | null;
}

export interface AgenticSocTicketsResponse {
  total: number;
  resolved: number;
  acknowledged: number;
  mttd: number | null;
  mtta: number | null;
  mttr: number | null;
  p90: number | null;
  tickets: AgenticSocTicketSummary[];
}

export interface AgenticSocEvidence {
  event_id: string;
  event_time: string;
  source_id: string;
  payload: Record<string, any>;
}

export interface AgenticSocTicketDetail extends AgenticSocTicketSummary {
  status: string;
  group_key: string;
  last_seen_at: string;
  created_at: string;
  acknowledged_at: string | null;
  resolution: string | null;
  judgment: string | null;
  response_action: string | null;
  evidence: AgenticSocEvidence[];
  missingEvidenceCount: number;
  history: Array<{
    actor: string;
    action: string;
    created_at: string;
    details: { judgment?: string; responseAction?: string; resolution?: string };
  }>;
  alerts: Array<{
    id: string;
    title: string;
    severity: string;
    hit_count: number;
    evidence_refs: string[];
  }>;
}

export interface AgenticSocNoiseRun {
  day: string;
  seed: number;
  semanticAdapter: string;
  semanticNote: string;
  logs: number;
  benignSkipped: number;
  staticAlerts: number;
  suppressed: number;
  funnel: Array<{ id: string; name: string; input: number; output: number; detail: string }>;
  ruleDrops: Array<{ reason: string; count: number }>;
  routes: Array<{ channel: string; count: number }>;
  logsDetail: Array<{
    id: string;
    at: string;
    family: string;
    line: string;
    src: string;
    asset: string;
    account: string;
    alertId: string | null;
    ruleId: string | null;
    verdict: string;
  }>;
  alertsDetail: Array<{
    id: string;
    at: string;
    logId: string;
    line: string;
    family: string;
    ruleId: string;
    src: string;
    asset: string;
    account: string;
    outcome: string;
    layer1: string;
    intentId: string | null;
    intentTitle: string | null;
    semantic: string;
    note: string;
  }>;
  events: Array<{
    id: string;
    title: string;
    family: string;
    src: string;
    asset: string;
    account: string;
    alerts: number;
    first: string;
    last: string;
    priority: string;
    keep: boolean;
    why: string;
    suggestion: string;
    route: string;
    hits: number;
    groupKey: string;
    groupBy: string;
    windowSec: number;
    spanSec: number;
    ruleId: string;
  }>;
}

export interface AgenticSocSshReplayResult {
  runId: string;
  ruleId: string;
  sourceId: string;
  executor: string;
  executedAt: string;
  from: string;
  to: string;
  query: string;
  scanned: number;
  elapsedMs: number;
  findings: Array<{
    src_ip: string;
    account: string;
    host: string;
    first_seen: string;
    last_seen: string;
    failures_15m: number;
    attempts_1m: number;
    distinct_accounts: number;
    accounts: string[];
    success_after: boolean;
    severity: 'critical' | 'high' | 'medium' | 'low';
    reason: string;
  }>;
}

export interface AgenticSocModelConnection {
  id: string;
  endpoint: string;
  model: string;
  checked_at: string | null;
  ok: boolean | null;
  has_key: boolean;
}

export function fetchAgenticSocHealth(): Promise<{
  service: string;
  ok: boolean;
  latencyMs?: number;
  serverTime?: string;
  schemaVersion?: number;
  error?: string;
}> {
  return fetchJson('/agentic-soc/api/health');
}

export function fetchAgenticSocTicketsSummary(): Promise<{
  total: number;
  resolved: number;
  tickets?: Array<Record<string, any>>;
}> {
  return fetchJson('/agentic-soc/api/v1/incident-tickets?days=366');
}

export function fetchAgenticSocTickets(days = 366): Promise<AgenticSocTicketsResponse> {
  return fetchJson(`/agentic-soc/api/v1/incident-tickets?days=${days}`);
}

export function fetchAgenticSocTicketDetail(id: string): Promise<AgenticSocTicketDetail> {
  return fetchJson(`/agentic-soc/api/v1/incident-tickets/${encodeURIComponent(id)}`);
}

export function patchAgenticSocTicket(
  id: string,
  body: { action: 'claim' | 'update' | 'resolve'; judgment?: string; responseAction?: string; resolution?: string }
): Promise<{ ok?: boolean }> {
  return fetchJson(`/agentic-soc/api/v1/incident-tickets/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

export function fetchAgenticSocNoiseSim(seed = 1, refresh = false): Promise<AgenticSocNoiseRun> {
  if (refresh) {
    return fetchJson('/agentic-soc/api/private-cloud/noise-sim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ seed }),
    });
  }
  return fetchJson(`/agentic-soc/api/private-cloud/noise-sim?seed=${seed}`);
}

export function triggerAgenticSocSshReplay(): Promise<AgenticSocSshReplayResult> {
  return fetchJson('/agentic-soc/api/private-cloud/ssh-replay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ruleId: 'DET-SSH-BRUTE-001',
      sourceId: 'linux-audit',
      from: '2026-09-20T06:00:00+08:00',
      to: '2026-09-20T06:30:00+08:00',
      maxRows: 500,
    }),
  });
}

export function fetchAgenticSocModels(): Promise<AgenticSocModelConnection[]> {
  return fetchJson('/agentic-soc/api/v1/models');
}

export function saveAgenticSocModel(
  id: string,
  endpoint: string,
  model: string,
  apiKey?: string
): Promise<{ ok: boolean }> {
  return fetchJson(`/agentic-soc/api/v1/models/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ endpoint, model, ...(apiKey ? { apiKey } : {}) }),
  });
}

export function testAgenticSocModel(id: string): Promise<{ ok: boolean; error?: string }> {
  return fetchJson(`/agentic-soc/api/v1/models/${encodeURIComponent(id)}/test`, {
    method: 'POST',
  });
}

export function fetchAgenticSocIngestionHealth(): Promise<{
  checkpoints: Array<{ source_id?: string; last_event_time?: string; updated_at?: string; lag_seconds?: number }>;
}> {
  return fetchJson('/agentic-soc/api/v1/ingestion/health');
}

export function fetchAgenticSocBackendState(): Promise<{
  revision: number;
  initialized: boolean;
  state: Record<string, any> | null;
}> {
  return fetchJson('/agentic-soc/api/backend/state');
}

// =========================================================================
// Data Security Center (DSC)
// =========================================================================
export interface DataSecurityOverview {
  totalAssets: number;
  byType: { db_table: number; api_endpoint: number; account_data: number };
  byLevel: { L1: number; L2: number; L3: number; L4: number };
  protectedAssets: number;
  lineageEdges: number;
  rulesTotal: number;
  rulesActive: number;
  maskingTotal: number;
  maskingActive: number;
  baselineScore: number;
  baselinePass: number;
  baselineTotal: number;
  openRiskEvents: number;
  totalRiskEvents: number;
}

export interface DataSecurityAsset {
  id: string;
  asset_type: 'db_table' | 'api_endpoint' | 'account_data';
  name: string;
  source_system: string;
  schema_name: string;
  record_count: number;
  sensitivity_level: 'L1' | 'L2' | 'L3' | 'L4';
  category: string;
  owner: string;
  encryption_status: string;
  masking_policy: string;
  engine?: string;
  node_role?: 'physical_table' | 'dim_table' | 'source_table' | 'relational_table' | 'app_service' | string;
  env?: string;
  columns_json: Array<{ name: string; type: string }>;
  last_scanned_at: string;
}

export interface DataColumnLineageItem {
  source_col: string;
  target_col: string;
  transform: string;
  level?: string;
}

export interface DataLineageEdge {
  id: string;
  source_asset_id: string;
  target_asset_id: string;
  transform_type: string;
  pipeline_name: string;
  sensitivity_propagated: string;
  lineage_kind?: 'hive_etl' | 'app_call' | string;
  column_lineage_json?: DataColumnLineageItem[];
  source: Partial<DataSecurityAsset> & { id: string; name: string; asset_type: string; sensitivity_level: string };
  target: Partial<DataSecurityAsset> & { id: string; name: string; asset_type: string; sensitivity_level: string };
}

export interface DataClassificationRule {
  id: string;
  name: string;
  pattern: string;
  content_pattern?: string;
  comment_pattern?: string;
  combine_logic?: 'AND' | 'OR';
  category_path?: string;
  ai_prompt?: string;
  ai_channel_id?: string;
  recognition_mode?: 'regex' | 'llm' | 'hybrid';
  match_scope?: 'column_name' | 'content' | 'column_and_content';
  confidence_threshold?: number;
  compliance_framework?: string;
  sample_values?: string;
  target_category: string;
  sensitivity_level: 'L1' | 'L2' | 'L3' | 'L4';
  enabled: boolean;
  hit_count: number;
}

export interface DataClassificationCategory {
  id: string;
  parent_id: string;
  name: string;
  level: number;
  default_sensitivity: 'L1' | 'L2' | 'L3' | 'L4';
  description: string;
}

export interface DataClassificationTask {
  id: string;
  name: string;
  target_engine: string;
  schedule_type: 'once' | 'daily' | 'weekly' | 'monthly';
  recognition_mode: 'regex' | 'llm' | 'hybrid';
  compliance_framework: string;
  template_id?: string;
  data_objects?: string[];
  target_scope?: string;
  scan_mode?: 'incremental' | 'full';
  schedule_time?: string;
  schedule_cron?: string;
  status: string;
  scanned_assets: number;
  hit_fields: number;
  last_run_at?: string | null;
}

export interface DataClassificationTemplate {
  id: string;
  name: string;
  description: string;
  rules: Array<{
    id: string;
    name: string;
    recognition_mode?: 'regex' | 'llm' | 'hybrid';
    match_scope?: 'column_name' | 'content' | 'column_and_content';
    pattern?: string;
    content_pattern?: string;
    ai_prompt?: string;
    target_category: string;
    sensitivity_level: 'L1' | 'L2' | 'L3' | 'L4';
    compliance_framework?: string;
    confidence_threshold?: number;
  }>;
}

export interface RuleTestResult {
  ok: boolean;
  mode: 'regex' | 'llm' | 'hybrid';
  engine: string;
  matched: boolean;
  confidence: number;
  recommended_level: 'L1' | 'L2' | 'L3' | 'L4';
  recommended_category: string;
  matched_by: string[];
  rationale: string;
}

export interface AiClassificationSuggestion {
  asset_id: string;
  asset_name: string;
  current_level: 'L1' | 'L2' | 'L3' | 'L4';
  current_category: string;
  recommended_level: 'L1' | 'L2' | 'L3' | 'L4';
  recommended_category: string;
  confidence: number;
  sensitive_columns: string[];
  rationale: string;
  changed: boolean;
}

export interface AiClassificationScanResult {
  ok: boolean;
  mode: string;
  model_name: string;
  compliance_framework: string;
  scanned_count: number;
  suggestions: AiClassificationSuggestion[];
}

export interface DataMaskingPolicy {
  id: string;
  policy_mode: 'column_encryption' | 'data_encryption' | 'api_dynamic';
  name: string;
  algorithm: string;
  algo_type?: string;
  algo_params_json?: Record<string, any>;
  scope: string;
  target_table: string;
  target_column: string;
  kms_key_alias: string;
  kms_provider_id?: string;
  kms_key_id?: string;
  api_endpoint: string;
  whitelist_roles?: string;
  apply_scene?: string;
  key_rotation_days?: number;
  sample_before: string;
  sample_after: string;
  enabled: boolean;
}

export interface StaticMaskingJobRule {
  column: string;
  algo: 'mask' | 'encrypt' | 'hash' | 'replace' | 'truncate' | 'shuffle';
  params?: Record<string, any>;
}

export interface StaticMaskingJob {
  id: string;
  name: string;
  source_asset: string;
  target_destination: string;
  rules_json: StaticMaskingJobRule[];
  status: 'ready' | 'running' | 'completed' | 'failed';
  masked_rows: number;
  preview_json: Array<{ row: number; before: Record<string, string>; after: Record<string, string> }>;
  last_run_at?: string | null;
  created_at?: string;
}

export interface DataBaselineCheck {
  id: string;
  category: string;
  check_domain: string;
  risk_level: 'high' | 'medium' | 'low';
  affected_asset: string;
  title: string;
  standard: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
  remediation: string;
  checked_at: string;
}

export interface DataRiskEvent {
  id: string;
  event_type: string;
  scenario: 'data_exfiltration' | 'privilege_abuse' | 'db_risk_op' | 'api_security' | 'host_intrusion';
  rule_id?: string;
  log_source: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  asset_name: string;
  actor: string;
  source_ip: string;
  detail: string;
  raw_log?: string;
  status: 'open' | 'investigating' | 'resolved';
  occurred_at: string;
  readonly?: boolean;
}

export interface DataAuditRule {
  id: string;
  name: string;
  scenario: 'data_exfiltration' | 'privilege_abuse' | 'db_risk_op' | 'api_security' | 'host_intrusion';
  severity: 'critical' | 'high' | 'medium' | 'low';
  log_source: string;
  match_pattern: string;
  threshold_count: number;
  action: 'alert' | 'block' | 'soar';
  description: string;
  enabled: boolean;
  hit_count: number;
}

export interface UnifiedAuditResponse {
  items: DataRiskEvent[];
  scenarioCounts: {
    all: number;
    data_exfiltration: number;
    privilege_abuse: number;
    db_risk_op: number;
    api_security: number;
    host_intrusion: number;
  };
  stats: {
    total: number;
    open: number;
    criticalOrHigh: number;
  };
}

export interface ApiMaskTransformResult {
  ok: boolean;
  mode: string;
  algorithm: string;
  bypassedByWhitelist?: boolean;
  role?: string;
  hitCount: number;
  matchedFields: string[];
  elapsedMs: number;
  transformed: any;
}

export function fetchDataSecurityOverview(): Promise<DataSecurityOverview> {
  return fetchJson('/api/data-security/overview');
}

export function triggerDataSecurityDiscover(): Promise<{ ok: boolean; overview: DataSecurityOverview }> {
  return fetchJson('/api/data-security/discover', { method: 'POST' });
}

export function fetchDataAssets(params?: { asset_type?: string; sensitivity?: string; q?: string }): Promise<{ items: DataSecurityAsset[] }> {
  const qs = new URLSearchParams();
  if (params?.asset_type) qs.set('asset_type', params.asset_type);
  if (params?.sensitivity) qs.set('sensitivity', params.sensitivity);
  if (params?.q) qs.set('q', params.q);
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/data-security/assets${s}`);
}

export function fetchDataLineage(): Promise<{ nodes: DataSecurityAsset[]; edges: DataLineageEdge[] }> {
  return fetchJson('/api/data-security/lineage');
}

export function fetchDataCatalog(q = ''): Promise<{
  groups: Array<{ category: string; count: number; maxSensitivity: string; items: DataSecurityAsset[] }>;
}> {
  const qs = q ? `?q=${encodeURIComponent(q)}` : '';
  return fetchJson(`/api/data-security/catalog${qs}`);
}

export function fetchClassificationRules(): Promise<{ items: DataClassificationRule[]; templates?: DataClassificationTemplate[] }> {
  return fetchJson('/api/data-security/rules');
}

export function createClassificationRule(payload: {
  name: string;
  pattern?: string;
  content_pattern?: string;
  comment_pattern?: string;
  combine_logic?: 'AND' | 'OR';
  category_path?: string;
  ai_prompt?: string;
  ai_channel_id?: string;
  recognition_mode?: 'regex' | 'llm' | 'hybrid';
  match_scope?: 'column_name' | 'content' | 'column_and_content';
  confidence_threshold?: number;
  compliance_framework?: string;
  sample_values?: string;
  target_category: string;
  sensitivity_level: 'L1' | 'L2' | 'L3' | 'L4';
}): Promise<{ ok: boolean; rule: DataClassificationRule }> {
  return fetchJson('/api/data-security/rules', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateClassificationRule(
  id: string,
  payload: Partial<DataClassificationRule>
): Promise<{ ok: boolean; rule: DataClassificationRule }> {
  return fetchJson(`/api/data-security/rules/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteClassificationRule(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/data-security/rules/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function testClassificationRule(payload: {
  recognition_mode: 'regex' | 'llm' | 'hybrid';
  pattern?: string;
  content_pattern?: string;
  comment_pattern?: string;
  combine_logic?: 'AND' | 'OR';
  ai_prompt?: string;
  ai_channel_id?: string;
  column_name?: string;
  column_comment?: string;
  sample_text?: string;
  target_category?: string;
  sensitivity_level?: 'L1' | 'L2' | 'L3' | 'L4';
}): Promise<RuleTestResult> {
  return fetchJson('/api/data-security/rules/test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchClassificationCategories(): Promise<{ items: DataClassificationCategory[] }> {
  return fetchJson('/api/data-security/categories');
}

export function createClassificationCategoryApi(payload: {
  parent_id?: string;
  name: string;
  default_sensitivity: 'L1' | 'L2' | 'L3' | 'L4';
  description?: string;
}): Promise<{ ok: boolean; category: DataClassificationCategory }> {
  return fetchJson('/api/data-security/categories', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteClassificationCategoryApi(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/data-security/categories/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchClassificationTasks(): Promise<{ items: DataClassificationTask[] }> {
  return fetchJson('/api/data-security/classification-tasks');
}

export function createClassificationTaskApi(payload: {
  name: string;
  target_engine: string;
  schedule_type: 'once' | 'daily' | 'weekly' | 'monthly';
  recognition_mode: 'regex' | 'llm' | 'hybrid';
  compliance_framework: string;
  template_id?: string;
  data_objects?: string[];
  target_scope?: string;
  scan_mode?: 'incremental' | 'full';
  schedule_time?: string;
  schedule_cron?: string;
}): Promise<{ ok: boolean; task: DataClassificationTask }> {
  return fetchJson('/api/data-security/classification-tasks', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateClassificationTaskApi(
  id: string,
  payload: Partial<{
    name: string;
    target_engine: string;
    schedule_type: 'once' | 'daily' | 'weekly' | 'monthly';
    recognition_mode: 'regex' | 'llm' | 'hybrid';
    compliance_framework: string;
    template_id: string;
    data_objects: string[];
    target_scope: string;
    scan_mode: 'incremental' | 'full';
    schedule_time: string;
    schedule_cron: string;
  }>
): Promise<{ ok: boolean; task: DataClassificationTask }> {
  return fetchJson(`/api/data-security/classification-tasks/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function pauseClassificationTaskApi(id: string): Promise<{ ok: boolean; task: DataClassificationTask }> {
  return fetchJson(`/api/data-security/classification-tasks/${encodeURIComponent(id)}/pause`, { method: 'POST' });
}

export function cloneClassificationTaskApi(id: string): Promise<{ ok: boolean; task: DataClassificationTask }> {
  return fetchJson(`/api/data-security/classification-tasks/${encodeURIComponent(id)}/clone`, { method: 'POST' });
}

export function runClassificationTaskApi(id: string): Promise<{ ok: boolean; task: DataClassificationTask }> {
  return fetchJson(`/api/data-security/classification-tasks/${encodeURIComponent(id)}/run`, { method: 'POST' });
}

export function deleteClassificationTaskApi(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/data-security/classification-tasks/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function reviseAssetClassificationApi(
  assetId: string,
  payload: { sensitivity_level: 'L1' | 'L2' | 'L3' | 'L4'; category?: string }
): Promise<{ ok: boolean; asset: DataSecurityAsset }> {
  return fetchJson(`/api/data-security/assets/${encodeURIComponent(assetId)}/classification`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function applyClassificationTemplate(templateId: string): Promise<{ ok: boolean; template: string; installed: number }> {
  return fetchJson(`/api/data-security/rules/templates/${encodeURIComponent(templateId)}`, {
    method: 'POST',
  });
}

export function runAiClassificationScan(payload: {
  ai_channel_id?: string;
  compliance_framework?: string;
  confidence_threshold?: number;
}): Promise<AiClassificationScanResult> {
  return fetchJson('/api/data-security/classification/ai-scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function applyAiClassificationSuggestions(
  suggestions: AiClassificationSuggestion[]
): Promise<{ ok: boolean; updated: number }> {
  return fetchJson('/api/data-security/classification/apply', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ suggestions }),
  });
}

export function toggleClassificationRule(id: string, enabled: boolean): Promise<{ ok: boolean; rule: DataClassificationRule }> {
  return fetchJson(`/api/data-security/rules/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
}

export function fetchMaskingPolicies(): Promise<{ items: DataMaskingPolicy[] }> {
  return fetchJson('/api/data-security/masking');
}

export function createMaskingPolicy(payload: {
  policy_mode: 'column_encryption' | 'data_encryption' | 'api_dynamic';
  name: string;
  algorithm: string;
  algo_type?: string;
  algo_params_json?: Record<string, any>;
  scope?: string;
  target_table?: string;
  target_column?: string;
  kms_key_alias?: string;
  api_endpoint?: string;
  whitelist_roles?: string;
  apply_scene?: string;
  key_rotation_days?: number;
}): Promise<{ ok: boolean; policy: DataMaskingPolicy }> {
  return fetchJson('/api/data-security/masking', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateMaskingPolicy(
  id: string,
  payload: Partial<DataMaskingPolicy>
): Promise<{ ok: boolean; policy: DataMaskingPolicy }> {
  return fetchJson(`/api/data-security/masking/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteMaskingPolicy(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/data-security/masking/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function transformApiMasking(payload: {
  mode: 'auto_mask' | 'field_encrypt' | 'field_decrypt' | 'field_hash' | 'replace' | 'truncate' | 'shuffle';
  fields?: string[];
  payload: any;
  algo_params?: Record<string, any>;
  role?: string;
  whitelist_roles?: string;
}): Promise<ApiMaskTransformResult> {
  return fetchJson('/api/data-security/api-masking/transform', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function toggleMaskingPolicy(id: string, enabled: boolean): Promise<{ ok: boolean; policy: DataMaskingPolicy }> {
  return fetchJson(`/api/data-security/masking/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
}

export function fetchStaticMaskingJobs(): Promise<{ items: StaticMaskingJob[] }> {
  return fetchJson('/api/data-security/static-masking-jobs');
}

export function createStaticMaskingJob(payload: {
  name: string;
  source_asset: string;
  target_destination: string;
  rules: StaticMaskingJobRule[];
}): Promise<{ ok: boolean; job: StaticMaskingJob }> {
  return fetchJson('/api/data-security/static-masking-jobs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function runStaticMaskingJob(id: string): Promise<{ ok: boolean; job: StaticMaskingJob }> {
  return fetchJson(`/api/data-security/static-masking-jobs/${encodeURIComponent(id)}/run`, {
    method: 'POST',
  });
}

export function deleteStaticMaskingJob(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/data-security/static-masking-jobs/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function fetchDataBaselines(): Promise<{ items: DataBaselineCheck[] }> {
  return fetchJson('/api/data-security/baselines');
}

export function triggerBaselineScan(): Promise<{ ok: boolean; items: DataBaselineCheck[]; overview: DataSecurityOverview }> {
  return fetchJson('/api/data-security/baselines/scan', { method: 'POST' });
}

export function fetchAuditRules(scenario = 'all'): Promise<{ items: DataAuditRule[] }> {
  const qs = scenario && scenario !== 'all' ? `?scenario=${encodeURIComponent(scenario)}` : '';
  return fetchJson(`/api/data-security/audit-rules${qs}`);
}

export function createAuditRule(payload: {
  name: string;
  scenario: DataAuditRule['scenario'];
  severity: DataAuditRule['severity'];
  log_source: string;
  match_pattern: string;
  action: DataAuditRule['action'];
  description?: string;
}): Promise<{ ok: boolean; rule: DataAuditRule }> {
  return fetchJson('/api/data-security/audit-rules', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function toggleAuditRule(id: string, enabled: boolean): Promise<{ ok: boolean; rule: DataAuditRule }> {
  return fetchJson(`/api/data-security/audit-rules/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
}

export function fetchUnifiedAuditEvents(params?: {
  scenario?: string;
  status?: string;
  severity?: string;
  q?: string;
}): Promise<UnifiedAuditResponse> {
  const qs = new URLSearchParams();
  if (params?.scenario) qs.set('scenario', params.scenario);
  if (params?.status) qs.set('status', params.status);
  if (params?.severity) qs.set('severity', params.severity);
  if (params?.q) qs.set('q', params.q);
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/data-security/unified-audit${s}`);
}

export function ingestAuditLog(payload: {
  log_source: string;
  actor: string;
  source_ip: string;
  asset_name: string;
  message: string;
  scenario?: string;
}): Promise<{ ok: boolean; matchedRules: DataAuditRule[]; event: DataRiskEvent }> {
  return fetchJson('/api/data-security/audit/ingest', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchDataRiskEvents(params?: { status?: string; severity?: string }): Promise<{ items: DataRiskEvent[] }> {
  const qs = new URLSearchParams();
  if (params?.status) qs.set('status', params.status);
  if (params?.severity) qs.set('severity', params.severity);
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/data-security/risk-events${s}`);
}

export function updateDataRiskEventStatus(id: string, status: 'open' | 'investigating' | 'resolved'): Promise<{ ok: boolean; event: DataRiskEvent }> {
  return fetchJson(`/api/data-security/risk-events/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status }),
  });
}

// =========================================================================
// Asset Governance Platform (Cloud API / PAM / Manual Hosts, DB, Web, Open Agents)
// =========================================================================
export type AssetCriticality = 'core' | 'important' | 'normal' | 'edge';
export type AssetEnvironment = 'prod' | 'staging' | 'test' | 'dev';
export type AssetSensitivity = 'L1' | 'L2' | 'L3' | 'L4';

export interface AssetBusinessProfile {
  asset_key: string;
  hostname: string;
  ip_address: string;
  business_unit: string;
  business_system: string;
  criticality: AssetCriticality;
  environment: AssetEnvironment;
  data_sensitivity: AssetSensitivity;
  owner: string;
  business_owner?: string;
  tags_json?: string[];
  updated_at?: string;
}

export interface PlatformHost {
  id: string;
  hostname: string;
  ip_address: string;
  public_ip: string;
  os_name: string;
  vendor: string;
  region: string;
  business_unit: string;
  business_system?: string;
  criticality?: AssetCriticality;
  environment?: AssetEnvironment;
  data_sensitivity?: AssetSensitivity;
  owner: string;
  business_owner?: string;
  tags_json?: string[];
  source_type: string;
  source_id: string;
  ports: string;
  components_json: Array<Record<string, any>>;
  status: string;
  last_synced_at: string;
}

export interface PlatformDatabase {
  id: string;
  name: string;
  engine: string;
  version: string;
  host: string;
  port: number | null;
  business_unit: string;
  business_system?: string;
  criticality?: AssetCriticality;
  environment?: AssetEnvironment;
  data_sensitivity?: AssetSensitivity;
  owner: string;
  business_owner?: string;
  tags_json?: string[];
  source_type: string;
  status: string;
  latency_ms: number | null;
  detected_banner: string;
  tls_enabled: boolean;
  last_scanned_at: string | null;
}

export interface PlatformWebsite {
  id: string;
  target: string;
  target_type: 'domain' | 'ip';
  root_domain: string;
  protocol: string;
  port: number | null;
  resolved_ip: string;
  http_status: number | null;
  title: string;
  server_header: string;
  tech_stack: string;
  tls_issuer: string;
  business_unit: string;
  business_system?: string;
  criticality?: AssetCriticality;
  environment?: AssetEnvironment;
  data_sensitivity?: AssetSensitivity;
  owner: string;
  business_owner?: string;
  tags_json?: string[];
  source_type: string;
  status: string;
  last_scanned_at: string | null;
}

export function batchTagPlatformAssets(payload: {
  targets: Array<{
    kind: 'host' | 'database' | 'website';
    id?: string;
    asset_key: string;
    hostname: string;
    ip_address?: string;
    business_unit?: string;
    business_system?: string;
    criticality?: AssetCriticality;
    environment?: AssetEnvironment;
    data_sensitivity?: AssetSensitivity;
    owner?: string;
    existing_tags?: string[];
  }>;
  tags: string[];
  mode: 'append' | 'replace';
  criticality?: AssetCriticality;
  environment?: AssetEnvironment;
  data_sensitivity?: AssetSensitivity;
  business_unit?: string;
  business_system?: string;
  owner?: string;
}): Promise<{ ok: boolean; updated: number; mode: string; tags: string[] }> {
  return fetchJson('/api/asset-platform/batch-tag', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export interface AssetIntegration {
  id: string;
  name: string;
  category: 'cloud_api' | 'pam_bastion' | 'db_api' | 'vuln_scanner';
  provider: string;
  endpoint: string;
  region: string;
  auth_key: string;
  has_secret: boolean;
  secret_masked: string;
  enabled: boolean;
  last_status: string;
  last_message: string;
  synced_count: number;
  last_synced_at: string | null;
}

export function fetchPlatformHosts(): Promise<{ items: PlatformHost[] }> {
  return fetchJson('/api/asset-platform/hosts');
}

export function createPlatformHost(payload: Partial<PlatformHost> & { components?: Array<Record<string, any>> }): Promise<{ ok: boolean; host: PlatformHost }> {
  return fetchJson('/api/asset-platform/hosts', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export interface AutoMapFieldMatch {
  target: string;
  targetLabel: string;
  sourceKey: string;
  rawSample: string;
  mappedValue: string;
}

export interface HostApiPreviewResult {
  ok: boolean;
  detectedSchema: string;
  totalDetected: number;
  mappings: AutoMapFieldMatch[];
  previewItems: Array<Partial<PlatformHost>>;
}

export function previewAutoMapHosts(payload: Record<string, any> | Array<Record<string, any>>): Promise<HostApiPreviewResult> {
  return fetchJson('/api/asset-platform/hosts/preview-map', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function batchIngestPlatformHosts(
  payload: Record<string, any> | Array<Record<string, any>>
): Promise<{
  ok: boolean;
  ingested: number;
  detectedSchema?: string;
  mappings?: AutoMapFieldMatch[];
  items: PlatformHost[];
}> {
  return fetchJson('/api/asset-platform/hosts/batch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function getHostScriptDownloadUrl(
  kind: 'collector_py' | 'rules_yaml' | 'collector_go' | 'linux_sh' | 'windows_ps1' | 'edr_client_sh' | 'ansible_playbook',
  origin?: string
): string {
  const qs = new URLSearchParams({ download: '1' });
  if (origin) qs.set('origin', origin);
  return `/api/asset-platform/scripts/${encodeURIComponent(kind)}?${qs.toString()}`;
}

export function updatePlatformHost(
  id: string,
  payload: Partial<PlatformHost>
): Promise<{ ok: boolean; host: PlatformHost }> {
  return fetchJson(`/api/asset-platform/hosts/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export interface AssetScanResult {
  ok: boolean;
  mode: 'edr' | 'scanner_api' | 'both';
  target: { hostname: string; ip_address: string; asset_type: string };
  edr: {
    ok: boolean;
    connected: boolean;
    host_found: boolean;
    open_vulns: number;
    component_count: number;
    latency_ms?: number;
    message: string;
  } | null;
  scanner: {
    ok: boolean;
    configured: boolean;
    connector_name?: string;
    http_status?: number;
    latency_ms?: number;
    ingested_count: number;
    message: string;
  } | null;
}

export function scanAssetTarget(payload: {
  asset_type?: 'host' | 'database' | 'container' | 'web';
  host_id?: string;
  hostname: string;
  ip_address?: string;
  mode: 'edr' | 'scanner_api' | 'both';
  scanner_integration_id?: string;
}): Promise<AssetScanResult> {
  return fetchJson('/api/asset-platform/scan-target', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deletePlatformHost(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/asset-platform/hosts/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchPlatformDatabases(): Promise<{ items: PlatformDatabase[] }> {
  return fetchJson('/api/asset-platform/databases');
}

export function createPlatformDatabase(payload: Partial<PlatformDatabase>): Promise<{ ok: boolean; database: PlatformDatabase }> {
  return fetchJson('/api/asset-platform/databases', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updatePlatformDatabase(id: string, payload: Partial<PlatformDatabase>): Promise<{ ok: boolean; database: PlatformDatabase }> {
  return fetchJson(`/api/asset-platform/databases/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function scanPlatformDatabase(id: string): Promise<{ ok: boolean; database: PlatformDatabase }> {
  return fetchJson(`/api/asset-platform/databases/${encodeURIComponent(id)}/scan`, { method: 'POST' });
}

export function deletePlatformDatabase(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/asset-platform/databases/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchPlatformWebsites(): Promise<{ items: PlatformWebsite[] }> {
  return fetchJson('/api/asset-platform/websites');
}

export function createPlatformWebsite(payload: Partial<PlatformWebsite>): Promise<{ ok: boolean; website: PlatformWebsite }> {
  return fetchJson('/api/asset-platform/websites', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updatePlatformWebsite(id: string, payload: Partial<PlatformWebsite>): Promise<{ ok: boolean; website: PlatformWebsite }> {
  return fetchJson(`/api/asset-platform/websites/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function scanPlatformWebsite(id: string): Promise<{ ok: boolean; website: PlatformWebsite }> {
  return fetchJson(`/api/asset-platform/websites/${encodeURIComponent(id)}/scan`, { method: 'POST' });
}

export function discoverRootDomain(payload: {
  root_domain: string;
  custom_subdomains?: string;
  business_unit?: string;
  owner?: string;
}): Promise<{ ok: boolean; root_domain: string; checkedCount: number; resolvedCount: number; discovered: PlatformWebsite[] }> {
  return fetchJson('/api/asset-platform/websites/discover-domain', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deletePlatformWebsite(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/asset-platform/websites/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchAssetIntegrations(): Promise<{ items: AssetIntegration[] }> {
  return fetchJson('/api/asset-platform/integrations');
}

export function createAssetIntegration(payload: {
  name: string;
  category: 'cloud_api' | 'pam_bastion' | 'db_api' | 'vuln_scanner';
  provider: string;
  endpoint: string;
  region?: string;
  auth_key?: string;
  auth_secret?: string;
}): Promise<{ ok: boolean; integration: AssetIntegration }> {
  return fetchJson('/api/asset-platform/integrations', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function syncAssetIntegration(id: string): Promise<{ ok: boolean; status: string; message: string; synced: number }> {
  return fetchJson(`/api/asset-platform/integrations/${encodeURIComponent(id)}/sync`, { method: 'POST' });
}

export function deleteAssetIntegration(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/asset-platform/integrations/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function ingestOpenAgentHeartbeat(payload: {
  agent_type: string;
  source_type?: string;
  vendor?: string;
  hostname: string;
  ip_address?: string;
  os_name?: string;
  ports?: string | number[];
  components?: Array<Record<string, any>>;
  business_unit?: string;
  business_system?: string;
  criticality?: AssetCriticality;
  environment?: AssetEnvironment;
  data_sensitivity?: AssetSensitivity;
  owner?: string;
}): Promise<{ ok: boolean; host: PlatformHost }> {
  return fetchJson('/api/asset-platform/agents/heartbeat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchAssetBusinessProfiles(): Promise<{ items: AssetBusinessProfile[] }> {
  return fetchJson('/api/asset-platform/business-profiles');
}

export function upsertAssetBusinessProfile(payload: Partial<AssetBusinessProfile>): Promise<{ ok: boolean; profile: AssetBusinessProfile }> {
  return fetchJson('/api/asset-platform/business-profiles', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteAssetBusinessProfile(assetKey: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/asset-platform/business-profiles/${encodeURIComponent(assetKey)}`, { method: 'DELETE' });
}

// =========================================================================
// Attack Surface Governance (Vulns / High-Risk Ports & ACL / Weak Passwords)
// =========================================================================
export type AttackSurfaceCategory = 'vuln' | 'port_acl' | 'weak_pass' | 'config_baseline';

export interface AttackSurfaceFinding {
  id: string;
  category: AttackSurfaceCategory;
  source_type: 'scanner_api' | 'code_audit_api' | 'manual_upload' | 'edr';
  scanner_name: string;
  asset_name: string;
  asset_ip: string;
  asset_type: 'host' | 'database' | 'container' | 'web' | 'code_repo';
  scope: 'internet' | 'internal';
  port: string;
  protocol: string;
  service_name: string;
  acl_policy: string;
  username: string;
  cve_id: string;
  cwe_id?: string;
  rule_id?: string;
  repo_name?: string;
  file_path?: string;
  line_number?: number;
  language?: string;
  code_snippet?: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'open' | 'fixed' | 'ignored';
  detail: string;
  remediation: string;
  raw_json?: Record<string, any>;
  created_at: string;
}

export function fetchAttackSurfaceFindings(params?: {
  category?: string;
  status?: string;
  source_type?: string;
  asset_type?: string;
  q?: string;
  sync_edr?: boolean;
}): Promise<{
  items: AttackSurfaceFinding[];
  counts: Record<AttackSurfaceCategory, { total: number; open: number }>;
  vulnBySource?: { edr: number; scanner_api: number; code_audit_api: number; manual_upload: number };
}> {
  const qs = new URLSearchParams();
  if (params?.category) qs.set('category', params.category);
  if (params?.status) qs.set('status', params.status);
  if (params?.source_type) qs.set('source_type', params.source_type);
  if (params?.asset_type) qs.set('asset_type', params.asset_type);
  if (params?.q) qs.set('q', params.q);
  if (params?.sync_edr) qs.set('sync_edr', 'true');
  const s = qs.toString();
  return fetchJson(`/api/attack-surface/findings${s ? `?${s}` : ''}`);
}

export function ingestAttackSurfaceFindings(payload: {
  category: AttackSurfaceCategory;
  source_type?: 'scanner_api' | 'code_audit_api' | 'manual_upload';
  scanner_name?: string;
  format?: 'auto' | 'json' | 'csv' | 'nmap_xml';
  content?: string;
  items?: Array<Record<string, any>>;
}): Promise<{ ok: boolean; ingested: number; formatDetected: string; items: AttackSurfaceFinding[] }> {
  return fetchJson('/api/attack-surface/ingest', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function ingestCodeAuditFindings(payload: {
  source_type?: 'code_audit_api' | 'manual_upload';
  scanner_name?: string;
  format?: 'auto' | 'json' | 'csv';
  content?: string;
  items?: Array<Record<string, any>>;
}): Promise<{ ok: boolean; ingested: number; formatDetected: string; items: AttackSurfaceFinding[] }> {
  return fetchJson('/api/attack-surface/code-audit/ingest', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateAttackSurfaceFindingStatus(
  id: string,
  status: 'open' | 'fixed' | 'ignored'
): Promise<{ ok: boolean; item: AttackSurfaceFinding }> {
  return fetchJson(`/api/attack-surface/findings/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status }),
  });
}

export function deleteAttackSurfaceFinding(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/attack-surface/findings/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

// =========================================================================
// External Security Events (Lightweight API Ingest + SOAR Dispatch)
// =========================================================================
export type SecurityEventSeverity = 'critical' | 'high' | 'medium' | 'low';
export type SecurityEventStatus = 'open' | 'dispatched' | 'closed' | 'ignored';

export interface SecurityEventItem {
  id: string;
  event_no: string;
  source_id: string;
  source_platform: string;
  platform_type: string;
  title: string;
  severity: SecurityEventSeverity;
  category: string;
  status: SecurityEventStatus;
  src_ip: string;
  dst_ip: string;
  asset_name: string;
  cve_id: string;
  summary: string;
  soar_incident_id: string;
  soar_incident_no: string;
  occurred_at: string;
  raw_payload: Record<string, any>;
  created_at: string;
}

export interface SecurityEventSource {
  id: string;
  name: string;
  platform_type: string;
  ingest_mode: 'webhook_push' | 'api_pull';
  endpoint_url: string;
  auth_type: string;
  auth_header: string;
  has_secret: boolean;
  auth_secret_masked: string;
  ingest_token: string;
  field_mapping_json: Record<string, any>;
  enabled: boolean;
  event_count: number;
  last_received_at: string | null;
  last_status: string;
  last_message: string;
  created_at: string;
}

export interface SecurityEventsResponse {
  items: SecurityEventItem[];
  stats: {
    total: number;
    open: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    dispatched: number;
    closed: number;
    today_count: number;
    source_count: number;
    enabled_source_count: number;
    by_platform: Record<string, number>;
    earliest_open: { id: string; event_no: string; title: string; severity: string; occurred_at: string } | null;
  };
}

export function fetchSecurityEvents(params?: {
  severity?: string;
  status?: string;
  platform_type?: string;
  source_id?: string;
  q?: string;
}): Promise<SecurityEventsResponse> {
  const qs = new URLSearchParams();
  if (params?.severity) qs.set('severity', params.severity);
  if (params?.status) qs.set('status', params.status);
  if (params?.platform_type) qs.set('platform_type', params.platform_type);
  if (params?.source_id) qs.set('source_id', params.source_id);
  if (params?.q) qs.set('q', params.q);
  const s = qs.toString();
  return fetchJson(`/api/security-events${s ? `?${s}` : ''}`);
}

export function ingestSecurityEvents(
  payload: Record<string, any> | Array<Record<string, any>>,
  sourceId?: string,
  ingestToken?: string
): Promise<{ ok: boolean; ingested: number; items: SecurityEventItem[] }> {
  const path = sourceId ? `/api/security-events/ingest/${encodeURIComponent(sourceId)}` : '/api/security-events/ingest';
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (ingestToken) headers['X-Ingest-Token'] = ingestToken;
  return fetchJson(path, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
  });
}

export function updateSecurityEvent(
  id: string,
  payload: { status?: SecurityEventStatus; soar_incident_id?: string; soar_incident_no?: string }
): Promise<{ ok: boolean; item: SecurityEventItem }> {
  return fetchJson(`/api/security-events/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSecurityEvent(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/security-events/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchSecurityEventSources(): Promise<{ items: SecurityEventSource[] }> {
  return fetchJson('/api/security-events/sources');
}

export function createSecurityEventSource(payload: Partial<SecurityEventSource> & { auth_secret?: string }): Promise<{
  ok: boolean;
  source: SecurityEventSource;
}> {
  return fetchJson('/api/security-events/sources', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateSecurityEventSource(
  id: string,
  payload: Partial<SecurityEventSource> & { auth_secret?: string; regenerate_token?: boolean }
): Promise<{ ok: boolean; source: SecurityEventSource }> {
  return fetchJson(`/api/security-events/sources/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSecurityEventSource(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/security-events/sources/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function testSecurityEventSource(id: string): Promise<{
  ok: boolean;
  mode: string;
  http_status?: number;
  latency_ms?: number;
  ingest_path?: string;
  message: string;
}> {
  return fetchJson(`/api/security-events/sources/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

// =========================================================================
// Defense Rules Center (Firewall / WAF / EDR / Detection Models + Reserved APIs)
// =========================================================================
export type DefenseProductType = 'firewall' | 'waf' | 'edr' | 'siem_detection';
export type DefenseRuleStatus = 'draft' | 'deployed' | 'disabled' | 'failed';

export interface DefenseRuleRiskFlag {
  category: 'over_permissive' | 'redundant' | 'expired' | 'asset_offline' | 'dispatch_failed' | string;
  code: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | string;
  message: string;
}

export interface DefenseRuleItem {
  id: string;
  rule_code: string;
  product_type: DefenseProductType;
  name: string;
  action: string;
  severity: SecurityEventSeverity;
  status: DefenseRuleStatus;
  cve_id: string;
  cve_title?: string | null;
  cve_severity?: string | null;
  event_id: string;
  event_title: string;
  source_ai_rule_id: string;
  target_scope: string;
  connector_id: string;
  connector_name?: string | null;
  rule_content: string;
  description: string;
  version: number;
  ticket_no?: string;
  applicant?: string;
  business_system?: string;
  asset_refs?: string;
  src_cidr?: string;
  dst_cidr?: string;
  dst_ports?: string;
  protocol?: string;
  policy_direction?: string;
  policy_model?: string;
  expires_at?: string | null;
  risk_level?: 'none' | 'low' | 'medium' | 'high' | 'critical' | string;
  risk_flags_json?: DefenseRuleRiskFlag[];
  last_dispatched_at: string | null;
  last_dispatch_status: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface DefenseProductConnector {
  id: string;
  product_type: DefenseProductType;
  name: string;
  vendor: string;
  api_url: string;
  http_method: string;
  auth_type: string;
  auth_header: string;
  has_secret: boolean;
  auth_secret_masked: string;
  is_configured: boolean;
  extra_headers_json: Record<string, any>;
  timeout_ms: number;
  enabled: boolean;
  last_test_status: string;
  last_test_message: string;
  last_test_at: string | null;
  created_at: string;
}

export interface DefenseRuleDispatchLog {
  id: number;
  rule_id: string;
  rule_code?: string;
  rule_name?: string;
  cve_id?: string;
  connector_id: string;
  connector_name: string;
  product_type: DefenseProductType;
  dispatch_mode: string;
  status: string;
  http_status: number | null;
  latency_ms: number;
  response_preview: string;
  operator: string;
  dispatched_at: string;
}

export interface DefenseProductStatsBucket {
  total: number;
  deployed: number;
  draft: number;
  disabled: number;
  failed: number;
  risk_count: number;
  expired_count: number;
  linked_cves: number;
  linked_events: number;
}

export interface DefenseRulesOverviewResponse {
  items: DefenseRuleItem[];
  stats: {
    firewall: DefenseProductStatsBucket;
    waf: DefenseProductStatsBucket;
    edr: DefenseProductStatsBucket;
    siem_detection: DefenseProductStatsBucket;
    summary: {
      total_rules: number;
      deployed_rules: number;
      risk_count: number;
      expired_count: number;
      linked_cves: number;
      linked_events: number;
      connectors_total: number;
      connectors_configured: number;
    };
  };
  connectors: DefenseProductConnector[];
  recent_dispatches: DefenseRuleDispatchLog[];
}

export function fetchDefenseRules(params?: {
  product_type?: string;
  status?: string;
  cve_id?: string;
  q?: string;
  risk_only?: boolean;
}): Promise<DefenseRulesOverviewResponse> {
  const qs = new URLSearchParams();
  if (params?.product_type) qs.set('product_type', params.product_type);
  if (params?.status) qs.set('status', params.status);
  if (params?.cve_id) qs.set('cve_id', params.cve_id);
  if (params?.q) qs.set('q', params.q);
  if (params?.risk_only) qs.set('risk_only', 'true');
  const s = qs.toString();
  return fetchJson(`/api/defense-rules${s ? `?${s}` : ''}`);
}

// =========================================================================
// ACL Compliance Audit & Asset/Business-System Lifecycle Binding
// =========================================================================
export interface AclAuditAlert {
  id: string;
  trigger_type: string;
  asset_name: string;
  asset_ip: string;
  business_system: string;
  affected_rule_ids: string[];
  affected_rule_count: number;
  summary: string;
  status: 'unread' | 'acknowledged' | 'resolved' | string;
  created_at: string;
}

export interface DecommissionedSystemRecord {
  business_system: string;
  reason: string;
  decommissioned_by: string;
  decommissioned_at: string;
}

export interface AclAuditOverviewResponse {
  policies: DefenseRuleItem[];
  stats: {
    total_firewall: number;
    compliant_count: number;
    risk_policy_count: number;
    finding_count: number;
    by_category: {
      over_permissive: number;
      redundant: number;
      expired: number;
      asset_offline: number;
    };
    by_severity: {
      critical: number;
      high: number;
      medium: number;
      low: number;
    };
    unread_alerts: number;
    decommissioned_systems_count: number;
  };
  alerts: AclAuditAlert[];
  decommissioned_systems: DecommissionedSystemRecord[];
}

export function fetchAclAuditOverview(params?: {
  issue_type?: string;
  risk_level?: string;
  q?: string;
}): Promise<AclAuditOverviewResponse> {
  const qs = new URLSearchParams();
  if (params?.issue_type) qs.set('issue_type', params.issue_type);
  if (params?.risk_level) qs.set('risk_level', params.risk_level);
  if (params?.q) qs.set('q', params.q);
  const s = qs.toString();
  return fetchJson(`/api/acl-audit/overview${s ? `?${s}` : ''}`);
}

export function runAclAuditNow(): Promise<{ ok: boolean; audit: AclAuditOverviewResponse['stats'] }> {
  return fetchJson('/api/acl-audit/run', { method: 'POST' });
}

export function importAndAuditAclPolicies(payload: {
  content: string;
  policy_model?: 'acl-first-match' | 'application-form' | 'sg-union';
  default_ticket_no?: string;
}): Promise<{ ok: boolean; imported: number; audit: AclAuditOverviewResponse['stats'] }> {
  return fetchJson('/api/acl-audit/import-audit', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function decommissionBusinessSystemApi(payload: {
  business_system: string;
  reason?: string;
  operator?: string;
}): Promise<{ ok: boolean; business_system: string; alert: AclAuditAlert | null }> {
  return fetchJson('/api/acl-audit/decommission-system', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function restoreBusinessSystemApi(businessSystem: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/acl-audit/decommission-system/${encodeURIComponent(businessSystem)}`, {
    method: 'DELETE',
  });
}

export function updateAclAlertStatusApi(
  id: string,
  status: 'unread' | 'acknowledged' | 'resolved'
): Promise<{ ok: boolean; alert: AclAuditAlert }> {
  return fetchJson(`/api/acl-audit/alerts/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status }),
  });
}

export function createDefenseRule(payload: Partial<DefenseRuleItem>): Promise<{ ok: boolean; rule: DefenseRuleItem }> {
  return fetchJson('/api/defense-rules', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateDefenseRule(
  id: string,
  payload: Partial<DefenseRuleItem>
): Promise<{ ok: boolean; rule: DefenseRuleItem }> {
  return fetchJson(`/api/defense-rules/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteDefenseRule(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/defense-rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function syncDefenseRulesFromAi(): Promise<{ ok: boolean; imported: number; skipped: number }> {
  return fetchJson('/api/defense-rules/sync-ai', { method: 'POST' });
}

export function dispatchDefenseRules(payload: {
  rule_ids: string[];
  connector_id?: string;
  operator?: string;
}): Promise<{
  ok: boolean;
  dispatched: number;
  results: Array<{
    rule_id: string;
    rule_code: string;
    connector_name: string;
    dispatch_mode: string;
    status: string;
    http_status: number | null;
    latency_ms: number;
    response_preview: string;
  }>;
}> {
  return fetchJson('/api/defense-rules/dispatch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function createDefenseConnector(
  payload: Partial<DefenseProductConnector> & { auth_secret?: string }
): Promise<{ ok: boolean; connector: DefenseProductConnector }> {
  return fetchJson('/api/defense-rules/connectors', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateDefenseConnector(
  id: string,
  payload: Partial<DefenseProductConnector> & { auth_secret?: string }
): Promise<{ ok: boolean; connector: DefenseProductConnector }> {
  return fetchJson(`/api/defense-rules/connectors/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteDefenseConnector(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/defense-rules/connectors/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function testDefenseConnector(id: string): Promise<{
  ok: boolean;
  mode: string;
  http_status?: number;
  latency_ms?: number;
  message: string;
}> {
  return fetchJson(`/api/defense-rules/connectors/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

// =========================================================================
// P0: Unified Assets, Risk Engine, Alerts, Approvals, Inbox & Audit APIs
// =========================================================================

export interface UnifiedAssetItem {
  asset_uuid: string;
  asset_type: string;
  display_name: string;
  primary_ip: string;
  hostnames_json?: string[];
  fingerprints_json?: Record<string, any>;
  business_system: string;
  owner_name: string;
  criticality: 'P0' | 'P1' | 'P2' | 'P3';
  env: string;
  internet_exposed: boolean;
  data_sensitivity_max: string;
  lifecycle_status: 'active' | 'stale' | 'offline' | 'decommissioned';
  source_systems_json?: string[];
  confidence_score: number;
  open_risk_count?: number;
  open_alert_count?: number;
  last_seen_at: string;
}

export interface UnifiedAssetSummary {
  totalActive: number;
  totalAll: number;
  staleOrOffline: number;
  unownedCount: number;
  internetExposedCount: number;
  completenessRate: number;
  byType: Record<string, number>;
}

export interface ScoringModelSpec {
  formula: string;
  summary: string;
  variables: Array<{ key: string; name: string; desc: string }>;
  profiles: Record<string, { label: string; weights: Record<string, number> }>;
}

export interface UnifiedRiskItem {
  risk_id: string;
  dedup_key: string;
  risk_type: string;
  title: string;
  asset_uuid: string;
  asset_name: string;
  business_system: string;
  source_module: string;
  source_ref_id: string;
  cve_id: string;
  score: number;
  risk_level: 'critical' | 'high' | 'medium' | 'low';
  priority: 'P0' | 'P1' | 'P2' | 'P3';
  factor_t: number;
  factor_a: number;
  factor_e: number;
  factor_b: number;
  factor_c: number;
  scoring_profile: string;
  scoring_explanation_json?: {
    profile_label?: string;
    weights?: Record<string, number>;
    raw_score?: number;
    control_discount?: number;
    notes?: string[];
  };
  evidence_json?: Array<{ source?: string; ref_id?: string; detail?: string }>;
  existing_controls_json?: Array<{ id: string; product_type: string; name: string; status: string }>;
  remediation_advice: string;
  owner_name: string;
  due_at?: string;
  status: string;
  exception_reason?: string;
  exception_expires_at?: string;
  verification_evidence_json?: Record<string, any>;
  closed_at?: string;
  updated_at: string;
}

export interface UnifiedAlertItem {
  alert_id: string;
  fingerprint: string;
  source_type: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  asset_uuid: string;
  asset_name: string;
  src_ip: string;
  dst_ip: string;
  cve_id: string;
  mitre_tactic: string;
  mitre_technique: string;
  hit_count: number;
  first_seen_at: string;
  last_seen_at: string;
  triage_status: 'new' | 'suppressed' | 'false_positive' | 'escalated' | 'closed';
  suppression_reason?: string;
  incident_id?: string;
}

export interface ApprovalRecordItem {
  id: string;
  target_type: string;
  target_id: string;
  action_name: string;
  action_risk_level: string;
  requester: string;
  approver: string;
  status: 'pending' | 'approved' | 'rejected' | 'expired';
  params_snapshot_json?: Record<string, any>;
  precheck_result_json?: { passed: boolean; checks: Array<{ check: string; ok: boolean; message: string }> };
  comment: string;
  external_ticket_id?: string;
  external_dispatch_json?: {
    mode?: string;
    system_name?: string;
    ok?: boolean;
    http_status?: number;
    external_ticket_id?: string;
    message?: string;
  };
  expires_at?: string;
  decided_at?: string;
  created_at: string;
}

export interface WorkflowActionRunItem {
  id: string;
  approval_id?: string;
  incident_id?: string;
  risk_id?: string;
  action_name: string;
  action_risk_level: string;
  executor: string;
  approver?: string;
  status: string;
  error_detail?: string;
  rollback_action_json?: Record<string, any>;
  verification_result_json?: Record<string, any>;
  created_at: string;
}

export interface UnifiedInboxTodo {
  id: string;
  category: 'high_risk_approval' | 'risk_remediation' | 'alert_triage' | 'asset_ownership' | 'data_security';
  category_label: string;
  title: string;
  severity: string;
  target_id: string;
  subtitle: string;
  created_at: string | null;
}

export interface OpsMetricItem {
  key: string;
  label: string;
  value: string;
  numerator: number;
  denominator: number;
  formula: string;
  data_quality: 'real' | 'unknown';
}

export type OpsTrendGranularity = 'day' | 'week' | 'month' | 'quarter' | 'year';

export interface OpsTrendPoint {
  label: string;
  core_risks: number;
  todos: number;
  handled: number;
}

export interface PlatformAuditLogItem {
  id: string;
  actor: string;
  actor_role: string;
  module: string;
  action: string;
  target_type: string;
  target_id: string;
  before_json?: Record<string, any>;
  after_json?: Record<string, any>;
  result: 'success' | 'denied' | 'failed';
  detail: string;
  created_at: string;
}

export function fetchUnifiedAssets(params?: {
  asset_type?: string;
  criticality?: string;
  lifecycle?: string;
  q?: string;
  incomplete_only?: boolean;
}): Promise<{ items: UnifiedAssetItem[]; summary: UnifiedAssetSummary }> {
  const qs = new URLSearchParams();
  if (params?.asset_type) qs.set('asset_type', params.asset_type);
  if (params?.criticality) qs.set('criticality', params.criticality);
  if (params?.lifecycle) qs.set('lifecycle', params.lifecycle);
  if (params?.q) qs.set('q', params.q);
  if (params?.incomplete_only) qs.set('incomplete_only', 'true');
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/unified-assets${s}`);
}

export function syncUnifiedAssets(): Promise<{ ok: boolean; summary: UnifiedAssetSummary }> {
  return fetchJson('/api/unified-assets/sync', { method: 'POST' });
}

export function fetchUnifiedAssetGraph(uuid: string): Promise<{
  asset: UnifiedAssetItem;
  relations: Array<{ id: string; relation_type: string; direction: 'upstream' | 'downstream'; peer: UnifiedAssetItem | null }>;
  risks: UnifiedRiskItem[];
  alerts: UnifiedAlertItem[];
}> {
  return fetchJson(`/api/unified-assets/${encodeURIComponent(uuid)}/graph`);
}

export function fetchUnifiedRisks(params?: {
  risk_type?: string;
  risk_level?: string;
  status?: string;
  asset_uuid?: string;
  q?: string;
  limit?: number;
}): Promise<{
  items: UnifiedRiskItem[];
  stats: { total: number; open: number; critical: number; high: number; closedVerified: number; exceptions: number };
  scoringModel: ScoringModelSpec;
}> {
  const qs = new URLSearchParams();
  if (params?.risk_type) qs.set('risk_type', params.risk_type);
  if (params?.risk_level) qs.set('risk_level', params.risk_level);
  if (params?.status) qs.set('status', params.status);
  if (params?.asset_uuid) qs.set('asset_uuid', params.asset_uuid);
  if (params?.q) qs.set('q', params.q);
  if (params?.limit) qs.set('limit', String(params.limit));
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/risks${s}`);
}

export function recalculateUnifiedRisksApi(): Promise<{ ok: boolean; processed: number }> {
  return fetchJson('/api/risks/recalculate', { method: 'POST' });
}

export function fetchUnifiedRiskDetail(riskId: string): Promise<{
  risk: UnifiedRiskItem;
  asset: UnifiedAssetItem | null;
  approvals: ApprovalRecordItem[];
  actionRuns: WorkflowActionRunItem[];
  auditHistory: PlatformAuditLogItem[];
  scoringModel: ScoringModelSpec;
}> {
  return fetchJson(`/api/risks/${encodeURIComponent(riskId)}`);
}

export function updateUnifiedRiskStatus(
  riskId: string,
  payload: {
    status: string;
    risk_level?: string;
    owner_name?: string;
    exception_reason?: string;
    exception_expires_at?: string;
    verification_evidence?: { summary?: string; ref_id?: string; verified_at?: string };
  }
): Promise<{ ok: boolean; risk: UnifiedRiskItem }> {
  return fetchJson(`/api/risks/${encodeURIComponent(riskId)}/status`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchUnifiedAlerts(params?: {
  triage_status?: string;
  severity?: string;
  q?: string;
}): Promise<{
  items: UnifiedAlertItem[];
  stats: { dedupCount: number; rawCount: number; noiseReductionPct: number; newCount: number; escalatedCount: number; suppressedCount: number };
}> {
  const qs = new URLSearchParams();
  if (params?.triage_status) qs.set('triage_status', params.triage_status);
  if (params?.severity) qs.set('severity', params.severity);
  if (params?.q) qs.set('q', params.q);
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/alerts${s}`);
}

export function triageUnifiedAlertApi(
  alertId: string,
  payload: { triage_status: string; suppression_reason?: string; incident_id?: string }
): Promise<{ ok: boolean; alert: UnifiedAlertItem }> {
  return fetchJson(`/api/alerts/${encodeURIComponent(alertId)}/triage`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function requestWorkflowActionApi(payload: {
  action_name: string;
  action_risk_level?: 'low' | 'medium' | 'high';
  risk_id?: string;
  incident_id?: string;
  target_asset_uuid?: string;
  input_params?: Record<string, any>;
}): Promise<{ ok: boolean; requiresApproval: boolean; blockedByPrecheck: boolean; run: WorkflowActionRunItem; approval: ApprovalRecordItem | null }> {
  return fetchJson('/api/workflow/actions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchApprovals(status = 'all'): Promise<{ items: ApprovalRecordItem[] }> {
  return fetchJson(`/api/approvals?status=${encodeURIComponent(status)}`);
}

export function decideApprovalApi(
  id: string,
  payload: { decision: 'approved' | 'rejected'; comment?: string }
): Promise<{ ok: boolean; approval: ApprovalRecordItem; run: WorkflowActionRunItem | null }> {
  return fetchJson(`/api/approvals/${encodeURIComponent(id)}/decision`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function rollbackWorkflowRunApi(id: string, reason = ''): Promise<{ ok: boolean; run: WorkflowActionRunItem }> {
  return fetchJson(`/api/workflow/runs/${encodeURIComponent(id)}/rollback`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason }),
  });
}

export function fetchUnifiedInboxTodos(): Promise<{
  items: UnifiedInboxTodo[];
  counts: { all: number; high_risk_approval: number; risk_remediation: number; alert_triage: number; asset_ownership: number; data_security: number };
}> {
  return fetchJson('/api/inbox/todos');
}

export function fetchOpsMetrics(granularity: OpsTrendGranularity = 'day'): Promise<{
  generated_at: string;
  granularity?: OpsTrendGranularity;
  metrics: OpsMetricItem[];
  ops_trend?: OpsTrendPoint[];
}> {
  return fetchJson(`/api/ops/metrics?granularity=${encodeURIComponent(granularity)}`);
}

export function fetchPlatformAuditLogs(params?: { module?: string; actor?: string; result?: string; limit?: number }): Promise<{ items: PlatformAuditLogItem[] }> {
  const qs = new URLSearchParams();
  if (params?.module) qs.set('module', params.module);
  if (params?.actor) qs.set('actor', params.actor);
  if (params?.result) qs.set('result', params.result);
  if (params?.limit) qs.set('limit', String(params.limit));
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/platform-audit/logs${s}`);
}

// =========================================================================
// P1 & P2: Unified Connectors, Policy Lifecycle, Collision & AI Copilot
// =========================================================================

export interface UnifiedConnectorItem {
  id: string;
  name: string;
  connector_category: 'collector' | 'query' | 'actuator';
  vendor_type: string;
  base_url: string;
  auth_type: string;
  supported_actions_json?: string[];
  risk_level: 'low' | 'medium' | 'high';
  rate_limit_rpm: number;
  retry_max: number;
  health_status: string;
  last_health_at?: string | null;
  last_error?: string;
  version: string;
  enabled: boolean;
}

export interface CopilotAnalysisResult {
  id: string;
  task_type: string;
  engine: string;
  confidence: number;
  human_review_required: boolean;
  summary: string;
  evidence_refs: Array<{ type: string; id: string; label: string }>;
  recommended_playbooks: Array<{ action_name: string; label: string; risk_level: 'low' | 'high'; requires_approval: boolean }>;
  report_markdown: string;
  created_at: string;
}

export function fetchUnifiedConnectors(category = 'all'): Promise<{
  items: UnifiedConnectorItem[];
  counts: { all: number; collector: number; query: number; actuator: number; healthy: number };
}> {
  return fetchJson(`/api/connectors?category=${encodeURIComponent(category)}`);
}

export function createUnifiedConnectorApi(payload: {
  name: string;
  connector_category: 'collector' | 'query' | 'actuator';
  vendor_type: string;
  base_url?: string;
  auth_type?: string;
  credentials?: string;
  supported_actions?: string[];
  rate_limit_rpm?: number;
  retry_max?: number;
}): Promise<{ ok: boolean; connector: UnifiedConnectorItem }> {
  return fetchJson('/api/connectors', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function healthCheckConnectorApi(id: string): Promise<{ ok: boolean; connector: UnifiedConnectorItem; latency_ms: number }> {
  return fetchJson(`/api/connectors/${encodeURIComponent(id)}/health`, { method: 'POST' });
}

export function deleteUnifiedConnectorApi(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/connectors/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function checkDefensePolicyConflict(id: string): Promise<{ ok: boolean; rule: any; conflicts: Array<{ type: string; severity: string; message: string }> }> {
  return fetchJson(`/api/defense-rules/${encodeURIComponent(id)}/conflict-check`, { method: 'POST' });
}

export function runDefensePolicyCanary(id: string): Promise<{ ok: boolean; rule: any; simulation: { matched_samples: number; false_positive_estimate: string; safe_to_promote: boolean } }> {
  return fetchJson(`/api/defense-rules/${encodeURIComponent(id)}/canary`, { method: 'POST' });
}

export function verifyDefensePolicyReadback(id: string): Promise<{ ok: boolean; rule: any; readback_status: string }> {
  return fetchJson(`/api/defense-rules/${encodeURIComponent(id)}/readback`, { method: 'POST' });
}

export function reclaimExpiredDefensePolicies(): Promise<{ ok: boolean; reclaimed: number; items: Array<{ id: string; name: string }> }> {
  return fetchJson('/api/defense-rules/reclaim-expired', { method: 'POST' });
}

export function runIntelAssetCollisionApi(): Promise<{ ok: boolean; matched_count: number; auto_closed_count: number; matches: any[] }> {
  return fetchJson('/api/p1/intel-asset-collide', { method: 'POST' });
}

export function runAiCopilotApi(payload: {
  task_type: 'risk_explain' | 'intel_triage' | 'alert_summary' | 'attack_chain_correlate' | 'exec_report';
  target_id?: string;
  question?: string;
  ai_channel_id?: string;
}): Promise<CopilotAnalysisResult> {
  return fetchJson('/api/copilot/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchCopilotHistoryApi(limit = 12): Promise<{ items: any[] }> {
  return fetchJson(`/api/copilot/history?limit=${limit}`);
}

export interface AttackCoverageTactic {
  id: string;
  name: string;
  cn: string;
  techniques: string[];
  alert_count: number;
  raw_hits: number;
  covered: boolean;
  rule_coverage_count: number;
}

export interface AlertWorkbenchResponse {
  event: UnifiedAlertItem & {
    attack_tactic_id: string;
    attack_tactic_cn: string;
    attack_techniques: string[];
  };
  affected_asset: UnifiedAssetItem | null;
  linked_risks: UnifiedRiskItem[];
  linked_rules: Array<{
    id: string;
    name: string;
    product_type: string;
    rule_class?: string;
    action: string;
    status: string;
    readback_status?: string;
    cve_id?: string;
  }>;
  approvals: ApprovalRecordItem[];
  action_runs: WorkflowActionRunItem[];
  evidence_logs: PlatformAuditLogItem[];
}

export interface ExposureManagementOverview {
  easm: { label: string; exposed_assets: number; high_risk_ports: number; items: UnifiedAssetItem[] };
  caasm: { label: string; total_assets: number; relations_count: number; unowned_assets: number };
  vuln_mgmt: { label: string; open_vulns: number; critical_high: number };
  config_assess: {
    label: string;
    acl_alerts: number;
    baseline_issues: number;
    items: Array<{ id: string; kind: string; title: string; risk: string; asset: string }>;
  };
  identity_exposure: {
    label: string;
    total_identities: number;
    privileged_no_mfa: number;
    weak_passwords: number;
    identities: Array<{
      identity_uuid: string;
      identity_type: string;
      account_name: string;
      department: string;
      privilege_level: string;
      mfa_enabled: boolean;
      status: string;
      source_system: string;
    }>;
    weak_password_items: any[];
  };
}

export function fetchAttackCoverageMatrix(): Promise<{
  tactics: AttackCoverageTactic[];
  covered_tactics: number;
  total_tactics: number;
}> {
  return fetchJson('/api/alerts/attack-coverage');
}

export function autoCorrelateAlertsApi(): Promise<{ ok: boolean; merged_count: number; active_groups: number }> {
  return fetchJson('/api/alerts/auto-correlate', { method: 'POST' });
}

export function fetchAlertWorkbench(alertId: string): Promise<AlertWorkbenchResponse> {
  return fetchJson(`/api/alerts/${encodeURIComponent(alertId)}/workbench`);
}

export function verifyAlertStoppedApi(
  alertId: string,
  payload: { verification_note: string; close_linked_risks?: boolean }
): Promise<{ ok: boolean; alert: UnifiedAlertItem; closed_risks: number }> {
  return fetchJson(`/api/alerts/${encodeURIComponent(alertId)}/verify-stop`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function compensateWorkflowRunApi(
  runId: string,
  payload: { mode: 'retry' | 'manual'; reason?: string }
): Promise<{ ok: boolean; run: WorkflowActionRunItem }> {
  return fetchJson(`/api/workflow/runs/${encodeURIComponent(runId)}/compensate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateUnifiedAssetApi(
  uuid: string,
  payload: {
    lifecycle_status?: string;
    criticality?: string;
    env?: string;
    owner_name?: string;
    business_system?: string;
    internet_exposed?: boolean;
  }
): Promise<{ ok: boolean; asset: UnifiedAssetItem }> {
  return fetchJson(`/api/unified-assets/${encodeURIComponent(uuid)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function addUnifiedAssetRelationApi(payload: {
  source_uuid: string;
  target_uuid: string;
  relation_type: string;
}): Promise<{ ok: boolean; relation: any }> {
  return fetchJson('/api/unified-assets/relations', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchExposureManagementOverview(): Promise<ExposureManagementOverview> {
  return fetchJson('/api/exposure-management/overview');
}

export interface ModuleCatalogItem {
  key: string;
  label: string;
  desc: string;
}

export interface AuthUsersResponse {
  users: AuthUser[];
  modules: ModuleCatalogItem[];
  role_presets: Record<string, { label: string; modules: string[] }>;
}

export function fetchAuthUsers(): Promise<AuthUsersResponse> {
  return fetchJson('/api/auth/users');
}

export function createAuthUser(payload: {
  username: string;
  password: string;
  role: string;
  status?: 'ACTIVE' | 'DISABLED';
  allowed_modules: string[];
}): Promise<{ ok: boolean; user: AuthUser }> {
  return fetchJson('/api/auth/users', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateUserPermissions(
  userId: string,
  payload: {
    role?: string;
    status?: 'ACTIVE' | 'DISABLED';
    allowed_modules?: string[];
    new_password?: string;
  }
): Promise<{ ok: boolean; user: AuthUser }> {
  return fetchJson(`/api/auth/users/${encodeURIComponent(userId)}/permissions`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteAuthUser(userId: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/auth/users/${encodeURIComponent(userId)}`, {
    method: 'DELETE',
  });
}

export interface MaskingAlgorithmItem {
  family: 'hash' | 'mask' | 'replace' | 'transform' | 'encrypt' | 'shuffle';
  id: string;
  label: string;
  reversible: boolean;
  defaultParams: Record<string, any>;
}

export interface MaskingTemplateRule {
  rule_id: number;
  field_name: string;
  sensitive_type: string;
  algo_id: string;
  params?: Record<string, any>;
}

export interface MaskingTemplateItem {
  id: string;
  name: string;
  match_mode: 'field_name' | 'sensitive_type';
  description: string;
  rules_json: MaskingTemplateRule[];
  created_at: string;
}

export interface StaticMaskingRunItem {
  id: string;
  job_id: string;
  job_name: string;
  run_seq: number;
  trigger_type: string;
  source_product: string;
  target_product: string;
  status: string;
  progress_pct: number;
  rows_masked: number;
  duration_ms: number;
  error_message?: string;
  started_at: string;
  finished_at?: string;
}

export interface DynamicMaskingLogItem {
  id: string;
  account_name: string;
  client_ip: string;
  template_id: string;
  match_mode: string;
  call_count: number;
  last_rows_masked: number;
  last_payload_bytes: number;
  last_called_at: string;
}

export function fetchMaskingAlgorithms(): Promise<{ items: MaskingAlgorithmItem[] }> {
  return fetchJson('/api/data-security/masking-algorithms');
}

export function fetchMaskingTemplates(): Promise<{ items: MaskingTemplateItem[] }> {
  return fetchJson('/api/data-security/masking-templates');
}

export function createMaskingTemplateApi(payload: {
  name: string;
  match_mode: 'field_name' | 'sensitive_type';
  description?: string;
  rules_json: MaskingTemplateRule[];
}): Promise<{ ok: boolean; item: MaskingTemplateItem }> {
  return fetchJson('/api/data-security/masking-templates', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteMaskingTemplateApi(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/data-security/masking-templates/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function createEnhancedStaticMaskingJobApi(payload: Record<string, any>): Promise<{ ok: boolean; job: any }> {
  return fetchJson('/api/data-security/static-masking-jobs/v2', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function testStaticMaskingTargetApi(payload: {
  target_storage_type: string;
  target_db: string;
  target_table: string;
}): Promise<{ ok: boolean; message?: string; error?: string }> {
  return fetchJson('/api/data-security/static-masking-jobs/test-target', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function toggleStaticMaskingJobApi(id: string, enabled: boolean): Promise<{ ok: boolean; job: any }> {
  return fetchJson(`/api/data-security/static-masking-jobs/${encodeURIComponent(id)}/toggle`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
}

export function runEnhancedStaticMaskingJobApi(id: string, trigger_type = 'manual'): Promise<{ ok: boolean; job: any; run_id: string; preview: any[] }> {
  return fetchJson(`/api/data-security/static-masking-jobs/${encodeURIComponent(id)}/run-v2`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ trigger_type }),
  });
}

export function fetchStaticMaskingRuns(limit = 50): Promise<{ items: StaticMaskingRunItem[] }> {
  return fetchJson(`/api/data-security/static-masking-runs?limit=${limit}`);
}

export function abortStaticMaskingRunApi(runId: string): Promise<{ ok: boolean; run: StaticMaskingRunItem }> {
  return fetchJson(`/api/data-security/static-masking-runs/${encodeURIComponent(runId)}/abort`, { method: 'POST' });
}

export function execDynamicDatamaskApi(payload: {
  templateId: string;
  data: { dataHeaderList: string[]; dataList: any[][]; ruleList?: Array<number | null> };
}): Promise<{
  ok: boolean;
  templateId: string;
  templateName: string;
  matchMode: string;
  payloadBytes: number;
  matchedColumns: Array<{ column: string; rule_id: number | null; algo_id: string }>;
  data: { dataHeaderList: string[]; dataList: any[][]; ruleList?: Array<number | null> };
}> {
  return fetchJson('/api/data-security/exec-datamask', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchDynamicMaskingLogs(): Promise<{ items: DynamicMaskingLogItem[] }> {
  return fetchJson('/api/data-security/dynamic-masking-logs');
}

// ================= KMS Integration & Envelope Column Encryption =================
export interface KmsProviderItem {
  id: string;
  name: string;
  provider_type: 'local_vault' | 'hashicorp_vault' | 'aliyun_kms' | 'aws_kms' | 'custom_http';
  endpoint_url: string;
  region: string;
  namespace: string;
  auth_mode: 'token' | 'ak_sk' | 'bearer' | 'mtls';
  access_key_id: string;
  has_secret: boolean;
  secret_masked: string;
  default_key_id: string;
  extra_headers_json?: Record<string, string>;
  status: 'connected' | 'error' | 'untested';
  last_test_at?: string;
  last_test_message?: string;
  enabled: boolean;
  is_default: boolean;
  key_count?: number;
}

export interface KmsKeyItem {
  id: string;
  provider_id: string;
  provider_name?: string;
  provider_type?: string;
  key_alias: string;
  external_key_id: string;
  key_spec: string;
  key_version: number;
  rotation_days: number;
  last_rotated_at?: string;
  status: string;
  description?: string;
}

export interface KmsColumnCryptoResult {
  ok: boolean;
  action: 'encrypt' | 'decrypt';
  providerId: string;
  providerName: string;
  providerType: string;
  keyAlias: string;
  keyVersion: number;
  envelopeMode: string;
  result: string;
  elapsedMs: number;
}

export function fetchKmsProviders(): Promise<{ items: KmsProviderItem[] }> {
  return fetchJson('/api/data-security/kms/providers');
}

export function createKmsProviderApi(payload: Record<string, any>): Promise<{ ok: boolean; provider: KmsProviderItem }> {
  return fetchJson('/api/data-security/kms/providers', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateKmsProviderApi(id: string, payload: Record<string, any>): Promise<{ ok: boolean; provider: KmsProviderItem }> {
  return fetchJson(`/api/data-security/kms/providers/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteKmsProviderApi(id: string): Promise<{ ok: boolean; id: string }> {
  return fetchJson(`/api/data-security/kms/providers/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function testKmsProviderApi(id: string): Promise<{ ok: boolean; status: string; message: string; latencyMs: number }> {
  return fetchJson(`/api/data-security/kms/providers/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

export function fetchKmsKeys(providerId = ''): Promise<{ items: KmsKeyItem[] }> {
  const qs = providerId ? `?provider_id=${encodeURIComponent(providerId)}` : '';
  return fetchJson(`/api/data-security/kms/keys${qs}`);
}

export function createKmsKeyApi(payload: Record<string, any>): Promise<{ ok: boolean; key: KmsKeyItem }> {
  return fetchJson('/api/data-security/kms/keys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function rotateKmsKeyApi(id: string): Promise<{ ok: boolean; key: KmsKeyItem }> {
  return fetchJson(`/api/data-security/kms/keys/${encodeURIComponent(id)}/rotate`, { method: 'POST' });
}

export function executeKmsColumnCryptoApi(payload: {
  action: 'encrypt' | 'decrypt';
  providerId?: string;
  keyId?: string;
  keyAlias?: string;
  value: string;
}): Promise<KmsColumnCryptoResult> {
  return fetchJson('/api/data-security/kms/column-crypto', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

// ================= Controlled Automation: External ITSM Approval + Remediation Executor APIs =================
export interface ControlledAutomationConfig {
  approval_integration: {
    enabled: boolean;
    system_type: 'itsm_http' | 'feishu_approval' | 'dingtalk_approval' | 'jira' | 'servicenow';
    system_name: string;
    create_ticket_url: string;
    auth_header_name: string;
    auth_token: string;
    has_auth_token?: boolean;
    callback_token: string;
  };
  action_executors: Record<
    string,
    {
      enabled: boolean;
      product_name: string;
      execute_url: string;
      rollback_url: string;
      auth_header_name: string;
      auth_token: string;
      has_auth_token?: boolean;
    }
  >;
}

export function fetchControlledAutomationConfig(): Promise<{ config: ControlledAutomationConfig }> {
  return fetchJson('/api/governance/automation-config');
}

export function saveControlledAutomationConfigApi(
  config: Partial<ControlledAutomationConfig>
): Promise<{ ok: boolean; config: ControlledAutomationConfig }> {
  return fetchJson('/api/governance/automation-config', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(config),
  });
}

export function testControlledEndpointApi(payload: {
  url: string;
  auth_header_name?: string;
  auth_token?: string;
}): Promise<{ ok: boolean; status: number; latencyMs: number; message: string }> {
  return fetchJson('/api/governance/automation-config/test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

// ================= Real 3-Stage Discovery -> Detection -> Protection Loop =================
export interface SoarIncidentLoopData {
  ok: boolean;
  refreshedAt: string;
  discovery: {
    scoped: boolean;
    counts: { vulns: number; ports: number; weakPasswords: number; riskyAcls: number; exposedApis: number };
    findings: Array<{
      id: string;
      category: string;
      asset_name: string;
      asset_ip: string;
      port?: string;
      cve_id?: string;
      title: string;
      severity: string;
      status: string;
      scanner_name?: string;
    }>;
    riskyAcls: Array<{ id: string; rule_code: string; name: string; risk_flag?: string; target_scope?: string }>;
    exposedApis: Array<{ id: string; name: string; engine?: string; sensitivity_level: string }>;
  };
  detection: {
    scoped: boolean;
    activeRuleCount: number;
    totalRuleCount: number;
    openAlertCount: number;
    rules: Array<{
      id: string;
      rule_code: string;
      product_type: string;
      name: string;
      severity: string;
      status: string;
      cve_id?: string;
    }>;
    alerts: Array<{
      alert_id: string;
      title: string;
      severity: string;
      asset_name?: string;
      src_ip?: string;
      dst_ip?: string;
      mitre_tactic?: string;
      status: string;
      created_at: string;
    }>;
  };
  protection: {
    scoped: boolean;
    deployedRuleCount: number;
    totalRuleCount: number;
    succeededRunCount: number;
    pendingApprovalCount: number;
    rules: Array<{
      id: string;
      rule_code: string;
      product_type: string;
      name: string;
      action: string;
      status: string;
      cve_id?: string;
      target_scope?: string;
    }>;
    actionRuns: Array<{
      id: string;
      approval_id?: string;
      action_name: string;
      status: string;
      approver?: string;
      error_detail?: string;
      verification_result_json?: Record<string, any>;
      created_at: string;
    }>;
  };
}

export function fetchSoarIncidentLoop(params: {
  incident_id?: string;
  cve_id?: string;
  hostnames?: string;
  ips?: string;
}): Promise<SoarIncidentLoopData> {
  const qs = new URLSearchParams();
  if (params.incident_id) qs.set('incident_id', params.incident_id);
  if (params.cve_id) qs.set('cve_id', params.cve_id);
  if (params.hostnames) qs.set('hostnames', params.hostnames);
  if (params.ips) qs.set('ips', params.ips);
  return fetchJson(`/api/soar/incident-loop?${qs.toString()}`);
}

export function triggerSoarIncidentLoopStageApi(payload: {
  stage: 'discovery' | 'detection' | 'protection';
  incident_id?: string;
  cve_id?: string;
  category?: string;
  target_ip?: string;
  hostname?: string;
}): Promise<{ ok: boolean; stage: string; message: string; result?: any }> {
  return fetchJson('/api/soar/incident-loop/trigger', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

// ================= Command Center V2.0 (5-Layer Executive Dashboard) =================
export interface CommandCenterKpiItem {
  key: string;
  label: string;
  value: number | null;
  display: string;
  unit: string;
  subText: string;
  deltaText: string;
  deltaType: 'up_bad' | 'down_good' | 'flat';
  targetLabel: string;
  formula: string;
  dataSource: string;
  drillAction: string;
  severityTone: 'danger' | 'warn' | 'ok' | 'neutral';
}

export interface CommandCenterRiskDist {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface CommandCenterTrendPoint {
  label: string;
  newCount: number;
  closedCount: number;
  openStock: number;
}

export interface CommandCenterPriorityRisk {
  risk_id: string;
  title: string;
  risk_type: string;
  risk_level: 'critical' | 'high' | 'medium' | 'low';
  priority: 'P0' | 'P1' | 'P2' | 'P3';
  score: number;
  domain: 'network' | 'data' | 'identity';
  domain_label: string;
  asset_uuid: string;
  asset_name: string;
  affected_asset_count: number;
  asset_criticality: string;
  asset_criticality_label: string;
  is_core_asset: boolean;
  internet_exposed: boolean;
  cve_id: string;
  discovered_at: string;
  owner_name: string;
  due_at: string | null;
  overdue: boolean;
  status: string;
  remediation_advice: string;
}

export interface CommandCenterCapabilityDomain {
  key: 'network' | 'data' | 'identity';
  title: string;
  navTab: string;
  riskCount: number;
  coverageRate: number | null;
  metrics: Array<{
    label: string;
    value: string;
    detail: string;
    available: boolean;
    alert?: boolean;
  }>;
}

export interface CommandCenterWorkbenchTask {
  id: string;
  category:
    | 'alert_triage'
    | 'risk_fix'
    | 'overdue_task'
    | 'approval_pending'
    | 'asset_owner'
    | 'data_security'
    | 'incident_response';
  category_label: string;
  priority: 'P0' | 'P1' | 'P2' | 'P3';
  title: string;
  target: string;
  owner: string;
  due_at: string | null;
  overdue: boolean;
  remaining_hours: number | null;
  status: string;
  risk_id?: string;
  incident_id?: string;
  nav_tab: string;
}

export interface CommandCenterV2Response {
  periodStart: string;
  governance: { key: string; label: string; total: number; handled: number; fixed: number }[];
  generatedAt: string;
  granularity: 'day' | 'week' | 'month' | 'quarter';
  kpis: CommandCenterKpiItem[];
  summary_kpis?: Array<{
    key: string;
    label: string;
    display: string;
    badge: string;
    badgeAlert: boolean;
    yoy_text?: string;
    yoy_dir?: 'up' | 'down' | 'flat';
    mom_text?: string;
    mom_dir?: 'up' | 'down' | 'flat';
    good_when_up?: boolean;
    formula: string;
    navTab: string;
  }>;
  rankings?: {
    departments_top: Array<{ dept_name: string; org_name: string; open_issues: number; resolved_issues: number; total_issues: number; overdue_count: number; system_count: number }>;
    systems_top: Array<{ system_name: string; dept_name: string; open_issues: number; resolved_issues: number; total_issues: number; overdue_count: number; djbh_status: string }>;
  };
  total_risk_trend?: Array<{ label: string; total: number; handled: number; unhandled: number }>;
  governance_dimensions?: {
    compliance: OrgAssetTreeResponse['compliance_summary'];
    technical: OrgAssetTreeResponse['tech_summary'];
    systems_matrix: OrgBusinessSystemNode[];
  } | null;
  riskPosture: {
    distribution: Record<'all' | 'network' | 'data' | 'identity', CommandCenterRiskDist>;
    trend: CommandCenterTrendPoint[];
  };
  priorityRisks: CommandCenterPriorityRisk[];
  capabilities: CommandCenterCapabilityDomain[];
  workbench: {
    counts: Record<string, number>;
    tasks: CommandCenterWorkbenchTask[];
  };
}

export function fetchCommandCenterV2(
  granularity: 'day' | 'week' | 'month' | 'quarter' = 'day'
): Promise<CommandCenterV2Response> {
  return fetchJson(`/api/dashboard/command-center-v2?granularity=${encodeURIComponent(granularity)}`);
}

// ================= Security Department Ticket Ingest & Work Order Delegation =================
export interface SecDeptTicketRecord {
  id: string;
  ticket_no: string;
  title: string;
  department: string;
  business_system: string;
  discovery_method: string;
  vuln_type: string;
  requester: string;
  verifier: string;
  assignees: string;
  cc_list: string;
  issued_at: string;
  vuln_count: number;
  source_mode: 'api_push' | 'manual_upload';
  soar_incident_id: string;
  soar_incident_no: string;
  created_at: string;
}

export function fetchSecTicketConfig(): Promise<{
  ingestPath: string;
  ingestToken: string;
  items: SecDeptTicketRecord[];
}> {
  return fetchJson('/api/soar/sec-ticket/config');
}

export function ingestSecDeptTicketApi(payload: {
  ticket_no: string;
  title: string;
  department: string;
  business_system: string;
  discovery_method?: string;
  vuln_type?: string;
  requester?: string;
  verifier?: string;
  assignees?: string;
  cc_list?: string;
  issued_at?: string;
  remediation_advice?: string;
  description?: string;
  source_mode?: 'manual_upload' | 'api_push';
  csv_content?: string;
  items?: Array<{
    vuln_name: string;
    severity?: string;
    vuln_category?: string;
    status?: string;
    host_ip?: string;
    overdue?: string | boolean;
  }>;
}): Promise<{
  ok: boolean;
  incident_id: string;
  incident_no: string;
  work_orders_created: number;
  ticket: SecDeptTicketRecord;
}> {
  return fetchJson('/api/soar/sec-ticket/ingest', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function delegateSoarWorkOrderApi(
  workOrderId: string,
  payload: { owner: string; reason?: string }
): Promise<{ ok: boolean; message: string }> {
  return fetchJson(`/api/soar/work-orders/${encodeURIComponent(workOrderId)}/delegate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

// =========================================================================
// Security Orchestration Center (Unified Work Items, Tasks, Evidence)
// =========================================================================
export type OrchDomain = 'risk_governance' | 'security_incident' | 'rule_protection' | 'data_security';
export type OrchItemType =
  | 'risk_item'
  | 'security_incident'
  | 'detection_finding'
  | 'protection_finding'
  | 'data_security_finding';

export interface OrchLifecycleStage {
  key: string;
  label: string;
  closed?: boolean;
}

export interface OrchWorkItem {
  id: string;
  item_no: string;
  title: string;
  summary: string;
  domain: OrchDomain;
  item_type: OrchItemType;
  severity: 'critical' | 'high' | 'medium' | 'low';
  risk_score: number;
  risk_factors_json: Record<string, any>;
  status: string;
  source_system: string;
  source_ref_type: string;
  source_ref_id: string;
  business_system: string;
  department: string;
  owner: string;
  asset_refs_json: Array<{ asset_uuid?: string; name?: string; ip?: string; port?: string }>;
  domain_payload_json: Record<string, any>;
  linked_soar_incident_id: string;
  sla_due_at: string | null;
  is_overdue: boolean;
  verification_status: string;
  discovered_at: string;
  created_at: string;
  updated_at: string;
  open_task_count?: number;
  evidence_count?: number;
  link_count?: number;
  event_category?: 'intel' | 'netsec' | 'datasec';
  tech_risk_subtype?: string;
}

export interface OrchWorkItemLink {
  id: string;
  source_item_id: string;
  target_item_id: string;
  relation_type: 'merged_into' | 'split_from' | 'escalated_to' | 'related_to';
  note: string;
  actor: string;
  created_at: string;
  source_item_no?: string;
  source_title?: string;
  target_item_no?: string;
  target_title?: string;
}

export interface OrchWorkItemEvidence {
  id: string;
  work_item_id: string;
  evidence_type: string;
  title: string;
  summary: string;
  verified_passed: boolean | null;
  actor: string;
  payload_json: Record<string, any>;
  created_at: string;
}

export interface OrchTask {
  id: string;
  task_no: string;
  work_item_id: string;
  title: string;
  task_type: string;
  department: string;
  role_code: string;
  assignee: string;
  status: 'pending' | 'in_progress' | 'reviewing' | 'completed' | 'rejected';
  priority: string;
  sla_due_at: string | null;
  note: string;
  created_at: string;
  updated_at: string;
}

export interface OrchOverviewResponse {
  kpis: {
    active_items: number;
    high_risk_items: number;
    pending_tasks: number;
    overdue_items: number;
    automation_success_rate: number | null;
    risk_completion_rate: number;
    pending_approvals: number;
    total_action_runs: number;
    running_actions: number;
    failed_actions: number;
  };
  domain_counts: {
    all: number;
    risk_governance: number;
    security_incident: number;
    rule_protection: number;
    data_security: number;
  };
  bucket_counts?: {
    daily: number;
    emergency: number;
    history: number;
  };
  event_category_counts?: {
    all: number;
    intel: number;
    netsec: number;
    datasec: number;
  };
  lifecycles: Record<OrchItemType, OrchLifecycleStage[]>;
}

export interface OrchWorkItemDetailResponse {
  assignment?: { key: string; name: string; role: string | null } | null;
  item: OrchWorkItem;
  lifecycle: OrchLifecycleStage[];
  links: OrchWorkItemLink[];
  evidences: OrchWorkItemEvidence[];
  tasks: OrchTask[];
  soar_work_orders: Array<{
    id: string;
    work_order_no: string;
    hostname: string;
    ip_address: string;
    business_unit: string;
    owner: string;
    component: string;
    status: string;
    note: string;
    created_at: string;
  }>;
  action_runs: Array<Record<string, any>>;
  approvals: Array<Record<string, any>>;
  matched_playbooks: Array<{
    id: string;
    name: string;
    description: string;
    owner: string;
    sla_hours: number;
    enabled: boolean;
  }>;
}

export function fetchOrchOverview(): Promise<OrchOverviewResponse> {
  return fetchJson('/api/orch/overview');
}

export function syncOrchWorkItemsApi(): Promise<{ ok: boolean; synced: Record<string, number>; failures: string[]; total: number }> {
  return fetchJson('/api/orch/sync', { method: 'POST' });
}

export function fetchOrchWorkItems(params?: {
  mine?: boolean;
  bucket?: 'all' | 'daily' | 'emergency' | 'history';
  event_category?: 'all' | 'intel' | 'netsec' | 'datasec';
  offset?: number;
  domain?: string;
  item_type?: string;
  severity?: string;
  status?: string;
  business_system?: string;
  owner?: string;
  q?: string;
}): Promise<{ items: OrchWorkItem[]; total: number; unlinked?: boolean; category_counts?: OrchOverviewResponse['event_category_counts'] }> {
  const qs = new URLSearchParams();
  if (params?.mine) qs.set('mine', '1');
  if (params?.bucket && params.bucket !== 'all') qs.set('bucket', params.bucket);
  if (params?.event_category && params.event_category !== 'all') qs.set('event_category', params.event_category);
  if (params?.offset) qs.set('offset', String(params.offset));
  if (params?.domain && params.domain !== 'all') qs.set('domain', params.domain);
  if (params?.item_type && params.item_type !== 'all') qs.set('item_type', params.item_type);
  if (params?.severity && params.severity !== 'all') qs.set('severity', params.severity);
  if (params?.status && params.status !== 'all') qs.set('status', params.status);
  if (params?.business_system) qs.set('business_system', params.business_system);
  if (params?.owner) qs.set('owner', params.owner);
  if (params?.q) qs.set('q', params.q);
  const s = qs.toString();
  return fetchJson(`/api/orch/work-items${s ? `?${s}` : ''}`);
}

export function createOrchWorkItemApi(payload: {
  title: string;
  summary?: string;
  domain: OrchDomain;
  item_type: OrchItemType;
  severity: 'critical' | 'high' | 'medium' | 'low';
  business_system?: string;
  department?: string;
  owner?: string;
  source_system?: string;
  source_ref_type?: string;
  source_ref_id?: string;
  exposed?: boolean;
  exploitable?: boolean;
}): Promise<{ ok: boolean; item: OrchWorkItem }> {
  return fetchJson('/api/orch/work-items', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchOrchWorkItemDetail(id: string, mine = false): Promise<OrchWorkItemDetailResponse> {
  return fetchJson(`/api/orch/work-items/${encodeURIComponent(id)}${mine ? '?mine=1' : ''}`);
}

export function transitionOrchWorkItemApi(
  id: string,
  payload: { status: string; note?: string }
): Promise<{ ok: boolean; item: OrchWorkItem }> {
  return fetchJson(`/api/orch/work-items/${encodeURIComponent(id)}/status`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function escalateOrchWorkItemApi(
  id: string,
  payload: { reason?: string }
): Promise<{ ok: boolean; origin: OrchWorkItem; incident: OrchWorkItem }> {
  return fetchJson(`/api/orch/work-items/${encodeURIComponent(id)}/escalate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function mergeOrchWorkItemsApi(payload: {
  target_id: string;
  source_ids: string[];
  reason?: string;
}): Promise<{ ok: boolean; target_id: string; merged_count: number }> {
  return fetchJson('/api/orch/work-items/merge', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function splitOrchWorkItemApi(
  id: string,
  payload: { sub_title: string; sub_summary?: string; owner?: string }
): Promise<{ ok: boolean; parent: OrchWorkItem; child: OrchWorkItem }> {
  return fetchJson(`/api/orch/work-items/${encodeURIComponent(id)}/split`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function addOrchEvidenceApi(
  id: string,
  payload: { evidence_type?: string; title: string; summary?: string; verified_passed?: boolean | null }
): Promise<{ ok: boolean; evidence: OrchWorkItemEvidence }> {
  return fetchJson(`/api/orch/work-items/${encodeURIComponent(id)}/evidences`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function createOrchTaskApi(
  workItemId: string,
  payload: { title: string; task_type?: string; department?: string; role_code?: string; assignee?: string; priority?: string; note?: string }
): Promise<{ ok: boolean; task: OrchTask }> {
  return fetchJson(`/api/orch/work-items/${encodeURIComponent(workItemId)}/tasks`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function autoDispatchOrchTaskApi(
  workItemId: string
): Promise<{ ok: boolean; task: OrchTask; assignee: string }> {
  return fetchJson(`/api/orch/work-items/${encodeURIComponent(workItemId)}/auto-dispatch`, {
    method: 'POST',
  });
}

export function submitOrchStageFeedbackApi(
  workItemId: string,
  payload: {
    stage_key: string;
    stage_label: string;
    feedback: string;
    change_ticket_no?: string;
    change_system?: string;
    mark_closed?: boolean;
  }
): Promise<{ ok: boolean; item: OrchWorkItem; record: Record<string, any> }> {
  return fetchJson(`/api/orch/work-items/${encodeURIComponent(workItemId)}/stage-feedback`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateOrchTaskApi(
  taskId: string,
  payload: { status?: OrchTask['status']; assignee?: string; note?: string }
): Promise<{ ok: boolean; task: OrchTask }> {
  return fetchJson(`/api/orch/tasks/${encodeURIComponent(taskId)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

// =========================================================================
// Phase 3-6: Visual DAG Workflows, Decoupled Dispatch, R0-R4 Monitor, Metrics
// =========================================================================
export type WorkflowNodeCategory = 'data' | 'analysis' | 'action' | 'human' | 'control' | 'integration';
export type ActionRiskLevel = 'R0' | 'R1' | 'R2' | 'R3' | 'R4';

export interface WorkflowNode {
  id: string;
  category: WorkflowNodeCategory;
  node_type: string;
  label: string;
  x: number;
  y: number;
  risk_level: ActionRiskLevel;
  config: Record<string, any>;
}

export interface WorkflowEdge {
  id: string;
  source: string;
  target: string;
  condition_label?: string;
}

export interface OrchWorkflow {
  id: string;
  code: string;
  name: string;
  category: string;
  description: string;
  applicable_domains_json: string[];
  applicable_item_types_json: string[];
  min_severity: string;
  version: number;
  status: 'draft' | 'published' | 'disabled';
  approval_policy: string;
  verification_standard: string;
  rollback_strategy: string;
  nodes_json: WorkflowNode[];
  edges_json: WorkflowEdge[];
  run_count: number;
  success_count: number;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface OrchWorkflowRun {
  id: string;
  run_no: string;
  workflow_id: string;
  workflow_name: string;
  workflow_version: number;
  work_item_id: string;
  status: 'running' | 'waiting_approval' | 'waiting_task' | 'blocked' | 'dispatched' | 'simulated' | 'paused' | 'succeeded' | 'failed' | 'rolled_back';
  trigger_mode: string;
  current_node_id: string;
  node_logs_json: Array<{
    node_id: string;
    label: string;
    category: string;
    risk_level: string;
    status: string;
    approval_id?: string;
    action_run_id?: string;
    started_at: string;
    duration_ms: number;
    output: string;
  }>;
  started_by: string;
  started_at: string;
  finished_at: string | null;
}

export interface DispatchDirectoryResponse {
  org_units: Array<{ id: string; code: string; name: string; business_systems_json: string[]; lead_name: string; description: string }>;
  roles: Array<{ id: string; code: string; name: string; tier: string; org_unit_code: string; required_skills_json: string[]; description: string }>;
  staff: Array<{
    id: string;
    username: string;
    display_name: string;
    org_unit_code: string;
    role_codes_json: string[];
    skills_json: string[];
    contact: string;
    status: string;
    account_linked?: boolean;
    account_status?: string | null;
    default_password_hint?: string;
  }>;
  schedules: Array<{ id: string; staff_id: string; role_code: string; org_unit_code: string; staff_name: string; backup_staff_name: string; shift_label: string; escalation_minutes: number; active: boolean }>;
}

export interface AutomationMonitorResponse {
  summary: {
    running_workflows: number;
    waiting_approvals: number;
    succeeded_actions: number;
    failed_actions: number;
    active_connectors: number;
    real_connectors: number;
  };
  workflow_runs: OrchWorkflowRun[];
  action_runs: Array<Record<string, any>>;
  approvals: Array<Record<string, any>>;
  connectors: Array<Record<string, any>>;
  action_catalog: Array<{
    code: string;
    name: string;
    category: string;
    risk_level: ActionRiskLevel;
    connector_type: string;
    idempotent: boolean;
    rollbackable: boolean;
    params_schema: string[];
  }>;
  risk_matrix: Record<ActionRiskLevel, { level: ActionRiskLevel; label: string; approval: string; description: string }>;
}

export interface UnifiedOrchMetricsResponse {
  window: string;
  domains: Record<
    string,
    {
      title: string;
      source: string;
      metrics: Array<{ label: string; value: string | number; unit: string }>;
    }
  >;
}

export function fetchOrchWorkflows(): Promise<{
  items: OrchWorkflow[];
  action_catalog: AutomationMonitorResponse['action_catalog'];
  risk_matrix: AutomationMonitorResponse['risk_matrix'];
}> {
  return fetchJson('/api/orch/workflows');
}

export function saveOrchWorkflowApi(payload: Partial<OrchWorkflow> & { bump_version?: boolean }): Promise<{ ok: boolean; workflow: OrchWorkflow }> {
  return fetchJson('/api/orch/workflows', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function executeOrchWorkflowApi(
  workflowId: string,
  payload: { work_item_id?: string; trigger_mode?: 'manual' | 'auto' | 'test_dry_run' }
): Promise<{ ok: boolean; run: OrchWorkflowRun }> {
  return fetchJson(`/api/orch/workflows/${encodeURIComponent(workflowId)}/execute`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function batchExecuteOrchWorkflowApi(
  workflowId: string,
  payload: { work_item_ids: string[] }
): Promise<{
  ok: boolean;
  run_no: string;
  workflow_name: string;
  dispatched_count: number;
  plan_summary: string;
  results: Array<{ work_item_id: string; item_no: string; title: string; owner: string; stages_assigned: number }>;
}> {
  return fetchJson(`/api/orch/workflows/${encodeURIComponent(workflowId)}/batch-execute`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function resumeOrchWorkflowRunApi(runId: string): Promise<{ ok: boolean; run: OrchWorkflowRun }> {
  return fetchJson(`/api/orch/workflow-runs/${encodeURIComponent(runId)}/resume`, {
    method: 'POST',
  });
}

export function fetchDispatchDirectory(): Promise<DispatchDirectoryResponse> {
  return fetchJson('/api/orch/dispatch/directory');
}

export function saveDispatchStaffApi(payload: {
  username?: string;
  id?: string;
  display_name: string;
  org_unit_code: string;
  role_code?: string;
  role_codes?: string[];
  skills?: string;
  contact?: string;
  is_oncall?: boolean;
  shift_label?: string;
  backup_staff_name?: string;
  escalation_minutes?: number;
}): Promise<{ ok: boolean; staff: any }> {
  return fetchJson('/api/orch/dispatch/staff', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteDispatchStaffApi(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/orch/dispatch/staff/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function toggleDispatchScheduleApi(id: string, active: boolean): Promise<{ ok: boolean; schedule: any }> {
  return fetchJson(`/api/orch/dispatch/schedules/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ active }),
  });
}

export function saveDispatchOrgApi(payload: {
  id?: string;
  name: string;
  code?: string;
  lead_name?: string;
  business_systems?: string;
  description?: string;
}): Promise<{ ok: boolean; org: any }> {
  return fetchJson('/api/orch/dispatch/orgs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function saveDispatchRoleApi(payload: {
  id?: string;
  name: string;
  code?: string;
  tier?: string;
  org_unit_code?: string;
  required_skills?: string;
  description?: string;
}): Promise<{ ok: boolean; role: any }> {
  return fetchJson('/api/orch/dispatch/roles', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function bindDispatchStaffApi(payload: {
  mode: 'org' | 'role';
  target_code: string;
  staff_ids: string[];
}): Promise<{ ok: boolean; count: number }> {
  return fetchJson('/api/orch/dispatch/bind', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function resolveAutoDispatchApi(payload: {
  business_system?: string;
  domain?: string;
  role_code?: string;
  severity?: string;
}): Promise<{
  business_system: string;
  org_unit: { code: string; name: string; lead: string } | null;
  role: { code: string; name: string; tier: string } | null;
  assignee: string;
  backup_assignee: string;
  escalation_minutes: number;
  route_trace: string[];
}> {
  return fetchJson('/api/orch/dispatch/resolve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchAutomationMonitor(): Promise<AutomationMonitorResponse> {
  return fetchJson('/api/orch/automation/monitor');
}

export function fetchUnifiedOrchMetrics(): Promise<UnifiedOrchMetricsResponse> {
  return fetchJson('/api/orch/metrics');
}

export interface OrchImPlatformConfig {
  webhook_url: string;
  app_id: string;
  app_secret: string;
  enabled: boolean;
}

export interface OrchImConfig {
  feishu: OrchImPlatformConfig;
  dingtalk: OrchImPlatformConfig;
  wecom: OrchImPlatformConfig;
}

export function fetchOrchImConfig(): Promise<OrchImConfig> {
  return fetchJson('/api/orch/im-config');
}

export function saveOrchImConfigApi(payload: Partial<OrchImConfig>): Promise<{ ok: boolean; config: OrchImConfig }> {
  return fetchJson('/api/orch/im-config', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function dispatchOrchImGroupApi(
  workItemId: string,
  payload: { platform: 'feishu' | 'dingtalk' | 'wecom'; members: string[]; custom_message?: string }
): Promise<{
  ok: boolean;
  chat_id: string;
  platform: string;
  members: string[];
  delivery: string;
  message: string;
}> {
  return fetchJson(`/api/orch/work-items/${encodeURIComponent(workItemId)}/im-group`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export interface StandardConnectorCategory {
  category: string;
  label: string;
  actions: Array<{ code: string; label: string; risk: string; stage: string }>;
}

export interface AssetCollisionResult {
  cve_id: string;
  vuln_info: { cve_id: string; title: string; vendor: string; product: string; severity: string; cvss_score: number; summary: string } | null;
  affected_versions: Array<{ ecosystem: string; package_name: string; introduced: string; fixed: string }>;
  match_keywords: string[];
  total_assets_scanned: number;
  matched_count: number;
  matched_assets: Array<{
    asset_id: string;
    hostname: string;
    ip: string;
    os: string;
    business_system: string;
    owner: string;
    matched_components: Array<{ name: string; version: string }>;
    confidence: string;
  }>;
  sufficient_to_judge: boolean;
  recommendation: string;
}

export function runOrchSlaCheckApi(): Promise<{
  ok: boolean;
  checked: number;
  approaching_count: number;
  overdue_count: number;
  escalated_count: number;
  reminded_count: number;
  reminders: Array<{ work_item_id: string; item_no: string; title: string; owner: string; is_overdue: boolean; remain_hours: number; action_note: string }>;
}> {
  return fetchJson('/api/orch/sla-check', { method: 'POST' });
}

export interface OrgBusinessSystemNode {
  id: string;
  org_name: string;
  dept_name: string;
  system_name: string;
  system_code: string;
  owner: string;
  djbh_level: '一级' | '二级' | '三级' | '四级' | '未定级';
  djbh_status: 'passed' | 'testing' | 'not_started' | 'expired';
  djbh_cert_date: string;
  djbh_expire_date: string;
  criticality: string;
  description: string;
  host_count: number;
  db_count: number;
  middleware_count: number;
  package_count: number;
  port_count: number;
  high_risk_port_count: number;
  account_count: number;
  djbh_issues?: { total: number; resolved: number; open: number };
  netsec: { total: number; open: number; resolved: number; vulns: number; baselines: number; weak_passwords: number; high_risk_ports: number; acl: number };
  datasec: { total: number; open: number; resolved: number; data_risks: number; audit_events: number };
  high_risk_open?: number;
  high_risk_total?: number;
  overdue_count?: number;
  on_time_fix_rate?: number;
  total_issues: number;
  resolved_issues: number;
  open_issues: number;
  resolve_rate: number;
}

export interface OrgAssetTreeResponse {
  organizations: Array<{
    org_name: string;
    dept_count: number;
    system_count: number;
    djbh_passed: number;
    host_count: number;
    db_count: number;
    high_risk_open?: number;
    overdue_count?: number;
    open_issues: number;
    total_issues: number;
    resolved_issues: number;
    departments: Array<{
      org_name: string;
      dept_name: string;
      system_count: number;
      djbh_passed: number;
      host_count: number;
      db_count: number;
      high_risk_open?: number;
      overdue_count?: number;
      open_issues: number;
      total_issues: number;
      resolved_issues: number;
      systems: OrgBusinessSystemNode[];
    }>;
  }>;
  systems: OrgBusinessSystemNode[];
  compliance_summary: {
    total_systems: number;
    djbh_passed: number;
    djbh_testing: number;
    djbh_not_started: number;
    djbh_pass_rate: number;
    total_issues: number;
    resolved_issues: number;
    open_issues: number;
    resolve_rate: number;
  };
  tech_summary: {
    netsec: { total: number; open: number; resolved: number; vulns: number; baselines: number; weak_passwords: number; high_risk_ports: number; acl: number };
    datasec: { total: number; open: number; resolved: number; data_risks: number; audit_events: number };
  };
}

export interface OrgAssetNodeDetailResponse {
  perspective: 'management' | 'system';
  scope: { org_name: string; dept_name: string; system_name: string };
  management_summary: {
    kpis: {
      systems: { unhandled: number; total: number; rate: number; delta: string };
      djbh: { unhandled: number; passed: number; total: number; rate: number; delta: string };
      open_risks: { unhandled: number; total: number; overdue: number; rate: number; delta: string };
      high_ontime: { unhandled: number; total: number; rate: number; delta: string };
    };
    trend: Array<{ date: string; new_risks: number; closed_risks: number; open_backlog: number }>;
    open_distribution: { djbh: number; netsec: number; datasec: number; total_open: number };
  };
  systems: OrgBusinessSystemNode[];
  hosts: Array<Record<string, any>>;
  databases: Array<Record<string, any>>;
  middlewares: Array<{ name: string; version: string; host: string; ip: string; system: string }>;
  packages: Array<{ name: string; version: string; host: string; ip: string; system: string }>;
  ports: Array<{ port: string; protocol: string; host: string; ip: string; high_risk: boolean; service: string }>;
  accounts: Array<{ account: string; type: string; privilege: string; target: string; status: string }>;
  risks_djbh: Array<{ id: string; item_no: string; title: string; severity: string; status: string; is_closed: boolean; owner: string; source: string; pillar: string; subtype: string; updated_at: string; work_item_id: string | null; verification_status?: string }>;
  risks_netsec: Array<{ id: string; item_no: string; title: string; severity: string; status: string; is_closed: boolean; owner: string; source: string; pillar?: string; subtype: string; updated_at: string; work_item_id: string | null; verification_status?: string }>;
  risks_datasec: Array<{ id: string; item_no: string; title: string; severity: string; status: string; is_closed: boolean; owner: string; source: string; pillar?: string; subtype: string; updated_at: string; work_item_id: string | null; verification_status?: string }>;
  work_items: OrchWorkItem[];
}

export function dispatchSystemRiskToOpsApi(payload: {
  title: string;
  pillar: string;
  subtype?: string;
  severity?: string;
  system_name?: string;
  dept_name?: string;
  owner?: string;
}): Promise<{ ok: boolean; item: OrchWorkItem }> {
  return fetchJson('/api/assets/org-tree/dispatch-risk', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchOrgAssetTree(): Promise<OrgAssetTreeResponse> {
  return fetchJson('/api/assets/org-tree');
}

export function fetchOrgAssetNodeDetail(params?: {
  org_name?: string;
  dept_name?: string;
  system_name?: string;
}): Promise<OrgAssetNodeDetailResponse> {
  const qs = new URLSearchParams();
  if (params?.org_name) qs.set('org_name', params.org_name);
  if (params?.dept_name) qs.set('dept_name', params.dept_name);
  if (params?.system_name) qs.set('system_name', params.system_name);
  const s = qs.toString();
  return fetchJson(`/api/assets/org-tree/detail${s ? `?${s}` : ''}`);
}

export function upsertOrgBusinessSystemApi(payload: {
  id?: string;
  org_name: string;
  dept_name: string;
  system_name: string;
  system_code?: string;
  owner?: string;
  djbh_level?: string;
  djbh_status?: string;
  djbh_cert_date?: string;
  djbh_expire_date?: string;
  criticality?: string;
  description?: string;
}): Promise<{ ok: boolean; system: OrgBusinessSystemNode }> {
  return fetchJson('/api/assets/org-tree/systems', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteOrgBusinessSystemApi(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/assets/org-tree/systems/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchStandardConnectorCatalog(): Promise<{ categories: StandardConnectorCategory[] }> {
  return fetchJson('/api/orch/connectors/catalog');
}

export function collideWorkItemAssetsApi(workItemId: string): Promise<AssetCollisionResult> {
  return fetchJson(`/api/orch/work-items/${encodeURIComponent(workItemId)}/collide-assets`, {
    method: 'POST',
  });
}

export function executeStandardConnectorActionApi(payload: {
  work_item_id: string;
  connector_category: string;
  action_code: string;
  target?: string;
  params?: Record<string, any>;
}): Promise<{
  ok: boolean;
  run_id: string;
  receipt_id?: string;
  receipt?: {
    receipt_id: string;
    execution_mode: string;
    adapter_mode: string;
    endpoint_used: string | null;
    http_status: number | null;
    latency_ms: number;
    response_excerpt: string | null;
    status: string;
    executed_at: string;
  };
  connector_label: string;
  action_label: string;
  risk_level: string;
  adapter_mode: string;
  status: string;
  latency_ms: number;
  summary: string;
}> {
  return fetchJson('/api/orch/connectors/execute', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export type InventoryKind = 'hosts' | 'databases' | 'websites';
export type InventoryFields = Record<string, string>;
export interface InventoryRisk {
  asset_uuid: string;
  asset_name: string;
  risk_level: 'critical' | 'high' | 'medium' | 'low';
  risk_id: string;
  title: string;
}

export function fetchInventoryDetails(kind: InventoryKind) {
  return fetchJson<{
    canEdit: boolean;
    details: { id: string; fields: InventoryFields }[];
    risks: InventoryRisk[];
  }>(`/api/asset-platform/inventory/${kind}`);
}

export function saveInventory(kind: InventoryKind, rows: InventoryFields[], id?: string, source = 'manual') {
  const body = JSON.stringify({ rows, id, source });
  if (new Blob([body]).size > 1024 * 1024) throw new Error('解析后数据超过 1 MB，请拆分后导入');
  return fetchJson<{ count: number }>(`/api/asset-platform/inventory/${kind}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body,
  });
}

export function resolveRiskWorkItem(id: string) {
  return fetchJson<{ number: string; archived: boolean }>(
    `/api/orch/risks/${encodeURIComponent(id)}/work-item`, { method: 'POST' }
  );
}
