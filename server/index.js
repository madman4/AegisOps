import { inventoryDetails, saveInventory } from './services/assetInventory.js';
import express from 'express';
import cors from 'cors';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { initSchema, pool, waitForDatabase } from './db.js';
import { getCommandCenterV2Data } from './services/commandCenterV2.js';
import {
  addWorkItemEvidence,
  autoDispatchWorkItemTask,
  createOrchTask,
  createWorkItem,
  dispatchImWarGroup,
  escalateWorkItemToIncident,
  getImWebhookConfig,
  getOrchestrationOverview,
  getWorkItemDetail,
  listWorkItems,
  mergeWorkItems,
  runOrchSlaWatchdog,
  saveImWebhookConfig,
  splitWorkItem,
  submitWorkItemStageFeedback,
  syncWorkItemsFromDomains,
  resolveRiskWorkItem,
  transitionWorkItemStatus,
  updateOrchTask,
} from './services/orchestrationEngine.js';
import {
  batchExecuteWorkflow,
  bindStaffMembers,
  deleteOrchStaffMember,
  ensureDefaultDispatchDirectory,
  executeWorkflowRun,
  getAutomationMonitorData,
  getDispatchDirectory,
  getUnifiedOrchMetrics,
  listWorkflows,
  resolveAutoDispatch,
  resumeWorkflowRun,
  saveOrchOrgUnit,
  saveOrchRole,
  saveOrchStaffMember,
  saveWorkflow,
  toggleOrchSchedule,
  getActiveRoleOwnerMap,
} from './services/workflowDispatchEngine.js';
import {
  collideWorkItemWithAssets,
  executeStandardConnectorAction,
  getStandardConnectorCatalog,
} from './services/standardConnectorAdapter.js';
import {
  deleteBusinessSystem,
  dispatchSystemRiskToOps,
  getOrgAssetNodeDetail,
  getOrgAssetTree,
  upsertBusinessSystem,
} from './services/orgAssetTreeEngine.js';
import { ensureDefaultSyncSources, triggerSync } from './sync/runSync.js';
import {
  dispatchToChannel,
  runAllEnabledSubscriptionsDispatch,
  runSubscriptionDispatch,
} from './services/alertEngine.js';
import { generateSecurityRule, validateAndTestSecurityRule } from './services/aiRuleEngine.js';
import {
  analyzeHotspotWithAi,
  broadcastHotIntelEvent,
  buildDailyIntelBrief,
  buildIntelLlmsTxt,
  buildIntelRssXml,
  clearHotRankCache,
  clusterIntelEvents,
  createMediaFeed,
  dedupeArticles,
  deleteMediaFeed,
  ensureDefaultMediaFeedsAndSettings,
  ENTERPRISE_COMPONENT_GROUPS,
  getHotEnterpriseRankings,
  getHotIntelSettings,
  getLastHotIntelRefreshAt,
  getMediaFeeds,
  getPocIndex,
  getSrcIntelFeed,
  getVulnDynamicsFeed,
  getVulnHotBrief,
  getVulnHotBriefArchive,
  getVulnHotItems,
  getVulnHotTopics,
  INTEL_MEDIA_FEEDS,
  recordHotspotClick,
  refreshHotIntelFeeds,
  registerUnifiedIntelCycleRunner,
  rescheduleHotIntelAutoRefresh,
  saveHotIntelSettings,
  subscribeHotIntelStream,
  updateMediaFeed,
} from './services/hotIntelEngine.js';
import { extractExactCveId, fetchAndIngestLiveCve } from './services/liveCveLookup.js';
import {
  applyAiClassificationSuggestions,
  applyApiDynamicTransform,
  applyClassificationTemplate,
  cloneClassificationTask,
  createAuditRule,
  createClassificationCategory,
  createClassificationRule,
  createClassificationTask,
  createMaskingPolicy,
  createStaticMaskingJob,
  deleteClassificationCategory,
  deleteClassificationRule,
  deleteClassificationTask,
  pauseClassificationTask,
  updateClassificationTask,
  deleteMaskingPolicy,
  deleteStaticMaskingJob,
  getClassificationTemplates,
  getDataSecurityOverview,
  ingestAuditLog,
  listAuditRules,
  listBaselines,
  listCatalog,
  listClassificationCategories,
  listClassificationRules,
  listClassificationTasks,
  listDataAssets,
  listLineage,
  listMaskingPolicies,
  listRiskEvents,
  listStaticMaskingJobs,
  listUnifiedAuditEvents,
  reviseAssetClassification,
  runAiClassificationScan,
  runClassificationTask,
  runStaticMaskingJob,
  seedAndDiscoverDataSecurity,
  testClassificationRule,
  toggleAuditRule,
  toggleClassificationRule,
  toggleMaskingPolicy,
  updateClassificationRule,
  updateMaskingPolicy,
  updateRiskEventStatus,
} from './services/dataSecurityEngine.js';
import {
  createKmsKey,
  createKmsProvider,
  deleteKmsProvider,
  executeKmsColumnCrypto,
  listKmsKeys,
  listKmsProviders,
  rotateKmsKey,
  testKmsProvider,
  updateKmsProvider,
} from './services/kmsService.js';
import {
  addAssetRelation,
  getExposureManagementOverview,
  getUnifiedAssetGraph,
  listUnifiedAssets,
  listUnifiedIdentities,
  mergeUnifiedAssets,
  syncUnifiedAssetsAndIdentities,
  updateUnifiedAssetMetadata,
} from './services/unifiedAssetEngine.js';
import {
  SCORING_MODEL_SPEC,
  getUnifiedRiskDetail,
  listUnifiedRisks,
  recalculateUnifiedRisks,
  updateRiskStatus,
} from './services/riskEngine.js';
import {
  autoCorrelateAlerts,
  compensateWorkflowRun,
  decideApproval,
  getAlertWorkbench,
  getAttackCoverageMatrix,
  getControlledAutomationConfig,
  getOpsMetrics,
  getUnifiedInboxTodos,
  ingestUnifiedAlert,
  listApprovals,
  listPlatformAuditLogs,
  listUnifiedAlerts,
  recordPlatformAudit,
  requestWorkflowAction,
  rollbackWorkflowRun,
  saveControlledAutomationConfig,
  syncUnifiedAlerts,
  testControlledEndpoint,
  triageUnifiedAlert,
  verifyAlertAttackStopped,
} from './services/governanceEngine.js';
import {
  checkPolicyConflicts,
  createUnifiedConnector,
  deleteUnifiedConnector,
  healthCheckConnector,
  listUnifiedConnectors,
  normalizeDefenseRuleClasses,
  reclaimExpiredPolicies,
  runIntelAssetRiskCollision,
  runPolicyCanary,
  syncUnifiedConnectors,
  verifyPolicyReadback,
} from './services/p1ConnectorPolicyEngine.js';
import {
  listCopilotHistory,
  runCopilotAnalysis,
} from './services/p2CopilotEngine.js';
import {
  batchIngestPlatformHosts,
  batchTagAssets,
  createAssetIntegration,
  createPlatformDatabase,
  createPlatformHost,
  createPlatformWebsite,
  deleteAssetBusinessProfile,
  deleteAssetIntegration,
  deletePlatformDatabase,
  deletePlatformHost,
  deletePlatformWebsite,
  discoverRootDomainWebsites,
  ingestOpenAgentHeartbeat,
  listAssetBusinessProfiles,
  listAssetIntegrations,
  listPlatformDatabases,
  listPlatformHosts,
  listPlatformWebsites,
  previewAutoMapHosts,
  renderHostCollectionScript,
  scanAssetTarget,
  scanPlatformDatabase,
  scanPlatformWebsite,
  seedDefaultPlatformAssets,
  syncAssetIntegration,
  updatePlatformDatabase,
  updatePlatformHost,
  updatePlatformWebsite,
  upsertAssetBusinessProfile,
} from './services/assetPlatformEngine.js';
import {
  deleteAttackSurfaceFinding,
  ingestAttackSurfaceFindings,
  listAttackSurfaceFindings,
  syncEdrVulnsToUnifiedTable,
  updateAttackSurfaceFindingStatus,
} from './services/attackSurfaceEngine.js';
import {
  createEventSource,
  deleteEventSource,
  deleteSecurityEvent,
  ingestSecurityEvents,
  listEventSources,
  listSecurityEvents,
  seedDefaultSecurityEventData,
  testEventSource,
  updateEventSource,
  updateSecurityEvent,
} from './services/securityEventsEngine.js';
import {
  createDefenseConnector,
  createDefenseRule,
  deleteDefenseConnector,
  deleteDefenseRule,
  dispatchDefenseRules,
  ensureDefenseRulesLifecycleSeed,
  exportDefenseRules,
  listDefenseConnectors,
  listDefenseRulesOverview,
  seedDefaultDefenseRulesData,
  syncDefenseRulesFromAiStudio,
  testDefenseConnector,
  updateDefenseConnector,
  updateDefenseRule,
} from './services/defenseRulesEngine.js';
import {
  decommissionBusinessSystem,
  getAclAuditOverview,
  importAndAuditFirewallPolicies,
  restoreBusinessSystem,
  runFullPolicyAudit,
  triggerAssetChangeAclAudit,
  updateAclAlertStatus,
} from './services/aclAuditEngine.js';
import {
  abortStaticMaskingRun,
  createEnhancedStaticMaskingJob,
  createMaskingTemplate,
  deleteMaskingTemplate,
  ensureMaskingTemplatesSeed,
  execDynamicDatamask,
  getStaticMaskingRunCsv,
  listDynamicMaskingLogs,
  listMaskingTemplates,
  listStaticMaskingRuns,
  MASKING_ALGO_CATALOG,
  runEnhancedStaticMaskingJob,
  toggleStaticMaskingJob,
} from './services/dataMaskingEngine.js';
import {
  assertSafeOutboundUrl,
  decryptSecret,
  encryptSecret,
  isValidHttpUrl,
  maskAlertConfig,
  maskSecret,
  requireAdminAuth,
} from './services/securityGuard.js';
import {
  consumeCaptcha,
  createCaptcha,
  createSession,
  ensureDefaultAdmin,
  getClientMeta,
  getSessionUser,
  hashPassword,
  MODULE_CATALOG,
  normalizeAllowedModules,
  recordLoginAudit,
  revokeSession,
  ROLE_PRESETS,
  sanitizeUser,
  verifyPassword,
} from './services/authService.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3001;

const ALLOWED_ORIGINS = (process.env.CORS_ORIGINS || 'http://localhost:8080,http://127.0.0.1:8080,http://localhost:5173')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin || ALLOWED_ORIGINS.includes(origin)) return cb(null, true);
      return cb(new Error('CORS origin not allowed'));
    },
  })
);
app.use(express.json({ limit: '1mb' }));

// Built-in HTTP gzip/brotli response compression for JSON payloads (> 1KB)
app.use((req, res, next) => {
  const acceptEncoding = String(req.headers['accept-encoding'] || '');
  if (!acceptEncoding || req.path.endsWith('/stream')) return next();
  const useBr = /\bbr\b/i.test(acceptEncoding);
  const useGzip = !useBr && /\bgzip\b/i.test(acceptEncoding);
  if (!useBr && !useGzip) return next();

  const origJson = res.json.bind(res);
  res.json = (body) => {
    if (res.headersSent) return res;
    const raw = Buffer.from(JSON.stringify(body), 'utf8');
    if (raw.length < 1024) {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      return res.send(raw);
    }
    try {
      const compressed = useBr
        ? zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } })
        : zlib.gzipSync(raw, { level: 6 });
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Encoding', useBr ? 'br' : 'gzip');
      res.setHeader('Vary', 'Accept-Encoding');
      res.setHeader('Content-Length', String(compressed.length));
      return res.end(compressed);
    } catch {
      return origJson(body);
    }
  };
  return next();
});

// Auto-invalidate short-lived read caches when any mutating API call succeeds
const commandCenterV2Cache = new Map();
const COMMAND_CENTER_TTL_MS = 30 * 1000;
const vendorsCache = new Map();
const VENDORS_CACHE_TTL_MS = 120 * 1000;

app.use('/api', (req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
    res.on('finish', () => {
      if (res.statusCode < 400) {
        commandCenterV2Cache.clear();
        if (req.path.startsWith('/sync')) vendorsCache.clear();
      }
    });
  }
  next();
});

async function getAnchorDate() {
  const todayIso = new Date().toISOString().slice(0, 10);
  // Pick the latest complete published day (>= 20 CVEs) so partial UTC midnight snapshots don't yield 0-count daily cards/Venn
  const { rows } = await pool.query(
    `SELECT published_date AS max_date
     FROM vulnerabilities
     WHERE published_date <= $1
     GROUP BY published_date
     HAVING COUNT(*) >= 20
     ORDER BY published_date DESC
     LIMIT 1`,
    [todayIso]
  );
  return rows[0]?.max_date || todayIso;
}

function shiftDate(isoDate, deltaDays) {
  const d = new Date(`${isoDate}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + deltaDays);
  return d.toISOString().slice(0, 10);
}

async function getRangeConfig(range) {
  const anchor = await getAnchorDate();
  const calYear = parseInt(anchor.slice(0, 4), 10) || 2026;
  const calMonth = anchor.slice(0, 7); // e.g. '2026-12'
  const yearStart = `${calYear}-01-01`;
  const monthStart = `${calMonth}-01`;
  const prevYearStart = `${calYear - 1}-01-01`;
  const prevYearEnd = `${calYear - 1}${anchor.slice(4)}`;
  const elapsedDays = Math.max(
    1,
    Math.floor((new Date(`${anchor}T00:00:00Z`).getTime() - new Date(`${yearStart}T00:00:00Z`).getTime()) / 86400000) + 1
  );

  const validRange = ['day', 'week', 'month', 'quarter', 'year'].includes(range) ? range : 'year';
  const dynamicStartMap = {
    day: anchor,
    week: shiftDate(anchor, -6),
    month: shiftDate(anchor, -29),
    quarter: shiftDate(anchor, -89),
    year: yearStart,
  };
  const dynamicLabelMap = {
    day: '当日 (24小时)',
    week: '近 7 天',
    month: '近 30 天',
    quarter: '近 90 天 (季度)',
    year: `${calYear} 自然年`,
  };
  const bucketLabels = {
    day: '按日维度 (1999-2026 全量)',
    week: '按周维度 (1999-2026 全量)',
    month: '按月维度 (1999-2026 全量)',
    quarter: '按季度维度 (1999-2026 全量)',
    year: '按年度维度 (1999-2026 全量)',
  };

  return {
    range: validRange,
    label: bucketLabels[validRange],
    calendarYear: calYear,
    calendarMonth: calMonth,
    monthStart,
    days: elapsedDays,
    startDate: yearStart,
    prevStartDate: prevYearStart,
    prevEndDate: prevYearEnd,
    dynamicStartDate: dynamicStartMap[validRange],
    dynamicLabel: dynamicLabelMap[validRange],
    bucket: validRange,
    anchor,
  };
}

function buildRingBreakdown(rows) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  let total = 0;
  for (const r of rows) {
    const c = Number(r.c);
    if (counts[r.severity] !== undefined) counts[r.severity] = c;
    total += c;
  }
  return {
    total,
    breakdown: [
      { key: 'CRITICAL', name: '超危', count: counts.CRITICAL, pct: total ? Math.round((counts.CRITICAL / total) * 100) : 0 },
      { key: 'HIGH', name: '高危', count: counts.HIGH, pct: total ? Math.round((counts.HIGH / total) * 100) : 0 },
      { key: 'MEDIUM', name: '中危', count: counts.MEDIUM, pct: total ? Math.round((counts.MEDIUM / total) * 100) : 0 },
      { key: 'LOW', name: '低危', count: counts.LOW, pct: total ? Math.round((counts.LOW / total) * 100) : 0 },
    ],
  };
}

// Health check
app.get('/api/health', async (_req, res) => {
  try {
    const { rows } = await pool.query('SELECT NOW() AS now, (SELECT COUNT(*)::int FROM vulnerabilities) AS vuln_count');
    res.json({ status: 'ok', database: 'PostgreSQL 16', ...rows[0] });
  } catch (err) {
    res.status(500).json({ status: 'error', error: err.message });
  }
});

// Real-time System Metrics (CPU, Memory, PG Storage Size, Online Users)
let prevCpuSnap = os.cpus().map((c) => ({ ...c.times }));
function sampleCpuPercent() {
  const cur = os.cpus();
  let idleDelta = 0;
  let totalDelta = 0;
  for (let i = 0; i < cur.length; i++) {
    const prev = prevCpuSnap[i] || cur[i].times;
    const now = cur[i].times;
    const idle = now.idle - prev.idle;
    const total =
      (now.user - prev.user) +
      (now.nice - prev.nice) +
      (now.sys - prev.sys) +
      (now.irq - prev.irq) +
      idle;
    idleDelta += idle;
    totalDelta += total;
  }
  prevCpuSnap = cur.map((c) => ({ ...c.times }));
  if (totalDelta <= 0) {
    const load1 = os.loadavg()[0] || 0;
    return Math.min(100, Math.max(1, Math.round((load1 / Math.max(1, cur.length)) * 100)));
  }
  return Math.min(100, Math.max(0, Math.round(((totalDelta - idleDelta) / totalDelta) * 100)));
}

const activeVisitors = new Map();
app.get('/api/system/metrics', async (req, res, next) => {
  try {
    const { ip } = getClientMeta(req);
    const nowMs = Date.now();
    activeVisitors.set(ip, nowMs);
    for (const [k, ts] of activeVisitors.entries()) {
      if (nowMs - ts > 120000) activeVisitors.delete(k);
    }

    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = totalMem - freeMem;
    const memPct = Math.round((usedMem / totalMem) * 100);
    const cpuPct = sampleCpuPercent();

    const { rows } = await pool.query(`
      SELECT
        pg_size_pretty(pg_database_size(current_database())) AS db_size,
        pg_database_size(current_database())::bigint AS db_bytes,
        (SELECT COUNT(DISTINCT user_id)::int FROM user_sessions WHERE expires_at > NOW()) AS logged_in_users
    `);
    const row = rows[0] || {};
    const onlineUsers = Math.max(row.logged_in_users || 0, activeVisitors.size, 1);

    res.json({
      cpuPct,
      memPct,
      memUsedGb: +(usedMem / 1073741824).toFixed(1),
      memTotalGb: +(totalMem / 1073741824).toFixed(1),
      dbSize: row.db_size || '0 MB',
      onlineUsers,
    });
  } catch (err) {
    next(err);
  }
});

// 1. Dashboard Analytics (with 120s in-memory TTL cache to avoid repeated 424k-row aggregations)
const dashboardCache = new Map();
const DASHBOARD_CACHE_TTL_MS = 30 * 60 * 1000; // 30m (explicitly invalidated on sync)

app.get('/api/dashboard', async (req, res, next) => {
  try {
    const rangeKey = String(req.query.range || 'month');
    const cached = dashboardCache.get(rangeKey);
    if (cached && Date.now() - cached.ts < DASHBOARD_CACHE_TTL_MS) {
      return res.json(cached.data);
    }
    const cfg = await getRangeConfig(rangeKey);

    const { rows: [agg] } = await pool.query(
      `SELECT
        COUNT(*)::int AS total_all,
        COUNT(*) FILTER (WHERE published_date >= $1)::int AS period_new,
        COUNT(*) FILTER (WHERE published_date BETWEEN $2 AND $3)::int AS prev_period_new,
        COUNT(*) FILTER (WHERE published_date >= $1 AND severity IN ('CRITICAL','HIGH'))::int AS period_high_crit,
        COUNT(*) FILTER (WHERE published_date BETWEEN $2 AND $3 AND severity IN ('CRITICAL','HIGH'))::int AS prev_high_crit,
        COUNT(*) FILTER (WHERE published_date = $4 AND severity IN ('CRITICAL','HIGH'))::int AS today_high_crit,
        COUNT(*) FILTER (WHERE updated_date >= $1)::int AS period_updated,
        COUNT(*) FILTER (WHERE updated_date BETWEEN $2 AND $3)::int AS prev_updated,
        COUNT(*) FILTER (WHERE updated_date = $4)::int AS today_updated,
        COUNT(*) FILTER (WHERE published_date >= $1 AND is_kev = 1)::int AS period_kev,
        COUNT(*) FILTER (WHERE is_kev = 1)::int AS total_kev,
        COUNT(*) FILTER (WHERE published_date >= $1 AND has_public_exploit = 1)::int AS period_exploitable
      FROM vulnerabilities`,
      [cfg.startDate, cfg.prevStartDate, cfg.prevEndDate, cfg.anchor]
    );

    const totalAll = agg.total_all;
    const periodNew = agg.period_new;
    const prevPeriodNew = agg.prev_period_new;
    const periodHighCrit = agg.period_high_crit;
    const prevHighCrit = agg.prev_high_crit;
    const todayHighCrit = agg.today_high_crit;
    const periodUpdated = agg.period_updated;
    const prevUpdated = agg.prev_updated;
    const todayUpdated = agg.today_updated;
    const periodKev = agg.period_kev;
    const totalKev = agg.total_kev;
    const periodExploitable = agg.period_exploitable;

    const calcDelta = (curr, prev) => (!prev ? (curr > 0 ? 100 : 0) : +(((curr - prev) / prev) * 100).toFixed(1));

    // Venn diagram — follows dynamic selected time range (day / week / month / quarter / year)
    const { rows: vennRows } = await pool.query(
      `SELECT is_solvable, has_public_exploit, is_remotely_exploitable, COUNT(*)::int AS c
       FROM vulnerabilities WHERE published_date >= $1
       GROUP BY is_solvable, has_public_exploit, is_remotely_exploitable`,
      [cfg.dynamicStartDate]
    );
    const venn = {
      onlySolvable: 0, onlyExploit: 0, onlyRemote: 0,
      solvableAndExploit: 0, solvableAndRemote: 0, exploitAndRemote: 0, allThree: 0,
      totalSolvable: 0, totalExploit: 0, totalRemote: 0,
    };
    for (const r of vennRows) {
      const s = !!r.is_solvable, e = !!r.has_public_exploit, rem = !!r.is_remotely_exploitable;
      if (s) venn.totalSolvable += r.c;
      if (e) venn.totalExploit += r.c;
      if (rem) venn.totalRemote += r.c;
      if (s && e && rem) venn.allThree += r.c;
      else if (s && e && !rem) venn.solvableAndExploit += r.c;
      else if (s && !e && rem) venn.solvableAndRemote += r.c;
      else if (!s && e && rem) venn.exploitAndRemote += r.c;
      else if (s && !e && !rem) venn.onlySolvable += r.c;
      else if (!s && e && !rem) venn.onlyExploit += r.c;
      else if (!s && !e && rem) venn.onlyRemote += r.c;
    }

    // Priority report — FIXED to current natural month (每月固定)
    const { rows: priorityReport } = await pool.query(
      `SELECT cve_id, avd_id, title, severity, cvss_v3_score, epss_score, is_kev, exploit_maturity, vendor, product, published_date, poc_count
       FROM vulnerabilities WHERE published_date >= $1
       ORDER BY is_kev DESC, has_public_exploit DESC, cvss_v3_score DESC NULLS LAST, epss_score DESC
       LIMIT 6`,
      [cfg.monthStart]
    );

    // Overview 3 rings — follow dynamic selected time range
    const [preNvdRes, newRingRes, updRingRes] = await Promise.all([
      pool.query(`SELECT severity, COUNT(*)::int AS c FROM vulnerabilities WHERE state = 'PRE_NVD' AND published_date >= $1 GROUP BY severity`, [cfg.dynamicStartDate]),
      pool.query(`SELECT severity, COUNT(*)::int AS c FROM vulnerabilities WHERE published_date >= $1 GROUP BY severity`, [cfg.dynamicStartDate]),
      pool.query(`SELECT severity, COUNT(*)::int AS c FROM vulnerabilities WHERE updated_date >= $1 GROUP BY severity`, [cfg.dynamicStartDate]),
    ]);

    // Trend series (PostgreSQL bucket expressions strictly matching day / week / month / quarter / year)
    let bucketExpr, updBucketExpr;
    if (cfg.bucket === 'day') {
      bucketExpr = 'published_date';
      updBucketExpr = 'updated_date';
    } else if (cfg.bucket === 'week') {
      bucketExpr = `to_char(published_date::date, 'IYYY-"W"IW')`;
      updBucketExpr = `to_char(updated_date::date, 'IYYY-"W"IW')`;
    } else if (cfg.bucket === 'month') {
      bucketExpr = `substring(published_date from 1 for 7)`;
      updBucketExpr = `substring(updated_date from 1 for 7)`;
    } else if (cfg.bucket === 'quarter') {
      bucketExpr = `to_char(published_date::date, 'YYYY-"Q"Q')`;
      updBucketExpr = `to_char(updated_date::date, 'YYYY-"Q"Q')`;
    } else {
      bucketExpr = `substring(published_date from 1 for 4)`;
      updBucketExpr = `substring(updated_date from 1 for 4)`;
    }

    // Query ALL real records across ALL valid historical periods (1999 - today)
    const todayIso = new Date().toISOString().slice(0, 10);
    const [pubTrendRes, updTrendRes] = await Promise.all([
      pool.query(
        `SELECT ${bucketExpr} AS bucket,
          COUNT(*)::int AS "totalNew",
          SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END)::int AS critical,
          SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END)::int AS high,
          SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END)::int AS medium,
          SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END)::int AS low,
          SUM(CASE WHEN severity IN ('CRITICAL','HIGH') THEN 1 ELSE 0 END)::int AS "highCritical",
          SUM(CASE WHEN has_public_exploit = 1 THEN 1 ELSE 0 END)::int AS exploitable
         FROM vulnerabilities
         WHERE published_date >= '1999-01-01' AND published_date <= $1
         GROUP BY bucket ORDER BY bucket ASC`,
        [todayIso]
      ),
      pool.query(
        `SELECT ${updBucketExpr} AS bucket, COUNT(*)::int AS "totalUpdated"
         FROM vulnerabilities
         WHERE updated_date >= '1999-01-01' AND updated_date <= $1
         GROUP BY bucket ORDER BY bucket ASC`,
        [todayIso]
      ),
    ]);

    const updMap = new Map(updTrendRes.rows.map((r) => [r.bucket, r.totalUpdated]));
    const pubMap = new Map(pubTrendRes.rows.map((r) => [r.bucket, r]));
    const bucketSet = new Set([...pubTrendRes.rows.map((r) => r.bucket), ...updTrendRes.rows.map((r) => r.bucket)]);
    const trendSeries = Array.from(bucketSet)
      .sort()
      .map((b) => {
        const p = pubMap.get(b) || { totalNew: 0, critical: 0, high: 0, medium: 0, low: 0, highCritical: 0, exploitable: 0 };
        return {
          label: b,
          totalNew: p.totalNew,
          totalUpdated: updMap.get(b) || 0,
          critical: p.critical,
          high: p.high,
          medium: p.medium,
          low: p.low,
          highCritical: p.highCritical,
          exploitable: p.exploitable,
        };
      });

    // Multi-metric dimension charts — strictly ordered so colors always match risk severity
    const [cvssV3Res, cvssV2Res, epssRes, pocRes, cweRes, ecoRes] = await Promise.all([
      pool.query(
        `SELECT name, COUNT(*)::int AS value FROM (
           SELECT CASE
             WHEN cvss_v3_score >= 9.0 THEN '9.0 - 10.0 (超危)'
             WHEN cvss_v3_score >= 7.0 THEN '7.0 - 8.9 (高危)'
             WHEN cvss_v3_score >= 4.0 THEN '4.0 - 6.9 (中危)'
             WHEN cvss_v3_score >= 0.0 THEN '0.0 - 3.9 (低危)'
             ELSE '暂无 V3 评分' END AS name,
             CASE
             WHEN cvss_v3_score >= 9.0 THEN 1
             WHEN cvss_v3_score >= 7.0 THEN 2
             WHEN cvss_v3_score >= 4.0 THEN 3
             WHEN cvss_v3_score >= 0.0 THEN 4
             ELSE 5 END AS ord
           FROM vulnerabilities WHERE published_date >= $1
         ) t GROUP BY name, ord ORDER BY ord ASC`,
        [cfg.dynamicStartDate]
      ),
      pool.query(
        `SELECT name, COUNT(*)::int AS value FROM (
           SELECT CASE
             WHEN cvss_v2_score >= 7.0 THEN '7.0 - 10.0 (高危)'
             WHEN cvss_v2_score >= 4.0 THEN '4.0 - 6.9 (中危)'
             WHEN cvss_v2_score >= 0.0 THEN '0.0 - 3.9 (低危)'
             ELSE '无 V2 评分' END AS name,
             CASE
             WHEN cvss_v2_score >= 7.0 THEN 1
             WHEN cvss_v2_score >= 4.0 THEN 2
             WHEN cvss_v2_score >= 0.0 THEN 3
             ELSE 4 END AS ord
           FROM vulnerabilities WHERE published_date >= $1
         ) t GROUP BY name, ord ORDER BY ord ASC`,
        [cfg.dynamicStartDate]
      ),
      pool.query(
        `SELECT name, COUNT(*)::int AS value FROM (
           SELECT CASE
             WHEN epss_score >= 0.7 THEN '极高概率 (≥70%)'
             WHEN epss_score >= 0.3 THEN '高概率 (30%-70%)'
             WHEN epss_score >= 0.1 THEN '中概率 (10%-30%)'
             ELSE '低概率 (<10%)' END AS name,
             CASE
             WHEN epss_score >= 0.7 THEN 1
             WHEN epss_score >= 0.3 THEN 2
             WHEN epss_score >= 0.1 THEN 3
             ELSE 4 END AS ord
           FROM vulnerabilities WHERE published_date >= $1
         ) t GROUP BY name, ord ORDER BY ord ASC`,
        [cfg.dynamicStartDate]
      ),
      pool.query(
        `SELECT name, COUNT(*)::int AS value FROM (
           SELECT CASE
             WHEN is_kev = 1 THEN 'Tier 1: CISA KEV 在野利用'
             WHEN exploit_maturity = 'Weaponized / Nuclei' THEN 'Tier 2: Nuclei / Exploit-DB'
             WHEN exploit_maturity = 'Public PoC' THEN 'Tier 3: PoC-in-GitHub'
             ELSE '暂无公开 PoC' END AS name,
             CASE
             WHEN is_kev = 1 THEN 1
             WHEN exploit_maturity = 'Weaponized / Nuclei' THEN 2
             WHEN exploit_maturity = 'Public PoC' THEN 3
             ELSE 4 END AS ord
           FROM vulnerabilities WHERE published_date >= $1
         ) t GROUP BY name, ord ORDER BY ord ASC`,
        [cfg.dynamicStartDate]
      ),
      pool.query(
        `SELECT (cwe_id || ' ' || cwe_name) AS name, COUNT(*)::int AS value
         FROM vulnerabilities WHERE published_date >= $1 AND cwe_id IS NOT NULL
         GROUP BY cwe_id, cwe_name ORDER BY value DESC LIMIT 7`,
        [cfg.dynamicStartDate]
      ),
      pool.query(
        `SELECT ecosystem AS name, COUNT(*)::int AS value
         FROM vulnerabilities WHERE published_date >= $1 AND ecosystem IS NOT NULL
         GROUP BY ecosystem ORDER BY value DESC`,
        [cfg.dynamicStartDate]
      ),
    ]);

    const { rows: spanRows } = await pool.query(
      `SELECT MIN(published_date) AS min_date, MAX(published_date) AS max_date
       FROM vulnerabilities
       WHERE published_date >= '1999-01-01' AND published_date <= $1`,
      [todayIso]
    );
    const dataMinDate = spanRows[0]?.min_date || cfg.startDate;
    const dataMaxDate = spanRows[0]?.max_date || cfg.anchor;

    const severityRing = buildRingBreakdown(newRingRes.rows);

    const payload = {
      meta: {
        range: cfg.range,
        label: cfg.label,
        calendarYear: cfg.calendarYear,
        calendarMonth: cfg.calendarMonth,
        monthStart: cfg.monthStart,
        startDate: cfg.startDate,
        endDate: cfg.anchor,
        dynamicStartDate: cfg.dynamicStartDate,
        dynamicLabel: cfg.dynamicLabel,
        dataMinDate,
        dataMaxDate,
      },
      kpis: {
        totalVulnerabilities: totalAll,
        periodNew,
        periodNewDelta: calcDelta(periodNew, prevPeriodNew),
        dailyHighCriticalAvg: +(periodHighCrit / cfg.days).toFixed(1),
        todayHighCritical: todayHighCrit,
        periodHighCritical: periodHighCrit,
        highCriticalDelta: calcDelta(periodHighCrit, prevHighCrit),
        dailyUpdatedAvg: +(periodUpdated / cfg.days).toFixed(1),
        todayUpdated,
        periodUpdated,
        updatedDelta: calcDelta(periodUpdated, prevUpdated),
        periodKev,
        totalKev,
        periodExploitable,
      },
      venn,
      priorityReport,
      overviewRings: {
        preNvd: buildRingBreakdown(preNvdRes.rows),
        newVulns: severityRing,
        updatedVulns: buildRingBreakdown(updRingRes.rows),
      },
      trendSeries,
      dimensions: {
        severity: severityRing.breakdown.map((b) => ({ name: b.name, key: b.key, value: b.count })),
        cvssV3: cvssV3Res.rows,
        cvssV2: cvssV2Res.rows,
        epss: epssRes.rows,
        pocChain: pocRes.rows,
        cweTop: cweRes.rows,
        ecosystem: ecoRes.rows,
      },
    };
    dashboardCache.set(rangeKey, { ts: Date.now(), data: payload });
    res.json(payload);
  } catch (err) {
    next(err);
  }
});

// 2. Search Autocomplete (with instant exact CVE-ID lookup + live CVE v5 fallback)
app.get('/api/vulnerabilities/suggest', async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    if (!q) return res.json({ cves: [], vendors: [] });

    const exactCve = extractExactCveId(q);
    if (exactCve) {
      let { rows } = await pool.query(
        `SELECT cve_id, avd_id, title, severity, cvss_v3_score, is_kev, has_public_exploit
         FROM vulnerabilities WHERE cve_id = $1`,
        [exactCve]
      );
      if (!rows.length) {
        const ingested = await fetchAndIngestLiveCve(exactCve);
        if (ingested) rows = [ingested];
      }
      return res.json({ cves: rows, vendors: [] });
    }

    const like = `%${q}%`;
    const [cvesRes, vendorsRes] = await Promise.all([
      pool.query(
        `SELECT cve_id, avd_id, title, severity, cvss_v3_score, is_kev, has_public_exploit
         FROM vulnerabilities
         WHERE cve_id ILIKE $1 OR avd_id ILIKE $1 OR title ILIKE $1 OR product ILIKE $1 OR vendor ILIKE $1 OR cwe_id ILIKE $1
         ORDER BY is_kev DESC, cvss_v3_score DESC NULLS LAST, published_date DESC
         LIMIT 6`,
        [like]
      ),
      pool.query(
        `SELECT vendor, COUNT(*)::int AS count
         FROM vulnerabilities WHERE vendor ILIKE $1
         GROUP BY vendor ORDER BY count DESC LIMIT 4`,
        [like]
      ),
    ]);

    res.json({ cves: cvesRes.rows, vendors: vendorsRes.rows });
  } catch (err) {
    next(err);
  }
});

// 3. Vulnerability Search & Multi-Faceted Filter
app.get('/api/vulnerabilities', async (req, res, next) => {
  try {
    const {
      q = '', severity = '', is_kev = '', has_public_exploit = '',
      is_remotely_exploitable = '', is_solvable = '', poc_source = '',
      ecosystem = '', vendor = '', cvss_min = '', epss_min = '',
      venn_region = '', range = '', date_from = '', date_to = '', sort = 'published_desc',
      page = '1', pageSize = '15',
    } = req.query;

    const where = [];
    const params = [];
    let p = 1;

    const exactCve = extractExactCveId(q);
    if (exactCve) {
      // Fast primary-key check + automatic live fetch from official CVE v5 / OSV / EPSS if not yet cached locally
      const existing = await pool.query('SELECT cve_id FROM vulnerabilities WHERE cve_id = $1', [exactCve]);
      if (!existing.rows.length) {
        await fetchAndIngestLiveCve(exactCve);
      }
      params.push(exactCve);
      where.push(`cve_id = $${p++}`);
    } else if (q && String(q).trim()) {
      params.push(`%${String(q).trim()}%`);
      const ph = `$${p++}`;
      where.push(`(cve_id ILIKE ${ph} OR avd_id ILIKE ${ph} OR title ILIKE ${ph} OR description ILIKE ${ph} OR vendor ILIKE ${ph} OR product ILIKE ${ph} OR cwe_id ILIKE ${ph} OR cwe_name ILIKE ${ph})`);
    }
    if (severity) {
      const sevs = String(severity).split(',').filter(Boolean);
      if (sevs.length) {
        params.push(sevs);
        where.push(`severity = ANY($${p++})`);
      }
    }
    if (is_kev === '1' || is_kev === 'true') where.push('is_kev = 1');
    if (has_public_exploit === '1' || has_public_exploit === 'true') where.push('has_public_exploit = 1');
    if (is_remotely_exploitable === '1' || is_remotely_exploitable === 'true') where.push('is_remotely_exploitable = 1');
    if (is_solvable === '1' || is_solvable === 'true') where.push('is_solvable = 1');
    if (ecosystem) { params.push(ecosystem); where.push(`ecosystem = $${p++}`); }
    if (vendor) { params.push(vendor); where.push(`vendor = $${p++}`); }
    if (cvss_min !== '' && !Number.isNaN(Number(cvss_min))) { params.push(Number(cvss_min)); where.push(`cvss_v3_score >= $${p++}`); }
    if (epss_min !== '' && !Number.isNaN(Number(epss_min))) { params.push(Number(epss_min)); where.push(`epss_score >= $${p++}`); }
    if (poc_source) {
      params.push(poc_source);
      where.push(`EXISTS (SELECT 1 FROM poc_evidences pe WHERE pe.cve_id = vulnerabilities.cve_id AND pe.source = $${p++})`);
    }
    if (venn_region) {
      const regionMap = {
        onlySolvable: 'is_solvable = 1 AND has_public_exploit = 0 AND is_remotely_exploitable = 0',
        onlyExploit: 'is_solvable = 0 AND has_public_exploit = 1 AND is_remotely_exploitable = 0',
        onlyRemote: 'is_solvable = 0 AND has_public_exploit = 0 AND is_remotely_exploitable = 1',
        solvableAndExploit: 'is_solvable = 1 AND has_public_exploit = 1 AND is_remotely_exploitable = 0',
        solvableAndRemote: 'is_solvable = 1 AND has_public_exploit = 0 AND is_remotely_exploitable = 1',
        exploitAndRemote: 'is_solvable = 0 AND has_public_exploit = 1 AND is_remotely_exploitable = 1',
        allThree: 'is_solvable = 1 AND has_public_exploit = 1 AND is_remotely_exploitable = 1',
      };
      if (regionMap[venn_region]) where.push(`(${regionMap[venn_region]})`);
    }
    const DATE_ISO_RE = /^\d{4}-\d{2}-\d{2}$/;
    if (DATE_ISO_RE.test(String(date_from)) || DATE_ISO_RE.test(String(date_to))) {
      if (DATE_ISO_RE.test(String(date_from))) {
        params.push(String(date_from));
        where.push(`published_date >= $${p++}`);
      }
      if (DATE_ISO_RE.test(String(date_to))) {
        params.push(String(date_to));
        where.push(`published_date <= $${p++}`);
      }
    } else if (range && ['day', 'week', 'month', 'quarter', 'year'].includes(range)) {
      const cfg = await getRangeConfig(range);
      params.push(cfg.dynamicStartDate);
      where.push(`published_date >= $${p++}`);
    }

    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const sortMap = {
      published_desc: 'published_date DESC, cvss_v3_score DESC NULLS LAST',
      updated_desc: 'updated_date DESC, cvss_v3_score DESC NULLS LAST',
      cvss_desc: 'cvss_v3_score DESC NULLS LAST, epss_score DESC',
      epss_desc: 'epss_score DESC, cvss_v3_score DESC NULLS LAST',
    };
    const orderBy = sortMap[sort] || sortMap.published_desc;
    const pageNum = Math.max(1, parseInt(page, 10) || 1);
    const limit = Math.min(100, Math.max(5, parseInt(pageSize, 10) || 15));
    const offset = (pageNum - 1) * limit;

    const summaryRes = await pool.query(
      `SELECT
         COUNT(*)::int AS total,
         SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END)::int AS critical,
         SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END)::int AS high,
         SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END)::int AS medium,
         SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END)::int AS low,
         SUM(CASE WHEN is_kev = 1 THEN 1 ELSE 0 END)::int AS kev,
         SUM(CASE WHEN has_public_exploit = 1 THEN 1 ELSE 0 END)::int AS exploitable
       FROM vulnerabilities ${whereSql}`,
      params
    );
    const s = summaryRes.rows[0] || {};
    const summary = {
      total: s.total || 0,
      critical: s.critical || 0,
      high: s.high || 0,
      medium: s.medium || 0,
      low: s.low || 0,
      kev: s.kev || 0,
      exploitable: s.exploitable || 0,
    };
    const total = summary.total;

    const dataParams = [...params, limit, offset];
    const itemsRes = await pool.query(
      `SELECT cve_id, avd_id, title, severity, cvss_v3_score, cvss_v2_score, cwe_id, cwe_name,
              vendor, product, ecosystem, published_date, updated_date, state,
              is_solvable, is_remotely_exploitable, has_public_exploit, is_kev,
              epss_score, epss_percentile, exploit_maturity, poc_count, sources_json
       FROM vulnerabilities ${whereSql}
       ORDER BY ${orderBy}
       LIMIT $${p++} OFFSET $${p++}`,
      dataParams
    );

    const items = itemsRes.rows.map((row) => ({
      ...row,
      sources: Array.isArray(row.sources_json) ? row.sources_json : [],
    }));

    res.json({ total, summary, page: pageNum, pageSize: limit, totalPages: Math.ceil(total / limit), items });
  } catch (err) {
    next(err);
  }
});

async function correlateCveOrAsset({ cveId = '', vendor = '', product = '', osvPackages = [], keyword = '', ip = '' } = {}) {
  const cveNorm = String(cveId || '').trim().toUpperCase();
  const tokens = new Set();
  for (const raw of [vendor, product, keyword, ...(Array.isArray(osvPackages) ? osvPackages : [])]) {
    const t = String(raw || '').trim();
    if (t && t.length >= 2 && !['unknown', 'n/a', 'unspecified', 'other'].includes(t.toLowerCase())) {
      tokens.add(t);
    }
  }
  const tokenArr = [...tokens].slice(0, 6);
  const ipClean = String(ip || '').trim();

  const [uaRes, eaRes, evtRes, alertRes, incRes, ruleRes] = await Promise.all([
    tokenArr.length || ipClean
      ? pool
          .query(
            `SELECT asset_uuid, asset_type, display_name, primary_ip, business_system, owner_name, criticality, env, internet_exposed
             FROM unified_assets
             WHERE lifecycle_status = 'active'
               AND (
                 ($1 <> '' AND primary_ip = $1)
                 OR ($2::text[] IS NOT NULL AND cardinality($2::text[]) > 0 AND EXISTS (
                   SELECT 1 FROM unnest($2::text[]) AS tok
                   WHERE display_name ILIKE '%' || tok || '%'
                      OR business_system ILIKE '%' || tok || '%'
                      OR COALESCE(fingerprints_json::text, '') ILIKE '%' || tok || '%'
                      OR COALESCE(hostnames_json::text, '') ILIKE '%' || tok || '%'
                 ))
               )
             ORDER BY CASE criticality WHEN 'P0' THEN 1 WHEN 'P1' THEN 2 WHEN 'P2' THEN 3 ELSE 4 END, last_seen_at DESC
             LIMIT 20`,
            [ipClean, tokenArr]
          )
          .catch(() => ({ rows: [] }))
      : Promise.resolve({ rows: [] }),
    tokenArr.length || ipClean
      ? pool
          .query(
            `SELECT id, hostname, ip_address, business_unit, owner, vendor, product, version, waf_protected
             FROM enterprise_assets
             WHERE ($1 <> '' AND ip_address = $1)
                OR ($2::text[] IS NOT NULL AND cardinality($2::text[]) > 0 AND EXISTS (
                  SELECT 1 FROM unnest($2::text[]) AS tok
                  WHERE vendor ILIKE '%' || tok || '%'
                     OR product ILIKE '%' || tok || '%'
                     OR hostname ILIKE '%' || tok || '%'
                ))
             LIMIT 15`,
            [ipClean, tokenArr]
          )
          .catch(() => ({ rows: [] }))
      : Promise.resolve({ rows: [] }),
    cveNorm || ipClean
      ? pool
          .query(
            `SELECT id, event_no, title, severity, status, asset_name, src_ip, dst_ip, cve_id, soar_incident_id, soar_incident_no, occurred_at
             FROM security_events
             WHERE ($1 <> '' AND UPPER(COALESCE(cve_id, '')) = $1)
                OR ($2 <> '' AND (src_ip = $2 OR dst_ip = $2))
             ORDER BY occurred_at DESC LIMIT 10`,
            [cveNorm, ipClean]
          )
          .catch(() => ({ rows: [] }))
      : Promise.resolve({ rows: [] }),
    cveNorm || ipClean
      ? pool
          .query(
            `SELECT alert_id, title, severity, asset_name, src_ip, dst_ip, cve_id, triage_status, last_seen_at
             FROM unified_alerts
             WHERE ($1 <> '' AND UPPER(COALESCE(cve_id, '')) = $1)
                OR ($2 <> '' AND (src_ip = $2 OR dst_ip = $2))
             ORDER BY last_seen_at DESC LIMIT 10`,
            [cveNorm, ipClean]
          )
          .catch(() => ({ rows: [] }))
      : Promise.resolve({ rows: [] }),
    cveNorm
      ? pool
          .query(
            `SELECT id, incident_no, title, severity, status, commander, created_at
             FROM incidents
             WHERE UPPER(COALESCE(cve_id, '')) = $1
             ORDER BY created_at DESC LIMIT 5`,
            [cveNorm]
          )
          .catch(() => ({ rows: [] }))
      : Promise.resolve({ rows: [] }),
    cveNorm
      ? pool
          .query(
            `SELECT id, rule_code, product_type, name, action, status
             FROM defense_rules
             WHERE UPPER(COALESCE(cve_id, '')) = $1
             ORDER BY updated_at DESC LIMIT 10`,
            [cveNorm]
          )
          .catch(() => ({ rows: [] }))
      : Promise.resolve({ rows: [] }),
  ]);

  const seenAssets = new Set();
  const matchedAssets = [];
  for (const a of uaRes.rows || []) {
    const key = `${a.display_name || ''}|${a.primary_ip || ''}`.toLowerCase();
    if (seenAssets.has(key)) continue;
    seenAssets.add(key);
    matchedAssets.push({
      id: a.asset_uuid,
      source: 'unified_assets',
      name: a.display_name,
      ip: a.primary_ip || '',
      business_system: a.business_system || '',
      owner: a.owner_name || '',
      criticality: a.criticality || 'P2',
      asset_type: a.asset_type || 'host',
      internet_exposed: Boolean(a.internet_exposed),
    });
  }
  for (const e of eaRes.rows || []) {
    const key = `${e.hostname || ''}|${e.ip_address || ''}`.toLowerCase();
    if (seenAssets.has(key)) continue;
    seenAssets.add(key);
    matchedAssets.push({
      id: String(e.id),
      source: 'enterprise_assets',
      name: e.hostname,
      ip: e.ip_address || '',
      business_system: e.business_unit || '',
      owner: e.owner || '',
      criticality: e.waf_protected ? 'P1' : 'P2',
      asset_type: 'host',
      internet_exposed: false,
    });
  }

  return {
    cveId: cveNorm,
    matchTokens: tokenArr,
    matchedAssets,
    matchedEvents: [
      ...(evtRes.rows || []).map((ev) => ({
        id: ev.id,
        event_no: ev.event_no,
        title: ev.title,
        severity: ev.severity,
        status: ev.status,
        asset_name: ev.asset_name || ev.dst_ip || '',
        soar_incident_id: ev.soar_incident_id || null,
        soar_incident_no: ev.soar_incident_no || null,
        occurred_at: ev.occurred_at,
        source: 'security_events',
      })),
      ...(alertRes.rows || []).map((al) => ({
        id: al.alert_id,
        event_no: al.alert_id,
        title: al.title,
        severity: al.severity,
        status: al.triage_status,
        asset_name: al.asset_name || al.dst_ip || '',
        soar_incident_id: null,
        soar_incident_no: null,
        occurred_at: al.last_seen_at,
        source: 'unified_alerts',
      })),
    ].slice(0, 12),
    matchedIncidents: incRes.rows || [],
    matchedDefenseRules: ruleRes.rows || [],
  };
}

// 4a. Unified Cross-Module Correlation Analysis (Intel / Events / Vulns <-> Asset Center <-> SOAR)
app.get('/api/correlation/analyze', async (req, res, next) => {
  try {
    const cveId = String(req.query.cve_id || '').trim().toUpperCase();
    const keyword = String(req.query.keyword || '').trim();
    const ip = String(req.query.ip || '').trim();
    let vendor = String(req.query.vendor || '').trim();
    let product = String(req.query.product || '').trim();
    let osvPackages = [];

    if (cveId) {
      const [vRes, oRes] = await Promise.all([
        pool.query('SELECT vendor, product FROM vulnerabilities WHERE cve_id = $1 LIMIT 1', [cveId]).catch(() => ({ rows: [] })),
        pool.query('SELECT package_name FROM osv_affected WHERE cve_id = $1 LIMIT 10', [cveId]).catch(() => ({ rows: [] })),
      ]);
      if (vRes.rows[0]) {
        vendor = vendor || vRes.rows[0].vendor || '';
        product = product || vRes.rows[0].product || '';
      }
      osvPackages = (oRes.rows || []).map((r) => r.package_name).filter(Boolean);
    }

    const result = await correlateCveOrAsset({ cveId, vendor, product, osvPackages, keyword, ip });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

// 4. Single CVE Detail (auto-fetches live from official CVE v5 / OSV / EPSS if missing locally)
app.get('/api/vulnerabilities/:cveId', async (req, res, next) => {
  try {
    const cveId = String(req.params.cveId || '').trim().toUpperCase();
    let { rows } = await pool.query('SELECT * FROM vulnerabilities WHERE cve_id = $1', [cveId]);
    if (!rows.length) {
      const live = await fetchAndIngestLiveCve(cveId);
      if (live) rows = [live];
    }
    if (!rows.length) return res.status(404).json({ error: 'CVE not found' });
    const vuln = rows[0];

    const [osvRes, pocRes, aiRulesRes] = await Promise.all([
      pool.query('SELECT * FROM osv_affected WHERE cve_id = $1 ORDER BY id ASC', [cveId]),
      pool.query('SELECT * FROM poc_evidences WHERE cve_id = $1 ORDER BY tier ASC, verified DESC, stars DESC', [cveId]),
      pool.query('SELECT * FROM ai_generated_rules WHERE cve_id = $1 ORDER BY created_at DESC LIMIT 10', [cveId]),
    ]);

    const correlation = await correlateCveOrAsset({
      cveId,
      vendor: vuln.vendor,
      product: vuln.product,
      osvPackages: (osvRes.rows || []).map((r) => r.package_name).filter(Boolean),
    });

    res.json({
      ...vuln,
      references: Array.isArray(vuln.references_json) ? vuln.references_json : [],
      sources: Array.isArray(vuln.sources_json) ? vuln.sources_json : [],
      osvAffected: osvRes.rows,
      pocEvidences: pocRes.rows,
      aiRules: aiRulesRes.rows,
      correlation,
    });
  } catch (err) {
    next(err);
  }
});

// 5. Vendors Leaderboard (with 120s TTL cache)
app.get('/api/vendors', async (req, res, next) => {
  try {
    const { range = '', date_from = '', date_to = '' } = req.query;
    const cacheKey = `${range}|${date_from}|${date_to}`;
    const cached = vendorsCache.get(cacheKey);
    if (cached && Date.now() - cached.ts < VENDORS_CACHE_TTL_MS) {
      res.setHeader('X-Cache', 'HIT');
      return res.json(cached.data);
    }
    const where = [];
    const params = [];
    let p = 1;

    const DATE_ISO_RE = /^\d{4}-\d{2}-\d{2}$/;
    if (DATE_ISO_RE.test(String(date_from)) || DATE_ISO_RE.test(String(date_to))) {
      if (DATE_ISO_RE.test(String(date_from))) {
        params.push(String(date_from));
        where.push(`published_date >= $${p++}`);
      }
      if (DATE_ISO_RE.test(String(date_to))) {
        params.push(String(date_to));
        where.push(`published_date <= $${p++}`);
      }
    } else if (range && ['day', 'week', 'month', 'quarter', 'year'].includes(String(range))) {
      const cfg = await getRangeConfig(String(range));
      params.push(cfg.dynamicStartDate);
      where.push(`published_date >= $${p++}`);
    }

    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

    const [vendorsRes, ecoRes, summaryRes] = await Promise.all([
      pool.query(
        `SELECT vendor,
          COUNT(*)::int AS total,
          SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END)::int AS critical,
          SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END)::int AS high,
          SUM(CASE WHEN is_kev = 1 THEN 1 ELSE 0 END)::int AS kev,
          SUM(CASE WHEN has_public_exploit = 1 THEN 1 ELSE 0 END)::int AS exploitable,
          ROUND(AVG(cvss_v3_score)::numeric, 1)::float AS "avgCvss",
          MAX(published_date) AS "latestDate"
        FROM vulnerabilities
        ${whereSql}
        GROUP BY vendor ORDER BY total DESC, critical DESC
        LIMIT 150`,
        params
      ),
      pool.query(
        `SELECT ecosystem, COUNT(*)::int AS count
         FROM vulnerabilities
         ${whereSql}
         GROUP BY ecosystem ORDER BY count DESC`,
        params
      ),
      pool.query(
        `SELECT
           COUNT(*)::int AS total,
           SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END)::int AS critical,
           SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END)::int AS high,
           SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END)::int AS medium,
           SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END)::int AS low,
           SUM(CASE WHEN is_kev = 1 THEN 1 ELSE 0 END)::int AS kev
         FROM vulnerabilities
         ${whereSql}`,
        params
      ),
    ]);
    const s = summaryRes.rows[0] || { total: 0, critical: 0, high: 0, medium: 0, low: 0, kev: 0 };
    const payload = {
      vendors: vendorsRes.rows,
      ecosystems: ecoRes.rows,
      summary: {
        total: s.total || 0,
        critical: s.critical || 0,
        high: s.high || 0,
        medium: s.medium || 0,
        low: s.low || 0,
        kev: s.kev || 0,
      },
    };
    vendorsCache.set(cacheKey, { ts: Date.now(), data: payload });
    res.setHeader('X-Cache', 'MISS');
    res.json(payload);
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// 6. Data Source Configuration & Maintenance (CRUD + Logs + Sync Trigger)
// =========================================================================
app.get('/api/sync/sources', async (_req, res, next) => {
  try {
    await ensureDefaultSyncSources();
    const [srcRes, logRes] = await Promise.all([
      pool.query('SELECT * FROM sync_sources ORDER BY created_at ASC'),
      pool.query('SELECT * FROM sync_logs ORDER BY created_at DESC LIMIT 20'),
    ]);
    res.json({ sources: srcRes.rows, logs: logRes.rows });
  } catch (err) {
    next(err);
  }
});

app.post('/api/sync/sources', requireAdminAuth, async (req, res, next) => {
  try {
    const { id, name, category = '自定义源', sync_method = '静态 JSON 直链', source_url, cron_expr = '0 2 * * *', enabled = true, headers_json = {}, description = '' } = req.body || {};
    if (!name || !source_url) return res.status(400).json({ error: 'name and source_url are required' });
    if (!isValidHttpUrl(source_url)) return res.status(400).json({ error: 'source_url must start with http:// or https://' });
    const srcId = id || `src_${Date.now()}`;
    const { rows } = await pool.query(
      `INSERT INTO sync_sources (id, name, category, sync_method, source_url, cron_expr, enabled, headers_json, status, description)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'READY', $9) RETURNING *`,
      [srcId, name, category, sync_method, source_url, cron_expr, Boolean(enabled), JSON.stringify(headers_json), description]
    );
    res.status(201).json({ source: rows[0] });
  } catch (err) {
    next(err);
  }
});

app.put('/api/sync/sources/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const { id } = req.params;
    const { name, category, sync_method, source_url, cron_expr, enabled, headers_json, description } = req.body || {};
    if (source_url !== undefined && !isValidHttpUrl(source_url)) {
      return res.status(400).json({ error: 'source_url must start with http:// or https://' });
    }
    const { rows } = await pool.query(
      `UPDATE sync_sources
       SET name = COALESCE($1, name),
           category = COALESCE($2, category),
           sync_method = COALESCE($3, sync_method),
           source_url = COALESCE($4, source_url),
           cron_expr = COALESCE($5, cron_expr),
           enabled = COALESCE($6, enabled),
           headers_json = COALESCE($7, headers_json),
           description = COALESCE($8, description)
       WHERE id = $9 RETURNING *`,
      [name, category, sync_method, source_url, cron_expr, enabled, headers_json ? JSON.stringify(headers_json) : null, description, id]
    );
    if (!rows.length) return res.status(404).json({ error: 'Source not found' });
    res.json({ source: rows[0] });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/sync/sources/:id', requireAdminAuth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM sync_sources WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/sync/trigger', requireAdminAuth, async (req, res, next) => {
  try {
    const { sourceId = 'all', mode = 'auto' } = req.body || {};
    const result = await triggerSync(sourceId, { mode });
    dashboardCache.clear();
    clearHotRankCache();
    broadcastHotIntelEvent('hot_intel_updated', {
      reason: 'cve_sync',
      lastRefreshedAt: new Date().toISOString(),
    });
    const [srcRes, logRes] = await Promise.all([
      pool.query('SELECT * FROM sync_sources ORDER BY created_at ASC'),
      pool.query('SELECT * FROM sync_logs ORDER BY created_at DESC LIMIT 20'),
    ]);
    res.json({ ok: true, ...result, sources: srcRes.rows, logs: logRes.rows });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// 7. High-Risk Alert Channels & Subscriptions (DingTalk/Feishu/WeCom/SMS/Email)
// =========================================================================
app.get('/api/alerts/overview', async (_req, res, next) => {
  try {
    const [chRes, subRes, logRes] = await Promise.all([
      pool.query('SELECT * FROM alert_channels ORDER BY created_at ASC'),
      pool.query('SELECT * FROM alert_subscriptions ORDER BY created_at ASC'),
      pool.query('SELECT * FROM alert_logs ORDER BY created_at DESC LIMIT 30'),
    ]);
    const maskedChannels = chRes.rows.map((ch) => ({
      ...ch,
      config_json: maskAlertConfig(ch.config_json || {}),
    }));
    res.json({ channels: maskedChannels, subscriptions: subRes.rows, logs: logRes.rows });
  } catch (err) {
    next(err);
  }
});

app.post('/api/alerts/channels', requireAdminAuth, async (req, res, next) => {
  try {
    const { name, channel_type, config_json = {}, enabled = true } = req.body || {};
    if (!name || !channel_type) return res.status(400).json({ error: 'name and channel_type are required' });
    if (['dingtalk', 'feishu', 'wecom'].includes(channel_type) && config_json.webhook) {
      try {
        await assertSafeOutboundUrl(config_json.webhook, { channelType: channel_type });
      } catch (e) {
        return res.status(400).json({ error: e.message });
      }
    }
    const id = `ch_${channel_type}_${Date.now()}`;
    const { rows } = await pool.query(
      `INSERT INTO alert_channels (id, name, channel_type, config_json, enabled)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      [id, name, channel_type, JSON.stringify(config_json), Boolean(enabled)]
    );
    res.status(201).json({ channel: { ...rows[0], config_json: maskAlertConfig(rows[0].config_json) } });
  } catch (err) {
    next(err);
  }
});

app.put('/api/alerts/channels/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const { name, channel_type, config_json, enabled } = req.body || {};
    if (config_json?.webhook && ['dingtalk', 'feishu', 'wecom'].includes(channel_type)) {
      try {
        await assertSafeOutboundUrl(config_json.webhook, { channelType: channel_type });
      } catch (e) {
        return res.status(400).json({ error: e.message });
      }
    }
    const { rows } = await pool.query(
      `UPDATE alert_channels
       SET name = COALESCE($1, name),
           channel_type = COALESCE($2, channel_type),
           config_json = COALESCE($3, config_json),
           enabled = COALESCE($4, enabled)
       WHERE id = $5 RETURNING *`,
      [name, channel_type, config_json ? JSON.stringify(config_json) : null, enabled, req.params.id]
    );
    if (!rows.length) return res.status(404).json({ error: 'Channel not found' });
    res.json({ channel: { ...rows[0], config_json: maskAlertConfig(rows[0].config_json) } });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/alerts/channels/:id', requireAdminAuth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM alert_channels WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/alerts/channels/:id/test', requireAdminAuth, async (req, res, next) => {
  try {
    const { rows: chRows } = await pool.query('SELECT * FROM alert_channels WHERE id = $1', [req.params.id]);
    if (!chRows.length) return res.status(404).json({ error: 'Channel not found' });
    const { rows: vulnRows } = await pool.query(
      'SELECT * FROM vulnerabilities WHERE is_kev = 1 ORDER BY published_date DESC, cvss_v3_score DESC LIMIT 1'
    );
    const sampleVuln = vulnRows[0] || {
      cve_id: 'CVE-2026-21409', avd_id: 'AVD-2026-21409', title: '测试高危漏洞预警消息',
      severity: 'CRITICAL', cvss_v3_score: 9.8, epss_score: 0.94, is_kev: 1,
      vendor: 'Fortinet', product: 'FortiOS', ecosystem: 'Network Device', published_date: '2026-12-10',
      remediation: '这是一条来自 AegisOps（神盾安全运营平台）的通道连通性测试消息。',
    };
    const result = await dispatchToChannel(chRows[0], sampleVuln, null);
    res.json({ ok: true, result });
  } catch (err) {
    next(err);
  }
});

app.post('/api/alerts/subscriptions', requireAdminAuth, async (req, res, next) => {
  try {
    const {
      name, enabled = true, severities = ['CRITICAL', 'HIGH'], only_kev = false,
      only_public_poc = false, min_cvss = 7.0, min_epss = 0.0,
      vendor_keywords = [], channel_ids = [], notify_freq = 'realtime',
    } = req.body || {};
    if (!name) return res.status(400).json({ error: 'name is required' });
    const id = `sub_${Date.now()}`;
    const { rows } = await pool.query(
      `INSERT INTO alert_subscriptions
       (id, name, enabled, severities, only_kev, only_public_poc, min_cvss, min_epss, vendor_keywords, channel_ids, notify_freq)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
      [id, name, Boolean(enabled), severities, Boolean(only_kev), Boolean(only_public_poc), Number(min_cvss), Number(min_epss), vendor_keywords, channel_ids, notify_freq]
    );
    res.status(201).json({ subscription: rows[0] });
  } catch (err) {
    next(err);
  }
});

app.put('/api/alerts/subscriptions/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const {
      name, enabled, severities, only_kev, only_public_poc,
      min_cvss, min_epss, vendor_keywords, channel_ids, notify_freq,
    } = req.body || {};
    const { rows } = await pool.query(
      `UPDATE alert_subscriptions
       SET name = COALESCE($1, name),
           enabled = COALESCE($2, enabled),
           severities = COALESCE($3, severities),
           only_kev = COALESCE($4, only_kev),
           only_public_poc = COALESCE($5, only_public_poc),
           min_cvss = COALESCE($6, min_cvss),
           min_epss = COALESCE($7, min_epss),
           vendor_keywords = COALESCE($8, vendor_keywords),
           channel_ids = COALESCE($9, channel_ids),
           notify_freq = COALESCE($10, notify_freq)
       WHERE id = $11 RETURNING *`,
      [name, enabled, severities, only_kev, only_public_poc, min_cvss, min_epss, vendor_keywords, channel_ids, notify_freq, req.params.id]
    );
    if (!rows.length) return res.status(404).json({ error: 'Subscription not found' });
    res.json({ subscription: rows[0] });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/alerts/subscriptions/:id', requireAdminAuth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM alert_subscriptions WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/alerts/subscriptions/:id/dispatch', requireAdminAuth, async (req, res, next) => {
  try {
    const result = await runSubscriptionDispatch(req.params.id);
    res.json({ ok: true, ...result });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// 8. AI Channels & Automated Defense / Detection Rule Studio
// =========================================================================
app.get('/api/ai/overview', async (_req, res, next) => {
  try {
    const [chRes, rulesRes] = await Promise.all([
      pool.query('SELECT * FROM ai_channels ORDER BY is_default DESC, created_at ASC'),
      pool.query('SELECT * FROM ai_generated_rules ORDER BY created_at DESC LIMIT 30'),
    ]);
    const channels = chRes.rows.map((c) => ({
      ...c,
      has_api_key: Boolean(decryptSecret(c.api_key).trim().length > 0),
      api_key_masked: maskSecret(c.api_key),
      api_key: undefined,
    }));
    res.json({ channels, rules: rulesRes.rows });
  } catch (err) {
    next(err);
  }
});

app.post('/api/ai/channels', requireAdminAuth, async (req, res, next) => {
  try {
    const { name, provider = 'openai', base_url, api_key = '', model_name, temperature = 0.2, is_default = false, enabled = true } = req.body || {};
    if (!name || !base_url || !model_name) return res.status(400).json({ error: 'name, base_url, model_name are required' });
    try {
      await assertSafeOutboundUrl(base_url, { allowOllamaLocal: provider === 'ollama' });
    } catch (e) {
      return res.status(400).json({ error: e.message });
    }
    const id = `ai_${provider}_${Date.now()}`;
    if (is_default) {
      await pool.query('UPDATE ai_channels SET is_default = FALSE');
    }
    const { rows } = await pool.query(
      `INSERT INTO ai_channels (id, name, provider, base_url, api_key, model_name, temperature, is_default, enabled)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [id, name, provider, base_url, encryptSecret(api_key), model_name, Number(temperature), Boolean(is_default), Boolean(enabled)]
    );
    const c = rows[0];
    res.status(201).json({
      channel: { ...c, has_api_key: Boolean(c.api_key), api_key_masked: maskSecret(c.api_key), api_key: undefined },
    });
  } catch (err) {
    next(err);
  }
});

app.put('/api/ai/channels/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const { name, provider, base_url, api_key, model_name, temperature, is_default, enabled } = req.body || {};
    if (base_url) {
      try {
        await assertSafeOutboundUrl(base_url, { allowOllamaLocal: provider === 'ollama' });
      } catch (e) {
        return res.status(400).json({ error: e.message });
      }
    }
    if (is_default) {
      await pool.query('UPDATE ai_channels SET is_default = FALSE');
    }
    const { rows } = await pool.query(
      `UPDATE ai_channels
       SET name = COALESCE($1::text, name),
           provider = COALESCE($2::text, provider),
           base_url = COALESCE($3::text, base_url),
           api_key = CASE WHEN NULLIF($4::text, '') IS NOT NULL THEN $4::text ELSE api_key END,
           model_name = COALESCE($5::text, model_name),
           temperature = COALESCE($6::real, temperature),
           is_default = COALESCE($7::boolean, is_default),
           enabled = COALESCE($8::boolean, enabled)
       WHERE id = $9::text RETURNING *`,
      [
        name ?? null,
        provider ?? null,
        base_url ?? null,
        api_key ? encryptSecret(api_key) : null,
        model_name ?? null,
        temperature !== undefined ? Number(temperature) : null,
        is_default !== undefined ? Boolean(is_default) : null,
        enabled !== undefined ? Boolean(enabled) : null,
        req.params.id,
      ]
    );
    if (!rows.length) return res.status(404).json({ error: 'AI channel not found' });
    const c = rows[0];
    res.json({
      channel: {
        ...c,
        has_api_key: Boolean(decryptSecret(c.api_key).trim().length > 0),
        api_key_masked: maskSecret(c.api_key),
        api_key: undefined,
      },
    });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/ai/channels/:id', requireAdminAuth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM ai_channels WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

async function runAiConnectivityTest({ provider, base_url, api_key, model_name }) {
  const start = Date.now();
  if (!base_url || !model_name) {
    return {
      ok: false,
      httpStatus: 0,
      durationMs: 0,
      endpoint: base_url || '',
      errorCategory: '参数缺失',
      rawError: '请先填写 API Base URL 和模型名称 (model_name)。',
    };
  }
  try {
    await assertSafeOutboundUrl(base_url, { allowOllamaLocal: provider === 'ollama' });
  } catch (e) {
    return {
      ok: false,
      httpStatus: 0,
      durationMs: Date.now() - start,
      endpoint: base_url,
      errorCategory: 'URL 安全校验拦截 (SSRF 防护)',
      rawError: e.message,
    };
  }
  if (provider !== 'ollama' && (!api_key || !api_key.trim())) {
    return {
      ok: false,
      httpStatus: 0,
      durationMs: 0,
      endpoint: `${base_url.replace(/\/+$/, '')}/chat/completions`,
      errorCategory: '缺少 API Key',
      rawError: `提供商 [${provider}] 需要配置有效的 API Key 才能调用接口。`,
    };
  }

  const endpoint = `${base_url.replace(/\/+$/, '')}/chat/completions`;
  const headers = { 'Content-Type': 'application/json' };
  if (api_key && api_key.trim()) {
    headers.Authorization = `Bearer ${api_key.trim()}`;
  }

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: model_name,
        max_tokens: 16,
        temperature: 0,
        messages: [{ role: 'user', content: 'Reply with OK' }],
      }),
      signal: AbortSignal.timeout(12000),
    });
    const durationMs = Date.now() - start;
    const rawText = await res.text();

    if (res.ok) {
      let reply = 'OK';
      try {
        const parsed = JSON.parse(rawText);
        reply = parsed?.choices?.[0]?.message?.content?.trim() || 'OK';
      } catch {
        reply = rawText.slice(0, 80);
      }
      return { ok: true, httpStatus: res.status, durationMs, endpoint, model: model_name, reply };
    }

    let errorCategory = `接口返回错误 (HTTP ${res.status})`;
    if (res.status === 401) errorCategory = '认证失败 (HTTP 401 · API Key 无效或已过期)';
    else if (res.status === 402) errorCategory = '账户余额不足 (HTTP 402)';
    else if (res.status === 403) errorCategory = '无权访问该模型或接口 (HTTP 403)';
    else if (res.status === 404) errorCategory = '接口路径或模型名称不存在 (HTTP 404)';
    else if (res.status === 429) errorCategory = '请求频率超限或配额不足 (HTTP 429)';
    else if (res.status >= 500) errorCategory = `上游模型服务端异常 (HTTP ${res.status})`;

    let detail = rawText;
    try {
      const parsed = JSON.parse(rawText);
      detail = parsed?.error?.message || parsed?.message || rawText;
    } catch {
      // keep rawText
    }
    return {
      ok: false,
      httpStatus: res.status,
      durationMs,
      endpoint,
      errorCategory,
      rawError: String(detail).slice(0, 400),
    };
  } catch (err) {
    const durationMs = Date.now() - start;
    const isTimeout = err?.name === 'TimeoutError' || String(err?.message).includes('timeout');
    return {
      ok: false,
      httpStatus: 0,
      durationMs,
      endpoint,
      errorCategory: isTimeout ? '连接超时 (12s)' : '网络连接失败 (域名不可达 / 端口未开放)',
      rawError: `${err.message}${err?.cause?.code ? ` (${err.cause.code})` : ''}`,
    };
  }
}

app.post('/api/ai/channels/test-draft', requireAdminAuth, async (req, res, next) => {
  try {
    let { id, provider, base_url, api_key, model_name } = req.body || {};
    // Security: NEVER send a stored api_key to a different base_url (prevents credential exfiltration!)
    if (id && (!api_key || !api_key.trim())) {
      const { rows } = await pool.query('SELECT api_key, base_url FROM ai_channels WHERE id = $1', [id]);
      if (rows[0]?.api_key) {
        const storedNorm = String(rows[0].base_url || '').trim().replace(/\/+$/, '');
        const reqNorm = String(base_url || '').trim().replace(/\/+$/, '');
        if (storedNorm && storedNorm === reqNorm) {
          api_key = decryptSecret(rows[0].api_key);
        } else {
          return res.json({
            ok: false,
            httpStatus: 0,
            durationMs: 0,
            endpoint: base_url || '',
            errorCategory: '安全策略拦截（修改了 Base URL）',
            rawError: '出于密钥防外带安全策略，修改 API 接口地址后必须重新输入 API Key，禁止将已保存密钥发送至新地址。',
          });
        }
      }
    }
    const result = await runAiConnectivityTest({ provider, base_url, api_key, model_name });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

app.post('/api/ai/channels/:id/test', requireAdminAuth, async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT * FROM ai_channels WHERE id = $1', [req.params.id]);
    if (!rows.length) return res.status(404).json({ ok: false, errorCategory: '通道不存在' });
    const row = rows[0];
    const result = await runAiConnectivityTest({
      ...row,
      api_key: row.api_key ? decryptSecret(row.api_key) : '',
    });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

app.post('/api/ai/generate', requireAdminAuth, async (req, res, next) => {
  try {
    const { cveId, aiChannelId, ruleType = 'waf_modsec', inputPoc = '', forceRegenerate = false } = req.body || {};
    const rule = await generateSecurityRule({ cveId, aiChannelId, ruleType, inputPoc, forceRegenerate });
    res.status(rule.reused ? 200 : 201).json({ ok: true, reused: Boolean(rule.reused), rule });
  } catch (err) {
    next(err);
  }
});

app.post('/api/ai/validate-rule', requireAdminAuth, async (req, res, next) => {
  try {
    const { rule_type = 'waf_modsec', code = '', sample_payload = '' } = req.body || {};
    const result = validateAndTestSecurityRule({
      ruleType: rule_type,
      code,
      samplePayload: sample_payload,
    });
    res.json({ ok: true, ...result });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/ai/rules/:id', requireAdminAuth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM ai_generated_rules WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// 9. User Authentication (Account Registration, Password Login & Audit)
// =========================================================================
app.get('/api/auth/captcha', async (_req, res, next) => {
  try {
    const cap = await createCaptcha();
    res.json(cap);
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/register', async (req, res, next) => {
  try {
    const { username = '', password = '', captchaId = '', captchaCode = '' } = req.body || {};
    const { ip, ua } = getClientMeta(req);
    const cleanUser = String(username).trim();

    if (!/^[a-zA-Z0-9_\-]{3,24}$/.test(cleanUser)) {
      return res.status(400).json({ error: '用户名需为 3~24 位字母、数字、下划线或连字符' });
    }
    if (String(password).length < 8) {
      return res.status(400).json({ error: '密码长度不得少于 8 位' });
    }

    const validCap = await consumeCaptcha(captchaId, captchaCode);
    if (!validCap) {
      await recordLoginAudit({
        username: cleanUser,
        authMethod: 'register',
        status: 'FAILED',
        ip,
        ua,
        detail: '注册图形验证码错误或已过期',
      });
      return res.status(400).json({ error: '图形验证码错误或已过期，请刷新重试' });
    }

    const exists = await pool.query('SELECT id FROM users WHERE username = $1', [cleanUser]);
    if (exists.rows.length) {
      return res.status(409).json({ error: '该用户名已被注册，请更换其他用户名' });
    }

    const userId = `usr_${Date.now()}_${Math.floor(Math.random() * 1000)}`;
    const pwdHash = hashPassword(password);
    const { rows } = await pool.query(
      `INSERT INTO users (id, username, password_hash, role, mfa_sms_enabled, status)
       VALUES ($1, $2, $3, 'analyst', FALSE, 'ACTIVE') RETURNING *`,
      [userId, cleanUser, pwdHash]
    );
    const user = rows[0];
    const session = await createSession(user, ip, ua);
    await recordLoginAudit({
      userId: user.id,
      username: user.username,
      authMethod: 'register',
      status: 'SUCCESS',
      ip,
      ua,
      detail: '新账号注册成功并自动登录',
    });
    res.status(201).json({ ok: true, ...session });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/login/password', async (req, res, next) => {
  try {
    const { account = '', password = '', captchaId, captchaCode } = req.body || {};
    const { ip, ua } = getClientMeta(req);
    const cleanAcc = String(account).trim();

    const validCap = await consumeCaptcha(captchaId, captchaCode);
    if (!validCap) {
      await recordLoginAudit({
        username: cleanAcc,
        authMethod: 'password',
        status: 'FAILED',
        ip,
        ua,
        detail: '图形验证码校验失败',
      });
      return res.status(400).json({ error: '图形验证码错误或已过期' });
    }

    const { rows } = await pool.query('SELECT * FROM users WHERE username = $1 LIMIT 1', [cleanAcc]);
    const user = rows[0];
    if (!user || !verifyPassword(password, user.password_hash)) {
      await recordLoginAudit({
        userId: user?.id || null,
        username: cleanAcc,
        authMethod: 'password',
        status: 'FAILED',
        ip,
        ua,
        detail: '用户名或密码错误',
      });
      return res.status(401).json({ error: '用户名或密码错误' });
    }
    if (String(user.status || 'ACTIVE').toUpperCase() !== 'ACTIVE') {
      await recordLoginAudit({
        userId: user.id,
        username: user.username,
        authMethod: 'password',
        status: 'DISABLED',
        ip,
        ua,
        detail: '账号已禁用，拒绝登录',
      });
      return res.status(403).json({ error: '该账号已被禁用，请联系管理员' });
    }

    const session = await createSession(user, ip, ua);
    await recordLoginAudit({
      userId: user.id,
      username: user.username,
      authMethod: 'password',
      status: 'SUCCESS',
      ip,
      ua,
      detail: '账号密码登录成功',
    });
    res.json({ ok: true, ...session });
  } catch (err) {
    next(err);
  }
});

app.get('/api/auth/me', async (req, res, next) => {
  try {
    const sess = await getSessionUser(req);
    if (!sess) return res.json({ authenticated: false, user: null });
    res.json({ authenticated: true, user: sanitizeUser(sess.user) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/logout', async (req, res, next) => {
  try {
    const sess = await getSessionUser(req);
    const { ip, ua } = getClientMeta(req);
    if (sess) {
      await revokeSession(sess.tokenHash);
      await recordLoginAudit({
        userId: sess.user.id,
        username: sess.user.username,
        phone: sess.user.phone,
        authMethod: 'logout',
        status: 'SUCCESS',
        ip,
        ua,
        detail: '用户主动退出登录并销毁会话',
      });
    }
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.get('/api/auth/verify-admin', requireAdminAuth, (_req, res) => {
  res.json({ ok: true });
});

app.get('/api/auth/users', requireAdminAuth, async (_req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT * FROM users ORDER BY created_at ASC');
    res.json({
      users: rows.map(sanitizeUser),
      modules: MODULE_CATALOG,
      role_presets: ROLE_PRESETS,
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/users', requireAdminAuth, async (req, res, next) => {
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const role = String(req.body?.role || 'analyst').trim();
    const status = String(req.body?.status || 'ACTIVE').toUpperCase() === 'DISABLED' ? 'DISABLED' : 'ACTIVE';
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) {
      return res.status(400).json({ error: '用户名须为 3-32 位字母、数字、下划线或点号' });
    }
    if (password.length < 8) {
      return res.status(400).json({ error: '密码长度至少为 8 位' });
    }
    const allowedModules = normalizeAllowedModules(req.body?.allowed_modules, role);
    const id = `usr_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const passwordHash = hashPassword(password);
    const { rows } = await pool.query(
      `INSERT INTO users (id, username, password_hash, role, allowed_modules, status)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6)
       RETURNING *`,
      [id, username, passwordHash, role, JSON.stringify(allowedModules), status]
    );
    await recordPlatformAudit(pool, {
      actor: req.authUser?.username || 'admin',
      actorRole: req.authUser?.role || 'admin',
      module: 'rbac_permissions',
      action: 'create_user',
      targetType: 'user',
      targetId: id,
      after: { username, role, status, allowed_modules: allowedModules },
      detail: `创建账号 ${username}（角色：${role}，授权模块：${allowedModules.join(', ')}）`,
    });
    res.status(201).json({ ok: true, user: sanitizeUser(rows[0]) });
  } catch (err) {
    if (err?.code === '23505') {
      return res.status(409).json({ error: '该用户名已存在' });
    }
    next(err);
  }
});

app.patch('/api/auth/users/:id/permissions', requireAdminAuth, async (req, res, next) => {
  try {
    const userId = String(req.params.id || '').trim();
    const { rows: existingRows } = await pool.query('SELECT * FROM users WHERE id = $1', [userId]);
    if (!existingRows.length) {
      return res.status(404).json({ error: '账号不存在' });
    }
    const target = existingRows[0];
    const nextRole = req.body?.role !== undefined ? String(req.body.role).trim() : target.role;
    const nextStatus =
      req.body?.status !== undefined
        ? String(req.body.status).toUpperCase() === 'DISABLED'
          ? 'DISABLED'
          : 'ACTIVE'
        : target.status;
    const nextModules =
      req.body?.allowed_modules !== undefined
        ? normalizeAllowedModules(req.body.allowed_modules, nextRole)
        : normalizeAllowedModules(target.allowed_modules, nextRole);

    if (target.role === 'admin' && (nextRole !== 'admin' || nextStatus !== 'ACTIVE')) {
      const { rows: adminCountRows } = await pool.query(
        "SELECT COUNT(*)::int AS c FROM users WHERE role = 'admin' AND status = 'ACTIVE' AND id != $1",
        [userId]
      );
      if (adminCountRows[0].c === 0) {
        return res.status(400).json({ error: '系统至少需要保留一名启用状态的超级管理员' });
      }
    }

    const newPassword = req.body?.new_password ? String(req.body.new_password) : '';
    if (newPassword && newPassword.length < 8) {
      return res.status(400).json({ error: '重置密码长度至少为 8 位' });
    }

    const { rows } = newPassword
      ? await pool.query(
          `UPDATE users
           SET role = $1, allowed_modules = $2::jsonb, status = $3, password_hash = $4
           WHERE id = $5
           RETURNING *`,
          [nextRole, JSON.stringify(nextModules), nextStatus, hashPassword(newPassword), userId]
        )
      : await pool.query(
          `UPDATE users
           SET role = $1, allowed_modules = $2::jsonb, status = $3
           WHERE id = $4
           RETURNING *`,
          [nextRole, JSON.stringify(nextModules), nextStatus, userId]
        );

    if (nextStatus === 'DISABLED') {
      await pool.query('DELETE FROM user_sessions WHERE user_id = $1', [userId]);
    }

    await recordPlatformAudit(pool, {
      actor: req.authUser?.username || 'admin',
      actorRole: req.authUser?.role || 'admin',
      module: 'rbac_permissions',
      action: 'update_permissions',
      targetType: 'user',
      targetId: userId,
      before: { role: target.role, status: target.status, allowed_modules: target.allowed_modules },
      after: { role: nextRole, status: nextStatus, allowed_modules: nextModules, password_reset: Boolean(newPassword) },
      detail: `更新账号 ${target.username} 权限（角色：${nextRole}，状态：${nextStatus}，模块数：${nextModules.includes('*') ? '全部' : nextModules.length}）`,
    });

    res.json({ ok: true, user: sanitizeUser(rows[0]) });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/auth/users/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const userId = String(req.params.id || '').trim();
    if (req.authUser?.id && req.authUser.id === userId) {
      return res.status(400).json({ error: '不能删除当前登录账号' });
    }
    const { rows: existingRows } = await pool.query('SELECT * FROM users WHERE id = $1', [userId]);
    if (!existingRows.length) {
      return res.status(404).json({ error: '账号不存在' });
    }
    const target = existingRows[0];
    if (target.role === 'admin') {
      const { rows: adminCountRows } = await pool.query(
        "SELECT COUNT(*)::int AS c FROM users WHERE role = 'admin' AND status = 'ACTIVE' AND id != $1",
        [userId]
      );
      if (adminCountRows[0].c === 0) {
        return res.status(400).json({ error: '不能删除最后一名超级管理员' });
      }
    }
    await pool.query('DELETE FROM users WHERE id = $1', [userId]);
    await recordPlatformAudit(pool, {
      actor: req.authUser?.username || 'admin',
      actorRole: req.authUser?.role || 'admin',
      module: 'rbac_permissions',
      action: 'delete_user',
      targetType: 'user',
      targetId: userId,
      before: { username: target.username, role: target.role },
      detail: `删除账号 ${target.username}`,
    });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.get('/api/auth/audit-logs', requireAdminAuth, async (req, res, next) => {
  try {
    const { status = '', method = '', q = '' } = req.query;
    const where = [];
    const params = [];
    let p = 1;
    if (status) {
      params.push(status);
      where.push(`status = $${p++}`);
    }
    if (method) {
      params.push(method);
      where.push(`auth_method = $${p++}`);
    }
    if (q && String(q).trim()) {
      params.push(`%${String(q).trim()}%`);
      const ph = `$${p++}`;
      where.push(`(username ILIKE ${ph} OR phone ILIKE ${ph} OR ip_address ILIKE ${ph} OR detail ILIKE ${ph})`);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

    const [logsRes, statsRes, usersRes] = await Promise.all([
      pool.query(`SELECT * FROM login_audit_logs ${whereSql} ORDER BY created_at DESC LIMIT 80`, params),
      pool.query(`
        SELECT
          (SELECT COUNT(*)::int FROM login_audit_logs WHERE created_at >= CURRENT_DATE) AS today_events,
          (SELECT COUNT(*)::int FROM login_audit_logs WHERE status = 'FAILED') AS total_failed,
          (SELECT COUNT(*)::int FROM user_sessions WHERE expires_at > NOW()) AS active_sessions,
          (SELECT COUNT(*)::int FROM users) AS total_users,
          (SELECT COUNT(*)::int FROM users WHERE mfa_sms_enabled = TRUE) AS mfa_users
      `),
      pool.query('SELECT * FROM users ORDER BY created_at ASC'),
    ]);

    res.json({
      logs: logsRes.rows,
      stats: statsRes.rows[0],
      users: usersRes.rows.map(sanitizeUser),
    });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// 10. Hot Threat Intelligence Radar (Media Hype + Exploit Ease + 90+ Enterprise Components)
// =========================================================================
app.get('/api/hot-intel/rankings', async (req, res, next) => {
  try {
    const { category = '', component = '', days = '365', source = '' } = req.query;
    const [rankings, articlesRes, totalArtRes, feeds, settings] = await Promise.all([
      getHotEnterpriseRankings({
        category: String(category || ''),
        component: String(component || ''),
        days: Number(days) || 365,
        limit: 80,
      }),
      pool.query(
        source
          ? `SELECT * FROM intel_articles WHERE source_domain = $1 ORDER BY published_at DESC LIMIT 80`
          : `SELECT * FROM intel_articles ORDER BY published_at DESC LIMIT 80`,
        source ? [String(source)] : []
      ),
      pool.query('SELECT COUNT(*)::int AS c FROM intel_articles'),
      getMediaFeeds(),
      getHotIntelSettings(),
    ]);

    const { items: dedupedArticles, savedCount: dedupedSaved } = dedupeArticles(articlesRes.rows);
    const clusters = clusterIntelEvents(dedupedArticles, rankings);
    const p0Count = rankings.filter((r) => r.priority_tier === 'P0_IMMEDIATE').length;
    const workingPocCount = rankings.filter((r) => r.has_working_poc).length;
    const featured = rankings
      .filter((r) => r.act_today || (r.emergency_score >= 68 && (r.has_working_poc || r.media_mentions > 0)))
      .slice(0, 20);
    const persistedRefreshAt =
      getLastHotIntelRefreshAt() ||
      feeds
        .map((f) => f.last_synced_at)
        .filter(Boolean)
        .sort()
        .at(-1) ||
      null;

    res.json({
      featured,
      rankings,
      articles: dedupedArticles.slice(0, 60),
      clusters: clusters.slice(0, 25),
      feeds,
      settings,
      componentGroups: ENTERPRISE_COMPONENT_GROUPS,
      stats: {
        mediaSources: feeds.filter((f) => f.enabled).length,
        totalArticles: totalArtRes.rows[0]?.c || 0,
        matchedHotVulns: rankings.length,
        featuredCount: featured.length,
        p0Immediate: p0Count,
        actToday: p0Count,
        workingPoc: workingPocCount,
        clusterCount: clusters.length,
        dedupedSaved,
        totalComponents: ENTERPRISE_COMPONENT_GROUPS.reduce((acc, g) => acc + g.items.length, 0),
        lastRefreshedAt: persistedRefreshAt,
      },
    });
  } catch (err) {
    next(err);
  }
});

// Live VulnHOT-aligned Endpoints (Featured, All Dynamics, Hot Topics, Daily/Weekly/Monthly Brief)
app.get('/api/hot-intel/vulnhot/items', async (req, res, next) => {
  try {
    const data = await getVulnHotItems(pool, {
      mode: String(req.query.mode || 'selected'),
      window: String(req.query.window || '7d'),
      category: String(req.query.category || ''),
      q: String(req.query.q || ''),
      limit: Number(req.query.limit) || 50,
    });
    res.json(data);
  } catch (err) {
    next(err);
  }
});

app.get('/api/hot-intel/vulnhot/hot-topics', async (_req, res, next) => {
  try {
    res.json(await getVulnHotTopics(pool));
  } catch (err) {
    next(err);
  }
});

app.get('/api/hot-intel/vulnhot/brief', async (req, res, next) => {
  try {
    res.json(await getVulnHotBrief(pool, String(req.query.period || 'daily'), String(req.query.key || '')));
  } catch (err) {
    next(err);
  }
});

app.get('/api/hot-intel/vulnhot/brief-archive', async (req, res, next) => {
  try {
    res.json(await getVulnHotBriefArchive(String(req.query.period || 'daily')));
  } catch (err) {
    next(err);
  }
});

// Fast standalone paginated & deduped vulnerability dynamics feed
app.get('/api/hot-intel/feed', async (req, res, next) => {
  try {
    const data = await getVulnDynamicsFeed(pool, {
      source: String(req.query.source || ''),
      q: String(req.query.q || ''),
      hasCve: String(req.query.has_cve || '') === 'true',
      page: Number(req.query.page) || 1,
      pageSize: Number(req.query.pageSize) || 25,
    });
    res.json(data);
  } catch (err) {
    next(err);
  }
});

// Global Public PoC / Exploit / Nuclei Index (with sort & pagination)
app.get('/api/hot-intel/poc-index', async (req, res, next) => {
  try {
    const data = await getPocIndex(pool, {
      q: String(req.query.q || ''),
      source: String(req.query.source || ''),
      verifiedOnly: String(req.query.verified || '') === 'true',
      sort: String(req.query.sort || 'recommended'),
      page: Number(req.query.page) || 1,
      pageSize: Number(req.query.pageSize) || 30,
      limit: req.query.limit ? Number(req.query.limit) : undefined,
    });
    res.json(data);
  } catch (err) {
    next(err);
  }
});

// Domestic SRC Intelligence Feed (VulnHOT /src-intel.data: changes, butian, vulbox, self-built SRC)
app.get('/api/hot-intel/src-intel', async (req, res, next) => {
  try {
    const data = await getSrcIntelFeed(pool, {
      tab: String(req.query.tab || 'changes'),
      q: String(req.query.q || ''),
      industry: String(req.query.industry || ''),
      limit: Number(req.query.limit) || 150,
    });
    res.json(data);
  } catch (err) {
    next(err);
  }
});

// Deterministic rule-based Daily Security Brief (VulnHot-style zero-LLM compilation)
app.get('/api/hot-intel/daily-brief', async (req, res, next) => {
  try {
    const days = Math.max(7, Math.min(365, Number(req.query.days) || 30));
    const [rankings, articlesRes] = await Promise.all([
      getHotEnterpriseRankings({ days, limit: 50 }),
      pool.query(`SELECT * FROM intel_articles ORDER BY published_at DESC LIMIT 80`),
    ]);
    const { items: deduped } = dedupeArticles(articlesRes.rows);
    const clusters = clusterIntelEvents(deduped, rankings);
    const brief = buildDailyIntelBrief(rankings, clusters);
    if (String(req.query.format || '') === 'markdown') {
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      return res.send(brief.markdown);
    }
    res.json(brief);
  } catch (err) {
    next(err);
  }
});

// VulnHot-style RSS 2.0 subscription feed
app.get('/api/intel/rss.xml', async (req, res, next) => {
  try {
    const tier = String(req.query.tier || '').trim();
    const component = String(req.query.component || '').trim();
    const days = Math.max(7, Math.min(365, Number(req.query.days) || 90));
    let rankings = await getHotEnterpriseRankings({ component, days, limit: 50 });
    if (tier && ['P0_IMMEDIATE', 'P1_WATCH', 'P2_BASELINE'].includes(tier)) {
      rankings = rankings.filter((r) => r.priority_tier === tier);
    }
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'http';
    const host = req.headers['x-forwarded-host'] || req.get('host') || 'localhost:8080';
    const xml = buildIntelRssXml(rankings, {
      baseUrl: `${proto}://${host}`,
      title: component ? `AegisOps 情报订阅 · ${component}` : 'AegisOps 热点漏洞情报订阅',
    });
    res.setHeader('Content-Type', 'application/rss+xml; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.send(xml);
  } catch (err) {
    next(err);
  }
});

// VulnHot-style Agent-native llms.txt intelligence index
app.get('/api/intel/llms.txt', async (req, res, next) => {
  try {
    const [rankings, articlesRes] = await Promise.all([
      getHotEnterpriseRankings({ days: 90, limit: 30 }),
      pool.query(`SELECT * FROM intel_articles ORDER BY published_at DESC LIMIT 60`),
    ]);
    const { items: deduped } = dedupeArticles(articlesRes.rows);
    const clusters = clusterIntelEvents(deduped, rankings);
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'http';
    const host = req.headers['x-forwarded-host'] || req.get('host') || 'localhost:8080';
    const txt = buildIntelLlmsTxt(rankings, clusters, { baseUrl: `${proto}://${host}` });
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.send(txt);
  } catch (err) {
    next(err);
  }
});

// VulnHot-style Agent-native JSON / Markdown structured feed
app.get('/api/intel/agent-feed', async (req, res, next) => {
  try {
    const tier = String(req.query.tier || '').trim();
    const component = String(req.query.component || '').trim();
    const limit = Math.max(1, Math.min(100, Number(req.query.limit) || 25));
    const days = Math.max(7, Math.min(365, Number(req.query.days) || 90));
    let rankings = await getHotEnterpriseRankings({ component, days, limit: 80 });
    if (tier && ['P0_IMMEDIATE', 'P1_WATCH', 'P2_BASELINE'].includes(tier)) {
      rankings = rankings.filter((r) => r.priority_tier === tier);
    }
    const items = rankings.slice(0, limit).map((r) => ({
      cve_id: r.cve_id,
      title: r.title,
      severity: r.severity,
      cvss_v3: r.cvss_v3_score,
      epss: r.epss_score,
      is_kev: r.is_kev === 1,
      has_working_poc: Boolean(r.has_working_poc),
      act_today: Boolean(r.act_today),
      priority_tier: r.priority_tier,
      action_verdict: r.action_verdict,
      action_reason: r.action_reason,
      emergency_score: r.emergency_score,
      components: r.matched_components,
      media_sources: r.media_sources,
      published_date: r.published_date,
    }));
    if (String(req.query.format || '') === 'markdown') {
      const md = [
        `# AegisOps Agent Intelligence Feed (${new Date().toISOString().slice(0, 10)})`,
        '',
        ...items.map(
          (i) =>
            `- **${i.cve_id}** [${i.action_verdict} | Score ${i.emergency_score}] ${i.title} (Components: ${
              i.components.join(', ') || 'N/A'
            } | PoC: ${i.has_working_poc ? 'Yes' : 'No'} | KEV: ${i.is_kev ? 'Yes' : 'No'})`
        ),
      ].join('\n');
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      return res.send(md);
    }
    res.json({
      schema: 'aegisops.intel.agent-feed.v1',
      generated_at: new Date().toISOString(),
      total: items.length,
      act_today_count: items.filter((i) => i.act_today).length,
      items,
    });
  } catch (err) {
    next(err);
  }
});

// Real-time SSE stream: pushes instant updates to frontend whenever backend refreshes or settings change
app.get('/api/hot-intel/stream', async (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  const settings = await getHotIntelSettings().catch(() => null);
  res.write(
    `event: connected\ndata: ${JSON.stringify({ lastRefreshedAt: getLastHotIntelRefreshAt(), settings })}\n\n`
  );
  const unsubscribe = subscribeHotIntelStream(res);
  const keepalive = setInterval(() => {
    try {
      res.write(': keepalive\n\n');
    } catch {
      clearInterval(keepalive);
    }
  }, 25_000);

  req.on('close', () => {
    clearInterval(keepalive);
    unsubscribe();
  });
});

app.get('/api/hot-intel/config', async (_req, res, next) => {
  try {
    const [feeds, settings] = await Promise.all([getMediaFeeds(), getHotIntelSettings()]);
    res.json({ feeds, settings, lastRefreshedAt: getLastHotIntelRefreshAt() });
  } catch (err) {
    next(err);
  }
});

app.put('/api/hot-intel/settings', requireAdminAuth, async (req, res, next) => {
  try {
    const settings = await saveHotIntelSettings(req.body || {});
    res.json({ ok: true, settings });
  } catch (err) {
    next(err);
  }
});

app.post('/api/hot-intel/feeds', requireAdminAuth, async (req, res, next) => {
  try {
    const { name, domain, url, weight, enabled } = req.body || {};
    if (!name || !url) return res.status(400).json({ error: '媒体名称与 RSS/Atom 地址不能为空' });
    await assertSafeOutboundUrl(url, '媒体源 URL');
    const feed = await createMediaFeed({ name, domain, url, weight, enabled });
    res.status(201).json({ ok: true, feed });
  } catch (err) {
    next(err);
  }
});

app.put('/api/hot-intel/feeds/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const { url } = req.body || {};
    if (url) await assertSafeOutboundUrl(url, '媒体源 URL');
    const feed = await updateMediaFeed(req.params.id, req.body || {});
    if (!feed) return res.status(404).json({ error: '未找到指定媒体源' });
    res.json({ ok: true, feed });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/hot-intel/feeds/:id', requireAdminAuth, async (req, res, next) => {
  try {
    await deleteMediaFeed(req.params.id);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/hot-intel/refresh', requireAdminAuth, async (_req, res, next) => {
  try {
    const result = await refreshHotIntelFeeds();
    res.json(result);
  } catch (err) {
    next(err);
  }
});

app.post('/api/hot-intel/:cveId/click', async (req, res, next) => {
  try {
    const result = await recordHotspotClick(req.params.cveId);
    res.json(result);
  } catch (err) {
    next(err);
  }
});

app.post('/api/hot-intel/:cveId/ai-analyze', requireAdminAuth, async (req, res, next) => {
  try {
    const result = await analyzeHotspotWithAi(req.params.cveId);
    res.json(result);
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// 10. Data Security Center (Assets, Lineage, Catalog, Classification, Masking, Baselines, Risk Audit)
// =========================================================================
app.get('/api/data-security/overview', async (_req, res, next) => {
  try {
    res.json(await getDataSecurityOverview(pool));
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/discover', requireAdminAuth, async (_req, res, next) => {
  try {
    await seedAndDiscoverDataSecurity(pool);
    res.json({ ok: true, overview: await getDataSecurityOverview(pool) });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/assets', async (req, res, next) => {
  try {
    const items = await listDataAssets(pool, {
      asset_type: String(req.query.asset_type || 'all'),
      sensitivity: String(req.query.sensitivity || 'all'),
      q: String(req.query.q || ''),
    });
    res.json({ items });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/lineage', async (_req, res, next) => {
  try {
    res.json(await listLineage(pool));
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/catalog', async (req, res, next) => {
  try {
    const groups = await listCatalog(pool, String(req.query.q || ''));
    res.json({ groups });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/rules', async (_req, res, next) => {
  try {
    res.json({ items: await listClassificationRules(pool), templates: getClassificationTemplates() });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/rules', requireAdminAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    if (!body.name) return res.status(400).json({ error: '规则名称不能为空' });
    if ((body.recognition_mode || 'regex') === 'regex' && !body.pattern && !body.content_pattern) {
      return res.status(400).json({ error: '手工正则规则需填写字段名正则或内容值正则' });
    }
    const rule = await createClassificationRule(pool, body);
    res.json({ ok: true, rule });
  } catch (err) {
    next(err);
  }
});

app.put('/api/data-security/rules/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const rule = await updateClassificationRule(pool, req.params.id, req.body || {});
    if (!rule) return res.status(404).json({ error: '规则不存在' });
    res.json({ ok: true, rule });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/data-security/rules/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteClassificationRule(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '规则不存在' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/rules/test', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await testClassificationRule(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/rules/templates/:templateId', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await applyClassificationTemplate(pool, req.params.templateId));
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/classification/ai-scan', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await runAiClassificationScan(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/classification/apply', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await applyAiClassificationSuggestions(pool, req.body?.suggestions || []));
  } catch (err) {
    next(err);
  }
});

app.patch('/api/data-security/rules/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const rule = await toggleClassificationRule(pool, req.params.id, req.body?.enabled);
    if (!rule) return res.status(404).json({ error: '规则不存在' });
    res.json({ ok: true, rule });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/categories', async (_req, res, next) => {
  try {
    res.json({ items: await listClassificationCategories(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/categories', requireAdminAuth, async (req, res, next) => {
  try {
    if (!req.body?.name) return res.status(400).json({ error: '分类名称不能为空' });
    const category = await createClassificationCategory(pool, req.body);
    res.json({ ok: true, category });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/data-security/categories/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteClassificationCategory(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '分类节点不存在' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// Enhanced Data Masking (6-Family Algorithms, Templates, Static 5-Step & Runs, ExecDatamask)
// =========================================================================
app.get('/api/data-security/masking-algorithms', (_req, res) => {
  res.json({ items: MASKING_ALGO_CATALOG });
});

app.get('/api/data-security/masking-templates', async (_req, res, next) => {
  try {
    res.json({ items: await listMaskingTemplates(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/masking-templates', requireAdminAuth, async (req, res, next) => {
  try {
    const item = await createMaskingTemplate(pool, req.body);
    res.status(201).json({ ok: true, item });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/data-security/masking-templates/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteMaskingTemplate(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '脱敏模板不存在' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/static-masking-jobs/v2', requireAdminAuth, async (req, res, next) => {
  try {
    const job = await createEnhancedStaticMaskingJob(pool, req.body);
    res.status(201).json({ ok: true, job });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/static-masking-jobs/test-target', requireAdminAuth, async (req, res) => {
  const { target_storage_type = 'database', target_db = '', target_table = '' } = req.body || {};
  const cleanTable = String(target_table).trim();
  if (!cleanTable) {
    return res.status(400).json({ ok: false, error: '目标表名或目标文件名不能为空' });
  }
  if (target_storage_type === 'file') {
    if (cleanTable.includes('..') || cleanTable.startsWith('/')) {
      return res.status(400).json({ ok: false, error: '目标文件名不允许包含路径穿越或绝对路径' });
    }
    return res.json({
      ok: true,
      mode: 'local_export_validation',
      message: `目标导出文件「${target_db || 'local-export'}/${cleanTable}」路径格式校验通过`,
    });
  }
  if (!/^[a-zA-Z_][a-zA-Z0-9_.-]{0,127}$/.test(cleanTable)) {
    return res.status(400).json({ ok: false, error: '目标表名包含非法字符' });
  }
  try {
    await pool.query('SELECT 1');
    const { rows } = await pool.query(
      `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1) AS exists`,
      [cleanTable]
    );
    const exists = Boolean(rows[0]?.exists);
    return res.json({
      ok: true,
      table_exists: exists,
      message: exists
        ? `PostgreSQL 连通正常，目标表「${target_db || 'public'}.${cleanTable}」已存在`
        : `PostgreSQL 连通正常，目标表「${target_db || 'public'}.${cleanTable}」尚未创建（执行时需建表或导出 CSV）`,
    });
  } catch (err) {
    return res.status(503).json({ ok: false, error: `数据库连接测试失败：${err.message}` });
  }
});

app.patch('/api/data-security/static-masking-jobs/:id/toggle', requireAdminAuth, async (req, res, next) => {
  try {
    const job = await toggleStaticMaskingJob(pool, req.params.id, req.body?.enabled);
    if (!job) return res.status(404).json({ error: '脱敏任务不存在' });
    res.json({ ok: true, job });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/static-masking-jobs/:id/run-v2', requireAdminAuth, async (req, res, next) => {
  try {
    const result = await runEnhancedStaticMaskingJob(pool, req.params.id, String(req.body?.trigger_type || 'manual'));
    if (!result) return res.status(404).json({ error: '脱敏任务不存在' });
    res.json({ ok: true, ...result });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/static-masking-runs', async (req, res, next) => {
  try {
    res.json({ items: await listStaticMaskingRuns(pool, Number(req.query.limit || 50)) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/static-masking-runs/:runId/abort', requireAdminAuth, async (req, res, next) => {
  try {
    const run = await abortStaticMaskingRun(pool, req.params.runId);
    if (!run) return res.status(404).json({ error: '任务执行记录不存在' });
    res.json({ ok: true, run });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/static-masking-runs/:runId/download', async (req, res, next) => {
  try {
    const row = await getStaticMaskingRunCsv(pool, req.params.runId);
    if (!row) return res.status(404).json({ error: '脱敏文件不存在' });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="masked_${row.id}.csv"`);
    res.send(`\uFEFF${row.output_csv || ''}`);
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/exec-datamask', async (req, res, next) => {
  try {
    const { ip } = getClientMeta(req);
    const sess = await getSessionUser(req).catch(() => null);
    const accountName = sess?.user?.username || String(req.body?.account || 'api_client');
    const result = await execDynamicDatamask(pool, {
      templateId: req.body?.templateId || req.body?.TemplateId || 'tpl_pii_field',
      data: req.body?.data ?? req.body?.Data,
      accountName,
      clientIp: ip,
    });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/dynamic-masking-logs', async (_req, res, next) => {
  try {
    res.json({ items: await listDynamicMaskingLogs(pool) });
  } catch (err) {
    next(err);
  }
});

// ================= KMS Integration & Envelope Column Encryption =================
app.get('/api/data-security/kms/providers', async (_req, res, next) => {
  try {
    res.json({ items: await listKmsProviders(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/kms/providers', requireAdminAuth, async (req, res, next) => {
  try {
    const provider = await createKmsProvider(pool, req.body || {});
    res.json({ ok: true, provider });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/data-security/kms/providers/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const provider = await updateKmsProvider(pool, req.params.id, req.body || {});
    res.json({ ok: true, provider });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/data-security/kms/providers/:id', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await deleteKmsProvider(pool, req.params.id));
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/kms/providers/:id/test', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await testKmsProvider(pool, req.params.id));
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/kms/keys', async (req, res, next) => {
  try {
    res.json({ items: await listKmsKeys(pool, String(req.query.provider_id || '')) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/kms/keys', requireAdminAuth, async (req, res, next) => {
  try {
    const key = await createKmsKey(pool, req.body || {});
    res.json({ ok: true, key });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/kms/keys/:id/rotate', requireAdminAuth, async (req, res, next) => {
  try {
    const key = await rotateKmsKey(pool, req.params.id);
    res.json({ ok: true, key });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/kms/column-crypto', async (req, res, next) => {
  try {
    res.json(await executeKmsColumnCrypto(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/classification-tasks', async (_req, res, next) => {
  try {
    res.json({ items: await listClassificationTasks(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/classification-tasks', requireAdminAuth, async (req, res, next) => {
  try {
    if (!req.body?.name) return res.status(400).json({ error: '识别任务名称不能为空' });
    const task = await createClassificationTask(pool, req.body);
    res.json({ ok: true, task });
  } catch (err) {
    next(err);
  }
});

app.put('/api/data-security/classification-tasks/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const task = await updateClassificationTask(pool, req.params.id, req.body);
    if (!task) return res.status(404).json({ error: '识别任务不存在' });
    res.json({ ok: true, task });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/classification-tasks/:id/pause', requireAdminAuth, async (req, res, next) => {
  try {
    const task = await pauseClassificationTask(pool, req.params.id);
    if (!task) return res.status(404).json({ error: '识别任务不存在' });
    res.json({ ok: true, task });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/classification-tasks/:id/clone', requireAdminAuth, async (req, res, next) => {
  try {
    const task = await cloneClassificationTask(pool, req.params.id);
    if (!task) return res.status(404).json({ error: '识别任务不存在' });
    res.json({ ok: true, task });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/classification-tasks/:id/run', requireAdminAuth, async (req, res, next) => {
  try {
    const task = await runClassificationTask(pool, req.params.id);
    if (!task) return res.status(404).json({ error: '识别任务不存在' });
    res.json({ ok: true, task });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/data-security/classification-tasks/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteClassificationTask(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '识别任务不存在' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/data-security/assets/:id/classification', requireAdminAuth, async (req, res, next) => {
  try {
    const asset = await reviseAssetClassification(pool, req.params.id, req.body || {});
    if (!asset) return res.status(404).json({ error: '数据资产不存在' });
    res.json({ ok: true, asset });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/masking', async (_req, res, next) => {
  try {
    res.json({ items: await listMaskingPolicies(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/masking', requireAdminAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    if (!body.name) return res.status(400).json({ error: '策略名称不能为空' });
    const policy = await createMaskingPolicy(pool, body);
    res.json({ ok: true, policy });
  } catch (err) {
    next(err);
  }
});

app.put('/api/data-security/masking/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const policy = await updateMaskingPolicy(pool, req.params.id, req.body || {});
    if (!policy) return res.status(404).json({ error: '脱敏/加密策略不存在' });
    res.json({ ok: true, policy });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/data-security/masking/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteMaskingPolicy(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '脱敏/加密策略不存在' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/api-masking/transform', async (req, res, next) => {
  try {
    const { mode = 'auto_mask', fields = [], payload, algo_params = {}, role = '', whitelist_roles = 'super_admin' } = req.body || {};
    if (payload === undefined) return res.status(400).json({ error: '缺少 payload 参数' });
    res.json(applyApiDynamicTransform({ mode, fields, payload, algo_params, role, whitelist_roles }));
  } catch (err) {
    next(err);
  }
});

app.patch('/api/data-security/masking/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const policy = await toggleMaskingPolicy(pool, req.params.id, req.body?.enabled);
    if (!policy) return res.status(404).json({ error: '脱敏策略不存在' });
    res.json({ ok: true, policy });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/static-masking-jobs', async (_req, res, next) => {
  try {
    res.json({ items: await listStaticMaskingJobs(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/static-masking-jobs', requireAdminAuth, async (req, res, next) => {
  try {
    const { name, source_asset, target_destination, rules } = req.body || {};
    if (!name || !source_asset || !target_destination) {
      return res.status(400).json({ error: '任务名称、源资产与目标位置不能为空' });
    }
    const job = await createStaticMaskingJob(pool, { name, source_asset, target_destination, rules });
    res.json({ ok: true, job });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/static-masking-jobs/:id/run', requireAdminAuth, async (req, res, next) => {
  try {
    const job = await runStaticMaskingJob(pool, req.params.id);
    if (!job) return res.status(404).json({ error: '静态脱敏任务不存在' });
    res.json({ ok: true, job });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/data-security/static-masking-jobs/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteStaticMaskingJob(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '静态脱敏任务不存在' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/baselines', async (_req, res, next) => {
  try {
    res.json({ items: await listBaselines(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/baselines/scan', requireAdminAuth, async (_req, res, next) => {
  try {
    await seedAndDiscoverDataSecurity(pool);
    const items = await listBaselines(pool);
    res.json({ ok: true, items, overview: await getDataSecurityOverview(pool) });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/audit-rules', async (req, res, next) => {
  try {
    const items = await listAuditRules(pool, { scenario: String(req.query.scenario || 'all') });
    res.json({ items });
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/audit-rules', requireAdminAuth, async (req, res, next) => {
  try {
    const { name, scenario, severity, log_source, match_pattern, threshold_count, action, description } = req.body || {};
    if (!name || !match_pattern) return res.status(400).json({ error: '审计规则名称与匹配正则不能为空' });
    const rule = await createAuditRule(pool, { name, scenario, severity, log_source, match_pattern, threshold_count, action, description });
    res.json({ ok: true, rule });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/data-security/audit-rules/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const rule = await toggleAuditRule(pool, req.params.id, req.body?.enabled);
    if (!rule) return res.status(404).json({ error: '审计规则不存在' });
    res.json({ ok: true, rule });
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/unified-audit', async (req, res, next) => {
  try {
    res.json(
      await listUnifiedAuditEvents(pool, {
        scenario: String(req.query.scenario || 'all'),
        status: String(req.query.status || 'all'),
        severity: String(req.query.severity || 'all'),
        q: String(req.query.q || ''),
      })
    );
  } catch (err) {
    next(err);
  }
});

app.post('/api/data-security/audit/ingest', requireAdminAuth, async (req, res, next) => {
  try {
    const { log_source, actor, source_ip, asset_name, message, scenario } = req.body || {};
    if (!message && !asset_name) return res.status(400).json({ error: '日志内容或目标资产不能为空' });
    res.json(await ingestAuditLog(pool, { log_source, actor, source_ip, asset_name, message, scenario }));
  } catch (err) {
    next(err);
  }
});

app.get('/api/data-security/risk-events', async (req, res, next) => {
  try {
    const items = await listRiskEvents(pool, {
      status: String(req.query.status || 'all'),
      severity: String(req.query.severity || 'all'),
      scenario: String(req.query.scenario || 'all'),
    });
    res.json({ items });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/data-security/risk-events/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const event = await updateRiskEventStatus(pool, req.params.id, String(req.body?.status || 'resolved'));
    if (!event) return res.status(404).json({ error: '事件不存在' });
    res.json({ ok: true, event });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// 11. Independent Asset Governance Platform (Hosts / DB / Websites / Cloud-PAM / Open Agents)
// =========================================================================
async function inventoryUser(req) {
  const user = (await getSessionUser(req))?.user;
  if (!user) throw Object.assign(new Error('请登录后查看资产台账'), { status: 401 });
  const modules = normalizeAllowedModules(user.allowed_modules, user.role);
  if (!modules.includes('*') && !modules.includes('assets')) {
    throw Object.assign(new Error('没有资产中心权限'), { status: 403 });
  }
  return user;
}

app.get('/api/asset-platform/inventory/:kind', async (req, res, next) => {
  try {
    const user = await inventoryUser(req);
    res.json({ ...await inventoryDetails(pool, req.params.kind), canEdit: user.role === 'admin' });
  } catch (err) { next(err); }
});

app.post('/api/asset-platform/inventory/:kind', requireAdminAuth, async (req, res, next) => {
  try {
    const user = await inventoryUser(req);
    if (user.role !== 'admin') return res.status(403).json({ error: '仅管理员可维护资产台账' });
    const { kind } = req.params;
    const payload = req.body || {};
    const saved = await saveInventory(pool, kind, payload);
    const firstRow = Array.isArray(payload.rows) && payload.rows.length > 0 && payload.rows[0] && typeof payload.rows[0] === 'object' ? payload.rows[0] : null;
    if (kind === 'hosts' && payload.id && firstRow && ['ip_address','ports','business_system'].some(k => k in firstRow)) {
      const { rows: [host] } = await pool.query('SELECT hostname, ip_address, business_system FROM asset_platform_hosts WHERE id=$1', [payload.id]);
      if (host) await triggerAssetChangeAclAudit(pool, {
        trigger_type: 'asset_updated', asset_name: host.hostname, asset_ip: host.ip_address,
        business_system: host.business_system, change_detail: '主机 IP/端口/业务归属发生变更',
      }).catch(() => null);
    }
    res.json(saved);
  } catch (err) { next(err); }
});

app.get('/api/asset-platform/hosts', async (_req, res, next) => {
  try {
    res.json({ items: await listPlatformHosts(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/hosts', requireAdminAuth, async (req, res, next) => {
  try {
    res.json({ ok: true, host: await createPlatformHost(pool, req.body || {}) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/hosts/batch', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await batchIngestPlatformHosts(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/hosts/preview-map', requireAdminAuth, (req, res, next) => {
  try {
    res.json(previewAutoMapHosts(req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.get('/api/asset-platform/scripts/:kind', (req, res, next) => {
  try {
    const reqOrigin = req.query?.origin || `${req.protocol}://${req.get('host') || 'localhost:8080'}`;
    const tpl = renderHostCollectionScript(req.params.kind, reqOrigin);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    if (String(req.query?.download || '') === '1') {
      res.setHeader('Content-Disposition', `attachment; filename="${tpl.filename}"`);
    }
    res.send(tpl.content);
  } catch (err) {
    next(err);
  }
});

app.patch('/api/asset-platform/hosts/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const prevRes = await pool.query('SELECT hostname, ip_address, ports, business_system, status FROM asset_platform_hosts WHERE id = $1', [req.params.id]);
    const prev = prevRes.rows[0] || null;
    const host = await updatePlatformHost(pool, req.params.id, req.body || {});
    if (!host) return res.status(404).json({ error: '主机记录不存在' });
    let acl_audit_alert = null;
    const changed =
      !prev ||
      prev.ip_address !== host.ip_address ||
      prev.ports !== host.ports ||
      prev.business_system !== host.business_system ||
      prev.status !== host.status;
    if (changed) {
      const isOff = ['offline', 'decommissioned', 'retired'].includes(String(host.status || '').toLowerCase());
      acl_audit_alert = await triggerAssetChangeAclAudit(pool, {
        trigger_type: isOff ? 'asset_offline' : 'asset_updated',
        asset_name: host.hostname,
        asset_ip: host.ip_address,
        business_system: host.business_system,
        change_detail: isOff ? '主机状态变更为已下线' : '主机 IP/端口/业务归属发生变更',
      }).catch(() => null);
    }
    res.json({ ok: true, host, acl_audit_alert });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/asset-platform/hosts/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const prevRes = await pool.query('SELECT hostname, ip_address, business_system FROM asset_platform_hosts WHERE id = $1', [req.params.id]);
    const prev = prevRes.rows[0] || null;
    const ok = await deletePlatformHost(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '主机记录不存在' });
    const acl_audit_alert = prev
      ? await triggerAssetChangeAclAudit(pool, {
          trigger_type: 'asset_deleted',
          asset_name: prev.hostname,
          asset_ip: prev.ip_address,
          business_system: prev.business_system,
          change_detail: '主机资产已从资产中心删除',
        }).catch(() => null)
      : null;
    res.json({ ok: true, acl_audit_alert });
  } catch (err) {
    next(err);
  }
});

app.get('/api/asset-platform/databases', async (_req, res, next) => {
  try {
    res.json({ items: await listPlatformDatabases(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/databases', requireAdminAuth, async (req, res, next) => {
  try {
    res.json({ ok: true, database: await createPlatformDatabase(pool, req.body || {}) });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/asset-platform/databases/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const db = await updatePlatformDatabase(pool, req.params.id, req.body || {});
    if (!db) return res.status(404).json({ error: '数据库实例不存在' });
    res.json({ ok: true, database: db });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/databases/:id/scan', requireAdminAuth, async (req, res, next) => {
  try {
    const db = await scanPlatformDatabase(pool, req.params.id);
    if (!db) return res.status(404).json({ error: '数据库实例不存在' });
    res.json({ ok: true, database: db });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/asset-platform/databases/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const prevRes = await pool.query('SELECT name, host, business_system FROM asset_platform_databases WHERE id = $1', [req.params.id]);
    const prev = prevRes.rows[0] || null;
    const ok = await deletePlatformDatabase(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '数据库实例不存在' });
    const acl_audit_alert = prev
      ? await triggerAssetChangeAclAudit(pool, {
          trigger_type: 'asset_deleted',
          asset_name: prev.name,
          asset_ip: prev.host,
          business_system: prev.business_system,
          change_detail: '数据库资产已删除',
        }).catch(() => null)
      : null;
    res.json({ ok: true, acl_audit_alert });
  } catch (err) {
    next(err);
  }
});

app.get('/api/asset-platform/websites', async (_req, res, next) => {
  try {
    res.json({ items: await listPlatformWebsites(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/websites', requireAdminAuth, async (req, res, next) => {
  try {
    res.json({ ok: true, website: await createPlatformWebsite(pool, req.body || {}) });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/asset-platform/websites/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const site = await updatePlatformWebsite(pool, req.params.id, req.body || {});
    if (!site) return res.status(404).json({ error: '网站资产不存在' });
    res.json({ ok: true, website: site });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/websites/discover-domain', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await discoverRootDomainWebsites(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/websites/:id/scan', requireAdminAuth, async (req, res, next) => {
  try {
    const site = await scanPlatformWebsite(pool, req.params.id);
    if (!site) return res.status(404).json({ error: '网站资产不存在' });
    res.json({ ok: true, website: site });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/asset-platform/websites/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const prevRes = await pool.query('SELECT target, resolved_ip, business_system FROM asset_platform_websites WHERE id = $1', [req.params.id]);
    const prev = prevRes.rows[0] || null;
    const ok = await deletePlatformWebsite(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '网站资产不存在' });
    const acl_audit_alert = prev
      ? await triggerAssetChangeAclAudit(pool, {
          trigger_type: 'asset_deleted',
          asset_name: prev.target,
          asset_ip: prev.resolved_ip,
          business_system: prev.business_system,
          change_detail: '网站资产已删除',
        }).catch(() => null)
      : null;
    res.json({ ok: true, acl_audit_alert });
  } catch (err) {
    next(err);
  }
});

app.get('/api/asset-platform/integrations', async (_req, res, next) => {
  try {
    res.json({ items: await listAssetIntegrations(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/integrations', requireAdminAuth, async (req, res, next) => {
  try {
    res.json({ ok: true, integration: await createAssetIntegration(pool, req.body || {}) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/integrations/:id/sync', requireAdminAuth, async (req, res, next) => {
  try {
    const result = await syncAssetIntegration(pool, req.params.id);
    if (!result) return res.status(404).json({ error: '对接配置不存在' });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

app.delete('/api/asset-platform/integrations/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteAssetIntegration(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '对接配置不存在' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/agents/heartbeat', async (req, res, next) => {
  try {
    res.json({ ok: true, host: await ingestOpenAgentHeartbeat(pool, req.body || {}) });
  } catch (err) {
    next(err);
  }
});

app.get('/api/asset-platform/business-profiles', async (_req, res, next) => {
  try {
    res.json({ items: await listAssetBusinessProfiles(pool) });
  } catch (err) {
    next(err);
  }
});

app.put('/api/asset-platform/business-profiles', requireAdminAuth, async (req, res, next) => {
  try {
    res.json({ ok: true, profile: await upsertAssetBusinessProfile(pool, req.body || {}) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/batch-tag', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await batchTagAssets(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.delete('/api/asset-platform/business-profiles/:assetKey', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteAssetBusinessProfile(pool, req.params.assetKey);
    if (!ok) return res.status(404).json({ error: '资产业务属性不存在' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// 12. Attack Surface Governance (Vulns / High-Risk Ports & ACL / Weak Pass)
// =========================================================================
let lastBackgroundEdrSyncTs = 0;
app.get('/api/attack-surface/findings', async (req, res, next) => {
  try {
    const category = String(req.query.category || '');
    if (req.query.sync_edr === 'true') {
      await syncEdrVulnsToUnifiedTable(pool).catch(() => {});
      lastBackgroundEdrSyncTs = Date.now();
    } else if (category === 'vuln' && Date.now() - lastBackgroundEdrSyncTs > 60_000) {
      lastBackgroundEdrSyncTs = Date.now();
      syncEdrVulnsToUnifiedTable(pool).catch(() => {});
    }
    res.json(
      await listAttackSurfaceFindings(pool, {
        category,
        status: String(req.query.status || ''),
        source_type: String(req.query.source_type || ''),
        asset_type: String(req.query.asset_type || ''),
        q: String(req.query.q || ''),
      })
    );
  } catch (err) {
    next(err);
  }
});

app.post('/api/attack-surface/ingest', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await ingestAttackSurfaceFindings(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.post('/api/attack-surface/code-audit/ingest', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(
      await ingestAttackSurfaceFindings(pool, {
        ...(req.body || {}),
        category: 'vuln',
        source_type: req.body?.source_type || 'code_audit_api',
        default_asset_type: 'code_repo',
      })
    );
  } catch (err) {
    next(err);
  }
});

app.patch('/api/attack-surface/findings/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const item = await updateAttackSurfaceFindingStatus(pool, req.params.id, req.body?.status);
    if (!item) return res.status(404).json({ error: '记录不存在' });
    res.json({ ok: true, item });
  } catch (err) {
    next(err);
  }
});

app.post('/api/asset-platform/scan-target', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(
      await scanAssetTarget(pool, {
        ...(req.body || {}),
        callback_origin: String(req.headers.origin || ''),
      })
    );
  } catch (err) {
    next(err);
  }
});

app.delete('/api/attack-surface/findings/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteAttackSurfaceFinding(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '记录不存在' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// External Security Events (Lightweight API Ingest + SOAR Dispatch)
// =========================================================================
app.get('/api/security-events/sources', async (_req, res, next) => {
  try {
    res.json({ items: await listEventSources(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/security-events/sources', requireAdminAuth, async (req, res, next) => {
  try {
    const source = await createEventSource(pool, req.body || {});
    res.status(201).json({ ok: true, source });
  } catch (err) {
    next(err);
  }
});

app.put('/api/security-events/sources/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const source = await updateEventSource(pool, req.params.id, req.body || {});
    if (!source) return res.status(404).json({ error: '未找到指定事件接收源' });
    res.json({ ok: true, source });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/security-events/sources/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteEventSource(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '未找到指定事件接收源' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/security-events/sources/:id/test', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await testEventSource(pool, req.params.id));
  } catch (err) {
    next(err);
  }
});

app.get('/api/security-events', async (req, res, next) => {
  try {
    res.json(
      await listSecurityEvents(pool, {
        severity: String(req.query.severity || ''),
        status: String(req.query.status || ''),
        platform_type: String(req.query.platform_type || ''),
        source_id: String(req.query.source_id || ''),
        q: String(req.query.q || ''),
      })
    );
  } catch (err) {
    next(err);
  }
});

app.post('/api/security-events/ingest', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await ingestSecurityEvents(pool, req.body || {}, { isAdmin: true }));
  } catch (err) {
    next(err);
  }
});

app.post('/api/security-events/ingest/:sourceId', async (req, res, next) => {
  try {
    const authHeader = String(req.headers.authorization || '');
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const providedToken = String(req.headers['x-ingest-token'] || bearer || req.query.token || '').trim();
    const requireAuth = String(process.env.REQUIRE_AUTH || '').toLowerCase() === 'true';
    const hasConfiguredToken = Boolean((process.env.ADMIN_API_TOKEN || '').trim());
    let isAdmin = !requireAuth && !hasConfiguredToken;
    if (!isAdmin && bearer) {
      const user = await getSessionUser(req).catch(() => null);
      if (user && user.role === 'admin') isAdmin = true;
    }
    res.json(
      await ingestSecurityEvents(pool, req.body || {}, {
        sourceId: req.params.sourceId,
        providedToken,
        isAdmin,
      })
    );
  } catch (err) {
    next(err);
  }
});

app.patch('/api/security-events/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const item = await updateSecurityEvent(pool, req.params.id, req.body || {});
    if (!item) return res.status(404).json({ error: '未找到指定安全事件' });
    res.json({ ok: true, item });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/security-events/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteSecurityEvent(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '未找到指定安全事件' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// Defense Rules Center (Firewall / WAF / EDR / Detection Models + Reserved APIs)
// =========================================================================
app.get('/api/defense-rules/export', async (req, res, next) => {
  try {
    res.json(
      await exportDefenseRules(pool, {
        product_type: String(req.query.product_type || ''),
        status: String(req.query.status || 'deployed'),
      })
    );
  } catch (err) {
    next(err);
  }
});

app.get('/api/defense-rules/connectors', async (_req, res, next) => {
  try {
    res.json({ items: await listDefenseConnectors(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/defense-rules/connectors', requireAdminAuth, async (req, res, next) => {
  try {
    const connector = await createDefenseConnector(pool, req.body || {});
    res.status(201).json({ ok: true, connector });
  } catch (err) {
    next(err);
  }
});

app.put('/api/defense-rules/connectors/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const connector = await updateDefenseConnector(pool, req.params.id, req.body || {});
    if (!connector) return res.status(404).json({ error: '未找到指定连接器' });
    res.json({ ok: true, connector });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/defense-rules/connectors/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteDefenseConnector(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '未找到指定连接器' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/defense-rules/connectors/:id/test', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await testDefenseConnector(pool, req.params.id));
  } catch (err) {
    next(err);
  }
});

app.post('/api/defense-rules/sync-ai', requireAdminAuth, async (_req, res, next) => {
  try {
    res.json(await syncDefenseRulesFromAiStudio(pool));
  } catch (err) {
    next(err);
  }
});

app.post('/api/defense-rules/dispatch', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await dispatchDefenseRules(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.get('/api/defense-rules', async (req, res, next) => {
  try {
    res.json(
      await listDefenseRulesOverview(pool, {
        product_type: String(req.query.product_type || ''),
        status: String(req.query.status || ''),
        cve_id: String(req.query.cve_id || ''),
        q: String(req.query.q || ''),
        risk_only: String(req.query.risk_only || '') === 'true',
      })
    );
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// ACL Compliance Audit & Asset/Business-System Lifecycle Binding
// =========================================================================
app.get('/api/acl-audit/overview', async (req, res, next) => {
  try {
    res.json(
      await getAclAuditOverview(pool, {
        issue_type: String(req.query.issue_type || 'all'),
        risk_level: String(req.query.risk_level || 'all'),
        q: String(req.query.q || ''),
      })
    );
  } catch (err) {
    next(err);
  }
});

app.post('/api/acl-audit/run', requireAdminAuth, async (_req, res, next) => {
  try {
    res.json({ ok: true, audit: await runFullPolicyAudit(pool) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/acl-audit/import-audit', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await importAndAuditFirewallPolicies(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.post('/api/acl-audit/decommission-system', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await decommissionBusinessSystem(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.delete('/api/acl-audit/decommission-system/:name', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await restoreBusinessSystem(pool, decodeURIComponent(req.params.name)));
  } catch (err) {
    next(err);
  }
});

app.patch('/api/acl-audit/alerts/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const alert = await updateAclAlertStatus(pool, req.params.id, req.body?.status);
    if (!alert) return res.status(404).json({ error: '未找到指定审计提示' });
    res.json({ ok: true, alert });
  } catch (err) {
    next(err);
  }
});

app.post('/api/defense-rules', requireAdminAuth, async (req, res, next) => {
  try {
    const rule = await createDefenseRule(pool, req.body || {});
    res.status(201).json({ ok: true, rule });
  } catch (err) {
    next(err);
  }
});

app.put('/api/defense-rules/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const rule = await updateDefenseRule(pool, req.params.id, req.body || {});
    if (!rule) return res.status(404).json({ error: '未找到指定规则' });
    res.json({ ok: true, rule });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/defense-rules/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteDefenseRule(pool, req.params.id);
    if (!ok) return res.status(404).json({ error: '未找到指定规则' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// P0: Unified Assets, Risk Engine, Alerts, Approvals, Inbox & Audit APIs
// =========================================================================
app.get('/api/unified-assets', async (req, res, next) => {
  try {
    res.json(
      await listUnifiedAssets(pool, {
        asset_type: req.query.asset_type,
        criticality: req.query.criticality,
        lifecycle: req.query.lifecycle,
        q: req.query.q,
        incomplete_only: req.query.incomplete_only === 'true',
      })
    );
  } catch (err) {
    next(err);
  }
});

app.post('/api/unified-assets/sync', requireAdminAuth, async (req, res, next) => {
  try {
    const summary = await syncUnifiedAssetsAndIdentities(pool);
    await recordPlatformAudit(pool, {
      actor: req.authUser?.username || 'admin',
      module: 'unified_assets',
      action: 'sync_unified_assets',
      after: summary,
      detail: `执行全平台统一资产与身份同步（活跃资产 ${summary.totalActive}）`,
    });
    res.json({ ok: true, summary });
  } catch (err) {
    next(err);
  }
});

app.get('/api/unified-assets/:uuid/graph', async (req, res, next) => {
  try {
    const graph = await getUnifiedAssetGraph(pool, req.params.uuid);
    if (!graph) return res.status(404).json({ error: '未找到对应统一资产' });
    res.json(graph);
  } catch (err) {
    next(err);
  }
});

app.post('/api/unified-assets/merge', requireAdminAuth, async (req, res, next) => {
  try {
    const { primary_uuid, duplicate_uuid } = req.body || {};
    const merged = await mergeUnifiedAssets(pool, primary_uuid, duplicate_uuid);
    await recordPlatformAudit(pool, {
      actor: req.authUser?.username || 'admin',
      module: 'unified_assets',
      action: 'merge_assets',
      targetType: 'asset',
      targetId: primary_uuid,
      after: { primary_uuid, duplicate_uuid },
      detail: `合并重复资产 ${duplicate_uuid} -> ${primary_uuid}`,
    });
    res.json({ ok: true, asset: merged });
  } catch (err) {
    next(err);
  }
});

app.get('/api/unified-identities', async (_req, res, next) => {
  try {
    res.json({ items: await listUnifiedIdentities(pool) });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/unified-assets/:uuid', requireAdminAuth, async (req, res, next) => {
  try {
    const out = await updateUnifiedAssetMetadata(pool, req.params.uuid, req.body || {});
    if (!out) return res.status(404).json({ error: '未找到指定统一资产' });
    await recordPlatformAudit(pool, {
      actor: req.authUser?.username || 'admin',
      module: 'unified_assets',
      action: 'update_asset_lifecycle_meta',
      targetType: 'asset',
      targetId: req.params.uuid,
      before: { lifecycle: out.before.lifecycle_status, owner: out.before.owner_name, criticality: out.before.criticality },
      after: { lifecycle: out.after.lifecycle_status, owner: out.after.owner_name, criticality: out.after.criticality },
      detail: `更新资产「${out.after.display_name}」归属与生命周期（${out.after.lifecycle_status}）`,
    });
    res.json({ ok: true, asset: out.after });
  } catch (err) {
    next(err);
  }
});

app.post('/api/unified-assets/relations', requireAdminAuth, async (req, res, next) => {
  try {
    const rel = await addAssetRelation(pool, req.body || {});
    res.json({ ok: true, relation: rel });
  } catch (err) {
    next(err);
  }
});

app.get('/api/exposure-management/overview', async (_req, res, next) => {
  try {
    res.json(await getExposureManagementOverview(pool));
  } catch (err) {
    next(err);
  }
});

app.get('/api/risks/scoring-model', (_req, res) => {
  res.json(SCORING_MODEL_SPEC);
});

app.get('/api/risks', async (req, res, next) => {
  try {
    res.json(
      await listUnifiedRisks(pool, {
        risk_type: req.query.risk_type,
        risk_level: req.query.risk_level,
        status: req.query.status || 'active',
        asset_uuid: req.query.asset_uuid,
        q: req.query.q,
        limit: req.query.limit,
      })
    );
  } catch (err) {
    next(err);
  }
});

app.post('/api/risks/recalculate', requireAdminAuth, async (req, res, next) => {
  try {
    await syncUnifiedAssetsAndIdentities(pool);
    const result = await recalculateUnifiedRisks(pool);
    await recordPlatformAudit(pool, {
      actor: req.authUser?.username || 'admin',
      module: 'unified_risks',
      action: 'recalculate_risks',
      after: result,
      detail: `重算统一风险队列（处理 ${result.processed} 条风险源）`,
    });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

app.get('/api/risks/:id', async (req, res, next) => {
  try {
    const detail = await getUnifiedRiskDetail(pool, req.params.id);
    if (!detail) return res.status(404).json({ error: '未找到指定风险' });
    res.json(detail);
  } catch (err) {
    next(err);
  }
});

app.patch('/api/risks/:id/status', requireAdminAuth, async (req, res, next) => {
  try {
    const updated = await updateRiskStatus(pool, req.params.id, req.body || {});
    if (!updated) return res.status(404).json({ error: '未找到指定风险' });
    await recordPlatformAudit(pool, {
      actor: req.authUser?.username || 'admin',
      module: 'unified_risks',
      action: `status_${updated.after.status}`,
      targetType: 'risk',
      targetId: req.params.id,
      before: { status: updated.before.status, risk_level: updated.before.risk_level },
      after: { status: updated.after.status, risk_level: updated.after.risk_level, verification: updated.after.verification_evidence_json },
      detail: `风险「${updated.after.title}」状态由 ${updated.before.status} 变更为 ${updated.after.status}`,
    });
    res.json({ ok: true, risk: updated.after });
  } catch (err) {
    next(err);
  }
});

app.get('/api/alerts', async (req, res, next) => {
  try {
    res.json(
      await listUnifiedAlerts(pool, {
        triage_status: req.query.triage_status,
        severity: req.query.severity,
        source_type: req.query.source_type,
        q: req.query.q,
      })
    );
  } catch (err) {
    next(err);
  }
});

app.get('/api/alerts/attack-coverage', async (_req, res, next) => {
  try {
    res.json(await getAttackCoverageMatrix(pool));
  } catch (err) {
    next(err);
  }
});

app.post('/api/alerts/auto-correlate', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await autoCorrelateAlerts(pool, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.get('/api/alerts/:id/workbench', async (req, res, next) => {
  try {
    const wb = await getAlertWorkbench(pool, req.params.id);
    if (!wb) return res.status(404).json({ error: '未找到对应安全事件' });
    res.json(wb);
  } catch (err) {
    next(err);
  }
});

app.post('/api/alerts/:id/verify-stop', requireAdminAuth, async (req, res, next) => {
  try {
    const out = await verifyAlertAttackStopped(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin');
    if (!out) return res.status(404).json({ error: '未找到对应安全事件' });
    res.json({ ok: true, ...out });
  } catch (err) {
    next(err);
  }
});

app.post('/api/workflow/runs/:id/compensate', requireAdminAuth, async (req, res, next) => {
  try {
    const run = await compensateWorkflowRun(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin');
    if (!run) return res.status(404).json({ error: '未找到指定执行记录' });
    res.json({ ok: true, run });
  } catch (err) {
    next(err);
  }
});

app.post('/api/alerts/ingest', requireAdminAuth, async (req, res, next) => {
  try {
    const alert = await ingestUnifiedAlert(pool, req.body || {});
    res.json({ ok: true, alert });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/alerts/:id/triage', requireAdminAuth, async (req, res, next) => {
  try {
    const alert = await triageUnifiedAlert(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin');
    if (!alert) return res.status(404).json({ error: '未找到指定告警' });
    res.json({ ok: true, alert });
  } catch (err) {
    next(err);
  }
});

app.get('/api/approvals', async (req, res, next) => {
  try {
    res.json({ items: await listApprovals(pool, req.query.status || 'all') });
  } catch (err) {
    next(err);
  }
});

app.post('/api/workflow/actions', requireAdminAuth, async (req, res, next) => {
  try {
    const result = await requestWorkflowAction(pool, req.body || {}, req.authUser?.username || 'admin');
    res.json({ ok: !result.blockedByPrecheck, ...result });
  } catch (err) {
    next(err);
  }
});

app.post('/api/approvals/:id/decision', requireAdminAuth, async (req, res, next) => {
  try {
    const result = await decideApproval(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin');
    if (!result) return res.status(404).json({ error: '未找到指定审批单' });
    res.json({ ok: true, ...result });
  } catch (err) {
    next(err);
  }
});

// External ITSM Approval Callback Webhook (authenticated via X-Callback-Token)
app.post('/api/approvals/:id/callback', async (req, res, next) => {
  try {
    const cfg = await getControlledAutomationConfig(pool, { maskSecrets: false });
    const expectedToken = String(cfg.approval_integration?.callback_token || '').trim();
    const providedToken = String(req.headers['x-callback-token'] || req.body?.callback_token || '').trim();
    if (!expectedToken || providedToken !== expectedToken) {
      return res.status(403).json({ error: !expectedToken ? 'Approval callback token not configured' : 'Invalid X-Callback-Token' });
    }
    const approver = String(req.body?.approver || 'itsm_callback').trim();
    const decision = String(req.body?.decision || '').trim();
    const comment = String(req.body?.comment || '外部工单系统审批回调').trim();
    const result = await decideApproval(pool, req.params.id, { decision, comment }, approver);
    if (!result) return res.status(404).json({ error: '未找到指定审批单' });
    res.json({ ok: true, ...result });
  } catch (err) {
    next(err);
  }
});

app.get('/api/governance/automation-config', async (_req, res, next) => {
  try {
    res.json({ config: await getControlledAutomationConfig(pool, { maskSecrets: true }) });
  } catch (err) {
    next(err);
  }
});

app.put('/api/governance/automation-config', requireAdminAuth, async (req, res, next) => {
  try {
    const config = await saveControlledAutomationConfig(pool, req.body || {});
    res.json({ ok: true, config });
  } catch (err) {
    next(err);
  }
});

app.post('/api/governance/automation-config/test', requireAdminAuth, async (req, res, next) => {
  try {
    const { url, auth_header_name, auth_token } = req.body || {};
    res.json(await testControlledEndpoint(url, auth_header_name, auth_token));
  } catch (err) {
    next(err);
  }
});

// ================= Real 3-Stage Discovery -> Detection -> Protection Loop API =================
app.get('/api/soar/incident-loop', async (req, res, next) => {
  try {
    const incidentId = String(req.query.incident_id || '').trim();
    const cveId = String(req.query.cve_id || '').trim().toUpperCase();
    const hostnames = String(req.query.hostnames || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s && s !== 'secops-triage-scope');
    const ips = String(req.query.ips || '')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s && s !== '0.0.0.0' && !s.includes('全网'));

    const [findingsRes, apiRes, alertsRes, rulesRes, runsRes] = await Promise.all([
      pool.query(
        `SELECT id, category, asset_name, asset_ip, port, service_name, cve_id, title, severity, status, scanner_name, created_at
         FROM attack_surface_findings
         ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, created_at DESC
         LIMIT 200`
      ).catch(() => ({ rows: [] })),
      pool.query(
        `SELECT id, name, engine, sensitivity_level, category, record_count
         FROM dsc_data_assets
         WHERE asset_type = 'api_endpoint' AND sensitivity_level IN ('L3', 'L4')
         ORDER BY sensitivity_level DESC LIMIT 20`
      ).catch(() => ({ rows: [] })),
      pool.query(
        `SELECT alert_id, title, severity, asset_name, src_ip, dst_ip, cve_id, mitre_tactic, mitre_technique, triage_status AS status, last_seen_at AS created_at
         FROM unified_alerts
         ORDER BY last_seen_at DESC LIMIT 80`
      ).catch(() => ({ rows: [] })),
      pool.query(
        `SELECT id, rule_code, product_type, rule_class, name, action, severity, status, cve_id, target_scope, last_dispatched_at, last_dispatch_status, risk_level AS risk_flag
         FROM defense_rules
         ORDER BY updated_at DESC LIMIT 120`
      ).catch(() => ({ rows: [] })),
      pool.query(
        `SELECT id, approval_id, incident_id, risk_id, action_name, action_risk_level, executor, approver, status, error_detail, verification_result_json, created_at
         FROM workflow_action_runs
         ORDER BY created_at DESC LIMIT 30`
      ).catch(() => ({ rows: [] })),
    ]);

    const matchesScope = (itemCve, itemHost, itemIp) => {
      if (cveId && itemCve && String(itemCve).toUpperCase() === cveId) return true;
      if (hostnames.length && itemHost && hostnames.some((h) => String(itemHost).toLowerCase().includes(h))) return true;
      if (ips.length && itemIp && ips.some((ip) => String(itemIp).includes(ip))) return true;
      return false;
    };

    // Stage 01: Discovery (Real Exposure Findings + Risky ACL + Sensitive Exposed APIs)
    const allFindings = findingsRes.rows || [];
    const scopedFindings = allFindings.filter((f) => matchesScope(f.cve_id, f.asset_name, f.asset_ip));
    const activeFindings = scopedFindings.length > 0 ? scopedFindings : allFindings.filter((f) => f.status === 'open').slice(0, 12);
    const riskyAcls = (rulesRes.rows || []).filter((r) => r.product_type === 'firewall' && r.risk_flag && r.risk_flag !== 'none');

    const discovery = {
      scoped: scopedFindings.length > 0,
      counts: {
        vulns: activeFindings.filter((f) => f.category === 'vuln' || f.category === 'code_audit').length,
        ports: activeFindings.filter((f) => f.category === 'port').length,
        weakPasswords: activeFindings.filter((f) => f.category === 'weak_pass').length,
        riskyAcls: riskyAcls.length,
        exposedApis: (apiRes.rows || []).length,
      },
      findings: activeFindings.slice(0, 8),
      riskyAcls: riskyAcls.slice(0, 5),
      exposedApis: (apiRes.rows || []).slice(0, 5),
    };

    // Stage 02: Detection (Real Detection Rules + Real Captured Alerts)
    const allDetectionRules = (rulesRes.rows || []).filter(
      (r) => r.rule_class === 'detection' || r.product_type === 'detection_model'
    );
    const scopedDetRules = allDetectionRules.filter((r) => matchesScope(r.cve_id, r.target_scope, ''));
    const detRules = scopedDetRules.length > 0 ? scopedDetRules : allDetectionRules.slice(0, 8);

    const allAlerts = alertsRes.rows || [];
    const scopedAlerts = allAlerts.filter((a) => matchesScope(a.cve_id, a.asset_name, `${a.src_ip} ${a.dst_ip}`));
    const activeAlerts = scopedAlerts.length > 0 ? scopedAlerts : allAlerts.filter((a) => a.status !== 'closed').slice(0, 6);

    const detection = {
      scoped: scopedDetRules.length > 0 || scopedAlerts.length > 0,
      activeRuleCount: detRules.filter((r) => r.status === 'active' || r.status === 'deployed' || r.status === 'enabled').length,
      totalRuleCount: detRules.length,
      openAlertCount: activeAlerts.length,
      rules: detRules.slice(0, 6),
      alerts: activeAlerts.slice(0, 6),
    };

    // Stage 03: Protection & Controlled Remediation (Real Prevention Rules + Workflow Action Runs)
    const allPrevRules = (rulesRes.rows || []).filter(
      (r) => r.rule_class !== 'detection' && ['waf', 'firewall', 'edr'].includes(r.product_type)
    );
    const scopedPrevRules = allPrevRules.filter((r) => matchesScope(r.cve_id, r.target_scope, ''));
    const prevRules = scopedPrevRules.length > 0 ? scopedPrevRules : allPrevRules.slice(0, 8);

    const allRuns = runsRes.rows || [];
    const scopedRuns = incidentId ? allRuns.filter((r) => r.incident_id === incidentId) : [];
    const displayRuns = scopedRuns.length > 0 ? scopedRuns : allRuns.slice(0, 5);

    const protection = {
      scoped: scopedPrevRules.length > 0 || scopedRuns.length > 0,
      deployedRuleCount: prevRules.filter((r) => r.status === 'active' || r.status === 'deployed' || r.status === 'enabled').length,
      totalRuleCount: prevRules.length,
      succeededRunCount: displayRuns.filter((r) => r.status === 'succeeded').length,
      pendingApprovalCount: displayRuns.filter((r) => r.status === 'pending_approval').length,
      rules: prevRules.slice(0, 6),
      actionRuns: displayRuns.slice(0, 5),
    };

    res.json({ ok: true, discovery, detection, protection, refreshedAt: new Date().toISOString() });
  } catch (err) {
    next(err);
  }
});

app.post('/api/soar/incident-loop/trigger', requireAdminAuth, async (req, res, next) => {
  try {
    const { stage, incident_id = '', cve_id = '', category = 'web_attack', target_ip = '', hostname = '' } = req.body || {};
    const actor = req.authUser?.username || 'admin';

    if (stage === 'discovery') {
      // Refresh real alert & exposure synchronization
      await syncUnifiedAlerts(pool).catch(() => {});
      return res.json({ ok: true, stage: 'discovery', message: '已完成全网暴露面与风险台账实时复扫刷新' });
    }

    if (stage === 'detection') {
      const corr = await autoCorrelateAlerts(pool).catch(() => ({ merged: 0 }));
      // Enable any matching draft detection rule
      let enabledCount = 0;
      if (cve_id) {
        const r = await pool.query(
          `UPDATE defense_rules SET status = 'active', last_dispatched_at = NOW(), last_dispatch_status = 'deployed'
           WHERE (rule_class = 'detection' OR product_type = 'detection_model') AND UPPER(cve_id) = UPPER($1) AND status <> 'active'`,
          [cve_id]
        );
        enabledCount = r.rowCount || 0;
      }
      return res.json({
        ok: true,
        stage: 'detection',
        message: `已完成安全告警关联归并（合并 ${corr.merged || 0} 组）${enabledCount ? `，并激活 ${enabledCount} 条关联检测规则` : ''}`,
      });
    }

    if (stage === 'protection') {
      const actionMap = {
        web_attack: 'prod_policy_change',
        host_system: 'host_isolate',
        acl_policy: 'prod_policy_change',
        port_exposure: 'ip_block',
        weak_password: 'account_disable',
        data_security: 'account_disable',
      };
      const actionName = actionMap[category] || 'prod_policy_change';
      const wfRes = await requestWorkflowAction(
        pool,
        {
          action_name: actionName,
          action_risk_level: 'high',
          incident_id,
          input_params: {
            target_ip: target_ip && target_ip !== '0.0.0.0' ? target_ip : '',
            hostname: hostname || '',
            account: String(req.body?.account || '').trim(),
            cve_id,
            category,
          },
        },
        actor
      );
      return res.json({
        ok: !wfRes.blockedByPrecheck,
        stage: 'protection',
        result: wfRes,
        message: wfRes.blockedByPrecheck
          ? `预检拦截：${wfRes.run?.error_detail}`
          : wfRes.requiresApproval
          ? `已发起受控防护处置审批单（${wfRes.approval?.id}）并同步推送至已配置工单审批流`
          : `已执行防护动作：${wfRes.run?.status}`,
      });
    }

    return res.status(400).json({ error: '未知的阶段参数 stage（支持 discovery / detection / protection）' });
  } catch (err) {
    next(err);
  }
});

app.post('/api/workflow/runs/:id/rollback', requireAdminAuth, async (req, res, next) => {
  try {
    const run = await rollbackWorkflowRun(pool, req.params.id, req.authUser?.username || 'admin', req.body?.reason || '');
    if (!run) return res.status(404).json({ error: '未找到指定执行记录' });
    res.json({ ok: true, run });
  } catch (err) {
    next(err);
  }
});

app.get('/api/inbox/todos', async (_req, res, next) => {
  try {
    res.json(await getUnifiedInboxTodos(pool));
  } catch (err) {
    next(err);
  }
});

app.get('/api/ops/metrics', async (req, res, next) => {
  try {
    const granularity = String(req.query?.granularity || 'day');
    res.json(await getOpsMetrics(pool, granularity));
  } catch (err) {
    next(err);
  }
});

app.get('/api/dashboard/command-center-v2', async (req, res, next) => {
  try {
    const g = String(req.query?.granularity || 'day');
    const validG = ['day', 'week', 'month', 'quarter'].includes(g) ? g : 'day';
    const forceRefresh = req.query?.refresh === '1';
    const cached = !forceRefresh ? commandCenterV2Cache.get(validG) : null;
    if (cached && Date.now() - cached.ts < COMMAND_CENTER_TTL_MS) {
      res.setHeader('X-Cache', 'HIT');
      return res.json(cached.data);
    }
    const data = await getCommandCenterV2Data(pool, { granularity: validG });
    commandCenterV2Cache.set(validG, { ts: Date.now(), data });
    res.setHeader('X-Cache', 'MISS');
    res.json(data);
  } catch (err) {
    next(err);
  }
});

// ================= Security Department Ticket Ingest (API Push + Manual Upload) & Delegation =================
const SEC_TICKET_DEFAULT_TOKEN = process.env.SEC_TICKET_INGEST_TOKEN || 'aegisops-sec-ticket-2026';

function parseSecTicketCsv(csvText) {
  const lines = String(csvText || '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) return [];
  const splitCsvLine = (line) => {
    const cols = [];
    let cur = '';
    let inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        inQ = !inQ;
      } else if (ch === ',' && !inQ) {
        cols.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    cols.push(cur.trim());
    return cols;
  };
  const headers = splitCsvLine(lines[0]).map((h) => h.replace(/^\uFEFF/, '').trim().toLowerCase());
  const findIdx = (...names) => headers.findIndex((h) => names.some((n) => h.includes(n)));
  const iName = findIdx('漏洞名称', 'vuln_name', 'title', 'name');
  const iSev = findIdx('漏洞影响等级', '等级', 'severity', 'level');
  const iCat = findIdx('漏洞分类', 'category', 'type');
  const iStatus = findIdx('漏洞状态', 'status');
  const iIp = findIdx('主机ip', 'ip', 'host_ip', 'host');
  const iOverdue = findIdx('是否逾期', 'overdue');

  const out = [];
  for (let r = 1; r < lines.length; r++) {
    const cols = splitCsvLine(lines[r]);
    const vulnName = iName >= 0 ? cols[iName] : cols[0] || '';
    if (!vulnName) continue;
    out.push({
      vuln_name: vulnName,
      severity: iSev >= 0 ? cols[iSev] : '高危',
      vuln_category: iCat >= 0 ? cols[iCat] : '',
      status: iStatus >= 0 ? cols[iStatus] : '待处置',
      host_ip: iIp >= 0 ? cols[iIp] : '',
      overdue: iOverdue >= 0 ? cols[iOverdue] : '否',
    });
  }
  return out;
}

function normalizeTicketSeverity(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (/严重|超危|critical|p0/.test(s)) return 'critical';
  if (/高危|high|p1/.test(s)) return 'high';
  if (/中危|medium|p2/.test(s)) return 'medium';
  if (/低危|low|p3/.test(s)) return 'low';
  return 'high';
}

app.get('/api/soar/sec-ticket/config', async (_req, res, next) => {
  try {
    const { rows } = await pool.query(`SELECT * FROM sec_dept_tickets ORDER BY created_at DESC LIMIT 30`);
    res.json({
      ingestPath: '/api/soar/sec-ticket/ingest',
      ingestToken: SEC_TICKET_DEFAULT_TOKEN ? `${SEC_TICKET_DEFAULT_TOKEN.slice(0, 4)}••••${SEC_TICKET_DEFAULT_TOKEN.slice(-4)}` : '',
      hasToken: Boolean(SEC_TICKET_DEFAULT_TOKEN),
      items: rows,
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/soar/sec-ticket/ingest', async (req, res, next) => {
  try {
    // Allow either valid X-Ingest-Token (for external security-dept ticket API push) OR authenticated admin session
    const headerToken = String(req.headers['x-ingest-token'] || req.body?.ingest_token || '').trim();
    const tokenOk = headerToken && headerToken === SEC_TICKET_DEFAULT_TOKEN;
    if (!tokenOk) {
      const sess = await getSessionUser(req).catch(() => null);
      const adminBearer = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
      const envAdmin = String(process.env.ADMIN_API_TOKEN || '').trim();
      const authRequired = String(process.env.REQUIRE_AUTH || 'false').toLowerCase() === 'true';
      if (authRequired && !sess?.user && !(envAdmin && adminBearer === envAdmin)) {
        return res.status(401).json({ error: '未授权：请先登录管理员账号或在请求头携带有效的 X-Ingest-Token' });
      }
    }

    const b = req.body || {};
    const ticketNo = String(b.ticket_no || b['工单编号'] || `LDCZ${Date.now()}`).trim();
    const department = String(b.department || b['所属部门'] || '安全运营部门').trim();
    const businessSystem = String(b.business_system || b.system_name || b['所属系统'] || '核心业务系统').trim();
    const discoveryMethod = String(b.discovery_method || b['发现方式'] || '安全扫描/安全部下发').trim();
    const vulnType = String(b.vuln_type || b['漏洞类型'] || '主机漏洞').trim();
    const requester = String(b.requester || b.initiator || b['发起人'] || '安全部门').trim();
    const verifier = String(b.verifier || b.reviewer || b['复验人'] || '').trim();
    const ccList = String(b.cc_list || b.cc_users || b['抄送人'] || '').trim();
    const ownerMap = await getActiveRoleOwnerMap(pool);
    const assignees = String(b.assignees || b['处置人'] || requester || ownerMap.byRole.L2_RESPONDER).trim();
    const issuedAt = String(b.issued_at || b.initiated_at || b['发起时间'] || new Date().toISOString().slice(0, 19).replace('T', ' ')).trim();
    const remediationAdvice = String(b.remediation_advice || b['处置建议'] || '').trim();
    const description = String(b.description || b['工单描述'] || '').trim();
    const sourceMode = b.source_mode === 'api_push' || tokenOk ? 'api_push' : 'manual_upload';
    const rawTitle = String(b.title || b['工单标题'] || `${vulnType}-${department}-${businessSystem}`).trim();
    const fullTitle = rawTitle.includes(ticketNo) ? rawTitle : `${rawTitle} (${ticketNo})`;

    let items = Array.isArray(b.items)
      ? b.items
      : Array.isArray(b.vulnerabilities)
      ? b.vulnerabilities
      : Array.isArray(b['资产漏洞'])
      ? b['资产漏洞']
      : [];
    if (items.length === 0 && typeof b.csv_content === 'string' && b.csv_content.trim()) {
      items = parseSecTicketCsv(b.csv_content);
    }

    const normalizedItems = items
      .map((it) => {
        const vulnName = String(it.vuln_name || it['漏洞名称'] || it.title || it.name || '').trim();
        if (!vulnName) return null;
        const sev = normalizeTicketSeverity(it.severity || it['漏洞影响等级'] || it.level);
        const cveMatch = vulnName.match(/CVE-\d{4}-\d{4,7}/i);
        return {
          vuln_name: vulnName,
          cve_id: String(it.cve_id || (cveMatch ? cveMatch[0].toUpperCase() : '')).trim(),
          severity: sev,
          vuln_category: String(it.vuln_category || it['漏洞分类'] || vulnType).trim(),
          status: String(it.status || it.vuln_status || it['漏洞状态'] || '待处置').trim(),
          host_ip: String(it.host_ip || it['主机IP'] || it['主机ip'] || it.ip || '0.0.0.0').trim(),
          overdue: /是|true|1|yes/i.test(String(it.overdue ?? it.is_overdue ?? it['是否逾期'] ?? '')),
        };
      })
      .filter(Boolean);

    const sevRank = { critical: 0, high: 1, medium: 2, low: 3 };
    const highestSev = normalizedItems.reduce(
      (best, it) => (sevRank[it.severity] < sevRank[best] ? it.severity : best),
      normalizeTicketSeverity(b.severity || 'high')
    );
    const firstCve = normalizedItems.find((i) => i.cve_id)?.cve_id || '';
    const primaryOwner = ownerMap.resolveOwner(
      assignees.split(/[,，、;；]/).map((s) => s.trim()).filter(Boolean)[0],
      'L2_RESPONDER'
    );

    const summaryLines = [
      `【安全部门下发工单】单号：${ticketNo} · 发现方式：${discoveryMethod} · 漏洞类型：${vulnType}`,
      `所属部门：${department} · 所属系统：${businessSystem}`,
      `发起人：${requester}${verifier ? ` · 复验人：${verifier}` : ''} · 处置人：${assignees}${ccList ? ` · 抄送：${ccList}` : ''}`,
      `资产漏洞总数：${normalizedItems.length} 项${remediationAdvice ? ` · 处置建议：${remediationAdvice}` : ''}`,
      description ? `说明：${description}` : '',
    ]
      .filter(Boolean)
      .join(' | ');

    // 1. Create SOAR Incident via SOAR API
    const soarBase = (process.env.SOAR_API_URL || 'http://soar-api:8000').replace(/\/+$/, '');
    const soarHeaders = { 'Content-Type': 'application/json' };
    if (process.env.ADMIN_API_TOKEN) soarHeaders.Authorization = `Bearer ${process.env.ADMIN_API_TOKEN}`;
    else if (req.headers.authorization) soarHeaders.Authorization = req.headers.authorization;
    if (req.headers.cookie) soarHeaders.Cookie = req.headers.cookie;

    const createRes = await fetch(`${soarBase}/api/v1/incidents`, {
      method: 'POST',
      headers: soarHeaders,
      body: JSON.stringify({
        cve_id: firstCve || null,
        title: `[安全部工单] ${fullTitle}`.slice(0, 220),
        severity: highestSev,
        commander: primaryOwner,
        trigger_source: sourceMode === 'api_push' ? 'sec_dept_ticket_api' : 'sec_dept_ticket_upload',
        summary: summaryLines.slice(0, 1200),
        sla_hours: highestSev === 'critical' ? 24 : 72,
      }),
      signal: AbortSignal.timeout(12000),
    });
    const soarBody = await createRes.json().catch(() => ({}));
    if (!createRes.ok || !soarBody?.incident?.id) {
      throw new Error(soarBody?.detail || soarBody?.error || `创建 SOAR 事件失败 (HTTP ${createRes.status})`);
    }
    const inc = soarBody.incident;

    // 2. Populate real delegatable work orders into incident_work_orders for every vulnerability item
    let createdWoCount = 0;
    if (normalizedItems.length > 0) {
      // Remove default placeholder work order if present
      await pool.query(
        `DELETE FROM incident_work_orders WHERE incident_id = $1 AND hostname = 'secops-triage-scope'`,
        [inc.id]
      );
      const dueAt = new Date(Date.now() + (highestSev === 'critical' ? 24 : 72) * 3600_000);
      const assigneePool = assignees.split(/[,，、;；]/).map((s) => s.trim()).filter(Boolean);
      const dateStamp = new Date().toISOString().slice(0, 10).replace(/-/g, '');

      for (let i = 0; i < normalizedItems.length; i++) {
        const it = normalizedItems[i];
        const woId = crypto.randomUUID();
        const woNo = `WO-${dateStamp}-${String(i + 1).padStart(3, '0')}`;
        const woOwner = assigneePool[i % Math.max(1, assigneePool.length)] || primaryOwner;
        const woStatus = /已处置|已修复|完成|closed|done/i.test(it.status) ? 'verified' : 'unclaimed';
        const woNote = `来源安全部工单 ${ticketNo} | 漏洞分类:${it.vuln_category} | 等级:${it.severity.toUpperCase()} | 发起人:${requester}${verifier ? ` | 复验人:${verifier}` : ''}`;
        await pool.query(
          `INSERT INTO incident_work_orders
             (id, incident_id, work_order_no, hostname, ip_address, business_unit, owner, component, status, due_at, note, external_ticket_system, external_ticket_id, external_sync_status, created_at, updated_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'安全部门下发工单',$12,'synced',NOW(),NOW())`,
          [
            woId,
            inc.id,
            woNo,
            businessSystem.slice(0, 120),
            it.host_ip.slice(0, 60),
            department.slice(0, 120),
            woOwner.slice(0, 120),
            it.vuln_name.slice(0, 195),
            woStatus,
            it.overdue ? new Date(Date.now() - 3600_000) : dueAt,
            woNote,
            ticketNo.slice(0, 120),
          ]
        );
        createdWoCount += 1;
      }
    }

    // 3. Record ticket ingest ledger
    const ticketId = `sdt_${Date.now()}_${crypto.randomUUID().slice(0, 8)}`;
    const { rows: ticketRows } = await pool.query(
      `INSERT INTO sec_dept_tickets
         (id, ticket_no, title, department, business_system, discovery_method, vuln_type, requester, verifier, assignees, cc_list, issued_at, remediation_advice, description, vuln_count, source_mode, soar_incident_id, soar_incident_no, raw_json)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19::jsonb)
       RETURNING *`,
      [
        ticketId,
        ticketNo,
        fullTitle,
        department,
        businessSystem,
        discoveryMethod,
        vulnType,
        requester,
        verifier,
        assignees,
        ccList,
        issuedAt,
        remediationAdvice,
        description,
        normalizedItems.length,
        sourceMode,
        String(inc.id),
        String(inc.incident_no || ''),
        JSON.stringify({ items: normalizedItems.slice(0, 200) }),
      ]
    );

    res.json({
      ok: true,
      incident_id: inc.id,
      incident_no: inc.incident_no,
      work_orders_created: createdWoCount,
      ticket: ticketRows[0],
    });
  } catch (err) {
    next(err);
  }
});

// Delegate / Reassign a SOAR Work Order (工单委派/转派)
app.post('/api/soar/work-orders/:id/delegate', requireAdminAuth, async (req, res, next) => {
  try {
    const newOwner = String(req.body?.owner || '').trim();
    const reason = String(req.body?.reason || '').trim();
    if (!newOwner) return res.status(400).json({ error: '请填写委派/转派目标责任人' });
    const actor = req.authUser?.username || 'admin';
    const { rows: curRows } = await pool.query(`SELECT * FROM incident_work_orders WHERE id = $1`, [req.params.id]);
    if (!curRows.length) return res.status(404).json({ error: '未找到指定处置工单' });
    const prevOwner = curRows[0].owner;
    const appendNote = `[委派转派 ${new Date().toLocaleString('zh-CN')}] ${actor} 将工单由「${prevOwner}」转派给「${newOwner}」${reason ? `（备注：${reason}）` : ''}`;
    const nextNote = curRows[0].note ? `${curRows[0].note}\n${appendNote}` : appendNote;
    const { rows } = await pool.query(
      `UPDATE incident_work_orders SET owner = $1, note = $2, updated_at = NOW() WHERE id = $3 RETURNING *`,
      [newOwner, nextNote, req.params.id]
    );
    res.json({ ok: true, work_order: rows[0], message: `已将工单转派给 ${newOwner}` });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// Security Orchestration Center (Unified Work Items, Tasks, Evidence)
// =========================================================================
app.get('/api/orch/overview', async (_req, res, next) => {
  try {
    res.json(await getOrchestrationOverview(pool));
  } catch (err) {
    next(err);
  }
});

// ================= Org -> Dept -> System -> Asset Tree & DJBH Compliance =================
app.get('/api/assets/org-tree', async (_req, res, next) => {
  try {
    res.json(await getOrgAssetTree(pool));
  } catch (err) {
    next(err);
  }
});

app.get('/api/assets/org-tree/detail', async (req, res, next) => {
  try {
    res.json(
      await getOrgAssetNodeDetail(pool, {
        org_name: String(req.query.org_name || ''),
        dept_name: String(req.query.dept_name || ''),
        system_name: String(req.query.system_name || ''),
      })
    );
  } catch (err) {
    next(err);
  }
});

app.post('/api/assets/org-tree/systems', requireAdminAuth, async (req, res, next) => {
  try {
    res.status(201).json({ ok: true, system: await upsertBusinessSystem(pool, req.body || {}, req.authUser?.username || 'admin') });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/assets/org-tree/systems/:id', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await deleteBusinessSystem(pool, req.params.id, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.post('/api/assets/org-tree/dispatch-risk', requireAdminAuth, async (req, res, next) => {
  try {
    res.status(201).json(await dispatchSystemRiskToOps(pool, req.body || {}, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/sla-check', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await runOrchSlaWatchdog(pool, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/risks/:id/work-item', async (req, res, next) => {
  try {
    const user = await workbenchUser(req);
    await inventoryUser(req);
    res.json(await resolveRiskWorkItem(pool, req.params.id, user));
  } catch (err) { next(err); }
});

app.post('/api/orch/sync', requireAdminAuth, async (_req, res, next) => {
  try {
    res.json({ ok: true, ...(await syncWorkItemsFromDomains(pool)) });
  } catch (err) {
    next(err);
  }
});

async function workbenchUser(req) {
  const user = (await getSessionUser(req))?.user;
  if (!user) throw Object.assign(new Error('请登录后办理事项'), { status: 401 });
  const modules = normalizeAllowedModules(user.allowed_modules, user.role);
  if (!modules.includes('*') && !modules.includes('soar')) {
    throw Object.assign(new Error('没有运营中心权限'), { status: 403 });
  }
  return user;
}

app.get('/api/orch/work-items', async (req, res, next) => {
  try {
    const user = await workbenchUser(req);
    const mine = user.role !== 'admin' || req.query.mine === '1';
    res.json(
      await listWorkItems(pool, {
        mine, username: user.username,
        bucket: req.query.bucket,
        event_category: req.query.event_category,
        offset: req.query.offset,
        domain: req.query.domain,
        item_type: req.query.item_type,
        severity: req.query.severity,
        status: req.query.status,
        business_system: req.query.business_system,
        owner: req.query.owner,
        q: req.query.q,
        limit: req.query.limit,
      })
    );
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/work-items', requireAdminAuth, async (req, res, next) => {
  try {
    if (!req.body?.title) return res.status(400).json({ error: '事项标题不能为空' });
    const item = await createWorkItem(pool, req.body, req.authUser?.username || 'admin');
    res.status(201).json({ ok: true, item });
  } catch (err) {
    next(err);
  }
});

app.get('/api/orch/work-items/:id', async (req, res, next) => {
  try {
    const user = await workbenchUser(req);
    const mine = user.role !== 'admin' || req.query.mine === '1';
    const data = await getWorkItemDetail(pool, req.params.id, mine ? user.username : null);
    if (!data) return res.status(404).json({ error: '未找到指定安全运营事项' });
    res.json(data);
  } catch (err) {
    next(err);
  }
});

app.patch('/api/orch/work-items/:id/status', requireAdminAuth, async (req, res, next) => {
  try {
    const item = await transitionWorkItemStatus(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin');
    res.json({ ok: true, item });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/work-items/:id/escalate', requireAdminAuth, async (req, res, next) => {
  try {
    const result = await escalateWorkItemToIncident(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin');
    res.json({ ok: true, ...result });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/work-items/merge', requireAdminAuth, async (req, res, next) => {
  try {
    const result = await mergeWorkItems(pool, req.body || {}, req.authUser?.username || 'admin');
    res.json(result);
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/work-items/:id/split', requireAdminAuth, async (req, res, next) => {
  try {
    const result = await splitWorkItem(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin');
    res.json({ ok: true, ...result });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/work-items/:id/evidences', async (req, res, next) => {
  try {
    const user = await workbenchUser(req);
    const payload = req.body || {};
    const adminNote = user.role === 'admin' && payload.evidence_type === 'timeline_note';
    if (payload.evidence_type !== 'timeline_note' && typeof payload.verified_passed !== 'boolean') {
      return res.status(400).json({ error: '请提交时间线进展或复测结果' });
    }
    const evidence = await addWorkItemEvidence(pool, req.params.id, payload, user.username, adminNote);
    res.status(201).json({ ok: true, evidence });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/work-items/:id/tasks', requireAdminAuth, async (req, res, next) => {
  try {
    const task = await createOrchTask(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin');
    res.status(201).json({ ok: true, task });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/work-items/:id/auto-dispatch', requireAdminAuth, async (req, res, next) => {
  try {
    res.status(201).json(await autoDispatchWorkItemTask(pool, req.params.id, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/work-items/:id/stage-feedback', async (req, res, next) => {
  try {
    const user = await workbenchUser(req);
    res.json(await submitWorkItemStageFeedback(pool, req.params.id, req.body || {}, user.username));
  } catch (err) {
    next(err);
  }
});

app.patch('/api/orch/tasks/:taskId', requireAdminAuth, async (req, res, next) => {
  try {
    const task = await updateOrchTask(pool, req.params.taskId, req.body || {}, req.authUser?.username || 'admin');
    res.json({ ok: true, task });
  } catch (err) {
    next(err);
  }
});

// Phase 3-6: Visual DAG Workflows, Decoupled Dispatch, R0-R4 Monitor, Unified Metrics
app.get('/api/orch/workflows', async (_req, res, next) => {
  try {
    res.json(await listWorkflows(pool));
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/workflows', requireAdminAuth, async (req, res, next) => {
  try {
    const workflow = await saveWorkflow(pool, req.body || {}, req.authUser?.username || 'admin');
    res.json({ ok: true, workflow });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/workflows/:id/execute', requireAdminAuth, async (req, res, next) => {
  try {
    const run = await executeWorkflowRun(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin');
    res.status(201).json({ ok: true, run });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/workflows/:id/batch-execute', requireAdminAuth, async (req, res, next) => {
  try {
    res.status(201).json(await batchExecuteWorkflow(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/workflow-runs/:runId/resume', requireAdminAuth, async (req, res, next) => {
  try {
    const run = await resumeWorkflowRun(pool, req.params.runId, req.authUser?.username || 'admin');
    res.json({ ok: true, run });
  } catch (err) {
    next(err);
  }
});

app.get('/api/orch/dispatch/directory', async (_req, res, next) => {
  try {
    res.json(await getDispatchDirectory(pool));
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/dispatch/staff', requireAdminAuth, async (req, res, next) => {
  try {
    const user = await workbenchUser(req);
    if (user.role !== 'admin') return res.status(403).json({ error: '仅管理员可维护人员指派' });
    res.status(201).json({ ok: true, staff: await saveOrchStaffMember(pool, req.body || {}, user.username) });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/orch/dispatch/staff/:id', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await deleteOrchStaffMember(pool, req.params.id, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.patch('/api/orch/dispatch/schedules/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const schedule = await toggleOrchSchedule(pool, req.params.id, req.body?.active);
    res.json({ ok: true, schedule });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/dispatch/orgs', requireAdminAuth, async (req, res, next) => {
  try {
    res.status(201).json({ ok: true, org: await saveOrchOrgUnit(pool, req.body || {}, req.authUser?.username || 'admin') });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/dispatch/roles', requireAdminAuth, async (req, res, next) => {
  try {
    res.status(201).json({ ok: true, role: await saveOrchRole(pool, req.body || {}, req.authUser?.username || 'admin') });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/dispatch/bind', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await bindStaffMembers(pool, req.body || {}, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/dispatch/resolve', async (req, res, next) => {
  try {
    res.json(await resolveAutoDispatch(pool, req.body || {}));
  } catch (err) {
    next(err);
  }
});

app.get('/api/orch/automation/monitor', async (_req, res, next) => {
  try {
    res.json(await getAutomationMonitorData(pool));
  } catch (err) {
    next(err);
  }
});

app.get('/api/orch/metrics', async (_req, res, next) => {
  try {
    res.json(await getUnifiedOrchMetrics(pool));
  } catch (err) {
    next(err);
  }
});

app.get('/api/orch/im-config', async (_req, res, next) => {
  try {
    res.json(await getImWebhookConfig(pool));
  } catch (err) {
    next(err);
  }
});

app.put('/api/orch/im-config', requireAdminAuth, async (req, res, next) => {
  try {
    res.json({ ok: true, config: await saveImWebhookConfig(pool, req.body || {}, req.authUser?.username || 'admin') });
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/work-items/:id/im-group', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await dispatchImWarGroup(pool, req.params.id, req.body || {}, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

// Standardized 8-Category Connector & CVE-Asset Fingerprint Collision APIs
app.get('/api/orch/connectors/catalog', (_req, res) => {
  res.json({ categories: getStandardConnectorCatalog() });
});

app.post('/api/orch/work-items/:id/collide-assets', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await collideWorkItemWithAssets(pool, req.params.id));
  } catch (err) {
    next(err);
  }
});

app.post('/api/orch/connectors/execute', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await executeStandardConnectorAction(pool, req.body || {}, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.get('/api/platform-audit/logs', async (req, res, next) => {
  try {
    res.json({
      items: await listPlatformAuditLogs(pool, {
        module: req.query.module,
        action: req.query.action,
        actor: req.query.actor,
        result: req.query.result,
        limit: req.query.limit,
      }),
    });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// P1: Unified Connectors, Policy Lifecycle & Intel-Asset Collision APIs
// =========================================================================
app.get('/api/connectors', async (req, res, next) => {
  try {
    res.json(await listUnifiedConnectors(pool, { category: req.query.category || 'all' }));
  } catch (err) {
    next(err);
  }
});

app.post('/api/connectors', requireAdminAuth, async (req, res, next) => {
  try {
    if (!req.body?.name) return res.status(400).json({ error: '连接器名称不能为空' });
    const connector = await createUnifiedConnector(pool, req.body, req.authUser?.username || 'admin');
    res.json({ ok: true, connector });
  } catch (err) {
    next(err);
  }
});

app.post('/api/connectors/:id/health', requireAdminAuth, async (req, res, next) => {
  try {
    const out = await healthCheckConnector(pool, req.params.id, req.authUser?.username || 'admin');
    if (!out) return res.status(404).json({ error: '未找到指定连接器' });
    res.json({ ok: true, ...out });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/connectors/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const ok = await deleteUnifiedConnector(pool, req.params.id, req.authUser?.username || 'admin');
    if (!ok) return res.status(404).json({ error: '未找到指定连接器' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/defense-rules/:id/conflict-check', requireAdminAuth, async (req, res, next) => {
  try {
    const out = await checkPolicyConflicts(pool, req.params.id, req.authUser?.username || 'admin');
    if (!out) return res.status(404).json({ error: '未找到指定策略' });
    res.json({ ok: true, ...out });
  } catch (err) {
    next(err);
  }
});

app.post('/api/defense-rules/:id/canary', requireAdminAuth, async (req, res, next) => {
  try {
    const out = await runPolicyCanary(pool, req.params.id, req.authUser?.username || 'admin');
    if (!out) return res.status(404).json({ error: '未找到指定策略' });
    res.json({ ok: true, ...out });
  } catch (err) {
    next(err);
  }
});

app.post('/api/defense-rules/:id/readback', requireAdminAuth, async (req, res, next) => {
  try {
    const out = await verifyPolicyReadback(pool, req.params.id, req.authUser?.username || 'admin');
    if (!out) return res.status(404).json({ error: '未找到指定策略' });
    res.json({ ok: true, ...out });
  } catch (err) {
    next(err);
  }
});

app.post('/api/defense-rules/reclaim-expired', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await reclaimExpiredPolicies(pool, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.post('/api/p1/intel-asset-collide', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await runIntelAssetRiskCollision(pool, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// P2: Evidence-Backed AI Security Copilot APIs
// =========================================================================
app.post('/api/copilot/analyze', requireAdminAuth, async (req, res, next) => {
  try {
    res.json(await runCopilotAnalysis(pool, req.body || {}, req.authUser?.username || 'admin'));
  } catch (err) {
    next(err);
  }
});

app.get('/api/copilot/history', async (req, res, next) => {
  try {
    res.json({ items: await listCopilotHistory(pool, req.query.limit || 15) });
  } catch (err) {
    next(err);
  }
});

// Return JSON 404 for unknown /api/* routes instead of falling through to SPA HTML
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API endpoint not found' });
});

// Error handler
app.use((err, _req, res, _next) => {
  const status = Number(err?.status || err?.statusCode) || 500;
  if (status >= 500) console.error('[API Error]', err);
  res.status(status).json({ error: err.message || 'Internal Server Error' });
});

// Serve built frontend if running single-container or local production
const distDir = path.resolve(__dirname, '../dist');
if (fs.existsSync(distDir)) {
  app.use(express.static(distDir, { maxAge: '7d', immutable: false }));
  app.get('/{*splat}', (req, res, next) => {
    if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'API endpoint not found' });
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

async function bootstrap() {
  await waitForDatabase();
  await initSchema();
  await ensureDefaultAdmin();
  await ensureDefaultSyncSources();
  await ensureDefaultMediaFeedsAndSettings();
  await Promise.allSettled([
    seedAndDiscoverDataSecurity(pool)
      .then(() => ensureMaskingTemplatesSeed(pool))
      .then(() => console.log('[Data Security] Initial database/API/account discovery & masking templates completed.'))
      .catch((err) => console.error('[Data Security] Discovery warning:', err?.message || err)),
    seedDefaultPlatformAssets(pool)
      .then(() => console.log('[Asset Platform] Default asset inventory initialized.'))
      .catch((err) => console.error('[Asset Platform] Init warning:', err?.message || err)),
    seedDefaultSecurityEventData(pool)
      .then(() => console.log('[Security Events] Default event sources and alerts initialized.'))
      .catch((err) => console.error('[Security Events] Init warning:', err?.message || err)),
    seedDefaultDefenseRulesData(pool)
      .then(() => ensureDefenseRulesLifecycleSeed(pool))
      .then(() => console.log('[Defense Rules] Default connectors, lifecycle policies & ACL audit initialized.'))
      .catch((err) => console.error('[Defense Rules] Init warning:', err?.message || err)),
  ]);
  // P0/P1 Unified Foundation convergence runs cleanly after base seeds finish
  syncUnifiedAssetsAndIdentities(pool)
    .then(() => recalculateUnifiedRisks(pool))
    .then(() => syncUnifiedAlerts(pool))
    .then(() => syncUnifiedConnectors(pool))
    .then(() => normalizeDefenseRuleClasses(pool))
    .then(() => console.log('[P0/P1 Core] Unified assets, risks, alerts, connectors & policy classes converged.'))
    .catch((err) => console.error('[P0/P1 Core] Convergence warning:', err?.message || err));
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[AegisOps API + PG] Server listening on http://0.0.0.0:${PORT} (demo data: ${process.env.DEMO_DATA === 'true'})`);
  });

  // Unified 1-hour aligned threat intelligence cycle:
  // 1) CVEProject cvelistV5 Delta -> 2) CISA KEV & FIRST EPSS -> 3) Security Media RSS -> 4) Cache Invalidation -> 5) Deduplicated Alerts -> 6) SSE Broadcast
  let unifiedCycleRunning = false;
  const runUnifiedIntelCycle = async (reason = 'scheduled') => {
    if (unifiedCycleRunning) return;
    unifiedCycleRunning = true;
    const t0 = Date.now();
    try {
      let cveStatus = 'skipped';
      try {
        const cv = await triggerSync('cvelistV5');
        cveStatus = cv.results?.[0]?.message || cv.results?.[0]?.status || 'ok';
      } catch (e) {
        cveStatus = `err:${e?.message?.slice(0, 40)}`;
      }

      let kevStatus = 'skipped';
      let epssStatus = 'skipped';
      try {
        const k = await triggerSync('cisa_kev');
        kevStatus = k.results?.[0]?.status || 'ok';
      } catch (e) {
        kevStatus = `err:${e?.message?.slice(0, 40)}`;
      }
      try {
        const ep = await triggerSync('first_epss');
        epssStatus = ep.results?.[0]?.status || 'ok';
      } catch (e) {
        epssStatus = `err:${e?.message?.slice(0, 40)}`;
      }
      // On startup, also auto-initialize Exploit-DB and PoC-in-GitHub (uses full archive automatically if DB is fresh)
      if (reason === 'startup') {
        await triggerSync('exploit_db', { mode: 'auto' }).catch(() => {});
        await triggerSync('poc_github', { mode: 'auto' }).catch(() => {});
      }

      const mediaRes = await refreshHotIntelFeeds(reason);
      const okFeeds = (mediaRes.sources || []).filter((s) => s.ok).length;

      // Synchronize all downstream views (Trends, Library, Vendors, Hot Intel) & pre-warm hot cache
      dashboardCache.clear();
      clearHotRankCache();
      await getHotEnterpriseRankings({ category: '', component: '', days: 365, limit: 80 }).catch(() => {});

      // Auto-dispatch deduplicated high-risk alert subscriptions
      const alertRes = await runAllEnabledSubscriptionsDispatch();

      // Broadcast unified completion to all connected frontends
      const settings = await getHotIntelSettings();
      broadcastHotIntelEvent('hot_intel_updated', {
        reason: `unified_${reason}`,
        lastRefreshedAt: mediaRes.lastRefreshedAt || new Date().toISOString(),
        settings,
      });

      console.log(
        `[Unified Intel Cycle:${reason}] cve=[${cveStatus}] media=${okFeeds}/${(mediaRes.sources || []).length} (+${mediaRes.totalInserted || 0}) kev=${kevStatus} epss=${epssStatus} alerts=${alertRes.totalDispatched}/${alertRes.subscriptionsChecked} elapsed=${Date.now() - t0}ms`
      );
    } catch (err) {
      console.error(`[Unified Intel Cycle:${reason}] failed:`, err?.message || err);
    } finally {
      unifiedCycleRunning = false;
    }
  };

  registerUnifiedIntelCycleRunner(runUnifiedIntelCycle);
  await rescheduleHotIntelAutoRefresh();
  // Ensure default dispatch staff & linked login accounts exist on startup
  await ensureDefaultDispatchDirectory(pool).catch((err) => console.error('[DispatchInit]', err?.message || err));
  // Run SLA timeout watchdog every 5 minutes
  setInterval(() => {
    runOrchSlaWatchdog(pool, 'sla_timer').catch((err) => console.error('[OrchSlaWatchdog]', err?.message || err));
  }, 5 * 60 * 1000);
  // Immediately pre-warm home page hot-intel cache on boot so first visitor gets <10ms response
  getHotEnterpriseRankings({ category: '', component: '', days: 365, limit: 80 })
    .then(() => console.log('[Cache Warmup] Hot-intel home ranking pre-warmed.'))
    .catch(() => {});
  setTimeout(async () => {
    try {
      const settings = await getHotIntelSettings();
      if (!settings.enabled) return;
      if (process.env.INTEL_SYNC_ON_START === 'true') await runUnifiedIntelCycle('startup');
    } catch (err) {
      console.error('[Unified Intel Cycle:startup] failed:', err?.message || err);
    }
  }, 10_000);
}

bootstrap().catch((err) => {
  console.error('[Fatal] Failed to bootstrap server:', err);
  process.exit(1);
});
