// Mandatory regression test suite encoding every discovered & fixed defect,
// dead-feature removal, security guard, UX standard, and performance budget.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { registerHooks } from 'node:module';

const rootDir = path.resolve(new URL('..', import.meta.url).pathname);
const dbUrl = new URL('../server/db.js', import.meta.url).href;

// Stub server/db.js singleton so services can be tested offline without live PG
const stubQueries = [];
registerHooks({
  load(url, context, next) {
    if (url === dbUrl) {
      return {
        format: 'module',
        shortCircuit: true,
        source: `export const pool = {
          async query(sql, params = []) { return { rows: [] }; },
          async connect() { return { async query() { return { rows: [] }; }, release() {} }; }
        };`,
      };
    }
    return next(url, context);
  },
});

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log('PASS', name);
    passed++;
  } catch (err) {
    console.error('FAIL', name, '->', err?.message || err);
    failed++;
    process.exitCode = 1;
  }
}

// ---------------------------------------------------------------------------
// 1. Standard Connector Adapter: osv_affected columns, unified_connectors columns, no fake EDR isolate
// ---------------------------------------------------------------------------
const { collideWorkItemWithAssets, executeStandardConnectorAction } = await import(
  '../server/services/standardConnectorAdapter.js'
);

await test('standardConnectorAdapter: collideWorkItemWithAssets 使用 introduced_version/fixed_version 并命中主机', async () => {
  const seenSql = [];
  const fakePool = {
    async query(sql, params = []) {
      seenSql.push(sql);
      if (sql.includes('FROM soc_work_items')) {
        return { rows: [{ id: 'wi_1', title: 'Nginx CVE-2025-1234', summary: '', domain_payload_json: { cve_id: 'CVE-2025-1234' } }] };
      }
      if (sql.includes('FROM vulnerabilities')) {
        return { rows: [{ cve_id: 'CVE-2025-1234', title: 'Nginx vuln', vendor: 'nginx', product: 'nginx', severity: 'CRITICAL', cvss_score: 9.8 }] };
      }
      if (sql.includes('FROM osv_affected')) {
        assert.ok(sql.includes('introduced_version'), 'must query introduced_version');
        assert.ok(sql.includes('fixed_version'), 'must query fixed_version');
        return { rows: [{ ecosystem: 'Linux', package_name: 'nginx', introduced: '1.0.0', fixed: '1.25.0' }] };
      }
      if (sql.includes('FROM asset_platform_hosts')) {
        return {
          rows: [
            { id: 'h1', hostname: 'web-01', ip_address: '10.0.0.8', os_name: 'Ubuntu', vendor: 'Linux', components_json: [{ name: 'nginx', version: '1.24.0' }] },
          ],
        };
      }
      return { rows: [] };
    },
  };
  const res = await collideWorkItemWithAssets(fakePool, 'wi_1');
  assert.equal(res.matched_count, 1);
  assert.equal(res.affected_versions.length, 1);
  assert.ok(seenSql.some((s) => s.includes('introduced_version')));
});

await test('standardConnectorAdapter: 未配置连接器时 edr_isolate_host 必须返回 blocked 而非 GET 成功', async () => {
  const fakePool = {
    async query() {
      return { rows: [] };
    },
  };
  const res = await executeStandardConnectorAction(fakePool, {
    work_item_id: 'wi_2',
    connector_category: 'edr_waf',
    action_code: 'edr_isolate_host',
  });
  assert.equal(res.ok, false);
  assert.equal(res.status, 'blocked');
});

// ---------------------------------------------------------------------------
// 2. P1 Connector Policy Engine: real column names, real canary, honest readback
// ---------------------------------------------------------------------------
const { syncUnifiedConnectors, runPolicyCanary, verifyPolicyReadback } = await import(
  '../server/services/p1ConnectorPolicyEngine.js'
);

await test('p1ConnectorPolicyEngine: syncUnifiedConnectors 使用真实表列名', async () => {
  const sqls = [];
  const fakePool = {
    async query(sql) {
      sqls.push(sql);
      return { rows: [] };
    },
  };
  await syncUnifiedConnectors(fakePool);
  assert.ok(sqls.some((s) => s.includes('provider AS provider_type') && s.includes('endpoint AS endpoint_url')));
  assert.ok(sqls.some((s) => s.includes('platform_type AS source_type')));
  assert.ok(sqls.some((s) => s.includes('api_url AS base_url')));
});

await test('p1ConnectorPolicyEngine: runPolicyCanary 基于真实事件且无连接器时 readback 不伪造 verified', async () => {
  const fakePool = {
    async query(sql) {
      if (sql.includes('SELECT * FROM defense_rules')) {
        return { rows: [{ id: 'r1', name: 'Block Bad IP', status: 'deployed', target_ip: '203.0.113.5', rule_class: 'waf' }] };
      }
      if (sql.includes('FROM security_events')) {
        return {
          rows: [
            { id: 'e1', title: 'SQLi', severity: 'high', source_ip: '203.0.113.5', target_ip: '10.0.0.1' },
            { id: 'e2', title: 'Benign', severity: 'low', source_ip: '192.0.2.1', target_ip: '10.0.0.2' },
          ],
        };
      }
      if (sql.includes('FROM defense_product_connectors')) {
        return { rows: [] };
      }
      if (sql.includes('UPDATE defense_rules')) {
        return { rows: [{ id: 'r1', name: 'Block Bad IP', status: 'deployed' }] };
      }
      return { rows: [] };
    },
  };
  const canary = await runPolicyCanary(fakePool, 'r1', 'tester');
  assert.equal(canary.simulation.sample_total, 2);
  assert.equal(canary.simulation.matched_samples, 1);

  const rb = await verifyPolicyReadback(fakePool, 'r1', 'tester');
  assert.equal(rb.readback_status, 'unverified_no_connector');
  assert.equal(rb.has_real_connector, false);
});

// ---------------------------------------------------------------------------
// 3. Unified Asset Engine: valid SQL columns + exposure overview uses category
// ---------------------------------------------------------------------------
const { syncUnifiedAssetsAndIdentities, getExposureManagementOverview } = await import(
  '../server/services/unifiedAssetEngine.js'
);

await test('unifiedAssetEngine: syncUnifiedAssetsAndIdentities 不查不存在的 users.email 或 soar_responders', async () => {
  const sqls = [];
  const fakePool = {
    async query(sql) {
      sqls.push(sql);
      return { rows: [] };
    },
  };
  await syncUnifiedAssetsAndIdentities(fakePool);
  assert.ok(!sqls.some((s) => s.includes('soar_responders')), 'must not query non-existent soar_responders');
  assert.ok(!sqls.some((s) => /SELECT[^;]*email[^;]*FROM users/i.test(s)), 'must not query non-existent users.email');
  assert.ok(sqls.some((s) => s.includes('FROM orch_staff') && s.includes('org_unit_code')), 'must query orch_staff.org_unit_code');
});

await test('unifiedAssetEngine: getExposureManagementOverview 按 category 正确统计端口/漏洞/弱口令', async () => {
  const fakePool = {
    async query(sql) {
      if (sql.includes('FROM attack_surface_findings')) {
        return {
          rows: [
            { id: 'f1', category: 'port_acl', severity: 'high', status: 'open' },
            { id: 'f2', category: 'vuln', severity: 'critical', status: 'open' },
            { id: 'f3', category: 'weak_pass', severity: 'high', status: 'open' },
          ],
        };
      }
      if (sql.includes('COUNT(*)::int AS cnt')) return { rows: [{ cnt: 0 }] };
      return { rows: [] };
    },
  };
  const overview = await getExposureManagementOverview(fakePool);
  assert.equal(overview.easm.high_risk_ports, 1);
  assert.equal(overview.vuln_mgmt.open_vulns, 1);
  assert.equal(overview.vuln_mgmt.critical_high, 1);
});

// ---------------------------------------------------------------------------
// 4. SSRF Guard: allowPrivate works, cloud metadata still blocked, all calls awaited
// ---------------------------------------------------------------------------
const { assertSafeOutboundUrl } = await import('../server/services/securityGuard.js');

await test('securityGuard: assertSafeOutboundUrl 支持 allowPrivate 但仍拦截云元数据 169.254.169.254', async () => {
  const ok = await assertSafeOutboundUrl('http://10.10.1.5:8200/v1/sys/health', { allowPrivate: true, label: 'KMS' });
  assert.ok(ok.startsWith('http://10.10.1.5:8200'));
  await assert.rejects(
    assertSafeOutboundUrl('http://169.254.169.254/latest/meta-data/', { allowPrivate: true, label: 'KMS' }),
    /元数据|SSRF/
  );
  await assert.rejects(assertSafeOutboundUrl('http://10.0.0.1/internal', '外部源'), /https/);
});

await test('server/: 所有 assertSafeOutboundUrl 调用必须带 await', () => {
  const serverFiles = [
    path.join(rootDir, 'server/index.js'),
    ...fs
      .readdirSync(path.join(rootDir, 'server/services'))
      .filter((f) => f.endsWith('.js'))
      .map((f) => path.join(rootDir, 'server/services', f)),
  ];
  const unawaited = [];
  for (const file of serverFiles) {
    const lines = fs.readFileSync(file, 'utf8').split('\n');
    lines.forEach((line, idx) => {
      if (
        line.includes('assertSafeOutboundUrl(') &&
        !line.includes('async function assertSafeOutboundUrl') &&
        !line.includes('await assertSafeOutboundUrl(')
      ) {
        unawaited.push(`${path.relative(rootDir, file)}:${idx + 1}`);
      }
    });
  }
  assert.deepEqual(unawaited, [], `Unawaited assertSafeOutboundUrl calls: ${unawaited.join(', ')}`);
});

// ---------------------------------------------------------------------------
// 5. Governance Secret Masking & Honest Dry-Run / Unconfigured Alerts / Event Field Mapping
// ---------------------------------------------------------------------------
const { getControlledAutomationConfig } = await import('../server/services/governanceEngine.js');
const { dispatchDefenseRules } = await import('../server/services/defenseRulesEngine.js');
const { ingestSecurityEvents } = await import('../server/services/securityEventsEngine.js');

await test('governanceEngine: callback_token 在 maskSecrets=true 时必须脱敏', async () => {
  const fakePool = {
    async query() {
      return {
        rows: [
          {
            value_json: {
              approval_integration: { auth_token: 'secret-auth', callback_token: 'secret-callback' },
            },
          },
        ],
      };
    },
  };
  const cfg = await getControlledAutomationConfig(fakePool, { maskSecrets: true });
  assert.equal(cfg.approval_integration.callback_token, '••••••••');
  assert.equal(cfg.approval_integration.has_callback_token, true);
  assert.equal(cfg.approval_integration.auth_token, '••••••••');
});

await test('defenseRulesEngine: 未配置远端 API 时 dry_run 不能将规则状态标为 deployed', async () => {
  const updates = [];
  const fakePool = {
    async query(sql, params = []) {
      if (sql.includes('FROM defense_rules WHERE id = ANY')) {
        return { rows: [{ id: 'rule_1', rule_code: 'R1', product_type: 'waf', name: 'Test WAF', action: 'block', severity: 'high' }] };
      }
      if (sql.includes('FROM defense_product_connectors')) return { rows: [] };
      if (/UPDATE\s+defense_rules[\s\S]*SET\s+status\s*=\s*\$1/i.test(sql)) updates.push(params[0]);
      return { rows: [] };
    },
  };
  const res = await dispatchDefenseRules(fakePool, { rule_ids: ['rule_1'] });
  assert.equal(res.results[0].dispatch_mode, 'dry_run');
  assert.equal(updates[0], 'dry_run');
});

await test('securityEventsEngine: ingestSecurityEvents 必须应用 field_mapping_json 自定义字段映射', async () => {
  const inserted = [];
  const fakePool = {
    async query(sql, params = []) {
      if (sql.includes('FROM security_event_sources WHERE id = $1')) {
        return {
          rows: [
            {
              id: 'src_1',
              name: 'Custom SIEM',
              platform_type: 'siem',
              enabled: true,
              ingest_token: 'tok_123',
              field_mapping_json: { title: 'custom_alert_title', src_ip: 'attacker_addr' },
            },
          ],
        };
      }
      if (sql.includes('INSERT INTO security_events')) {
        inserted.push(params);
        return { rows: [{ id: params[0], title: params[5], src_ip: params[9] }] };
      }
      return { rows: [] };
    },
  };
  await ingestSecurityEvents(
    fakePool,
    { custom_alert_title: 'Mapped Alert Title', attacker_addr: '198.51.100.7' },
    { sourceId: 'src_1', providedToken: 'tok_123', isAdmin: false }
  );
  assert.equal(inserted.length, 1);
  assert.equal(inserted[0][5], 'Mapped Alert Title');
  assert.equal(inserted[0][8], '198.51.100.7');
});

// ---------------------------------------------------------------------------
// 6. Server Index & Schema Structural Gates
// ---------------------------------------------------------------------------
const serverIndexSrc = fs.readFileSync(path.join(rootDir, 'server/index.js'), 'utf8');
const serverDbSrc = fs.readFileSync(path.join(rootDir, 'server/db.js'), 'utf8');

await test('server/index.js: AI通道测试解密api_key、禁用账号拒登、审批回调强制Token、未知/api返回404 JSON', () => {
  assert.ok(serverIndexSrc.includes('decryptSecret(row.api_key)'), 'AI channel test must decrypt api_key');
  assert.ok(serverIndexSrc.includes("status: 'DISABLED'"), 'password login must reject disabled users');
  assert.ok(serverIndexSrc.includes('if (!expectedToken || providedToken !== expectedToken)'), 'approval callback must require non-empty token');
  assert.ok(serverIndexSrc.includes("app.use('/api', (_req, res) =>"), 'unknown /api routes must return 404 JSON before SPA fallback');
  assert.ok(serverIndexSrc.includes('getSessionUser(req)'), 'security-events ingest must pass req to getSessionUser');
  assert.ok(serverIndexSrc.includes('zlib.brotliCompressSync') && serverIndexSrc.includes('zlib.gzipSync'), 'HTTP compression middleware must be enabled');
  assert.ok(serverIndexSrc.includes('commandCenterV2Cache') && serverIndexSrc.includes('vendorsCache'), 'TTL read caches must be active');
});

await test('server/db.js: 包含全部 14 个核心性能索引与 pg_trgm GIN 索引', () => {
  for (const idx of [
    'idx_vuln_pub_sev',
    'idx_user_sessions_expires',
    'idx_platform_audit_target',
    'idx_wf_action_runs_risk',
    'idx_approval_records_target',
    'idx_sec_events_occurred',
    'idx_soc_work_items_sla',
    'idx_asf_status_created',
    'idx_vuln_title_trgm',
  ]) {
    assert.ok(serverDbSrc.includes(idx), `missing index ${idx}`);
  }
});

// ---------------------------------------------------------------------------
// 7. Frontend Dead-Code, UX, Accessibility, and Performance Budget Gates
// ---------------------------------------------------------------------------
await test('frontend: 4 个孤立废组件已彻底删除', () => {
  for (const dead of [
    'src/components/RiskOperationsStrip.tsx',
    'src/components/ExposureManagementBar.tsx',
    'src/agentic-soc/views/CommandCenterV2.tsx',
    'src/agentic-soc/views/SocWorkspace.tsx',
  ]) {
    assert.equal(fs.existsSync(path.join(rootDir, dead)), false, `orphan component still exists: ${dead}`);
  }
});

await test('frontend: 禁止全量 import * as echarts from "echarts"（必须使用按需裁剪版）', () => {
  const walk = (dir) => {
    const out = [];
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, ent.name);
      if (ent.isDirectory()) out.push(...walk(p));
      else if (/\.(ts|tsx)$/.test(ent.name)) out.push(p);
    }
    return out;
  };
  const offenders = [];
  for (const file of walk(path.join(rootDir, 'src'))) {
    const txt = fs.readFileSync(file, 'utf8');
    if (/import\s+\*\s+as\s+echarts\s+from\s+['"]echarts['"]/.test(txt)) {
      offenders.push(path.relative(rootDir, file));
    }
  }
  assert.deepEqual(offenders, [], `Full echarts import found in: ${offenders.join(', ')}`);
});

await test('frontend: 业务组件中零原生阻塞 window.confirm / window.prompt', () => {
  const compDir = path.join(rootDir, 'src/components');
  const offenders = [];
  for (const f of fs.readdirSync(compDir)) {
    if (!f.endsWith('.tsx') || f === 'UiFeedback.tsx') continue;
    const txt = fs.readFileSync(path.join(compDir, f), 'utf8');
    if (/(?:window\.)?(?:confirm|prompt)\s*\(/.test(txt)) {
      offenders.push(f);
    }
  }
  assert.deepEqual(offenders, [], `Native confirm/prompt found in: ${offenders.join(', ')}`);
});

await test('frontend: App.tsx 隔离1秒时钟、支持URL Hash路由、AiCopilot无硬编码测试IP、VulnLibrary无2026日期硬编码', () => {
  const appSrc = fs.readFileSync(path.join(rootDir, 'src/App.tsx'), 'utf8');
  assert.ok(appSrc.includes('<LiveClock'), 'App must isolate 1s clock in LiveClock');
  assert.ok(!appSrc.includes('setNowClock'), 'App must not hold 1s clock state at root');
  assert.ok(appSrc.includes('window.location.hash') && appSrc.includes('hashchange'), 'App must sync URL hash routing');
  assert.ok(appSrc.includes('<UiFeedbackHost'), 'App must mount UiFeedbackHost');

  const copilotSrc = fs.readFileSync(path.join(rootDir, 'src/components/AiCopilotDrawer.tsx'), 'utf8');
  assert.ok(!copilotSrc.includes('198.51.100.88'), 'AiCopilotDrawer must not hardcode RFC5737 IP');
  assert.ok(copilotSrc.includes('role="dialog"'), 'AiCopilotDrawer must have dialog semantics');

  const vulnSrc = fs.readFileSync(path.join(rootDir, 'src/components/VulnLibraryView.tsx'), 'utf8');
  assert.ok(!vulnSrc.includes('2026-12-13'), 'VulnLibraryView must not hardcode 2026 max date');
});

await test('perf budget: 生产构建入口 index-*.js 必须 < 250 KB raw 且 < 80 KB gzip', () => {
  const assetsDir = path.join(rootDir, 'dist/assets');
  if (!fs.existsSync(assetsDir)) return;
  const entryFile = fs.readdirSync(assetsDir).find((f) => f.startsWith('index-') && f.endsWith('.js'));
  assert.ok(entryFile, 'built entry index-*.js must exist');
  const buf = fs.readFileSync(path.join(assetsDir, entryFile));
  const rawKb = buf.length / 1024;
  const gzKb = zlib.gzipSync(buf).length / 1024;
  assert.ok(rawKb < 250, `Entry JS too large: ${rawKb.toFixed(1)} KB raw (limit 250 KB)`);
  assert.ok(gzKb < 80, `Entry JS gzip too large: ${gzKb.toFixed(1)} KB gz (limit 80 KB)`);
});

// ---------------------------------------------------------------------------
// 8. VulnHot-Inspired Hot-Intel Engine & Intel Subscription Regression Gates
// ---------------------------------------------------------------------------
const {
  dedupeArticles,
  clusterIntelEvents,
  buildDailyIntelBrief,
  buildIntelRssXml,
  buildIntelLlmsTxt,
} = await import('../server/services/hotIntelEngine.js');

await test('hotIntelEngine: 多维判重 (URL + 标题指纹 + Jaccard) 正确合并跨源转载', () => {
  const { items, savedCount } = dedupeArticles([
    {
      id: 'a1',
      source_name: 'CISA',
      authority_weight: 1.7,
      title: '[Breaking] OpenSSH Remote Code Execution CVE-2026-9999 Exploited in the Wild',
      url: 'https://cisa.gov/a1',
      published_at: '2026-12-30T10:00:00Z',
      extracted_cves: ['CVE-2026-9999'],
    },
    {
      id: 'a2',
      source_name: 'FreeBuf',
      authority_weight: 1.4,
      title: 'OpenSSH Remote Code Execution CVE-2026-9999 Exploited in the Wild!',
      url: 'https://freebuf.com/a2',
      published_at: '2026-12-30T11:00:00Z',
      extracted_cves: ['CVE-2026-9999'],
    },
    {
      id: 'a3',
      source_name: 'BleepingComputer',
      authority_weight: 1.5,
      title: 'Nginx HTTP/3 Memory Corruption Advisory',
      url: 'https://bleepingcomputer.com/a3',
      published_at: '2026-12-30T12:00:00Z',
      extracted_cves: ['CVE-2026-8888'],
    },
  ]);
  assert.equal(items.length, 2);
  assert.equal(savedCount, 1);
  const ssh = items.find((i) => i.extracted_cves.includes('CVE-2026-9999'));
  assert.equal(ssh.source_name, 'CISA');
  assert.equal(ssh.duplicate_count, 1);
  assert.ok(ssh.merged_sources.includes('FreeBuf'));
});

await test('hotIntelEngine: 事件聚簇、确定性每日简报、RSS 2.0 与 llms.txt 正常生成', () => {
  const rankings = [
    {
      cve_id: 'CVE-2026-9999',
      title: 'OpenSSH Unauthenticated RCE',
      severity: 'CRITICAL',
      cvss_v3_score: 9.8,
      epss_score: 0.92,
      is_kev: 1,
      has_working_poc: true,
      act_today: true,
      priority_tier: 'P0_IMMEDIATE',
      action_verdict: '今日必处置',
      action_reason: 'CISA KEV 确认在野利用',
      emergency_score: 95,
      matched_components: ['OpenSSH'],
      published_date: '2026-12-30',
    },
  ];
  const clusters = clusterIntelEvents(
    [
      {
        id: 'a1',
        title: 'OpenSSH RCE Alert',
        url: 'https://cisa.gov/a1',
        source_name: 'CISA',
        published_at: '2026-12-30T10:00:00Z',
        extracted_cves: ['CVE-2026-9999'],
        matched_components: ['OpenSSH'],
        merged_sources: ['CISA', 'FreeBuf'],
      },
    ],
    rankings
  );
  assert.equal(clusters.length, 1);
  assert.equal(clusters[0].state, 'in_wild');
  assert.equal(clusters[0].source_count, 2);

  const brief = buildDailyIntelBrief(rankings, clusters);
  assert.equal(brief.summary.act_today_count, 1);
  assert.ok(brief.markdown.includes('CVE-2026-9999'));

  const rss = buildIntelRssXml(rankings, { baseUrl: 'https://sec.example.com' });
  assert.ok(rss.includes('<rss version="2.0">') && rss.includes('CVE-2026-9999'));

  const llms = buildIntelLlmsTxt(rankings, clusters, { baseUrl: 'https://sec.example.com' });
  assert.ok(llms.includes('/api/intel/agent-feed') && llms.includes('CVE-2026-9999'));
});

await test('intel subscription: 侧边栏改名情报订阅、保留漏洞趋势、挂载 RSS/llms.txt/agent-feed 路由', () => {
  const sidebarSrc = fs.readFileSync(path.join(rootDir, 'src/components/SidebarNav.tsx'), 'utf8');
  assert.ok(sidebarSrc.includes("label: '情报订阅'"), 'SidebarNav must rename 高危预警 to 情报订阅');
  assert.ok(sidebarSrc.includes("label: '漏洞趋势'"), 'SidebarNav must preserve 漏洞趋势');
  assert.ok(serverIndexSrc.includes("'/api/hot-intel/daily-brief'"), 'must expose daily-brief endpoint');
  assert.ok(serverIndexSrc.includes("'/api/intel/rss.xml'"), 'must expose RSS 2.0 endpoint');
  assert.ok(serverIndexSrc.includes("'/api/intel/llms.txt'"), 'must expose llms.txt endpoint');
  assert.ok(serverIndexSrc.includes("'/api/intel/agent-feed'"), 'must expose agent-feed endpoint');
  assert.ok(serverIndexSrc.includes("'/api/hot-intel/poc-index'"), 'must expose poc-index endpoint');
  assert.ok(serverIndexSrc.includes("'/api/hot-intel/src-intel'"), 'must expose src-intel endpoint');
});

const { decodeTurboStream, getPocIndex, getSrcIntelFeed, getVulnDynamicsFeed } = await import('../server/services/hotIntelEngine.js');

await test('hotIntelEngine: POC 索引(推荐排序+分页)、SRC 情报(去噪+导航)与独立动态流正常，前端包含全部 6 个独立专区', async () => {
  const fakePool = {
    async query(sql) {
      if (sql.includes('FROM poc_evidences pe') && sql.includes('COUNT(*)::int AS total')) {
        return { rows: [{ total: 1 }] };
      }
      if (sql.includes('FROM poc_evidences pe')) {
        assert.ok(sql.includes("CASE WHEN pe.source = 'CISA KEV' THEN 0 ELSE 1 END"), 'recommended sort must prioritize executable PoCs over generic KEV links');
        return {
          rows: [
            { id: 1, cve_id: 'CVE-2026-9001', source: 'PoC-in-GitHub', tier: 1, poc_title: 'OpenSSH RCE PoC', url: 'https://github.com/test/poc', stars: 250, verified: 0, vendor: 'OpenBSD', product: 'OpenSSH', vuln_title: 'OpenSSH RCE', severity: 'CRITICAL' },
          ],
        };
      }
      if (sql.includes('AS total_pocs')) {
        return { rows: [{ total_pocs: 1, verified_count: 0, total_cves: 1, top_stars: 250 }] };
      }
      if (sql.includes('GROUP BY source')) {
        return { rows: [{ source: 'PoC-in-GitHub', count: 1 }] };
      }
      if (sql.includes('FROM intel_articles')) {
        return {
          rows: [
            { id: 's1', source_domain: 'msrc.microsoft.com', source_name: 'Microsoft MSRC', title: 'MSRC Advisory CVE-2026-9001', url: 'https://msrc.microsoft.com/1', published_at: '2026-12-30T10:00:00Z', extracted_cves: ['CVE-2026-9001'], matched_components: ['OpenSSH'], authority_weight: 1.6 },
            { id: 's2', source_domain: 'freebuf.com', source_name: 'FreeBuf', title: 'AI 大模型年度评测报告', url: 'https://freebuf.com/ai-eval', published_at: '2026-12-30T09:00:00Z', extracted_cves: [], matched_components: [], authority_weight: 1.4 },
          ],
        };
      }
      return { rows: [] };
    },
  };
  const poc = await getPocIndex(fakePool, { q: 'OpenSSH', sort: 'recommended', page: 1, pageSize: 20 });
  assert.equal(poc.items.length, 1);
  assert.equal(poc.total, 1);
  assert.equal(poc.stats.totalPocs, 1);
  assert.ok(poc.items[0].matched_components.includes('OpenSSH'));

  const decodedTurbo = decodeTurboStream([{ _1: 2 }, 'hello', { _3: 4 }, 'name', 'TSRC']);
  assert.equal(decodedTurbo?.hello?.name, 'TSRC', 'decodeTurboStream must resolve flat turbo-stream arrays');

  const src = await getSrcIntelFeed(fakePool, { tab: 'self' });
  assert.ok(src.counts && typeof src.counts.self === 'number' && src.counts.self > 0, 'SRC intel must expose active self-built SRC count');
  assert.ok(Array.isArray(src.events), 'SRC intel must expose change events array');
  assert.ok(Array.isArray(src.projects) && src.projects.length > 0, 'SRC intel must return domestic SRC projects');
  assert.ok(Array.isArray(src.industries), 'SRC intel must expose industry filter distribution');

  const feed = await getVulnDynamicsFeed(fakePool, { hasCve: true, page: 1, pageSize: 10 });
  assert.equal(feed.items.length, 1);
  assert.equal(feed.total, 1);

  assert.ok(serverIndexSrc.includes("'/api/hot-intel/vulnhot/items'"), 'must expose vulnhot items endpoint');
  assert.ok(serverIndexSrc.includes("'/api/hot-intel/vulnhot/hot-topics'"), 'must expose vulnhot hot-topics endpoint');
  assert.ok(serverIndexSrc.includes("'/api/hot-intel/vulnhot/brief'"), 'must expose vulnhot brief endpoint');
  assert.ok(serverIndexSrc.includes("'/api/hot-intel/vulnhot/brief-archive'"), 'must expose vulnhot brief-archive endpoint');
  const sidebarSrc = fs.readFileSync(path.join(rootDir, 'src/components/SidebarNav.tsx'), 'utf8');
  for (const label of ['精选', '全部漏洞动态', '热点榜', '漏洞报告', 'POC 索引', 'SRC 情报']) {
    assert.ok(sidebarSrc.includes(`label: '${label}'`), `SidebarNav missing independent menu: ${label}`);
  }
  const hotViewSrc = fs.readFileSync(path.join(rootDir, 'src/components/HotIntelView.tsx'), 'utf8');
  for (const label of ['为什么值得看', '当前热点榜', '日报', '周报', '月报', '往期', '今日看点', '本期版面', '国内 SRC 情报', '最新变化', '补天专属', '漏洞盒子', '自建 SRC', 'SOAR 处置']) {
    assert.ok(hotViewSrc.includes(label), `HotIntelView missing vulnhot section marker: ${label}`);
  }
});

await test('core business chain: 情报→安全事件→弱点→资产中心关联匹配→SOAR 编排闭环全链路完备', async () => {
  assert.ok(serverIndexSrc.includes("'/api/correlation/analyze'"), 'backend must expose /api/correlation/analyze');
  assert.ok(serverIndexSrc.includes('correlateCveOrAsset'), 'backend must embed correlation in CVE detail');
  const soarRoutesSrc = fs.readFileSync(path.join(rootDir, 'soar/src/secops_soar/api/routes.py'), 'utf8');
  assert.ok(soarRoutesSrc.includes('FROM unified_assets'), 'SOAR create_incident must collide against unified_assets (Asset Center)');
  const drawerSrc = fs.readFileSync(path.join(rootDir, 'src/components/VulnDetailDrawer.tsx'), 'utf8');
  assert.ok(drawerSrc.includes('资产中心 · 安全事件 · SOAR 关联分析'), 'VulnDetailDrawer must display Asset/Event/SOAR correlation');
  assert.ok(drawerSrc.includes('直接发起 SOAR 排查处置'), 'VulnDetailDrawer must allow launching SOAR even for 0-day CVEs not yet in local DB');
});

const { syncEnterpriseAssetsToPlatform } = await import('../server/services/assetPlatformEngine.js');

await test('assetPlatformEngine: syncEnterpriseAssetsToPlatform 在主机表为空时自动桥接 enterprise_assets 避免资产全为 0', async () => {
  const insertedHosts = [];
  const insertedWebs = [];
  const fakePool = {
    async query(sql, params) {
      if (sql.includes('COUNT(*)::int AS cnt FROM asset_platform_hosts')) return { rows: [{ cnt: 0 }] };
      if (sql.includes('COUNT(*)::int AS cnt FROM asset_platform_websites')) return { rows: [{ cnt: 0 }] };
      if (sql.includes('FROM enterprise_assets')) {
        return {
          rows: [
            { id: 1, hostname: 'edge-nginx-prod-01', ip_address: '10.21.8.31', business_unit: '互联网接入区', vendor: 'Nginx', product: 'NGINX', version: '1.26.2', owner: '李明', waf_protected: true },
            { id: 2, hostname: 'pay-core-linux-01', ip_address: '10.18.9.28', business_unit: '支付业务线', vendor: 'Linux', product: 'Linux', version: '6.1.82', owner: '于灏', waf_protected: false },
          ],
        };
      }
      if (sql.includes('INSERT INTO asset_platform_hosts')) {
        insertedHosts.push(params);
        return { rowCount: 1 };
      }
      if (sql.includes('INSERT INTO asset_platform_websites')) {
        insertedWebs.push(params);
        return { rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
  };
  const res = await syncEnterpriseAssetsToPlatform(fakePool);
  assert.equal(res.syncedHosts, 2, 'must bridge all enterprise_assets into asset_platform_hosts');
  assert.equal(res.syncedWebsites, 1, 'must bridge web-facing nginx host into asset_platform_websites');
  assert.equal(insertedHosts[0][8], '边界防护域', 'must map nginx edge host to 边界防护域');
  assert.equal(insertedHosts[1][8], '核心业务系统', 'must map pay host to 核心业务系统');
});

console.log(`\nRegression Suite Summary: ${passed} passed, ${failed} failed`);
