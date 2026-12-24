// Local gateway only. Print shape, never payloads. Does not exercise write operations.
let metrics, baselineRate, openEvents;
const routes = [
  '/api/health', '/soar/health/live', '/soar/api/v1/incidents', '/agentic-soc/api/health',
  '/api/dashboard/command-center-v2', '/api/hot-intel/rankings?days=30',
  '/api/unified-assets', '/api/risks', '/api/security-events',
  '/api/defense-rules', '/api/data-security/baselines', '/api/orch/work-items',
  '/api/orch/metrics', '/api/data-security/risk-events',
];
for (const path of routes) {
  const start = performance.now();
  try {
    const res = await fetch((process.argv.includes('--compose') ? 'http://frontend' : 'http://localhost:8080') + path, {
      redirect: 'error', signal: AbortSignal.timeout(15000),
    });
    if (path === '/api/orch/work-items') {
      if (res.status !== 401) throw Error('Expected login requirement, got ' + res.status);
      console.log(path, '401 (requires login)');
      continue;
    }
    if (!res.ok) throw Error("HTTP " + res.status);
    const body = await res.json();
    if (!body || typeof body !== 'object' || body.error || body.ok === false) {
      throw Error('HTTP ' + res.status + ' or application error');
    }
    if (path.includes('command-center-v2')) metrics = body.capabilities.find(c => c.key === 'data').metrics;
    if (path.endsWith('/baselines') && body.items.length) {
      baselineRate = Math.round(100 * body.items.filter(b => ['pass','passed'].includes(b.status)).length / body.items.length);
    }
    if (path.endsWith('/risk-events')) openEvents = body.items.filter(e => !['closed','resolved'].includes(e.status)).length;
    console.log(path, res.status, Math.round(performance.now()-start)+'ms',
      Array.isArray(body.items) ? 'items='+body.items.length : Object.keys(body).slice(0,5).join(','));
  } catch (e) {
    console.error(path, e.message);
    process.exitCode = 1;
  }
}
// Compare the current Chinese dashboard contract with the unfiltered domain lists.
if (metrics && baselineRate != null && openEvents != null) {
  const overviewRate = metrics.find(m=>m.detail?.includes('基线合规率'))?.detail;
  const overviewEvents = metrics.find(m=>m.detail==='待处理数据风险事件')?.value;
  console.log('驾驶舱', overviewRate, '待处理', overviewEvents, '明细', baselineRate+'%', '待处理', openEvents);
  if (overviewRate !== '基线合规率 '+baselineRate+'%' || String(overviewEvents)!==String(openEvents)) process.exitCode=1;
} else console.warn('SKIP 缺少可对账数据');
