const categories = {
  vuln: '漏洞管理',
  port_acl: '高危端口',
  acl_audit: 'ACL审计',
  config_baseline: '配置基线',
  weak_pass: '弱口令',
};

const percent = (n, total) => total ? 100 * n / total : null;
export const hasEdr = host => ['edr', 'edr_client'].includes(host.source_type);

function summarize(risks, events, hosts) {
  const groups = Object.entries(categories).map(([key, label]) => {
    const rows = risks.filter(r => r.category === key);
    const fixed = rows.filter(r => ['fixed', 'resolved'].includes(r.status)).length;
    const handled = fixed + rows.filter(r => r.status === 'ignored').length;
    return { key, label, total: rows.length, handled, fixed };
  });
  const sum = key => groups.reduce((n, group) => n + group[key], 0);
  const covered = hosts.filter(hasEdr).length;
  return {
    groups, total: sum('total'), handled: sum('handled'), fixed: sum('fixed'),
    rate: percent(sum('fixed'), sum('total')),
    covered, hosts: hosts.length, coverage: percent(covered, hosts.length),
    events: events.length,
    processed: events.filter(e => ['closed', 'resolved'].includes(e.status)).length,
  };
}

export function dashboardMetrics(current, previous) {
  const a = summarize(...current);
  const b = summarize(...previous);
  function card(key, label, subText, formula, drillAction, dataSource) {
    const value = a[key];
    const prior = b[key];
    const rate = key === 'rate' || key === 'coverage';
    const diff = value == null || prior == null ? null : Number((value - prior).toFixed(1));
    const change = rate || !prior || diff == null ? diff : Number((100 * diff / prior).toFixed(1));
    const deltaText = change == null ? '环比暂无数据' : !change ? '环比持平'
      : !rate && !prior ? '环比新增 ' + value
      : '环比 ' + (change > 0 ? '+' : '') + change + (rate ? ' 个百分点' : '%');
    const lowerBetter = key === 'total' || key === 'events';
    return {
      key, label, value, display: value == null ? '—' : rate ? value.toFixed(1) : String(value),
      unit: value == null ? '' : rate ? '%' : '件', subText, deltaText,
      deltaType: !change ? 'flat' : (change < 0) === lowerBetter ? 'down_good' : 'up_bad',
      targetLabel: prior == null ? '上期 —' : '上期 ' + (rate ? prior.toFixed(1) + '%' : prior),
      formula, dataSource, drillAction, severityTone: lowerBetter ? 'neutral' : 'ok',
    };
  }
  const risk = ['nav_edr', 'attack_surface_findings / acl_audit_alerts'];
  const security = ['nav_security_events', 'security_events'];
  return {
    governance: a.groups,
    kpis: [
      card('total', '风险事件数', '待处理 ' + (a.total - a.handled), '按创建时间统计五类治理记录，ACL 使用审计告警。', ...risk),
      card('handled', '风险已处理数', '已修复 ' + a.fixed, '期内新增风险中，目前已修复、已解决或已忽略的数量。', ...risk),
      card('rate', '风险整改 / 修复率', a.fixed + ' / ' + a.total + ' 件已修复', '期内新增风险中已修复或已解决的占比，忽略不计入修复。', ...risk),
      card('coverage', 'EDR 覆盖率', a.covered + ' / ' + a.hosts + ' 台已接入', '截至期末已建档主机中，当前来源为 edr 或 edr_client 的占比。上期按建档时间回溯，非历史快照。', 'nav_assets', 'asset_platform_hosts'),
      card('events', '安全事件数', '待处理 ' + (a.events - a.processed), '按发生时间统计安全事件。', ...security),
      card('processed', '安全事件已处理数', '处理率 ' + (a.events ? percent(a.processed, a.events).toFixed(1) + '%' : '—'), '期内发生且目前已关闭或已解决的安全事件。', ...security),
    ],
  };
}
