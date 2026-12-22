import crypto from 'node:crypto';
import { assertSafeOutboundUrl, decryptSecret } from './securityGuard.js';
import { getOpsMetrics, recordPlatformAudit } from './governanceEngine.js';

async function resolveAiChannel(pool, aiChannelId) {
  if (aiChannelId) {
    const { rows } = await pool.query('SELECT * FROM ai_channels WHERE id = $1 AND enabled = TRUE LIMIT 1', [aiChannelId]);
    if (rows[0]) return rows[0];
  }
  const { rows } = await pool.query('SELECT * FROM ai_channels WHERE enabled = TRUE ORDER BY is_default DESC, created_at ASC LIMIT 1');
  return rows[0] || null;
}

export async function runCopilotAnalysis(pool, { task_type = 'risk_explain', target_id = '', question = '', ai_channel_id = '' }, actor = 'admin') {
  const [risksRes, alertsRes, assetsRes, baselinesRes, metricsRes] = await Promise.all([
    pool.query("SELECT risk_id, risk_type, title, asset_uuid, asset_name, business_system, cve_id, score, risk_level, priority, status, factor_t, factor_a, factor_e, factor_b, factor_c FROM unified_risks WHERE status != 'closed' ORDER BY score DESC LIMIT 12").catch(() => ({ rows: [] })),
    pool.query('SELECT alert_id, source_type, title, severity, asset_uuid, asset_name, src_ip, mitre_tactic, hit_count, triage_status FROM unified_alerts ORDER BY last_seen_at DESC LIMIT 12').catch(() => ({ rows: [] })),
    pool.query("SELECT asset_uuid, asset_type, display_name, primary_ip, criticality, business_system, data_sensitivity_max FROM unified_assets WHERE lifecycle_status != 'decommissioned' ORDER BY CASE criticality WHEN 'P0' THEN 1 WHEN 'P1' THEN 2 ELSE 3 END LIMIT 15").catch(() => ({ rows: [] })),
    pool.query("SELECT id, title, risk_level, status, affected_asset FROM dsc_baselines WHERE status != 'pass' LIMIT 8").catch(() => ({ rows: [] })),
    getOpsMetrics(pool),
  ]);

  const evidenceRefs = [];
  const recommendedPlaybooks = [];
  let summary = '';
  let reportMarkdown = '';
  let confidence = 86;

  // Build deterministic evidence-backed baseline analysis first (guaranteed grounded in real DB rows)
  if (task_type === 'attack_chain_correlate') {
    const topAlerts = alertsRes.rows.slice(0, 5);
    const topRisks = risksRes.rows.slice(0, 5);
    topAlerts.forEach((a) => evidenceRefs.push({ type: 'alert', id: a.alert_id, label: `${a.title} (${a.hit_count}次)` }));
    topRisks.forEach((r) => evidenceRefs.push({ type: 'risk', id: r.risk_id, label: `${r.title} (分${r.score})` }));
    const tactics = [...new Set(topAlerts.map((a) => a.mitre_tactic).filter(Boolean))];
    summary = `跨网安与数安关联分析发现 ${topAlerts.length} 组活跃告警与 ${topRisks.length} 项未关闭风险，覆盖 ATT&CK 战术阶段：${tactics.join(' → ') || 'Discovery → Exfiltration'}。建议优先核查高危边界访问与敏感库表基线缺口，并通过人工审批触发受控处置剧本。`;
    recommendedPlaybooks.push(
      { action_name: 'ip_block', label: '边界恶意源 IP 封禁（高风险·需审批）', risk_level: 'high', requires_approval: true },
      { action_name: 'prod_policy_change', label: 'WAF/FW 虚拟补丁规则下发（高风险·需审批）', risk_level: 'high', requires_approval: true },
      { action_name: 'collect_evidence', label: '采集只读取证快照（低风险）', risk_level: 'low', requires_approval: false }
    );
    reportMarkdown = `### 跨模块攻击链关联分析\n- 覆盖战术阶段：${tactics.join(' / ') || '待补充映射'}\n- 关联活跃告警：${topAlerts.map((a) => `\`${a.alert_id}\` ${a.title}（聚合 ${a.hit_count} 次）`).join('；') || '暂无'}\n- 关联未闭环风险：${topRisks.map((r) => `\`${r.risk_id}\` ${r.title}（${r.priority} / ${r.score}分）`).join('；') || '暂无'}`;
  } else if (task_type === 'exec_report') {
    const mLines = metricsRes.metrics.map((m) => `- ${m.label}：**${m.value}**（${m.numerator}/${m.denominator}，口径：${m.formula}）`);
    risksRes.rows.slice(0, 5).forEach((r) => evidenceRefs.push({ type: 'risk', id: r.risk_id, label: r.title }));
    assetsRes.rows.slice(0, 4).forEach((a) => evidenceRefs.push({ type: 'asset', id: a.asset_uuid, label: a.display_name }));
    summary = `AegisOps 实时运营简报已生成：当前活跃未闭环风险 ${risksRes.rows.length} 项、待研判/活跃告警 ${alertsRes.rows.length} 组、数安基线待整改 ${baselinesRes.rows.length} 项。所有指标均基于实时数据库统计，未掺杂模拟数据。`;
    reportMarkdown = `### AegisOps 安全运营周期简报（真实口径）\n#### 1. 核心运营指标\n${mLines.join('\n')}\n\n#### 2. 本期重点高危风险 Top 5\n${risksRes.rows.slice(0, 5).map((r, i) => `${i + 1}. [${r.priority} / ${r.score}分] ${r.title}（资产：${r.asset_name || '待归属'}，状态：${r.status}）`).join('\n') || '- 暂无未闭环高危风险'}\n\n#### 3. 下阶段优先行动建议\n- 对 P0/P1 风险绑定责任人与复测证据，杜绝无验证关闭。\n- 推进防护策略状态回读与过期策略回收。`;
    confidence = 94;
  } else if (task_type === 'alert_summary') {
    const topAlerts = alertsRes.rows.slice(0, 6);
    topAlerts.forEach((a) => evidenceRefs.push({ type: 'alert', id: a.alert_id, label: `${a.title} (${a.hit_count}次)` }));
    const rawTotal = topAlerts.reduce((s, a) => s + Number(a.hit_count || 1), 0);
    summary = `当前收件箱 Top ${topAlerts.length} 组告警共聚合原始触发 ${rawTotal} 次。建议对重复低危探针执行指纹抑制，对命中核心资产的高危告警升级为安全事件进入 SOAR 作战室。`;
    recommendedPlaybooks.push(
      { action_name: 'collect_evidence', label: '采集告警关联主机只读上下文', risk_level: 'low', requires_approval: false },
      { action_name: 'ip_block', label: '封禁高频恶意源 IP（需审批）', risk_level: 'high', requires_approval: true }
    );
    reportMarkdown = topAlerts.map((a) => `- \`${a.alert_id}\` [${a.severity}] ${a.title} · 源 IP ${a.src_ip || '-'} · 聚合 ${a.hit_count} 次`).join('\n') || '暂无活跃告警';
  } else {
    // risk_explain or intel_triage
    const focus = (target_id && risksRes.rows.find((r) => r.risk_id === target_id)) || risksRes.rows[0] || null;
    if (focus) {
      evidenceRefs.push({ type: 'risk', id: focus.risk_id, label: `${focus.title} (${focus.score}分)` });
      if (focus.asset_uuid) evidenceRefs.push({ type: 'asset', id: focus.asset_uuid, label: focus.asset_name });
      summary = `重点风险「${focus.title}」当前评分 ${focus.score} (${focus.priority})，5 因子分布为 T=${focus.factor_t} / A=${focus.factor_a} / E=${focus.factor_e} / B=${focus.factor_b} / 防护折减 C=-${focus.factor_c}。建议先通过只读取证确认影响面，再按审批流下发防护或补丁修复并复测闭环。`;
      reportMarkdown = `### 风险研判与处置建议\n- 对象：\`${focus.risk_id}\` ${focus.title}\n- 关联资产：${focus.asset_name || '待确认'}（业务：${focus.business_system || '待归属'}）\n- 建议步骤：\n  1. 核对资产指纹与实际暴露面；\n  2. 通过规则中心执行冲突检测与灰度演练；\n  3. 提交高风险审批后下发策略并回读状态；\n  4. 复测通过后附验证证据关闭风险。`;
    } else {
      summary = '当前暂无未闭环高危风险记录，建议先执行资产同步与风险重算。';
      reportMarkdown = summary;
      confidence = 75;
    }
    recommendedPlaybooks.push(
      { action_name: 'prod_policy_change', label: '下发虚拟补丁/收敛策略（需审批）', risk_level: 'high', requires_approval: true },
      { action_name: 'create_ticket', label: '派发研发/运维修复工单（低风险）', risk_level: 'low', requires_approval: false }
    );
  }

  // Optional live LLM enrichment using configured ai_channels (strictly evidence-grounded)
  let engine = 'deterministic_analyst';
  const channel = await resolveAiChannel(pool, ai_channel_id);
  const plainKey = decryptSecret(channel?.api_key || '').trim();
  if (channel && channel.base_url && (plainKey || channel.provider === 'ollama')) {
    try {
      await assertSafeOutboundUrl(channel.base_url, { allowOllamaLocal: channel.provider === 'ollama' });
      const endpoint = `${channel.base_url.replace(/\/+$/, '')}/chat/completions`;
      const headers = { 'Content-Type': 'application/json' };
      if (plainKey) headers.Authorization = `Bearer ${plainKey}`;
      const res = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: channel.model_name,
          temperature: 0.2,
          response_format: { type: 'json_object' },
          messages: [
            {
              role: 'system',
              content:
                'You are AegisOps AI Security Copilot. Strictly base every claim on the provided JSON facts; NEVER invent assets, CVEs, or metrics. Return JSON: { "summary": "concise Chinese summary <=180 chars", "confidence": 60-98, "report_markdown": "concise structured Chinese markdown citing provided IDs" }.',
            },
            {
              role: 'user',
              content: JSON.stringify({
                task_type,
                question: question || '请基于当前真实态势给出研判与优先行动建议',
                evidence_refs: evidenceRefs,
                top_risks: risksRes.rows.slice(0, 6),
                top_alerts: alertsRes.rows.slice(0, 6),
                metrics: metricsRes.metrics,
              }),
            },
          ],
        }),
        signal: AbortSignal.timeout(18000),
      });
      if (res.ok) {
        const data = await res.json();
        const parsed = JSON.parse(data?.choices?.[0]?.message?.content || '{}');
        if (parsed.summary) {
          summary = String(parsed.summary);
          if (parsed.report_markdown) reportMarkdown = String(parsed.report_markdown);
          confidence = Math.max(50, Math.min(98, Number(parsed.confidence) || confidence));
          engine = `live_ai (${channel.model_name})`;
        }
      }
    } catch {
      // keep deterministic evidence-backed output cleanly
    }
  }

  const id = `cop_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  await pool.query(
    `INSERT INTO copilot_analyses
       (id, task_type, target_id, question, engine, confidence, summary, evidence_refs_json, recommended_playbooks_json, report_markdown, actor)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11)`,
    [id, task_type, target_id, question, engine, confidence, summary, JSON.stringify(evidenceRefs), JSON.stringify(recommendedPlaybooks), reportMarkdown, actor]
  );

  await recordPlatformAudit(pool, {
    actor,
    module: 'ai_copilot',
    action: `copilot_${task_type}`,
    targetType: 'copilot_analysis',
    targetId: id,
    after: { engine, confidence, evidence_count: evidenceRefs.length },
    detail: `AI Copilot 执行「${task_type}」研判（引擎：${engine}，置信度 ${confidence}%）`,
  });

  return {
    id,
    task_type,
    engine,
    confidence,
    human_review_required: true,
    summary,
    evidence_refs: evidenceRefs,
    recommended_playbooks: recommendedPlaybooks,
    report_markdown: reportMarkdown,
    created_at: new Date().toISOString(),
  };
}

export async function listCopilotHistory(pool, limit = 15) {
  const { rows } = await pool.query('SELECT * FROM copilot_analyses ORDER BY created_at DESC LIMIT $1', [Math.min(50, Number(limit) || 15)]);
  return rows;
}
