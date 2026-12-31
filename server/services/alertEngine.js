import crypto from 'node:crypto';
import { pool } from '../db.js';
import { assertSafeOutboundUrl } from './securityGuard.js';

function buildAlertPayload(channelType, vuln, config = {}) {
  const kevTag = vuln.is_kev ? '【CISA KEV 在野活跃利用】' : '';
  const epssPct = `${((vuln.epss_score || 0) * 100).toFixed(1)}%`;
  const markdownText =
    `### 🚨 高危漏洞预警 ${kevTag}\n` +
    `- **漏洞编号**: ${vuln.cve_id} (${vuln.avd_id || ''})\n` +
    `- **漏洞标题**: ${vuln.title}\n` +
    `- **风险等级**: ${vuln.severity} (CVSS V3: ${vuln.cvss_v3_score ?? 'N/A'} | EPSS: ${epssPct})\n` +
    `- **影响组件**: ${vuln.vendor} / ${vuln.product} (${vuln.ecosystem})\n` +
    `- **披露日期**: ${vuln.published_date}\n` +
    `- **修复建议**: ${vuln.remediation || '请及时关注厂商安全补丁并配置 WAF 防护。'}`;

  switch (channelType) {
    case 'dingtalk':
      return {
        msgtype: 'markdown',
        markdown: {
          title: `[AegisOps预警] ${vuln.cve_id} ${vuln.severity}`,
          text: markdownText,
        },
        at: { isAtAll: Boolean(config.atAll) },
      };
    case 'feishu':
      return {
        msg_type: 'interactive',
        card: {
          header: {
            template: vuln.severity === 'CRITICAL' ? 'red' : 'orange',
            title: { tag: 'plain_text', content: `🚨 高危漏洞预警：${vuln.cve_id} (${vuln.severity})` },
          },
          elements: [
            { tag: 'markdown', content: markdownText },
          ],
        },
      };
    case 'wecom':
      return {
        msgtype: 'markdown',
        markdown: { content: markdownText },
      };
    case 'sms':
      return {
        provider: config.provider || 'AliyunSMS',
        signName: config.signName || 'AegisOps安全中心',
        phones: config.phones || '',
        content: `【AegisOps高危预警】${vuln.cve_id}(${vuln.severity}, CVSS ${vuln.cvss_v3_score ?? '-'}) 影响 ${vuln.vendor} ${vuln.product}，请立即登录平台排查处置。`,
      };
    case 'email':
    default:
      return {
        smtpHost: config.smtpHost || 'smtp.example.com',
        from: config.from || 'soc-alert@company.com',
        to: config.to || 'secops@company.com',
        subject: `[AegisOps 高危预警][${vuln.severity}] ${vuln.cve_id} - ${vuln.title}`,
        body: markdownText,
      };
  }
}

function signDingTalkUrl(webhook, secret) {
  if (!secret) return webhook;
  const timestamp = Date.now();
  const stringToSign = `${timestamp}\n${secret}`;
  const hmac = crypto.createHmac('sha256', secret).update(stringToSign).digest('base64');
  const sign = encodeURIComponent(hmac);
  const sep = webhook.includes('?') ? '&' : '?';
  return `${webhook}${sep}timestamp=${timestamp}&sign=${sign}`;
}

export async function dispatchToChannel(channel, vuln, subscriptionId = null) {
  const config = channel.config_json || {};
  const payload = buildAlertPayload(channel.channel_type, vuln, config);
  const payloadPreview = JSON.stringify(payload, null, 2);

  const isWebhookType = ['dingtalk', 'feishu', 'wecom'].includes(channel.channel_type);
  const webhook = config.webhook || '';
  const isRealWebhook =
    isWebhookType &&
    webhook.startsWith('http') &&
    !webhook.includes('DEMO_TOKEN') &&
    !webhook.includes('DEMO_HOOK') &&
    !webhook.includes('DEMO_KEY');

  let status = 'SIMULATED_OK';
  let responseDetail = '';

  if (isRealWebhook) {
    try {
      await assertSafeOutboundUrl(webhook, { channelType: channel.channel_type });
      const targetUrl =
        channel.channel_type === 'dingtalk' ? signDingTalkUrl(webhook, config.secret) : webhook;
      const res = await fetch(targetUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(8000),
      });
      const text = await res.text();
      status = res.ok ? 'SENT_OK' : 'FAILED';
      responseDetail = `HTTP ${res.status}: ${text.slice(0, 240)}`;
    } catch (err) {
      status = 'FAILED';
      responseDetail = `Network error: ${err.message}`;
    }
  } else {
    status = 'UNCONFIGURED';
    responseDetail =
      channel.channel_type === 'sms'
        ? `未配置真实短信网关凭据（目标号码: ${config.phones || '未填'}），未发送短信`
        : channel.channel_type === 'email'
        ? `未配置真实 SMTP 凭据（收件人: ${config.to || '未填'}），未发送邮件`
        : 'Webhook 地址未配置或为演示占位符，未实际推送至群聊';
  }

  await pool.query(
    `INSERT INTO alert_logs (subscription_id, channel_id, channel_type, cve_id, title, status, response_detail, payload_preview)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [
      subscriptionId,
      channel.id,
      channel.channel_type,
      vuln.cve_id,
      vuln.title,
      status,
      responseDetail,
      payloadPreview,
    ]
  );

  await pool.query(
    `UPDATE alert_channels SET last_test_at = NOW(), last_test_status = $1 WHERE id = $2`,
    [status, channel.id]
  );

  return { channelId: channel.id, channelType: channel.channel_type, status, responseDetail, payload };
}

export async function runSubscriptionDispatch(subscriptionId, options = {}) {
  const { deduplicate = false } = options;
  const { rows: subRows } = await pool.query('SELECT * FROM alert_subscriptions WHERE id = $1', [
    subscriptionId,
  ]);
  if (!subRows.length) throw new Error('Subscription not found');
  const sub = subRows[0];

  const where = [];
  const params = [];
  let idx = 1;

  if (sub.severities && sub.severities.length) {
    where.push(`severity = ANY($${idx++})`);
    params.push(sub.severities);
  }
  if (sub.only_kev) where.push('is_kev = 1');
  if (sub.only_public_poc) where.push('has_public_exploit = 1');
  if (sub.min_cvss > 0) {
    where.push(`cvss_v3_score >= $${idx++}`);
    params.push(sub.min_cvss);
  }
  if (sub.min_epss > 0) {
    where.push(`epss_score >= $${idx++}`);
    params.push(sub.min_epss);
  }
  if (sub.vendor_keywords && sub.vendor_keywords.length) {
    const kwConds = sub.vendor_keywords.map((kw) => {
      params.push(`%${kw}%`);
      const p = `$${idx++}`;
      return `(vendor ILIKE ${p} OR product ILIKE ${p} OR title ILIKE ${p})`;
    });
    where.push(`(${kwConds.join(' OR ')})`);
  }

  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const { rows: matchedVulns } = await pool.query(
    `SELECT * FROM vulnerabilities ${whereSql} ORDER BY published_date DESC, cvss_v3_score DESC LIMIT 3`,
    params
  );

  if (!matchedVulns.length) {
    return { matchedCount: 0, dispatches: [] };
  }

  const channelIds = sub.channel_ids || [];
  if (!channelIds.length) {
    return { matchedCount: matchedVulns.length, dispatches: [], note: 'No channels bound to this subscription' };
  }

  const { rows: channels } = await pool.query(
    'SELECT * FROM alert_channels WHERE id = ANY($1) AND enabled = TRUE',
    [channelIds]
  );

  const dispatches = [];
  const soarIncidents = [];
  const soarBase = (process.env.SOAR_API_URL || 'http://soar-api:8000').replace(/\/+$/, '');

  for (const vuln of matchedVulns) {
    if (deduplicate) {
      const { rows: existing } = await pool.query(
        `SELECT 1 FROM alert_logs WHERE subscription_id = $1 AND cve_id = $2 LIMIT 1`,
        [sub.id, vuln.cve_id]
      );
      if (existing.length > 0) continue;
    }
    for (const ch of channels) {
      const r = await dispatchToChannel(ch, vuln, sub.id);
      dispatches.push({ cveId: vuln.cve_id, ...r });
    }
    // Auto-trigger SOAR emergency incident for CRITICAL / HIGH KEV alerts
    if (vuln.severity === 'CRITICAL' || vuln.is_kev === 1) {
      try {
        const sRes = await fetch(`${soarBase}/api/v1/incidents`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            cve_id: vuln.cve_id,
            commander: 'alert-auto',
            trigger_source: `alert_sub:${sub.name}`,
          }),
          signal: AbortSignal.timeout(5000),
        });
        if (sRes.ok) {
          const sData = await sRes.json();
          soarIncidents.push(sData.incident);
        }
      } catch {
        // SOAR trigger is best-effort so alert dispatch never fails
      }
    }
  }

  return { matchedCount: matchedVulns.length, dispatches, soarIncidents };
}

export async function runAllEnabledSubscriptionsDispatch() {
  const { rows: subs } = await pool.query(
    `SELECT id, name FROM alert_subscriptions WHERE enabled = TRUE ORDER BY created_at ASC`
  );
  let totalDispatched = 0;
  for (const sub of subs) {
    try {
      const r = await runSubscriptionDispatch(sub.id, { deduplicate: true });
      totalDispatched += (r.dispatches || []).length;
    } catch (err) {
      console.error(`[Alert Auto-Dispatch] subscription=${sub.id} failed:`, err?.message || err);
    }
  }
  return { subscriptionsChecked: subs.length, totalDispatched };
}
