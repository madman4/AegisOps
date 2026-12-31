import crypto from 'node:crypto';
import { pool } from '../db.js';
import { assertSafeOutboundUrl, decryptSecret } from './securityGuard.js';

// 1. Official Security Media, Domestic SRC & Vendor Security Blog Feeds (VulnHot-inspired global + domestic coverage)
export const INTEL_MEDIA_FEEDS = [
  { id: 'cisa_advisories', domain: 'cisa.gov', name: 'CISA 官方安全通告', url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml', weight: 1.7 },
  { id: 'msrc_blog', domain: 'msrc.microsoft.com', name: 'Microsoft MSRC 安全响应', url: 'https://msrc.microsoft.com/blog/feed', weight: 1.6 },
  { id: 'wiz_blog', domain: 'www.wiz.io/blog', name: 'Wiz Threat Research', url: 'https://www.wiz.io/feed/rss.xml', weight: 1.6 },
  { id: 'freebuf', domain: 'freebuf.com', name: 'FreeBuf 安全媒体', url: 'https://www.freebuf.com/feed', weight: 1.4 },
  { id: 'xianzhi_aliyun', domain: 'xz.aliyun.com', name: '阿里云先知安全社区', url: 'https://xz.aliyun.com/feed', weight: 1.5 },
  { id: 'seebug_paper', domain: 'paper.seebug.org', name: '知道创宇 Seebug Paper', url: 'https://paper.seebug.org/rss/', weight: 1.4 },
  { id: 'secrss', domain: 'secrss.com', name: '安全内参 SecRSS', url: 'https://www.secrss.com/rss', weight: 1.4 },
  { id: 'bleepingcomputer', domain: 'bleepingcomputer.com', name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/', weight: 1.5 },
  { id: 'arstechnica', domain: 'arstechnica.com', name: 'Ars Technica Security', url: 'https://arstechnica.com/security/feed/', weight: 1.2 },
  { id: 'wired', domain: 'wired.com', name: 'WIRED Security', url: 'https://www.wired.com/feed/category/security/latest/rss', weight: 1.1 },
  { id: 'thehackernews', domain: 'thehackernews.com', name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews', weight: 1.5 },
  { id: 'google_cloud_sec', domain: 'cloud.google.com/blog', name: 'Google Cloud Security', url: 'https://cloudblog.withgoogle.com/products/identity-security/rss/', weight: 1.6 },
  { id: 'reddit_netsec', domain: 'reddit.com/r/netsec', name: 'Reddit r/netsec', url: 'https://www.reddit.com/r/netsec/.rss', weight: 1.3 },
  { id: 'reddit_cyber', domain: 'reddit.com/r/cybersecurity', name: 'Reddit r/cybersecurity', url: 'https://www.reddit.com/r/cybersecurity/.rss', weight: 1.2 },
];

// 2. Curated 90+ Enterprise Common Components (eliminates obscure WordPress/long-tail plugin noise)
export const ENTERPRISE_COMPONENT_GROUPS = [
  {
    category: '操作系统与基础库',
    items: [
      'Linux kernel', 'OpenSSH', 'OpenSSL', 'glibc', 'libcurl', 'zlib', 'libxml2',
      'libssh', 'GnuTLS', 'Mozilla NSS', 'sudo', 'Expat', 'SQLite', 'Keepalived',
      'Net-SNMP', 'dnsmasq', 'BIND', 'Git',
    ],
  },
  {
    category: 'Web与中间件',
    items: [
      'nginx', 'Apache HTTP Server', 'Apache httpd', 'OpenResty', 'IIS',
      'Apache Tomcat', 'TongWeb', 'Oracle WebLogic', 'JBoss', 'Jetty',
      'Spring Boot', 'Spring Framework', 'Kibana', 'Tengine', 'WebSphere', 'fastjson',
    ],
  },
  {
    category: '数据库',
    items: [
      'MySQL', 'MariaDB', 'Microsoft SQL Server', 'PostgreSQL', 'Dameng', 'Kingbase',
      'Oracle Database', 'IBM Db2', 'TDengine', 'ShardingSphere', 'Canal', 'MongoDB',
      'ClickHouse', 'TiDB', 'TiKV', 'OceanBase', 'openGauss', 'Presto',
    ],
  },
  {
    category: '大数据与消息队列',
    items: [
      'Apache Spark', 'Apache Flink', 'Hadoop', 'Hive', 'HBase', 'Apache Doris',
      'StarRocks', 'Redis', 'Memcached', 'Apache Kafka', 'RocketMQ', 'RabbitMQ',
      'ActiveMQ', 'Apache ZooKeeper', 'EMQX',
    ],
  },
  {
    category: '可观测与日志',
    items: [
      'OpenSearch', 'Elasticsearch', 'Logstash', 'Fluentd', 'Prometheus',
      'Grafana', 'Zabbix', 'Jaeger', 'Loki',
    ],
  },
  {
    category: '云原生与DevOps',
    items: [
      'Docker', 'containerd', 'Kubernetes', 'etcd', 'Harbor', 'CoreDNS', 'Istio',
      'GitLab', 'HAProxy', 'Envoy', 'Kong', 'Jenkins', 'Nacos',
    ],
  },
  {
    category: '开发运行时',
    items: [
      'OpenJDK', 'Java', 'Python', 'PHP', 'Node.js', 'Golang', '.NET',
      '.NET Framework', 'Ruby', 'Perl',
    ],
  },
];

const ALL_COMPONENTS = ENTERPRISE_COMPONENT_GROUPS.flatMap((g) =>
  g.items.map((name) => ({
    name,
    category: g.category,
    // Word-boundary matcher to avoid false positives on short terms like Git/IIS/Java/PHP
    re: new RegExp(`(?<![a-zA-Z0-9])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![a-zA-Z0-9])`, 'i'),
  }))
);

const HYPE_KEYWORDS = [
  'zero-day', '0-day', '0day', 'exploited in the wild', 'active exploitation',
  'critical', 'RCE', 'remote code execution', 'PoC', 'unauthenticated',
  'trending', 'ransomware', 'bypass', 'privilege escalation', 'vulnerability',
  'exploit', 'flaw', 'patch', 'advisory', 'backdoor', 'malware', 'breach',
  '漏洞', '高危', '严重', '远程代码执行', '勒索', '攻击', '安全', '越权', '注入', '补丁', '后门', '木马',
];

const CVE_GLOBAL_RE = /CVE-\d{4}-\d{4,7}/gi;

export function matchEnterpriseComponents(text) {
  if (!text) return [];
  const matched = [];
  for (const comp of ALL_COMPONENTS) {
    if (comp.re.test(text)) {
      matched.push(comp.name);
      if (matched.length >= 6) break;
    }
  }
  return matched;
}

export function matchVulnEnterpriseComponents(v) {
  if (!v) return [];
  const textBlob = `${v.vendor || ''} ${v.product || ''} ${v.title || ''}`;
  const matched = matchEnterpriseComponents(textBlob);
  const vendor = String(v.vendor || '').trim().toLowerCase();
  const product = String(v.product || '').trim().toLowerCase();
  if (
    vendor === 'linux' &&
    ['linux', 'linux_kernel', 'linux kernel', 'kernel'].includes(product) &&
    !matched.includes('Linux kernel')
  ) {
    matched.push('Linux kernel');
  }
  if (
    (vendor === 'nodejs' || ['node', 'node.js', 'nodejs'].includes(product)) &&
    !matched.includes('Node.js')
  ) {
    matched.push('Node.js');
  }
  return matched.slice(0, 6);
}

export function matchHypeKeywords(text) {
  if (!text) return [];
  const lower = text.toLowerCase();
  return HYPE_KEYWORDS.filter((kw) => lower.includes(kw.toLowerCase()));
}

function stripXmlTags(str) {
  return String(str || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function parseRssOrAtom(xml, feed) {
  const entries = [];
  const itemBlocks = xml.match(/<item\b[\s\S]*?<\/item>/gi) || [];
  const entryBlocks = xml.match(/<entry\b[\s\S]*?<\/entry>/gi) || [];
  const blocks = itemBlocks.length ? itemBlocks : entryBlocks;

  for (const block of blocks.slice(0, 25)) {
    const titleMatch = block.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    const linkMatch =
      block.match(/<link[^>]+href=["']([^"']+)["']/i) ||
      block.match(/<link[^>]*>([\s\S]*?)<\/link>/i);
    const descMatch =
      block.match(/<description[^>]*>([\s\S]*?)<\/description>/i) ||
      block.match(/<summary[^>]*>([\s\S]*?)<\/summary>/i) ||
      block.match(/<content[^>]*>([\s\S]*?)<\/content>/i);
    const dateMatch =
      block.match(/<pubDate[^>]*>([\s\S]*?)<\/pubDate>/i) ||
      block.match(/<updated[^>]*>([\s\S]*?)<\/updated>/i) ||
      block.match(/<published[^>]*>([\s\S]*?)<\/published>/i);

    const title = stripXmlTags(titleMatch?.[1] || '');
    const url = stripXmlTags(linkMatch?.[1] || '');
    const summary = stripXmlTags(descMatch?.[1] || '').slice(0, 500);
    if (!title || !url || !url.startsWith('http')) continue;

    const fullText = `${title} ${summary}`;
    const cves = [...new Set((fullText.match(CVE_GLOBAL_RE) || []).map((c) => c.toUpperCase()))];
    const components = matchEnterpriseComponents(fullText);
    const keywords = matchHypeKeywords(fullText);

    // Keep security-relevant articles (mentions CVE, enterprise component, or any security keyword)
    if (!cves.length && !components.length && keywords.length < 1) continue;

    let pubDate = new Date();
    if (dateMatch?.[1]) {
      const parsed = new Date(stripXmlTags(dateMatch[1]));
      if (!Number.isNaN(parsed.getTime())) pubDate = parsed;
    }

    entries.push({
      id: `art_${crypto.createHash('sha1').update(url).digest('hex').slice(0, 16)}`,
      source_domain: feed.domain,
      source_name: feed.name,
      title: title.slice(0, 320),
      url,
      summary,
      published_at: pubDate.toISOString(),
      extracted_cves: cves,
      matched_components: components,
      hype_keywords: keywords,
      authority_weight: feed.weight,
    });
  }
  return entries;
}

const DEFAULT_BROADCAST_SETTINGS = {
  enabled: true,
  interval_minutes: Math.max(5, Number(process.env.HOT_INTEL_REFRESH_MINUTES || 60)),
  include_media_in_marquee: true,
};

let lastHotIntelRefreshAt = null;
let refreshInFlight = false;
let autoRefreshTimer = null;
const sseClients = new Set();
const feedHttpValidators = new Map(); // url -> { etag, lastModified } for 304 Not Modified conditional fetches

export function getLastHotIntelRefreshAt() {
  return lastHotIntelRefreshAt;
}

export function subscribeHotIntelStream(res) {
  sseClients.add(res);
  return () => sseClients.delete(res);
}

export function broadcastHotIntelEvent(eventName, payload) {
  const frame = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(frame);
    } catch {
      sseClients.delete(client);
    }
  }
}

export async function ensureDefaultMediaFeedsAndSettings() {
  for (const feed of INTEL_MEDIA_FEEDS) {
    await pool.query(
      `INSERT INTO intel_media_feeds (id, name, domain, url, weight, enabled)
       VALUES ($1, $2, $3, $4, $5, TRUE)
       ON CONFLICT (id) DO NOTHING`,
      [feed.id, feed.name, feed.domain, feed.url, feed.weight]
    );
  }
  // Auto-heal known broken legacy Ars Technica 404 RSS URL
  await pool.query(
    `UPDATE intel_media_feeds SET url = 'https://arstechnica.com/security/feed/'
     WHERE id = 'arstechnica' AND url = 'https://feeds.arstechnica.com/arstechnica/security'`
  );
  await pool.query(
    `INSERT INTO platform_settings (key, value_json)
     VALUES ('hot_intel_broadcast', $1::jsonb)
     ON CONFLICT (key) DO NOTHING`,
    [JSON.stringify(DEFAULT_BROADCAST_SETTINGS)]
  );
}

export async function getMediaFeeds() {
  const { rows } = await pool.query(
    `SELECT id, name, domain, url, weight, enabled, last_synced_at, last_status, last_count, last_error, created_at
     FROM intel_media_feeds
     ORDER BY weight DESC, created_at ASC`
  );
  return rows;
}

export async function getHotIntelSettings() {
  const { rows } = await pool.query(
    `SELECT value_json FROM platform_settings WHERE key = 'hot_intel_broadcast'`
  );
  const stored = rows[0]?.value_json || {};
  return {
    enabled: stored.enabled !== false,
    interval_minutes: Math.max(5, Math.min(1440, Number(stored.interval_minutes) || DEFAULT_BROADCAST_SETTINGS.interval_minutes)),
    include_media_in_marquee: stored.include_media_in_marquee !== false,
  };
}

export async function saveHotIntelSettings(patch = {}) {
  const current = await getHotIntelSettings();
  const next = {
    enabled: patch.enabled !== undefined ? Boolean(patch.enabled) : current.enabled,
    interval_minutes:
      patch.interval_minutes !== undefined
        ? Math.max(5, Math.min(1440, Number(patch.interval_minutes) || 60))
        : current.interval_minutes,
    include_media_in_marquee:
      patch.include_media_in_marquee !== undefined
        ? Boolean(patch.include_media_in_marquee)
        : current.include_media_in_marquee,
  };
  await pool.query(
    `INSERT INTO platform_settings (key, value_json, updated_at)
     VALUES ('hot_intel_broadcast', $1::jsonb, NOW())
     ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = NOW()`,
    [JSON.stringify(next)]
  );
  await rescheduleHotIntelAutoRefresh();
  broadcastHotIntelEvent('hot_intel_updated', {
    reason: 'settings_updated',
    settings: next,
    lastRefreshedAt: lastHotIntelRefreshAt,
  });
  return next;
}

export async function createMediaFeed({ name, domain, url, weight = 1.2, enabled = true }) {
  let cleanDomain = String(domain || '').trim();
  if (!cleanDomain) {
    try {
      cleanDomain = new URL(url).hostname;
    } catch {
      cleanDomain = 'custom';
    }
  }
  const id = `media_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const { rows } = await pool.query(
    `INSERT INTO intel_media_feeds (id, name, domain, url, weight, enabled)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING *`,
    [id, String(name).trim(), cleanDomain, String(url).trim(), Number(weight) || 1.2, Boolean(enabled)]
  );
  broadcastHotIntelEvent('hot_intel_updated', { reason: 'feed_created', lastRefreshedAt: lastHotIntelRefreshAt });
  return rows[0];
}

export async function updateMediaFeed(id, patch = {}) {
  const { rows } = await pool.query(
    `UPDATE intel_media_feeds SET
       name = COALESCE($1, name),
       domain = COALESCE($2, domain),
       url = COALESCE($3, url),
       weight = COALESCE($4, weight),
       enabled = COALESCE($5, enabled)
     WHERE id = $6
     RETURNING *`,
    [
      patch.name !== undefined ? String(patch.name).trim() : null,
      patch.domain !== undefined ? String(patch.domain).trim() : null,
      patch.url !== undefined ? String(patch.url).trim() : null,
      patch.weight !== undefined ? Number(patch.weight) : null,
      patch.enabled !== undefined ? Boolean(patch.enabled) : null,
      id,
    ]
  );
  broadcastHotIntelEvent('hot_intel_updated', { reason: 'feed_updated', lastRefreshedAt: lastHotIntelRefreshAt });
  return rows[0] || null;
}

export async function deleteMediaFeed(id) {
  await pool.query(`DELETE FROM intel_media_feeds WHERE id = $1`, [id]);
  broadcastHotIntelEvent('hot_intel_updated', { reason: 'feed_deleted', lastRefreshedAt: lastHotIntelRefreshAt });
  return { ok: true };
}

let scheduledCycleRunner = null;

export function registerUnifiedIntelCycleRunner(fn) {
  scheduledCycleRunner = fn;
}

export async function rescheduleHotIntelAutoRefresh() {
  if (autoRefreshTimer) {
    clearInterval(autoRefreshTimer);
    autoRefreshTimer = null;
  }
  const settings = await getHotIntelSettings();
  if (!settings.enabled) {
    console.log('[Unified Intel Scheduler] Disabled by platform settings.');
    return settings;
  }
  const ms = settings.interval_minutes * 60 * 1000;
  autoRefreshTimer = setInterval(async () => {
    try {
      if (scheduledCycleRunner) {
        await scheduledCycleRunner('scheduled');
      } else {
        await refreshHotIntelFeeds('scheduled');
      }
    } catch (err) {
      console.error('[Unified Intel Scheduler:scheduled] failed:', err?.message || err);
    }
  }, ms);
  console.log(`[Unified Intel Scheduler] Aligned all intel modules every ${settings.interval_minutes} minutes.`);
  return settings;
}

// 3. Live RSS/Atom Refresh Across All Enabled Security Media Sources (from PostgreSQL)
export async function refreshHotIntelFeeds(reason = 'manual') {
  if (refreshInFlight) {
    return { ok: true, skipped: true, reason: 'refresh already in progress', lastRefreshedAt: lastHotIntelRefreshAt };
  }
  refreshInFlight = true;
  const results = [];
  let totalInserted = 0;

  try {
    const dbFeeds = await getMediaFeeds();
    const activeFeeds = dbFeeds.filter((f) => f.enabled);

    await Promise.all(
      activeFeeds.map(async (feed) => {
        const start = Date.now();
        try {
          await assertSafeOutboundUrl(feed.url, { label: '媒体源 URL' });
          const reqHeaders = {
            'User-Agent':
              'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
            Accept: 'application/rss+xml, application/atom+xml, application/xml, text/xml, */*;q=0.8',
            'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
          };
          const cachedVal = feedHttpValidators.get(feed.url);
          if (cachedVal?.etag) reqHeaders['If-None-Match'] = cachedVal.etag;
          if (cachedVal?.lastModified) reqHeaders['If-Modified-Since'] = cachedVal.lastModified;

          const res = await fetch(feed.url, {
            headers: reqHeaders,
            redirect: 'follow',
            signal: AbortSignal.timeout(15000),
          });
          if (res.status === 304) {
            await pool.query(
              `UPDATE intel_media_feeds SET last_synced_at = NOW(), last_status = 'ok', last_error = '' WHERE id = $1`,
              [feed.id]
            );
            results.push({ id: feed.id, name: feed.name, ok: true, count: 0, notModified: true, ms: Date.now() - start });
            return;
          }
          if (!res.ok) {
            const errMsg = `HTTP ${res.status}`;
            await pool.query(
              `UPDATE intel_media_feeds SET last_synced_at = NOW(), last_status = 'failed', last_count = 0, last_error = $1 WHERE id = $2`,
              [errMsg, feed.id]
            );
            results.push({ id: feed.id, name: feed.name, ok: false, count: 0, error: errMsg, ms: Date.now() - start });
            return;
          }
          const nextEtag = res.headers.get('etag');
          const nextLastMod = res.headers.get('last-modified');
          if (nextEtag || nextLastMod) {
            feedHttpValidators.set(feed.url, { etag: nextEtag || '', lastModified: nextLastMod || '' });
          }
          const xml = await res.text();
          const items = parseRssOrAtom(xml, feed);
          for (const art of items) {
            await pool.query(
              `INSERT INTO intel_articles
                 (id, source_domain, source_name, title, url, summary, published_at, extracted_cves, matched_components, hype_keywords, authority_weight)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
               ON CONFLICT (url) DO UPDATE SET
                 extracted_cves = EXCLUDED.extracted_cves,
                 matched_components = EXCLUDED.matched_components,
                 hype_keywords = EXCLUDED.hype_keywords`,
              [
                art.id,
                art.source_domain,
                art.source_name,
                art.title,
                art.url,
                art.summary,
                art.published_at,
                art.extracted_cves,
                art.matched_components,
                art.hype_keywords,
                art.authority_weight,
              ]
            );
            totalInserted += 1;
          }
          await pool.query(
            `UPDATE intel_media_feeds SET last_synced_at = NOW(), last_status = 'ok', last_count = $1, last_error = '' WHERE id = $2`,
            [items.length, feed.id]
          );
          results.push({ id: feed.id, name: feed.name, ok: true, count: items.length, ms: Date.now() - start });
        } catch (err) {
          const code = err?.cause?.code || err?.name || '';
          const rawMsg = err?.message || 'fetch error';
          const errMsg = (
            code === 'TimeoutError' || code === 'UND_ERR_CONNECT_TIMEOUT' || code === 'ETIMEDOUT'
              ? '连接超时（境外源可能需配置代理）'
              : code === 'ECONNRESET' || code === 'ENOTFOUND' || rawMsg === 'fetch failed'
              ? `网络不可达/${code || '需检查外网或代理'}`
              : rawMsg
          ).slice(0, 120);
          await pool.query(
            `UPDATE intel_media_feeds SET last_synced_at = NOW(), last_status = 'failed', last_count = 0, last_error = $1 WHERE id = $2`,
            [errMsg, feed.id]
          );
          results.push({ id: feed.id, name: feed.name, ok: false, count: 0, error: errMsg, ms: Date.now() - start });
        }
      })
    );
    lastHotIntelRefreshAt = new Date().toISOString();
    clearHotRankCache();
    const settings = await getHotIntelSettings();
    broadcastHotIntelEvent('hot_intel_updated', {
      reason,
      totalInserted,
      lastRefreshedAt: lastHotIntelRefreshAt,
      settings,
    });
    return { ok: true, totalInserted, lastRefreshedAt: lastHotIntelRefreshAt, sources: results };
  } finally {
    refreshInFlight = false;
  }
}

// 4. Compute Exploit Ease (0~100, higher = easier to exploit) & Hype Score (0~100)
function computeExploitEase(vuln, { hasExploitMedia = false, hasDirectExploitMedia = false, hasAnyMedia = false } = {}) {
  let score = 0;
  if (vuln.is_kev === 1) score += 35;
  score += Math.min(25, Math.round((Number(vuln.epss_score) || 0) * 25));

  const vec = String(vuln.cvss_v3_vector || '');
  if (vec.includes('AV:N')) score += 10;
  if (vec.includes('AC:L')) score += 8;
  if (vec.includes('PR:N')) score += 7;
  if (!vec && vuln.is_remotely_exploitable === 1) score += 12;

  // Unauthenticated remote full-compromise / RCE inherent risk even prior to KEV listing
  if (
    vec.includes('AV:N') &&
    vec.includes('PR:N') &&
    (vec.includes('C:H/I:H/A:H') || /remote code execution|\brce\b/i.test(vuln.title || ''))
  ) {
    score += hasAnyMedia ? 17 : 12;
  }

  if (vuln.exploit_maturity === 'Weaponized / Nuclei' || vuln.exploit_maturity === 'Exploited in the Wild') {
    score += 15;
  } else if (vuln.has_public_exploit === 1) {
    score += 10;
  } else if (hasDirectExploitMedia) {
    score += 24;
  } else if (hasExploitMedia) {
    score += 12;
  }
  return Math.min(100, Math.round(score));
}

function getExploitDifficultyLabel(easeScore) {
  if (easeScore >= 75) return { label: '极易利用 (一键武器化)', color: 'rose' };
  if (easeScore >= 55) return { label: '低难度 (公开PoC/远程)', color: 'orange' };
  if (easeScore >= 35) return { label: '中等难度', color: 'amber' };
  return { label: '利用门槛较高', color: 'slate' };
}

// SQL regex for our 90+ Enterprise Common Components (fast filter in PG)
const ENTERPRISE_SQL_REGEX =
  '(linux kernel|openssh|openssl|glibc|libcurl|zlib|libxml2|libssh|gnutls|mozilla nss|\\bsudo\\b|expat|sqlite|keepalived|net-snmp|dnsmasq|\\bbind\\b|\\bnginx\\b|apache http|apache httpd|openresty|tomcat|tongweb|weblogic|jboss|jetty|spring boot|spring framework|kibana|tengine|websphere|fastjson|mysql|mariadb|sql server|postgresql|dameng|kingbase|oracle database|db2|tdengine|shardingsphere|mongodb|clickhouse|tidb|tikv|oceanbase|opengauss|presto|apache spark|apache flink|hadoop|\\bhive\\b|hbase|doris|starrocks|redis|memcached|kafka|rocketmq|rabbitmq|activemq|zookeeper|emqx|opensearch|elasticsearch|logstash|fluentd|prometheus|grafana|zabbix|jaeger|\\bloki\\b|docker|containerd|kubernetes|\\betcd\\b|harbor|coredns|istio|gitlab|haproxy|envoy|\\bkong\\b|jenkins|nacos|openjdk|node\\.js|golang|\\.net framework)';

const ENTERPRISE_MATCH_SQL = `(
  v.title ~* $3
  OR v.product ~* $3
  OR v.vendor ~* $3
  OR (LOWER(COALESCE(v.vendor, '')) = 'linux' AND LOWER(COALESCE(v.product, '')) IN ('linux', 'linux_kernel', 'linux kernel', 'kernel'))
  OR LOWER(COALESCE(v.vendor, '')) = 'nodejs'
  OR LOWER(COALESCE(v.product, '')) IN ('node', 'node.js', 'nodejs')
)`;

const CORRELATION_KEYWORDS = [
  'json.parse',
  'rce',
  'remote code',
  'tls',
  'tcp',
  'nvmet',
  'http/2',
  'privilege',
  'root',
  'use-after-free',
  'overflow',
  'memory corruption',
  'bypass',
  'dos',
];

const EXPLOIT_MEDIA_RE = /\b(exploit|0-day|zero-day|in the wild|dirty\b|actively exploited|poc)\b/i;

const hotRankCache = new Map();
const HOT_RANK_CACHE_TTL_MS = 30 * 60 * 1000; // 30m (explicitly invalidated on sync/click)

export function clearHotRankCache() {
  hotRankCache.clear();
}

export async function getHotEnterpriseRankings({ category = '', component = '', days = 365, limit = 40 } = {}) {
  const cacheKey = `${category}|${component}|${days}|${limit}`;
  const cached = hotRankCache.get(cacheKey);
  if (cached && Date.now() - cached.ts < HOT_RANK_CACHE_TTL_MS) {
    return cached.data;
  }

  // 1. Aggregate direct media mentions per CVE + load recent 45d articles for component-time correlation
  const [{ rows: artRows }, { rows: recentArticles }, { rows: hsRows }] = await Promise.all([
    pool.query(`
      SELECT cve, COUNT(*)::int AS mentions,
             SUM(authority_weight)::float AS weight_sum,
             ARRAY_AGG(DISTINCT source_name) AS media_sources,
             ARRAY_AGG(title) AS media_titles,
             MAX(published_at) AS latest_media_at
      FROM intel_articles, UNNEST(extracted_cves) AS cve
      GROUP BY cve
    `),
    pool.query(`
      SELECT source_name, title, published_at, extracted_cves, matched_components, hype_keywords, authority_weight
      FROM intel_articles
      WHERE published_at >= NOW() - INTERVAL '45 days'
    `),
    pool.query('SELECT * FROM intel_hotspots'),
  ]);

  const mediaByCve = new Map();
  for (const r of artRows) {
    mediaByCve.set(r.cve, r);
  }
  const hsByCve = new Map(hsRows.map((r) => [r.cve_id, r]));

  // Pre-filter articles without extracted CVE IDs for temporal component correlation
  const unlinkedMedia = recentArticles
    .filter((a) => (!a.extracted_cves || a.extracted_cves.length === 0) && Array.isArray(a.matched_components) && a.matched_components.length > 0)
    .map((a) => ({
      source_name: a.source_name,
      title: String(a.title || ''),
      titleLower: String(a.title || '').toLowerCase(),
      ts: new Date(a.published_at).getTime(),
      comps: new Set(a.matched_components.map((c) => String(c).toLowerCase())),
      weight: Number(a.authority_weight) || 1.0,
      hasExploitKw: EXPLOIT_MEDIA_RE.test(`${a.title || ''} ${(a.hype_keywords || []).join(' ')}`),
    }));

  // 2. 3-way UNION candidate pool so newly disclosed CRITICAL/HIGH enterprise CVEs are never crowded out
  const mediaCves = [...mediaByCve.keys()];
  const { rows: vulnRows } = await pool.query(
    `WITH candidates AS (
       (
         SELECT v.cve_id, v.avd_id, v.title, v.description, v.severity, v.cvss_v3_score, v.cvss_v3_vector,
                v.epss_score, v.is_kev, v.has_public_exploit, v.is_remotely_exploitable, v.exploit_maturity,
                v.poc_count, v.vendor, v.product, v.ecosystem, v.published_date
         FROM vulnerabilities v
         WHERE v.cve_id = ANY($1::text[])
       )
       UNION
       (
         SELECT v.cve_id, v.avd_id, v.title, v.description, v.severity, v.cvss_v3_score, v.cvss_v3_vector,
                v.epss_score, v.is_kev, v.has_public_exploit, v.is_remotely_exploitable, v.exploit_maturity,
                v.poc_count, v.vendor, v.product, v.ecosystem, v.published_date
         FROM vulnerabilities v
         WHERE v.severity IN ('CRITICAL', 'HIGH')
           AND v.published_date >= (CURRENT_DATE - ($2::int || ' days')::interval)::date::text
           AND ${ENTERPRISE_MATCH_SQL}
         ORDER BY v.is_kev DESC, v.has_public_exploit DESC, v.epss_score DESC, v.cvss_v3_score DESC NULLS LAST
         LIMIT 180
       )
       UNION
       (
         SELECT v.cve_id, v.avd_id, v.title, v.description, v.severity, v.cvss_v3_score, v.cvss_v3_vector,
                v.epss_score, v.is_kev, v.has_public_exploit, v.is_remotely_exploitable, v.exploit_maturity,
                v.poc_count, v.vendor, v.product, v.ecosystem, v.published_date
         FROM vulnerabilities v
         WHERE v.severity IN ('CRITICAL', 'HIGH')
           AND v.published_date >= (CURRENT_DATE - INTERVAL '30 days')::date::text
           AND ${ENTERPRISE_MATCH_SQL}
         ORDER BY CASE WHEN v.severity = 'CRITICAL' THEN 2 ELSE 1 END DESC,
                  v.cvss_v3_score DESC NULLS LAST,
                  v.published_date DESC
         LIMIT 120
       )
     )
     SELECT c.*, COALESCE(p.max_stars, 0)::int AS github_stars
     FROM candidates c
     LEFT JOIN LATERAL (
       SELECT MAX(stars) AS max_stars FROM poc_evidences pe WHERE pe.cve_id = c.cve_id
     ) p ON true`,
    [mediaCves, Math.max(30, Number(days) || 365), ENTERPRISE_SQL_REGEX]
  );

  // Build category map for filtering
  const compToCat = new Map();
  for (const g of ENTERPRISE_COMPONENT_GROUPS) {
    for (const item of g.items) compToCat.set(item.toLowerCase(), g.category);
  }

  const nowMs = Date.now();
  const DAY_MS = 24 * 3600 * 1000;
  const ranked = [];
  for (const v of vulnRows) {
    const matchedComps = matchVulnEnterpriseComponents(v);
    const media = mediaByCve.get(v.cve_id);
    const hs = hsByCve.get(v.cve_id);

    // Filter out non-enterprise noise unless explicitly trending in security media
    if (!matchedComps.length && !media) continue;

    if (component && !matchedComps.some((c) => c.toLowerCase() === component.toLowerCase())) continue;
    if (category && !matchedComps.some((c) => compToCat.get(c.toLowerCase()) === category)) continue;

    const pubMs = v.published_date ? new Date(v.published_date).getTime() : NaN;
    const ageDays = Number.isNaN(pubMs) ? 365 : Math.max(0, (nowMs - pubMs) / DAY_MS);
    const cvssVal = Number(v.cvss_v3_score) || 0;
    const titleLower = `${v.title || ''} ${v.description || ''}`.toLowerCase();

    // Direct + Temporal Component-Correlated Media Signals
    const mediaSourcesSet = new Set(media?.media_sources || []);
    let mediaMentions = media?.mentions || 0;
    let directMediaWeight = media?.weight_sum || 0;
    let indirectWeight = 0;
    let indirectMentions = 0;
    let hasDirectExploitMedia = Boolean(
      media && Array.isArray(media.media_titles) && media.media_titles.some((t) => EXPLOIT_MEDIA_RE.test(String(t || '')))
    );
    let hasExploitMedia = hasDirectExploitMedia;

    if (!media && matchedComps.length > 0 && !Number.isNaN(pubMs)) {
      const compSetLower = new Set(matchedComps.map((c) => c.toLowerCase()));
      for (const art of unlinkedMedia) {
        if (Math.abs(art.ts - pubMs) > 4 * DAY_MS) continue;
        let sharesComp = false;
        for (const c of compSetLower) {
          if (art.comps.has(c)) {
            sharesComp = true;
            break;
          }
        }
        if (!sharesComp) continue;
        const sharesKw = CORRELATION_KEYWORDS.some((kw) => art.titleLower.includes(kw) && titleLower.includes(kw));
        if (v.severity === 'CRITICAL' || cvssVal >= 7.8 || sharesKw) {
          indirectMentions += 1;
          indirectWeight += art.weight;
          mediaSourcesSet.add(art.source_name);
          if (art.hasExploitKw) hasExploitMedia = true;
        }
      }
    }

    const hasAnyMedia = mediaMentions > 0 || indirectMentions > 0;
    const exploitEase = computeExploitEase(v, { hasExploitMedia, hasDirectExploitMedia, hasAnyMedia });
    const clicks = hs?.click_count || 0;
    const stars = v.github_stars || 0;

    // Hype Score (0~100): Direct & correlated media coverage + GitHub PoC stars + clicks + KEV
    const mediaContribution = media
      ? Math.min(45, directMediaWeight * 16)
      : Math.min(28, indirectWeight * 15);
    const hypeRaw =
      mediaContribution +
      (hasDirectExploitMedia ? 10 : 0) +
      Math.min(25, stars > 0 ? Math.round(Math.log10(stars + 1) * 10) : v.poc_count > 0 ? 8 : 0) +
      Math.min(15, clicks * 3) +
      (v.is_kev === 1 ? 15 : 0);
    const hypeScore = Math.min(100, Math.round(hypeRaw));

    const staticRisk = Math.min(
      100,
      Math.round((cvssVal || (v.severity === 'CRITICAL' ? 9.2 : 7.8)) * 10)
    );
    const enterpriseBonus = matchedComps.length > 0 ? 100 : 35;

    // Recency surge for newly disclosed enterprise CVEs + aging decay for stale non-trending CVEs
    let recencyDelta = 0;
    if (matchedComps.length > 0) {
      if (ageDays <= 14 && (v.severity === 'CRITICAL' || cvssVal >= 9.0)) recencyDelta = 24;
      else if (ageDays <= 14 && v.severity === 'HIGH' && (mediaMentions > 0 || indirectMentions > 0)) recencyDelta = 18;
      else if (ageDays <= 14 && v.severity === 'HIGH') recencyDelta = 12;
      else if (ageDays <= 30 && (v.severity === 'CRITICAL' || cvssVal >= 9.0)) recencyDelta = 14;
      else if (ageDays <= 30 && v.severity === 'HIGH') recencyDelta = 6;
    }
    if (mediaMentions === 0 && indirectMentions === 0) {
      if (ageDays > 180) recencyDelta -= 14;
      else if (ageDays > 90) recencyDelta -= 8;
    }

    // Composite Emergency Score: Exploit Ease (40%) + Hype (30%) + Static Severity (15%) + Enterprise Core (15%) + Recency
    const emergencyScore = Math.max(
      0,
      Math.min(
        100,
        Math.round(exploitEase * 0.4 + hypeScore * 0.3 + staticRisk * 0.15 + enterpriseBonus * 0.15 + recencyDelta)
      )
    );

    // Dual Independent Scoring Gate (VulnHot-inspired: exploitability + intel momentum must both confirm P0 unless KEV)
    const hasWorkingPoc =
      v.has_public_exploit === 1 ||
      (v.poc_count || 0) > 0 ||
      stars > 0 ||
      hasDirectExploitMedia ||
      v.exploit_maturity === 'Weaponized / Nuclei' ||
      v.exploit_maturity === 'Exploited in the Wild';

    const passedDualGate =
      (exploitEase >= 62 && hypeScore >= 38) ||
      (v.is_kev === 1 && matchedComps.length > 0) ||
      (emergencyScore >= 78 && (hasWorkingPoc || v.is_kev === 1));

    const priorityTier = passedDualGate
      ? 'P0_IMMEDIATE'
      : emergencyScore >= 58 || (hasWorkingPoc && matchedComps.length > 0 && (v.severity === 'CRITICAL' || cvssVal >= 8.5))
      ? 'P1_WATCH'
      : 'P2_BASELINE';

    const actToday = priorityTier === 'P0_IMMEDIATE';
    const actionReason =
      v.is_kev === 1
        ? 'CISA KEV 确认在野利用，今日必须排查修复'
        : hasWorkingPoc && matchedComps.length > 0
        ? `已有公开 PoC 且命中企业组件 (${matchedComps[0]})，建议立即核查`
        : mediaMentions + indirectMentions >= 2
        ? `全网 ${mediaSourcesSet.size || 1} 个权威源密集报道，建议重点跟踪`
        : cvssVal >= 9.0
        ? '超危评分漏洞，纳入优先排查基线'
        : '常规安全关注与版本基线核查';

    const actionVerdict = actToday
      ? '今日必处置'
      : hasWorkingPoc
      ? '已有PoC·优先排查'
      : priorityTier === 'P1_WATCH'
      ? '重点跟踪'
      : '常规基线';

    const relatedArticles = recentArticles
      .filter((a) => Array.isArray(a.extracted_cves) && a.extracted_cves.includes(v.cve_id))
      .slice(0, 3)
      .map((a) => ({
        title: a.title,
        url: a.url,
        source_name: a.source_name,
        published_at: a.published_at,
      }));

    ranked.push({
      cve_id: v.cve_id,
      avd_id: v.avd_id,
      title: v.title,
      severity: v.severity,
      cvss_v3_score: v.cvss_v3_score,
      epss_score: v.epss_score,
      is_kev: v.is_kev,
      has_public_exploit: v.has_public_exploit,
      exploit_maturity: v.exploit_maturity,
      poc_count: v.poc_count,
      github_stars: stars,
      vendor: v.vendor,
      product: v.product,
      published_date: v.published_date,
      matched_components: matchedComps,
      media_mentions: mediaMentions + indirectMentions,
      media_sources: [...mediaSourcesSet],
      click_count: clicks,
      hype_score: hypeScore,
      exploit_ease_score: exploitEase,
      exploit_difficulty: getExploitDifficultyLabel(exploitEase),
      emergency_score: emergencyScore,
      priority_tier: priorityTier,
      act_today: actToday,
      has_working_poc: hasWorkingPoc,
      action_verdict: actionVerdict,
      action_reason: actionReason,
      dual_score: {
        exploitability: exploitEase,
        momentum: hypeScore,
        passed_dual_gate: passedDualGate,
      },
      related_articles: relatedArticles,
      ai_verdict: hs?.ai_verdict || null,
      ai_exploit_difficulty: hs?.ai_exploit_difficulty || null,
      ai_summary: hs?.ai_summary || null,
      ai_analyzed_at: hs?.ai_analyzed_at || null,
    });
  }

  ranked.sort(
    (a, b) =>
      b.emergency_score - a.emergency_score ||
      (b.matched_components.length > 0 ? 1 : 0) - (a.matched_components.length > 0 ? 1 : 0) ||
      b.hype_score - a.hype_score ||
      String(b.published_date || '').localeCompare(String(a.published_date || ''))
  );
  const sliced = ranked.slice(0, limit);
  hotRankCache.set(cacheKey, { ts: Date.now(), data: sliced });
  return sliced;
}

export async function recordHotspotClick(cveId) {
  const clean = String(cveId || '').trim().toUpperCase();
  if (!clean) return { ok: false };
  const { rows } = await pool.query(
    `INSERT INTO intel_hotspots (cve_id, click_count, updated_at)
     VALUES ($1, 1, NOW())
     ON CONFLICT (cve_id) DO UPDATE SET click_count = intel_hotspots.click_count + 1, updated_at = NOW()
     RETURNING click_count`,
    [clean]
  );
  const nextCount = rows[0]?.click_count || 1;
  // Update click_count in-place inside cached rankings instead of evicting the entire 30m cache
  for (const entry of hotRankCache.values()) {
    if (Array.isArray(entry?.data)) {
      for (const item of entry.data) {
        if (item.cve_id === clean) item.click_count = nextCount;
      }
    }
  }
  return { ok: true, cve_id: clean, click_count: nextCount };
}

// 5. AI-Powered Hype, Exploit Difficulty & Emergency Triage Analysis
export async function analyzeHotspotWithAi(cveId) {
  const clean = String(cveId || '').trim().toUpperCase();
  const { rows: vRows } = await pool.query('SELECT * FROM vulnerabilities WHERE cve_id = $1 LIMIT 1', [clean]);
  if (!vRows.length) throw new Error(`未找到漏洞 ${clean}`);
  const v = vRows[0];

  const { rows: artRows } = await pool.query(
    `SELECT source_name, title FROM intel_articles WHERE $1 = ANY(extracted_cves) ORDER BY published_at DESC LIMIT 5`,
    [clean]
  );
  const matchedComps = matchEnterpriseComponents(`${v.vendor || ''} ${v.product || ''} ${v.title || ''}`);
  const ease = computeExploitEase(v);

  // Pick enabled AI channel with API key (or Ollama)
  const { rows: chRows } = await pool.query(
    `SELECT * FROM ai_channels WHERE enabled = TRUE AND (NULLIF(api_key, '') IS NOT NULL OR provider = 'ollama')
     ORDER BY is_default DESC, created_at ASC LIMIT 1`
  );
  const channel = chRows[0];

  let aiVerdict = ease >= 70 || v.is_kev === 1 ? '建议立即启动SOAR应急' : '建议优先排查影响面';
  let aiDifficulty = getExploitDifficultyLabel(ease).label;
  let aiSummary = '';
  let mode = 'heuristic_engine';

  if (channel) {
    try {
      await assertSafeOutboundUrl(channel.base_url, { allowOllamaLocal: channel.provider === 'ollama' });
      const endpoint = `${channel.base_url.replace(/\/+$/, '')}/chat/completions`;
      const headers = { 'Content-Type': 'application/json' };
      const plainKey = decryptSecret(channel.api_key || '').trim();
      if (plainKey) headers.Authorization = `Bearer ${plainKey}`;

      const prompt = `你是企业安全应急响应专家。请基于以下静态CVE数据与全网舆情信号，评估该漏洞的炒作热度、利用难度，以及企业是否需要立即启动应急响应。请严格返回JSON（不要Markdown代码块），字段为：
{"verdict":"建议立即启动SOAR应急 | 建议重点跟踪排查 | 纳入常规修复基线","exploit_difficulty":"极易利用 | 低难度 | 中等难度 | 较难利用","summary":"80字以内的中文研判结论，说明利用前提、受影响企业组件与应急动作"}

漏洞信息：
- CVE: ${v.cve_id}
- 标题: ${v.title}
- 严重等级: ${v.severity} / CVSS V3: ${v.cvss_v3_score ?? '未知'} / 向量: ${v.cvss_v3_vector || '未知'}
- EPSS利用概率: ${((v.epss_score || 0) * 100).toFixed(1)}% / CISA KEV在野: ${v.is_kev === 1 ? '是' : '否'} / 公开PoC数: ${v.poc_count}
- 命中企业通用组件: ${matchedComps.join(', ') || v.product || '未知'}
- 近期安全媒体提及(${artRows.length}篇): ${artRows.map((a) => `[${a.source_name}] ${a.title}`).join('; ') || '暂无'}`;

      const resp = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: channel.model_name,
          temperature: 0.2,
          max_tokens: 300,
          messages: [{ role: 'user', content: prompt }],
        }),
        signal: AbortSignal.timeout(20000),
      });
      if (resp.ok) {
        const data = await resp.json();
        const raw = data?.choices?.[0]?.message?.content?.trim() || '';
        const jsonMatch = raw.match(/\{[\s\S]*\}/);
        if (jsonMatch) {
          const parsed = JSON.parse(jsonMatch[0]);
          if (parsed.verdict) aiVerdict = String(parsed.verdict).slice(0, 60);
          if (parsed.exploit_difficulty) aiDifficulty = String(parsed.exploit_difficulty).slice(0, 40);
          if (parsed.summary) aiSummary = String(parsed.summary).slice(0, 320);
          mode = `live_ai:${channel.model_name}`;
        }
      }
    } catch {
      // fallback to deterministic rule-based summary below
    }
  }

  if (!aiSummary) {
    aiSummary = `命中企业通用组件[${matchedComps.join('/') || v.product || '通用组件'}]，CVSS ${v.cvss_v3_score ?? '-'}，EPSS ${((v.epss_score || 0) * 100).toFixed(1)}%${v.is_kev === 1 ? '且已确认CISA KEV在野利用' : ''}${v.has_public_exploit === 1 ? '并存在公开PoC' : ''}，利用难度评分 ${ease}/100，${aiVerdict}。`;
  }

  await pool.query(
    `INSERT INTO intel_hotspots (cve_id, matched_components, exploit_ease_score, ai_verdict, ai_exploit_difficulty, ai_summary, ai_analyzed_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW())
     ON CONFLICT (cve_id) DO UPDATE SET
       matched_components = EXCLUDED.matched_components,
       exploit_ease_score = EXCLUDED.exploit_ease_score,
       ai_verdict = EXCLUDED.ai_verdict,
       ai_exploit_difficulty = EXCLUDED.ai_exploit_difficulty,
       ai_summary = EXCLUDED.ai_summary,
       ai_analyzed_at = NOW(),
       updated_at = NOW()`,
    [clean, matchedComps, ease, aiVerdict, aiDifficulty, aiSummary]
  );

  clearHotRankCache();

  return {
    ok: true,
    cve_id: clean,
    mode,
    ai_verdict: aiVerdict,
    ai_exploit_difficulty: aiDifficulty,
    ai_summary: aiSummary,
  };
}


// =========================================================================
// 6. VulnHot-Inspired Multi-Layer Deduplication, Event Clustering,
//    Deterministic Daily Brief, RSS 2.0 & Agent-Native llms.txt Generators
// =========================================================================
function normalizeTitleFingerprint(title) {
  return String(title || '')
    .toLowerCase()
    .replace(/\[[^\]]*\]|【[^】]*】/g, ' ')
    .replace(/https?:\/\/\S+/g, ' ')
    .replace(/[^a-z0-9\u4e00-\u9fa5]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function tokenizeTitle(fp) {
  if (!fp) return new Set();
  const tokens = new Set();
  for (const part of fp.split(' ')) {
    if (part.length >= 2) tokens.add(part);
    // Also add 2-char shingles for Chinese phrases without spaces
    if (/[\u4e00-\u9fa5]{3,}/.test(part)) {
      for (let i = 0; i < part.length - 1; i++) {
        tokens.add(part.slice(i, i + 2));
      }
    }
  }
  return tokens;
}

function jaccardSimilarity(setA, setB) {
  if (!setA.size || !setB.size) return 0;
  let inter = 0;
  for (const v of setA) {
    if (setB.has(v)) inter += 1;
  }
  const union = setA.size + setB.size - inter;
  return union > 0 ? inter / union : 0;
}

/**
 * Multi-layer article deduplication: URL match + normalized title fingerprint + Jaccard token overlap (>= 0.72).
 * Keeps the highest-authority/earliest entry and records duplicate_count + merged_sources.
 */
export function dedupeArticles(articles = []) {
  const kept = [];
  const seenUrls = new Set();
  const seenFingerprints = new Map(); // fp -> kept index
  let savedCount = 0;

  // Sort by authority weight DESC, then published_at DESC so canonical source wins
  const ordered = [...articles].sort(
    (a, b) =>
      (Number(b.authority_weight) || 1) - (Number(a.authority_weight) || 1) ||
      new Date(b.published_at || 0).getTime() - new Date(a.published_at || 0).getTime()
  );

  for (const art of ordered) {
    const cleanUrl = String(art.url || '').trim().replace(/\/+$/, '').toLowerCase();
    if (cleanUrl && seenUrls.has(cleanUrl)) {
      savedCount += 1;
      continue;
    }

    const fp = normalizeTitleFingerprint(art.title);
    const tokens = tokenizeTitle(fp);
    let dupIdx = fp && seenFingerprints.has(fp) ? seenFingerprints.get(fp) : -1;

    if (dupIdx === -1 && tokens.size >= 3) {
      for (let i = 0; i < kept.length; i++) {
        if (jaccardSimilarity(tokens, kept[i]._tokens) >= 0.72) {
          dupIdx = i;
          break;
        }
      }
    }

    if (dupIdx !== -1) {
      savedCount += 1;
      const target = kept[dupIdx];
      target.duplicate_count += 1;
      if (art.source_name && !target.merged_sources.includes(art.source_name)) {
        target.merged_sources.push(art.source_name);
      }
      if (Array.isArray(art.extracted_cves)) {
        target.extracted_cves = [...new Set([...(target.extracted_cves || []), ...art.extracted_cves])];
      }
      continue;
    }

    if (cleanUrl) seenUrls.add(cleanUrl);
    const entry = {
      ...art,
      duplicate_count: 0,
      merged_sources: art.source_name ? [art.source_name] : [],
      _tokens: tokens,
    };
    const idx = kept.push(entry) - 1;
    if (fp) seenFingerprints.set(fp, idx);
  }

  // Restore chronological order (latest first) and strip internal _tokens
  const items = kept
    .sort((a, b) => new Date(b.published_at || 0).getTime() - new Date(a.published_at || 0).getTime())
    .map(({ _tokens, ...rest }) => rest);

  return { items, savedCount };
}

/**
 * Event Clustering: consolidates multi-source reports of the same CVE or enterprise component incident
 * into unified events sorted by actionability & source consensus.
 */
export function clusterIntelEvents(articles = [], rankings = []) {
  const rankByCve = new Map((rankings || []).map((r) => [r.cve_id, r]));
  const clusterMap = new Map();

  for (const art of articles) {
    const cves = Array.isArray(art.extracted_cves) ? art.extracted_cves : [];
    const comps = Array.isArray(art.matched_components) ? art.matched_components : [];
    const primaryCve = cves[0] || '';
    const key = primaryCve
      ? `cve:${primaryCve}`
      : comps.length > 0
      ? `comp:${comps[0].toLowerCase()}:${String(art.published_at || '').slice(0, 7)}`
      : `art:${art.id}`;

    if (!clusterMap.has(key)) {
      const rank = primaryCve ? rankByCve.get(primaryCve) : null;
      clusterMap.set(key, {
        cluster_id: `cls_${crypto.createHash('sha1').update(key).digest('hex').slice(0, 12)}`,
        title: rank?.title || art.title,
        primary_cve: primaryCve || null,
        cves: new Set(cves),
        components: new Set([...(rank?.matched_components || []), ...comps]),
        sources: new Set(art.merged_sources || (art.source_name ? [art.source_name] : [])),
        articles: [],
        latest_at: art.published_at || new Date().toISOString(),
        emergency_score: rank?.emergency_score || 0,
        act_today: Boolean(rank?.act_today),
        has_working_poc: Boolean(rank?.has_working_poc),
        is_kev: rank?.is_kev === 1,
        severity: rank?.severity || (EXPLOIT_MEDIA_RE.test(art.title || '') ? 'HIGH' : 'MEDIUM'),
      });
    }

    const cls = clusterMap.get(key);
    for (const c of cves) cls.cves.add(c);
    for (const cp of comps) cls.components.add(cp);
    for (const s of art.merged_sources || (art.source_name ? [art.source_name] : [])) cls.sources.add(s);
    if (new Date(art.published_at || 0).getTime() > new Date(cls.latest_at || 0).getTime()) {
      cls.latest_at = art.published_at;
    }
    cls.articles.push({
      id: art.id,
      title: art.title,
      url: art.url,
      source_name: art.source_name,
      published_at: art.published_at,
      duplicate_count: art.duplicate_count || 0,
    });
  }

  const clusters = [];
  for (const cls of clusterMap.values()) {
    const state = cls.is_kev
      ? 'in_wild'
      : cls.has_working_poc
      ? 'poc_released'
      : cls.sources.size >= 2
      ? 'breaking'
      : 'tracking';
    clusters.push({
      cluster_id: cls.cluster_id,
      title: cls.title,
      primary_cve: cls.primary_cve,
      cves: [...cls.cves].slice(0, 6),
      components: [...cls.components].slice(0, 6),
      sources: [...cls.sources],
      source_count: cls.sources.size,
      article_count: cls.articles.length,
      state,
      act_today: cls.act_today,
      has_working_poc: cls.has_working_poc,
      is_kev: cls.is_kev,
      severity: cls.severity,
      emergency_score: cls.emergency_score,
      latest_at: cls.latest_at,
      articles: cls.articles.slice(0, 4),
    });
  }

  clusters.sort(
    (a, b) =>
      Number(b.act_today) - Number(a.act_today) ||
      b.source_count - a.source_count ||
      b.emergency_score - a.emergency_score ||
      new Date(b.latest_at || 0).getTime() - new Date(a.latest_at || 0).getTime()
  );

  return clusters;
}

/**
 * Deterministic rule-based Daily Security Brief (zero LLM calls).
 */
export function buildDailyIntelBrief(rankings = [], clusters = []) {
  const dateStr = new Date().toISOString().slice(0, 10);
  const allActToday = rankings.filter((r) => r.act_today);
  const allWorkingPoc = rankings.filter((r) => r.has_working_poc);
  const actTodayItems = allActToday.slice(0, 10);
  const newPocItems = allWorkingPoc.slice(0, 10);
  const topClusters = clusters.slice(0, 8);

  const compCounter = new Map();
  for (const r of rankings) {
    for (const c of r.matched_components || []) {
      compCounter.set(c, (compCounter.get(c) || 0) + 1);
    }
  }
  const componentBreakdown = [...compCounter.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 12)
    .map(([component, count]) => ({ component, count }));

  const mdLines = [
    `# AegisOps 每日安全漏洞情报简报 (${dateStr})`,
    '',
    `> 规则引擎确定性编排生成（零大模型延迟）· 今日必处置 **${allActToday.length}** 项 · 已有公开 PoC **${allWorkingPoc.length}** 项 · 聚簇事件 **${clusters.length}** 起`,
    '',
    '## 1. 今日必处置清单 (P0 Act Today)',
    ...(actTodayItems.length
      ? actTodayItems.map(
          (r, i) =>
            `${i + 1}. **${r.cve_id}** [${r.severity} · 应急分 ${r.emergency_score}] ${r.title}\n   - 组件：${
              (r.matched_components || []).join(', ') || r.product || '通用'
            } | 研判：${r.action_reason}`
        )
      : ['- 今日暂无新增 P0 级必处置漏洞，保持常规基线巡检。']),
    '',
    '## 2. 已有公开 PoC / 武器化利用重点跟踪',
    ...(newPocItems.length
      ? newPocItems.map(
          (r, i) =>
            `${i + 1}. **${r.cve_id}** (CVSS ${r.cvss_v3_score ?? '-'} / EPSS ${((r.epss_score || 0) * 100).toFixed(
              1
            )}% / PoC ${r.poc_count || 1}) — ${r.title}`
        )
      : ['- 近期暂无新增公开 PoC 的高热企业组件漏洞。']),
    '',
    '## 3. 多源事件聚簇 Top 5',
    ...(topClusters.length
      ? topClusters.slice(0, 5).map(
          (c, i) =>
            `${i + 1}. **${c.title}**（${c.source_count} 个权威源报道${c.primary_cve ? ` · ${c.primary_cve}` : ''}）`
        )
      : ['- 暂无多源聚簇事件。']),
  ];

  return {
    date: dateStr,
    generated_at: new Date().toISOString(),
    summary: {
      total_ranked: rankings.length,
      act_today_count: allActToday.length,
      working_poc_count: allWorkingPoc.length,
      cluster_count: clusters.length,
    },
    act_today_items: actTodayItems,
    new_poc_items: newPocItems,
    top_clusters: topClusters,
    component_breakdown: componentBreakdown,
    markdown: mdLines.join('\n'),
  };
}

function escapeXml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * Standard RSS 2.0 XML feed for human RSS readers & bots.
 */
export function buildIntelRssXml(rankings = [], { baseUrl = 'http://localhost:8080', title = 'AegisOps 热点漏洞情报订阅' } = {}) {
  const cleanBase = String(baseUrl || '').replace(/\/+$/, '');
  const nowRfc = new Date().toUTCString();
  const itemsXml = rankings
    .slice(0, 40)
    .map((r) => {
      const link = `${cleanBase}/#/hot_intel?cve=${encodeURIComponent(r.cve_id)}`;
      const pubDate = r.published_date ? new Date(r.published_date).toUTCString() : nowRfc;
      const desc = `[${r.action_verdict || r.priority_tier}] 应急分 ${r.emergency_score}/100 | CVSS ${
        r.cvss_v3_score ?? '-'
      } | EPSS ${((r.epss_score || 0) * 100).toFixed(1)}% | 组件: ${(r.matched_components || []).join(', ') || '通用'} | ${
        r.action_reason || ''
      }`;
      return [
        '    <item>',
        `      <title>${escapeXml(`[${r.action_verdict || r.severity}] ${r.cve_id} - ${r.title}`)}</title>`,
        `      <link>${escapeXml(link)}</link>`,
        `      <guid isPermaLink="false">${escapeXml(`aegisops-${r.cve_id}`)}</guid>`,
        `      <pubDate>${escapeXml(pubDate)}</pubDate>`,
        `      <category>${escapeXml(r.priority_tier || 'P2_BASELINE')}</category>`,
        `      <description>${escapeXml(desc)}</description>`,
        '    </item>',
      ].join('\n');
    })
    .join('\n');

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<rss version="2.0">',
    '  <channel>',
    `    <title>${escapeXml(title)}</title>`,
    `    <link>${escapeXml(`${cleanBase}/#/hot_intel`)}</link>`,
    `    <description>${escapeXml('AegisOps 行动导向企业热点漏洞情报监测与订阅源（多源判重 · 事件聚簇 · 双维评分）')}</description>`,
    '    <language>zh-cn</language>',
    `    <lastBuildDate>${escapeXml(nowRfc)}</lastBuildDate>`,
    itemsXml,
    '  </channel>',
    '</rss>',
  ].join('\n');
}

/**
 * Agent-native llms.txt plain-text intelligence digest (VulnHot-style).
 */
export function buildIntelLlmsTxt(rankings = [], clusters = [], { baseUrl = 'http://localhost:8080' } = {}) {
  const cleanBase = String(baseUrl || '').replace(/\/+$/, '');
  const actToday = rankings.filter((r) => r.act_today).slice(0, 12);
  return [
    '# AegisOps Threat Intelligence (llms.txt)',
    '',
    '> Action-oriented enterprise vulnerability intelligence station for security teams and AI agents.',
    '',
    '## Machine-Readable Endpoints',
    `- Agent JSON Feed: ${cleanBase}/api/intel/agent-feed`,
    `- Agent Markdown Feed: ${cleanBase}/api/intel/agent-feed?format=markdown`,
    `- P0 Act-Today Only: ${cleanBase}/api/intel/agent-feed?tier=P0_IMMEDIATE`,
    `- Deterministic Daily Brief (Markdown): ${cleanBase}/api/hot-intel/daily-brief?format=markdown`,
    `- RSS 2.0 Subscription Feed: ${cleanBase}/api/intel/rss.xml`,
    '',
    `## Act-Today Priority Vulnerabilities (${actToday.length})`,
    ...(actToday.length
      ? actToday.map(
          (r) =>
            `- ${r.cve_id} | Score:${r.emergency_score} | CVSS:${r.cvss_v3_score ?? '-'} | PoC:${
              r.has_working_poc ? 'YES' : 'NO'
            } | KEV:${r.is_kev === 1 ? 'YES' : 'NO'} | Components:[${(r.matched_components || []).join(',')}] | ${r.title}`
        )
      : ['- None currently flagged as P0 Act Today.']),
    '',
    `## Active Multi-Source Event Clusters (${clusters.slice(0, 8).length})`,
    ...clusters
      .slice(0, 8)
      .map(
        (c) =>
          `- [${c.state}] ${c.title} (Sources: ${c.source_count}, CVEs: ${c.cves.join(',') || 'N/A'})`
      ),
  ].join('\n');
}


// =========================================================================
// 7. VulnHot-Style Global PoC Index, Standalone Dynamics Feed & SRC Intelligence
// =========================================================================
const SRC_OFFICIAL_DOMAIN_RE =
  /(cisa\.gov|msrc\.microsoft\.com|xz\.aliyun\.com|paper\.seebug\.org|secrss\.com|cloud\.google\.com|wiz\.io|src\.|cert\.)/i;
const SRC_ADVISORY_TITLE_RE =
  /(SRC|安全响应|安全通告|安全公告|应急响应|Advisory|Bulletin|MSRC|CISA|漏洞通告|CVE-\d{4}-\d{4,7}|高危漏洞|0-?day|零日|补丁)/i;

export const SRC_PORTAL_DIRECTORY = [
  { id: 'cisa', name: 'CISA 官方通告', region: '国际', url: 'https://www.cisa.gov/news-events/cybersecurity-advisories', scope: 'KEV在野利用 · 关键基础设施通告', badge: '官方' },
  { id: 'msrc', name: 'Microsoft MSRC', region: '国际', url: 'https://msrc.microsoft.com/update-guide', scope: 'Windows · .NET · Exchange · Azure', badge: '官方' },
  { id: 'asrc', name: '阿里云先知 / ASRC', region: '国内', url: 'https://security.alibaba.com/', scope: '阿里云 · 淘宝 · 钉钉 · 先知众测', badge: 'SRC' },
  { id: 'tsrc', name: '腾讯安全应急响应中心 TSRC', region: '国内', url: 'https://security.tencent.com/', scope: '微信 · 腾讯云 · QQ · 业务安全', badge: 'SRC' },
  { id: 'psrc', name: '华为安全应急响应中心 PSRC', region: '国内', url: 'https://www.huawei.com/cn/psirt', scope: '鸿蒙 · 华为云 · 数通设备', badge: 'SRC' },
  { id: 'bytedance', name: '字节跳动安全中心 ByteSRC', region: '国内', url: 'https://src.bytedance.com/', scope: '抖音 · 飞书 · 火山引擎', badge: 'SRC' },
  { id: 'bsrc', name: '百度安全应急响应中心 BSRC', region: '国内', url: 'https://bsrc.baidu.com/', scope: '百度智能云 · 搜索 · Apollo', badge: 'SRC' },
  { id: 'meituan', name: '美团安全应急响应中心', region: '国内', url: 'https://security.meituan.com/', scope: '美团核心业务 · 供应链系统', badge: 'SRC' },
  { id: 'seebug', name: '知道创宇 Seebug / 补天', region: '国内', url: 'https://www.seebug.org/', scope: '国内漏洞库 · PoC 与安全研究', badge: '社区' },
];

/**
 * Fast standalone paginated & deduped vulnerability dynamics feed (<10ms).
 */
export async function getVulnDynamicsFeed(
  poolClient = pool,
  { source = '', q = '', hasCve = false, page = 1, pageSize = 25 } = {}
) {
  const cleanPage = Math.max(1, Number(page) || 1);
  const cleanSize = Math.max(10, Math.min(60, Number(pageSize) || 25));
  const { rows } = await poolClient.query(
    `SELECT * FROM intel_articles ORDER BY published_at DESC LIMIT 250`
  );
  const { items: deduped, savedCount } = dedupeArticles(rows);

  let filtered = deduped;
  if (source && String(source).trim()) {
    const s = String(source).trim().toLowerCase();
    filtered = filtered.filter(
      (a) => String(a.source_domain || '').toLowerCase() === s || String(a.source_name || '').toLowerCase() === s
    );
  }
  if (hasCve) {
    filtered = filtered.filter((a) => Array.isArray(a.extracted_cves) && a.extracted_cves.length > 0);
  }
  if (q && String(q).trim()) {
    const ql = String(q).trim().toLowerCase();
    filtered = filtered.filter((a) =>
      `${a.title || ''} ${a.summary || ''} ${a.source_name || ''} ${(a.extracted_cves || []).join(' ')} ${(a.matched_components || []).join(' ')}`
        .toLowerCase()
        .includes(ql)
    );
  }

  const total = filtered.length;
  const start = (cleanPage - 1) * cleanSize;
  return {
    items: filtered.slice(start, start + cleanSize),
    total,
    page: cleanPage,
    pageSize: cleanSize,
    totalPages: Math.max(1, Math.ceil(total / cleanSize)),
    stats: {
      totalDeduped: deduped.length,
      dedupedSaved: savedCount,
      cveCount: deduped.filter((a) => Array.isArray(a.extracted_cves) && a.extracted_cves.length > 0).length,
    },
  };
}

/**
 * Global Public PoC / Exploit / Nuclei Index backed by poc_evidences + vulnerabilities.
 */
export async function getPocIndex(
  poolClient = pool,
  { q = '', source = '', verifiedOnly = false, sort = 'recommended', page = 1, pageSize = 30, limit } = {}
) {
  const cleanPage = Math.max(1, Number(page) || 1);
  const cleanSize = Math.max(10, Math.min(100, Number(limit || pageSize) || 30));
  const offset = (cleanPage - 1) * cleanSize;
  const where = [];
  const params = [];
  let idx = 1;

  if (q && String(q).trim()) {
    const like = `%${String(q).trim()}%`;
    params.push(like);
    where.push(`(pe.cve_id ILIKE $${idx} OR pe.title ILIKE $${idx} OR v.title ILIKE $${idx} OR v.vendor ILIKE $${idx} OR v.product ILIKE $${idx})`);
    idx += 1;
  }
  if (source && String(source).trim()) {
    params.push(String(source).trim());
    where.push(`pe.source = $${idx}`);
    idx += 1;
  }
  if (verifiedOnly) {
    where.push(`pe.verified = 1`);
  }

  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

  const orderBy =
    sort === 'stars'
      ? `pe.stars DESC, v.cvss_v3_score DESC NULLS LAST, pe.id DESC`
      : sort === 'latest'
      ? `v.published_date DESC NULLS LAST, pe.stars DESC, pe.id DESC`
      : sort === 'cvss'
      ? `v.cvss_v3_score DESC NULLS LAST, pe.stars DESC, pe.id DESC`
      : // 'recommended': real executable PoC/Nuclei/Exploit-DB ranked by stars & recency ahead of generic KEV catalog links
        `CASE WHEN pe.source = 'CISA KEV' THEN 0 ELSE 1 END DESC, pe.stars DESC, pe.verified DESC, v.published_date DESC NULLS LAST`;

  const countParams = [...params];
  params.push(cleanSize, offset);

  const [rowsRes, filteredCountRes, statsRes, sourcesRes] = await Promise.all([
    poolClient.query(
      `SELECT pe.id, pe.cve_id, pe.source, pe.tier, pe.ref_id, pe.title AS poc_title, pe.url,
              pe.stars, pe.verified, pe.snippet, pe.created_at,
              v.title AS vuln_title, v.severity, v.cvss_v3_score, v.epss_score, v.is_kev,
              v.vendor, v.product, v.published_date
       FROM poc_evidences pe
       LEFT JOIN vulnerabilities v ON v.cve_id = pe.cve_id
       ${whereSql}
       ORDER BY ${orderBy}
       LIMIT $${idx} OFFSET $${idx + 1}`,
      params
    ),
    poolClient.query(
      `SELECT COUNT(*)::int AS total
       FROM poc_evidences pe
       LEFT JOIN vulnerabilities v ON v.cve_id = pe.cve_id
       ${whereSql}`,
      countParams
    ).catch(() => ({ rows: [{ total: 0 }] })),
    poolClient.query(`
      SELECT
        COUNT(*)::int AS total_pocs,
        COUNT(*) FILTER (WHERE verified = 1)::int AS verified_count,
        COUNT(DISTINCT cve_id)::int AS total_cves,
        COALESCE(MAX(stars), 0)::int AS top_stars
      FROM poc_evidences
    `),
    poolClient.query(`
      SELECT source, COUNT(*)::int AS count
      FROM poc_evidences
      GROUP BY source
      ORDER BY count DESC
    `),
  ]);

  const totalFiltered = filteredCountRes.rows[0]?.total || rowsRes.rows.length;
  return {
    items: rowsRes.rows.map((r) => ({
      ...r,
      matched_components: matchVulnEnterpriseComponents({
        vendor: r.vendor,
        product: r.product,
        title: `${r.vuln_title || ''} ${r.poc_title || ''}`,
      }),
    })),
    total: totalFiltered,
    page: cleanPage,
    pageSize: cleanSize,
    totalPages: Math.max(1, Math.ceil(totalFiltered / cleanSize)),
    stats: {
      totalPocs: statsRes.rows[0]?.total_pocs || 0,
      verifiedCount: statsRes.rows[0]?.verified_count || 0,
      totalCves: statsRes.rows[0]?.total_cves || 0,
      topStars: statsRes.rows[0]?.top_stars || 0,
      sources: sourcesRes.rows || [],
    },
  };
}

const SRC_SOURCE_LABELS = {
  'butian-exclusive': '补天',
  'vulbox-src': '漏洞盒子',
  self: '自建 SRC',
};

const SRC_STATUS_LABELS = {
  open: '收录中',
  closed: '已关闭',
  gone: '已下架',
  duplicate: '重复',
};

/**
 * Decodes React Router / Remix turbo-stream flat-array JSON payloads (e.g. /src-intel.data).
 */
export function decodeTurboStream(arr) {
  if (!Array.isArray(arr) || arr.length === 0) return null;
  const cache = new Map();
  function resolve(idx) {
    if (typeof idx !== 'number' || idx < 0 || idx >= arr.length) return null;
    if (cache.has(idx)) return cache.get(idx);
    const val = arr[idx];
    if (val === null || typeof val !== 'object') return val;
    if (Array.isArray(val)) {
      const out = [];
      cache.set(idx, out);
      for (const itemIdx of val) out.push(resolve(itemIdx));
      return out;
    }
    const out = {};
    cache.set(idx, out);
    for (const [k, vIdx] of Object.entries(val)) {
      const key = k.startsWith('_') ? String(arr[Number(k.slice(1))]) : k;
      out[key] = resolve(vIdx);
    }
    return out;
  }
  return resolve(0);
}

function formatSrcChangeSummary(ev) {
  const detail = ev?.detail && typeof ev.detail === 'object' ? ev.detail : {};
  const before = detail.before && typeof detail.before === 'object' ? detail.before : null;
  const after = detail.after && typeof detail.after === 'object' ? detail.after : null;
  if (!before || !after) return '';
  const parts = [];
  if (before.status && after.status && before.status !== after.status) {
    const bLabel = SRC_STATUS_LABELS[before.status] || before.status;
    const aLabel = SRC_STATUS_LABELS[after.status] || after.status;
    parts.push(`状态 ${bLabel} → ${aLabel}`);
  }
  const bRew = Array.isArray(before.reward) ? before.reward.join('~') : '';
  const aRew = Array.isArray(after.reward) ? after.reward.join('~') : '';
  if (bRew && aRew && bRew !== aRew) {
    parts.push(`赏金 ¥${bRew} → ¥${aRew}`);
  }
  return parts.join(' · ');
}

/**
 * Domestic SRC Intelligence Feed synced live from VulnHOT (/src-intel.data):
 * - 最新变化 (上线 / 变更 / 下线)
 * - 补天专属 (butian-exclusive)
 * - 漏洞盒子 (vulbox-src)
 * - 自建 SRC (self)
 * Gracefully falls back to SRC_PORTAL_DIRECTORY when upstream is unreachable.
 */
export async function getSrcIntelFeed(
  _poolClient = pool,
  { tab = 'changes', q = '', industry = '', limit = 150 } = {}
) {
  const cleanTab = ['changes', 'butian', 'vulbox', 'self'].includes(tab) ? tab : 'changes';
  const cleanLimit = Math.max(10, Math.min(250, Number(limit) || 150));
  const qLower = String(q || '').trim().toLowerCase();
  const indClean = String(industry || '').trim();

  let rawEvents = [];
  let rawProjects = [];
  let source = 'vulnhot_src_live';

  try {
    const turboArr = await fetchVulnHotJson('/src-intel.data');
    const decoded = decodeTurboStream(turboArr);
    const payload = decoded?.['src-intel']?.data;
    if (payload && Array.isArray(payload.projects?.items)) {
      rawEvents = Array.isArray(payload.events?.items) ? payload.events.items : [];
      rawProjects = payload.projects.items;
    } else {
      throw new Error('Unexpected src-intel payload');
    }
  } catch {
    source = 'fallback_directory';
    rawProjects = SRC_PORTAL_DIRECTORY.filter((p) => p.region === '国内').map((p, idx) => ({
      id: `fallback_${idx}`,
      source_key: 'self',
      name: p.name,
      url: p.url,
      status: 'open',
      reward_min: null,
      reward_max: null,
      meta: { industry: '综合', note: p.scope },
      is_new: false,
      changed_at: null,
    }));
  }

  // Active projects match VulnHOT's exact tab rules (open + closed, excluding gone/duplicate)
  const activeProjects = rawProjects
    .filter((p) => p && (p.status === 'open' || p.status === 'closed'))
    .map((p) => ({
      id: p.id,
      source_key: p.source_key || 'self',
      source_label: SRC_SOURCE_LABELS[p.source_key] || p.source_key || 'SRC',
      name: String(p.name || ''),
      url: String(p.url || ''),
      status: String(p.status || 'open'),
      reward_min: typeof p.reward_min === 'number' ? p.reward_min : null,
      reward_max: typeof p.reward_max === 'number' ? p.reward_max : null,
      industry: String(p.meta?.industry || ''),
      note: String(p.meta?.introduce || p.meta?.note || ''),
      is_new: Boolean(p.is_new),
      changed_at: p.changed_at || p.last_seen || p.first_seen || null,
    }));

  const butianAll = activeProjects.filter((p) => p.source_key === 'butian-exclusive');
  const vulboxAll = activeProjects.filter((p) => p.source_key === 'vulbox-src');
  const selfAll = activeProjects.filter((p) => p.source_key === 'self');

  const eventsAll = rawEvents.map((e) => ({
    id: e.id,
    kind: e.kind === 'new' || e.kind === 'gone' ? e.kind : 'changed',
    name: String(e.name || ''),
    source_key: String(e.source_key || ''),
    source_label: SRC_SOURCE_LABELS[e.source_key] || e.source_key || 'SRC',
    url: String(e.url || ''),
    created_at: e.created_at || new Date().toISOString(),
    change_summary: formatSrcChangeSummary(e),
  }));

  // Industry distribution for 自建 SRC filter pills
  const indCounts = new Map();
  for (const p of selfAll) {
    if (!p.industry) continue;
    indCounts.set(p.industry, (indCounts.get(p.industry) || 0) + 1);
  }
  const industries = [...indCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([name, count]) => ({ name, count }));

  // Filter events for changes tab
  let filteredEvents = eventsAll;
  if (qLower) {
    filteredEvents = filteredEvents.filter((e) =>
      `${e.name} ${e.source_label} ${e.change_summary}`.toLowerCase().includes(qLower)
    );
  }

  // Select and filter projects for active tab
  let filteredProjects =
    cleanTab === 'butian' ? butianAll : cleanTab === 'vulbox' ? vulboxAll : selfAll;
  if (cleanTab === 'self' && indClean) {
    filteredProjects = filteredProjects.filter((p) => p.industry === indClean);
  }
  if (qLower) {
    filteredProjects = filteredProjects.filter((p) =>
      `${p.name} ${p.industry} ${p.note} ${p.url}`.toLowerCase().includes(qLower)
    );
  }

  // Sort open projects before closed, then by reward_max desc / name
  filteredProjects = [...filteredProjects].sort((a, b) => {
    if (a.status !== b.status) return a.status === 'open' ? -1 : 1;
    if ((b.reward_max || 0) !== (a.reward_max || 0)) return (b.reward_max || 0) - (a.reward_max || 0);
    return a.name.localeCompare(b.name, 'zh-CN');
  });

  return {
    source,
    scheduleNote: '每天 09:00 与 15:00 各抓取一次',
    tab: cleanTab,
    counts: {
      changes: eventsAll.length,
      butian: butianAll.length,
      vulbox: vulboxAll.length,
      self: selfAll.length,
    },
    events: filteredEvents.slice(0, cleanLimit),
    projects: filteredProjects.slice(0, cleanLimit),
    industries,
    directory: SRC_PORTAL_DIRECTORY,
  };
}


// =========================================================================
// 8. Live VulnHOT Public API v1 Adapter (5m TTL cache + Local PG Fallback)
//    Provides up-to-the-minute curated Chinese items, hot-topics, daily/weekly/monthly briefs.
// =========================================================================
const VULNHOT_BASE = (process.env.VULNHOT_API_BASE || 'https://vulnhot.com').replace(/\/+$/, '');
const vulnhotCache = new Map();
const VULNHOT_TTL_MS = 5 * 60 * 1000; // 5 minutes

async function fetchVulnHotJson(apiPath) {
  const cached = vulnhotCache.get(apiPath);
  if (cached && Date.now() - cached.ts < VULNHOT_TTL_MS) {
    return cached.data;
  }
  const url = `${VULNHOT_BASE}${apiPath}`;
  const resp = await fetch(url, {
    headers: {
      Accept: 'application/json',
      'Accept-Encoding': 'gzip, br',
      'User-Agent': 'AegisOps-Intel/1.0',
    },
    signal: AbortSignal.timeout(8000),
  });
  if (!resp.ok) throw new Error(`VulnHOT HTTP ${resp.status}`);
  const data = await resp.json();
  vulnhotCache.set(apiPath, { ts: Date.now(), data });
  return data;
}

function extractCvesFromText(text) {
  return [...new Set((String(text || '').match(CVE_GLOBAL_RE) || []).map((c) => c.toUpperCase()))];
}

/**
 * Curated Featured (mode=selected) or All Vuln Dynamics (mode=all) synced live from VulnHOT v1,
 * falling back cleanly to local PostgreSQL rankings/articles if upstream is unreachable.
 */
export async function getVulnHotItems(
  poolClient = pool,
  { mode = 'selected', window: win = '7d', category = '', q = '', limit = 50 } = {}
) {
  const cleanMode = mode === 'all' ? 'all' : 'selected';
  const cleanWin = win === '24h' ? '24h' : '7d';
  const cleanLimit = Math.max(10, Math.min(80, Number(limit) || 50));

  const qs = new URLSearchParams({ mode: cleanMode, window: cleanWin, limit: String(cleanLimit) });
  if (category && ['exploited', 'poc', 'advisory', 'supply-chain', 'incident'].includes(category)) {
    qs.set('category', category);
  }
  if (q && String(q).trim()) qs.set('q', String(q).trim());

  try {
    const data = await fetchVulnHotJson(`/api/v1/items?${qs.toString()}`);
    const items = (data.items || []).map((it) => ({
      id: it.id,
      title: it.title,
      originalTitle: it.originalTitle || '',
      summary: it.summary || '',
      reason: it.reason || '',
      category: it.category || 'advisory',
      score: typeof it.score === 'number' ? it.score : null,
      selected: Boolean(it.selected),
      sourceName: it.source?.name || 'VulnHOT',
      url: it.links?.original || it.links?.aihot || '',
      vulnhotUrl: it.links?.aihot || '',
      publishedAt: it.publishedAt || it.discoveredAt || new Date().toISOString(),
      cves: extractCvesFromText(`${it.title || ''} ${it.originalTitle || ''} ${it.summary || ''}`),
    }));
    return {
      source: 'vulnhot_live',
      mode: cleanMode,
      window: cleanWin,
      generatedAt: new Date().toISOString(),
      total: items.length,
      items,
    };
  } catch {
    // Graceful local PG fallback
    if (cleanMode === 'selected') {
      const rankings = await getHotEnterpriseRankings({ days: cleanWin === '24h' ? 30 : 90, limit: cleanLimit });
      const items = rankings.map((r) => ({
        id: r.cve_id,
        title: r.title,
        originalTitle: r.title,
        summary: r.ai_summary || r.action_reason || '',
        reason: r.action_reason || '',
        category: r.is_kev === 1 ? 'exploited' : r.has_working_poc ? 'poc' : 'advisory',
        score: r.emergency_score,
        selected: r.priority_tier === 'P0_IMMEDIATE',
        sourceName: r.media_sources?.[0] || r.vendor || '本地情报库',
        url: '',
        vulnhotUrl: '',
        publishedAt: r.published_date ? `${r.published_date}T00:00:00.000Z` : new Date().toISOString(),
        cves: [r.cve_id],
      }));
      return { source: 'local_fallback', mode: cleanMode, window: cleanWin, generatedAt: new Date().toISOString(), total: items.length, items };
    }
    const feed = await getVulnDynamicsFeed(poolClient, { q, page: 1, pageSize: cleanLimit });
    const items = feed.items.map((a) => ({
      id: a.id,
      title: a.title,
      originalTitle: a.title,
      summary: a.summary || '',
      reason: '',
      category: 'advisory',
      score: null,
      selected: false,
      sourceName: a.source_name || a.source_domain,
      url: a.url,
      vulnhotUrl: '',
      publishedAt: a.published_at,
      cves: a.extracted_cves || [],
    }));
    return { source: 'local_fallback', mode: cleanMode, window: cleanWin, generatedAt: new Date().toISOString(), total: items.length, items };
  }
}

/**
 * Live Hot Topics (event-clustered Top ranking) synced from VulnHOT v1 + local cluster supplement.
 */
export async function getVulnHotTopics(poolClient = pool) {
  try {
    const [hotData, selData] = await Promise.all([
      fetchVulnHotJson('/api/v1/hot-topics'),
      fetchVulnHotJson('/api/v1/items?mode=selected&window=7d&limit=20').catch(() => ({ items: [] })),
    ]);
    const topics = (hotData.items || []).map((t) => ({
      rank: t.rank,
      id: t.id,
      title: t.title,
      sourceName: t.source?.name || '',
      sourceCount: t.sourceCount || (t.sourceNames || []).length || 1,
      sourceNames: t.sourceNames || (t.source?.name ? [t.source.name] : []),
      latestAt: t.latestAt || new Date().toISOString(),
      url: t.links?.original || t.links?.story || t.links?.aihot || '',
      storyUrl: t.links?.story || '',
      cves: extractCvesFromText(t.title),
      isEventHot: true,
    }));

    // Supplement with top scored selected items so the Hot Ranking always has a rich Top 15 list
    const seen = new Set(topics.map((t) => t.id));
    for (const it of selData.items || []) {
      if (topics.length >= 15) break;
      if (seen.has(it.id)) continue;
      seen.add(it.id);
      topics.push({
        rank: topics.length + 1,
        id: it.id,
        title: it.title,
        summary: it.summary || '',
        reason: it.reason || '',
        category: it.category || 'advisory',
        score: it.score ?? null,
        sourceName: it.source?.name || '',
        sourceCount: 1,
        sourceNames: it.source?.name ? [it.source.name] : [],
        latestAt: it.publishedAt || it.discoveredAt || new Date().toISOString(),
        url: it.links?.original || it.links?.aihot || '',
        storyUrl: it.links?.aihot || '',
        cves: extractCvesFromText(`${it.title || ''} ${it.originalTitle || ''}`),
        isEventHot: false,
      });
    }

    return {
      source: 'vulnhot_live',
      generatedAt: new Date().toISOString(),
      count: topics.length,
      items: topics,
    };
  } catch {
    const rankings = await getHotEnterpriseRankings({ days: 90, limit: 20 });
    return {
      source: 'local_fallback',
      generatedAt: new Date().toISOString(),
      count: rankings.length,
      items: rankings.map((r, i) => ({
        rank: i + 1,
        id: r.cve_id,
        title: r.title,
        summary: r.action_reason || '',
        category: r.is_kev === 1 ? 'exploited' : r.has_working_poc ? 'poc' : 'advisory',
        score: r.emergency_score,
        sourceName: r.media_sources?.[0] || r.vendor || '本地库',
        sourceCount: Math.max(1, r.media_sources?.length || 1),
        sourceNames: r.media_sources || [],
        latestAt: r.published_date ? `${r.published_date}T00:00:00.000Z` : new Date().toISOString(),
        url: '',
        storyUrl: '',
        cves: [r.cve_id],
        isEventHot: true,
      })),
    };
  }
}

/**
 * Live Daily / Weekly / Monthly Archive Index (for interactive Calendar & Issue Navigator).
 */
export async function getVulnHotBriefArchive(period = 'daily') {
  const cleanPeriod = ['daily', 'weekly', 'monthly'].includes(period) ? period : 'daily';
  const endpoint =
    cleanPeriod === 'weekly'
      ? '/api/v1/weeklies?limit=24'
      : cleanPeriod === 'monthly'
      ? '/api/v1/monthlies?limit=24'
      : '/api/v1/dailies?limit=60';
  try {
    const data = await fetchVulnHotJson(endpoint);
    const items = (data.items || []).map((it) => ({
      key: it.date || it.week || it.month || '',
      label: it.date || it.week || it.month || '',
      periodStart: it.periodStart || it.date || '',
      periodEnd: it.periodEnd || it.date || '',
      headline: it.leadTitle || it.headline || '',
      generatedAt: it.generatedAt || '',
    }));
    return { source: 'vulnhot_live', period: cleanPeriod, count: items.length, items };
  } catch {
    const today = new Date().toISOString().slice(0, 10);
    return {
      source: 'local_fallback',
      period: cleanPeriod,
      count: 1,
      items: [{ key: today, label: today, periodStart: today, periodEnd: today, headline: '今日安全漏洞简报', generatedAt: new Date().toISOString() }],
    };
  }
}

/**
 * Live Daily / Weekly / Monthly Brief (latest or specific historical key) synced from VulnHOT v1.
 */
export async function getVulnHotBrief(poolClient = pool, period = 'daily', key = '') {
  const cleanPeriod = ['daily', 'weekly', 'monthly'].includes(period) ? period : 'daily';
  const cleanKey = String(key || '').trim();
  const safeKey =
    cleanPeriod === 'daily' && /^\d{4}-\d{2}-\d{2}$/.test(cleanKey)
      ? cleanKey
      : cleanPeriod === 'weekly' && /^\d{4}-W\d{2}$/.test(cleanKey)
      ? cleanKey
      : cleanPeriod === 'monthly' && /^\d{4}-\d{2}$/.test(cleanKey)
      ? cleanKey
      : '';

  const endpoint =
    cleanPeriod === 'weekly'
      ? safeKey ? `/api/v1/weeklies/${safeKey}` : '/api/v1/weeklies/latest'
      : cleanPeriod === 'monthly'
      ? safeKey ? `/api/v1/monthlies/${safeKey}` : '/api/v1/monthlies/latest'
      : safeKey ? `/api/v1/dailies/${safeKey}` : '/api/v1/dailies/latest';

  try {
    const data = await fetchVulnHotJson(endpoint);
    const rep = data.report || {};
    const sections = (rep.sections || []).map((sec) => ({
      label: sec.label || '漏洞动态',
      items: (sec.items || []).map((it) => ({
        title: it.title,
        summary: it.summary || '',
        sourceName: it.source?.name || '',
        url: it.links?.original || it.links?.aihot || '',
        cves: extractCvesFromText(`${it.title || ''} ${it.summary || ''}`),
      })),
    }));
    const issueKey = rep.date || rep.week || rep.month || safeKey || new Date().toISOString().slice(0, 10);
    const mdLines = [
      `# 漏洞${cleanPeriod === 'weekly' ? '周报' : cleanPeriod === 'monthly' ? '月报' : '日报'} (${issueKey})`,
      '',
      ...(rep.lead ? [`## 今日头条：${rep.lead.title}`, '', rep.lead.leadParagraph || rep.lead.summary || '', ''] : []),
      ...(rep.overview ? [rep.overview, ''] : []),
      ...sections.flatMap((s) => [
        `## ${s.label}`,
        ...s.items.map((i, idx) => `${idx + 1}. **${i.title}**（${i.sourceName}）\n   ${i.summary}`),
        '',
      ]),
    ];
    return {
      source: 'vulnhot_live',
      period: cleanPeriod,
      date: issueKey,
      periodStart: rep.periodStart || rep.windowStart || '',
      periodEnd: rep.periodEnd || rep.windowEnd || '',
      generatedAt: rep.generatedAt || new Date().toISOString(),
      lead: rep.lead || null,
      overview: rep.overview || '',
      sections,
      markdown: mdLines.join('\n'),
    };
  } catch {
    const rankings = await getHotEnterpriseRankings({ days: 30, limit: 40 });
    const brief = buildDailyIntelBrief(rankings, []);
    return {
      source: 'local_fallback',
      period: cleanPeriod,
      date: brief.date,
      generatedAt: brief.generated_at,
      lead: brief.act_today_items[0]
        ? { title: brief.act_today_items[0].title, leadParagraph: brief.act_today_items[0].action_reason }
        : null,
      overview: '',
      sections: [
        {
          label: '在野利用与紧急修补',
          items: brief.act_today_items.map((r) => ({
            title: `${r.cve_id} · ${r.title}`,
            summary: r.action_reason || '',
            sourceName: r.media_sources?.[0] || r.vendor || '',
            url: '',
            cves: [r.cve_id],
          })),
        },
        {
          label: '公开 PoC 与利用动态',
          items: brief.new_poc_items.map((r) => ({
            title: `${r.cve_id} · ${r.title}`,
            summary: `CVSS ${r.cvss_v3_score ?? '-'} · EPSS ${((r.epss_score || 0) * 100).toFixed(1)}% · PoC ${r.poc_count || 1}`,
            sourceName: r.vendor || '',
            url: '',
            cves: [r.cve_id],
          })),
        },
      ],
      markdown: brief.markdown,
    };
  }
}
