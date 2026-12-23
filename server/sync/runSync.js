import zlib from 'node:zlib';
import { pool } from '../db.js';

const CRIT_CWES = new Set(['CWE-78', 'CWE-94', 'CWE-502', 'CWE-287', 'CWE-306', 'CWE-787', 'CWE-434']);
const HIGH_CWES = new Set(['CWE-89', 'CWE-22', 'CWE-918', 'CWE-269', 'CWE-416', 'CWE-611', 'CWE-285', 'CWE-862', 'CWE-863', 'CWE-125']);
const LOW_CWES = new Set(['CWE-200', 'CWE-601', 'CWE-532', 'CWE-209', 'CWE-1021']);
const CRIT_TEXT_RE = /(remote code execution|\bRCE\b|command injection|unauthenticated|buffer overflow|deserialization|arbitrary code|use[- ]after[- ]free|heap overflow|stack overflow)/i;
const HIGH_TEXT_RE = /(sql injection|privilege escalation|path traversal|ssrf|xxe|arbitrary file|auth.*bypass|out-of-bounds|memory corruption|elevation of privilege|null pointer|denial of service)/i;
const LOW_TEXT_RE = /(information disclosure|open redirect|cleartext|clickjacking|sensitive information|leak|exposure)/i;

function mapSeverity(score, rawLabel, cweId, text) {
  if (rawLabel) {
    const u = String(rawLabel).toUpperCase().trim();
    if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(u)) return u;
  }
  if (score !== null && score !== undefined && !Number.isNaN(Number(score))) {
    const f = Number(score);
    if (f >= 9.0) return 'CRITICAL';
    if (f >= 7.0) return 'HIGH';
    if (f >= 4.0) return 'MEDIUM';
    if (f > 0) return 'LOW';
  }
  if (CRIT_CWES.has(cweId) || (text && CRIT_TEXT_RE.test(text))) return 'CRITICAL';
  if (HIGH_CWES.has(cweId) || (text && HIGH_TEXT_RE.test(text))) return 'HIGH';
  if (LOW_CWES.has(cweId) || (text && LOW_TEXT_RE.test(text))) return 'LOW';
  return 'MEDIUM';
}

function extractNamedCveJsonsFromZip(buf) {
  const results = [];
  if (!buf || buf.length < 22) return results;
  let eocd = -1;
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) return results;
  const cdOffset = buf.readUInt32LE(eocd + 16);
  const totalEntries = buf.readUInt16LE(eocd + 10);
  let pos = cdOffset;

  for (let n = 0; n < totalEntries && pos + 46 <= buf.length; n++) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) break;
    const method = buf.readUInt16LE(pos + 10);
    const compSize = buf.readUInt32LE(pos + 20);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);
    const fileName = buf.toString('utf8', pos + 46, pos + 46 + nameLen);
    pos += 46 + nameLen + extraLen + commentLen;

    if (!fileName.endsWith('.json') || !/CVE-\d{4}-\d{4,}/i.test(fileName)) continue;
    if (localHeaderOffset + 30 > buf.length || buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) continue;
    const lhNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const lhExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > buf.length) continue;

    try {
      const slice = buf.subarray(dataStart, dataEnd);
      const raw = method === 0 ? slice : method === 8 ? zlib.inflateRawSync(slice) : null;
      if (raw) results.push({ fileName, text: raw.toString('utf8') });
    } catch {
      // skip corrupt entry
    }
  }
  return results;
}

function extractCveJsonsFromZip(buf) {
  return extractNamedCveJsonsFromZip(buf).map((item) => item.text);
}

function parseCveV5Record(rawText) {
  let data;
  try {
    data = JSON.parse(rawText);
  } catch {
    return null;
  }
  const meta = data?.cveMetadata || {};
  const cveId = String(meta.cveId || '').trim().toUpperCase();
  if (!cveId.startsWith('CVE-')) return null;
  if (String(meta.state || 'PUBLISHED').toUpperCase() === 'REJECTED') return null;

  const cna = data?.containers?.cna || {};
  const adps = Array.isArray(data?.containers?.adp) ? data.containers.adp : [];
  const allMetrics = [...(Array.isArray(cna.metrics) ? cna.metrics : [])];
  for (const adp of adps) {
    if (Array.isArray(adp?.metrics)) allMetrics.push(...adp.metrics);
  }

  let cvssV3Score = null;
  let cvssV3Vector = null;
  let cvssV2Score = null;
  let cvssV2Vector = null;
  let rawSev = null;

  for (const m of allMetrics) {
    const v3 = m?.cvssV3_1 || m?.cvssV3_0 || m?.cvssV4_0;
    if (v3 && cvssV3Score === null && v3.baseScore !== undefined) {
      cvssV3Score = Number(v3.baseScore);
      cvssV3Vector = v3.vectorString || null;
      rawSev = v3.baseSeverity || rawSev;
    }
    if (m?.cvssV2_0 && cvssV2Score === null && m.cvssV2_0.baseScore !== undefined) {
      cvssV2Score = Number(m.cvssV2_0.baseScore);
      cvssV2Vector = m.cvssV2_0.vectorString || null;
      if (!rawSev) rawSev = m.cvssV2_0.baseSeverity || null;
    }
  }

  const descs = Array.isArray(cna.descriptions) ? cna.descriptions : [];
  const enDesc = descs.find((d) => String(d?.lang || '').toLowerCase().startsWith('en')) || descs[0];
  const description = String(enDesc?.value || '').replace(/\x00/g, '').trim();
  const title = String(cna.title || description.slice(0, 140) || cveId).replace(/\x00/g, '').trim().slice(0, 260);

  let cweId = null;
  let cweName = null;
  for (const pt of Array.isArray(cna.problemTypes) ? cna.problemTypes : []) {
    for (const d of Array.isArray(pt?.descriptions) ? pt.descriptions : []) {
      if (d?.cweId) {
        cweId = String(d.cweId).trim();
        cweName = String(d.description || '').trim().slice(0, 180);
        break;
      }
    }
    if (cweId) break;
  }

  const affected = Array.isArray(cna.affected) ? cna.affected : [];
  const firstAff = affected[0] || {};
  const vendor = String(firstAff.vendor || 'Unknown').trim().slice(0, 120) || 'Unknown';
  const product = String(firstAff.product || 'Unknown').trim().slice(0, 140) || 'Unknown';

  const pubRaw = String(meta.datePublished || meta.dateReserved || '').slice(0, 10);
  const updRaw = String(meta.dateUpdated || pubRaw || '').slice(0, 10);
  const todayStr = new Date().toISOString().slice(0, 10);
  const publishedDate = /^\d{4}-\d{2}-\d{2}$/.test(pubRaw) ? pubRaw : todayStr;
  const updatedDate = /^\d{4}-\d{2}-\d{2}$/.test(updRaw) ? updRaw : publishedDate;

  const severity = mapSeverity(cvssV3Score ?? cvssV2Score, rawSev, cweId, `${title} ${description}`);
  const state = cvssV3Score === null && cvssV2Score === null ? 'PRE_NVD' : 'PUBLISHED';
  const isRemote = cvssV3Vector?.includes('AV:N') || /remote/i.test(`${title} ${description}`) ? 1 : 0;

  const refs = (Array.isArray(cna.references) ? cna.references : [])
    .filter((r) => r?.url)
    .slice(0, 12)
    .map((r) => ({ url: r.url, tags: Array.isArray(r.tags) ? r.tags : [] }));
  const isSolvable = refs.some((r) => r.tags.some((t) => /patch|vendor-advisory|mitigation/i.test(String(t)))) ? 1 : 0;

  const avdId = cveId.replace(/^CVE-/, 'AVD-');
  return {
    cveId,
    avdId,
    title,
    description,
    severity,
    cvssV3Score,
    cvssV3Vector,
    cvssV2Score,
    cvssV2Vector,
    cweId,
    cweName,
    vendor,
    product,
    publishedDate,
    updatedDate,
    state,
    isSolvable,
    isRemote,
    refs,
  };
}

function listDatesBetween(startDateStr, endDateStr, maxDays = 14) {
  const days = [];
  const start = new Date(`${startDateStr}T00:00:00Z`);
  const end = new Date(`${endDateStr}T00:00:00Z`);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return days;
  const cur = new Date(start.getTime() + 86400_000); // start from maxDate + 1
  while (cur <= end) {
    days.push(cur.toISOString().slice(0, 10));
    cur.setUTCDate(cur.getUTCDate() + 1);
  }
  return days.slice(-maxDays);
}

function getGithubHeaders(extra = {}) {
  const headers = { 'User-Agent': 'AegisOps-Sync/1.0', ...extra };
  const token = String(process.env.GITHUB_TOKEN || '').trim();
  if (token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

function applyGithubMirror(url) {
  const prefix = String(process.env.GITHUB_PROXY_PREFIX || '').trim().replace(/\/+$/, '');
  if (!prefix) return url;
  if (/^https:\/\/(github\.com|raw\.githubusercontent\.com)\//i.test(url)) {
    return `${prefix}/${url}`;
  }
  return url;
}

function formatFetchError(err) {
  const code = err?.cause?.code || err?.name || '';
  const msg = err?.message || 'fetch failed';
  return code && !msg.includes(code) ? `${msg} (${code})` : msg;
}

export async function syncCveListV5Delta(sourceId = 'cvelistV5') {
  const { rows: maxRows } = await pool.query(`SELECT MAX(published_date) AS max_pub FROM vulnerabilities`);
  const maxPub = maxRows[0]?.max_pub || new Date(Date.now() - 86400_000 * 3).toISOString().slice(0, 10);
  const todayUtc = new Date().toISOString().slice(0, 10);
  const yesterdayUtc = new Date(Date.now() - 86400_000).toISOString().slice(0, 10);

  const zipUrls = [];
  const errors = [];
  const missingDays = listDatesBetween(maxPub, yesterdayUtc, 7);
  for (const day of missingDays) {
    zipUrls.push({
      label: `${day}_eod`,
      url: `https://github.com/CVEProject/cvelistV5/releases/download/cve_${day}_at_end_of_day/${day}_delta_CVEs_at_end_of_day.zip`,
    });
  }

  // Always fetch today's latest hourly delta release from GitHub Releases API
  try {
    const relRes = await fetch('https://api.github.com/repos/CVEProject/cvelistV5/releases/latest', {
      headers: getGithubHeaders({ Accept: 'application/vnd.github+json' }),
      signal: AbortSignal.timeout(15000),
    });
    if (relRes.ok) {
      const rel = await relRes.json();
      const deltaAsset = (rel.assets || []).find((a) => /delta_CVEs.*\.zip$/i.test(a.name || ''));
      if (deltaAsset?.browser_download_url) {
        zipUrls.push({ label: rel.tag_name || todayUtc, url: deltaAsset.browser_download_url });
      }
    } else {
      errors.push(`GitHub Releases API HTTP ${relRes.status}`);
    }
  } catch (err) {
    errors.push(`GitHub Releases API: ${formatFetchError(err)}`);
  }

  // Fallback: if zipUrls is empty (e.g., maxPub is today and Releases API failed), try yesterday EOD
  if (zipUrls.length === 0) {
    zipUrls.push({
      label: `${yesterdayUtc}_eod`,
      url: `https://github.com/CVEProject/cvelistV5/releases/download/cve_${yesterdayUtc}_at_end_of_day/${yesterdayUtc}_delta_CVEs_at_end_of_day.zip`,
    });
  }

  let fetched = 0;
  let upserted = 0;
  let successZips = 0;
  const processedLabels = [];

  for (const item of zipUrls) {
    const targetUrl = applyGithubMirror(item.url);
    try {
      const res = await fetch(targetUrl, {
        headers: getGithubHeaders(),
        redirect: 'follow',
        signal: AbortSignal.timeout(25000),
      });
      if (!res.ok) {
        errors.push(`${item.label}: HTTP ${res.status}`);
        continue;
      }
      const buf = Buffer.from(await res.arrayBuffer());
      const jsonTexts = extractCveJsonsFromZip(buf);
      successZips += 1;
      fetched += jsonTexts.length;
      processedLabels.push(`${item.label}(${jsonTexts.length})`);

      for (const raw of jsonTexts) {
        const rec = parseCveV5Record(raw);
        if (!rec) continue;
        await pool.query(
          `INSERT INTO vulnerabilities (
             cve_id, avd_id, title, description, severity,
             cvss_v3_score, cvss_v3_vector, cvss_v2_score, cvss_v2_vector,
             cwe_id, cwe_name, vendor, product,
             published_date, updated_date, state,
             is_solvable, is_remotely_exploitable, references_json, sources_json
           ) VALUES (
             $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19::jsonb,'["CVEProject/cvelistV5"]'::jsonb
           )
           ON CONFLICT (cve_id) DO UPDATE SET
             title = EXCLUDED.title,
             description = CASE WHEN length(EXCLUDED.description) > 0 THEN EXCLUDED.description ELSE vulnerabilities.description END,
             severity = CASE WHEN EXCLUDED.cvss_v3_score IS NOT NULL OR vulnerabilities.cvss_v3_score IS NULL THEN EXCLUDED.severity ELSE vulnerabilities.severity END,
             cvss_v3_score = COALESCE(EXCLUDED.cvss_v3_score, vulnerabilities.cvss_v3_score),
             cvss_v3_vector = COALESCE(EXCLUDED.cvss_v3_vector, vulnerabilities.cvss_v3_vector),
             cvss_v2_score = COALESCE(EXCLUDED.cvss_v2_score, vulnerabilities.cvss_v2_score),
             cvss_v2_vector = COALESCE(EXCLUDED.cvss_v2_vector, vulnerabilities.cvss_v2_vector),
             cwe_id = COALESCE(EXCLUDED.cwe_id, vulnerabilities.cwe_id),
             cwe_name = COALESCE(EXCLUDED.cwe_name, vulnerabilities.cwe_name),
             vendor = CASE WHEN EXCLUDED.vendor <> 'Unknown' THEN EXCLUDED.vendor ELSE vulnerabilities.vendor END,
             product = CASE WHEN EXCLUDED.product <> 'Unknown' THEN EXCLUDED.product ELSE vulnerabilities.product END,
             updated_date = GREATEST(vulnerabilities.updated_date, EXCLUDED.updated_date),
             state = CASE WHEN EXCLUDED.state = 'PUBLISHED' THEN 'PUBLISHED' ELSE vulnerabilities.state END,
             is_solvable = GREATEST(vulnerabilities.is_solvable, EXCLUDED.is_solvable),
             is_remotely_exploitable = GREATEST(vulnerabilities.is_remotely_exploitable, EXCLUDED.is_remotely_exploitable),
             references_json = CASE WHEN jsonb_array_length(EXCLUDED.references_json) > 0 THEN EXCLUDED.references_json ELSE vulnerabilities.references_json END`,
          [
            rec.cveId,
            rec.avdId,
            rec.title,
            rec.description,
            rec.severity,
            rec.cvssV3Score,
            rec.cvssV3Vector,
            rec.cvssV2Score,
            rec.cvssV2Vector,
            rec.cweId,
            rec.cweName,
            rec.vendor,
            rec.product,
            rec.publishedDate,
            rec.updatedDate,
            rec.state,
            rec.isSolvable,
            rec.isRemote,
            JSON.stringify(rec.refs),
          ]
        );
        upserted += 1;
      }
    } catch (err) {
      errors.push(`${item.label}: ${formatFetchError(err)}`);
    }
  }

  // Never swallow errors silently when zero delta ZIPs succeeded!
  if (successZips === 0 && errors.length > 0) {
    const mirrorHint = process.env.GITHUB_PROXY_PREFIX ? '' : '（境内云主机请在 .env 配置 GITHUB_PROXY_PREFIX 镜像加速或代理）';
    throw new Error(`cvelistV5 增量拉取失败：${errors.slice(0, 2).join(' | ')}${mirrorHint}`);
  }

  const { rows: cntRows } = await pool.query('SELECT COUNT(*)::int AS c FROM vulnerabilities');
  const totalCount = cntRows[0]?.c || 0;
  await pool.query(
    `UPDATE sync_sources SET last_sync_at = NOW(), status = 'SYNCED', record_count = $1 WHERE id = $2`,
    [totalCount, sourceId]
  );

  return {
    fetched,
    matched: upserted,
    message: `Live cvelistV5 Delta synced (${upserted} upserted from ${processedLabels.join(', ') || 'latest'}${errors.length ? `; 部分重试提示: ${errors[0]}` : ''})`,
  };
}

export const DEFAULT_SYNC_SOURCES = [
  {
    id: 'cvelistV5',
    name: 'CVEProject cvelistV5',
    category: '权威漏洞主库',
    sync_method: 'Git增量同步',
    source_url: 'https://github.com/CVEProject/cvelistV5/releases/latest',
    cron_expr: '0 */2 * * *',
    description: 'CVE 官方组织实时发布的 cvelistV5 每日/每小时增量漏洞库',
  },
  {
    id: 'cisa_kev',
    name: 'CISA KEV',
    category: '实战在野利用',
    sync_method: '静态JSON直链',
    source_url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    cron_expr: '0 */2 * * *',
    description: '美国 CISA 确认已在野积极利用的高危漏洞目录与勒索软件关联标记',
  },
  {
    id: 'first_epss',
    name: 'FIRST EPSS',
    category: '利用概率预测',
    sync_method: '静态CSV压缩包',
    source_url: 'https://epss.cyentia.com/epss_scores-current.csv.gz',
    cron_expr: '30 4 * * *',
    description: 'FIRST 组织每日发布的未来 30 天漏洞在野利用概率与百分位预测模型',
  },
  {
    id: 'exploit_db',
    name: 'Exploit-DB',
    category: '分层 PoC 证据 (Tier 2)',
    sync_method: '静态CSV直链',
    source_url: 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv',
    cron_expr: '0 5 * * *',
    description: '经过人工审核验证的武器化利用脚本与 EDB-ID 关联映射',
  },
  {
    id: 'poc_github',
    name: 'PoC-in-GitHub',
    category: '分层 PoC 证据 (Tier 3)',
    sync_method: 'GitHub增量API',
    source_url: 'https://github.com/nomi-sec/PoC-in-GitHub',
    cron_expr: '0 6 * * *',
    description: '实时拉取 PoC-in-GitHub 最新提交的新增 CVE PoC/EXP 仓库映射',
  },
  {
    id: 'osv',
    name: 'Google OSV',
    category: '精准版本区间',
    sync_method: '静态JSON直链',
    source_url: 'https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q',
    cron_expr: '0 3 * * *',
    description: '开源生态漏洞与精准受影响组件版本区间数据源',
  },
];

export async function ensureDefaultSyncSources() {
  for (const src of DEFAULT_SYNC_SOURCES) {
    await pool.query(
      `INSERT INTO sync_sources (id, name, category, sync_method, source_url, cron_expr, enabled, status, description)
       VALUES ($1, $2, $3, $4, $5, $6, TRUE, 'READY', $7)
       ON CONFLICT (id) DO NOTHING`,
      [src.id, src.name, src.category, src.sync_method, src.source_url, src.cron_expr, src.description]
    );
  }
}

export async function syncCisaKev(sourceId = 'cisa_kev', sourceUrl = '') {
  const url = sourceUrl && sourceUrl.startsWith('http')
    ? sourceUrl
    : 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
  const res = await fetch(url, {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; AegisOps/1.0)' },
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw new Error(`CISA KEV HTTP ${res.status}`);
  const data = await res.json();
  const vulns = data.vulnerabilities || [];

  let upserted = 0;
  for (const v of vulns) {
    if (!v.cveID || !String(v.cveID).startsWith('CVE-')) continue;
    const cveId = String(v.cveID).trim().toUpperCase();
    const avdId = cveId.replace('CVE-', 'AVD-');
    const title = String(v.vulnerabilityName || `${v.vendorProject || ''} ${v.product || ''} ${cveId}`).trim().slice(0, 300);
    const desc = String(v.shortDescription || v.requiredAction || title).slice(0, 4000);
    const vendor = String(v.vendorProject || 'Unknown').trim().slice(0, 120);
    const product = String(v.product || 'Unknown').trim().slice(0, 120);
    const pubDate = v.dateAdded || new Date().toISOString().slice(0, 10);
    const cweId = Array.isArray(v.cwes) && v.cwes[0] ? String(v.cwes[0]) : null;
    const ransomware = v.knownRansomwareCampaignUse || 'Unknown';
    const isRemote = /(remote|network|unauthenticated|rce|web|http|browser|server)/i.test(`${title} ${desc}`) ? 1 : 0;

    await pool.query(
      `INSERT INTO vulnerabilities (
         cve_id, avd_id, title, description, severity, cvss_v3_score, cwe_id, vendor, product,
         published_date, updated_date, state, is_solvable, is_remotely_exploitable,
         is_kev, kev_date_added, kev_due_date, kev_ransomware, exploit_maturity, has_public_exploit, references_json
       ) VALUES (
         $1,$2,$3,$4,'CRITICAL',9.0,$5,$6,$7,$8,$8,'PUBLISHED',1,$9,
         1,$10,$11,$12,'Exploited in Wild',1,'[]'::jsonb
       )
       ON CONFLICT (cve_id) DO UPDATE SET
         is_kev = 1,
         kev_date_added = EXCLUDED.kev_date_added,
         kev_due_date = EXCLUDED.kev_due_date,
         kev_ransomware = EXCLUDED.kev_ransomware,
         exploit_maturity = 'Exploited in Wild',
         has_public_exploit = 1,
         vendor = CASE WHEN vulnerabilities.vendor = 'Unknown' OR vulnerabilities.vendor IS NULL THEN EXCLUDED.vendor ELSE vulnerabilities.vendor END,
         product = CASE WHEN vulnerabilities.product = 'Unknown' OR vulnerabilities.product IS NULL THEN EXCLUDED.product ELSE vulnerabilities.product END`,
      [cveId, avdId, title, desc, cweId, vendor, product, pubDate, isRemote, v.dateAdded || null, v.dueDate || null, ransomware]
    );
    upserted++;
  }
  await pool.query(
    `UPDATE sync_sources SET last_sync_at = NOW(), status = 'SYNCED', record_count = $1 WHERE id = $2`,
    [upserted, sourceId]
  );
  return { fetched: vulns.length, matched: upserted, message: `Live CISA KEV synced (${vulns.length} fetched, ${upserted} upserted)` };
}

export async function syncFirstEpss(sourceId = 'first_epss', sourceUrl = '') {
  const url = sourceUrl && sourceUrl.startsWith('http')
    ? sourceUrl
    : 'https://epss.cyentia.com/epss_scores-current.csv.gz';
  const res = await fetch(url, {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; AegisOps/1.0)' },
    signal: AbortSignal.timeout(25000),
  });
  if (!res.ok) throw new Error(`FIRST EPSS HTTP ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  const csv = zlib.gunzipSync(buf).toString('utf8');
  const lines = csv.split('\n');

  // Pre-load existing CVE IDs in DB so we only run UPDATE for matching CVEs (100x faster!)
  const { rows: existingRows } = await pool.query('SELECT cve_id FROM vulnerabilities');
  const existingSet = new Set(existingRows.map((r) => r.cve_id));

  let fetched = 0;
  let matched = 0;
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith('cve,')) continue;
    const [cveId, epss, percentile] = line.split(',');
    if (!cveId || !cveId.startsWith('CVE-')) continue;
    fetched++;
    if (!existingSet.has(cveId)) continue;
    const r = await pool.query(
      `UPDATE vulnerabilities SET epss_score = $1, epss_percentile = $2 WHERE cve_id = $3`,
      [parseFloat(epss) || 0, parseFloat(percentile) || 0, cveId]
    );
    if (r.rowCount > 0) matched++;
  }
  await pool.query(
    `UPDATE sync_sources SET last_sync_at = NOW(), status = 'SYNCED', record_count = $1 WHERE id = $2`,
    [matched > 0 ? matched : fetched, sourceId]
  );
  return { fetched, matched, message: `Live FIRST EPSS synced (${fetched} fetched, ${matched} matched in DB)` };
}

export async function syncExploitDb(sourceId = 'exploit_db', sourceUrl = '') {
  const url = sourceUrl && sourceUrl.startsWith('http')
    ? sourceUrl
    : 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv';
  const res = await fetch(url, {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; AegisOps/1.0)' },
    signal: AbortSignal.timeout(25000),
  });
  if (!res.ok) throw new Error(`Exploit-DB HTTP ${res.status}`);
  const csv = await res.text();
  const lines = csv.split('\n');

  const { rows: existingRows } = await pool.query('SELECT cve_id FROM vulnerabilities');
  const existingSet = new Set(existingRows.map((r) => r.cve_id));

  let fetched = 0;
  let matched = 0;
  const matchedCves = new Set();
  const cveRe = /CVE-\d{4}-\d{4,7}/gi;
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const cves = line.match(cveRe);
    if (!cves) continue;
    fetched++;
    const cols = line.split(',');
    const edbId = String(cols[0] || '').replace(/"/g, '').trim();
    const title = String(cols[2] || '').replace(/^"|"$/g, '').slice(0, 240);
    const datePublished = String(cols[3] || '').replace(/"/g, '').trim();
    for (const rawCve of new Set(cves.map((c) => c.toUpperCase()))) {
      if (!existingSet.has(rawCve)) continue;
      matchedCves.add(rawCve);
      if (matched < 1500) {
        await pool.query(
          `INSERT INTO poc_evidences (cve_id, source, tier, ref_id, title, url, verified, created_at)
           SELECT $1, 'Exploit-DB', 2, $2, $3, $4, 1, $5
           WHERE NOT EXISTS (SELECT 1 FROM poc_evidences WHERE cve_id = $1 AND source = 'Exploit-DB' AND ref_id = $2)`,
          [rawCve, `EDB-${edbId}`, title || `Exploit-DB #${edbId}`, `https://www.exploit-db.com/exploits/${edbId}`, datePublished || new Date().toISOString().slice(0, 10)]
        );
      }
      matched++;
    }
  }
  if (matchedCves.size > 0) {
    await pool.query(
      `UPDATE vulnerabilities SET has_public_exploit = 1 WHERE cve_id = ANY($1::text[])`,
      [Array.from(matchedCves)]
    );
  }
  await pool.query(
    `UPDATE sync_sources SET last_sync_at = NOW(), status = 'SYNCED', record_count = $1 WHERE id = $2`,
    [matched > 0 ? matched : fetched, sourceId]
  );
  return { fetched, matched, message: `Live Exploit-DB synced (${fetched} CVE exploits fetched, ${matched} matched in DB)` };
}

async function syncGenericUrlSource(src) {
  const url = String(src.source_url || '').trim();
  if (!url || !url.startsWith('http')) {
    throw new Error('数据源 URL 无效');
  }
  const headers = { 'User-Agent': 'Mozilla/5.0 (compatible; AegisOps/1.0)', ...(src.headers_json || {}) };
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(15000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const text = await res.text();
  const cves = [...new Set((text.match(/CVE-\d{4}-\d{4,7}/gi) || []).map((c) => c.toUpperCase()))];
  let matched = 0;
  if (cves.length > 0) {
    const r = await pool.query(`SELECT COUNT(*)::int AS c FROM vulnerabilities WHERE cve_id = ANY($1::text[])`, [cves.slice(0, 5000)]);
    matched = r.rows[0]?.c || 0;
  }
  const count = cves.length > 0 ? cves.length : text.length > 0 ? 1 : 0;
  await pool.query(
    `UPDATE sync_sources SET last_sync_at = NOW(), status = 'SYNCED', record_count = $1 WHERE id = $2`,
    [count, src.id]
  );
  return {
    fetched: count,
    matched,
    message: `Live HTTP feed synced (${cves.length} CVE refs extracted, ${matched} matched in DB)`,
  };
}

async function syncPocInGithubFullZip(sourceId = 'poc_github') {
  const archiveUrl = applyGithubMirror('https://github.com/nomi-sec/PoC-in-GitHub/archive/refs/heads/master.zip');
  const res = await fetch(archiveUrl, {
    headers: getGithubHeaders(),
    redirect: 'follow',
    signal: AbortSignal.timeout(60000),
  });
  if (!res.ok) {
    throw new Error(`PoC-in-GitHub 全量归档包下载失败 HTTP ${res.status}（境内云主机请配置 GITHUB_PROXY_PREFIX）`);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  const entries = extractNamedCveJsonsFromZip(buf);

  const { rows: existingRows } = await pool.query('SELECT cve_id FROM vulnerabilities');
  const existingSet = new Set(existingRows.map((r) => r.cve_id));
  const { rows: existingPocs } = await pool.query(`SELECT cve_id, url FROM poc_evidences WHERE source = 'PoC-in-GitHub'`);
  const existingUrlSet = new Set(existingPocs.map((r) => `${r.cve_id}|${r.url}`));

  let fetchedRepos = 0;
  let insertedRepos = 0;
  const matchedCves = new Set();
  const batch = [];

  const flushBatch = async () => {
    if (batch.length === 0) return;
    const cveIds = [];
    const refIds = [];
    const titles = [];
    const urls = [];
    const starsArr = [];
    const dates = [];
    for (const row of batch) {
      cveIds.push(row.cveId);
      refIds.push(row.refId);
      titles.push(row.title);
      urls.push(row.url);
      starsArr.push(row.stars);
      dates.push(row.createdAt);
    }
    await pool.query(
      `INSERT INTO poc_evidences (cve_id, source, tier, ref_id, title, url, stars, verified, created_at)
       SELECT cve_id, 'PoC-in-GitHub', 3, ref_id, title, url, stars, 0, created_at
       FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::int[], $6::text[])
         AS t(cve_id, ref_id, title, url, stars, created_at)`,
      [cveIds, refIds, titles, urls, starsArr, dates]
    );
    insertedRepos += batch.length;
    batch.length = 0;
  };

  for (const entry of entries) {
    const m = entry.fileName.match(/(CVE-\d{4}-\d{4,7})\.json$/i);
    if (!m) continue;
    const cveId = m[1].toUpperCase();
    let repos;
    try {
      repos = JSON.parse(entry.text);
    } catch {
      continue;
    }
    if (!Array.isArray(repos)) continue;
    for (const repo of repos) {
      fetchedRepos += 1;
      const repoUrl = String(repo.html_url || '').trim();
      if (!repoUrl) continue;
      if (!existingSet.has(cveId)) continue;
      const dedupKey = `${cveId}|${repoUrl}`;
      if (existingUrlSet.has(dedupKey)) {
        matchedCves.add(cveId);
        continue;
      }
      existingUrlSet.add(dedupKey);
      matchedCves.add(cveId);
      batch.push({
        cveId,
        refId: String(repo.full_name || repo.name || repo.id || '').slice(0, 120),
        title: String(repo.description || repo.full_name || cveId).slice(0, 240),
        url: repoUrl,
        stars: Number(repo.stargazers_count) || 0,
        createdAt: String(repo.created_at || new Date().toISOString()).slice(0, 10),
      });
      if (batch.length >= 500) {
        await flushBatch();
      }
    }
  }
  await flushBatch();

  if (matchedCves.size > 0) {
    await pool.query(`UPDATE vulnerabilities SET has_public_exploit = 1 WHERE cve_id = ANY($1::text[])`, [Array.from(matchedCves)]);
  }
  const { rows: pocCnt } = await pool.query(`SELECT COUNT(*)::int AS c FROM poc_evidences WHERE source = 'PoC-in-GitHub'`);
  const totalPoc = pocCnt[0]?.c || insertedRepos;
  await pool.query(
    `UPDATE sync_sources SET last_sync_at = NOW(), status = 'SYNCED', record_count = $1 WHERE id = $2`,
    [totalPoc > 0 ? totalPoc : fetchedRepos, sourceId]
  );

  return {
    fetched: fetchedRepos,
    matched: totalPoc,
    message: `全量归档包同步完成（解析 ${entries.length} 个 CVE 文件 / ${fetchedRepos} 条 PoC，当前库内已关联 ${totalPoc} 条，本次新增 ${insertedRepos} 条）`,
  };
}

export async function syncPocInGithub(sourceId = 'poc_github', mode = 'auto') {
  // Auto-select full master.zip archive on fresh deploy (< 1000 PoC records in DB) or when mode === 'full'
  if (mode === 'full') {
    return syncPocInGithubFullZip(sourceId);
  }
  if (mode === 'auto') {
    const { rows } = await pool.query(`SELECT COUNT(*)::int AS c FROM poc_evidences WHERE source = 'PoC-in-GitHub'`);
    if ((rows[0]?.c || 0) < 1000) {
      return syncPocInGithubFullZip(sourceId);
    }
  }
  // Incremental online sync via GitHub Commits API -> fetch recently added/updated CVE-*.json via raw/mirror
  const commitsRes = await fetch('https://api.github.com/repos/nomi-sec/PoC-in-GitHub/commits?per_page=10', {
    headers: getGithubHeaders({ Accept: 'application/vnd.github+json' }),
    signal: AbortSignal.timeout(15000),
  });
  if (!commitsRes.ok) {
    throw new Error(`PoC-in-GitHub Commits API HTTP ${commitsRes.status}${commitsRes.status === 403 ? '（GitHub API 限流，可在 .env 配置 GITHUB_TOKEN）' : ''}`);
  }
  const commits = await commitsRes.json();
  if (!Array.isArray(commits) || commits.length === 0) {
    throw new Error('PoC-in-GitHub 未返回提交列表');
  }

  const cveFiles = new Set();
  for (const c of commits.slice(0, 6)) {
    if (!c.url) continue;
    const detailRes = await fetch(c.url, {
      headers: getGithubHeaders({ Accept: 'application/vnd.github+json' }),
      signal: AbortSignal.timeout(12000),
    });
    if (!detailRes.ok) continue;
    const detail = await detailRes.json();
    for (const f of detail.files || []) {
      const fname = String(f.filename || '');
      if (/^\d{4}\/CVE-\d{4}-\d{4,7}\.json$/i.test(fname)) {
        cveFiles.add(fname);
      }
    }
    if (cveFiles.size >= 40) break;
  }

  const { rows: existingRows } = await pool.query('SELECT cve_id FROM vulnerabilities');
  const existingSet = new Set(existingRows.map((r) => r.cve_id));

  let fetchedRepos = 0;
  let matchedRepos = 0;
  const matchedCves = new Set();
  const errors = [];

  for (const relPath of Array.from(cveFiles).slice(0, 40)) {
    const cveId = relPath.split('/').pop().replace(/\.json$/i, '').toUpperCase();
    const rawUrl = applyGithubMirror(`https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/${relPath}`);
    try {
      const r = await fetch(rawUrl, { headers: getGithubHeaders(), signal: AbortSignal.timeout(12000) });
      if (!r.ok) {
        errors.push(`${cveId}: HTTP ${r.status}`);
        continue;
      }
      const repos = await r.json();
      if (!Array.isArray(repos)) continue;
      for (const repo of repos.slice(0, 10)) {
        fetchedRepos += 1;
        if (!existingSet.has(cveId)) continue;
        const repoUrl = String(repo.html_url || '').trim();
        if (!repoUrl) continue;
        const refId = String(repo.full_name || repo.name || repo.id || '').slice(0, 120);
        const title = String(repo.description || repo.full_name || cveId).slice(0, 240);
        const stars = Number(repo.stargazers_count) || 0;
        const createdAt = String(repo.created_at || new Date().toISOString()).slice(0, 10);
        await pool.query(
          `INSERT INTO poc_evidences (cve_id, source, tier, ref_id, title, url, stars, verified, created_at)
           SELECT $1, 'PoC-in-GitHub', 3, $2, $3, $4, $5, 0, $6
           WHERE NOT EXISTS (SELECT 1 FROM poc_evidences WHERE cve_id = $1 AND source = 'PoC-in-GitHub' AND url = $4)`,
          [cveId, refId, title, repoUrl, stars, createdAt]
        );
        matchedCves.add(cveId);
        matchedRepos += 1;
      }
    } catch (err) {
      errors.push(`${cveId}: ${formatFetchError(err)}`);
    }
  }

  if (fetchedRepos === 0 && errors.length > 0) {
    throw new Error(`PoC-in-GitHub 原始内容拉取失败：${errors.slice(0, 2).join(' | ')}（可在 .env 配置 GITHUB_PROXY_PREFIX）`);
  }

  if (matchedCves.size > 0) {
    await pool.query(`UPDATE vulnerabilities SET has_public_exploit = 1 WHERE cve_id = ANY($1::text[])`, [Array.from(matchedCves)]);
  }
  const { rows: pocCnt } = await pool.query(`SELECT COUNT(*)::int AS c FROM poc_evidences WHERE source = 'PoC-in-GitHub'`);
  const totalPoc = pocCnt[0]?.c || matchedRepos;
  await pool.query(
    `UPDATE sync_sources SET last_sync_at = NOW(), status = 'SYNCED', record_count = $1 WHERE id = $2`,
    [totalPoc > 0 ? totalPoc : fetchedRepos, sourceId]
  );

  return {
    fetched: fetchedRepos,
    matched: matchedRepos,
    message: `Live PoC-in-GitHub 增量同步完成（扫描 ${cveFiles.size} 个近期 CVE 文件，获取 ${fetchedRepos} 个 PoC，入库匹配 ${matchedRepos} 个）`,
  };
}

export async function triggerSync(sourceId = 'all', options = {}) {
  const mode = options.mode === 'full' ? 'full' : options.mode === 'incremental' ? 'incremental' : 'auto';
  await ensureDefaultSyncSources();
  const { rows: allSources } =
    sourceId === 'all'
      ? await pool.query('SELECT * FROM sync_sources WHERE enabled = TRUE ORDER BY created_at ASC')
      : await pool.query('SELECT * FROM sync_sources WHERE id = $1', [sourceId]);

  const results = [];

  for (const src of allSources) {
    const start = Date.now();
    const urlLow = String(src.source_url || '').toLowerCase();
    const nameLow = String(src.name || '').toLowerCase();
    try {
      let info;
      if (src.id === 'cvelistV5' || urlLow.includes('cvelistv5') || nameLow.includes('cvelist')) {
        info = await syncCveListV5Delta(src.id);
      } else if (src.id === 'cisa_kev' || urlLow.includes('known_exploited_vulnerabilities') || nameLow.includes('cisa kev')) {
        info = await syncCisaKev(src.id, src.source_url);
      } else if (src.id === 'first_epss' || urlLow.includes('epss_scores') || nameLow.includes('epss')) {
        info = await syncFirstEpss(src.id, src.source_url);
      } else if (src.id === 'exploit_db' || urlLow.includes('files_exploits.csv') || nameLow.includes('exploit-db')) {
        info = await syncExploitDb(src.id, src.source_url);
      } else if (src.id === 'poc_github' || urlLow.includes('poc-in-github') || nameLow.includes('poc-in-github')) {
        info = await syncPocInGithub(src.id, mode);
      } else {
        info = await syncGenericUrlSource(src);
      }
      const duration = Date.now() - start;
      await pool.query(
        `INSERT INTO sync_logs (source_id, status, fetched_count, matched_count, message, duration_ms)
         VALUES ($1, 'SUCCESS', $2, $3, $4, $5)`,
        [src.id, info.fetched, info.matched, info.message, duration]
      );
      results.push({ id: src.id, status: 'SYNCED', ...info, durationMs: duration });
    } catch (err) {
      const duration = Date.now() - start;
      const reason = err?.cause?.code ? `${err.message} (${err.cause.code})` : err.message;
      await pool.query(`UPDATE sync_sources SET last_sync_at = NOW(), status = 'LOCAL_CACHE' WHERE id = $1`, [src.id]);
      await pool.query(
        `INSERT INTO sync_logs (source_id, status, fetched_count, matched_count, message, duration_ms)
         VALUES ($1, 'LOCAL_CACHE', 0, 0, $2, $3)`,
        [src.id, `拉取失败（保留本地缓存）: ${reason}`, duration]
      );
      results.push({ id: src.id, status: 'LOCAL_CACHE', note: reason, durationMs: duration });
    }
  }

  return { syncedAt: new Date().toISOString(), results };
}
