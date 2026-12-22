const HIGH_RISK_PORTS = new Set([21, 22, 23, 445, 1433, 1521, 2375, 2376, 3306, 3389, 5432, 6379, 9200, 11211, 27017]);
const EDR_API_URL = (process.env.EDR_API_URL || 'http://edr:8088').replace(/\/+$/, '');

function badRequest(message) {
  const err = new Error(message);
  err.status = 400;
  return err;
}

function normalizeCategory(val, fallback = 'vuln') {
  const v = String(val || '').trim().toLowerCase();
  if (v === 'vuln' || v === 'vulns' || v === 'vulnerability') return 'vuln';
  if (v === 'port_acl' || v === 'ports_acl' || v === 'port' || v === 'acl') return 'port_acl';
  if (v === 'weak_pass' || v === 'weak_password' || v === 'weakpass' || v === 'auth') return 'weak_pass';
  if (v === 'config_baseline' || v === 'baseline' || v === 'config') return 'config_baseline';
  return fallback;
}

function normalizeSeverity(val, fallback = 'high') {
  const s = String(val || '').trim().toLowerCase();
  if (/crit|严重|超危|紧急|p0|s级/.test(s)) return 'critical';
  if (/high|高危|高|p1/.test(s)) return 'high';
  if (/low|低危|低|info|提示|p3/.test(s)) return 'low';
  if (/med|中危|中|warn|p2/.test(s)) return 'medium';
  return fallback;
}

function normalizeScope(val, fallback = 'internal') {
  const s = String(val || '').trim().toLowerCase();
  if (/internet|public|ext|wan|公网|外网|外部/.test(s)) return 'internet';
  return fallback;
}

function normalizeAssetType(val, fallback = 'host') {
  const s = String(val || '').trim().toLowerCase();
  if (/code|repo|git|sast|source|代码|仓库|源码/.test(s)) return 'code_repo';
  if (/db|database|mysql|postgres|redis|mongo|oracle|sqlserver|数据库/.test(s)) return 'database';
  if (/container|docker|k8s|pod|image|容器/.test(s)) return 'container';
  if (/web|http|site|url|domain|api|网站/.test(s)) return 'web';
  return fallback;
}

function inferPortSeverity(portStr) {
  const p = Number(String(portStr || '').replace(/[^\d]/g, ''));
  if ([23, 445, 2375, 6379, 27017, 9200, 11211].includes(p)) return 'critical';
  if (HIGH_RISK_PORTS.has(p)) return 'high';
  return 'medium';
}

function parseCsvLines(text) {
  const lines = String(text || '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .filter((l) => l.trim().length > 0);
  if (lines.length < 2) return [];

  const splitRow = (line) => {
    const cells = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          cur += '"';
          i += 1;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === ',' && !inQuotes) {
        cells.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    cells.push(cur.trim());
    return cells;
  };

  const headers = splitRow(lines[0]).map((h) => h.replace(/^\uFEFF/, '').trim());
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = splitRow(lines[i]);
    const obj = {};
    for (let j = 0; j < headers.length; j++) {
      if (headers[j]) obj[headers[j]] = cols[j] ?? '';
    }
    rows.push(obj);
  }
  return rows;
}

function parseNmapXml(xmlText) {
  const findings = [];
  const hostBlocks = String(xmlText || '').match(/<host[\s>][\s\S]*?<\/host>/gi) || [];
  for (const block of hostBlocks) {
    const addrMatch = block.match(/<address[^>]*addr="([^"]+)"[^>]*addrtype="ipv4"/i) || block.match(/<address[^>]*addr="([^"]+)"/i);
    const ip = addrMatch ? addrMatch[1] : '';
    const hnMatch = block.match(/<hostname[^>]*name="([^"]+)"/i);
    const hostname = hnMatch ? hnMatch[1] : ip || 'nmap-host';

    const portBlocks = block.match(/<port[\s>][\s\S]*?<\/port>/gi) || [];
    for (const pb of portBlocks) {
      if (!/<state[^>]*state="open"/i.test(pb)) continue;
      const protoMatch = pb.match(/protocol="([^"]+)"/i);
      const portMatch = pb.match(/portid="([^"]+)"/i);
      if (!portMatch) continue;
      const port = portMatch[1];
      const protocol = protoMatch ? protoMatch[1] : 'tcp';
      const svcName = (pb.match(/<service[^>]*name="([^"]*)"/i) || [])[1] || '';
      const svcProd = (pb.match(/<service[^>]*product="([^"]*)"/i) || [])[1] || '';
      const svcVer = (pb.match(/<service[^>]*version="([^"]*)"/i) || [])[1] || '';
      const desc = [svcName, svcProd, svcVer].filter(Boolean).join(' ').trim() || `Open ${protocol.toUpperCase()} port`;
      const isPublic = ip && !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|127\.)/.test(ip);
      findings.push({
        asset_name: hostname,
        asset_ip: ip,
        asset_type: /mysql|postgres|redis|mongo|oracle|ms-sql/i.test(svcName) ? 'database' : /http|ssl/i.test(svcName) ? 'web' : 'host',
        scope: isPublic ? 'internet' : 'internal',
        port,
        protocol,
        service_name: svcName || desc,
        acl_policy: isPublic ? '0.0.0.0/0 公网放行（需收敛）' : '内网开放（建议校验安全组ACL）',
        title: `开放端口 ${port}/${protocol} (${svcName || 'unknown'})`,
        severity: inferPortSeverity(port),
        detail: `Nmap 探测发现 ${ip || hostname}:${port} (${desc}) 处于 open 状态`,
        remediation: '核查防火墙/安全组 ACL，非必要端口限制为最小来源网段白名单。',
      });
    }
  }
  return findings;
}

function normRecordKey(k) {
  return String(k || '').trim().toLowerCase().replace(/[\s_.-]+/g, '');
}

function pickAlias(obj, aliases) {
  if (!obj || typeof obj !== 'object') return '';
  const map = new Map();
  for (const [k, v] of Object.entries(obj)) {
    const nk = normRecordKey(k);
    if (!map.has(nk) && v !== undefined && v !== null && v !== '') map.set(nk, v);
  }
  for (const a of aliases) {
    const hit = map.get(normRecordKey(a));
    if (hit !== undefined && hit !== null && hit !== '') return hit;
  }
  return '';
}

function mapGenericRecord(raw, category, defaultScanner) {
  // Nuclei format
  if (raw && raw.info && (raw['template-id'] || raw['matched-at'])) {
    const info = raw.info || {};
    const cveArr = info.classification?.['cve-id'];
    const cveId = Array.isArray(cveArr) ? String(cveArr[0] || '') : String(cveArr || '');
    const target = String(raw.host || raw['matched-at'] || 'unknown');
    return {
      asset_name: target,
      asset_ip: String(raw.ip || ''),
      asset_type: /^https?:\/\//i.test(target) ? 'web' : 'host',
      scope: /10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|127\./.test(String(raw.ip || target)) ? 'internal' : 'internet',
      port: String(raw.port || ''),
      protocol: String(raw.type || 'http'),
      service_name: String(raw.matcher_name || ''),
      acl_policy: '',
      username: '',
      cve_id: cveId,
      title: String(info.name || raw['template-id'] || cveId || 'Nuclei Finding'),
      severity: normalizeSeverity(info.severity, 'high'),
      detail: String(info.description || raw['matched-at'] || ''),
      remediation: String(info.remediation || ''),
      scanner_name: defaultScanner || 'Nuclei',
      raw_json: raw,
    };
  }

  const assetName = String(
    pickAlias(raw, ['asset_name', 'asset', 'hostname', 'host', 'target', 'name', 'instance', '资产', '关联资产', '主机', '主机名', '目标', '资产名称']) ||
      pickAlias(raw, ['asset_ip', 'ip', 'ip_address', 'address', 'IP']) ||
      'unknown-asset'
  ).trim();
  const assetIp = String(pickAlias(raw, ['asset_ip', 'ip', 'ip_address', 'private_ip', 'address', '资产IP', '内网IP', 'IP地址']) || '').trim();
  const port = String(pickAlias(raw, ['port', 'portid', 'open_port', '端口', '开放端口']) || '').trim();
  const protocol = String(pickAlias(raw, ['protocol', 'proto', '协议']) || 'tcp').trim().toLowerCase();
  const serviceName = String(pickAlias(raw, ['service_name', 'service', 'domain', 'app', 'product', '检查域', '服务', '组件', '应用']) || '').trim();
  const aclPolicy = String(pickAlias(raw, ['acl_policy', 'acl', 'policy', 'rule', 'firewall_rule', 'plane', '基线分类', 'ACL策略', '策略', '访问控制']) || '').trim();
  const username = String(pickAlias(raw, ['username', 'user', 'account', 'login', '账号', '用户名', '弱口令账号']) || '').trim();
  const cveId = String(pickAlias(raw, ['cve_id', 'cve', 'VulnerabilityID', 'vul_id', 'CVE编号', '编号']) || '').trim();
  const cweRaw = pickAlias(raw, ['cwe_id', 'cwe', 'CWE编号', '缺陷类型']);
  const cweId = String(Array.isArray(cweRaw) ? cweRaw[0] || '' : cweRaw || '').trim();
  const ruleId = String(pickAlias(raw, ['rule_id', 'check_id', 'rule', 'ruleid', '规则ID', '规则编号']) || '').trim();
  const repoName = String(pickAlias(raw, ['repo_name', 'repo', 'repository', 'project', 'project_name', '代码仓库', '仓库', '项目', '应用名']) || '').trim();
  const filePath = String(pickAlias(raw, ['file_path', 'filepath', 'file', 'path', 'component', '文件路径', '代码路径', '文件']) || '').trim();
  const lineNumber = Math.max(0, Number(pickAlias(raw, ['line_number', 'line', 'start_line', 'lineno', '行号']) || 0) || 0);
  const language = String(pickAlias(raw, ['language', 'lang', '语言']) || '').trim();
  const codeSnippet = String(pickAlias(raw, ['code_snippet', 'snippet', 'lines', 'code', '代码片段', '缺陷代码']) || '').trim().slice(0, 1200);
  const rawTitle = pickAlias(raw, ['title', 'vuln_name', 'baseline_item', 'name', 'issue', 'finding', 'message', 'Title', '基线项', '基线名称', '漏洞名称', '漏洞', '标题', '风险项', '问题']);
  const title = String(
    rawTitle ||
      (category === 'weak_pass'
        ? `弱口令风险 ${serviceName || port || ''} (${username || 'default'})`.trim()
        : category === 'port_acl'
        ? `高危端口/ACL暴露 :${port || '-'} ${serviceName}`.trim()
        : category === 'config_baseline'
        ? `配置基线异常 ${serviceName || assetName}`.trim()
        : cveId || ruleId || '安全漏洞发现')
  ).trim();
  const rawSev = pickAlias(raw, ['severity', 'level', 'risk', 'Severity', '等级', '风险等级', '严重程度']);
  const severity = rawSev ? normalizeSeverity(rawSev, 'high') : category === 'port_acl' ? inferPortSeverity(port) : 'high';
  const scope = normalizeScope(pickAlias(raw, ['scope', 'exposure', 'network', '位置', '网络范围', '暴露面']), 'internal');
  const explicitAssetType = pickAlias(raw, ['asset_type', 'type', '资产类型']);
  const assetType = explicitAssetType
    ? normalizeAssetType(explicitAssetType, 'host')
    : filePath || repoName
    ? 'code_repo'
    : 'host';
  const detail = String(pickAlias(raw, ['detail', 'description', 'desc', 'evidence', 'Description', '问题描述', '描述', '详情', '证据']) || '').trim();
  const remediation = String(pickAlias(raw, ['remediation', 'recommendation', 'solution', 'fix', 'advice', 'FixedVersion', '修复建议', '整改建议']) || '').trim();
  const externalKey = String(pickAlias(raw, ['external_key', 'fingerprint']) || '').trim();

  return {
    asset_name: assetName === 'unknown-asset' && repoName ? repoName : assetName,
    asset_ip: assetIp,
    asset_type: assetType,
    scope,
    port,
    protocol,
    service_name: serviceName,
    acl_policy: aclPolicy,
    username,
    cve_id: cveId,
    cwe_id: cweId,
    rule_id: ruleId,
    repo_name: repoName,
    file_path: filePath,
    line_number: lineNumber,
    language,
    code_snippet: codeSnippet,
    external_key: externalKey,
    title,
    severity,
    detail,
    remediation,
    scanner_name: String(raw.scanner_name || defaultScanner || 'Scanner'),
    raw_json: raw,
  };
}

function mapSarifSeverity(level, ruleProps = {}) {
  const secScore = Number(ruleProps['security-severity'] || 0);
  if (secScore >= 9.0) return 'critical';
  if (secScore >= 7.0) return 'high';
  if (secScore >= 4.0) return 'medium';
  const l = String(level || '').toLowerCase();
  if (l === 'error') return 'high';
  if (l === 'warning') return 'medium';
  if (l === 'note') return 'low';
  return 'medium';
}

function unwrapJsonFindings(parsed, category, scannerName) {
  // SARIF 2.1.0 JSON (CodeQL / Semgrep SARIF / Checkmarx / Fortify / Snyk / GitHub Code Scanning)
  if (parsed && Array.isArray(parsed.runs)) {
    const out = [];
    for (const run of parsed.runs) {
      const driver = run?.tool?.driver || {};
      const toolName = String(scannerName || driver.name || 'SARIF Scanner');
      const rulesMap = new Map();
      for (const rule of driver.rules || []) {
        if (rule?.id) rulesMap.set(String(rule.id), rule);
      }
      for (const res of run?.results || []) {
        const rid = String(res.ruleId || '');
        const ruleMeta = rulesMap.get(rid) || {};
        const props = ruleMeta.properties || {};
        const tags = Array.isArray(props.tags) ? props.tags : [];
        const cweTag = tags.find((t) => /cwe[-_ ]?\d+/i.test(String(t))) || '';
        const cweMatch = String(cweTag || res.message?.text || '').match(/CWE-\d+/i);
        const loc = res?.locations?.[0]?.physicalLocation || {};
        const uri = String(loc?.artifactLocation?.uri || '');
        const lineNum = Number(loc?.region?.startLine || 0) || 0;
        const snippet = String(loc?.region?.snippet?.text || '').slice(0, 1200);
        const repoGuess = uri.includes('/') ? uri.split('/')[0] : 'code-repo';
        out.push({
          asset_name: repoGuess,
          asset_ip: '',
          asset_type: 'code_repo',
          scope: 'internal',
          port: '',
          protocol: '',
          service_name: toolName,
          acl_policy: '',
          username: '',
          cve_id: '',
          cwe_id: cweMatch ? cweMatch[0].toUpperCase() : '',
          rule_id: rid,
          repo_name: String(res.properties?.repo_name || repoGuess),
          file_path: uri,
          line_number: lineNum,
          language: String(res.properties?.language || ''),
          code_snippet: snippet,
          external_key: '',
          title: String(ruleMeta.shortDescription?.text || res.message?.text || rid || 'SARIF Code Finding').slice(0, 240),
          severity: mapSarifSeverity(res.level, props),
          detail: String(res.message?.text || ruleMeta.fullDescription?.text || ''),
          remediation: String(ruleMeta.help?.text || '请参考规则建议修复源码缺陷并复测'),
          scanner_name: toolName,
          raw_json: res,
        });
      }
    }
    return { items: out, formatDetected: 'SARIF 2.1.0 JSON' };
  }

  // Semgrep native JSON: { results: [{ check_id, path, start, extra }] }
  if (parsed && Array.isArray(parsed.results) && parsed.results.some((r) => r && r.check_id && r.path)) {
    const out = parsed.results.map((r) => {
      const extra = r.extra || {};
      const meta = extra.metadata || {};
      const cweVal = Array.isArray(meta.cwe) ? meta.cwe[0] : meta.cwe || '';
      const cweMatch = String(cweVal || '').match(/CWE-\d+/i);
      const sevRaw = String(extra.severity || 'WARNING').toUpperCase();
      const severity = sevRaw === 'ERROR' ? 'high' : sevRaw === 'WARNING' ? 'medium' : sevRaw === 'INFO' ? 'low' : normalizeSeverity(sevRaw, 'high');
      const pathStr = String(r.path || '');
      const repoGuess = pathStr.includes('/') ? pathStr.split('/')[0] : 'semgrep-repo';
      return {
        asset_name: String(meta.repo || repoGuess),
        asset_ip: '',
        asset_type: 'code_repo',
        scope: 'internal',
        port: '',
        protocol: '',
        service_name: 'Semgrep',
        acl_policy: '',
        username: '',
        cve_id: '',
        cwe_id: cweMatch ? cweMatch[0].toUpperCase() : '',
        rule_id: String(r.check_id || ''),
        repo_name: String(meta.repo || repoGuess),
        file_path: pathStr,
        line_number: Number(r.start?.line || 0) || 0,
        language: String(meta.technology?.[0] || ''),
        code_snippet: String(extra.lines || '').slice(0, 1200),
        external_key: '',
        title: String(extra.message || r.check_id || 'Semgrep Finding').slice(0, 240),
        severity,
        detail: String(extra.message || ''),
        remediation: String(meta.fix || '按 Semgrep 规则指引修复存在风险的代码段'),
        scanner_name: scannerName || 'Semgrep',
        raw_json: r,
      };
    });
    return { items: out, formatDetected: 'Semgrep JSON' };
  }

  // SonarQube JSON: { issues: [{ rule, severity, component, project, message, line }] }
  if (parsed && Array.isArray(parsed.issues) && parsed.issues.some((i) => i && (i.rule || i.component))) {
    const out = parsed.issues.map((i) => {
      const sRaw = String(i.severity || 'MAJOR').toUpperCase();
      const severity = sRaw === 'BLOCKER' || sRaw === 'CRITICAL' ? 'critical' : sRaw === 'MAJOR' ? 'high' : sRaw === 'MINOR' ? 'medium' : 'low';
      const comp = String(i.component || '');
      const filePart = comp.includes(':') ? comp.split(':').slice(1).join(':') : comp;
      const proj = String(i.project || (comp.includes(':') ? comp.split(':')[0] : 'sonarqube-project'));
      return {
        asset_name: proj,
        asset_ip: '',
        asset_type: 'code_repo',
        scope: 'internal',
        port: '',
        protocol: '',
        service_name: 'SonarQube',
        acl_policy: '',
        username: '',
        cve_id: '',
        cwe_id: '',
        rule_id: String(i.rule || ''),
        repo_name: proj,
        file_path: filePart,
        line_number: Number(i.line || i.textRange?.startLine || 0) || 0,
        language: '',
        code_snippet: '',
        external_key: '',
        title: String(i.message || i.rule || 'SonarQube Issue').slice(0, 240),
        severity,
        detail: `${i.type || 'VULNERABILITY'} · ${i.message || ''}`,
        remediation: '请参照 SonarQube 规则修复代码并重新扫描验证',
        scanner_name: scannerName || 'SonarQube',
        raw_json: i,
      };
    });
    return { items: out, formatDetected: 'SonarQube JSON' };
  }

  // Trivy JSON: { Results: [{ Target, Vulnerabilities: [...] }] }
  if (parsed && Array.isArray(parsed.Results)) {
    const out = [];
    for (const res of parsed.Results) {
      const target = String(res.Target || 'trivy-target');
      for (const v of res.Vulnerabilities || []) {
        out.push({
          asset_name: target,
          asset_ip: '',
          asset_type: res.Class === 'os-pkgs' ? 'host' : 'container',
          scope: 'internal',
          port: '',
          protocol: '',
          service_name: String(v.PkgName || ''),
          acl_policy: '',
          username: '',
          cve_id: String(v.VulnerabilityID || ''),
          title: String(v.Title || `${v.VulnerabilityID || ''} ${v.PkgName || ''}`.trim()),
          severity: normalizeSeverity(v.Severity, 'high'),
          detail: String(v.Description || `${v.PkgName || ''} ${v.InstalledVersion || ''}`),
          remediation: v.FixedVersion ? `升级 ${v.PkgName} 至 ${v.FixedVersion}` : '参考官方安全公告修复',
          scanner_name: scannerName || 'Trivy',
          raw_json: v,
        });
      }
    }
    return { items: out, formatDetected: 'Trivy JSON' };
  }

  let list = [];
  let formatDetected = 'JSON';
  if (Array.isArray(parsed)) {
    list = parsed;
    formatDetected = 'JSON Array';
  } else if (parsed && typeof parsed === 'object') {
    for (const k of ['items', 'findings', 'vulnerabilities', 'results', 'data', 'hosts', 'records']) {
      if (Array.isArray(parsed[k])) {
        list = parsed[k];
        formatDetected = `JSON (${k})`;
        break;
      }
    }
    if (!list.length) {
      list = [parsed];
      formatDetected = 'JSON Object';
    }
  }
  return {
    items: list.map((r) => mapGenericRecord(r, category, scannerName)),
    formatDetected,
  };
}

export async function syncEdrVulnsToUnifiedTable(pool) {
  let edrItems = [];
  try {
    const res = await fetch(`${EDR_API_URL}/api/vulns?type=all`, { signal: AbortSignal.timeout(4500) });
    if (!res.ok) return { synced: 0, ok: false };
    const data = await res.json();
    edrItems = Array.isArray(data?.items) ? data.items : Array.isArray(data?.vulns) ? data.vulns : Array.isArray(data) ? data : [];
  } catch {
    return { synced: 0, ok: false };
  }
  let synced = 0;
  for (const v of edrItems.slice(0, 500)) {
    const rid = String(v.rule_id || v.id || '').trim();
    if (!rid) continue;
    const extKey = `edr:${rid}`;
    const cve = String(v.cve || (Array.isArray(v.cves) ? v.cves[0] : '') || '').trim();
    const assetType = normalizeAssetType(v.asset_type, 'host');
    const sev = normalizeSeverity(v.severity, 'high');
    const status = v.status === 'fixed' ? 'fixed' : v.status === 'ignored' ? 'ignored' : 'open';
    const hostLabel = String(v.hostname || v.host || (v.affected_hosts ? `${v.affected_hosts} 台主机` : 'EDR 纳管资产'));
    await pool.query(
      `INSERT INTO attack_surface_findings
         (id, category, source_type, scanner_name, asset_name, asset_ip, asset_type, scope, port, protocol, service_name, acl_policy, username, cve_id, cwe_id, rule_id, repo_name, file_path, line_number, language, code_snippet, external_key, title, severity, status, detail, remediation, raw_json)
       VALUES ($1,'vuln','edr','AegisOps EDR',$2,$3,$4,'internal','','',$5,'','',$6,'',$7,'','',0,'','',$8,$9,$10,$11,$12,$13,$14::jsonb)
       ON CONFLICT (external_key) WHERE external_key <> '' DO UPDATE SET
         asset_name = EXCLUDED.asset_name,
         asset_type = EXCLUDED.asset_type,
         service_name = EXCLUDED.service_name,
         cve_id = EXCLUDED.cve_id,
         title = EXCLUDED.title,
         severity = EXCLUDED.severity,
         detail = EXCLUDED.detail,
         raw_json = EXCLUDED.raw_json`,
      [
        `asf_edr_${rid.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48)}`,
        hostLabel,
        String(v.ip || ''),
        assetType,
        String(v.product || v.component || v.package || ''),
        cve,
        rid,
        extKey,
        String(v.title || v.name || rid),
        sev,
        status,
        String(v.description || v.detail || ''),
        String(v.remediation || (v.fixable ? '支持通过 Ansible 一键修复' : '请核对组件版本并升级安全补丁')),
        JSON.stringify(v),
      ]
    );
    synced += 1;
  }
  return { synced, ok: true };
}

export async function listAttackSurfaceFindings(pool, { category = '', status = '', source_type = '', asset_type = '', q = '' } = {}) {
  const clauses = [];
  const params = [];
  if (category && category !== 'all') {
    params.push(normalizeCategory(category));
    clauses.push(`category = $${params.length}`);
  }
  if (status && status !== 'all') {
    params.push(String(status).trim().toLowerCase());
    clauses.push(`status = $${params.length}`);
  }
  if (source_type && source_type !== 'all') {
    params.push(String(source_type).trim().toLowerCase());
    clauses.push(`source_type = $${params.length}`);
  }
  if (asset_type && asset_type !== 'all') {
    params.push(normalizeAssetType(asset_type, 'host'));
    clauses.push(`asset_type = $${params.length}`);
  }
  if (q && q.trim()) {
    params.push(`%${q.trim().toLowerCase()}%`);
    clauses.push(
      `(LOWER(title) LIKE $${params.length} OR LOWER(cve_id) LIKE $${params.length} OR LOWER(cwe_id) LIKE $${params.length} OR LOWER(asset_name) LIKE $${params.length} OR LOWER(file_path) LIKE $${params.length} OR LOWER(repo_name) LIKE $${params.length} OR LOWER(rule_id) LIKE $${params.length})`
    );
  }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const { rows } = await pool.query(
    `SELECT * FROM attack_surface_findings ${where} ORDER BY created_at DESC LIMIT 500`,
    params
  );
  const [{ rows: countRows }, { rows: vulnSrcRows }] = await Promise.all([
    pool.query(
      `SELECT category, COUNT(*)::int AS total, COUNT(*) FILTER (WHERE status = 'open')::int AS open_cnt
       FROM attack_surface_findings GROUP BY category`
    ),
    pool.query(
      `SELECT source_type, COUNT(*)::int AS cnt, COUNT(*) FILTER (WHERE status = 'open')::int AS open_cnt
       FROM attack_surface_findings WHERE category = 'vuln' GROUP BY source_type`
    ),
  ]);
  const counts = {
    vuln: { total: 0, open: 0 },
    port_acl: { total: 0, open: 0 },
    weak_pass: { total: 0, open: 0 },
    config_baseline: { total: 0, open: 0 },
  };
  for (const r of countRows) {
    if (counts[r.category]) counts[r.category] = { total: r.total, open: r.open_cnt };
  }
  const vulnBySource = {
    edr: 0,
    scanner_api: 0,
    code_audit_api: 0,
    manual_upload: 0,
  };
  for (const r of vulnSrcRows) {
    if (vulnBySource[r.source_type] !== undefined) vulnBySource[r.source_type] = r.cnt;
  }
  return { items: rows, counts, vulnBySource };
}

export async function ingestAttackSurfaceFindings(pool, payload) {
  const category = normalizeCategory(payload?.category, 'vuln');
  const sourceType = ['manual_upload', 'edr', 'code_audit_api', 'scanner_api'].includes(String(payload?.source_type || ''))
    ? String(payload.source_type)
    : 'scanner_api';
  const scannerName = String(
    payload?.scanner_name ||
      (sourceType === 'code_audit_api' ? '代码审计工具' : sourceType === 'manual_upload' ? '手工报告' : '扫描工具接口')
  ).trim();
  const fmtReq = String(payload?.format || 'auto').trim().toLowerCase();

  let normalized = [];
  let formatDetected = 'JSON';

  if (Array.isArray(payload?.items) && payload.items.length > 0) {
    normalized = payload.items.map((r) => mapGenericRecord(r, category, scannerName));
    formatDetected = 'API JSON Array';
  } else if (typeof payload?.content === 'string' && payload.content.trim()) {
    const rawText = payload.content.trim();
    if (fmtReq === 'nmap_xml' || rawText.startsWith('<?xml') || rawText.includes('<nmaprun')) {
      normalized = parseNmapXml(rawText).map((r) => ({ ...r, scanner_name: scannerName || 'Nmap XML', raw_json: r }));
      formatDetected = 'Nmap XML';
    } else if (fmtReq === 'csv' || (!rawText.startsWith('{') && !rawText.startsWith('[') && rawText.includes(',') && rawText.includes('\n'))) {
      const csvRows = parseCsvLines(rawText);
      normalized = csvRows.map((r) => mapGenericRecord(r, category, scannerName));
      formatDetected = 'CSV Report';
    } else {
      try {
        const parsed = JSON.parse(rawText);
        const res = unwrapJsonFindings(parsed, category, scannerName);
        normalized = res.items;
        formatDetected = res.formatDetected;
      } catch {
        // Fallback: try JSONL (e.g. Nuclei CLI output)
        const lines = rawText.split('\n').map((l) => l.trim()).filter(Boolean);
        const parsedLines = [];
        for (const l of lines) {
          try {
            parsedLines.push(JSON.parse(l));
          } catch {
            // skip invalid lines
          }
        }
        if (parsedLines.length > 0) {
          normalized = parsedLines.map((r) => mapGenericRecord(r, category, scannerName));
          formatDetected = 'JSONL (Nuclei/Scanner)';
        } else {
          throw badRequest('无法解析上传内容，请提供有效的 JSON、JSONL、CSV 或 Nmap XML');
        }
      }
    }
  } else {
    throw badRequest('请提供待接入的 items 数组或报告文本 content');
  }

  if (normalized.length === 0) {
    throw badRequest('报告未解析出有效风险记录');
  }

  const inserted = [];
  for (const item of normalized.slice(0, 500)) {
    const id = `asf_${category}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const finalAssetType =
      payload?.default_asset_type === 'code_repo' || item.file_path || item.repo_name
        ? item.asset_type && item.asset_type !== 'host'
          ? item.asset_type
          : 'code_repo'
        : item.asset_type || 'host';
    const { rows } = await pool.query(
      `INSERT INTO attack_surface_findings
         (id, category, source_type, scanner_name, asset_name, asset_ip, asset_type, scope, port, protocol, service_name, acl_policy, username, cve_id, cwe_id, rule_id, repo_name, file_path, line_number, language, code_snippet, external_key, title, severity, status, detail, remediation, raw_json)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,'open',$25,$26,$27::jsonb)
       RETURNING *`,
      [
        id,
        category,
        sourceType,
        item.scanner_name || scannerName,
        item.asset_name || item.repo_name || 'unknown',
        item.asset_ip || '',
        finalAssetType,
        item.scope || 'internal',
        item.port || '',
        item.protocol || 'tcp',
        item.service_name || '',
        item.acl_policy || '',
        item.username || '',
        item.cve_id || '',
        item.cwe_id || '',
        item.rule_id || '',
        item.repo_name || '',
        item.file_path || '',
        Number(item.line_number || 0) || 0,
        item.language || '',
        item.code_snippet || '',
        item.external_key || '',
        item.title || '安全风险发现',
        item.severity || 'high',
        item.detail || '',
        item.remediation || '',
        JSON.stringify(item.raw_json || {}),
      ]
    );
    inserted.push(rows[0]);
  }

  return { ok: true, ingested: inserted.length, formatDetected, items: inserted };
}

export async function updateAttackSurfaceFindingStatus(pool, id, status) {
  const clean = ['open', 'fixed', 'ignored'].includes(String(status || '').toLowerCase())
    ? String(status).toLowerCase()
    : 'open';
  const { rows } = await pool.query(
    `UPDATE attack_surface_findings SET status = $1 WHERE id = $2 RETURNING *`,
    [clean, id]
  );
  return rows[0] || null;
}

export async function deleteAttackSurfaceFinding(pool, id) {
  const { rowCount } = await pool.query(`DELETE FROM attack_surface_findings WHERE id = $1`, [id]);
  return rowCount > 0;
}
