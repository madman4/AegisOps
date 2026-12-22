import crypto from 'node:crypto';
import { pool } from '../db.js';
import { assertSafeOutboundUrl, decryptSecret } from './securityGuard.js';

const RULE_TYPE_LABELS = {
  nuclei: 'Nuclei 无害化资产检测模板 (YAML)',
  waf_modsec: 'WAF / ModSecurity 边界防护规则',
  suricata: 'Suricata / Snort IDS 流量检测规则',
  python_audit: 'Python 自动化资产合规巡检脚本',
  sigma: 'Sigma SIEM 日志检测规则 (YAML)',
};

function buildDefensiveFallback({ cve, ruleType, inputPoc }) {
  const cveId = cve?.cve_id || 'CVE-CUSTOM-0001';
  const product = cve?.product || 'Target Application';
  const vendor = cve?.vendor || 'Vendor';
  const cweId = cve?.cwe_id || 'CWE-20';
  const severity = (cve?.severity || 'HIGH').toLowerCase();
  const safeSlug = cveId.replace(/[^A-Za-z0-9]/g, '');
  const numericSid = 9000000 + (parseInt(safeSlug.replace(/\D/g, '').slice(-6), 10) || 100001);

  // Extract path hint from inputPoc or title if present
  const pathMatch = (inputPoc || cve?.title || '').match(/(\/[a-zA-Z0-9_\-/.]{3,60})/);
  const endpointPath = pathMatch ? pathMatch[1] : '/api/v1/status';

  switch (ruleType) {
    case 'waf_modsec':
      return {
        title: `${cveId} — ModSecurity / Nginx WAF 虚拟补丁防护规则`,
        code: `# =============================================================
# ModSecurity v3 / OWASP CRS 边界防护规则
# 针对漏洞: ${cveId} (${vendor} ${product} - ${cweId})
# 防护策略: 拦截异常请求路径特征与高危注入载荷，实现虚拟补丁保护
# =============================================================

SecRule REQUEST_URI "@beginsWith ${endpointPath}" \\
    "id:${numericSid},\\
     phase:1,\\
     deny,\\
     status:403,\\
     log,\\
     auditlog,\\
     msg:'[AegisOps WAF] Blocked suspected ${cveId} probing on ${product}',\\
     tag:'${cveId}',\\
     tag:'${cweId}',\\
     severity:'${severity.toUpperCase()}',\\
     chain"
    SecRule ARGS|REQUEST_HEADERS|REQUEST_BODY "@rx (?:\\.\\./|;|\\|\\||\\$\\(|x-middleware-subrequest|java\\.lang\\.Runtime)" \\
        "t:none,t:urlDecodeUni,t:lowercase"

# Nginx 辅助限流与访问控制建议:
# location ^~ ${endpointPath} {
#     allow 10.0.0.0/8;
#     deny all;
# }`,
        explanation: `该 ModSecurity 链式规则在 Phase 1 请求头/参数解析阶段监控 ${endpointPath} 入口，阻断目录穿越、命令分隔符及已知异常请求头，可在正式版本升级前为 ${vendor} ${product} 提供零停机虚拟补丁。`,
      };

    case 'suricata':
      return {
        title: `${cveId} — Suricata IDS/IPS 异常流量检测规则`,
        code: `# =============================================================
# Suricata 7.x / Snort 3 流量侧检测规则
# 针对漏洞: ${cveId} (${vendor} ${product} - ${cweId})
# =============================================================

alert http $EXTERNAL_NET any -> $HOME_NET any (
    msg:"VULNHUB EXPLOIT-ATTEMPT ${cveId} ${vendor} ${product} Suspicious Request";
    flow:established,to_server;
    http.uri; content:"${endpointPath}"; nocase;
    pcre:"/(\\.\\.\\/|%2e%2e|%3b|\\$\\(|x-middleware-subrequest)/i";
    reference:cve,${cveId};
    classtype:attempted-admin;
    sid:${numericSid};
    rev:1;
    metadata:affected_product ${product.replace(/\s+/g, '_')}, severity ${severity}, created_at 2026_12_10;
)`,
        explanation: `部署至 Suricata / Zeek 旁路流量探针后，可实时告警外部网络针对 ${endpointPath} 发起的异常探测与利用流量，建议结合防火墙策略联动封禁源 IP。`,
      };

    case 'sigma':
      return {
        title: `${cveId} — Sigma SIEM 日志检测规则`,
        code: `title: Potential ${cveId} Exploitation Activity Against ${vendor} ${product}
id: ${crypto.randomUUID()}
status: experimental
description: Detects suspicious HTTP access log patterns associated with ${cveId} (${cweId}) targeting ${product}.
references:
  - https://nvd.nist.gov/vuln/detail/${cveId}
author: AegisOps AI Defense Studio
date: 2026/12/10
tags:
  - attack.initial_access
  - attack.t1190
  - cve.${cveId.toLowerCase()}
logsource:
  category: webserver
detection:
  selection_path:
    cs-uri-stem|contains:
      - '${endpointPath}'
  selection_anomaly:
    sc-status:
      - 200
      - 500
  condition: selection_path and selection_anomaly
falsepositives:
  - Legitimate internal administrative health checks
level: ${severity === 'critical' ? 'critical' : 'high'}`,
        explanation: `该 Sigma 规则可直接转换为 Splunk / Elasticsearch / QRadar / 阿里云 SLS 查询语句，用于在 Web 访问日志与网关日志中回溯排查针对 ${cveId} 的历史探测行为。`,
      };

    case 'python_audit':
      return {
        title: `${cveId} — Python 资产版本与暴露面无害化巡检脚本`,
        code: `#!/usr/bin/env python3
"""
AegisOps 资产合规与暴露面无害化巡检脚本
目标漏洞: ${cveId} (${vendor} ${product})
检查方式: 仅发送只读 HEAD/GET 请求识别响应头与版本号，不执行任何破坏性操作。
"""
import argparse
import sys
import urllib.request
import urllib.error

def check_target(base_url: str, timeout: int = 6) -> dict:
    url = base_url.rstrip("/") + "${endpointPath}"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "AegisOps-Compliance-Audit/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            server = resp.headers.get("Server", "Unknown")
            powered = resp.headers.get("X-Powered-By", "")
            return {
                "target": url,
                "status": resp.status,
                "server": server,
                "x_powered_by": powered,
                "exposed": resp.status in (200, 401, 403),
                "advice": "发现受关注端点暴露，请核对组件版本是否已升级至官方安全补丁。",
            }
    except urllib.error.HTTPError as e:
        return {"target": url, "status": e.code, "exposed": e.code in (401, 403), "advice": "端点返回受限状态码，建议二次核对内网策略。"}
    except Exception as exc:
        return {"target": url, "status": 0, "exposed": False, "error": str(exc)}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Safe exposure audit for ${cveId}")
    parser.add_argument("-u", "--url", required=True, help="Target base URL, e.g. https://app.example.com")
    args = parser.parse_args()
    result = check_target(args.url)
    print(result)
    sys.exit(0)
`,
        explanation: `无害化只读巡检脚本，仅验证 ${endpointPath} 暴露状态与服务指纹，适合批量纳入 CMDB / DevSecOps 资产合规巡检流水线。`,
      };

    case 'nuclei':
    default:
      return {
        title: `${cveId} — Nuclei 无害化指纹与暴露面检测模板`,
        code: `id: ${cveId.toLowerCase()}-safe-detect

info:
  name: ${vendor} ${product} - ${cveId} Safe Exposure Check
  author: vulnhub-ai-studio
  severity: ${severity}
  description: |
    Non-destructive exposure and version fingerprint check for ${cveId} (${cweId}).
  classification:
    cve-id: ${cveId}
    cwe-id: ${cweId}
  tags: cve,${cveId.toLowerCase()},${vendor.toLowerCase().replace(/\s+/g, '-')},exposure,safe-check

http:
  - method: GET
    path:
      - "{{BaseURL}}${endpointPath}"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
          - 401
          - 403
      - type: word
        part: header
        words:
          - "${product.split(' ')[0]}"
        case-insensitive: true`,
        explanation: `该 Nuclei 模板采用只读 GET 请求与响应头指纹匹配机制，安全无害地定位暴露在公网或内网中的 ${vendor} ${product} 实例，便于资产测绘与应急收敛。`,
      };
  }
}

export async function generateSecurityRule({
  cveId,
  aiChannelId,
  ruleType = 'waf_modsec',
  inputPoc = '',
  forceRegenerate = false,
}) {
  const normalizedCveId = cveId ? String(cveId).trim().toUpperCase() : null;

  // Smart PostgreSQL cache hit: reuse existing generated rule for (cve_id, rule_type) unless forceRegenerate or custom inputPoc is given
  if (normalizedCveId && !forceRegenerate && !inputPoc.trim()) {
    const { rows: existing } = await pool.query(
      `SELECT * FROM ai_generated_rules
       WHERE cve_id = $1 AND rule_type = $2
       ORDER BY created_at DESC LIMIT 1`,
      [normalizedCveId, ruleType]
    );
    if (existing.length > 0) {
      return { ...existing[0], reused: true };
    }
  }

  let cve = null;
  if (normalizedCveId) {
    const { rows } = await pool.query('SELECT * FROM vulnerabilities WHERE cve_id = $1', [normalizedCveId]);
    cve = rows[0] || null;
  }

  let channel = null;
  if (aiChannelId) {
    const { rows } = await pool.query('SELECT * FROM ai_channels WHERE id = $1', [aiChannelId]);
    channel = rows[0] || null;
  } else {
    const { rows } = await pool.query('SELECT * FROM ai_channels WHERE is_default = TRUE AND enabled = TRUE LIMIT 1');
    channel = rows[0] || null;
  }

  let mode = 'builtin_engine';
  let result = null;

  // Attempt live OpenAI-compatible LLM call when API key is provided (or Ollama local endpoint)
  const plainKey = decryptSecret(channel?.api_key || '').trim();
  const canCallLive =
    channel &&
    channel.enabled &&
    channel.base_url &&
    (plainKey.length > 0 || channel.provider === 'ollama');

  if (canCallLive) {
    try {
      await assertSafeOutboundUrl(channel.base_url, { allowOllamaLocal: channel.provider === 'ollama' });
      const systemPrompt =
        'You are a senior defensive security engineer. Given vulnerability metadata and an optional technical advisory/PoC snippet, generate ONLY defensive detection, WAF virtual-patching, IDS, SIEM, or non-destructive compliance audit rules/scripts. Never output weaponized exploit payloads. Return strictly valid JSON with keys: "title", "code", "explanation".';
      const userPrompt = JSON.stringify({
        targetRuleType: RULE_TYPE_LABELS[ruleType] || ruleType,
        cve: cve
          ? {
              cve_id: cve.cve_id,
              title: cve.title,
              severity: cve.severity,
              cvss_v3: cve.cvss_v3_score,
              cwe: `${cve.cwe_id} ${cve.cwe_name}`,
              vendor: cve.vendor,
              product: cve.product,
              description: cve.description,
            }
          : { cve_id: cveId || 'CUSTOM' },
        referencePocOrAdvisory: inputPoc.slice(0, 2000),
      });

      const endpoint = `${channel.base_url.replace(/\/+$/, '')}/chat/completions`;
      const headers = { 'Content-Type': 'application/json' };
      if (plainKey) {
        headers.Authorization = `Bearer ${plainKey}`;
      }

      const res = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: channel.model_name,
          temperature: channel.temperature ?? 0.2,
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userPrompt },
          ],
          response_format: { type: 'json_object' },
        }),
        signal: AbortSignal.timeout(25000),
      });

      if (res.ok) {
        const data = await res.json();
        const content = data?.choices?.[0]?.message?.content;
        if (content) {
          const parsed = JSON.parse(content);
          if (parsed.code) {
            result = {
              title: parsed.title || `${cveId || 'Custom'} — ${RULE_TYPE_LABELS[ruleType] || ruleType}`,
              code: parsed.code,
              explanation: parsed.explanation || '由已配置的 AI 通道实时生成。',
            };
            mode = 'live_ai';
          }
        }
      }
    } catch (err) {
      console.log(`[AI Engine] Live provider call failed, using builtin defensive synthesizer: ${err.message}`);
    }
  }

  if (!result) {
    result = buildDefensiveFallback({ cve, ruleType, inputPoc });
  }

  const ruleId = `rule_${Date.now()}_${Math.floor(Math.random() * 1000)}`;
  const { rows: inserted } = await pool.query(
    `INSERT INTO ai_generated_rules (id, cve_id, ai_channel_id, rule_type, title, input_poc, generated_code, explanation, mode)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
     RETURNING *`,
    [
      ruleId,
      cve?.cve_id || cveId || null,
      channel?.id || null,
      ruleType,
      result.title,
      inputPoc || null,
      result.code,
      result.explanation,
      mode,
    ]
  );

  return inserted[0];
}

// =========================================================================
// Pure-Node Deterministic Rule Syntax Validator & Dry-Run Payload Simulator
// =========================================================================
function checkBalancedQuotes(text) {
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === '"') inDouble = !inDouble;
  }
  return !inDouble;
}

function stripCommentsLines(code, commentPrefix = '#') {
  return code
    .split(/\r?\n/)
    .filter((line) => !line.trim().startsWith(commentPrefix))
    .join('\n');
}

function checkBalancedDelimiters(text, stringMode = 'none') {
  const stack = [];
  const pairs = { '(': ')', '[': ']', '{': '}' };
  const closers = new Set([')', ']', '}']);
  let i = 0;
  let quote = null;
  let triple = false;
  const ignoreComments = stringMode === 'python' || stringMode === 'double';
  const ignoreDouble = stringMode === 'python' || stringMode === 'double';
  const ignoreSingle = stringMode === 'python';

  while (i < text.length) {
    const ch = text[i];
    const next3 = text.slice(i, i + 3);

    if (ignoreComments && !quote && ch === '#') {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (triple && next3 === quote.repeat(3)) {
        quote = null;
        triple = false;
        i += 3;
        continue;
      }
      if (!triple && ch === quote) {
        quote = null;
      }
      i++;
      continue;
    }
    if (ignoreSingle && (next3 === '"""' || next3 === "'''")) {
      quote = next3[0];
      triple = true;
      i += 3;
      continue;
    }
    if ((ignoreDouble && ch === '"') || (ignoreSingle && ch === "'")) {
      quote = ch;
      triple = false;
      i++;
      continue;
    }
    if (pairs[ch]) {
      stack.push(pairs[ch]);
    } else if (closers.has(ch)) {
      if (stack.length === 0 || stack[stack.length - 1] !== ch) {
        return { ok: false, reason: `存在未匹配的闭合符号 "${ch}"` };
      }
      stack.pop();
    }
    i++;
  }

  if (quote) {
    return { ok: false, reason: `存在未闭合的字符串引号 (${triple ? quote.repeat(3) : quote})` };
  }
  if (stack.length > 0) {
    return { ok: false, reason: `存在未闭合的括号，缺少 "${stack[stack.length - 1]}"` };
  }
  return { ok: true };
}

function unescapeSuricataContent(raw) {
  // Convert Suricata hex pipe blocks like |2e 2e 2f| into literal bytes for dry-run matching
  return raw.replace(/\|([0-9a-fA-F\s]+)\|/g, (_m, hex) => {
    const bytes = hex.trim().split(/\s+/).filter(Boolean);
    return bytes
      .map((b) => {
        const val = parseInt(b, 16);
        return Number.isNaN(val) ? '' : String.fromCharCode(val);
      })
      .join('');
  });
}

function validateWafModsec(code, samplePayload) {
  const checks = [];
  const errors = [];
  const warnings = [];
  const active = stripCommentsLines(code, '#');

  // 1. SecRule directive
  const secRuleMatches = active.match(/^\s*SecRule\s+/gim) || [];
  if (secRuleMatches.length > 0) {
    checks.push({ name: 'SecRule 指令声明', status: 'pass', detail: `检测到 ${secRuleMatches.length} 条 SecRule 指令` });
  } else {
    checks.push({ name: 'SecRule 指令声明', status: 'fail', detail: '未找到有效的 SecRule 指令' });
    errors.push('缺少 SecRule 指令');
  }

  // 2. Numeric rule ID
  const idMatch = active.match(/\bid\s*:\s*(\d+)/i);
  if (idMatch) {
    checks.push({ name: '规则 ID 唯一性字段', status: 'pass', detail: `id:${idMatch[1]}` });
  } else {
    checks.push({ name: '规则 ID 唯一性字段', status: 'fail', detail: '缺少必填的数值型 id:<digits> 动作' });
    errors.push('缺少 id:<数字> 字段');
  }

  // 3. Phase check
  const phaseMatch = active.match(/\bphase\s*:\s*([1-5])/i);
  if (phaseMatch) {
    checks.push({ name: '处理阶段 (phase)', status: 'pass', detail: `phase:${phaseMatch[1]}` });
  } else {
    checks.push({ name: '处理阶段 (phase)', status: 'warn', detail: '建议显式声明 phase:1~5（默认 phase:2）' });
    warnings.push('未显式指定 phase');
  }

  // 4. Disruptive action
  const actionMatch = active.match(/\b(deny|block|drop|pass|redirect|allow)\b/i);
  if (actionMatch) {
    checks.push({ name: '处置动作 (action)', status: 'pass', detail: `动作: ${actionMatch[1].toLowerCase()}` });
  } else {
    checks.push({ name: '处置动作 (action)', status: 'fail', detail: '缺少 deny/block/drop/pass/redirect 处置动作' });
    errors.push('缺少处置动作');
  }

  // 5. Quote balance & line continuation
  const quotesOk = checkBalancedQuotes(active);
  if (quotesOk) {
    checks.push({ name: '双引号闭合检查', status: 'pass', detail: '所有动作串与算子引号均成对闭合' });
  } else {
    checks.push({ name: '双引号闭合检查', status: 'fail', detail: '检测到未闭合的双引号 "' });
    errors.push('双引号未闭合');
  }

  const badContinuation = /\\\s+\n/.test(active);
  if (badContinuation) {
    checks.push({ name: '续行反斜杠格式', status: 'warn', detail: '反斜杠后存在多余空格，部分 ModSecurity 解析器可能报错' });
    warnings.push('续行符后存在尾随空格');
  }

  // 6. Operator extraction & regex compilation
  const opRe = /"(?:@(rx|contains|beginsWith|endsWith|streq)\s+((?:\\.|[^"\\])*))"/gi;
  const operators = [];
  let m;
  let regexFailCount = 0;
  while ((m = opRe.exec(active)) !== null) {
    const op = m[1].toLowerCase();
    const rawVal = m[2].replace(/\\"/g, '"');
    if (op === 'rx') {
      try {
        const re = new RegExp(rawVal, 'i');
        operators.push({ op, raw: rawVal, regex: re });
      } catch (err) {
        regexFailCount++;
        errors.push(`@rx 正则语法错误: ${err.message}`);
      }
    } else {
      operators.push({ op, raw: rawVal });
    }
  }

  if (regexFailCount > 0) {
    checks.push({ name: '正则算子 (@rx) 编译', status: 'fail', detail: `${regexFailCount} 条正则表达式编译失败` });
  } else if (operators.length > 0) {
    checks.push({ name: '算子与正则编译', status: 'pass', detail: `成功解析并编译 ${operators.length} 个检测算子` });
  } else {
    checks.push({ name: '算子与正则编译', status: 'warn', detail: '未提取到 @rx/@contains/@beginsWith 算子' });
    warnings.push('未提取到可模拟的检测算子');
  }

  // 7. Dry-run simulation
  const isChained = /\bchain\b/i.test(active);
  const sample = String(samplePayload || '');
  const matchedPatterns = [];
  let decodedSample = sample;
  try {
    decodedSample = decodeURIComponent(sample.replace(/\+/g, ' '));
  } catch {
    decodedSample = sample;
  }
  const haystack = `${sample}\n${decodedSample}`;

  if (sample.trim() && operators.length > 0) {
    for (const op of operators) {
      const valLower = op.raw.toLowerCase();
      let hit = false;
      if (op.op === 'rx' && op.regex) hit = op.regex.test(haystack);
      else if (op.op === 'contains') hit = haystack.toLowerCase().includes(valLower);
      else if (op.op === 'beginswith') hit = haystack.toLowerCase().includes(valLower);
      else if (op.op === 'endswith') hit = haystack.toLowerCase().trimEnd().endsWith(valLower);
      else if (op.op === 'streq') hit = sample.trim().toLowerCase() === valLower;
      if (hit) matchedPatterns.push(`@${op.op} ${op.raw}`);
    }
  }

  const matched = isChained && operators.length > 1
    ? matchedPatterns.length === operators.length
    : matchedPatterns.length > 0;

  let verdict = '未提供测试样本，仅完成静态语法检查';
  if (sample.trim()) {
    if (matched) {
      verdict = isChained && operators.length > 1
        ? `命中全部 ${operators.length} 个链式算子，预计触发拦截 (BLOCK/403)`
        : `命中 ${matchedPatterns.length} 个检测算子，预计触发拦截 (BLOCK/403)`;
    } else if (matchedPatterns.length > 0 && isChained) {
      verdict = `仅命中 ${matchedPatterns.length}/${operators.length} 个链式算子，未同时满足全部条件，不会阻断`;
    } else {
      verdict = '未命中任何检测算子，该样本将放行 (PASS)';
    }
  }

  return {
    checks,
    errors,
    warnings,
    simulation: {
      ran: Boolean(sample.trim()),
      matched,
      verdict,
      matched_patterns: matchedPatterns,
      tested_patterns: operators.length,
    },
  };
}

function validateSuricata(code, samplePayload) {
  const checks = [];
  const errors = [];
  const warnings = [];
  const active = stripCommentsLines(code, '#');

  const headerRe = /^\s*(alert|drop|reject|pass)\s+(http|tcp|udp|tls|dns|ip|icmp|ssh|smb|ftp|smtp)\s+\S+\s+\S+\s*(->|<>)\s*\S+\s+\S+\s*\(/im;
  if (headerRe.test(active)) {
    checks.push({ name: '规则头与五元组结构', status: 'pass', detail: '包含有效的动作、协议与流向 (五元组)' });
  } else {
    checks.push({ name: '规则头与五元组结构', status: 'fail', detail: '未匹配 alert/drop/reject <proto> <src> <port> -> <dst> <port> (...)' });
    errors.push('Suricata 规则头格式无效');
  }

  const parenCheck = checkBalancedDelimiters(active, 'double');
  if (parenCheck.ok) {
    checks.push({ name: '规则选项括号闭合', status: 'pass', detail: '选项区括号成对闭合' });
  } else {
    checks.push({ name: '规则选项括号闭合', status: 'fail', detail: parenCheck.reason });
    errors.push(parenCheck.reason);
  }

  const hasMsg = /\bmsg\s*:\s*"[^"]+"\s*;/.test(active);
  const sidMatch = active.match(/\bsid\s*:\s*(\d+)\s*;/);
  const revMatch = active.match(/\brev\s*:\s*(\d+)\s*;/);

  if (hasMsg) checks.push({ name: '告警消息 (msg)', status: 'pass', detail: '已声明 msg 描述' });
  else {
    checks.push({ name: '告警消息 (msg)', status: 'fail', detail: '缺少 msg:"..."; 选项' });
    errors.push('缺少 msg 选项');
  }

  if (sidMatch && revMatch) {
    checks.push({ name: '签名编号与版本 (sid/rev)', status: 'pass', detail: `sid:${sidMatch[1]}, rev:${revMatch[1]}` });
  } else {
    checks.push({ name: '签名编号与版本 (sid/rev)', status: 'fail', detail: '缺少必填的 sid:<digits>; 或 rev:<digits>;' });
    if (!sidMatch) errors.push('缺少 sid 选项');
    if (!revMatch) errors.push('缺少 rev 选项');
  }

  // Extract content:"..." and pcre:"/.../flags"
  const patterns = [];
  let pcreErrors = 0;
  const contentRe = /\bcontent\s*:\s*"((?:\\.|[^"\\])*)"\s*;(?:\s*nocase\s*;)?/gi;
  let cm;
  while ((cm = contentRe.exec(active)) !== null) {
    const raw = unescapeSuricataContent(cm[1]);
    const nocase = /nocase\s*;/i.test(cm[0]);
    patterns.push({ type: 'content', raw: cm[1], literal: raw, nocase });
  }

  const pcreRe = /\bpcre\s*:\s*"\/((?:\\.|[^"\\])*)\/([imsxAGDSU]*)"\s*;/gi;
  let pm;
  while ((pm = pcreRe.exec(active)) !== null) {
    const flags = (pm[2] || '').replace(/[^ims]/g, '');
    try {
      const re = new RegExp(pm[1], flags);
      patterns.push({ type: 'pcre', raw: `/${pm[1]}/${pm[2]}`, regex: re });
    } catch (err) {
      pcreErrors++;
      errors.push(`PCRE 正则语法错误: ${err.message}`);
    }
  }

  if (pcreErrors > 0) {
    checks.push({ name: 'PCRE / Content 解析', status: 'fail', detail: `${pcreErrors} 条 PCRE 正则编译失败` });
  } else if (patterns.length > 0) {
    checks.push({ name: 'PCRE / Content 解析', status: 'pass', detail: `成功解析 ${patterns.length} 个流量特征` });
  } else {
    checks.push({ name: 'PCRE / Content 解析', status: 'warn', detail: '未找到 content 或 pcre 特征，可能产生误报' });
    warnings.push('缺少 content/pcre 匹配特征');
  }

  const sample = String(samplePayload || '');
  const matchedPatterns = [];
  if (sample.trim() && patterns.length > 0) {
    for (const p of patterns) {
      if (p.type === 'content') {
        const hit = p.nocase
          ? sample.toLowerCase().includes(p.literal.toLowerCase())
          : sample.includes(p.literal);
        if (hit) matchedPatterns.push(`content:"${p.raw}"`);
      } else if (p.type === 'pcre' && p.regex) {
        if (p.regex.test(sample)) matchedPatterns.push(`pcre:${p.raw}`);
      }
    }
  }

  const matched = patterns.length > 0 && matchedPatterns.length === patterns.length
    ? true
    : matchedPatterns.length > 0;
  let verdict = '未提供测试流量样本，仅完成静态语法检查';
  if (sample.trim()) {
    if (matchedPatterns.length === patterns.length && patterns.length > 0) {
      verdict = `全部 ${patterns.length} 项特征命中，预计触发 Suricata 告警 (ALERT)`;
    } else if (matchedPatterns.length > 0) {
      verdict = `部分特征命中 (${matchedPatterns.length}/${patterns.length})，请核查是否需满足全部条件`;
    } else {
      verdict = '未命中流量特征，样本未被检出';
    }
  }

  return {
    checks,
    errors,
    warnings,
    simulation: {
      ran: Boolean(sample.trim()),
      matched,
      verdict,
      matched_patterns: matchedPatterns,
      tested_patterns: patterns.length,
    },
  };
}

function validateYamlRule(code, ruleType, samplePayload) {
  const checks = [];
  const errors = [];
  const warnings = [];
  const lines = code.split(/\r?\n/);

  // 1. Tab indentation check
  const tabLineIdx = lines.findIndex((l) => /^\t+/.test(l) && !l.trim().startsWith('#'));
  if (tabLineIdx >= 0) {
    checks.push({ name: 'YAML 缩进规范', status: 'fail', detail: `第 ${tabLineIdx + 1} 行使用了 Tab 缩进，YAML 必须使用空格` });
    errors.push(`第 ${tabLineIdx + 1} 行包含非法 Tab 缩进`);
  } else {
    checks.push({ name: 'YAML 缩进规范', status: 'pass', detail: '未检测到 Tab 缩进错误' });
  }

  const matchedPatterns = [];
  const indicators = [];
  let regexFailCount = 0;

  if (ruleType === 'nuclei') {
    const hasId = /^id\s*:\s*\S+/m.test(code);
    const hasInfo = /^info\s*:/m.test(code);
    const hasName = /^\s+name\s*:\s*\S+/m.test(code);
    const hasSev = /^\s+severity\s*:\s*(info|low|medium|high|critical|unknown)\b/im.test(code);
    const hasProto = /^(http|requests|network|dns|tcp|ssl|websocket)\s*:/m.test(code);
    const hasMatchers = /^\s*matchers\s*:/m.test(code);

    const reqOk = hasId && hasInfo && hasName && hasSev;
    if (reqOk) checks.push({ name: 'Nuclei 元数据字段', status: 'pass', detail: '包含 id / info / name / severity' });
    else {
      const missing = [!hasId && 'id', !hasInfo && 'info', !hasName && 'name', !hasSev && 'severity'].filter(Boolean);
      checks.push({ name: 'Nuclei 元数据字段', status: 'fail', detail: `缺少必填字段: ${missing.join(', ')}` });
      errors.push(`缺少 Nuclei 必填字段: ${missing.join(', ')}`);
    }

    if (hasProto && hasMatchers) {
      checks.push({ name: '请求协议与匹配器', status: 'pass', detail: '包含协议段与 matchers 断言' });
    } else {
      checks.push({ name: '请求协议与匹配器', status: 'fail', detail: '缺少 http/requests/network 协议段或 matchers:' });
      errors.push('缺少协议段或 matchers');
    }

    // Safety check
    const risky = /\bmethod\s*:\s*DELETE\b|rm\s+-rf|whoami|\/etc\/shadow|cmd\.exe/i.test(code);
    if (risky) {
      checks.push({ name: '无害化安全合规审查', status: 'warn', detail: '检测到潜在破坏性或敏感指令字样，请人工复核' });
      warnings.push('包含潜在高风险请求特征');
    } else {
      checks.push({ name: '无害化安全合规审查', status: 'pass', detail: '未检测到破坏性 Payload' });
    }

    // Extract words / regex matchers
    let mode = null;
    for (const line of lines) {
      if (/^\s+words\s*:/.test(line)) { mode = 'words'; continue; }
      if (/^\s+regex\s*:/.test(line)) { mode = 'regex'; continue; }
      if (/^\s+[a-zA-Z_-]+\s*:/.test(line)) { mode = null; continue; }
      const itemMatch = line.match(/^\s*-\s*['"]?(.+?)['"]?\s*$/);
      if (mode && itemMatch) {
        const val = itemMatch[1];
        if (mode === 'regex') {
          try {
            indicators.push({ type: 'regex', raw: val, regex: new RegExp(val, 'i') });
          } catch (err) {
            regexFailCount++;
            errors.push(`Nuclei regex 编译失败 (${val}): ${err.message}`);
          }
        } else {
          indicators.push({ type: 'word', raw: val });
        }
      }
    }
    if (regexFailCount > 0) {
      checks.push({ name: '匹配器正则校验', status: 'fail', detail: `${regexFailCount} 条 regex 编译失败` });
    }
  } else {
    // Sigma rule validation
    const hasTitle = /^title\s*:\s*\S+/m.test(code);
    const hasLogsource = /^logsource\s*:/m.test(code);
    const hasDetection = /^detection\s*:/m.test(code);
    const hasCondition = /^\s+condition\s*:\s*\S+/m.test(code);
    const levelMatch = code.match(/^level\s*:\s*(\S+)/m);
    const validLevel = levelMatch && ['informational', 'low', 'medium', 'high', 'critical'].includes(levelMatch[1].toLowerCase());

    if (hasTitle && hasLogsource && hasDetection && hasCondition) {
      checks.push({ name: 'Sigma 核心结构字段', status: 'pass', detail: '包含 title / logsource / detection / condition' });
    } else {
      const missing = [!hasTitle && 'title', !hasLogsource && 'logsource', !hasDetection && 'detection', !hasCondition && 'condition'].filter(Boolean);
      checks.push({ name: 'Sigma 核心结构字段', status: 'fail', detail: `缺少必填字段: ${missing.join(', ')}` });
      errors.push(`缺少 Sigma 必填字段: ${missing.join(', ')}`);
    }

    if (validLevel) {
      checks.push({ name: '告警级别 (level)', status: 'pass', detail: `level: ${levelMatch[1]}` });
    } else {
      checks.push({ name: '告警级别 (level)', status: 'warn', detail: '建议使用标准级别: informational/low/medium/high/critical' });
      warnings.push('level 字段缺失或非标准值');
    }

    // Extract detection: block line-by-line until the next top-level key
    const detLines = [];
    let inDet = false;
    for (const line of lines) {
      if (/^detection\s*:/.test(line)) {
        inDet = true;
        continue;
      }
      if (inDet) {
        if (/^[a-zA-Z0-9_-]+\s*:/.test(line)) break;
        detLines.push(line);
      }
    }
    if (detLines.length > 0) {
      const detText = detLines.join('\n');
      const defKeys = [...detText.matchAll(/^  ([a-zA-Z0-9_]+)\s*:/gm)].map((x) => x[1]).filter((k) => k !== 'condition');
      const condMatch = detText.match(/condition\s*:\s*(.+)/);
      if (condMatch && defKeys.length > 0) {
        const condExpr = condMatch[1];
        const refsValid = defKeys.some((k) => condExpr.includes(k));
        if (refsValid) {
          checks.push({ name: 'Detection 条件引用检查', status: 'pass', detail: `condition 引用了有效选择集 (${defKeys.join(', ')})` });
        } else {
          checks.push({ name: 'Detection 条件引用检查', status: 'warn', detail: 'condition 未直接引用 detection 下的选择集名称' });
          warnings.push('condition 引用异常');
        }
      }
      // Extract string list tokens for dry-run
      for (const line of detLines) {
        const m = line.match(/^\s*-\s*['"]([^'"]+)['"]\s*$/);
        if (m) indicators.push({ type: 'word', raw: m[1] });
      }
    }
  }

  const sample = String(samplePayload || '');
  if (sample.trim() && indicators.length > 0) {
    for (const ind of indicators) {
      if (ind.type === 'regex' && ind.regex && ind.regex.test(sample)) {
        matchedPatterns.push(`regex:${ind.raw}`);
      } else if (ind.type === 'word' && sample.toLowerCase().includes(ind.raw.toLowerCase())) {
        matchedPatterns.push(ind.raw);
      }
    }
  }

  const matched = matchedPatterns.length > 0;
  let verdict = '未提供测试样本，仅完成静态 YAML 规则校验';
  if (sample.trim()) {
    verdict = matched
      ? `命中 ${matchedPatterns.length}/${indicators.length} 项检出特征，预计触发告警`
      : indicators.length > 0
      ? '样本未命中任何检出特征'
      : '未提取到可模拟的字面量/正则特征';
  }

  return {
    checks,
    errors,
    warnings,
    simulation: {
      ran: Boolean(sample.trim()),
      matched,
      verdict,
      matched_patterns: matchedPatterns,
      tested_patterns: indicators.length,
    },
  };
}

function validatePythonAudit(code, samplePayload) {
  const checks = [];
  const errors = [];
  const warnings = [];

  // 1. Balanced delimiters & quotes
  const delim = checkBalancedDelimiters(code, 'python');
  if (delim.ok) {
    checks.push({ name: '括号与引号闭合检查', status: 'pass', detail: '括号、方括号、花括号及引号均成对闭合' });
  } else {
    checks.push({ name: '括号与引号闭合检查', status: 'fail', detail: delim.reason });
    errors.push(delim.reason);
  }

  // 2. Colon check for block headers
  const badColons = [];
  const lines = code.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].replace(/#.*$/, '').trim();
    if (/^(def|class|if|elif|else|for|while|try|except|finally|with)\b/.test(trimmed) && !trimmed.endsWith(':') && !trimmed.endsWith('\\') && !trimmed.includes('(') && trimmed.length < 80) {
      badColons.push(i + 1);
    }
  }
  if (badColons.length > 0) {
    checks.push({ name: '控制流冒号检查', status: 'fail', detail: `第 ${badColons.join(', ')} 行可能缺少结尾冒号 ":"` });
    errors.push('Python 块语句缺少冒号');
  } else {
    checks.push({ name: '控制流冒号检查', status: 'pass', detail: '函数与控制流语句格式规范' });
  }

  // 3. Entrypoint / executable structure
  const hasDef = /^\s*def\s+[a-zA-Z_]\w*\s*\(/m.test(code);
  const hasMain = /if\s+__name__\s*==\s*['"]__main__['"]\s*:/.test(code);
  if (hasDef) {
    checks.push({
      name: '脚本结构与入口函数',
      status: 'pass',
      detail: hasMain ? '包含函数定义与 __main__ CLI 入口' : '包含函数定义（建议补充 __main__ 入口）',
    });
  } else {
    checks.push({ name: '脚本结构与入口函数', status: 'warn', detail: '未检测到 def 函数定义' });
    warnings.push('建议封装为可复用的检查函数');
  }

  // 4. Read-only safety check
  const dangerous = [];
  if (/rm\s+-rf/i.test(code)) dangerous.push('rm -rf');
  if (/shutil\.rmtree\s*\(/.test(code)) dangerous.push('shutil.rmtree');
  if (/os\.system\s*\(/.test(code)) dangerous.push('os.system');
  if (/\beval\s*\(/.test(code)) dangerous.push('eval(');
  if (/\bexec\s*\(/.test(code)) dangerous.push('exec(');
  if (/subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True/s.test(code)) dangerous.push('subprocess(..., shell=True)');

  if (dangerous.length > 0) {
    checks.push({ name: '只读无害化安全检查', status: 'warn', detail: `检测到高风险调用: ${dangerous.join(', ')}` });
    warnings.push(`检测到高风险调用: ${dangerous.join(', ')}`);
  } else {
    checks.push({ name: '只读无害化安全检查', status: 'pass', detail: '未检测到破坏性系统调用，符合只读合规巡检规范' });
  }

  const sample = String(samplePayload || '').trim();
  const hasArgparse = /\bargparse\b/.test(code);
  const hasUrlInput = /^https?:\/\//i.test(sample);
  const matched = Boolean(sample && errors.length === 0 && (hasArgparse || hasDef));
  let verdict = '未提供测试目标/样本，仅完成静态安全与语法校验';
  if (sample) {
    verdict = errors.length > 0
      ? '脚本存在语法问题，暂不可用于目标巡检'
      : hasUrlInput && hasArgparse
      ? `兼容目标参数 "${sample}"，可按只读巡检模式安全执行`
      : '静态校验通过，可配合自定义参数在隔离环境运行验证';
  }

  return {
    checks,
    errors,
    warnings,
    simulation: {
      ran: Boolean(sample),
      matched,
      verdict,
      matched_patterns: matched ? [hasArgparse ? 'argparse-cli' : 'readonly-func'] : [],
      tested_patterns: 1,
    },
  };
}

export function validateAndTestSecurityRule({ ruleType = 'waf_modsec', code = '', samplePayload = '' } = {}) {
  const normalizedType = String(ruleType || 'waf_modsec').trim().toLowerCase();
  const trimmedCode = String(code || '');

  if (!trimmedCode.trim()) {
    return {
      valid: false,
      rule_type: normalizedType,
      score: 0,
      summary: '规则内容为空，无法执行语法校验',
      checks: [{ name: '非空检查', status: 'fail', detail: '请输入或生成规则代码后再校验' }],
      errors: ['规则内容不能为空'],
      warnings: [],
      simulation: {
        ran: false,
        matched: false,
        verdict: '未执行模拟测试',
        matched_patterns: [],
        tested_patterns: 0,
      },
    };
  }

  let outcome;
  if (normalizedType === 'waf_modsec') outcome = validateWafModsec(trimmedCode, samplePayload);
  else if (normalizedType === 'suricata') outcome = validateSuricata(trimmedCode, samplePayload);
  else if (normalizedType === 'nuclei' || normalizedType === 'sigma') outcome = validateYamlRule(trimmedCode, normalizedType, samplePayload);
  else if (normalizedType === 'python_audit') outcome = validatePythonAudit(trimmedCode, samplePayload);
  else outcome = validateWafModsec(trimmedCode, samplePayload);

  const valid = outcome.errors.length === 0;
  const passCount = outcome.checks.filter((c) => c.status === 'pass').length;
  const totalChecks = Math.max(1, outcome.checks.length);
  const rawScore = Math.round((passCount / totalChecks) * 100) - outcome.errors.length * 15 - outcome.warnings.length * 5;
  const score = Math.max(0, Math.min(100, rawScore));

  const summary = valid
    ? outcome.warnings.length > 0
      ? `语法校验通过（${outcome.warnings.length} 条优化建议），质量分 ${score}`
      : `语法与安全校验全部通过，质量分 ${score}`
    : `发现 ${outcome.errors.length} 项语法/结构错误，请修正后重试`;

  return {
    valid,
    rule_type: normalizedType,
    score,
    summary,
    checks: outcome.checks,
    errors: outcome.errors,
    warnings: outcome.warnings,
    simulation: outcome.simulation,
  };
}
