#!/usr/bin/env node
/**
 * Automated i18n coverage auditor for AegisOps.
 * Compiles src/i18n/translations.ts via esbuild, extracts user-visible Chinese UI strings
 * from all src/**\/*.tsx files, runs translateZhToEn() on every string, and reports
 * exact translation coverage and top remaining untranslated fragments.
 *
 * Usage:
 *   node scripts/audit-i18n.mjs            # print summary + top misses
 *   node scripts/audit-i18n.mjs --min 92   # exit 1 if coverage < 92%
 */
import fs from 'node:fs';
import path from 'node:path';
import esbuild from 'esbuild';

const rootDir = process.cwd();
const minArgIdx = process.argv.indexOf('--min');
const minCoverage = minArgIdx >= 0 ? Number(process.argv[minArgIdx + 1]) || 0 : 0;
const showTop = process.argv.includes('--verbose') ? 120 : 40;

const built = await esbuild.build({
  entryPoints: [path.join(rootDir, 'src/i18n/translations.ts')],
  bundle: true,
  write: false,
  format: 'esm',
});
const modUrl = 'data:text/javascript;base64,' + Buffer.from(built.outputFiles[0].text).toString('base64');
const { translateZhToEn } = await import(modUrl);

function walk(dir) {
  let out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out = out.concat(walk(p));
    else if (p.endsWith('.tsx')) out.push(p);
  }
  return out;
}

const files = walk(path.join(rootDir, 'src'));
let total = 0;
let fullEn = 0;
let partial = 0;
let untouched = 0;
const missingStrs = new Map();
const leftoverTokens = new Map();

for (const f of files) {
  const src = fs.readFileSync(f, 'utf8');
  const strs = new Set();
  for (const m of src.matchAll(/>([^<>{}\n]*[\u4e00-\u9fff][^<>{}\n]*)</g)) {
    const s = m[1].trim();
    if (s && s.length <= 60) strs.add(s);
  }
  for (const m of src.matchAll(
    /(?:label|title|placeholder|hint|badge|name|text|emptyText)\s*[:=]\s*['"]([^'"]*[\u4e00-\u9fff][^'"]*)['"]/g
  )) {
    const s = m[1].trim();
    if (s && s.length <= 60) strs.add(s);
  }
  for (const s of strs) {
    total++;
    const out = translateZhToEn(s);
    if (!/[\u4e00-\u9fff]/.test(out)) {
      fullEn++;
    } else {
      if (out === s) untouched++;
      else partial++;
      missingStrs.set(s, { out, count: (missingStrs.get(s)?.count || 0) + 1 });
      for (const tok of out.match(/[\u4e00-\u9fff]+/g) || []) {
        leftoverTokens.set(tok, (leftoverTokens.get(tok) || 0) + 1);
      }
    }
  }
}

const pct = total > 0 ? (fullEn / total) * 100 : 100;
console.log(
  `i18n Coverage: ${fullEn}/${total} (${pct.toFixed(1)}%) fully translated | ${partial} partial | ${untouched} untouched`
);

if (leftoverTokens.size > 0) {
  console.log(`\nTop ${showTop} leftover Chinese tokens:`);
  [...leftoverTokens.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, showTop)
    .forEach(([tok, c]) => console.log(`  ${String(c).padStart(3)}x  ${tok}`));
}

if (minCoverage > 0 && pct < minCoverage) {
  console.error(`\nFAIL: i18n coverage ${pct.toFixed(1)}% is below required threshold ${minCoverage}%`);
  process.exit(1);
}
