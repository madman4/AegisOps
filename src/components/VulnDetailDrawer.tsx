import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
  GitBranch,
  Package,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Sparkles,
  Star,
  Terminal,
  X,
} from 'lucide-react';
import { fetchVulnerabilityDetail } from '../api';
import type { VulnerabilityDetail } from '../types';
import { safeExternalUrl } from '../utils/safeUrl';
import { KevBadge, SeverityBadge } from './SeverityBadge';

interface VulnDetailDrawerProps {
  cveId: string | null;
  onClose: () => void;
  onGenerateAiRule?: (cveId: string, pocSnippet: string) => void;
  onStartSoarIncident?: (cveId: string) => Promise<void> | void;
  onOpenAsset?: (assetKeyword: string) => void;
  onJumpToSoarIncident?: (incidentId: string) => void;
}

export const VulnDetailDrawer: React.FC<VulnDetailDrawerProps> = ({
  cveId,
  onClose,
  onGenerateAiRule,
  onStartSoarIncident,
  onOpenAsset,
  onJumpToSoarIncident,
}) => {
  const [detail, setDetail] = useState<VulnerabilityDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [launchingSoar, setLaunchingSoar] = useState(false);
  const [copiedId, setCopiedId] = useState<number | null>(null);

  useEffect(() => {
    if (!cveId) {
      setDetail(null);
      setError(null);
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    fetchVulnerabilityDetail(cveId)
      .then((res) => {
        if (active) setDetail(res);
      })
      .catch((err) => {
        if (active) {
          setDetail(null);
          setError(err?.message || '未查询到该CVE漏洞详情');
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [cveId]);

  if (!cveId) return null;

  const copySnippet = (id: number, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      {/* Backdrop */}
      <div
        onClick={onClose}
        className="fixed inset-0 bg-slate-900/40 backdrop-blur-[2px] transition-opacity"
      />

      {/* Drawer Panel */}
      <div className="relative z-10 w-full max-w-3xl bg-white h-full shadow-2xl flex flex-col overflow-hidden animate-in slide-in-from-right duration-200">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 flex items-start justify-between gap-4 bg-slate-50/70">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-lg font-bold text-indigo-700">{cveId}</span>
              {detail && <span className="font-mono text-xs text-slate-400">{detail.avd_id}</span>}
              {detail && <SeverityBadge severity={detail.severity} />}
              {detail?.is_kev === 1 && <KevBadge />}
            </div>
            <h2 className="text-sm font-semibold text-slate-900 mt-1.5 leading-snug">
              {loading ? '正在加载漏洞情报详情...' : detail?.title}
            </h2>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {cveId && onStartSoarIncident && (
              <button
                disabled={launchingSoar}
                onClick={async () => {
                  setLaunchingSoar(true);
                  try {
                    await onStartSoarIncident(detail?.cve_id || cveId);
                  } finally {
                    setLaunchingSoar(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold shadow-2xs transition-colors cursor-pointer disabled:opacity-50"
              >
                <Siren className="w-3.5 h-3.5" />
                {launchingSoar ? '立案中...' : '启动应急响应'}
              </button>
            )}
            {detail && onGenerateAiRule && (
              <button
                onClick={() => {
                  const firstSnippet = detail.pocEvidences?.[0]?.snippet || detail.description || '';
                  onGenerateAiRule(detail.cve_id, firstSnippet);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold shadow-2xs transition-colors cursor-pointer"
              >
                <Sparkles className="w-3.5 h-3.5" />
                AI生成防护/检测规则
              </button>
            )}
            <button
              onClick={onClose}
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-200/70 transition-colors cursor-pointer"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {loading ? (
            <div className="space-y-4 animate-pulse">
              <div className="h-24 bg-slate-100 rounded-xl" />
              <div className="h-40 bg-slate-100 rounded-xl" />
              <div className="h-48 bg-slate-100 rounded-xl" />
            </div>
          ) : error || !detail ? (
            <div className="rounded-xl border border-amber-200 bg-amber-50 p-6 text-center space-y-3">
              <div className="text-sm font-bold text-amber-900">本地库暂未收录 {cveId} 详情</div>
              <p className="text-xs text-amber-700">
                {error || '该新发 CVE 暂未在 NVD/CVE v5 同步，仍可直接发起 SOAR 应急排查与资产碰撞。'}
              </p>
              {onStartSoarIncident && (
                <button
                  disabled={launchingSoar}
                  onClick={async () => {
                    setLaunchingSoar(true);
                    try {
                      await onStartSoarIncident(cveId);
                    } finally {
                      setLaunchingSoar(false);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold shadow-2xs cursor-pointer disabled:opacity-50"
                >
                  <Siren className="w-3.5 h-3.5" />
                  {launchingSoar ? '立案中...' : '直接发起 SOAR 排查处置'}
                </button>
              )}
            </div>
          ) : (
            <>
              {/* Cross-Module Correlation: Asset Center <-> Security Events <-> SOAR */}
              {detail.correlation && (
                <div className="rounded-xl border border-indigo-200/80 bg-indigo-50/40 p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs font-bold text-indigo-950 flex items-center gap-1.5">
                      <ShieldCheck className="w-4 h-4 text-indigo-600" />
                      <span>资产中心 · 安全事件 · SOAR 关联分析</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                      <span className="px-2 py-0.5 rounded bg-white border border-indigo-200/70 text-indigo-700 font-semibold">
                        命中资产 {detail.correlation.matchedAssets.length}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-white border border-amber-200/70 text-amber-700 font-semibold">
                        关联事件 {detail.correlation.matchedEvents.length}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-white border border-rose-200/70 text-rose-700 font-semibold">
                        SOAR工单 {detail.correlation.matchedIncidents.length}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-white border border-emerald-200/70 text-emerald-700 font-semibold">
                        防护规则 {detail.correlation.matchedDefenseRules.length}
                      </span>
                    </div>
                  </div>

                  {detail.correlation.matchedAssets.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold text-slate-600">命中资产中心资产</div>
                      <div className="flex flex-wrap gap-1.5">
                        {detail.correlation.matchedAssets.slice(0, 8).map((a) => (
                          <button
                            key={a.id}
                            type="button"
                            onClick={() => onOpenAsset?.(a.ip || a.name)}
                            className="px-2.5 py-1 rounded-lg bg-white border border-slate-200 hover:border-indigo-400 hover:text-indigo-700 text-[11px] text-slate-700 inline-flex items-center gap-1.5 cursor-pointer"
                          >
                            <span className="font-semibold">{a.name}</span>
                            {a.ip && <span className="font-mono text-slate-400">{a.ip}</span>}
                            <span className="text-[10px] px-1 rounded bg-slate-100 text-slate-500">{a.criticality}</span>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {detail.correlation.matchedIncidents.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold text-slate-600">已关联 SOAR 处置单</div>
                      <div className="flex flex-wrap gap-1.5">
                        {detail.correlation.matchedIncidents.map((inc) => (
                          <button
                            key={inc.id}
                            type="button"
                            onClick={() => onJumpToSoarIncident?.(inc.id)}
                            className="px-2.5 py-1 rounded-lg bg-rose-50 border border-rose-200 hover:bg-rose-100 text-[11px] text-rose-700 font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                          >
                            <span className="font-mono">{inc.incident_no}</span>
                            <span>·</span>
                            <span>{inc.status}</span>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {detail.correlation.matchedEvents.length > 0 && (
                    <div className="space-y-1">
                      <div className="text-[11px] font-semibold text-slate-600">关联安全事件 / 告警</div>
                      <div className="space-y-1">
                        {detail.correlation.matchedEvents.slice(0, 3).map((ev) => (
                          <div key={ev.id} className="text-[11px] text-slate-700 bg-white/80 rounded px-2.5 py-1.5 border border-slate-200/70 flex items-center justify-between gap-2">
                            <span className="truncate font-medium">{ev.title}</span>
                            <span className="font-mono text-[10px] text-slate-400 shrink-0">{ev.asset_name || ev.event_no}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* CISA KEV Alert Banner */}
              {detail.is_kev === 1 && (
                <div className="rounded-xl border border-rose-200 bg-rose-50/80 p-4 flex items-start gap-3">
                  <ShieldAlert className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
                  <div className="text-xs text-rose-900 space-y-1">
                    <div className="font-bold text-sm">
                      CISA KEV在野活跃利用告警 (Known Exploited Vulnerability)
                    </div>
                    <p>
                      该漏洞已被美国CISA列入已知在野利用目录（收录日期：{detail.kev_date_added}，建议处置截止：{detail.kev_due_date}，勒索软件关联：{detail.kev_ransomware}）。
                    </p>
                  </div>
                </div>
              )}

              {/* Metrics Grid: CVSS V3, CVSS V2, EPSS, Dates */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="rounded-xl border border-slate-200 p-3.5 bg-slate-50/50">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">CVSS V3.1</div>
                  <div className="text-2xl font-bold text-slate-900 mt-1 font-mono">
                    {detail.cvss_v3_score != null ? detail.cvss_v3_score.toFixed(1) : 'N/A'}
                  </div>
                  <div className="text-[10px] text-slate-500 mt-1 truncate" title={detail.cvss_v3_vector || ''}>
                    {detail.cvss_v3_vector || '暂无向量'}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200 p-3.5 bg-slate-50/50">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">CVSS V2.0</div>
                  <div className="text-2xl font-bold text-slate-900 mt-1 font-mono">
                    {detail.cvss_v2_score != null ? detail.cvss_v2_score.toFixed(1) : 'N/A'}
                  </div>
                  <div className="text-[10px] text-slate-500 mt-1 truncate" title={detail.cvss_v2_vector || ''}>
                    {detail.cvss_v2_vector || '无V2向量'}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200 p-3.5 bg-slate-50/50">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">FIRST EPSS</div>
                  <div className="text-2xl font-bold text-indigo-600 mt-1 font-mono">
                    {(detail.epss_score * 100).toFixed(2)}%
                  </div>
                  <div className="text-[10px] text-slate-500 mt-1">
                    全网百分位：Top {(100 - detail.epss_percentile * 100).toFixed(2)}%
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200 p-3.5 bg-slate-50/50">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">时间线</div>
                  <div className="text-xs font-mono font-semibold text-slate-800 mt-2">
                    披露：{detail.published_date}
                  </div>
                  <div className="text-xs font-mono text-slate-500 mt-1">
                    更新：{detail.updated_date}
                  </div>
                </div>
              </div>

              {/* Description & Metadata */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider">漏洞描述与分类</h3>
                <p className="text-sm text-slate-700 leading-relaxed bg-slate-50 p-4 rounded-xl border border-slate-100">
                  {detail.description}
                </p>
                <div className="flex flex-wrap gap-2 pt-1 text-xs">
                  <span className="px-2.5 py-1 rounded-md bg-slate-100 text-slate-700 font-medium">
                    厂商：{detail.vendor}
                  </span>
                  <span className="px-2.5 py-1 rounded-md bg-slate-100 text-slate-700 font-medium">
                    产品：{detail.product}
                  </span>
                  {detail.cwe_id && (
                    <span className="px-2.5 py-1 rounded-md bg-indigo-50 text-indigo-700 font-mono font-medium">
                      {detail.cwe_id} · {detail.cwe_name}
                    </span>
                  )}
                </div>
              </div>

              {/* Google OSV Precise Version Ranges */}
              <div className="space-y-2.5">
                <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider flex items-center gap-1.5">
                  <Package className="w-4 h-4 text-indigo-600" />
                  Google OSV精准版本影响区间 ({detail.osvAffected.length})
                </h3>
                {detail.osvAffected.length === 0 ? (
                  <div className="text-xs text-slate-400 bg-slate-50 rounded-xl p-4 border border-slate-100">
                    暂无OSV精确包版本映射数据
                  </div>
                ) : (
                  <div className="border border-slate-200 rounded-xl overflow-hidden">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                        <tr>
                          <th className="py-2.5 px-3.5">生态 (Ecosystem)</th>
                          <th className="py-2.5 px-3.5">包名/组件</th>
                          <th className="py-2.5 px-3.5">受影响区间</th>
                          <th className="py-2.5 px-3.5">安全修复版本</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {detail.osvAffected.map((osv) => (
                          <tr key={osv.id}>
                            <td className="py-2.5 px-3.5 font-medium text-slate-700">{osv.ecosystem}</td>
                            <td className="py-2.5 px-3.5 font-mono text-indigo-700">{osv.package_name}</td>
                            <td className="py-2.5 px-3.5 font-mono text-slate-600">{osv.affected_range}</td>
                            <td className="py-2.5 px-3.5">
                              <span className="inline-flex px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-mono font-semibold border border-emerald-200">
                                {osv.fixed_version}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Layered PoC Evidence Chain */}
              <div className="space-y-2.5">
                <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider flex items-center gap-1.5">
                  <Terminal className="w-4 h-4 text-purple-600" />
                  分层PoC/Exploit证据链 ({detail.pocEvidences.length})
                </h3>
                {detail.pocEvidences.length === 0 ? (
                  <div className="text-xs text-slate-400 bg-slate-50 rounded-xl p-4 border border-slate-100">
                    暂未收录Exploit-DB、Nuclei Templates或PoC-in-GitHub公开利用代码。
                  </div>
                ) : (
                  <div className="space-y-3">
                    {detail.pocEvidences.map((poc) => (
                      <div
                        key={poc.id}
                        className="rounded-xl border border-slate-200 p-4 space-y-2.5 hover:border-indigo-200 transition-colors"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span
                              className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                                poc.tier === 1
                                  ? 'bg-rose-600 text-white'
                                  : poc.source === 'Nuclei'
                                  ? 'bg-purple-100 text-purple-800'
                                  : poc.source === 'Exploit-DB'
                                  ? 'bg-amber-100 text-amber-800'
                                  : 'bg-emerald-100 text-emerald-800'
                              }`}
                            >
                              Tier {poc.tier} · {poc.source}
                            </span>
                            <span className="font-mono text-xs font-semibold text-slate-800">
                              {poc.ref_id}
                            </span>
                            {poc.verified === 1 && (
                              <span className="inline-flex items-center gap-0.5 text-[11px] text-emerald-600 font-medium">
                                <ShieldCheck className="w-3.5 h-3.5" /> 已验证
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-3 text-xs">
                            {poc.stars > 0 && (
                              <span className="inline-flex items-center gap-1 text-amber-600 font-medium">
                                <Star className="w-3.5 h-3.5 fill-amber-400" /> {poc.stars}
                              </span>
                            )}
                            {safeExternalUrl(poc.url) && (
                              <a
                                href={safeExternalUrl(poc.url)}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 text-indigo-600 hover:underline font-medium"
                              >
                                源链接 <ExternalLink className="w-3 h-3" />
                              </a>
                            )}
                          </div>
                        </div>

                        <div className="text-xs text-slate-600">{poc.title}</div>

                        {poc.snippet && (
                          <div className="relative bg-slate-900 text-slate-100 rounded-lg p-3 font-mono text-[11px] overflow-x-auto">
                            <button
                              onClick={() => copySnippet(poc.id, poc.snippet)}
                              className="absolute top-2 right-2 p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
                              title="复制代码/模板"
                            >
                              {copiedId === poc.id ? (
                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                            <pre className="pr-8 whitespace-pre-wrap">{poc.snippet}</pre>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Remediation */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-600" />
                  修复建议与缓解措施
                </h3>
                <div className="rounded-xl border border-emerald-200 bg-emerald-50/60 p-4 text-sm text-emerald-950">
                  {detail.remediation}
                </div>
              </div>

              {/* Data Source Lineage */}
              <div className="space-y-2 pb-4">
                <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider flex items-center gap-1.5">
                  <GitBranch className="w-4 h-4 text-slate-500" />
                  主键关联数据源血缘 (CVE-ID Join)
                </h3>
                <div className="flex flex-wrap gap-1.5">
                  {detail.sources.map((src) => (
                    <span
                      key={src}
                      className="px-2.5 py-1 rounded-full bg-slate-100 text-slate-700 text-xs font-medium border border-slate-200"
                    >
                      {src}
                    </span>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
