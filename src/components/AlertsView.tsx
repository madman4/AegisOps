import React, { useEffect, useMemo, useState } from 'react';
import {
  Bell,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Mail,
  MessageSquare,
  Phone,
  Play,
  Plus,
  Rss,
  Send,
  ShieldAlert,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import {
  createAlertChannel,
  createAlertSubscription,
  deleteAlertChannel,
  deleteAlertSubscription,
  dispatchAlertSubscription,
  fetchAlertsOverview,
  testAlertChannel,
  updateAlertChannel,
  updateAlertSubscription,
} from '../api';
import type { AlertChannel, AlertChannelType, AlertLog, AlertSubscription, Severity } from '../types';

const CHANNEL_META: Record<
  AlertChannelType,
  { label: string; color: string; bg: string; icon: React.ReactNode; hint: string }
> = {
  dingtalk: {
    label: '钉钉机器人',
    color: 'text-sky-700',
    bg: 'bg-sky-50 border-sky-200',
    icon: <MessageSquare className="w-4 h-4 text-sky-600" />,
    hint: '支持自定义机器人Webhook + HMAC-SHA256加签密钥与 @所有人',
  },
  feishu: {
    label: '飞书机器人',
    color: 'text-indigo-700',
    bg: 'bg-indigo-50 border-indigo-200',
    icon: <Send className="w-4 h-4 text-indigo-600" />,
    hint: '支持飞书交互式红色高危卡片消息推送',
  },
  wecom: {
    label: '企业微信',
    color: 'text-emerald-700',
    bg: 'bg-emerald-50 border-emerald-200',
    icon: <MessageSquare className="w-4 h-4 text-emerald-600" />,
    hint: '支持企业微信群机器人Markdown告警与指定手机号提醒',
  },
  sms: {
    label: '短信网关',
    color: 'text-amber-700',
    bg: 'bg-amber-50 border-amber-200',
    icon: <Phone className="w-4 h-4 text-amber-600" />,
    hint: '支持阿里云/腾讯云短信通道，P0级在野利用强提醒',
  },
  email: {
    label: '企业邮件',
    color: 'text-purple-700',
    bg: 'bg-purple-50 border-purple-200',
    icon: <Mail className="w-4 h-4 text-purple-600" />,
    hint: '支持SMTP邮件通道推送完整漏洞报告与修复建议',
  },
};

export const AlertsView: React.FC = () => {
  const [subTab, setSubTab] = useState<'subscriptions' | 'feeds' | 'channels' | 'logs'>('subscriptions');
  const [rssTier, setRssTier] = useState<'' | 'P0_IMMEDIATE' | 'P1_WATCH'>('');
  const [rssComponent, setRssComponent] = useState('');
  const [rssDays, setRssDays] = useState(90);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [channels, setChannels] = useState<AlertChannel[]>([]);
  const [subscriptions, setSubscriptions] = useState<AlertSubscription[]>([]);
  const [logs, setLogs] = useState<AlertLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [toast, setToast] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [previewPayload, setPreviewPayload] = useState<string | null>(null);

  // Add Channel modal
  const [chModal, setChModal] = useState(false);
  const [chForm, setChForm] = useState<{
    name: string;
    channel_type: AlertChannelType;
    webhook: string;
    secret: string;
    phones: string;
    smtpHost: string;
    to: string;
  }>({
    name: '',
    channel_type: 'dingtalk',
    webhook: '',
    secret: '',
    phones: '',
    smtpHost: 'smtp.exmail.qq.com',
    to: '',
  });

  // Add Subscription modal
  const [subModal, setSubModal] = useState(false);
  const [subForm, setSubForm] = useState<{
    name: string;
    severities: Severity[];
    only_kev: boolean;
    only_public_poc: boolean;
    min_cvss: number;
    min_epss: number;
    vendorKeywordsStr: string;
    channel_ids: string[];
  }>({
    name: '',
    severities: ['CRITICAL', 'HIGH'],
    only_kev: false,
    only_public_poc: true,
    min_cvss: 8.0,
    min_epss: 0.3,
    vendorKeywordsStr: '',
    channel_ids: [],
  });

  const loadData = () => {
    fetchAlertsOverview()
      .then((res) => {
        setChannels(res.channels);
        setSubscriptions(res.subscriptions);
        setLogs(res.logs);
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleTestChannel = async (ch: AlertChannel) => {
    setBusyId(ch.id);
    try {
      const res = await testAlertChannel(ch.id);
      setToast(`通道「${ch.name}」测试完成：${res.result.status} — ${res.result.responseDetail}`);
      loadData();
    } finally {
      setBusyId(null);
    }
  };

  const handleDispatchSub = async (sub: AlertSubscription) => {
    setBusyId(sub.id);
    try {
      const res = await dispatchAlertSubscription(sub.id);
      setToast(`订阅「${sub.name}」匹配最新 ${res.matchedCount} 条高危漏洞，已执行 ${res.dispatches.length} 次通道推送！`);
      loadData();
    } finally {
      setBusyId(null);
    }
  };

  const handleCreateChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!chForm.name.trim()) return;
    const config_json =
      chForm.channel_type === 'sms'
        ? { provider: 'AliyunSMS', phones: chForm.phones, signName: 'AegisOps安全中心' }
        : chForm.channel_type === 'email'
        ? { smtpHost: chForm.smtpHost, smtpPort: 465, from: 'soc-alert@company.com', to: chForm.to }
        : { webhook: chForm.webhook, secret: chForm.secret, atAll: false };

    await createAlertChannel({
      name: chForm.name,
      channel_type: chForm.channel_type,
      config_json,
      enabled: true,
    });
    setChModal(false);
    setToast(`已新增 ${CHANNEL_META[chForm.channel_type].label} 通道：${chForm.name}`);
    loadData();
  };

  const handleCreateSub = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!subForm.name.trim()) return;
    const vendor_keywords = subForm.vendorKeywordsStr
      .split(/[,，\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    await createAlertSubscription({
      name: subForm.name,
      enabled: true,
      severities: subForm.severities,
      only_kev: subForm.only_kev,
      only_public_poc: subForm.only_public_poc,
      min_cvss: subForm.min_cvss,
      min_epss: subForm.min_epss,
      vendor_keywords,
      channel_ids: subForm.channel_ids,
      notify_freq: 'realtime',
    });
    setSubModal(false);
    setToast(`已创建预警订阅策略：${subForm.name}`);
    loadData();
  };

  const channelMap = new Map(channels.map((c) => [c.id, c]));

  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  const rssFeedUrl = useMemo(() => {
    const qs = new URLSearchParams();
    if (rssTier) qs.set('tier', rssTier);
    if (rssComponent.trim()) qs.set('component', rssComponent.trim());
    if (rssDays !== 90) qs.set('days', String(rssDays));
    const q = qs.toString();
    return `${origin}/api/intel/rss.xml${q ? `?${q}` : ''}`;
  }, [origin, rssTier, rssComponent, rssDays]);

  const llmsTxtUrl = `${origin}/api/intel/llms.txt`;
  const agentJsonUrl = `${origin}/api/intel/agent-feed${rssTier ? `?tier=${rssTier}` : ''}`;
  const agentMdUrl = `${origin}/api/intel/agent-feed?format=markdown${rssTier ? `&tier=${rssTier}` : ''}`;
  const dailyBriefMdUrl = `${origin}/api/hot-intel/daily-brief?format=markdown`;

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      setToast('复制失败，请手动选中文本复制');
    }
  };

  return (
    <div className="space-y-5">
      {/* Top Banner */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-5 shadow-2xs flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-indigo-50 text-indigo-600 flex items-center justify-center">
            <Rss className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-slate-900">情报订阅中心</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              支持 <b>钉钉/飞书/企业微信/短信/邮件</b> 精准规则推送，以及标准 <b>RSS 2.0</b>、<b>AI Agent / llms.txt</b> 机器可读订阅源
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => {
              setChModal(true);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-xs font-semibold text-slate-700 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> 新增通知通道
          </button>
          <button
            onClick={() => {
              setSubForm((f) => ({ ...f, channel_ids: channels.filter((c) => c.enabled).slice(0, 2).map((c) => c.id) }));
              setSubModal(true);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-xs font-semibold text-white cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> 新建情报订阅
          </button>
        </div>
      </div>

      {toast && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-800 text-xs font-medium flex items-center justify-between">
          <span className="flex items-center gap-2">
            <Zap className="w-4 h-4 text-indigo-600" /> {toast}
          </span>
          <button onClick={() => setToast(null)} className="text-indigo-400 hover:text-indigo-700 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Sub-Tabs */}
      <div className="flex flex-wrap items-center gap-1 bg-white p-1 rounded-xl border border-slate-200/80 w-fit text-xs">
        {[
          { id: 'subscriptions', label: `推送订阅策略 (${subscriptions.length})` },
          { id: 'feeds', label: 'RSS & Agent 订阅源' },
          { id: 'channels', label: `通知通道管理 (${channels.length})` },
          { id: 'logs', label: `推送历史记录 (${logs.length})` },
        ].map((t) => (
          <button
            key={t.id}
            onClick={() => setSubTab(t.id as any)}
            className={`px-3.5 py-1.5 rounded-lg font-semibold transition-colors cursor-pointer ${
              subTab === t.id ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {loading ? (
        <div className="h-56 bg-white rounded-xl border border-slate-200 animate-pulse" />
      ) : subTab === 'feeds' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          {/* RSS 2.0 Customizable Feed Card */}
          <div className="bg-white rounded-xl border border-slate-200/80 p-5 shadow-2xs space-y-4">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-orange-50 text-orange-600 flex items-center justify-center">
                <Rss className="w-4 h-4" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-slate-900">标准 RSS 2.0 情报订阅源</h3>
                <p className="text-[11px] text-slate-500">支持 Feedly / Inoreader / FreshRSS / Slack RSS / 飞书捷径直接订阅</p>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div>
                <label className="block text-[11px] font-semibold text-slate-500 mb-1">优先级过滤</label>
                <select
                  value={rssTier}
                  onChange={(e) => setRssTier(e.target.value as any)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-700"
                >
                  <option value="">全部高热情报</option>
                  <option value="P0_IMMEDIATE">仅 P0 今日必处置</option>
                  <option value="P1_WATCH">仅 P1 重点跟踪</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-500 mb-1">企业组件过滤（可选）</label>
                <input
                  type="text"
                  value={rssComponent}
                  onChange={(e) => setRssComponent(e.target.value)}
                  placeholder="如 nginx / OpenSSH"
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-500 mb-1">时间窗口</label>
                <select
                  value={rssDays}
                  onChange={(e) => setRssDays(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-700"
                >
                  <option value={30}>近 30 天</option>
                  <option value={90}>近 90 天</option>
                  <option value={365}>近 1 年</option>
                </select>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 font-mono text-[11px] text-slate-700 break-all flex items-center justify-between gap-2">
              <span>{rssFeedUrl}</span>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => copyText('rss', rssFeedUrl)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white font-sans font-semibold cursor-pointer"
                >
                  {copiedKey === 'rss' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKey === 'rss' ? '已复制' : '复制'}
                </button>
                <a
                  href={rssFeedUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 bg-white hover:bg-slate-100 text-slate-700 font-sans font-semibold"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>
            </div>
          </div>

          {/* Agent-Native llms.txt & Structured API Card */}
          <div className="bg-white rounded-xl border border-slate-200/80 p-5 shadow-2xs space-y-3.5">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-violet-50 text-violet-600 flex items-center justify-center">
                <Bot className="w-4 h-4" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-slate-900">AI Agent / MCP 机器可读情报源</h3>
                <p className="text-[11px] text-slate-500">参考 VulnHot 架构，提供零大模型开销的 llms.txt、Markdown 与 JSON 订阅接口</p>
              </div>
            </div>

            {[
              { key: 'llms', label: 'llms.txt（AI Agent 入口索引）', url: llmsTxtUrl },
              { key: 'agent_json', label: 'Agent JSON Feed（结构化行动建议）', url: agentJsonUrl },
              { key: 'agent_md', label: 'Agent Markdown Feed（低 Token 摘要）', url: agentMdUrl },
              { key: 'brief_md', label: '每日安全简报 Markdown（规则直出）', url: dailyBriefMdUrl },
            ].map((ep) => (
              <div key={ep.key} className="p-2.5 rounded-lg bg-slate-50 border border-slate-200/80 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-700">{ep.label}</span>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => copyText(ep.key, ep.url)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-white border border-slate-200 hover:border-indigo-300 text-slate-700 font-semibold cursor-pointer"
                    >
                      {copiedKey === ep.key ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
                      {copiedKey === ep.key ? '已复制' : '复制'}
                    </button>
                    <a
                      href={ep.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center px-1.5 py-0.5 rounded bg-white border border-slate-200 hover:border-indigo-300 text-slate-600"
                    >
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  </div>
                </div>
                <div className="font-mono text-[10px] text-slate-500 break-all">{ep.url}</div>
              </div>
            ))}
          </div>
        </div>
      ) : subTab === 'subscriptions' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {subscriptions.map((sub) => (
            <div
              key={sub.id}
              className="bg-white rounded-xl border border-slate-200/80 p-5 shadow-2xs flex flex-col justify-between gap-4"
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-bold text-slate-900">{sub.name}</h3>
                    <div className="flex flex-wrap gap-1.5 mt-2 text-[11px]">
                      {sub.severities.map((s) => (
                        <span key={s} className="px-2 py-0.5 rounded bg-rose-50 text-rose-700 font-semibold border border-rose-200">
                          {s}
                        </span>
                      ))}
                      {sub.only_kev && (
                        <span className="px-2 py-0.5 rounded bg-rose-600 text-white font-semibold">仅CISA KEV</span>
                      )}
                      {sub.only_public_poc && (
                        <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold border border-emerald-200">
                          需含公开PoC
                        </span>
                      )}
                      <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-mono">
                        CVSS ≥ {sub.min_cvss}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-mono">
                        EPSS ≥ {Math.round(sub.min_epss * 100)}%
                      </span>
                    </div>
                  </div>
                  <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer">
                    <input
                      type="checkbox"
                      checked={sub.enabled}
                      onChange={async () => {
                        await updateAlertSubscription(sub.id, { enabled: !sub.enabled });
                        loadData();
                      }}
                    />
                    <span className={sub.enabled ? 'text-emerald-600 font-semibold' : 'text-slate-400'}>
                      {sub.enabled ? '启用' : '暂停'}
                    </span>
                  </label>
                </div>

                {sub.vendor_keywords?.length > 0 && (
                  <div className="text-xs text-slate-500">
                    关注厂商/组件：
                    {sub.vendor_keywords.map((kw) => (
                      <span key={kw} className="ml-1.5 px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-medium">
                        {kw}
                      </span>
                    ))}
                  </div>
                )}

                <div className="text-xs text-slate-500 flex flex-wrap items-center gap-1.5">
                  <span>绑定通道：</span>
                  {sub.channel_ids.map((cid) => {
                    const ch = channelMap.get(cid);
                    if (!ch) return null;
                    const meta = CHANNEL_META[ch.channel_type];
                    return (
                      <span
                        key={cid}
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-medium ${meta.bg} ${meta.color}`}
                      >
                        {meta.label} · {ch.name}
                      </span>
                    );
                  })}
                </div>
              </div>

              <div className="flex items-center justify-between pt-3 border-t border-slate-100 text-xs">
                <span className="text-slate-400">推送模式：实时触发 (Realtime)</span>
                <div className="flex items-center gap-2">
                  <button
                    disabled={busyId === sub.id}
                    onClick={() => handleDispatchSub(sub)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer disabled:opacity-50"
                  >
                    <Play className="w-3.5 h-3.5" />
                    {busyId === sub.id ? '正在匹配推送...' : '立即匹配并推送'}
                  </button>
                  <button
                    onClick={async () => {
                      await deleteAlertSubscription(sub.id);
                      loadData();
                    }}
                    className="p-1.5 text-slate-400 hover:text-rose-600 cursor-pointer"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      ) : subTab === 'channels' ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {channels.map((ch) => {
            const meta = CHANNEL_META[ch.channel_type] || CHANNEL_META.dingtalk;
            return (
              <div
                key={ch.id}
                className="bg-white rounded-xl border border-slate-200/80 p-5 shadow-2xs flex flex-col justify-between gap-4"
              >
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between">
                    <div className="flex items-center gap-2.5">
                      <div className={`w-9 h-9 rounded-lg border flex items-center justify-center ${meta.bg}`}>
                        {meta.icon}
                      </div>
                      <div>
                        <span className={`text-[11px] font-bold ${meta.color}`}>{meta.label}</span>
                        <h3 className="text-sm font-bold text-slate-900">{ch.name}</h3>
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={ch.enabled}
                      onChange={async () => {
                        await updateAlertChannel(ch.id, { enabled: !ch.enabled });
                        loadData();
                      }}
                      className="cursor-pointer"
                    />
                  </div>
                  <p className="text-xs text-slate-400">{meta.hint}</p>
                  <div className="bg-slate-50 rounded-lg p-2.5 font-mono text-[11px] text-slate-600 truncate">
                    {ch.config_json?.webhook_masked || ch.config_json?.webhook || ch.config_json?.phones || ch.config_json?.to || '未配置目标地址'}
                  </div>
                </div>
                <div className="flex items-center justify-between pt-3 border-t border-slate-100 text-xs">
                  <span className="text-[11px] text-slate-400">
                    {ch.last_test_status ? (
                      <span className="inline-flex items-center gap-1 text-emerald-600 font-medium">
                        <CheckCircle2 className="w-3.5 h-3.5" /> {ch.last_test_status}
                      </span>
                    ) : (
                      '尚未测试'
                    )}
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      disabled={busyId === ch.id}
                      onClick={() => handleTestChannel(ch)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-indigo-50 hover:text-indigo-700 font-semibold text-slate-700 cursor-pointer"
                    >
                      <Send className="w-3 h-3" /> 发送测试告警
                    </button>
                    <button
                      onClick={async () => {
                        await deleteAlertChannel(ch.id);
                        loadData();
                      }}
                      className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                <tr>
                  <th className="py-3 px-5">漏洞编号</th>
                  <th className="py-3 px-3">通道类型</th>
                  <th className="py-3 px-3">状态</th>
                  <th className="py-3 px-3">回执说明</th>
                  <th className="py-3 px-3">报文</th>
                  <th className="py-3 px-5 text-right">时间</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {logs.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-12 text-center text-slate-400">
                      暂无推送日志，请点击「发送测试告警」或「立即匹配并推送」查看实时分发记录。
                    </td>
                  </tr>
                ) : (
                  logs.map((l) => (
                    <tr key={l.id}>
                      <td className="py-3 px-5 font-mono font-bold text-indigo-700">{l.cve_id}</td>
                      <td className="py-3 px-3 font-medium">
                        {CHANNEL_META[l.channel_type as AlertChannelType]?.label || l.channel_type}
                      </td>
                      <td className="py-3 px-3">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                            l.status.includes('OK') ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-50 text-rose-700'
                          }`}
                        >
                          {l.status}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-600 max-w-md truncate">{l.response_detail}</td>
                      <td className="py-3 px-3">
                        <button
                          onClick={() => setPreviewPayload(l.payload_preview)}
                          className="text-indigo-600 hover:underline font-medium cursor-pointer"
                        >
                          查看报文
                        </button>
                      </td>
                      <td className="py-3 px-5 text-right font-mono text-slate-400">
                        {new Date(l.created_at).toLocaleString()}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Add Channel Modal */}
      {chModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-[2px]">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-md overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-100 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">新增预警通知通道</h3>
              <button onClick={() => setChModal(false)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleCreateChannel} className="p-6 space-y-4 text-xs">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">通道类型</label>
                <div className="grid grid-cols-5 gap-1.5">
                  {(['dingtalk', 'feishu', 'wecom', 'sms', 'email'] as AlertChannelType[]).map((t) => (
                    <button
                      type="button"
                      key={t}
                      onClick={() => setChForm({ ...chForm, channel_type: t })}
                      className={`py-2 rounded-lg border text-center font-semibold cursor-pointer ${
                        chForm.channel_type === t
                          ? 'bg-indigo-600 text-white border-indigo-600'
                          : 'bg-white text-slate-600 border-slate-200'
                      }`}
                    >
                      {CHANNEL_META[t].label.replace('机器人', '').replace('网关', '')}
                    </button>
                  ))}
                </div>
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">通道名称 *</label>
                <input
                  required
                  value={chForm.name}
                  onChange={(e) => setChForm({ ...chForm, name: e.target.value })}
                  placeholder="如：核心业务安全应急群"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                />
              </div>
              {['dingtalk', 'feishu', 'wecom'].includes(chForm.channel_type) && (
                <>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Webhook URL *</label>
                    <input
                      required
                      value={chForm.webhook}
                      onChange={(e) => setChForm({ ...chForm, webhook: e.target.value })}
                      placeholder="https://oapi.dingtalk.com/robot/send?access_token=..."
                      className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">加签密钥Secret（可选）</label>
                    <input
                      value={chForm.secret}
                      onChange={(e) => setChForm({ ...chForm, secret: e.target.value })}
                      placeholder="SEC..."
                      className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                    />
                  </div>
                </>
              )}
              {chForm.channel_type === 'sms' && (
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">接收手机号（逗号分隔）*</label>
                  <input
                    required
                    value={chForm.phones}
                    onChange={(e) => setChForm({ ...chForm, phones: e.target.value })}
                    placeholder="13800138000,13900139000"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
              )}
              {chForm.channel_type === 'email' && (
                <>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">SMTP服务器</label>
                    <input
                      value={chForm.smtpHost}
                      onChange={(e) => setChForm({ ...chForm, smtpHost: e.target.value })}
                      className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">收件人邮箱（逗号分隔）*</label>
                    <input
                      required
                      value={chForm.to}
                      onChange={(e) => setChForm({ ...chForm, to: e.target.value })}
                      placeholder="secops@company.com"
                      className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                    />
                  </div>
                </>
              )}
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setChModal(false)} className="px-4 py-2 rounded-lg border border-slate-200 cursor-pointer">
                  取消
                </button>
                <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 text-white font-semibold cursor-pointer">
                  保存通道
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add Subscription Modal */}
      {subModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-[2px]">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-100 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-rose-600" /> 新建高危漏洞预警订阅
              </h3>
              <button onClick={() => setSubModal(false)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleCreateSub} className="p-6 space-y-4 text-xs">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">订阅策略名称 *</label>
                <input
                  required
                  value={subForm.name}
                  onChange={(e) => setSubForm({ ...subForm, name: e.target.value })}
                  placeholder="如：容器与网关超危漏洞实时告警"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">最低CVSS V3评分</label>
                  <input
                    type="number"
                    step="0.5"
                    min="0"
                    max="10"
                    value={subForm.min_cvss}
                    onChange={(e) => setSubForm({ ...subForm, min_cvss: parseFloat(e.target.value) || 0 })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">最低EPSS概率 (0~1)</label>
                  <input
                    type="number"
                    step="0.1"
                    min="0"
                    max="1"
                    value={subForm.min_epss}
                    onChange={(e) => setSubForm({ ...subForm, min_epss: parseFloat(e.target.value) || 0 })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
              </div>
              <div className="flex flex-wrap gap-4">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={subForm.only_kev}
                    onChange={(e) => setSubForm({ ...subForm, only_kev: e.target.checked })}
                  />
                  <span>仅限CISA KEV在野利用</span>
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={subForm.only_public_poc}
                    onChange={(e) => setSubForm({ ...subForm, only_public_poc: e.target.checked })}
                  />
                  <span>必须包含公开PoC/Exploit</span>
                </label>
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">关注厂商/组件关键词（可选，逗号分隔）</label>
                <input
                  value={subForm.vendorKeywordsStr}
                  onChange={(e) => setSubForm({ ...subForm, vendorKeywordsStr: e.target.value })}
                  placeholder="Apache, Fortinet, Kubernetes, Next.js"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1.5">选择推送通知通道</label>
                <div className="flex flex-wrap gap-2">
                  {channels.map((ch) => {
                    const checked = subForm.channel_ids.includes(ch.id);
                    return (
                      <button
                        type="button"
                        key={ch.id}
                        onClick={() =>
                          setSubForm((f) => ({
                            ...f,
                            channel_ids: checked
                              ? f.channel_ids.filter((id) => id !== ch.id)
                              : [...f.channel_ids, ch.id],
                          }))
                        }
                        className={`px-2.5 py-1.5 rounded-lg border font-medium cursor-pointer ${
                          checked
                            ? 'bg-indigo-600 text-white border-indigo-600'
                            : 'bg-white text-slate-600 border-slate-200'
                        }`}
                      >
                        {CHANNEL_META[ch.channel_type]?.label} · {ch.name}
                      </button>
                    );
                  })}
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setSubModal(false)} className="px-4 py-2 rounded-lg border border-slate-200 cursor-pointer">
                  取消
                </button>
                <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 text-white font-semibold cursor-pointer">
                  创建订阅
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Payload Preview Modal */}
      {previewPayload && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-[2px]">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">推送报文预览 (Payload JSON)</h3>
              <button onClick={() => setPreviewPayload(null)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <pre className="p-5 bg-slate-900 text-emerald-300 font-mono text-xs overflow-auto max-h-[65vh]">
              {previewPayload}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};
