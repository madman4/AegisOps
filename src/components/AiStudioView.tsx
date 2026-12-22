import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FlaskConical,
  Loader2,
  Plus,
  Send,
  Settings2,
  Shield,
  ShieldCheck,
  Sparkles,
  Trash2,
  Wifi,
  X,
} from 'lucide-react';
import {
  createAiChannel,
  createDefenseRule,
  deleteAiChannel,
  deleteAiRule,
  fetchAiOverview,
  generateAiRule,
  testAiChannel,
  testAiChannelDraft,
  updateAiChannel,
  validateAiRule,
  type AiRuleValidationResult,
  type AiTestResult,
  type DefenseProductType,
} from '../api';
import type { AiChannel, AiGeneratedRule } from '../types';

interface AiStudioViewProps {
  initialCveId?: string;
  initialPoc?: string;
  embedded?: boolean;
  onRulePublished?: () => void;
}

const RULE_TYPES = [
  { id: 'waf_modsec', label: 'WAF/ModSecurity防护规则', ext: 'conf' },
  { id: 'suricata', label: 'Suricata/Snort IDS流量规则', ext: 'rules' },
  { id: 'nuclei', label: 'Nuclei无害化资产检测模板', ext: 'yaml' },
  { id: 'sigma', label: 'Sigma SIEM日志检测规则', ext: 'yml' },
  { id: 'python_audit', label: 'Python自动化合规巡检脚本', ext: 'py' },
];

const DEFAULT_SAMPLE_PAYLOADS: Record<string, string> = {
  waf_modsec: `PUT /api/v1/status/../../WEB-INF/web.xml HTTP/1.1\nHost: target.example.com\nContent-Range: bytes 0-100/200\nx-middleware-subrequest: src/middleware`,
  suricata: `GET /api/v1/status?cmd=$(id)&path=../../etc/passwd HTTP/1.1\nHost: target.example.com\nUser-Agent: Mozilla/5.0`,
  nuclei: `HTTP/1.1 200 OK\nServer: Apache Tomcat/10.1.34\nContent-Type: application/json\n\n{"status":"ok"}`,
  sigma: `{"timestamp":"2026-12-22T03:00:00Z","cs-uri-stem":"/api/v1/status","sc-status":500,"c-ip":"198.51.100.10","method":"PUT"}`,
  python_audit: `https://app.example.com`,
};

function mapRuleTypeToDefenseProduct(ruleType: string): DefenseProductType {
  if (ruleType === 'waf_modsec') return 'waf';
  if (ruleType === 'suricata' || ruleType === 'sigma') return 'siem_detection';
  return 'edr';
}

export const AiStudioView: React.FC<AiStudioViewProps> = ({
  initialCveId = '',
  initialPoc = '',
  embedded = false,
  onRulePublished,
}) => {
  const [subTab, setSubTab] = useState<'studio' | 'channels'>('studio');
  const [channels, setChannels] = useState<AiChannel[]>([]);
  const [rules, setRules] = useState<AiGeneratedRule[]>([]);
  const [loading, setLoading] = useState(true);

  const [cveId, setCveId] = useState(initialCveId || 'CVE-2025-24813');
  const [selectedRuleTypes, setSelectedRuleTypes] = useState<string[]>(
    RULE_TYPES.map((r) => r.id)
  );
  const [taskStates, setTaskStates] = useState<
    Record<
      string,
      {
        status: 'idle' | 'pending' | 'running' | 'ok' | 'cached' | 'failed';
        durationMs?: number;
        mode?: string;
        error?: string;
        rule?: AiGeneratedRule;
      }
    >
  >({});
  const [forceRegenerate, setForceRegenerate] = useState(false);
  const [selectedChannelId, setSelectedChannelId] = useState('');
  const [inputPoc, setInputPoc] = useState(initialPoc || '');
  const [generating, setGenerating] = useState(false);
  const [activeRule, setActiveRule] = useState<AiGeneratedRule | null>(null);
  const [copied, setCopied] = useState(false);

  // Rule Editing, Validation, Dry-Run Simulation & Publish to Defense Rules Center
  const [editableCode, setEditableCode] = useState('');
  const [isEditingCode, setIsEditingCode] = useState(false);
  const [samplePayload, setSamplePayload] = useState(DEFAULT_SAMPLE_PAYLOADS.waf_modsec);
  const [validating, setValidating] = useState(false);
  const [validationResult, setValidationResult] = useState<AiRuleValidationResult | null>(null);
  const [publishing, setPublishing] = useState(false);
  const [publishMessage, setPublishMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Add / Edit AI Channel Modal + Live Connectivity Test State
  const [chModal, setChModal] = useState(false);
  const [editingChId, setEditingChId] = useState<string | null>(null);
  const [editingKeyHint, setEditingKeyHint] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [cardTestResults, setCardTestResults] = useState<Record<string, AiTestResult>>({});
  const [modalTesting, setModalTesting] = useState(false);
  const [modalTestResult, setModalTestResult] = useState<AiTestResult | null>(null);
  const [savingCh, setSavingCh] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [chForm, setChForm] = useState({
    name: '',
    provider: 'deepseek',
    base_url: 'https://api.deepseek.com/v1',
    api_key: '',
    model_name: 'deepseek-chat',
    temperature: 0.2,
    is_default: true,
    enabled: true,
  });

  const PROVIDER_PRESETS: Record<string, { base_url: string; model_name: string }> = {
    deepseek: { base_url: 'https://api.deepseek.com/v1', model_name: 'deepseek-chat' },
    openai: { base_url: 'https://api.openai.com/v1', model_name: 'gpt-4o' },
    qwen: { base_url: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model_name: 'qwen-max' },
    gemini: { base_url: 'https://generativelanguage.googleapis.com/v1beta/openai', model_name: 'gemini-2.5-pro' },
    ollama: { base_url: 'http://host.docker.internal:11434/v1', model_name: 'qwen2.5-coder:14b' },
    custom: { base_url: '', model_name: '' },
  };

  const openCreateChannel = () => {
    setEditingChId(null);
    setEditingKeyHint('');
    setShowKey(false);
    setModalTestResult(null);
    setSaveError(null);
    setChForm({
      name: '',
      provider: 'deepseek',
      base_url: 'https://api.deepseek.com/v1',
      api_key: '',
      model_name: 'deepseek-chat',
      temperature: 0.2,
      is_default: channels.length === 0,
      enabled: true,
    });
    setChModal(true);
  };

  const openEditChannel = (ch: AiChannel) => {
    setEditingChId(ch.id);
    setEditingKeyHint(ch.has_api_key ? `当前已配置 (${ch.api_key_masked})，留空则保持原Key不变` : '尚未配置API Key，填入后立即生效');
    setShowKey(false);
    setModalTestResult(null);
    setSaveError(null);
    setChForm({
      name: ch.name,
      provider: ch.provider,
      base_url: ch.base_url,
      api_key: '',
      model_name: ch.model_name,
      temperature: ch.temperature ?? 0.2,
      is_default: ch.is_default,
      enabled: ch.enabled,
    });
    setChModal(true);
  };

  const handleTestCardChannel = async (ch: AiChannel) => {
    setTestingId(ch.id);
    try {
      const res = await testAiChannel(ch.id);
      setCardTestResults((prev) => ({ ...prev, [ch.id]: res }));
    } catch (e: any) {
      setCardTestResults((prev) => ({
        ...prev,
        [ch.id]: {
          ok: false,
          httpStatus: 0,
          durationMs: 0,
          endpoint: ch.base_url,
          errorCategory: '前端请求异常',
          rawError: e?.message || '未知错误',
        },
      }));
    } finally {
      setTestingId(null);
    }
  };

  const handleTestModalDraft = async () => {
    setModalTesting(true);
    setModalTestResult(null);
    try {
      const res = await testAiChannelDraft({
        id: editingChId,
        provider: chForm.provider,
        base_url: chForm.base_url.trim(),
        api_key: chForm.api_key.trim(),
        model_name: chForm.model_name.trim(),
      });
      setModalTestResult(res);
    } catch (e: any) {
      setModalTestResult({
        ok: false,
        httpStatus: 0,
        durationMs: 0,
        endpoint: chForm.base_url,
        errorCategory: '测试请求异常',
        rawError: e?.message || '未知错误',
      });
    } finally {
      setModalTesting(false);
    }
  };

  useEffect(() => {
    if (initialCveId) setCveId(initialCveId);
    if (initialPoc) setInputPoc(initialPoc);
  }, [initialCveId, initialPoc]);

  useEffect(() => {
    if (!activeRule) {
      setEditableCode('');
      setIsEditingCode(false);
      setValidationResult(null);
      setPublishMessage(null);
      return;
    }
    setEditableCode(activeRule.generated_code || '');
    setIsEditingCode(false);
    setValidationResult(null);
    setPublishMessage(null);
    setSamplePayload(DEFAULT_SAMPLE_PAYLOADS[activeRule.rule_type] || '');
  }, [activeRule?.id]);

  const enabledChannels = channels.filter((c) => c.enabled);

  const loadData = () => {
    fetchAiOverview()
      .then((res) => {
        setChannels(res.channels);
        setRules(res.rules);
        const activeList = res.channels.filter((c) => c.enabled);
        const currentStillEnabled = activeList.some((c) => c.id === selectedChannelId);
        if (!currentStillEnabled) {
          const def = activeList.find((c) => c.is_default) || activeList[0];
          setSelectedChannelId(def ? def.id : '');
        }
        if (!activeRule && res.rules.length) {
          setActiveRule(res.rules[0]);
        }
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadData();
  }, []);

  const toggleRuleType = (id: string) => {
    if (generating) return;
    setSelectedRuleTypes((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const toggleSelectAllRules = () => {
    if (generating) return;
    if (selectedRuleTypes.length === RULE_TYPES.length) {
      setSelectedRuleTypes([]);
    } else {
      setSelectedRuleTypes(RULE_TYPES.map((r) => r.id));
    }
  };

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedRuleTypes.length || generating) return;

    setGenerating(true);
    // Initialize queue statuses for all selected rule types
    const initStates: typeof taskStates = {};
    for (const rt of RULE_TYPES) {
      if (selectedRuleTypes.includes(rt.id)) {
        initStates[rt.id] = { status: 'pending' };
      }
    }
    setTaskStates(initStates);

    let firstSucceeded: AiGeneratedRule | null = null;

    for (const rtId of selectedRuleTypes) {
      const t0 = Date.now();
      setTaskStates((prev) => ({
        ...prev,
        [rtId]: { status: 'running' },
      }));
      try {
        const res = await generateAiRule({
          cveId: cveId.trim() || undefined,
          aiChannelId: selectedChannelId || undefined,
          ruleType: rtId,
          inputPoc: inputPoc.trim(),
          forceRegenerate,
        });
        const durationMs = Date.now() - t0;
        setTaskStates((prev) => ({
          ...prev,
          [rtId]: {
            status: res.reused ? 'cached' : 'ok',
            durationMs,
            mode: res.rule.mode,
            rule: res.rule,
          },
        }));
        if (!firstSucceeded) {
          firstSucceeded = res.rule;
          setActiveRule(res.rule);
        }
        loadData();
      } catch (err: any) {
        const durationMs = Date.now() - t0;
        setTaskStates((prev) => ({
          ...prev,
          [rtId]: {
            status: 'failed',
            durationMs,
            error: err?.message || '生成失败',
          },
        }));
      }
    }

    setGenerating(false);
    loadData();
  };

  const handleCopy = () => {
    if (!activeRule) return;
    navigator.clipboard?.writeText(editableCode || activeRule.generated_code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const handleDownload = () => {
    if (!activeRule) return;
    const ext = RULE_TYPES.find((r) => r.id === activeRule.rule_type)?.ext || 'txt';
    const blob = new Blob([editableCode || activeRule.generated_code], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeRule.cve_id || 'custom'}-${activeRule.rule_type}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleValidateRule = async () => {
    if (!activeRule || validating) return;
    setValidating(true);
    setPublishMessage(null);
    try {
      const res = await validateAiRule({
        rule_type: activeRule.rule_type,
        code: editableCode,
        sample_payload: samplePayload,
      });
      setValidationResult(res);
    } catch (err: any) {
      setValidationResult({
        ok: false,
        valid: false,
        rule_type: activeRule.rule_type,
        score: 0,
        summary: `校验请求失败：${err?.message || '未知错误'}`,
        checks: [],
        errors: [err?.message || '请求失败'],
        warnings: [],
        simulation: {
          ran: false,
          matched: false,
          verdict: '未执行模拟测试',
          matched_patterns: [],
          tested_patterns: 0,
        },
      });
    } finally {
      setValidating(false);
    }
  };

  const handlePublishToDefenseCenter = async () => {
    if (!activeRule || publishing) return;
    setPublishing(true);
    setPublishMessage(null);
    try {
      const productType = mapRuleTypeToDefenseProduct(activeRule.rule_type);
      const res = await createDefenseRule({
        product_type: productType,
        name: activeRule.title,
        cve_id: activeRule.cve_id || '',
        rule_content: editableCode || activeRule.generated_code,
        description: activeRule.explanation || '由 AI检测和防护规则工坊生成并发布',
        action: productType === 'waf' ? 'block' : 'alert',
        severity: 'high',
        status: 'draft',
      });
      const productLabel =
        productType === 'waf' ? 'WAF' : productType === 'siem_detection' ? '检测模型' : 'EDR';
      setPublishMessage({
        type: 'ok',
        text: `已发布至「防护规则中心 · ${productLabel}」(${res.rule.rule_code})，状态为草稿待审核下发`,
      });
      onRulePublished?.();
    } catch (err: any) {
      setPublishMessage({
        type: 'err',
        text: `发布失败：${err?.message || '未知错误'}`,
      });
    } finally {
      setPublishing(false);
    }
  };

  const handleSaveChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!chForm.name.trim() || !chForm.base_url.trim() || !chForm.model_name.trim()) {
      setSaveError('请完整填写通道名称、API接口地址和模型名称。');
      return;
    }
    setSavingCh(true);
    setSaveError(null);
    try {
      if (editingChId) {
        await updateAiChannel(editingChId, {
          name: chForm.name.trim(),
          provider: chForm.provider,
          base_url: chForm.base_url.trim(),
          model_name: chForm.model_name.trim(),
          temperature: chForm.temperature,
          is_default: chForm.is_default,
          enabled: chForm.enabled,
          ...(chForm.api_key.trim() ? { api_key: chForm.api_key.trim() } : {}),
        });
      } else {
        await createAiChannel(chForm);
      }
      setChModal(false);
      loadData();
    } catch (err: any) {
      setSaveError(err?.message || '保存配置失败，请检查后端日志。');
    } finally {
      setSavingCh(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Header Banner or Compact Embedded Switcher */}
      {embedded ? (
        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-bold shrink-0">
              <Sparkles className="w-3.5 h-3.5" /> AI检测和防护规则工坊
            </span>
            <span className="text-slate-500 truncate">辅助管理员生成、语法校验与报文模拟测试规则，一键发布至规则库</span>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => setSubTab('studio')}
              className={`px-3 py-1 rounded-md font-semibold cursor-pointer ${
                subTab === 'studio' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              规则生成与验证 ({rules.length})
            </button>
            <button
              type="button"
              onClick={() => setSubTab('channels')}
              className={`px-3 py-1 rounded-md font-semibold cursor-pointer ${
                subTab === 'channels' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              AI通道配置 ({channels.length})
            </button>
          </div>
        </div>
      ) : (
        <div className="rounded-xl bg-gradient-to-r from-slate-900 via-indigo-950 to-purple-950 text-white p-6 shadow-sm flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1.5 max-w-2xl">
            <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-white/15 text-xs font-medium">
              <Sparkles className="w-3.5 h-3.5 text-amber-300" />
              AI安全规则与自动化巡检工坊
            </div>
            <h2 className="text-lg font-bold">基于漏洞情报与PoC自动生成检测/防护规则与脚本</h2>
            <p className="text-xs text-indigo-100/85 leading-relaxed">
              支持对接DeepSeek/OpenAI/通义千问/本地Ollama等OpenAI兼容大模型通道，自动输出ModSecurity WAF虚拟补丁、Suricata IDS规则、Nuclei无害检测模板、Sigma日志规则及Python合规巡检脚本，生成结果自动归档至本地规则库，支持一键导出与复用。
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setSubTab('studio')}
              className={`px-3.5 py-2 rounded-lg text-xs font-semibold cursor-pointer ${
                subTab === 'studio' ? 'bg-white text-indigo-900' : 'bg-white/10 text-white hover:bg-white/20'
              }`}
            >
              规则生成工坊 ({rules.length})
            </button>
            <button
              onClick={() => setSubTab('channels')}
              className={`px-3.5 py-2 rounded-lg text-xs font-semibold cursor-pointer ${
                subTab === 'channels' ? 'bg-white text-indigo-900' : 'bg-white/10 text-white hover:bg-white/20'
              }`}
            >
              AI通道配置 ({channels.length})
            </button>
          </div>
        </div>
      )}

      {loading ? (
        <div className="h-72 bg-white rounded-xl border border-slate-200 animate-pulse" />
      ) : subTab === 'studio' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Left: Generator Form */}
          <div className="lg:col-span-5 space-y-4">
            <form
              onSubmit={handleGenerate}
              className="bg-white rounded-xl border border-slate-200/80 p-5 shadow-2xs space-y-4 text-xs"
            >
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <Bot className="w-4 h-4 text-indigo-600" />
                生成参数配置
              </h3>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">关联CVE编号</label>
                  <input
                    value={cveId}
                    onChange={(e) => setCveId(e.target.value)}
                    placeholder="如CVE-2025-24813"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">选择AI模型通道</label>
                  <select
                    value={selectedChannelId}
                    onChange={(e) => setSelectedChannelId(e.target.value)}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white focus:outline-none focus:border-indigo-500"
                  >
                    {enabledChannels.length === 0 ? (
                      <option value="">无启用通道（使用内置防御引擎）</option>
                    ) : (
                      enabledChannels.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} ({c.model_name})
                        </option>
                      ))
                    )}
                  </select>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="font-semibold text-slate-700">
                    目标生成规则/脚本类型（支持多选批量执行）
                  </label>
                  <button
                    type="button"
                    disabled={generating}
                    onClick={toggleSelectAllRules}
                    className="text-[11px] font-semibold text-indigo-600 hover:text-indigo-800 cursor-pointer disabled:opacity-40"
                  >
                    {selectedRuleTypes.length === RULE_TYPES.length ? '取消全选' : '全选5项'}
                  </button>
                </div>
                <div className="grid grid-cols-1 gap-1.5">
                  {RULE_TYPES.map((rt) => {
                    const checked = selectedRuleTypes.includes(rt.id);
                    const st = taskStates[rt.id];
                    return (
                      <div
                        key={rt.id}
                        onClick={() => {
                          if ((st?.status === 'ok' || st?.status === 'cached') && st.rule) {
                            setActiveRule(st.rule);
                          } else {
                            toggleRuleType(rt.id);
                          }
                        }}
                        className={`px-3 py-2 rounded-lg border text-left font-medium flex items-center justify-between gap-2 transition-colors cursor-pointer ${
                          st?.status === 'running'
                            ? 'bg-indigo-50/90 border-indigo-400 text-indigo-900'
                            : (st?.status === 'ok' || st?.status === 'cached') && activeRule?.id === st.rule?.id
                            ? 'bg-emerald-50/80 border-emerald-400 text-emerald-900'
                            : checked
                            ? 'bg-indigo-50/50 border-indigo-300 text-indigo-900'
                            : 'bg-white border-slate-200 text-slate-600 hover:border-indigo-200'
                        }`}
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={generating}
                            onChange={() => toggleRuleType(rt.id)}
                            onClick={(e) => e.stopPropagation()}
                            className="rounded text-indigo-600 cursor-pointer"
                          />
                          <span className="truncate">{rt.label}</span>
                        </div>

                        <div className="flex items-center gap-2 shrink-0">
                          {st?.status === 'pending' && (
                            <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-500 text-[10px] font-mono font-semibold">
                              PENDING
                            </span>
                          )}
                          {st?.status === 'running' && (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-indigo-100 text-indigo-700 text-[10px] font-mono font-semibold">
                              <Loader2 className="w-3 h-3 animate-spin" />
                              RUNNING
                            </span>
                          )}
                          {st?.status === 'ok' && (
                            <span
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-700 text-[10px] font-mono font-bold"
                              title="新生成并已归档至规则库，点击预览"
                            >
                              <CheckCircle2 className="w-3 h-3" />
                              OK {st.durationMs ? `${(st.durationMs / 1000).toFixed(1)}s` : ''}
                            </span>
                          )}
                          {st?.status === 'cached' && (
                            <span
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-sky-100 text-sky-700 text-[10px] font-mono font-bold"
                              title="命中规则库已有结果，零Token消耗直接复用"
                            >
                              <CheckCircle2 className="w-3 h-3" />
                              已入库复用
                            </span>
                          )}
                          {st?.status === 'failed' && (
                            <span
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 text-[10px] font-mono font-bold"
                              title={st.error}
                            >
                              <AlertCircle className="w-3 h-3" />
                              FAILED
                            </span>
                          )}
                          <span className="font-mono text-[10px] text-slate-400">.{rt.ext}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">
                  参考PoC/HTTP报文/漏洞通告特征（可选）
                </label>
                <textarea
                  rows={4}
                  value={inputPoc}
                  onChange={(e) => setInputPoc(e.target.value)}
                  placeholder="粘贴漏洞触发路径、关键请求头或技术通告描述，AI将结合库内CVE情报提取检测与拦截特征..."
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div className="flex items-center justify-between text-[11px] text-slate-500">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={forceRegenerate}
                    disabled={generating}
                    onChange={(e) => setForceRegenerate(e.target.checked)}
                    className="rounded text-indigo-600"
                  />
                  <span>强制重新生成（默认优先复用规则库已有结果，不重复消耗Token）</span>
                </label>
              </div>

              <button
                disabled={generating || selectedRuleTypes.length === 0}
                type="submit"
                className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold flex items-center justify-center gap-2 shadow-xs cursor-pointer disabled:opacity-60"
              >
                <Sparkles className={`w-4 h-4 ${generating ? 'animate-spin' : ''}`} />
                {generating
                  ? `批量任务执行中 (${Object.values(taskStates).filter((s) => s.status === 'ok' || s.status === 'cached' || s.status === 'failed').length}/${selectedRuleTypes.length})...`
                  : `一键批量生成选中规则 (${selectedRuleTypes.length} 项)`}
              </button>
            </form>

            {/* Generated History List */}
            <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2">
              <div className="text-xs font-bold text-slate-700 px-1">历史生成规则库 ({rules.length})</div>
              <div className="space-y-1.5 max-h-64 overflow-y-auto">
                {rules.map((r) => (
                  <div
                    key={r.id}
                    onClick={() => setActiveRule(r)}
                    className={`p-2.5 rounded-lg border cursor-pointer flex items-center justify-between gap-2 text-xs ${
                      activeRule?.id === r.id
                        ? 'bg-indigo-50/80 border-indigo-300'
                        : 'bg-white border-slate-100 hover:bg-slate-50'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="font-semibold text-slate-800 truncate">{r.title}</div>
                      <div className="text-[10px] text-slate-400 font-mono mt-0.5">
                        {r.cve_id || 'CUSTOM'} · {r.rule_type} · {r.mode === 'live_ai' ? '实时AI' : '内置引擎'}
                      </div>
                    </div>
                    <button
                      onClick={async (e) => {
                        e.stopPropagation();
                        await deleteAiRule(r.id);
                        if (activeRule?.id === r.id) setActiveRule(null);
                        loadData();
                      }}
                      className="p-1 text-slate-300 hover:text-rose-600 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Right: Code Output Viewer + Validation & Dry-Run Console */}
          <div className="lg:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs flex flex-col overflow-hidden">
            {activeRule ? (
              <>
                <div className="px-5 py-4 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[11px] font-bold">
                        {activeRule.rule_type}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[11px] font-semibold">
                        {activeRule.mode === 'live_ai' ? 'Live AI生成' : '内置防御规则引擎合成'}
                      </span>
                      {validationResult && (
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-bold inline-flex items-center gap-1 ${
                            validationResult.valid
                              ? 'bg-emerald-100 text-emerald-800'
                              : 'bg-rose-100 text-rose-800'
                          }`}
                        >
                          {validationResult.valid ? (
                            <CheckCircle2 className="w-3 h-3" />
                          ) : (
                            <AlertCircle className="w-3 h-3" />
                          )}
                          {validationResult.valid ? `校验通过 · ${validationResult.score}分` : '语法有误'}
                        </span>
                      )}
                    </div>
                    <h3 className="text-sm font-bold text-slate-900 mt-1">{activeRule.title}</h3>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setIsEditingCode((v) => !v)}
                      className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border text-xs font-semibold cursor-pointer ${
                        isEditingCode
                          ? 'border-indigo-300 bg-indigo-50 text-indigo-700'
                          : 'border-slate-200 hover:bg-slate-50 text-slate-700'
                      }`}
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                      {isEditingCode ? '完成编辑' : '编辑代码'}
                    </button>
                    <button
                      type="button"
                      disabled={validating}
                      onClick={handleValidateRule}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-emerald-200 bg-emerald-50 hover:bg-emerald-100 text-xs font-semibold text-emerald-800 cursor-pointer disabled:opacity-60"
                    >
                      {validating ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <FlaskConical className="w-3.5 h-3.5" />
                      )}
                      校验与测试
                    </button>
                    <button
                      type="button"
                      disabled={publishing}
                      onClick={handlePublishToDefenseCenter}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-xs font-semibold text-white cursor-pointer disabled:opacity-60"
                    >
                      {publishing ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Send className="w-3.5 h-3.5" />
                      )}
                      发布至防护规则中心
                    </button>
                    <button
                      type="button"
                      onClick={handleCopy}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-semibold text-slate-700 cursor-pointer"
                    >
                      {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                      {copied ? '已复制' : '复制'}
                    </button>
                    <button
                      type="button"
                      onClick={handleDownload}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-xs font-semibold text-white cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" /> 导出文件
                    </button>
                  </div>
                </div>

                {publishMessage && (
                  <div
                    className={`px-5 py-2.5 text-xs flex items-center justify-between gap-2 border-b ${
                      publishMessage.type === 'ok'
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                        : 'bg-rose-50 border-rose-200 text-rose-800'
                    }`}
                  >
                    <span className="inline-flex items-center gap-1.5 font-medium">
                      {publishMessage.type === 'ok' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                      ) : (
                        <AlertCircle className="w-4 h-4 text-rose-600 shrink-0" />
                      )}
                      {publishMessage.text}
                    </span>
                    <button
                      type="button"
                      onClick={() => setPublishMessage(null)}
                      className="text-slate-400 hover:text-slate-700 cursor-pointer"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                )}

                {activeRule.explanation && (
                  <div className="px-5 py-3 bg-emerald-50/60 border-b border-emerald-100 text-xs text-emerald-900 flex items-start gap-2">
                    <Shield className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                    <span>{activeRule.explanation}</span>
                  </div>
                )}

                <div className="bg-slate-950 text-slate-100 font-mono text-xs overflow-auto min-h-[260px] max-h-[420px]">
                  {isEditingCode ? (
                    <textarea
                      value={editableCode}
                      onChange={(e) => setEditableCode(e.target.value)}
                      spellCheck={false}
                      className="w-full min-h-[300px] p-5 bg-slate-950 text-slate-100 font-mono text-xs leading-relaxed outline-none resize-y"
                    />
                  ) : (
                    <pre className="p-5 whitespace-pre-wrap leading-relaxed">{editableCode || activeRule.generated_code}</pre>
                  )}
                </div>

                {/* Rule Syntax Validation & Dry-Run Payload Simulation Panel */}
                <div className="border-t border-slate-200 bg-slate-50/80 p-4 space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 font-bold text-slate-800">
                      <ShieldCheck className="w-4 h-4 text-indigo-600" />
                      <span>规则语法校验与模拟测试台</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          setSamplePayload(DEFAULT_SAMPLE_PAYLOADS[activeRule.rule_type] || '')
                        }
                        className="px-2.5 py-1 rounded-md border border-slate-200 bg-white hover:bg-slate-50 text-[11px] font-medium text-slate-600 cursor-pointer"
                      >
                        填充示例样本
                      </button>
                      <button
                        type="button"
                        disabled={validating}
                        onClick={handleValidateRule}
                        className="inline-flex items-center gap-1 px-3 py-1 rounded-md bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-semibold cursor-pointer disabled:opacity-60"
                      >
                        {validating ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <FlaskConical className="w-3.5 h-3.5" />
                        )}
                        运行校验与模拟测试
                      </button>
                    </div>
                  </div>

                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">
                      模拟测试样本（HTTP请求/响应报文、日志JSON或目标URL）
                    </label>
                    <textarea
                      rows={3}
                      value={samplePayload}
                      onChange={(e) => setSamplePayload(e.target.value)}
                      placeholder="输入待模拟匹配的流量报文、日志 JSON 或检测目标..."
                      className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white font-mono text-[11px] text-slate-800 focus:ring-2 focus:ring-indigo-500 outline-none"
                    />
                  </div>

                  {validationResult && (
                    <div className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 font-bold">
                          {validationResult.valid ? (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200">
                              <CheckCircle2 className="w-3.5 h-3.5" /> 语法校验通过
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200">
                              <AlertCircle className="w-3.5 h-3.5" /> 存在语法错误
                            </span>
                          )}
                          <span className="text-slate-700 font-medium">{validationResult.summary}</span>
                        </div>
                        {validationResult.simulation.ran && (
                          <span
                            className={`px-2 py-0.5 rounded font-semibold text-[11px] ${
                              validationResult.simulation.matched
                                ? 'bg-indigo-100 text-indigo-800'
                                : 'bg-amber-50 text-amber-800 border border-amber-200'
                            }`}
                          >
                            {validationResult.simulation.matched ? '模拟命中拦截/检出' : '模拟未命中'}
                          </span>
                        )}
                      </div>

                      <div className="text-[11px] px-2.5 py-2 rounded bg-slate-50 border border-slate-100 text-slate-700">
                        <span className="font-semibold text-slate-800">模拟判定：</span>
                        {validationResult.simulation.verdict}
                        {validationResult.simulation.matched_patterns.length > 0 && (
                          <div className="mt-1.5 flex flex-wrap gap-1.5">
                            {validationResult.simulation.matched_patterns.map((pat, idx) => (
                              <span
                                key={`${pat}-${idx}`}
                                className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px] border border-indigo-100"
                              >
                                {pat}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>

                      {validationResult.checks.length > 0 && (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                          {validationResult.checks.map((chk, idx) => (
                            <div
                              key={`${chk.name}-${idx}`}
                              className={`flex items-start gap-1.5 px-2.5 py-1.5 rounded border text-[11px] ${
                                chk.status === 'pass'
                                  ? 'bg-emerald-50/40 border-emerald-100 text-emerald-900'
                                  : chk.status === 'warn'
                                  ? 'bg-amber-50/50 border-amber-100 text-amber-900'
                                  : 'bg-rose-50/60 border-rose-100 text-rose-900'
                              }`}
                            >
                              {chk.status === 'pass' ? (
                                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0 mt-0.5" />
                              ) : chk.status === 'warn' ? (
                                <AlertTriangle className="w-3.5 h-3.5 text-amber-600 shrink-0 mt-0.5" />
                              ) : (
                                <AlertCircle className="w-3.5 h-3.5 text-rose-600 shrink-0 mt-0.5" />
                              )}
                              <div className="min-w-0">
                                <div className="font-semibold">{chk.name}</div>
                                <div className="text-[10px] opacity-85 break-words">{chk.detail}</div>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </>
            ) : (
              <div className="flex-1 flex flex-col items-center justify-center p-12 text-slate-400 text-xs gap-2">
                <Code2 className="w-10 h-10 text-slate-200" />
                <span>在左侧选择CVE编号与目标规则类型，点击「立即生成」即可输出防护/检测代码</span>
              </div>
            )}
          </div>
        </div>
      ) : (
        /* AI Channels Maintenance */
        <div className="space-y-4">
          <div className="flex justify-end">
            <button
              onClick={openCreateChannel}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer"
            >
              <Plus className="w-4 h-4" /> 新增AI模型通道
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {channels.map((ch) => (
              <div
                key={ch.id}
                className={`rounded-xl border p-5 shadow-2xs flex flex-col justify-between gap-4 transition-all ${
                  ch.enabled
                    ? 'bg-white border-slate-200/80 hover:border-indigo-200'
                    : 'bg-slate-50/70 border-slate-200/60 opacity-70'
                }`}
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="px-2 py-0.5 rounded bg-purple-50 text-purple-700 text-[11px] font-bold uppercase">
                          {ch.provider}
                        </span>
                        {ch.is_default && ch.enabled && (
                          <span className="px-2 py-0.5 rounded bg-indigo-600 text-white text-[10px] font-bold">
                            默认通道
                          </span>
                        )}
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                            !ch.enabled
                              ? 'bg-slate-200 text-slate-500'
                              : ch.has_api_key || ch.provider === 'ollama'
                              ? 'bg-emerald-50 text-emerald-700'
                              : 'bg-amber-50 text-amber-700'
                          }`}
                        >
                          {!ch.enabled
                            ? '已停用'
                            : ch.provider === 'ollama'
                            ? '本地免Key'
                            : ch.has_api_key
                            ? `Key: ${ch.api_key_masked}`
                            : '未填Key (内置引擎)'}
                        </span>
                      </div>
                      <h3 className="text-sm font-bold text-slate-900 mt-1.5">{ch.name}</h3>
                    </div>

                    {/* Sleek Enable/Disable Toggle Switch */}
                    <button
                      type="button"
                      role="switch"
                      aria-checked={ch.enabled}
                      title={ch.enabled ? '点击停用该AI通道' : '点击启用该AI通道'}
                      onClick={async () => {
                        await updateAiChannel(ch.id, { enabled: !ch.enabled });
                        loadData();
                      }}
                      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
                        ch.enabled ? 'bg-indigo-600' : 'bg-slate-300'
                      }`}
                    >
                      <span
                        className={`inline-block h-4 w-4 transform rounded-full bg-white shadow-xs transition-transform ${
                          ch.enabled ? 'translate-x-6' : 'translate-x-1'
                        }`}
                      />
                    </button>
                  </div>
                  <div className="text-xs font-mono text-slate-500">Model: {ch.model_name}</div>
                  <div className="text-[11px] font-mono text-slate-400 truncate">{ch.base_url}</div>

                  {/* Live Connectivity Test Diagnostic Result on Card */}
                  {cardTestResults[ch.id] && (
                    <div
                      className={`mt-2 rounded-lg p-2.5 text-[11px] border ${
                        cardTestResults[ch.id].ok
                          ? 'bg-emerald-50/80 border-emerald-200 text-emerald-800'
                          : 'bg-rose-50/80 border-rose-200 text-rose-800'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 font-semibold">
                        <span className="flex items-center gap-1.5">
                          {cardTestResults[ch.id].ok ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                          ) : (
                            <AlertCircle className="w-3.5 h-3.5 text-rose-600 shrink-0" />
                          )}
                          {cardTestResults[ch.id].ok
                            ? `连通成功 (HTTP ${cardTestResults[ch.id].httpStatus} · ${cardTestResults[ch.id].durationMs}ms)`
                            : cardTestResults[ch.id].errorCategory}
                        </span>
                        <button
                          onClick={() =>
                            setCardTestResults((prev) => {
                              const next = { ...prev };
                              delete next[ch.id];
                              return next;
                            })
                          }
                          className="opacity-60 hover:opacity-100 cursor-pointer"
                        >
                          <X className="w-3 h-3" />
                        </button>
                      </div>
                      <div className="mt-1 font-mono text-[10px] break-all opacity-85">
                        {cardTestResults[ch.id].ok
                          ? `模型回复：${cardTestResults[ch.id].reply}`
                          : `错误详情：${cardTestResults[ch.id].rawError}`}
                      </div>
                    </div>
                  )}
                </div>

                <div className="flex items-center justify-between pt-3 border-t border-slate-100 text-xs">
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => openEditChannel(ch)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold transition-colors cursor-pointer"
                    >
                      <Settings2 className="w-3.5 h-3.5" /> 配置API/Key
                    </button>
                    <button
                      disabled={testingId === ch.id}
                      onClick={() => handleTestCardChannel(ch)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold transition-colors cursor-pointer disabled:opacity-50"
                    >
                      {testingId === ch.id ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Wifi className="w-3.5 h-3.5" />
                      )}
                      {testingId === ch.id ? '测试中...' : '测试连通'}
                    </button>
                  </div>
                  <div className="flex items-center gap-3">
                    {!ch.is_default && (
                      <button
                        onClick={async () => {
                          await updateAiChannel(ch.id, { is_default: true });
                          loadData();
                        }}
                        className="text-slate-600 hover:text-indigo-600 font-medium cursor-pointer"
                      >
                        设为默认
                      </button>
                    )}
                    <button
                      onClick={async () => {
                        await deleteAiChannel(ch.id);
                        loadData();
                      }}
                      className="text-slate-400 hover:text-rose-600 cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Unified Add / Edit AI Channel Configuration Dialog */}
      {chModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-[2px]">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-100 flex items-center justify-between bg-slate-50/70">
              <div className="flex items-center gap-2">
                <div className="w-7 h-7 rounded-lg bg-indigo-50 text-indigo-600 flex items-center justify-center">
                  <Settings2 className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    {editingChId ? 'AI通道API与密钥配置' : '新增AI模型通道'}
                  </h3>
                  <p className="text-[11px] text-slate-400">支持所有OpenAI兼容协议接口及本地私有模型</p>
                </div>
              </div>
              <button onClick={() => setChModal(false)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleSaveChannel} className="p-6 space-y-4 text-xs">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">通道名称 *</label>
                <input
                  required
                  value={chForm.name}
                  onChange={(e) => setChForm({ ...chForm, name: e.target.value })}
                  placeholder="如：DeepSeek-V3/内部vLLM网关"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">模型提供商</label>
                  <select
                    value={chForm.provider}
                    onChange={(e) => {
                      const nextProvider = e.target.value;
                      const preset = PROVIDER_PRESETS[nextProvider];
                      setChForm((prev) => ({
                        ...prev,
                        provider: nextProvider,
                        base_url: preset?.base_url || prev.base_url,
                        model_name: preset?.model_name || prev.model_name,
                      }));
                    }}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white focus:outline-none focus:border-indigo-500"
                  >
                    <option value="deepseek">DeepSeek</option>
                    <option value="openai">OpenAI</option>
                    <option value="qwen">通义千问 (Qwen)</option>
                    <option value="gemini">Google Gemini</option>
                    <option value="ollama">本地Ollama</option>
                    <option value="custom">自定义OpenAI兼容</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">模型名称 (Model) *</label>
                  <input
                    required
                    value={chForm.model_name}
                    onChange={(e) => setChForm({ ...chForm, model_name: e.target.value })}
                    placeholder="如deepseek-chat/gpt-4o"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100"
                  />
                </div>
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">API接口地址 (Base URL) *</label>
                <input
                  required
                  value={chForm.base_url}
                  onChange={(e) => setChForm({ ...chForm, base_url: e.target.value })}
                  placeholder="https://api.deepseek.com/v1"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100"
                />
              </div>
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="font-semibold text-slate-700">API Key（本地Ollama可留空）</label>
                  {editingKeyHint && <span className="text-[11px] text-slate-400">{editingKeyHint}</span>}
                </div>
                <div className="relative">
                  <input
                    type={showKey ? 'text' : 'password'}
                    value={chForm.api_key}
                    onChange={(e) => setChForm({ ...chForm, api_key: e.target.value })}
                    placeholder={editingChId ? '输入新的API Key（留空则不修改）' : 'sk-...'}
                    className="w-full pl-3 pr-9 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100"
                  />
                  <button
                    type="button"
                    onClick={() => setShowKey((s) => !s)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 cursor-pointer"
                    title={showKey ? '隐藏密钥' : '显示密钥'}
                  >
                    {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3 items-center pt-1">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">
                    采样温度 (Temperature: {chForm.temperature})
                  </label>
                  <input
                    type="range"
                    min="0"
                    max="1"
                    step="0.05"
                    value={chForm.temperature}
                    onChange={(e) => setChForm({ ...chForm, temperature: parseFloat(e.target.value) })}
                    className="w-full accent-indigo-600"
                  />
                </div>
                <div className="flex flex-col gap-2 pl-2">
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={chForm.is_default}
                      onChange={(e) => setChForm({ ...chForm, is_default: e.target.checked })}
                    />
                    <span className="font-medium text-slate-700">设为默认生成通道</span>
                  </label>
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={chForm.enabled}
                      onChange={(e) => setChForm({ ...chForm, enabled: e.target.checked })}
                    />
                    <span className="font-medium text-slate-700">启用该通道</span>
                  </label>
                </div>
              </div>
              {saveError && (
                <div className="rounded-xl p-3 text-[11px] border bg-rose-50 border-rose-200 text-rose-800 flex items-center gap-2 font-medium">
                  <AlertCircle className="w-4 h-4 text-rose-600 shrink-0" />
                  <span>{saveError}</span>
                </div>
              )}

              {/* Inline Connectivity Test Diagnostic inside Modal */}
              {modalTestResult && (
                <div
                  className={`rounded-xl p-3 text-[11px] border space-y-1 ${
                    modalTestResult.ok
                      ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                      : 'bg-rose-50 border-rose-200 text-rose-900'
                  }`}
                >
                  <div className="font-bold flex items-center gap-1.5">
                    {modalTestResult.ok ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                    ) : (
                      <AlertCircle className="w-4 h-4 text-rose-600 shrink-0" />
                    )}
                    {modalTestResult.ok
                      ? `连接测试通过！(HTTP ${modalTestResult.httpStatus} · 耗时 ${modalTestResult.durationMs}ms)`
                      : modalTestResult.errorCategory}
                  </div>
                  <div className="font-mono text-[10px] text-slate-500 break-all">
                    请求地址：{modalTestResult.endpoint}
                  </div>
                  <div className="font-mono text-[10px] break-all">
                    {modalTestResult.ok
                      ? `模型返回：${modalTestResult.reply}`
                      : `错误详情：${modalTestResult.rawError}`}
                  </div>
                </div>
              )}

              <div className="flex items-center justify-between gap-2 pt-3 border-t border-slate-100">
                <button
                  type="button"
                  disabled={modalTesting}
                  onClick={handleTestModalDraft}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-indigo-200 bg-indigo-50/70 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer disabled:opacity-50"
                >
                  {modalTesting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Wifi className="w-3.5 h-3.5" />}
                  {modalTesting ? '正在测试接口...' : '测试连通性'}
                </button>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setChModal(false)}
                    className="px-4 py-2 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                  >
                    取消
                  </button>
                  <button
                    type="submit"
                    disabled={savingCh}
                    className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                  >
                    {savingCh ? '保存中...' : '保存配置'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
