import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Bot,
  CalendarClock,
  CheckCircle2,
  Edit3,
  FlaskConical,
  FolderTree,
  Layers,
  Play,
  Plus,
  Regex,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import {
  applyAiClassificationSuggestions,
  applyClassificationTemplate,
  createClassificationCategoryApi,
  createClassificationRule,
  createClassificationTaskApi,
  deleteClassificationCategoryApi,
  deleteClassificationRule,
  deleteClassificationTaskApi,
  fetchAiOverview,
  fetchClassificationCategories,
  fetchClassificationTasks,
  reviseAssetClassificationApi,
  runAiClassificationScan,
  runClassificationTaskApi,
  testClassificationRule,
  toggleClassificationRule,
  updateClassificationRule,
  type AiClassificationScanResult,
  type AiClassificationSuggestion,
  type DataClassificationCategory,
  type DataClassificationRule,
  type DataClassificationTask,
  type DataClassificationTemplate,
  type DataSecurityAsset,
  type DataSecurityOverview,
  type RuleTestResult,
} from '../api';
import type { AiChannel } from '../types';
import { RiskConfirmModal } from './RiskConfirmModal';

interface DataClassificationPanelProps {
  overview: DataSecurityOverview | null;
  rules: DataClassificationRule[];
  templates: DataClassificationTemplate[];
  assets: DataSecurityAsset[];
  onRefresh: () => Promise<void> | void;
  onNotice: (msg: string) => void;
}

const LEVEL_BADGE: Record<string, string> = {
  L4: 'bg-rose-100 text-rose-700 border-rose-200',
  L3: 'bg-orange-100 text-orange-700 border-orange-200',
  L2: 'bg-sky-100 text-sky-700 border-sky-200',
  L1: 'bg-slate-100 text-slate-600 border-slate-200',
};

const LEVEL_LABEL: Record<string, string> = {
  L4: 'L4 机密/极高敏 (S4)',
  L3: 'L3 秘密/高敏 (S3)',
  L2: 'L2 内部/受控 (S2)',
  L1: 'L1 公开/常规 (S1)',
};

const MODE_META: Record<'regex' | 'llm' | 'hybrid', { label: string; badge: string }> = {
  regex: { label: '正则/注释规则', badge: 'bg-slate-100 text-slate-700 border-slate-200' },
  llm: { label: 'AI大模型语义', badge: 'bg-violet-50 text-violet-700 border-violet-200' },
  hybrid: { label: '混合引擎', badge: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
};

const SCHEDULE_LABEL: Record<string, string> = {
  once: '单次立即扫描',
  daily: '每日周期扫描 (T+1)',
  weekly: '每周周期扫描',
  monthly: '每月周期扫描',
};

const EMPTY_RULE_FORM = {
  name: '',
  recognition_mode: 'hybrid' as 'regex' | 'llm' | 'hybrid',
  match_scope: 'column_and_content' as 'column_name' | 'content' | 'column_and_content',
  combine_logic: 'OR' as 'AND' | 'OR',
  pattern: '',
  content_pattern: '',
  comment_pattern: '',
  category_path: '',
  ai_prompt: '',
  ai_channel_id: '',
  confidence_threshold: 80,
  compliance_framework: 'GB/T 43697',
  sample_values: '',
  target_category: '个人隐私信息 (PII)',
  sensitivity_level: 'L3' as 'L1' | 'L2' | 'L3' | 'L4',
};

export const DataClassificationPanel: React.FC<DataClassificationPanelProps> = ({
  overview,
  rules,
  templates,
  assets,
  onRefresh,
  onNotice,
}) => {
  const [innerTab, setInnerTab] = useState<'rules' | 'tasks' | 'verify' | 'sandbox'>('rules');
  const [modeFilter, setModeFilter] = useState<'all' | 'regex' | 'llm' | 'hybrid'>('all');
  const [selectedCatName, setSelectedCatName] = useState<string>('all');
  const [aiChannels, setAiChannels] = useState<AiChannel[]>([]);
  const [categories, setCategories] = useState<DataClassificationCategory[]>([]);
  const [tasks, setTasks] = useState<DataClassificationTask[]>([]);
  const [pendingRunTask, setPendingRunTask] = useState<DataClassificationTask | null>(null);
  const [busy, setBusy] = useState(false);

  // Category quick create
  const [catFormOpen, setCatFormOpen] = useState(false);
  const [catForm, setCatForm] = useState({ parent_id: '', name: '', default_sensitivity: 'L3' as 'L1' | 'L2' | 'L3' | 'L4' });

  // Task quick create
  const [taskForm, setTaskForm] = useState({
    name: '',
    target_engine: 'PostgreSQL / REST API',
    schedule_type: 'daily' as 'once' | 'daily' | 'weekly' | 'monthly',
    recognition_mode: 'hybrid' as 'regex' | 'llm' | 'hybrid',
    compliance_framework: 'GB/T 43697',
  });

  // Rule Create / Edit modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [form, setForm] = useState(EMPTY_RULE_FORM);

  // Manual revision draft state per asset
  const [reviseDrafts, setReviseDrafts] = useState<Record<string, { sensitivity_level: 'L1' | 'L2' | 'L3' | 'L4'; category: string }>>({});

  // AI Scan state
  const [scanChannelId, setScanChannelId] = useState('');
  const [scanFramework, setScanFramework] = useState('GB/T 43697');
  const [scanThreshold, setScanThreshold] = useState(75);
  const [scanResult, setScanResult] = useState<AiClassificationScanResult | null>(null);
  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({});

  // Test Sandbox state
  const [sandbox, setSandbox] = useState({
    recognition_mode: 'regex' as 'regex' | 'llm' | 'hybrid',
    combine_logic: 'OR' as 'AND' | 'OR',
    pattern: 'phone|mobile|id_card',
    content_pattern: '\\b1[3-9]\\d{9}\\b',
    comment_pattern: '手机|联系方式|身份证',
    ai_prompt: '结合字段名、字段注释与样本内容判断是否为自然人敏感联系方式或证件号。',
    ai_channel_id: '',
    column_name: 'user_contact_mobile',
    column_comment: '客户联系手机号',
    sample_text: '13800001001',
    target_category: '个人隐私信息 (PII)',
    sensitivity_level: 'L3' as 'L1' | 'L2' | 'L3' | 'L4',
  });
  const [sandboxResult, setSandboxResult] = useState<RuleTestResult | null>(null);

  const loadMeta = useCallback(async () => {
    const [aiRes, catRes, taskRes] = await Promise.all([
      fetchAiOverview().catch(() => ({ channels: [] })),
      fetchClassificationCategories().catch(() => ({ items: [] })),
      fetchClassificationTasks().catch(() => ({ items: [] })),
    ]);
    setAiChannels(aiRes.channels || []);
    setCategories(catRes.items || []);
    setTasks(taskRes.items || []);
  }, []);

  useEffect(() => {
    loadMeta();
  }, [loadMeta]);

  const counts = useMemo(() => {
    let regex = 0;
    let llm = 0;
    let hybrid = 0;
    let activeHits = 0;
    for (const r of rules) {
      const m = r.recognition_mode || 'regex';
      if (m === 'llm') llm += 1;
      else if (m === 'hybrid') hybrid += 1;
      else regex += 1;
      activeHits += Number(r.hit_count || 0);
    }
    return { regex, llm, hybrid, activeHits };
  }, [rules]);

  const filteredRules = useMemo(() => {
    return rules.filter((r) => {
      if (modeFilter !== 'all' && (r.recognition_mode || 'regex') !== modeFilter) return false;
      if (selectedCatName !== 'all') {
        const hay = `${r.target_category} ${r.category_path || ''} ${r.name}`.toLowerCase();
        const key = selectedCatName.split(' ')[0].toLowerCase();
        if (!hay.includes(key)) return false;
      }
      return true;
    });
  }, [rules, modeFilter, selectedCatName]);

  const rootCategories = useMemo(() => categories.filter((c) => !c.parent_id), [categories]);

  const openCreateModal = () => {
    setEditingRuleId(null);
    setForm({
      ...EMPTY_RULE_FORM,
      target_category: selectedCatName !== 'all' ? selectedCatName : '个人隐私信息 (PII)',
    });
    setModalOpen(true);
  };

  const openEditModal = (r: DataClassificationRule) => {
    setEditingRuleId(r.id);
    setForm({
      name: r.name,
      recognition_mode: r.recognition_mode || 'regex',
      match_scope: r.match_scope || 'column_and_content',
      combine_logic: r.combine_logic || 'OR',
      pattern: r.pattern || '',
      content_pattern: r.content_pattern || '',
      comment_pattern: r.comment_pattern || '',
      category_path: r.category_path || '',
      ai_prompt: r.ai_prompt || '',
      ai_channel_id: r.ai_channel_id || '',
      confidence_threshold: Number(r.confidence_threshold ?? 80),
      compliance_framework: r.compliance_framework || 'GB/T 43697',
      sample_values: r.sample_values || '',
      target_category: r.target_category || '个人隐私信息 (PII)',
      sensitivity_level: r.sensitivity_level || 'L3',
    });
    setModalOpen(true);
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) return;
    if (form.recognition_mode === 'regex' && !form.pattern.trim() && !form.content_pattern.trim() && !form.comment_pattern.trim()) {
      onNotice('正则/注释规则请至少填写字段名正则、内容值正则或字段注释正则');
      return;
    }
    setBusy(true);
    try {
      if (editingRuleId) {
        await updateClassificationRule(editingRuleId, form);
        onNotice(`已更新分类分级规则「${form.name}」并重算匹配`);
      } else {
        await createClassificationRule(form);
        onNotice(`已新增分类分级规则「${form.name}」并重算匹配`);
      }
      setModalOpen(false);
      await onRefresh();
    } catch (err: any) {
      onNotice(`保存规则失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateCategory = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!catForm.name.trim()) return;
    setBusy(true);
    try {
      await createClassificationCategoryApi(catForm);
      setCatForm({ parent_id: '', name: '', default_sensitivity: 'L3' });
      setCatFormOpen(false);
      await loadMeta();
      onNotice('已新增数据分类层级节点');
    } catch (err: any) {
      onNotice(`新增分类失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateTask = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!taskForm.name.trim()) return;
    setBusy(true);
    try {
      const res = await createClassificationTaskApi(taskForm);
      setTasks((prev) => [res.task, ...prev]);
      setTaskForm((p) => ({ ...p, name: '' }));
      onNotice(`已创建敏感数据识别任务「${res.task.name}」`);
    } catch (err: any) {
      onNotice(`创建任务失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRunTask = (task: DataClassificationTask) => {
    setPendingRunTask(task);
  };

  const executeRunTaskConfirmed = async () => {
    if (!pendingRunTask) return;
    const task = pendingRunTask;
    setBusy(true);
    try {
      const res = await runClassificationTaskApi(task.id);
      setTasks((prev) => prev.map((t) => (t.id === res.task.id ? res.task : t)));
      setPendingRunTask(null);
      await onRefresh();
      onNotice(`识别任务「${task.name}」执行完成：扫描 ${res.task.scanned_assets} 项资产，命中 ${res.task.hit_fields} 处敏感字段`);
    } catch (err: any) {
      onNotice(`执行识别任务失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleManualRevise = async (asset: DataSecurityAsset) => {
    const draft = reviseDrafts[asset.id] || { sensitivity_level: asset.sensitivity_level, category: asset.category };
    setBusy(true);
    try {
      await reviseAssetClassificationApi(asset.id, draft);
      onNotice(`已人工核验修正「${asset.name}」为 ${draft.sensitivity_level} / ${draft.category}`);
      await onRefresh();
    } catch (err: any) {
      onNotice(`人工修正失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRunAiScan = async () => {
    setBusy(true);
    try {
      const res = await runAiClassificationScan({
        ai_channel_id: scanChannelId,
        compliance_framework: scanFramework,
        confidence_threshold: scanThreshold,
      });
      setScanResult(res);
      const nextSel: Record<string, boolean> = {};
      for (const s of res.suggestions) {
        if (s.changed) nextSel[s.asset_id] = true;
      }
      setSelectedIds(nextSel);
      onNotice(`AI 识别完成：扫描 ${res.scanned_count} 项资产，返回 ${res.suggestions.length} 条建议`);
    } catch (err: any) {
      onNotice(`AI 识别扫描失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const selectedSuggestions: AiClassificationSuggestion[] = useMemo(() => {
    if (!scanResult) return [];
    return scanResult.suggestions.filter((s) => selectedIds[s.asset_id]);
  }, [scanResult, selectedIds]);

  const handleApplySuggestions = async () => {
    if (!selectedSuggestions.length) return;
    setBusy(true);
    try {
      const res = await applyAiClassificationSuggestions(selectedSuggestions);
      onNotice(`已采纳并写回 ${res.updated} 项数据资产的敏感分级与分类`);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  const handleRunSandbox = async () => {
    setBusy(true);
    try {
      setSandboxResult(await testClassificationRule(sandbox));
    } catch (err: any) {
      onNotice(`测试沙箱调用失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      <RiskConfirmModal
        open={Boolean(pendingRunTask)}
        title="敏感数据识别扫描任务风险确认"
        description={`即将启动识别任务「${pendingRunTask?.name || ''}」（目标引擎：${pendingRunTask?.target_engine || ''}）。`}
        impactItems={[
          '全库表结构与内容抽样扫描可能增加目标数据库读取负载，请避开核心交易高峰',
          '扫描结果将刷新未人工锁定的资产分类分级标签，建议先在测试沙箱验证新规则',
        ]}
        confirmLabel="确认风险并启动扫描"
        busy={busy}
        onCancel={() => setPendingRunTask(null)}
        onConfirm={executeRunTaskConfirmed}
      />
      {/* Top Sensitivity Distribution + Engine Stats */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-5 bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-bold text-slate-900">敏感级别分布 (L4/S4 ~ L1/S1)</span>
            <span className="text-[11px] font-mono text-slate-500">共 {overview?.totalAssets ?? 0} 项资产</span>
          </div>
          <div className="grid grid-cols-4 gap-2">
            {(['L4', 'L3', 'L2', 'L1'] as const).map((lvl) => {
              const cnt = overview?.byLevel[lvl] ?? 0;
              const pct = overview?.totalAssets ? Math.round((cnt / overview.totalAssets) * 100) : 0;
              const barCls =
                lvl === 'L4' ? 'bg-rose-500' : lvl === 'L3' ? 'bg-orange-500' : lvl === 'L2' ? 'bg-sky-500' : 'bg-slate-400';
              return (
                <div key={lvl} className="space-y-1">
                  <div className="flex items-baseline justify-between">
                    <span className="font-bold text-slate-700">{lvl}</span>
                    <span className="font-mono font-extrabold text-slate-900">{cnt}</span>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-100 overflow-hidden">
                    <div className={`h-full rounded-full ${barCls}`} style={{ width: `${pct}%` }} />
                  </div>
                  <div className="text-[10px] text-slate-400 font-mono">{pct}%</div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-7 grid grid-cols-3 gap-3">
          <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs flex flex-col justify-between">
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>分类层级节点</span>
              <FolderTree className="w-3.5 h-3.5 text-indigo-600" />
            </div>
            <div className="text-xl font-extrabold font-mono text-slate-900">{categories.length} <span className="text-[11px] font-normal text-slate-400">级/类</span></div>
            <div className="text-[10px] text-slate-400">支持最多 4 级分类体系</div>
          </div>
          <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs flex flex-col justify-between">
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>识别规则（正则/注释/AI）</span>
              <Regex className="w-3.5 h-3.5 text-violet-600" />
            </div>
            <div className="text-xl font-extrabold font-mono text-violet-700">{rules.length} <span className="text-[11px] font-normal text-slate-400">条</span></div>
            <div className="text-[10px] text-slate-400">正则 {counts.regex} · AI {counts.llm} · 混合 {counts.hybrid}</div>
          </div>
          <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs flex flex-col justify-between">
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>识别任务与命中</span>
              <CalendarClock className="w-3.5 h-3.5 text-emerald-600" />
            </div>
            <div className="text-xl font-extrabold font-mono text-emerald-700">{tasks.length} <span className="text-[11px] font-normal text-slate-400">个任务</span></div>
            <div className="text-[10px] text-slate-400">累计命中敏感字段 {counts.activeHits} 处</div>
          </div>
        </div>
      </div>

      {/* 4-Stage DataWorks Workflow Tabs */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-3 py-2 shadow-2xs flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              ['rules', `01 · 分类体系与识别规则 (${rules.length})`],
              ['tasks', `02 · 识别任务调度 (${tasks.length})`],
              ['verify', `03 · 识别结果与人工核验 (${assets.length})`],
              ['sandbox', '04 · 规则在线测试沙箱'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setInnerTab(key)}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                innerTab === key ? 'bg-indigo-600 text-white shadow-2xs' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        {innerTab === 'rules' && (
          <button
            type="button"
            onClick={openCreateModal}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> 新增识别规则
          </button>
        )}
      </div>

      {/* STAGE 1: 分类体系树 + 识别规则 */}
      {innerTab === 'rules' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Left: 4-Level Classification Hierarchy Tree */}
          <div className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
            <div className="px-3.5 py-2.5 border-b border-slate-100 flex items-center justify-between">
              <span className="font-bold text-slate-900 flex items-center gap-1.5">
                <FolderTree className="w-4 h-4 text-indigo-600" /> 数据分类体系（最多 4 级）
              </span>
              <button
                type="button"
                onClick={() => setCatFormOpen((v) => !v)}
                className="text-indigo-600 hover:text-indigo-800 font-semibold cursor-pointer"
              >
                + 新增分类
              </button>
            </div>

            {catFormOpen && (
              <form onSubmit={handleCreateCategory} className="p-3 border-b border-slate-100 bg-slate-50 space-y-2">
                <select
                  value={catForm.parent_id}
                  onChange={(e) => setCatForm((p) => ({ ...p, parent_id: e.target.value }))}
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                >
                  <option value="">作为 1 级根分类</option>
                  {categories.filter((c) => c.level < 4).map((c) => (
                    <option key={c.id} value={c.id}>
                      {'—'.repeat(c.level - 1)} {c.name} (L{c.level})
                    </option>
                  ))}
                </select>
                <div className="flex gap-1.5">
                  <input
                    required
                    value={catForm.name}
                    onChange={(e) => setCatForm((p) => ({ ...p, name: e.target.value }))}
                    placeholder="分类名称*"
                    className="flex-1 px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                  />
                  <select
                    value={catForm.default_sensitivity}
                    onChange={(e) => setCatForm((p) => ({ ...p, default_sensitivity: e.target.value as any }))}
                    className="px-2 py-1.5 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="L4">L4</option>
                    <option value="L3">L3</option>
                    <option value="L2">L2</option>
                    <option value="L1">L1</option>
                  </select>
                </div>
                <button disabled={busy} type="submit" className="w-full py-1.5 rounded-lg bg-indigo-600 text-white font-bold cursor-pointer">
                  保存分类节点
                </button>
              </form>
            )}

            <div className="p-2 space-y-1 max-h-[540px] overflow-y-auto">
              <button
                type="button"
                onClick={() => setSelectedCatName('all')}
                className={`w-full text-left px-2.5 py-1.5 rounded-lg font-semibold cursor-pointer ${
                  selectedCatName === 'all' ? 'bg-indigo-50 text-indigo-700' : 'text-slate-700 hover:bg-slate-50'
                }`}
              >
                全部分类 ({rules.length} 条规则)
              </button>
              {rootCategories.map((root) => {
                const children = categories.filter((c) => c.parent_id === root.id);
                return (
                  <div key={root.id} className="space-y-0.5">
                    <div className="flex items-center justify-between group">
                      <button
                        type="button"
                        onClick={() => setSelectedCatName(root.name)}
                        className={`flex-1 text-left px-2.5 py-1.5 rounded-lg font-bold flex items-center justify-between cursor-pointer ${
                          selectedCatName === root.name ? 'bg-indigo-50 text-indigo-700' : 'text-slate-800 hover:bg-slate-50'
                        }`}
                      >
                        <span className="truncate">{root.name}</span>
                        <span className={`px-1.5 py-0.5 rounded border text-[9px] font-mono ${LEVEL_BADGE[root.default_sensitivity]}`}>
                          {root.default_sensitivity}
                        </span>
                      </button>
                    </div>
                    {children.map((ch) => (
                      <div key={ch.id} className="pl-4 flex items-center justify-between gap-1">
                        <button
                          type="button"
                          onClick={() => setSelectedCatName(ch.name)}
                          className={`flex-1 text-left px-2.5 py-1 rounded-lg flex items-center justify-between cursor-pointer ${
                            selectedCatName === ch.name ? 'bg-indigo-50 text-indigo-700 font-bold' : 'text-slate-600 hover:bg-slate-50'
                          }`}
                        >
                          <span className="truncate">└ {ch.name}</span>
                          <span className={`px-1 py-0.5 rounded border text-[9px] font-mono ${LEVEL_BADGE[ch.default_sensitivity]}`}>
                            {ch.default_sensitivity}
                          </span>
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            await deleteClassificationCategoryApi(ch.id);
                            await loadMeta();
                          }}
                          className="p-1 text-slate-300 hover:text-rose-600 cursor-pointer"
                          title="删除分类"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </div>
                    ))}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right: Templates + Rules List */}
          <div className="xl:col-span-8 space-y-3">
            {templates.length > 0 && (
              <div className="bg-white rounded-xl border border-slate-200/80 p-3 shadow-2xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-slate-900 flex items-center gap-1.5">
                    <ShieldCheck className="w-4 h-4 text-emerald-600" /> 内置合规分类分级模板（一键载入）
                  </span>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                  {templates.map((tpl) => (
                    <div key={tpl.id} className="rounded-lg border border-slate-200/80 bg-slate-50/70 p-2 flex flex-col justify-between gap-1.5">
                      <div className="font-bold text-slate-800 text-[11px] leading-snug">{tpl.name}</div>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={async () => {
                          setBusy(true);
                          try {
                            const res = await applyClassificationTemplate(tpl.id);
                            onNotice(`已载入「${res.template}」${res.installed} 条规则`);
                            await onRefresh();
                          } finally {
                            setBusy(false);
                          }
                        }}
                        className="w-full py-1 rounded bg-white border border-indigo-200 text-indigo-700 hover:bg-indigo-50 font-semibold text-[11px] cursor-pointer"
                      >
                        一键载入 ({tpl.rules.length})
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  {(
                    [
                      ['all', `全部 (${rules.length})`],
                      ['regex', `正则/注释 (${counts.regex})`],
                      ['llm', `AI语义 (${counts.llm})`],
                      ['hybrid', `混合引擎 (${counts.hybrid})`],
                    ] as const
                  ).map(([m, label]) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => setModeFilter(m)}
                      className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                        modeFilter === m ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                {selectedCatName !== 'all' && (
                  <span className="text-[11px] text-indigo-700 font-semibold">
                    当前分类：{selectedCatName}
                  </span>
                )}
              </div>

              <div className="divide-y divide-slate-100">
                {filteredRules.map((r) => {
                  const mode = (r.recognition_mode || 'regex') as 'regex' | 'llm' | 'hybrid';
                  const meta = MODE_META[mode] || MODE_META.regex;
                  return (
                    <div key={r.id} className="p-3.5 flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[r.sensitivity_level] || LEVEL_BADGE.L2}`}>
                            {r.sensitivity_level}
                          </span>
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${meta.badge}`}>
                            {meta.label}
                          </span>
                          <span className="px-1.5 py-0.5 rounded bg-slate-100 font-mono text-[10px] text-slate-600">
                            逻辑: {r.combine_logic || 'OR'}
                          </span>
                          <span className="font-bold text-slate-900">{r.name}</span>
                          <span className="text-[11px] text-slate-500">→ {r.target_category}</span>
                        </div>
                        {r.pattern && (
                          <div className="font-mono text-[11px] text-slate-500">
                            字段名正则: <span className="text-indigo-700">{r.pattern}</span>
                          </div>
                        )}
                        {r.content_pattern && (
                          <div className="font-mono text-[11px] text-slate-500">
                            内容值正则: <span className="text-emerald-700">{r.content_pattern}</span>
                          </div>
                        )}
                        {r.comment_pattern && (
                          <div className="font-mono text-[11px] text-slate-500">
                            字段注释正则: <span className="text-amber-700">{r.comment_pattern}</span>
                          </div>
                        )}
                        {r.ai_prompt && (
                          <div className="text-[11px] text-violet-800 bg-violet-50/70 border border-violet-200/70 rounded px-2 py-0.5">
                            AI 语义指令：{r.ai_prompt}
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <span className="font-mono text-[11px] text-slate-500 mr-1">命中 {r.hit_count}</span>
                        <button
                          type="button"
                          onClick={async () => {
                            await toggleClassificationRule(r.id, !r.enabled);
                            await onRefresh();
                          }}
                          className={`px-2 py-1 rounded-lg font-semibold cursor-pointer ${
                            r.enabled ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'
                          }`}
                        >
                          {r.enabled ? '启用' : '停用'}
                        </button>
                        <button type="button" onClick={() => openEditModal(r)} className="p-1.5 rounded-lg bg-slate-100 hover:bg-indigo-50 text-slate-600 cursor-pointer">
                          <Edit3 className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            await deleteClassificationRule(r.id);
                            await onRefresh();
                          }}
                          className="p-1.5 rounded-lg bg-slate-100 hover:bg-rose-50 text-slate-500 hover:text-rose-700 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  );
                })}
                {filteredRules.length === 0 && <div className="p-8 text-center text-slate-400">当前分类下暂无识别规则</div>}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* STAGE 2: 识别任务调度（单次扫描 + 周期调度） */}
      {innerTab === 'tasks' && (
        <div className="space-y-4">
          <form onSubmit={handleCreateTask} className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs grid grid-cols-1 sm:grid-cols-6 gap-2.5 items-end">
            <label className="sm:col-span-2 space-y-1">
              <span className="font-semibold text-slate-700">新建识别任务名称 *</span>
              <input
                required
                value={taskForm.name}
                onChange={(e) => setTaskForm((p) => ({ ...p, name: e.target.value }))}
                placeholder="如：核心业务库每日增量敏感扫描"
                className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
              />
            </label>
            <label className="space-y-1">
              <span className="font-semibold text-slate-700">目标引擎/数据源</span>
              <select
                value={taskForm.target_engine}
                onChange={(e) => setTaskForm((p) => ({ ...p, target_engine: e.target.value }))}
                className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
              >
                <option value="PostgreSQL / REST API">PostgreSQL / API</option>
                <option value="Hive (dw_hive_prod)">Hive 大数据数仓</option>
                <option value="ALL">全量数据资产</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="font-semibold text-slate-700">调度周期</span>
              <select
                value={taskForm.schedule_type}
                onChange={(e) => setTaskForm((p) => ({ ...p, schedule_type: e.target.value as any }))}
                className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
              >
                <option value="once">单次立即扫描</option>
                <option value="daily">每日周期 (T+1)</option>
                <option value="weekly">每周周期</option>
                <option value="monthly">每月周期</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="font-semibold text-slate-700">识别方式</span>
              <select
                value={taskForm.recognition_mode}
                onChange={(e) => setTaskForm((p) => ({ ...p, recognition_mode: e.target.value as any }))}
                className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
              >
                <option value="hybrid">混合引擎（正则+AI）</option>
                <option value="regex">正则与注释规则</option>
                <option value="llm">AI 大模型语义</option>
              </select>
            </label>
            <button disabled={busy} type="submit" className="py-1.5 px-3 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer">
              + 创建任务
            </button>
          </form>

          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs divide-y divide-slate-100">
            {tasks.map((t) => (
              <div key={t.id} className="p-4 flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-bold text-slate-900 text-sm">{t.name}</span>
                    <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-semibold text-[10px]">
                      {SCHEDULE_LABEL[t.schedule_type] || t.schedule_type}
                    </span>
                    <span className={`px-2 py-0.5 rounded font-bold text-[10px] ${t.status === 'completed' ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-600'}`}>
                      {t.status === 'completed' ? '已完成' : '待执行'}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 flex flex-wrap gap-x-4">
                    <span>目标引擎：<b className="text-slate-700">{t.target_engine}</b></span>
                    <span>识别引擎：{MODE_META[t.recognition_mode]?.label || t.recognition_mode}</span>
                    <span>已扫描资产：<b className="font-mono text-slate-900">{t.scanned_assets}</b></span>
                    <span>命中敏感字段：<b className="font-mono text-rose-600">{t.hit_fields}</b></span>
                    {t.last_run_at && <span>最近运行：{new Date(t.last_run_at).toLocaleString()}</span>}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleRunTask(t)}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
                  >
                    <Play className="w-3.5 h-3.5" /> 立即执行扫描
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await deleteClassificationTaskApi(t.id);
                      setTasks((prev) => prev.filter((x) => x.id !== t.id));
                    }}
                    className="p-1.5 rounded-lg bg-slate-100 hover:bg-rose-50 text-slate-500 hover:text-rose-700 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* STAGE 3: 识别结果人工核验修正 + AI 大模型批量智能复核 */}
      {innerTab === 'verify' && (
        <div className="space-y-4">
          {/* AI Batch Review Bar */}
          <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
                  <Sparkles className="w-4 h-4 text-violet-600" /> AI 大模型智能识别与批量复核
                </h3>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  核验修正后的分类分级结果自动联动下游静态脱敏、动态脱敏与数据安全基线检查。
                </p>
              </div>
              {scanResult && (
                <span className="px-2.5 py-1 rounded-full bg-violet-50 text-violet-700 border border-violet-200 font-mono text-[10px] font-bold">
                  {scanResult.mode === 'live_ai' ? `实时大模型: ${scanResult.model_name}` : `内置引擎: ${scanResult.model_name}`}
                </span>
              )}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end">
              <select value={scanChannelId} onChange={(e) => setScanChannelId(e.target.value)} className="px-3 py-1.5 border border-slate-200 rounded-lg bg-white">
                <option value="">默认 AI 模型通道</option>
                {aiChannels.map((c) => (
                  <option key={c.id} value={c.id}>{c.name} ({c.model_name})</option>
                ))}
              </select>
              <select value={scanFramework} onChange={(e) => setScanFramework(e.target.value)} className="px-3 py-1.5 border border-slate-200 rounded-lg bg-white">
                <option value="GB/T 43697">GB/T 43697-2024</option>
                <option value="JR/T 0197">JR/T 0197 金融分级</option>
                <option value="PIPL / GDPR">PIPL / GDPR</option>
              </select>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-600">置信度阈值 {scanThreshold}%</span>
                <input type="range" min={50} max={95} value={scanThreshold} onChange={(e) => setScanThreshold(Number(e.target.value))} className="w-full accent-violet-600" />
              </label>
              <button type="button" disabled={busy} onClick={handleRunAiScan} className="py-2 px-3 rounded-lg bg-violet-600 hover:bg-violet-700 text-white font-bold cursor-pointer disabled:opacity-50">
                启动 AI 智能识别复核
              </button>
            </div>

            {scanResult && (
              <div className="border border-violet-200 rounded-xl overflow-hidden">
                <div className="px-3.5 py-2 bg-violet-50/60 flex items-center justify-between">
                  <span className="font-bold text-violet-900">AI 建议清单（共 {scanResult.suggestions.length} 条，选中 {selectedSuggestions.length} 条）</span>
                  <button
                    type="button"
                    disabled={busy || selectedSuggestions.length === 0}
                    onClick={handleApplySuggestions}
                    className="inline-flex items-center gap-1 px-3 py-1 rounded-md bg-emerald-600 text-white font-bold cursor-pointer disabled:opacity-40"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" /> 采纳选中建议
                  </button>
                </div>
                <div className="max-h-56 overflow-y-auto divide-y divide-slate-100 bg-white">
                  {scanResult.suggestions.map((s) => (
                    <label key={s.asset_id} className="px-3.5 py-2 flex items-center justify-between gap-2 cursor-pointer hover:bg-slate-50">
                      <span className="inline-flex items-center gap-2 min-w-0">
                        <input
                          type="checkbox"
                          checked={Boolean(selectedIds[s.asset_id])}
                          onChange={(e) => setSelectedIds((p) => ({ ...p, [s.asset_id]: e.target.checked }))}
                          className="accent-indigo-600"
                        />
                        <span className="font-mono font-semibold text-slate-900 truncate">{s.asset_name}</span>
                        <span className="text-slate-400">{s.current_level} →</span>
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[s.recommended_level]}`}>{s.recommended_level}</span>
                        <span className="text-slate-600 truncate">{s.recommended_category}</span>
                      </span>
                      <span className="font-mono font-bold text-violet-700 shrink-0">{s.confidence}%</span>
                    </label>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Manual Verification & Revision Table */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <span className="font-bold text-slate-900">敏感数据识别结果与人工核验修正 ({assets.length})</span>
              <span className="text-[11px] text-slate-400">支持在线调整敏感级别与业务分类并即时生效</span>
            </div>
            <div className="overflow-x-auto max-h-[460px] overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-200/80 sticky top-0">
                  <tr>
                    <th className="py-2.5 px-3">资产名称</th>
                    <th className="py-2.5 px-3">数据源/引擎</th>
                    <th className="py-2.5 px-3">敏感级别 (可修正)</th>
                    <th className="py-2.5 px-3">业务分类 (可修正)</th>
                    <th className="py-2.5 px-3">保护策略</th>
                    <th className="py-2.5 px-3 text-right">核验操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {assets.slice(0, 30).map((a) => {
                    const draft = reviseDrafts[a.id] || { sensitivity_level: a.sensitivity_level, category: a.category };
                    return (
                      <tr key={a.id} className="hover:bg-slate-50/70">
                        <td className="py-2 px-3 font-mono font-semibold text-slate-900">{a.name}</td>
                        <td className="py-2 px-3 text-slate-500">{a.source_system}</td>
                        <td className="py-2 px-3">
                          <select
                            value={draft.sensitivity_level}
                            onChange={(e) =>
                              setReviseDrafts((p) => ({
                                ...p,
                                [a.id]: { ...draft, sensitivity_level: e.target.value as any },
                              }))
                            }
                            className="px-2 py-1 border border-slate-200 rounded bg-white font-mono font-bold"
                          >
                            <option value="L4">L4 机密</option>
                            <option value="L3">L3 秘密</option>
                            <option value="L2">L2 内部</option>
                            <option value="L1">L1 公开</option>
                          </select>
                        </td>
                        <td className="py-2 px-3">
                          <input
                            value={draft.category}
                            onChange={(e) =>
                              setReviseDrafts((p) => ({
                                ...p,
                                [a.id]: { ...draft, category: e.target.value },
                              }))
                            }
                            className="px-2 py-1 border border-slate-200 rounded bg-white w-44"
                          />
                        </td>
                        <td className="py-2 px-3 text-[11px] text-slate-500">{a.masking_policy || a.encryption_status}</td>
                        <td className="py-2 px-3 text-right">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleManualRevise(a)}
                            className="px-2.5 py-1 rounded-md bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer"
                          >
                            保存修正
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* STAGE 4: 规则在线测试沙箱 (支持字段名 + 内容 + 字段注释 + AND/OR 组合 + AI 语义) */}
      {innerTab === 'sandbox' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
              <FlaskConical className="w-4 h-4 text-indigo-600" /> 规则在线测试沙箱（字段名 / 内容 / 字段注释 / AND·OR 组合 / AI 语义）
            </h3>

            <div className="grid grid-cols-4 gap-1.5">
              {(['regex', 'llm', 'hybrid'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setSandbox((p) => ({ ...p, recognition_mode: m }))}
                  className={`py-1.5 rounded-lg font-semibold cursor-pointer ${
                    sandbox.recognition_mode === m ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  }`}
                >
                  {MODE_META[m].label}
                </button>
              ))}
              <select
                value={sandbox.combine_logic}
                onChange={(e) => setSandbox((p) => ({ ...p, combine_logic: e.target.value as 'AND' | 'OR' }))}
                className="px-2 py-1.5 border border-slate-200 rounded-lg bg-white font-mono font-bold"
              >
                <option value="OR">组合: OR（任一命中）</option>
                <option value="AND">组合: AND（全部命中）</option>
              </select>
            </div>

            {(sandbox.recognition_mode === 'regex' || sandbox.recognition_mode === 'hybrid') && (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-600">字段名正则</span>
                  <input value={sandbox.pattern} onChange={(e) => setSandbox((p) => ({ ...p, pattern: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono" />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-600">内容值正则</span>
                  <input value={sandbox.content_pattern} onChange={(e) => setSandbox((p) => ({ ...p, content_pattern: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono" />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-600">字段注释正则</span>
                  <input value={sandbox.comment_pattern} onChange={(e) => setSandbox((p) => ({ ...p, comment_pattern: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono" />
                </label>
              </div>
            )}

            {(sandbox.recognition_mode === 'llm' || sandbox.recognition_mode === 'hybrid') && (
              <label className="block space-y-1">
                <span className="font-semibold text-slate-600">AI 语义识别提示词</span>
                <textarea rows={2} value={sandbox.ai_prompt} onChange={(e) => setSandbox((p) => ({ ...p, ai_prompt: e.target.value }))} className="w-full px-3 py-1.5 border border-slate-200 rounded-lg" />
              </label>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1 border-t border-slate-100">
              <label className="space-y-1">
                <span className="font-semibold text-slate-600">待测字段名</span>
                <input value={sandbox.column_name} onChange={(e) => setSandbox((p) => ({ ...p, column_name: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono" />
              </label>
              <label className="space-y-1">
                <span className="font-semibold text-slate-600">待测字段注释</span>
                <input value={sandbox.column_comment} onChange={(e) => setSandbox((p) => ({ ...p, column_comment: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg" />
              </label>
              <label className="space-y-1">
                <span className="font-semibold text-slate-600">待测样本数据值</span>
                <input value={sandbox.sample_text} onChange={(e) => setSandbox((p) => ({ ...p, sample_text: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono" />
              </label>
            </div>

            <button type="button" disabled={busy} onClick={handleRunSandbox} className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50">
              <Play className="w-3.5 h-3.5" /> 执行在线规则测试
            </button>
          </div>

          <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <h3 className="text-sm font-bold text-slate-900">测试研判输出</h3>
            {!sandboxResult ? (
              <div className="py-12 text-center text-slate-400">填写字段名、注释与样本值后点击执行测试。</div>
            ) : (
              <div className="space-y-3">
                <div className={`p-3 rounded-xl border flex items-center justify-between ${sandboxResult.matched ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-slate-50 border-slate-200 text-slate-700'}`}>
                  <div>
                    <div className="font-extrabold text-sm">{sandboxResult.matched ? '命中敏感特征' : '未命中敏感规则'}</div>
                    <div className="text-[11px] opacity-80 font-mono mt-0.5">引擎: {sandboxResult.engine}</div>
                  </div>
                  <div className="font-mono font-extrabold text-lg">{sandboxResult.confidence}%</div>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200/70">
                    <div className="text-[10px] text-slate-400">建议分级</div>
                    <div className="mt-1 font-bold">{LEVEL_LABEL[sandboxResult.recommended_level] || sandboxResult.recommended_level}</div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200/70">
                    <div className="text-[10px] text-slate-400">建议分类</div>
                    <div className="mt-1 font-bold text-slate-900">{sandboxResult.recommended_category}</div>
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-slate-900 text-slate-100 text-[11px]">{sandboxResult.rationale}</div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Rule Create / Edit Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/45 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={handleSaveRule} className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-2xl overflow-hidden text-xs">
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">{editingRuleId ? '编辑分类分级识别规则' : '新增分类分级识别规则'}</h3>
              <button type="button" onClick={() => setModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="p-5 space-y-3 max-h-[75vh] overflow-y-auto">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="sm:col-span-2 space-y-1">
                  <span className="font-semibold text-slate-700">规则名称 *</span>
                  <input required value={form.name} onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))} className="w-full px-3 py-1.5 border border-slate-200 rounded-lg" />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">识别方式</span>
                  <select value={form.recognition_mode} onChange={(e) => setForm((p) => ({ ...p, recognition_mode: e.target.value as any }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white">
                    <option value="regex">正则 / 字段注释</option>
                    <option value="llm">AI 大模型语义</option>
                    <option value="hybrid">混合引擎（正则+AI）</option>
                  </select>
                </label>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">归属数据分类</span>
                  <input value={form.target_category} onChange={(e) => setForm((p) => ({ ...p, target_category: e.target.value }))} className="w-full px-3 py-1.5 border border-slate-200 rounded-lg" />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">敏感级别</span>
                  <select value={form.sensitivity_level} onChange={(e) => setForm((p) => ({ ...p, sensitivity_level: e.target.value as any }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white">
                    <option value="L4">L4 机密 (S4)</option>
                    <option value="L3">L3 秘密 (S3)</option>
                    <option value="L2">L2 内部 (S2)</option>
                    <option value="L1">L1 公开 (S1)</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">多条件组合逻辑</span>
                  <select value={form.combine_logic} onChange={(e) => setForm((p) => ({ ...p, combine_logic: e.target.value as 'AND' | 'OR' }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-mono">
                    <option value="OR">OR（任一条件命中）</option>
                    <option value="AND">AND（全部条件同时命中）</option>
                  </select>
                </label>
              </div>
              {(form.recognition_mode === 'regex' || form.recognition_mode === 'hybrid') && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 p-3 rounded-xl bg-slate-50 border border-slate-200/70">
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">字段名正则</span>
                    <input value={form.pattern} onChange={(e) => setForm((p) => ({ ...p, pattern: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono bg-white" />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">内容值正则</span>
                    <input value={form.content_pattern} onChange={(e) => setForm((p) => ({ ...p, content_pattern: e.target.value }))} className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono bg-white" />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">字段注释正则</span>
                    <input value={form.comment_pattern} onChange={(e) => setForm((p) => ({ ...p, comment_pattern: e.target.value }))} placeholder="如 手机|身份证" className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono bg-white" />
                  </label>
                </div>
              )}
              {(form.recognition_mode === 'llm' || form.recognition_mode === 'hybrid') && (
                <label className="block space-y-1 p-3 rounded-xl bg-violet-50/60 border border-violet-200/70">
                  <span className="font-semibold text-violet-900">AI 大模型语义识别提示词</span>
                  <textarea rows={2} value={form.ai_prompt} onChange={(e) => setForm((p) => ({ ...p, ai_prompt: e.target.value }))} className="w-full px-3 py-1.5 border border-violet-200 rounded-lg bg-white" />
                </label>
              )}
            </div>
            <div className="px-5 py-3 border-t border-slate-100 bg-slate-50 flex justify-end gap-2">
              <button type="button" onClick={() => setModalOpen(false)} className="px-3.5 py-1.5 rounded-lg bg-white border border-slate-200 font-semibold cursor-pointer">取消</button>
              <button disabled={busy} type="submit" className="px-4 py-1.5 rounded-lg bg-indigo-600 text-white font-bold cursor-pointer">保存并重算</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
