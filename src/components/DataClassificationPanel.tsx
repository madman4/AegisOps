import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { confirmDialog } from './UiFeedback';
import {
  Bot,
  CalendarClock,
  CheckCircle2,
  Copy,
  Edit3,
  FlaskConical,
  FolderTree,
  Layers,
  Pause,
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
  cloneClassificationTaskApi,
  createClassificationCategoryApi,
  createClassificationRule,
  createClassificationTaskApi,
  deleteClassificationCategoryApi,
  deleteClassificationRule,
  deleteClassificationTaskApi,
  fetchAiOverview,
  fetchClassificationCategories,
  fetchClassificationTasks,
  pauseClassificationTaskApi,
  reviseAssetClassificationApi,
  runAiClassificationScan,
  runClassificationTaskApi,
  testClassificationRule,
  toggleClassificationRule,
  updateClassificationRule,
  updateClassificationTaskApi,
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

  // Task Create / Edit modal state
  const [taskModalOpen, setTaskModalOpen] = useState(false);
  const [editingTaskId, setEditingTaskId] = useState<string | null>(null);
  const [taskForm, setTaskForm] = useState({
    name: '',
    target_engine: 'PostgreSQL / REST API',
    schedule_type: 'daily' as 'once' | 'daily' | 'weekly' | 'monthly',
    schedule_time: '02:00',
    schedule_cron: '0 2 * * *',
    recognition_mode: 'hybrid' as 'regex' | 'llm' | 'hybrid',
    compliance_framework: 'GB/T 43697',
    template_id: 'tpl_gbt43697',
    data_objects: ['db_table', 'api_endpoint', 'account_data'] as string[],
    target_scope: '全库全表',
    scan_mode: 'incremental' as 'incremental' | 'full',
  });

  const openCreateTaskModal = () => {
    setEditingTaskId(null);
    setTaskForm({
      name: '',
      target_engine: 'PostgreSQL / REST API',
      schedule_type: 'daily',
      schedule_time: '02:00',
      schedule_cron: '0 2 * * *',
      recognition_mode: 'hybrid',
      compliance_framework: templates[0]?.name || 'GB/T 43697',
      template_id: templates[0]?.id || 'tpl_gbt43697',
      data_objects: ['db_table', 'api_endpoint', 'account_data'],
      target_scope: '全库全表',
      scan_mode: 'incremental',
    });
    setTaskModalOpen(true);
  };

  const openEditTaskModal = (t: DataClassificationTask) => {
    setEditingTaskId(t.id);
    setTaskForm({
      name: t.name,
      target_engine: t.target_engine || 'ALL',
      schedule_type: t.schedule_type || 'daily',
      schedule_time: t.schedule_time || '02:00',
      schedule_cron: t.schedule_cron || '0 2 * * *',
      recognition_mode: t.recognition_mode || 'hybrid',
      compliance_framework: t.compliance_framework || 'GB/T 43697',
      template_id: t.template_id || 'tpl_gbt43697',
      data_objects: Array.isArray(t.data_objects) && t.data_objects.length ? t.data_objects : ['db_table', 'api_endpoint', 'account_data'],
      target_scope: t.target_scope || '全库全表',
      scan_mode: t.scan_mode === 'full' ? 'full' : 'incremental',
    });
    setTaskModalOpen(true);
  };

  const handleSaveTask = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!taskForm.name.trim()) return;
    setBusy(true);
    try {
      if (editingTaskId) {
        const res = await updateClassificationTaskApi(editingTaskId, taskForm);
        setTasks((prev) => prev.map((x) => (x.id === editingTaskId ? res.task : x)));
        onNotice(`已更新识别任务「${res.task.name}」`);
      } else {
        const res = await createClassificationTaskApi(taskForm);
        setTasks((prev) => [res.task, ...prev]);
        onNotice(`已创建识别任务「${res.task.name}」`);
      }
      setTaskModalOpen(false);
    } catch (err: any) {
      onNotice(err?.message || '保存任务失败');
    } finally {
      setBusy(false);
    }
  };

  const handlePauseTask = async (t: DataClassificationTask) => {
    setBusy(true);
    try {
      const res = await pauseClassificationTaskApi(t.id);
      setTasks((prev) => prev.map((x) => (x.id === t.id ? res.task : x)));
      onNotice(`已暂停识别任务「${t.name}」`);
    } finally {
      setBusy(false);
    }
  };

  const handleCloneTask = async (t: DataClassificationTask) => {
    setBusy(true);
    try {
      const res = await cloneClassificationTaskApi(t.id);
      setTasks((prev) => [res.task, ...prev]);
      onNotice(`已复制生成新任务「${res.task.name}」`);
    } finally {
      setBusy(false);
    }
  };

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
        title="启动分类分级识别任务 · 工作日窗口风险提示"
        description={`即将启动识别任务「${pendingRunTask?.name || ''}」（模式：${pendingRunTask?.scan_mode === 'full' ? '全量扫描' : '增量扫描'} · 范围：${pendingRunTask?.target_scope || '全库全表'}）。`}
        impactItems={[
          '请注意工作日业务高峰窗口时间：建议避开工作日核心交易时段（09:00–18:00），优先在夜间低峰窗口（如 02:00）或使用增量扫描模式执行',
          '表结构与内容抽样扫描会增加目标数据库读取负载，大表全量扫描前请确认业务方已报备窗口',
          '扫描结果将刷新未人工锁定的资产分类分级标签，建议先在测试沙箱验证新规则',
        ]}
        confirmLabel="已知晓窗口风险并开始"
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
          <button
            type="button"
            onClick={() => setInnerTab('rules')}
            className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-indigo-300 p-3.5 shadow-2xs flex flex-col justify-between cursor-pointer"
          >
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>分类层级节点</span>
              <FolderTree className="w-3.5 h-3.5 text-indigo-600" />
            </div>
            <div className="text-xl font-extrabold font-mono text-slate-900">{categories.length} <span className="text-[11px] font-normal text-slate-400">级/类</span></div>
            <div className="text-[10px] text-indigo-600">点击下钻分类目录 →</div>
          </button>
          <button
            type="button"
            onClick={() => setInnerTab('rules')}
            className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-violet-300 p-3.5 shadow-2xs flex flex-col justify-between cursor-pointer"
          >
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>识别规则（正则/注释/AI）</span>
              <Regex className="w-3.5 h-3.5 text-violet-600" />
            </div>
            <div className="text-xl font-extrabold font-mono text-violet-700">{rules.length} <span className="text-[11px] font-normal text-slate-400">条</span></div>
            <div className="text-[10px] text-slate-400">正则 {counts.regex} · AI {counts.llm} · 混合 {counts.hybrid}</div>
          </button>
          <button
            type="button"
            onClick={() => setInnerTab('tasks')}
            className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-emerald-300 p-3.5 shadow-2xs flex flex-col justify-between cursor-pointer"
          >
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
              <span>识别任务与命中</span>
              <CalendarClock className="w-3.5 h-3.5 text-emerald-600" />
            </div>
            <div className="text-xl font-extrabold font-mono text-emerald-700">{tasks.length} <span className="text-[11px] font-normal text-slate-400">个任务</span></div>
            <div className="text-[10px] text-slate-400">累计命中敏感字段 {counts.activeHits} 处</div>
          </button>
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

      {/* STAGE 2: 识别任务调度（支持开始/暂停/复制/编辑/删除/计划任务/模板/对象/范围/增量扫描） */}
      {innerTab === 'tasks' && (
        <div className="space-y-4">
          <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-bold text-sm text-slate-900">分类分级识别任务调度 ({tasks.length})</div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                支持选择合规模板、指定数据对象与库表范围、增量/全量扫描、计划任务及开始/暂停/复制/编辑/删除；启动时将提醒避开工作日业务高峰窗口。
              </div>
            </div>
            <button
              type="button"
              onClick={openCreateTaskModal}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> 新建识别任务
            </button>
          </div>

          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs divide-y divide-slate-100">
            {tasks.map((t) => {
              const objLabels: Record<string, string> = {
                db_table: '数据库表',
                api_endpoint: 'API接口',
                account_data: '账号数据',
              };
              const objs = Array.isArray(t.data_objects) && t.data_objects.length ? t.data_objects : ['db_table', 'api_endpoint', 'account_data'];
              const stBadge =
                t.status === 'completed'
                  ? { label: '已完成', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' }
                  : t.status === 'paused'
                  ? { label: '已暂停', cls: 'bg-amber-50 text-amber-700 border-amber-200' }
                  : { label: '待执行', cls: 'bg-slate-100 text-slate-600 border-slate-200' };
              return (
                <div key={t.id} className="p-4 flex flex-wrap items-center justify-between gap-3 hover:bg-slate-50/50">
                  <div className="space-y-1.5 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-bold text-slate-900 text-sm">{t.name}</span>
                      <span className={`px-2 py-0.5 rounded border font-bold text-[10px] ${stBadge.cls}`}>
                        {stBadge.label}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded font-semibold text-[10px] ${
                          t.scan_mode === 'full' ? 'bg-rose-50 text-rose-700' : 'bg-emerald-50 text-emerald-700'
                        }`}
                      >
                        {t.scan_mode === 'full' ? '全量扫描' : '增量扫描'}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-semibold text-[10px]">
                        {SCHEDULE_LABEL[t.schedule_type] || t.schedule_type}
                        {t.schedule_time ? ` · ${t.schedule_time}` : ''}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-violet-50 text-violet-700 font-semibold text-[10px]">
                        模板：{t.compliance_framework}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 flex flex-wrap gap-x-4 gap-y-1">
                      <span>对象：<b className="text-slate-700">{objs.map((o) => objLabels[o] || o).join(' / ')}</b></span>
                      <span>范围：<b className="font-mono text-slate-700">{t.target_scope || '全库全表'}</b></span>
                      <span>引擎：<b className="text-slate-700">{t.target_engine}</b> ({MODE_META[t.recognition_mode]?.label || t.recognition_mode})</span>
                      <span>已扫资产：<b className="font-mono text-slate-900">{t.scanned_assets}</b></span>
                      <span>命中敏感字段：<b className="font-mono text-rose-600">{t.hit_fields}</b></span>
                      {t.last_run_at && <span>最近运行：{new Date(t.last_run_at).toLocaleString()}</span>}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleRunTask(t)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
                    >
                      <Play className="w-3.5 h-3.5" /> 开始
                    </button>
                    <button
                      type="button"
                      disabled={busy || t.status === 'paused'}
                      onClick={() => handlePauseTask(t)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-amber-50 hover:bg-amber-100 text-amber-800 border border-amber-200 font-semibold cursor-pointer disabled:opacity-40"
                    >
                      <Pause className="w-3.5 h-3.5" /> 暂停
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleCloneTask(t)}
                      title="复制任务"
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold cursor-pointer"
                    >
                      <Copy className="w-3.5 h-3.5" /> 复制
                    </button>
                    <button
                      type="button"
                      onClick={() => openEditTaskModal(t)}
                      title="编辑与计划任务设置"
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-100 hover:bg-indigo-50 text-slate-700 hover:text-indigo-700 font-semibold cursor-pointer"
                    >
                      <Edit3 className="w-3.5 h-3.5" /> 编辑
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        if (!(await confirmDialog(`确认删除识别任务「${t.name}」？`, { danger: true }))) return;
                        await deleteClassificationTaskApi(t.id);
                        setTasks((prev) => prev.filter((x) => x.id !== t.id));
                      }}
                      title="删除任务"
                      className="p-1.5 rounded-lg bg-slate-100 hover:bg-rose-50 text-slate-500 hover:text-rose-700 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              );
            })}
            {tasks.length === 0 && <div className="p-8 text-center text-slate-400">暂无识别任务，请点击右上角「新建识别任务」</div>}
          </div>

          {/* Create / Edit Classification Task Modal */}
          {taskModalOpen && (
            <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4">
              <form onSubmit={handleSaveTask} className="w-full max-w-2xl rounded-2xl bg-white border border-slate-200 shadow-xl overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
                  <div className="font-bold text-sm text-slate-900">
                    {editingTaskId ? '编辑分类分级识别任务与计划' : '新建分类分级识别任务'}
                  </div>
                  <button type="button" onClick={() => setTaskModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                    <X className="w-4 h-4" />
                  </button>
                </div>
                <div className="p-5 space-y-4 max-h-[75vh] overflow-y-auto">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">任务名称 *</span>
                      <input
                        required
                        value={taskForm.name}
                        onChange={(e) => setTaskForm((p) => ({ ...p, name: e.target.value }))}
                        placeholder="如：核心库每日增量敏感扫描"
                        className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">选择合规模板</span>
                      <select
                        value={taskForm.template_id}
                        onChange={(e) => {
                          const tpl = templates.find((x) => x.id === e.target.value);
                          setTaskForm((p) => ({
                            ...p,
                            template_id: e.target.value,
                            compliance_framework: tpl?.name || e.target.value,
                          }));
                        }}
                        className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                      >
                        {templates.length > 0 ? (
                          templates.map((tpl) => (
                            <option key={tpl.id} value={tpl.id}>{tpl.name}</option>
                          ))
                        ) : (
                          <>
                            <option value="tpl_gbt43697">GB/T 43697 国家数据分类分级</option>
                            <option value="tpl_jrt0197">JR/T 0197 金融数据安全分级</option>
                            <option value="tpl_pipl">PIPL / GDPR 个人隐私合规</option>
                          </>
                        )}
                      </select>
                    </label>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">扫描模式</span>
                      <select
                        value={taskForm.scan_mode}
                        onChange={(e) => setTaskForm((p) => ({ ...p, scan_mode: e.target.value as 'incremental' | 'full' }))}
                        className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                      >
                        <option value="incremental">增量扫描（推荐·仅扫新增/变更）</option>
                        <option value="full">全量扫描（建议夜间窗口执行）</option>
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">目标引擎</span>
                      <select
                        value={taskForm.target_engine}
                        onChange={(e) => setTaskForm((p) => ({ ...p, target_engine: e.target.value }))}
                        className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                      >
                        <option value="PostgreSQL / REST API">PostgreSQL / API</option>
                        <option value="Hive (dw_hive_prod)">Hive 大数据数仓</option>
                        <option value="ALL">全量数据源</option>
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">识别方式</span>
                      <select
                        value={taskForm.recognition_mode}
                        onChange={(e) => setTaskForm((p) => ({ ...p, recognition_mode: e.target.value as any }))}
                        className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                      >
                        <option value="hybrid">混合引擎（正则+AI）</option>
                        <option value="regex">正则与注释规则</option>
                        <option value="llm">AI 大模型语义</option>
                      </select>
                    </label>
                  </div>

                  <div className="space-y-1.5">
                    <span className="font-semibold text-slate-700 block">数据对象</span>
                    <div className="flex flex-wrap gap-2">
                      {(
                        [
                          ['db_table', '数据库表'],
                          ['api_endpoint', 'API 接口'],
                          ['account_data', '账号数据'],
                        ] as const
                      ).map(([key, label]) => {
                        const checked = taskForm.data_objects.includes(key);
                        return (
                          <label
                            key={key}
                            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border cursor-pointer ${
                              checked ? 'border-indigo-300 bg-indigo-50 text-indigo-700 font-semibold' : 'border-slate-200 bg-white text-slate-600'
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => {
                                setTaskForm((p) => {
                                  const next = checked
                                    ? p.data_objects.filter((x) => x !== key)
                                    : [...p.data_objects, key];
                                  return { ...p, data_objects: next.length ? next : [key] };
                                });
                              }}
                              className="accent-indigo-600"
                            />
                            {label}
                          </label>
                        );
                      })}
                    </div>
                  </div>

                  <label className="block space-y-1">
                    <span className="font-semibold text-slate-700">指定扫描范围（支持库/表前缀，逗号分隔，填「全库全表」表示不限）</span>
                    <input
                      value={taskForm.target_scope}
                      onChange={(e) => setTaskForm((p) => ({ ...p, target_scope: e.target.value }))}
                      placeholder="如：全库全表 或 users, orders_*, /api/auth/*"
                      className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3 rounded-xl bg-slate-50 border border-slate-200/80">
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">计划任务周期</span>
                      <select
                        value={taskForm.schedule_type}
                        onChange={(e) => setTaskForm((p) => ({ ...p, schedule_type: e.target.value as any }))}
                        className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                      >
                        <option value="once">单次执行</option>
                        <option value="daily">每日定时</option>
                        <option value="weekly">每周定时</option>
                        <option value="monthly">每月定时</option>
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">执行窗口时间（避开工作日高峰）</span>
                      <input
                        type="time"
                        value={taskForm.schedule_time}
                        onChange={(e) => setTaskForm((p) => ({ ...p, schedule_time: e.target.value }))}
                        className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-mono"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">Cron 表达式</span>
                      <input
                        value={taskForm.schedule_cron}
                        onChange={(e) => setTaskForm((p) => ({ ...p, schedule_cron: e.target.value }))}
                        placeholder="0 2 * * *"
                        className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-mono"
                      />
                    </label>
                  </div>
                </div>
                <div className="px-5 py-3 border-t border-slate-100 bg-slate-50 flex justify-end gap-2">
                  <button type="button" onClick={() => setTaskModalOpen(false)} className="px-3.5 py-1.5 rounded-lg bg-white border border-slate-200 font-semibold cursor-pointer">
                    取消
                  </button>
                  <button disabled={busy} type="submit" className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer">
                    {editingTaskId ? '保存任务配置' : '创建识别任务'}
                  </button>
                </div>
              </form>
            </div>
          )}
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
