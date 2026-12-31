import React, { useCallback, useEffect, useState } from 'react';
import { confirmDialog } from './UiFeedback';
import {
  CheckCircle2,
  Copy,
  Download,
  FileSpreadsheet,
  Layers,
  Play,
  Plus,
  RefreshCw,
  StopCircle,
  Trash2,
  Webhook,
  X,
} from 'lucide-react';
import {
  abortStaticMaskingRunApi,
  createEnhancedStaticMaskingJobApi,
  createMaskingTemplateApi,
  deleteMaskingTemplateApi,
  deleteStaticMaskingJob,
  execDynamicDatamaskApi,
  fetchDynamicMaskingLogs,
  fetchMaskingAlgorithms,
  fetchMaskingTemplates,
  fetchStaticMaskingJobs,
  fetchStaticMaskingRuns,
  runEnhancedStaticMaskingJobApi,
  testStaticMaskingTargetApi,
  toggleStaticMaskingJobApi,
  type DataSecurityAsset,
  type DynamicMaskingLogItem,
  type MaskingAlgorithmItem,
  type MaskingTemplateItem,
  type MaskingTemplateRule,
  type StaticMaskingRunItem,
} from '../api';
import { RiskConfirmModal } from './RiskConfirmModal';

interface DscDataMaskingWorkbenchProps {
  mode: 'static' | 'dynamic' | 'templates';
  assets: DataSecurityAsset[];
  onNotice: (msg: string) => void;
}

const FAMILY_LABELS: Record<string, { label: string; badge: string; desc: string }> = {
  hash: { label: '哈希脱敏', badge: 'bg-slate-100 text-slate-700', desc: 'MD5 / SHA-1 / SHA-256 / HMAC（加盐，不可逆）' },
  mask: { label: '遮盖脱敏', badge: 'bg-indigo-50 text-indigo-700', desc: '保留前n后m、保留自x至y、遮盖区间、特殊字符前/后遮盖' },
  replace: { label: '替换脱敏', badge: 'bg-sky-50 text-sky-700', desc: '手机号、身份证、银行卡随机替换与通用保格随机替换' },
  transform: { label: '变换脱敏', badge: 'bg-amber-50 text-amber-800', desc: '数字取整（前N位）、日期取整（年/月/日/时/分）、字符循环位移' },
  encrypt: { label: '加密脱敏', badge: 'bg-emerald-50 text-emerald-700', desc: 'AES / AES-256-GCM 可逆对称加密，适用于回源场景' },
  shuffle: { label: '洗牌脱敏', badge: 'bg-purple-50 text-purple-700', desc: '列级打散重排与列内随机选择，适用于位置/设备混淆' },
};

const DEFAULT_EXEC_PAYLOAD = JSON.stringify(
  {
    dataHeaderList: ['name', 'phone', 'id_card', 'email', 'city', 'age'],
    dataList: [
      ['张伟', '13800138001', '110101199003078821', 'zhangwei@corp.local', '上海', 28],
      ['李明', '13900139002', '310104198811192214', 'liming@corp.local', '杭州', 31],
      ['王芳', '18600186003', '440305199506253318', 'wangfang@corp.local', '西安', 26],
    ],
    ruleList: [1002, 1001, 1003, 1004, 1006, null],
  },
  null,
  2
);

const DEFAULT_COLS = [
  { field_name: 'name', enabled: true, algo_id: 'mask_keep_head_tail', params: { char: '*', n: 1, m: 0 } },
  { field_name: 'phone', enabled: true, algo_id: 'mask_keep_head_tail', params: { char: '*', n: 3, m: 4 } },
  { field_name: 'id_card', enabled: true, algo_id: 'replace_idcard', params: {} },
  { field_name: 'email', enabled: true, algo_id: 'mask_before_char', params: { char: '*', special: '@' } },
  { field_name: 'city', enabled: true, algo_id: 'shuffle_column', params: {} },
  { field_name: 'amount', enabled: false, algo_id: 'transform_num_round', params: { n: 4 } },
];

export const DscDataMaskingWorkbench: React.FC<DscDataMaskingWorkbenchProps> = ({
  mode,
  assets,
  onNotice,
}) => {
  const [algos, setAlgos] = useState<MaskingAlgorithmItem[]>([]);
  const [templates, setTemplates] = useState<MaskingTemplateItem[]>([]);
  const [jobs, setJobs] = useState<any[]>([]);
  const [runs, setRuns] = useState<StaticMaskingRunItem[]>([]);
  const [dynLogs, setDynLogs] = useState<DynamicMaskingLogItem[]>([]);
  const [staticSubTab, setStaticSubTab] = useState<'config' | 'status'>('config');
  const [busy, setBusy] = useState(false);

  // 5-Step Static Masking Wizard
  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardStep, setWizardStep] = useState<1 | 2 | 3 | 4 | 5>(1);
  const [targetTested, setTargetTested] = useState<string | null>(null);
  const [pendingRunJob, setPendingRunJob] = useState<any | null>(null);
  const [jobForm, setJobForm] = useState({
    name: '',
    source_storage_type: 'database' as 'database' | 'file',
    source_product: 'PostgreSQL',
    source_db: 'vulnhub',
    source_asset: 'users',
    source_partition: '',
    sample_sql: '',
    file_delimiter: ',',
    has_header: true,
    template_id: '',
    force_template: false,
    columns: DEFAULT_COLS,
    target_storage_type: 'database' as 'database' | 'file',
    target_product: 'PostgreSQL',
    target_db: 'vulnhub_masked',
    target_destination: 'users_masked',
    trigger_mode: 'manual_only' as 'manual_only' | 'schedule_only' | 'manual_and_schedule',
    schedule_time: '02:00',
    incremental_enabled: false,
    incremental_column: 'created_at',
    shard_columns: 'id',
    table_conflict_policy: 'append' as 'append' | 'drop_recreate',
    row_conflict_policy: 'keep_target' as 'keep_target' | 'replace_target',
  });

  // Dynamic Masking ExecDatamask State
  const [dynTemplateId, setDynTemplateId] = useState('tpl_pii_field');
  const [dynPayloadText, setDynPayloadText] = useState(DEFAULT_EXEC_PAYLOAD);
  const [dynResult, setDynResult] = useState<any>(null);

  // Create Template Modal
  const [tplModalOpen, setTplModalOpen] = useState(false);
  const [tplName, setTplName] = useState('');
  const [tplMatchMode, setTplMatchMode] = useState<'field_name' | 'sensitive_type'>('field_name');
  const [tplDesc, setTplDesc] = useState('');
  const [tplRules, setTplRules] = useState<MaskingTemplateRule[]>([
    { rule_id: 1001, field_name: 'phone', sensitive_type: '手机号', algo_id: 'mask_keep_head_tail', params: { char: '*', n: 3, m: 4 } },
    { rule_id: 1002, field_name: 'name', sensitive_type: '姓名', algo_id: 'mask_keep_head_tail', params: { char: '*', n: 1, m: 0 } },
  ]);

  const loadAll = useCallback(async () => {
    const [aRes, tRes, jRes, rRes, lRes] = await Promise.all([
      fetchMaskingAlgorithms().catch(() => ({ items: [] })),
      fetchMaskingTemplates().catch(() => ({ items: [] })),
      fetchStaticMaskingJobs().catch(() => ({ items: [] })),
      fetchStaticMaskingRuns().catch(() => ({ items: [] })),
      fetchDynamicMaskingLogs().catch(() => ({ items: [] })),
    ]);
    setAlgos(aRes.items || []);
    setTemplates(tRes.items || []);
    setJobs(jRes.items || []);
    setRuns(rRes.items || []);
    setDynLogs(lRes.items || []);
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const algoLabelMap = Object.fromEntries(algos.map((a) => [a.id, a.label]));

  const applyTemplateToWizard = (templateId: string) => {
    setJobForm((p) => {
      const tpl = templates.find((t) => t.id === templateId);
      if (!tpl) return { ...p, template_id: templateId };
      const mapped = p.columns.map((c) => {
        const hit = tpl.rules_json.find((r) => r.field_name.toLowerCase() === c.field_name.toLowerCase());
        return hit ? { ...c, enabled: true, algo_id: hit.algo_id, params: hit.params || {} } : c;
      });
      return { ...p, template_id: templateId, columns: mapped };
    });
  };

  const handleTestTarget = async () => {
    setBusy(true);
    try {
      const res = await testStaticMaskingTargetApi({
        target_storage_type: jobForm.target_storage_type,
        target_db: jobForm.target_db,
        target_table: jobForm.target_destination,
      });
      setTargetTested(res.message || '写入权限测试通过');
    } catch (e: any) {
      setTargetTested(`测试失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitWizard = async () => {
    if (!jobForm.name.trim()) {
      onNotice('请填写静态脱敏任务名称');
      return;
    }
    setBusy(true);
    try {
      await createEnhancedStaticMaskingJobApi({
        ...jobForm,
        rules_json: jobForm.columns,
      });
      setWizardOpen(false);
      setWizardStep(1);
      setTargetTested(null);
      onNotice(`已创建静态脱敏任务「${jobForm.name}」`);
      await loadAll();
    } catch (e: any) {
      onNotice(e?.message || '创建失败');
    } finally {
      setBusy(false);
    }
  };

  const handleExecuteStaticJob = async () => {
    if (!pendingRunJob) return;
    setBusy(true);
    try {
      const res = await runEnhancedStaticMaskingJobApi(pendingRunJob.id, 'manual');
      setPendingRunJob(null);
      setStaticSubTab('status');
      onNotice(`静态脱敏任务「${res.job.name}」执行完成，脱敏 ${res.job.masked_rows} 行，可在任务状态页下载脱敏文件`);
      await loadAll();
    } catch (e: any) {
      onNotice(e?.message || '执行失败');
    } finally {
      setBusy(false);
    }
  };

  const handleExecDatamask = async () => {
    setBusy(true);
    try {
      const parsed = JSON.parse(dynPayloadText);
      const res = await execDynamicDatamaskApi({
        templateId: dynTemplateId,
        data: parsed,
      });
      setDynResult(res);
      onNotice(`ExecDatamask 调用成功：匹配 ${res.matchedColumns.length} 列，脱敏 ${res.data.dataList.length} 行`);
      await loadAll();
    } catch (e: any) {
      onNotice(e?.message || 'JSON 解析或 ExecDatamask 调用失败');
    } finally {
      setBusy(false);
    }
  };

  const handleCreateTemplate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tplName.trim()) return;
    setBusy(true);
    try {
      await createMaskingTemplateApi({
        name: tplName.trim(),
        match_mode: tplMatchMode,
        description: tplDesc.trim(),
        rules_json: tplRules,
      });
      setTplModalOpen(false);
      setTplName('');
      setTplDesc('');
      onNotice('已创建自定义脱敏模板');
      await loadAll();
    } finally {
      setBusy(false);
    }
  };

  const dbAssets = assets.filter((a) => a.asset_type === 'db_table');

  // =========================================================================
  // VIEW 1: STATIC MASKING (任务配置 + 任务状态 + 5步向导)
  // =========================================================================
  if (mode === 'static') {
    return (
      <div className="space-y-4 text-xs">
        <RiskConfirmModal
          open={Boolean(pendingRunJob)}
          title="启动静态脱敏任务风险提示"
          description={`即将启动静态脱敏任务「${pendingRunJob?.name || ''}」（源：${pendingRunJob?.source_asset || ''} → 目标：${pendingRunJob?.target_destination || ''}）。`}
          impactItems={[
            '在生产数据库直接执行脱敏抽样与读取可能会带来性能波动，建议避开核心交易高峰窗口',
            '脱敏结果将写入独立目标表或文件，不会修改原始源表数据',
          ]}
          confirmLabel="确认并启动脱敏"
          busy={busy}
          onCancel={() => setPendingRunJob(null)}
          onConfirm={handleExecuteStaticJob}
        />

        {/* Sub-tab header: 任务配置 | 任务状态 */}
        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setStaticSubTab('config')}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                staticSubTab === 'config' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              任务配置 ({jobs.length})
            </button>
            <button
              type="button"
              onClick={() => setStaticSubTab('status')}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                staticSubTab === 'status' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              任务状态与下载 ({runs.length})
            </button>
          </div>

          <button
            type="button"
            onClick={() => {
              setWizardStep(1);
              setTargetTested(null);
              setWizardOpen(true);
            }}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> 新增脱敏任务（5步向导）
          </button>
        </div>

        {staticSubTab === 'config' ? (
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-200/80">
                  <tr>
                    <th className="py-2.5 px-4">任务名称 / 编号</th>
                    <th className="py-2.5 px-3">脱敏源 → 目标位置</th>
                    <th className="py-2.5 px-3">触发与增量</th>
                    <th className="py-2.5 px-3">执行次数</th>
                    <th className="py-2.5 px-3">开关</th>
                    <th className="py-2.5 px-4 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {jobs.map((j) => (
                    <tr key={j.id} className="hover:bg-slate-50/70">
                      <td className="py-3 px-4">
                        <div className="font-bold text-slate-900">{j.name}</div>
                        <div className="font-mono text-[10px] text-slate-400">{j.id}</div>
                      </td>
                      <td className="py-3 px-3">
                        <div className="font-mono text-slate-800">
                          {j.source_product || 'PostgreSQL'}: {j.source_asset} → {j.target_product || 'PostgreSQL'}: {j.target_destination}
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5">
                          表冲突：{j.table_conflict_policy === 'drop_recreate' ? '重建表' : '追加数据'} · 行冲突：{j.row_conflict_policy === 'replace_target' ? '覆盖冲突行' : '保留目标行'}
                        </div>
                      </td>
                      <td className="py-3 px-3">
                        <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-semibold text-[10px]">
                          {j.trigger_mode === 'schedule_only' ? '仅定时' : j.trigger_mode === 'manual_and_schedule' ? '人工+定时' : '仅人工'}
                        </span>
                        {j.incremental_enabled && (
                          <span className="ml-1 px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold text-[10px]">
                            增量({j.incremental_column || 'created_at'})
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-3 font-mono font-bold text-slate-800">{j.run_count || 0} 次</td>
                      <td className="py-3 px-3">
                        <button
                          type="button"
                          onClick={async () => {
                            await toggleStaticMaskingJobApi(j.id, j.enabled === false);
                            await loadAll();
                          }}
                          className={`px-2 py-0.5 rounded font-bold text-[10px] cursor-pointer ${
                            j.enabled === false ? 'bg-slate-200 text-slate-600' : 'bg-emerald-50 text-emerald-700'
                          }`}
                        >
                          {j.enabled === false ? '已关闭' : '已开启'}
                        </button>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                        <button
                          type="button"
                          disabled={busy || j.enabled === false}
                          onClick={() => setPendingRunJob(j)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-40"
                        >
                          <Play className="w-3 h-3" /> 启动
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            if (!(await confirmDialog(`确认删除静态脱敏任务「${j.name}」？删除后不可恢复。`, { danger: true }))) return;
                            await deleteStaticMaskingJob(j.id);
                            await loadAll();
                          }}
                          className="inline-flex items-center p-1.5 rounded-lg bg-slate-100 hover:bg-rose-100 text-slate-600 hover:text-rose-700 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                  {jobs.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-10 text-center text-slate-400">暂无静态脱敏任务，点击右上角「新增脱敏任务」按 5 步向导创建</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-200/80">
                  <tr>
                    <th className="py-2.5 px-4">任务编号 / 名称</th>
                    <th className="py-2.5 px-3">执行序号</th>
                    <th className="py-2.5 px-3">源 → 目标</th>
                    <th className="py-2.5 px-3">耗时 / 行数</th>
                    <th className="py-2.5 px-3">进度与状态</th>
                    <th className="py-2.5 px-4 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {runs.map((r) => (
                    <tr key={r.id} className="hover:bg-slate-50/70">
                      <td className="py-3 px-4">
                        <div className="font-bold text-slate-900">{r.job_name}</div>
                        <div className="font-mono text-[10px] text-slate-400">{r.id}</div>
                      </td>
                      <td className="py-3 px-3 font-mono">第 {r.run_seq} 次 ({r.trigger_type === 'manual' ? '人工' : '定时'})</td>
                      <td className="py-3 px-3">{r.source_product} → {r.target_product}</td>
                      <td className="py-3 px-3 font-mono">{r.duration_ms}ms · {r.rows_masked} 行</td>
                      <td className="py-3 px-3">
                        <div className="flex items-center gap-2">
                          <div className="w-20 h-1.5 rounded-full bg-slate-100 overflow-hidden">
                            <div className="h-full bg-emerald-500 rounded-full" style={{ width: `${r.progress_pct}%` }} />
                          </div>
                          <span className={`font-bold text-[10px] ${r.status === 'aborted' ? 'text-rose-600' : 'text-emerald-700'}`}>
                            {r.status === 'aborted' ? '已终止' : '已完成'} ({r.progress_pct}%)
                          </span>
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                        <a
                          href={`/api/data-security/static-masking-runs/${encodeURIComponent(r.id)}/download`}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-50 hover:bg-emerald-100 text-emerald-700 font-semibold"
                        >
                          <Download className="w-3 h-3" /> 下载脱敏文件
                        </a>
                        {r.status === 'running' && (
                          <button
                            type="button"
                            onClick={async () => {
                              await abortStaticMaskingRunApi(r.id);
                              await loadAll();
                            }}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-rose-50 text-rose-700 font-semibold cursor-pointer"
                          >
                            <StopCircle className="w-3 h-3" /> 终止
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {runs.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-10 text-center text-slate-400">暂无脱敏任务执行实录，请在「任务配置」中点击启动</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* 5-Step Static Masking Task Wizard Modal */}
        {wizardOpen && (
          <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4">
            <div className="w-full max-w-3xl rounded-2xl bg-white border border-slate-200 shadow-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
                <div className="font-bold text-sm text-slate-900">新增静态脱敏任务</div>
                <button type="button" onClick={() => setWizardOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                  <X className="w-4 h-4" />
                </button>
              </div>

              {/* 5-Step Progress Bar */}
              <div className="px-5 py-2.5 bg-slate-50 border-b border-slate-100 flex items-center justify-between gap-2 overflow-x-auto">
                {[
                  [1, '01 基本信息'],
                  [2, '02 脱敏源配置'],
                  [3, '03 算法与模板'],
                  [4, '04 存储目标'],
                  [5, '05 处理逻辑确认'],
                ].map(([s, lbl]) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => setWizardStep(s as any)}
                    className={`px-2.5 py-1 rounded-lg font-semibold whitespace-nowrap cursor-pointer ${
                      wizardStep === s ? 'bg-indigo-600 text-white' : wizardStep > (s as number) ? 'bg-emerald-50 text-emerald-700' : 'text-slate-500'
                    }`}
                  >
                    {lbl}
                  </button>
                ))}
              </div>

              <div className="p-5 space-y-4 max-h-[65vh] overflow-y-auto">
                {wizardStep === 1 && (
                  <div className="space-y-3">
                    <label className="block space-y-1">
                      <span className="font-semibold text-slate-700">任务名称 *</span>
                      <input
                        value={jobForm.name}
                        onChange={(e) => setJobForm((p) => ({ ...p, name: e.target.value }))}
                        placeholder="如：用户表共享研发测试静态脱敏任务"
                        className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                      />
                    </label>
                    <div className="p-3 rounded-lg bg-amber-50/70 border border-amber-200 text-amber-900 text-[11px]">
                      提示：静态脱敏会将敏感字段按规则脱敏后另存至目标表或目标文件，不修改源数据；在生产库执行时建议错峰调度。
                    </div>
                  </div>
                )}

                {wizardStep === 2 && (
                  <div className="space-y-3">
                    <div className="flex gap-2">
                      {(
                        [
                          ['database', '数据库表（RDS / PG / Hive / 自建库）'],
                          ['file', '结构化文件（CSV / TXT / XLSX / 对象存储）'],
                        ] as const
                      ).map(([k, lbl]) => (
                        <button
                          key={k}
                          type="button"
                          onClick={() => setJobForm((p) => ({ ...p, source_storage_type: k }))}
                          className={`flex-1 py-2 px-3 rounded-lg border font-semibold cursor-pointer ${
                            jobForm.source_storage_type === k ? 'border-indigo-500 bg-indigo-50 text-indigo-700' : 'border-slate-200 text-slate-600'
                          }`}
                        >
                          {lbl}
                        </button>
                      ))}
                    </div>

                    {jobForm.source_storage_type === 'database' ? (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <label className="space-y-1">
                          <span className="font-semibold text-slate-700">源产品</span>
                          <select
                            value={jobForm.source_product}
                            onChange={(e) => setJobForm((p) => ({ ...p, source_product: e.target.value }))}
                            className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                          >
                            <option value="PostgreSQL">PostgreSQL / 自建数据库</option>
                            <option value="RDS">RDS MySQL / PolarDB</option>
                            <option value="Hive">Hive / MaxCompute</option>
                            <option value="OceanBase">OceanBase</option>
                          </select>
                        </label>
                        <label className="space-y-1">
                          <span className="font-semibold text-slate-700">源数据库 / 项目名</span>
                          <input value={jobForm.source_db} onChange={(e) => setJobForm((p) => ({ ...p, source_db: e.target.value }))} className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono" />
                        </label>
                        <label className="space-y-1">
                          <span className="font-semibold text-slate-700">源表名</span>
                          <input
                            list="dsc-db-assets-list"
                            value={jobForm.source_asset}
                            onChange={(e) => setJobForm((p) => ({ ...p, source_asset: e.target.value }))}
                            className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                          />
                          <datalist id="dsc-db-assets-list">
                            {dbAssets.map((a) => (
                              <option key={a.id} value={a.name} />
                            ))}
                          </datalist>
                        </label>
                        <label className="space-y-1">
                          <span className="font-semibold text-slate-700">抽样 SQL / 源分区（选填）</span>
                          <input
                            value={jobForm.sample_sql}
                            onChange={(e) => setJobForm((p) => ({ ...p, sample_sql: e.target.value }))}
                            placeholder="如：WHERE created_at >= '2026-12-01' 或 pt=$[yyyymmdd-1]"
                            className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                          />
                        </label>
                      </div>
                    ) : (
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <label className="sm:col-span-2 space-y-1">
                          <span className="font-semibold text-slate-700">源文件名（支持通配如 users_*.csv）</span>
                          <input value={jobForm.source_asset} onChange={(e) => setJobForm((p) => ({ ...p, source_asset: e.target.value }))} placeholder="customer_export_*.csv" className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono" />
                        </label>
                        <label className="space-y-1">
                          <span className="font-semibold text-slate-700">列分隔符</span>
                          <select value={jobForm.file_delimiter} onChange={(e) => setJobForm((p) => ({ ...p, file_delimiter: e.target.value }))} className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white">
                            <option value=",">逗号 ","</option>
                            <option value=";">分号 ";"</option>
                            <option value="|">竖线 "|"</option>
                          </select>
                        </label>
                      </div>
                    )}
                  </div>
                )}

                {wizardStep === 3 && (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg bg-indigo-50/50 border border-indigo-200/70">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-slate-800">快捷套用脱敏模板：</span>
                        <select
                          value={jobForm.template_id}
                          onChange={(e) => applyTemplateToWizard(e.target.value)}
                          className="px-2.5 py-1 border border-slate-200 rounded-lg bg-white"
                        >
                          <option value="">自定义字段算法</option>
                          {templates.map((t) => (
                            <option key={t.id} value={t.id}>{t.name}</option>
                          ))}
                        </select>
                      </div>
                      <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer">
                        <input type="checkbox" checked={jobForm.force_template} onChange={(e) => setJobForm((p) => ({ ...p, force_template: e.target.checked }))} className="accent-indigo-600" />
                        强制启用模板（锁定算法参数）
                      </label>
                    </div>

                    <div className="border border-slate-200 rounded-lg overflow-hidden">
                      <table className="w-full text-left border-collapse">
                        <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                          <tr>
                            <th className="py-2 px-3">脱敏开关</th>
                            <th className="py-2 px-3">源字段名</th>
                            <th className="py-2 px-3">脱敏算法（6大类）</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {jobForm.columns.map((c, idx) => (
                            <tr key={c.field_name}>
                              <td className="py-2 px-3">
                                <input
                                  type="checkbox"
                                  checked={c.enabled}
                                  disabled={jobForm.force_template}
                                  onChange={() =>
                                    setJobForm((p) => ({
                                      ...p,
                                      columns: p.columns.map((x, i) => (i === idx ? { ...x, enabled: !x.enabled } : x)),
                                    }))
                                  }
                                  className="accent-indigo-600"
                                />
                              </td>
                              <td className="py-2 px-3 font-mono font-bold text-slate-900">{c.field_name}</td>
                              <td className="py-2 px-3">
                                <select
                                  disabled={jobForm.force_template || !c.enabled}
                                  value={c.algo_id}
                                  onChange={(e) =>
                                    setJobForm((p) => ({
                                      ...p,
                                      columns: p.columns.map((x, i) => (i === idx ? { ...x, algo_id: e.target.value } : x)),
                                    }))
                                  }
                                  className="w-full px-2.5 py-1 border border-slate-200 rounded-lg bg-white disabled:opacity-50"
                                >
                                  {algos.map((a) => (
                                    <option key={a.id} value={a.id}>{a.label}</option>
                                  ))}
                                </select>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {wizardStep === 4 && (
                  <div className="space-y-3">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <label className="space-y-1">
                        <span className="font-semibold text-slate-700">目标存储类型</span>
                        <select
                          value={jobForm.target_storage_type}
                          onChange={(e) => setJobForm((p) => ({ ...p, target_storage_type: e.target.value as any }))}
                          className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                        >
                          <option value="database">数据库表（共享测试/分析库）</option>
                          <option value="file">结构化文件（CSV / 对象存储）</option>
                        </select>
                      </label>
                      <label className="space-y-1">
                        <span className="font-semibold text-slate-700">目标库 / 存储桶</span>
                        <input value={jobForm.target_db} onChange={(e) => setJobForm((p) => ({ ...p, target_db: e.target.value }))} className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono" />
                      </label>
                      <label className="sm:col-span-2 space-y-1">
                        <span className="font-semibold text-slate-700">目标表名 / 输出文件名 *</span>
                        <div className="flex gap-2">
                          <input value={jobForm.target_destination} onChange={(e) => setJobForm((p) => ({ ...p, target_destination: e.target.value }))} className="flex-1 px-3 py-2 border border-slate-200 rounded-lg font-mono" />
                          <button type="button" disabled={busy} onClick={handleTestTarget} className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer">
                            测试写入权限
                          </button>
                        </div>
                      </label>
                    </div>
                    {targetTested && (
                      <div className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800 flex items-center gap-1.5">
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                        <span>{targetTested}</span>
                      </div>
                    )}
                  </div>
                )}

                {wizardStep === 5 && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">触发方式</span>
                      <select value={jobForm.trigger_mode} onChange={(e) => setJobForm((p) => ({ ...p, trigger_mode: e.target.value as any }))} className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white">
                        <option value="manual_only">仅人工触发</option>
                        <option value="schedule_only">仅定时触发</option>
                        <option value="manual_and_schedule">人工 + 定时触发</option>
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">定时窗口时间</span>
                      <input type="time" value={jobForm.schedule_time} onChange={(e) => setJobForm((p) => ({ ...p, schedule_time: e.target.value }))} className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono" />
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">增量脱敏</span>
                      <div className="flex items-center gap-2 pt-1.5">
                        <input type="checkbox" checked={jobForm.incremental_enabled} onChange={(e) => setJobForm((p) => ({ ...p, incremental_enabled: e.target.checked }))} className="accent-indigo-600" />
                        <input
                          disabled={!jobForm.incremental_enabled}
                          value={jobForm.incremental_column}
                          onChange={(e) => setJobForm((p) => ({ ...p, incremental_column: e.target.value }))}
                          placeholder="增量递增列如 created_at / id"
                          className="flex-1 px-2.5 py-1 border border-slate-200 rounded-lg font-mono disabled:opacity-50"
                        />
                      </div>
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">并发分片字段（默认主键）</span>
                      <input value={jobForm.shard_columns} onChange={(e) => setJobForm((p) => ({ ...p, shard_columns: e.target.value }))} className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono" />
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">表名冲突解决方式</span>
                      <select value={jobForm.table_conflict_policy} onChange={(e) => setJobForm((p) => ({ ...p, table_conflict_policy: e.target.value as any }))} className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white">
                        <option value="append">在目标表中增加新数据（推荐）</option>
                        <option value="drop_recreate">删除目标表建立新同名表</option>
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">行冲突解决方式</span>
                      <select value={jobForm.row_conflict_policy} onChange={(e) => setJobForm((p) => ({ ...p, row_conflict_policy: e.target.value as any }))} className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white">
                        <option value="keep_target">保留目标表冲突行，丢弃新插入数据（推荐）</option>
                        <option value="replace_target">删除目标表冲突行，新增插入数据</option>
                      </select>
                    </label>
                  </div>
                )}
              </div>

              <div className="px-5 py-3 border-t border-slate-100 bg-slate-50 flex items-center justify-between">
                <button
                  type="button"
                  disabled={wizardStep === 1}
                  onClick={() => setWizardStep((s) => Math.max(1, s - 1) as any)}
                  className="px-3.5 py-1.5 rounded-lg bg-white border border-slate-200 font-semibold cursor-pointer disabled:opacity-40"
                >
                  上一步
                </button>
                <div className="flex items-center gap-2">
                  {wizardStep < 5 ? (
                    <button
                      type="button"
                      onClick={() => setWizardStep((s) => Math.min(5, s + 1) as any)}
                      className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
                    >
                      下一步
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={handleSubmitWizard}
                      className="px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer disabled:opacity-50"
                    >
                      提交任务
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  // =========================================================================
  // VIEW 2: DYNAMIC MASKING (ExecDatamask 接口调试 + 2MB限制 + 账号/IP聚合日志)
  // =========================================================================
  if (mode === 'dynamic') {
    const endpoint = `${typeof window !== 'undefined' ? window.location.origin : ''}/api/data-security/exec-datamask`;
    return (
      <div className="space-y-4 text-xs">
        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-bold text-sm text-slate-900 flex items-center gap-1.5">
                <Webhook className="w-4 h-4 text-indigo-600" />
                动态脱敏接口（ExecDatamask 在线调试）
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                支持传入 JSON（dataHeaderList / dataList / ruleList）与脱敏模板 ID，自动按「字段名称」或「敏感类型规则 ID」实时脱敏；单次数据须小于 2 MB。
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard?.writeText(endpoint);
                onNotice('已复制 ExecDatamask 接口地址');
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-mono text-[11px] cursor-pointer"
            >
              <Copy className="w-3 h-3" /> POST /api/data-security/exec-datamask
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <label className="flex items-center gap-2">
              <span className="font-semibold text-slate-700">选择脱敏模板 (TemplateId)：</span>
              <select
                value={dynTemplateId}
                onChange={(e) => setDynTemplateId(e.target.value)}
                className="px-3 py-1.5 border border-slate-200 rounded-lg bg-white"
              >
                {templates.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.id} · {t.match_mode === 'sensitive_type' ? '敏感类型匹配' : '字段名匹配'})
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              disabled={busy}
              onClick={handleExecDatamask}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" /> 调用 ExecDatamask
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            <div className="space-y-1">
              <div className="font-semibold text-slate-700">请求报文 Data (JSON)</div>
              <textarea
                rows={10}
                value={dynPayloadText}
                onChange={(e) => setDynPayloadText(e.target.value)}
                className="w-full p-3 border border-slate-200 rounded-xl font-mono text-[11px] bg-slate-50/50 focus:bg-white focus:outline-none focus:border-indigo-500"
              />
            </div>
            <div className="space-y-1">
              <div className="font-semibold text-slate-700">脱敏响应结果</div>
              <pre className="w-full h-[218px] p-3 rounded-xl bg-slate-900 text-emerald-300 font-mono text-[11px] overflow-auto">
                {dynResult ? JSON.stringify(dynResult, null, 2) : '// 点击「调用 ExecDatamask」查看实时脱敏结果'}
              </pre>
            </div>
          </div>
        </div>

        {/* Aggregated ExecDatamask Call Logs (same account + IP merges & increments call_count) */}
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
            <div>
              <div className="font-bold text-sm text-slate-900">ExecDatamask 接口调用记录 ({dynLogs.length})</div>
              <div className="text-[11px] text-slate-400">相同账号与 IP 地址的多次调用自动聚合为一条记录并统计累计调用次数</div>
            </div>
            <button type="button" onClick={loadAll} className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer">
              <RefreshCw className="w-3.5 h-3.5" /> 刷新
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-200/80">
                <tr>
                  <th className="py-2.5 px-4">调用账号</th>
                  <th className="py-2.5 px-3">来源 IP</th>
                  <th className="py-2.5 px-3">脱敏模板 ID</th>
                  <th className="py-2.5 px-3">匹配方式</th>
                  <th className="py-2.5 px-3">累计调用次数</th>
                  <th className="py-2.5 px-3">最近脱敏行数</th>
                  <th className="py-2.5 px-4">最近调用时间</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {dynLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 font-bold text-slate-900">{log.account_name}</td>
                    <td className="py-2.5 px-3 font-mono text-slate-700">{log.client_ip}</td>
                    <td className="py-2.5 px-3 font-mono text-indigo-700">{log.template_id}</td>
                    <td className="py-2.5 px-3">{log.match_mode === 'sensitive_type' ? '敏感类型' : '字段名称'}</td>
                    <td className="py-2.5 px-3 font-mono font-extrabold text-indigo-700">{log.call_count}</td>
                    <td className="py-2.5 px-3 font-mono">{log.last_rows_masked} 行</td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-500">{new Date(log.last_called_at).toLocaleString()}</td>
                  </tr>
                ))}
                {dynLogs.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-slate-400">暂无 ExecDatamask 调用记录，可在上方点击一次在线调试生成记录</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    );
  }

  // =========================================================================
  // VIEW 3: MASKING TEMPLATES & 6-FAMILY ALGORITHM CATALOG
  // =========================================================================
  return (
    <div className="space-y-4 text-xs">
      {/* 6-Family Algorithm Overview */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
        {Object.entries(FAMILY_LABELS).map(([fam, meta]) => {
          const count = algos.filter((a) => a.family === fam).length;
          return (
            <div key={fam} className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-1.5">
              <div className="flex items-center justify-between">
                <span className={`px-2 py-0.5 rounded font-bold text-[11px] ${meta.badge}`}>{meta.label}</span>
                <span className="font-mono text-[11px] text-slate-400">{count} 种算法</span>
              </div>
              <div className="text-[11px] text-slate-600 leading-relaxed">{meta.desc}</div>
            </div>
          );
        })}
      </div>

      {/* Masking Templates List */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
          <div>
            <div className="font-bold text-sm text-slate-900 flex items-center gap-1.5">
              <Layers className="w-4 h-4 text-indigo-600" /> 脱敏模板管理（供静态脱敏与 ExecDatamask 共享）
            </div>
            <div className="text-[11px] text-slate-400">支持「按字段名称」与「按敏感类型规则 ID」两种匹配方式</div>
          </div>
          <button
            type="button"
            onClick={() => setTplModalOpen(true)}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> 新建脱敏模板
          </button>
        </div>

        <div className="divide-y divide-slate-100">
          {templates.map((tpl) => (
            <div key={tpl.id} className="p-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-bold text-slate-900 text-sm">{tpl.name}</span>
                  <span className="px-2 py-0.5 rounded bg-slate-100 font-mono text-[10px] text-slate-700">TemplateId: {tpl.id}</span>
                  <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-semibold text-[10px]">
                    {tpl.match_mode === 'sensitive_type' ? '按敏感类型规则ID匹配' : '按字段名称匹配'}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    if (!(await confirmDialog(`确认删除模板「${tpl.name}」？`, { danger: true }))) return;
                    await deleteMaskingTemplateApi(tpl.id);
                    await loadAll();
                  }}
                  className="p-1.5 rounded-lg bg-slate-100 hover:bg-rose-50 text-slate-500 hover:text-rose-700 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
              {tpl.description && <div className="text-[11px] text-slate-500">{tpl.description}</div>}
              <div className="flex flex-wrap gap-1.5">
                {(tpl.rules_json || []).map((r, i) => (
                  <span key={i} className="px-2 py-1 rounded-lg bg-slate-50 border border-slate-200/80 text-[11px]">
                    <b className="font-mono text-indigo-700">#{r.rule_id}</b> {r.field_name} ({r.sensitive_type}) → <span className="text-slate-700 font-semibold">{algoLabelMap[r.algo_id] || r.algo_id}</span>
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Create Template Modal */}
      {tplModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4">
          <form onSubmit={handleCreateTemplate} className="w-full max-w-xl rounded-2xl bg-white border border-slate-200 shadow-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <div className="font-bold text-sm text-slate-900 flex items-center gap-1.5">
                <FileSpreadsheet className="w-4 h-4 text-indigo-600" /> 新建脱敏模板
              </div>
              <button type="button" onClick={() => setTplModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">模板名称 *</span>
                  <input required value={tplName} onChange={(e) => setTplName(e.target.value)} placeholder="如：财务共享脱敏模板" className="w-full px-3 py-2 border border-slate-200 rounded-lg" />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">匹配方式</span>
                  <select value={tplMatchMode} onChange={(e) => setTplMatchMode(e.target.value as any)} className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white">
                    <option value="field_name">字段名称 (dataHeaderList)</option>
                    <option value="sensitive_type">敏感类型规则 ID (ruleList)</option>
                  </select>
                </label>
              </div>
              <label className="block space-y-1">
                <span className="font-semibold text-slate-700">模板说明</span>
                <input value={tplDesc} onChange={(e) => setTplDesc(e.target.value)} placeholder="适用业务场景说明" className="w-full px-3 py-2 border border-slate-200 rounded-lg" />
              </label>
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-700">模板规则列表</span>
                  <button
                    type="button"
                    onClick={() =>
                      setTplRules((prev) => [
                        ...prev,
                        { rule_id: 1001 + prev.length, field_name: 'email', sensitive_type: '电子邮箱', algo_id: 'mask_before_char', params: { char: '*', special: '@' } },
                      ])
                    }
                    className="text-indigo-600 hover:underline font-semibold cursor-pointer"
                  >
                    + 添加规则
                  </button>
                </div>
                {tplRules.map((r, idx) => (
                  <div key={idx} className="grid grid-cols-12 gap-2 items-center">
                    <input
                      value={r.field_name}
                      onChange={(e) => setTplRules((p) => p.map((x, i) => (i === idx ? { ...x, field_name: e.target.value } : x)))}
                      placeholder="字段名"
                      className="col-span-3 px-2 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                    <input
                      value={r.sensitive_type}
                      onChange={(e) => setTplRules((p) => p.map((x, i) => (i === idx ? { ...x, sensitive_type: e.target.value } : x)))}
                      placeholder="敏感类型"
                      className="col-span-3 px-2 py-1.5 border border-slate-200 rounded-lg"
                    />
                    <select
                      value={r.algo_id}
                      onChange={(e) => setTplRules((p) => p.map((x, i) => (i === idx ? { ...x, algo_id: e.target.value } : x)))}
                      className="col-span-5 px-2 py-1.5 border border-slate-200 rounded-lg bg-white"
                    >
                      {algos.map((a) => (
                        <option key={a.id} value={a.id}>{a.label}</option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => setTplRules((p) => p.filter((_, i) => i !== idx))}
                      className="col-span-1 text-slate-400 hover:text-rose-600 cursor-pointer"
                    >
                      ✕
                    </button>
                  </div>
                ))}
              </div>
            </div>
            <div className="px-5 py-3 border-t border-slate-100 bg-slate-50 flex justify-end gap-2">
              <button type="button" onClick={() => setTplModalOpen(false)} className="px-3.5 py-1.5 rounded-lg bg-white border border-slate-200 cursor-pointer">取消</button>
              <button disabled={busy} type="submit" className="px-4 py-1.5 rounded-lg bg-indigo-600 text-white font-bold cursor-pointer">保存模板</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
