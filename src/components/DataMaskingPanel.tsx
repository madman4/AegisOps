import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Copy,
  Edit3,
  EyeOff,
  KeyRound,
  Lock,
  Play,
  Plus,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import {
  createMaskingPolicy,
  createStaticMaskingJob,
  deleteMaskingPolicy,
  deleteStaticMaskingJob,
  executeKmsColumnCryptoApi,
  fetchKmsKeys,
  fetchKmsProviders,
  fetchStaticMaskingJobs,
  runStaticMaskingJob,
  toggleMaskingPolicy,
  transformApiMasking,
  updateMaskingPolicy,
  type ApiMaskTransformResult,
  type DataMaskingPolicy,
  type DataSecurityAsset,
  type KmsKeyItem,
  type KmsProviderItem,
  type StaticMaskingJob,
  type StaticMaskingJobRule,
} from '../api';
import { RiskConfirmModal } from './RiskConfirmModal';
import { DscDataMaskingWorkbench } from './DscDataMaskingWorkbench';
import { KmsConfigPanel } from './KmsConfigPanel';

interface DataMaskingPanelProps {
  masking: DataMaskingPolicy[];
  assets: DataSecurityAsset[];
  onRefresh: () => Promise<void> | void;
  onNotice: (msg: string) => void;
}

type MaskPanelTab = 'column_encryption' | 'data_encryption' | 'static_jobs' | 'api_dynamic' | 'masking_templates' | 'kms_config';

const SCENE_LABEL: Record<string, string> = {
  db_column: '数据库列级加密',
  storage_tde: '表空间 / 卷级加密 (TDE)',
  backup_archive: '备份与归档加密',
  tls_transit: '传输链路加密',
  api_gateway: 'API 网关动态脱敏',
};

const ALGO_OPTIONS: Array<{
  mode: 'auto_mask' | 'field_encrypt' | 'field_decrypt' | 'field_hash' | 'replace' | 'truncate' | 'shuffle';
  label: string;
  desc: string;
}> = [
  { mode: 'auto_mask', label: '掩码遮蔽', desc: 'Mask（首尾保留，中间星号遮蔽）' },
  { mode: 'field_encrypt', label: '字段加密', desc: 'AES-256-GCM 认证加密' },
  { mode: 'field_decrypt', label: '字段解密', desc: 'AES-256-GCM 密文还原' },
  { mode: 'field_hash', label: '哈希假名化', desc: 'SHA-256 不可逆摘要' },
  { mode: 'replace', label: '固定替换', desc: 'Replace（替换为统一脱敏占位符）' },
  { mode: 'truncate', label: '截断泛化', desc: 'Truncate（数值/字符区间泛化）' },
  { mode: 'shuffle', label: '格式保留扰动', desc: 'Shuffle（保留长度与字符类型）' },
];

const JOB_ALGO_LABEL: Record<StaticMaskingJobRule['algo'], string> = {
  mask: '掩码遮蔽 (Mask)',
  encrypt: '字段加密 (AES-GCM)',
  hash: '哈希假名化 (SHA-256)',
  replace: '固定替换 (Replace)',
  truncate: '截断泛化 (Truncate)',
  shuffle: '格式保留扰动 (Shuffle)',
};

const STORAGE_TARGET_TYPES = [
  { id: 'rdb', label: '关系型数据库表 (PG / MySQL)', prefix: 'sandbox_pg.', suffix: '_masked' },
  { id: 'hive', label: '大数据数仓表 (Hive / MaxCompute)', prefix: 'dw_sandbox.', suffix: '_deid' },
  { id: 'oss', label: '对象存储文件 (OSS / Parquet)', prefix: 'oss://aegisops-deid/', suffix: '.parquet' },
  { id: 'sandbox', label: '研发测试沙箱库', prefix: 'dev_test.', suffix: '_masked' },
] as const;

function suggestAlgoForColumn(colName: string): { algo: StaticMaskingJobRule['algo']; params: Record<string, any> } {
  const low = colName.toLowerCase();
  if (/(pass|pwd|secret|token|key)/i.test(low)) return { algo: 'replace', params: { replaceText: '[REDACTED]' } };
  if (/(id_card|id_no|identity|id_hash)/i.test(low)) return { algo: 'hash', params: {} };
  if (/(amount|balance|gmv|salary|price)/i.test(low)) return { algo: 'truncate', params: { keepChars: 2 } };
  if (/(username|user_name|name|actor)/i.test(low)) return { algo: 'shuffle', params: {} };
  if (/(user_id|account_id)/i.test(low)) return { algo: 'encrypt', params: {} };
  return { algo: 'mask', params: { keepPrefix: 3, keepSuffix: 4 } };
}

function previewMaskSample(col: string, algo: StaticMaskingJobRule['algo'], params: Record<string, any> = {}): { before: string; after: string } {
  const low = col.toLowerCase();
  const before = /phone|mobile/.test(low)
    ? '13800001001'
    : /email/.test(low)
    ? 'zhangwei@corp.local'
    : /pass|pwd|secret|key/.test(low)
    ? 'sk-live-91f8c2a4d09b'
    : /id_card|id_hash|identity/.test(low)
    ? '110101199001011234'
    : /amount|balance|gmv/.test(low)
    ? '12850.00'
    : `sample_${col || 'val'}_01`;

  if (algo === 'replace') return { before, after: String(params.replaceText || '[REDACTED]') };
  if (algo === 'hash') return { before, after: 'hash:sha256:8f4e2a91c0b3...' };
  if (algo === 'encrypt') return { before, after: 'enc:v1:a91c4e:7b2f...<tag>' };
  if (algo === 'truncate') {
    const keep = Math.max(1, Number(params.keepChars ?? 2) || 2);
    if (/^\d+(\.\d+)?$/.test(before)) return { before, after: `${before.slice(0, keep)}000+` };
    return { before, after: `${before.slice(0, keep)}...` };
  }
  if (algo === 'shuffle') {
    return {
      before,
      after: before.replace(/\d/g, (d) => String((Number(d) + 3) % 10)).replace(/[a-z]/g, (c) => String.fromCharCode(97 + ((c.charCodeAt(0) - 94) % 26))),
    };
  }
  const kp = Math.max(0, Number(params.keepPrefix ?? 3));
  const ks = Math.max(0, Number(params.keepSuffix ?? 4));
  if (before.length > kp + ks) {
    return { before, after: `${before.slice(0, kp)}****${ks > 0 ? before.slice(-ks) : ''}` };
  }
  return { before, after: `${before[0] || '*'}***` };
}

const EMPTY_POLICY_FORM = {
  name: '',
  algorithm: 'AES-256-GCM',
  algo_type: 'encrypt',
  target_table: '',
  target_column: '',
  kms_key_alias: 'alias/aegisops-pii-cmk',
  kms_provider_id: 'kms_local_builtin',
  kms_key_id: 'cmk_aegis_pii_01',
  api_endpoint: '',
  whitelist_roles: 'super_admin',
  apply_scene: 'db_column',
  key_rotation_days: 90,
};

export const DataMaskingPanel: React.FC<DataMaskingPanelProps> = ({
  masking,
  assets,
  onRefresh,
  onNotice,
}) => {
  const [tab, setTab] = useState<MaskPanelTab>('static_jobs');
  const [busy, setBusy] = useState(false);

  // Static Masking Jobs state (3-Step Wizard: 目标选择 -> 算法选择 -> 脱敏存储目标)
  const [jobs, setJobs] = useState<StaticMaskingJob[]>([]);
  const [expandedJobId, setExpandedJobId] = useState<string | null>(null);
  const [pendingRunJob, setPendingRunJob] = useState<StaticMaskingJob | null>(null);
  const [jobModalOpen, setJobModalOpen] = useState(false);
  const [wizardStep, setWizardStep] = useState<1 | 2 | 3>(1);
  const [assetSearch, setAssetSearch] = useState('');
  const [customColInput, setCustomColInput] = useState('');
  const [storageType, setStorageType] = useState<'rdb' | 'hive' | 'oss' | 'sandbox'>('rdb');
  const [runImmediately, setRunImmediately] = useState(true);
  const [jobForm, setJobForm] = useState({
    name: '',
    source_asset: '',
    target_destination: '',
    rules: [] as StaticMaskingJobRule[],
  });

  const selectedSourceAsset = useMemo(
    () => assets.find((a) => a.name === jobForm.source_asset) || null,
    [assets, jobForm.source_asset]
  );

  const openJobWizard = () => {
    const defaultAsset = assets.find((a) => a.asset_type === 'db_table') || assets[0] || null;
    const defaultCols = (defaultAsset?.columns_json || [])
      .filter((c) => /(phone|mobile|email|pass|secret|key|id_|user|name|amount|ip)/i.test(c.name))
      .slice(0, 4);
    const pickedCols = defaultCols.length > 0 ? defaultCols : (defaultAsset?.columns_json || []).slice(0, 3);
    const shortName = (defaultAsset?.name || 'users').split('.').pop() || 'dataset';
    setWizardStep(1);
    setAssetSearch('');
    setCustomColInput('');
    setStorageType('rdb');
    setRunImmediately(true);
    setJobForm({
      name: defaultAsset ? `${shortName} 静态脱敏任务` : '',
      source_asset: defaultAsset?.name || 'public.users',
      target_destination: `sandbox_pg.${shortName}_masked`,
      rules: pickedCols.map((c) => ({ column: c.name, ...suggestAlgoForColumn(c.name) })),
    });
    setJobModalOpen(true);
  };

  const handleSelectWizardAsset = (asset: DataSecurityAsset) => {
    const cols = asset.columns_json || [];
    const sensCols = cols.filter((c) => /(phone|mobile|email|pass|secret|key|id_|user|name|amount|ip)/i.test(c.name)).slice(0, 5);
    const initialCols = sensCols.length > 0 ? sensCols : cols.slice(0, 3);
    const shortName = asset.name.split('.').pop() || 'dataset';
    const st = STORAGE_TARGET_TYPES.find((s) => s.id === storageType) || STORAGE_TARGET_TYPES[0];
    setJobForm({
      name: `${shortName} 静态脱敏任务`,
      source_asset: asset.name,
      target_destination: `${st.prefix}${shortName}${st.suffix}`,
      rules: initialCols.map((c) => ({ column: c.name, ...suggestAlgoForColumn(c.name) })),
    });
  };

  const toggleWizardColumn = (colName: string) => {
    setJobForm((prev) => {
      const exists = prev.rules.some((r) => r.column === colName);
      if (exists) {
        return { ...prev, rules: prev.rules.filter((r) => r.column !== colName) };
      }
      return { ...prev, rules: [...prev.rules, { column: colName, ...suggestAlgoForColumn(colName) }] };
    });
  };

  // Policy Edit / Create modal state
  const [policyModalOpen, setPolicyModalOpen] = useState(false);
  const [editingPolicyId, setEditingPolicyId] = useState<string | null>(null);
  const [policyForm, setPolicyForm] = useState(EMPTY_POLICY_FORM);

  // Live API Dynamic Masking Testbench
  const [apiMode, setApiMode] = useState<'auto_mask' | 'field_encrypt' | 'field_decrypt' | 'field_hash' | 'replace' | 'truncate' | 'shuffle'>('auto_mask');
  const [apiFields, setApiFields] = useState('phone,email,api_key');
  const [apiRole, setApiRole] = useState('');
  const [apiWhitelistRoles, setApiWhitelistRoles] = useState('super_admin,dpo_auditor');
  const [replaceText, setReplaceText] = useState('[REDACTED]');
  const [keepChars, setKeepChars] = useState(2);
  const [keepPrefix, setKeepPrefix] = useState(3);
  const [keepSuffix, setKeepSuffix] = useState(4);
  const [apiPayload, setApiPayload] = useState(
    JSON.stringify(
      {
        user: 'zhangwei',
        phone: '13800001001',
        email: 'zhangwei@corp.local',
        api_key: 'sk-live-91f8c2a4d09b3e7712aa88ff',
        order_amount: '12850.00',
      },
      null,
      2
    )
  );
  const [apiResult, setApiResult] = useState<ApiMaskTransformResult | null>(null);

  const [kmsProviders, setKmsProviders] = useState<KmsProviderItem[]>([]);
  const [kmsKeys, setKmsKeys] = useState<KmsKeyItem[]>([]);
  const [liveKmsVerify, setLiveKmsVerify] = useState<Record<string, { ciphertext: string; decrypted: string; elapsedMs: number; providerName: string }>>({});

  const loadKms = useCallback(async () => {
    try {
      const [pRes, kRes] = await Promise.all([fetchKmsProviders(), fetchKmsKeys()]);
      setKmsProviders(pRes.items || []);
      setKmsKeys(kRes.items || []);
    } catch {
      setKmsProviders([]);
      setKmsKeys([]);
    }
  }, []);

  const loadJobs = useCallback(async () => {
    try {
      const res = await fetchStaticMaskingJobs();
      setJobs(res.items || []);
    } catch {
      setJobs([]);
    }
  }, []);

  useEffect(() => {
    loadJobs();
    loadKms();
  }, [loadJobs, loadKms]);

  const handleVerifyPolicyKms = async (m: DataMaskingPolicy) => {
    setBusy(true);
    try {
      const sample = m.sample_before || '13800138001';
      const enc = await executeKmsColumnCryptoApi({
        action: 'encrypt',
        providerId: m.kms_provider_id || 'kms_local_builtin',
        keyId: m.kms_key_id || undefined,
        keyAlias: m.kms_key_alias || 'alias/aegisops-pii-cmk',
        value: sample,
      });
      const dec = await executeKmsColumnCryptoApi({
        action: 'decrypt',
        providerId: enc.providerId,
        keyId: m.kms_key_id || undefined,
        keyAlias: enc.keyAlias,
        value: enc.result,
      });
      setLiveKmsVerify((prev) => ({
        ...prev,
        [m.id]: {
          ciphertext: enc.result,
          decrypted: dec.result,
          elapsedMs: enc.elapsedMs + dec.elapsedMs,
          providerName: enc.providerName,
        },
      }));
      onNotice(`KMS 列加密往返校验通过（${enc.providerName} · ${enc.keyAlias} v${enc.keyVersion}）`);
    } catch (err: any) {
      onNotice(`KMS 校验失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const colPolicies = useMemo(() => masking.filter((m) => m.policy_mode === 'column_encryption'), [masking]);
  const dataPolicies = useMemo(() => masking.filter((m) => m.policy_mode === 'data_encryption'), [masking]);
  const apiPolicies = useMemo(() => masking.filter((m) => (m.policy_mode || 'api_dynamic') === 'api_dynamic'), [masking]);

  const activePolicies =
    tab === 'column_encryption' ? colPolicies : tab === 'data_encryption' ? dataPolicies : apiPolicies;

  const openCreatePolicy = (mode: 'column_encryption' | 'data_encryption' | 'api_dynamic') => {
    setEditingPolicyId(null);
    setPolicyForm({
      ...EMPTY_POLICY_FORM,
      algo_type: mode === 'api_dynamic' ? 'mask' : 'encrypt',
      apply_scene: mode === 'column_encryption' ? 'db_column' : mode === 'data_encryption' ? 'storage_tde' : 'api_gateway',
    });
    setPolicyModalOpen(true);
  };

  const openEditPolicy = (m: DataMaskingPolicy) => {
    setEditingPolicyId(m.id);
    setPolicyForm({
      name: m.name,
      algorithm: m.algorithm,
      algo_type: m.algo_type || (m.policy_mode === 'api_dynamic' ? 'mask' : 'encrypt'),
      target_table: m.target_table || '',
      target_column: m.target_column || '',
      kms_key_alias: m.kms_key_alias || 'alias/aegisops-pii-cmk',
      kms_provider_id: m.kms_provider_id || 'kms_local_builtin',
      kms_key_id: m.kms_key_id || 'cmk_aegis_pii_01',
      api_endpoint: m.api_endpoint || '',
      whitelist_roles: m.whitelist_roles || 'super_admin',
      apply_scene: m.apply_scene || 'db_column',
      key_rotation_days: Number(m.key_rotation_days ?? 90),
    });
    setPolicyModalOpen(true);
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policyForm.name.trim() || tab === 'masking_templates' || tab === 'kms_config') return;
    setBusy(true);
    const targetMode = tab === 'static_jobs' ? 'column_encryption' : tab;
    try {
      if (editingPolicyId) {
        await updateMaskingPolicy(editingPolicyId, policyForm);
        onNotice(`已更新防护策略「${policyForm.name}」`);
      } else {
        await createMaskingPolicy({ policy_mode: targetMode, ...policyForm });
        onNotice(`已新增防护策略「${policyForm.name}」`);
      }
      setPolicyModalOpen(false);
      await onRefresh();
    } catch (err: any) {
      onNotice(`保存策略失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDeletePolicy = async (m: DataMaskingPolicy) => {
    setBusy(true);
    try {
      await deleteMaskingPolicy(m.id);
      onNotice(`已删除策略「${m.name}」`);
      await onRefresh();
    } catch (err: any) {
      onNotice(`删除策略失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRunJob = (job: StaticMaskingJob) => {
    setPendingRunJob(job);
  };

  const executeRunJobConfirmed = async () => {
    if (!pendingRunJob) return;
    const job = pendingRunJob;
    setBusy(true);
    try {
      const res = await runStaticMaskingJob(job.id);
      setJobs((prev) => prev.map((item) => (item.id === res.job.id ? res.job : item)));
      setExpandedJobId(res.job.id);
      setPendingRunJob(null);
      onNotice(`静态脱敏任务「${job.name}」执行完成，处理 ${res.job.masked_rows} 行并生成预览对比`);
    } catch (err: any) {
      onNotice(`执行脱敏任务失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateJob = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!jobForm.name.trim() || !jobForm.source_asset.trim() || !jobForm.target_destination.trim()) return;
    const validRules = jobForm.rules.filter((r) => r.column.trim());
    if (!validRules.length) {
      onNotice('请至少选择一个脱敏字段');
      return;
    }
    setBusy(true);
    try {
      const res = await createStaticMaskingJob({ ...jobForm, rules: validRules });
      let finalJob = res.job;
      if (runImmediately) {
        const runRes = await runStaticMaskingJob(res.job.id);
        finalJob = runRes.job;
        setExpandedJobId(finalJob.id);
      }
      setJobs((prev) => [finalJob, ...prev]);
      setJobModalOpen(false);
      onNotice(
        runImmediately
          ? `已创建并执行静态脱敏任务「${finalJob.name}」，处理 ${finalJob.masked_rows} 行并生成脱敏预览`
          : `已创建静态脱敏任务「${finalJob.name}」`
      );
    } catch (err: any) {
      onNotice(`创建任务失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteJob = async (job: StaticMaskingJob) => {
    setBusy(true);
    try {
      await deleteStaticMaskingJob(job.id);
      setJobs((prev) => prev.filter((item) => item.id !== job.id));
      onNotice(`已删除静态脱敏任务「${job.name}」`);
    } catch (err: any) {
      onNotice(`删除任务失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRunApiTransform = async () => {
    setBusy(true);
    try {
      let parsed: any = apiPayload;
      try {
        parsed = JSON.parse(apiPayload);
      } catch {
        // treat as raw string
      }
      const algo_params: Record<string, any> =
        apiMode === 'replace'
          ? { replaceText }
          : apiMode === 'truncate'
          ? { keepChars }
          : { keepPrefix, keepSuffix };
      const res = await transformApiMasking({
        mode: apiMode,
        fields: apiFields
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        payload: parsed,
        algo_params,
        role: apiRole.trim(),
        whitelist_roles: apiWhitelistRoles.trim(),
      });
      setApiResult(res);
      if (apiMode === 'field_encrypt' && !res.bypassedByWhitelist) {
        setApiPayload(JSON.stringify(res.transformed, null, 2));
      }
    } catch (err: any) {
      onNotice(`API 动态脱敏/加密调用失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const curlSnippet = useMemo(() => {
    let payloadCompact = apiPayload;
    try {
      payloadCompact = JSON.stringify(JSON.parse(apiPayload));
    } catch {
      payloadCompact = JSON.stringify(apiPayload);
    }
    const bodyObj = {
      mode: apiMode,
      fields: apiFields.split(',').map((s) => s.trim()).filter(Boolean),
      role: apiRole.trim() || undefined,
      whitelist_roles: apiWhitelistRoles.trim(),
      payload: (() => {
        try {
          return JSON.parse(payloadCompact);
        } catch {
          return payloadCompact;
        }
      })(),
    };
    return `curl -sS -X POST http://localhost/api/data-security/api-masking/transform -H 'Content-Type: application/json' -d '${JSON.stringify(bodyObj)}'`;
  }, [apiFields, apiMode, apiPayload, apiRole, apiWhitelistRoles]);

  return (
    <div className="space-y-4 text-xs">
      <RiskConfirmModal
        open={Boolean(pendingRunJob)}
        title="静态脱敏任务启动风险确认"
        description={`即将启动静态脱敏任务「${pendingRunJob?.name || ''}」（源资产：${pendingRunJob?.source_asset || ''} → 目标：${pendingRunJob?.target_destination || ''}）。`}
        impactItems={[
          '请确认目标存储路径为非生产库或独立脱敏表，避免误覆盖生产业务数据',
          '大表全量脱敏可能带来数据库 I/O 负载波动，建议在低峰窗口执行',
        ]}
        confirmLabel="确认风险并启动脱敏任务"
        busy={busy}
        onCancel={() => setPendingRunJob(null)}
        onConfirm={executeRunJobConfirmed}
      />
      {/* 5 Inner Tabs */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-3 py-2 shadow-2xs flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              ['static_jobs', '静态脱敏'],
              ['api_dynamic', '动态脱敏 (ExecDatamask)'],
              ['masking_templates', '脱敏模板与6大算法'],
              ['column_encryption', `列加密 (${colPolicies.length})`],
              ['data_encryption', `数据与卷加密 (${dataPolicies.length})`],
              ['kms_config', `KMS 密钥服务 (${kmsProviders.length})`],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                tab === key ? 'bg-indigo-600 text-white shadow-2xs' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {(tab === 'column_encryption' || tab === 'data_encryption') && (
          <button
            type="button"
            onClick={() => openCreatePolicy(tab)}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            新增{tab === 'column_encryption' ? '列加密策略' : '数据加密策略'}
          </button>
        )}
      </div>

      {tab === 'static_jobs' && <DscDataMaskingWorkbench mode="static" assets={assets} onNotice={onNotice} />}
      {tab === 'api_dynamic' && <DscDataMaskingWorkbench mode="dynamic" assets={assets} onNotice={onNotice} />}
      {tab === 'masking_templates' && <DscDataMaskingWorkbench mode="templates" assets={assets} onNotice={onNotice} />}
      {tab === 'kms_config' && (
        <KmsConfigPanel providers={kmsProviders} keys={kmsKeys} onReload={loadKms} onNotice={onNotice} />
      )}

      {/* Static Encryption Tabs (Column & Data/Volume) */}
      {(tab === 'column_encryption' || tab === 'data_encryption') && (
        <div className="space-y-3">
          {/* KMS Binding Status Bar */}
          <div className="bg-indigo-50/70 border border-indigo-200/80 rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-indigo-950">
              <Server className="w-4 h-4 text-indigo-600 shrink-0" />
              <span className="font-bold">底层 KMS 服务状态：</span>
              {(() => {
                const defP = kmsProviders.find((p) => p.is_default) || kmsProviders[0];
                return defP ? (
                  <>
                    <span className="px-2 py-0.5 rounded bg-white border border-indigo-200 font-semibold text-indigo-800">
                      {defP.name}
                    </span>
                    <span className="text-indigo-700">
                      ({defP.status === 'connected' ? '已连通' : defP.status === 'error' ? '异常' : '待测试'} · 托管 {kmsKeys.length} 个 CMK 主密钥)
                    </span>
                  </>
                ) : (
                  <span className="text-amber-700">尚未加载 KMS 实例</span>
                );
              })()}
            </div>
            <button
              type="button"
              onClick={() => setTab('kms_config')}
              className="px-3 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
            >
              配置 KMS 接口与主密钥 →
            </button>
          </div>

          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <span className="font-bold text-slate-900 flex items-center gap-1.5">
              {tab === 'column_encryption' ? (
                <KeyRound className="w-4 h-4 text-indigo-600" />
              ) : (
                <Lock className="w-4 h-4 text-emerald-600" />
              )}
              {tab === 'column_encryption' ? '敏感字段列加密策略台账' : '数据卷、备份与传输加密策略台账'}（{activePolicies.length}）
            </span>
            <span className="text-[11px] text-slate-400">支持 KMS 密钥别名绑定、密钥轮转周期管理与场景治理</span>
          </div>

          <div className="divide-y divide-slate-100">
            {activePolicies.map((m) => (
              <div key={m.id} className="p-4 flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1.5 flex-1 min-w-[260px]">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-bold text-slate-900">{m.name}</span>
                    {m.kms_key_alias && (
                      <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px]">
                        {m.kms_key_alias}
                      </span>
                    )}
                    <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">
                      {SCENE_LABEL[m.apply_scene || ''] || m.apply_scene || (tab === 'column_encryption' ? '数据库列级加密' : '表空间/卷加密')}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-mono text-[10px]">
                      轮转周期 {m.key_rotation_days ?? 90} 天
                    </span>
                  </div>

                  <div className="text-[11px] text-slate-500 flex flex-wrap gap-x-4 gap-y-1">
                    <span>算法：{m.algorithm}</span>
                    {(m.target_table || m.target_column) && (
                      <span>
                        保护对象：<code className="font-mono text-indigo-700">{m.target_table}.{m.target_column}</code>
                      </span>
                    )}
                    {m.api_endpoint && (
                      <span>
                        入口：<code className="font-mono text-slate-700">{m.api_endpoint}</code>
                      </span>
                    )}
                  </div>

                  {(m.sample_before || m.sample_after) && (
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] bg-slate-50 px-2.5 py-1.5 rounded-lg border border-slate-200/70">
                      <span className="text-slate-400">原值: {m.sample_before}</span>
                      <span className="text-indigo-500">→</span>
                      <span className="text-emerald-700 font-bold">密文: {m.sample_after}</span>
                    </div>
                  )}

                  {liveKmsVerify[m.id] && (
                    <div className="p-2.5 rounded-lg bg-emerald-50/70 border border-emerald-200/80 font-mono text-[11px] space-y-1">
                      <div className="flex items-center justify-between text-emerald-800 font-sans font-semibold">
                        <span>KMS 实时信封加解密校验通过（{liveKmsVerify[m.id].providerName}）</span>
                        <span>{liveKmsVerify[m.id].elapsedMs}ms</span>
                      </div>
                      <div className="text-slate-600 break-all">密文：{liveKmsVerify[m.id].ciphertext}</div>
                      <div className="text-emerald-700 font-bold">解密还原：{liveKmsVerify[m.id].decrypted}</div>
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleVerifyPolicyKms(m)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer disabled:opacity-50"
                    title="调用绑定 KMS 执行一次真实信封加密并解密验证"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" /> KMS 验证
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await toggleMaskingPolicy(m.id, !m.enabled);
                      await onRefresh();
                    }}
                    className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                      m.enabled ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'
                    }`}
                  >
                    {m.enabled ? '生效中' : '已关闭'}
                  </button>
                  <button
                    type="button"
                    onClick={() => openEditPolicy(m)}
                    className="p-1.5 rounded-lg bg-slate-100 hover:bg-indigo-50 text-slate-600 hover:text-indigo-700 cursor-pointer"
                    title="编辑策略"
                  >
                    <Edit3 className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleDeletePolicy(m)}
                    className="p-1.5 rounded-lg bg-slate-100 hover:bg-rose-50 text-slate-500 hover:text-rose-700 cursor-pointer"
                    title="删除策略"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
            {activePolicies.length === 0 && (
              <div className="p-8 text-center text-slate-400">当前分组暂无静态加密策略</div>
            )}
          </div>
          </div>
        </div>
      )}

      {/* Policy Create / Edit Modal */}
      {policyModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/45 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={handleSavePolicy}
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-xl overflow-hidden text-xs"
          >
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">
                {editingPolicyId ? '编辑加密/脱敏策略' : '新增加密/脱敏策略'}
              </h3>
              <button type="button" onClick={() => setPolicyModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3">
              <label className="block space-y-1">
                <span className="font-semibold text-slate-700">策略名称 *</span>
                <input
                  required
                  value={policyForm.name}
                  onChange={(e) => setPolicyForm((p) => ({ ...p, name: e.target.value }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">目标表 / 数据域</span>
                  <input
                    value={policyForm.target_table}
                    onChange={(e) => setPolicyForm((p) => ({ ...p, target_table: e.target.value }))}
                    placeholder="public.users"
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">目标列名 / 范围</span>
                  <input
                    value={policyForm.target_column}
                    onChange={(e) => setPolicyForm((p) => ({ ...p, target_column: e.target.value }))}
                    placeholder="phone"
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">绑定 KMS 服务实例</span>
                  <select
                    value={policyForm.kms_provider_id}
                    onChange={(e) => {
                      const pid = e.target.value;
                      const firstKey = kmsKeys.find((k) => k.provider_id === pid);
                      setPolicyForm((p) => ({
                        ...p,
                        kms_provider_id: pid,
                        kms_key_id: firstKey?.id || '',
                        kms_key_alias: firstKey?.key_alias || p.kms_key_alias,
                      }));
                    }}
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white"
                  >
                    {kmsProviders.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.provider_type})
                      </option>
                    ))}
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">绑定 CMK 主密钥</span>
                  <select
                    value={policyForm.kms_key_id}
                    onChange={(e) => {
                      const kid = e.target.value;
                      const kObj = kmsKeys.find((k) => k.id === kid);
                      setPolicyForm((p) => ({
                        ...p,
                        kms_key_id: kid,
                        kms_key_alias: kObj?.key_alias || p.kms_key_alias,
                        key_rotation_days: kObj?.rotation_days || p.key_rotation_days,
                      }));
                    }}
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white font-mono"
                  >
                    {kmsKeys
                      .filter((k) => !policyForm.kms_provider_id || k.provider_id === policyForm.kms_provider_id)
                      .map((k) => (
                        <option key={k.id} value={k.id}>
                          {k.key_alias} (v{k.key_version} · {k.key_spec})
                        </option>
                      ))}
                    <option value="">自定义密钥别名（下方填写）</option>
                  </select>
                </label>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">加密 / 脱敏算法说明</span>
                  <input
                    value={policyForm.algorithm}
                    onChange={(e) => setPolicyForm((p) => ({ ...p, algorithm: e.target.value }))}
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">KMS 密钥别名 (Key Alias)</span>
                  <input
                    value={policyForm.kms_key_alias}
                    onChange={(e) => setPolicyForm((p) => ({ ...p, kms_key_alias: e.target.value }))}
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
              </div>
              <div className="grid grid-cols-3 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">应用场景</span>
                  <select
                    value={policyForm.apply_scene}
                    onChange={(e) => setPolicyForm((p) => ({ ...p, apply_scene: e.target.value }))}
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="db_column">数据库列级加密</option>
                    <option value="storage_tde">表空间/卷加密</option>
                    <option value="backup_archive">备份归档加密</option>
                    <option value="tls_transit">传输链路加密</option>
                    <option value="api_gateway">API 网关脱敏</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">密钥轮转天数</span>
                  <input
                    type="number"
                    min={0}
                    max={365}
                    value={policyForm.key_rotation_days}
                    onChange={(e) => setPolicyForm((p) => ({ ...p, key_rotation_days: Number(e.target.value) || 90 }))}
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">豁免白名单角色</span>
                  <input
                    value={policyForm.whitelist_roles}
                    onChange={(e) => setPolicyForm((p) => ({ ...p, whitelist_roles: e.target.value }))}
                    placeholder="super_admin"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
              </div>
              <label className="block space-y-1">
                <span className="font-semibold text-slate-700">关联 API / 服务入口（可选）</span>
                <input
                  value={policyForm.api_endpoint}
                  onChange={(e) => setPolicyForm((p) => ({ ...p, api_endpoint: e.target.value }))}
                  placeholder="/api/..."
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              </label>
            </div>
            <div className="px-5 py-3 border-t border-slate-100 bg-slate-50 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPolicyModalOpen(false)}
                className="px-3.5 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-700 font-semibold cursor-pointer"
              >
                取消
              </button>
              <button
                disabled={busy}
                type="submit"
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
              >
                保存策略
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Static Masking Job 3-Step Wizard Modal (目标选择 -> 算法选择 -> 脱敏存储目标) */}
      {jobModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/45 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateJob}
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-3xl overflow-hidden text-xs flex flex-col max-h-[88vh]"
          >
            {/* Wizard Header + 3-Step Stepper */}
            <div className="px-5 py-3.5 border-b border-slate-100 space-y-3 bg-slate-50/70">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-bold text-slate-900">新建静态脱敏任务向导</h3>
                  <p className="text-[11px] text-slate-500 mt-0.5">按「目标选择 → 算法选择 → 脱敏存储目标」三步完成任务配置</p>
                </div>
                <button type="button" onClick={() => setJobModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="grid grid-cols-3 gap-2">
                {(
                  [
                    [1, '01 · 目标选择', '选择源数据资产与脱敏字段'],
                    [2, '02 · 算法选择', '配置字段脱敏算法与实时预览'],
                    [3, '03 · 脱敏存储目标', '配置目标库/路径与执行方式'],
                  ] as const
                ).map(([stepNum, title, desc]) => {
                  const active = wizardStep === stepNum;
                  const done = wizardStep > stepNum;
                  return (
                    <button
                      key={stepNum}
                      type="button"
                      onClick={() => {
                        if (stepNum < wizardStep) setWizardStep(stepNum);
                      }}
                      className={`text-left px-3 py-2 rounded-xl border transition-colors ${
                        active
                          ? 'bg-indigo-600 text-white border-indigo-600 shadow-2xs'
                          : done
                          ? 'bg-emerald-50 text-emerald-800 border-emerald-200 cursor-pointer'
                          : 'bg-white text-slate-400 border-slate-200'
                      }`}
                    >
                      <div className="font-bold">{done ? `✓ ${title}` : title}</div>
                      <div className={`text-[10px] mt-0.5 ${active ? 'text-indigo-100' : done ? 'text-emerald-600' : 'text-slate-400'}`}>
                        {desc}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Step Body */}
            <div className="p-5 overflow-y-auto flex-1 space-y-4">
              {/* STEP 1: 目标选择 */}
              {wizardStep === 1 && (
                <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
                  <div className="md:col-span-6 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-800">1. 选择脱敏源资产 ({assets.length})</span>
                    </div>
                    <input
                      value={assetSearch}
                      onChange={(e) => setAssetSearch(e.target.value)}
                      placeholder="搜索表名 / 数据源 / 分类..."
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                    />
                    <div className="border border-slate-200 rounded-xl divide-y divide-slate-100 max-h-64 overflow-y-auto">
                      {assets
                        .filter((a) => {
                          const q = assetSearch.trim().toLowerCase();
                          if (!q) return true;
                          return `${a.name} ${a.source_system} ${a.category}`.toLowerCase().includes(q);
                        })
                        .map((a) => {
                          const selected = jobForm.source_asset === a.name;
                          return (
                            <button
                              key={a.id}
                              type="button"
                              onClick={() => handleSelectWizardAsset(a)}
                              className={`w-full text-left px-3 py-2 cursor-pointer transition-colors ${
                                selected ? 'bg-indigo-50 border-l-4 border-l-indigo-600' : 'hover:bg-slate-50'
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono font-bold text-slate-900 truncate">{a.name}</span>
                                <span className="px-1.5 py-0.5 rounded bg-slate-100 font-mono text-[10px] font-bold text-slate-700 shrink-0">
                                  {a.sensitivity_level}
                                </span>
                              </div>
                              <div className="text-[10px] text-slate-500 mt-0.5">
                                {a.source_system} · {a.columns_json?.length || 0} 字段 · {a.record_count} 行
                              </div>
                            </button>
                          );
                        })}
                    </div>
                  </div>

                  <div className="md:col-span-6 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-800">
                        2. 勾选需脱敏字段（已选 {jobForm.rules.length}）
                      </span>
                      {selectedSourceAsset?.columns_json && (
                        <button
                          type="button"
                          onClick={() =>
                            setJobForm((p) => ({
                              ...p,
                              rules: (selectedSourceAsset.columns_json || []).map((c) => ({
                                column: c.name,
                                ...suggestAlgoForColumn(c.name),
                              })),
                            }))
                          }
                          className="text-indigo-600 hover:underline font-semibold cursor-pointer"
                        >
                          全选字段
                        </button>
                      )}
                    </div>

                    <div className="border border-slate-200 rounded-xl p-2.5 space-y-1.5 max-h-56 overflow-y-auto bg-slate-50/50">
                      {(selectedSourceAsset?.columns_json || []).map((col) => {
                        const checked = jobForm.rules.some((r) => r.column === col.name);
                        return (
                          <label
                            key={col.name}
                            className={`flex items-center justify-between px-2.5 py-1.5 rounded-lg border cursor-pointer ${
                              checked ? 'bg-indigo-50 border-indigo-200 text-indigo-900' : 'bg-white border-slate-200/70 text-slate-700'
                            }`}
                          >
                            <span className="inline-flex items-center gap-2 font-mono font-semibold">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleWizardColumn(col.name)}
                                className="accent-indigo-600"
                              />
                              {col.name}
                            </span>
                            <span className="text-[10px] text-slate-400 font-mono">{col.type}</span>
                          </label>
                        );
                      })}
                      {(selectedSourceAsset?.columns_json || []).length === 0 && (
                        <div className="text-slate-400 text-center py-6">请在左侧选择源资产，或在下方手动添加字段名</div>
                      )}
                    </div>

                    <div className="flex items-center gap-1.5">
                      <input
                        value={customColInput}
                        onChange={(e) => setCustomColInput(e.target.value)}
                        placeholder="手动补充字段名（如 bank_card）"
                        className="flex-1 px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          const c = customColInput.trim();
                          if (!c) return;
                          if (!jobForm.rules.some((r) => r.column === c)) {
                            setJobForm((p) => ({ ...p, rules: [...p.rules, { column: c, ...suggestAlgoForColumn(c) }] }));
                          }
                          setCustomColInput('');
                        }}
                        className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold cursor-pointer"
                      >
                        添加
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {/* STEP 2: 算法选择 */}
              {wizardStep === 2 && (
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-800">
                      为源资产 <code className="font-mono text-indigo-700">{jobForm.source_asset}</code> 的 {jobForm.rules.length} 个字段配置脱敏算法
                    </span>
                    <span className="text-[11px] text-slate-400">支持 6 大类标准脱敏算法与实时效果预览</span>
                  </div>
                  <div className="space-y-2.5">
                    {jobForm.rules.map((r, idx) => {
                      const prev = previewMaskSample(r.column, r.algo, r.params || {});
                      return (
                        <div key={`${r.column}-${idx}`} className="p-3 rounded-xl border border-slate-200 bg-slate-50/60 space-y-2">
                          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
                            <div className="sm:col-span-3 font-mono font-bold text-slate-900 truncate">{r.column}</div>
                            <select
                              value={r.algo}
                              onChange={(e) => {
                                const nextAlgo = e.target.value as StaticMaskingJobRule['algo'];
                                setJobForm((p) => ({
                                  ...p,
                                  rules: p.rules.map((item, i) =>
                                    i === idx ? { ...item, algo: nextAlgo, params: {} } : item
                                  ),
                                }));
                              }}
                              className="sm:col-span-4 px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-semibold"
                            >
                              {(Object.keys(JOB_ALGO_LABEL) as Array<StaticMaskingJobRule['algo']>).map((k) => (
                                <option key={k} value={k}>{JOB_ALGO_LABEL[k]}</option>
                              ))}
                            </select>

                            <div className="sm:col-span-5 flex items-center gap-1.5">
                              {r.algo === 'mask' && (
                                <>
                                  <input
                                    type="number"
                                    min={0}
                                    max={6}
                                    value={r.params?.keepPrefix ?? 3}
                                    onChange={(e) =>
                                      setJobForm((p) => ({
                                        ...p,
                                        rules: p.rules.map((item, i) =>
                                          i === idx ? { ...item, params: { ...item.params, keepPrefix: Number(e.target.value) || 0 } } : item
                                        ),
                                      }))
                                    }
                                    className="w-16 px-2 py-1 border border-slate-200 rounded bg-white font-mono"
                                    title="保留前缀位"
                                  />
                                  <span className="text-slate-400 text-[10px]">前/后</span>
                                  <input
                                    type="number"
                                    min={0}
                                    max={6}
                                    value={r.params?.keepSuffix ?? 4}
                                    onChange={(e) =>
                                      setJobForm((p) => ({
                                        ...p,
                                        rules: p.rules.map((item, i) =>
                                          i === idx ? { ...item, params: { ...item.params, keepSuffix: Number(e.target.value) || 0 } } : item
                                        ),
                                      }))
                                    }
                                    className="w-16 px-2 py-1 border border-slate-200 rounded bg-white font-mono"
                                    title="保留后缀位"
                                  />
                                </>
                              )}
                              {r.algo === 'replace' && (
                                <input
                                  value={r.params?.replaceText ?? '[REDACTED]'}
                                  onChange={(e) =>
                                    setJobForm((p) => ({
                                      ...p,
                                      rules: p.rules.map((item, i) =>
                                        i === idx ? { ...item, params: { replaceText: e.target.value } } : item
                                      ),
                                    }))
                                  }
                                  placeholder="替换文本"
                                  className="flex-1 px-2 py-1 border border-slate-200 rounded bg-white font-mono"
                                />
                              )}
                              {r.algo === 'truncate' && (
                                <input
                                  type="number"
                                  min={1}
                                  max={6}
                                  value={r.params?.keepChars ?? 2}
                                  onChange={(e) =>
                                    setJobForm((p) => ({
                                      ...p,
                                      rules: p.rules.map((item, i) =>
                                        i === idx ? { ...item, params: { keepChars: Number(e.target.value) || 2 } } : item
                                      ),
                                    }))
                                  }
                                  placeholder="保留位"
                                  className="w-24 px-2 py-1 border border-slate-200 rounded bg-white font-mono"
                                />
                              )}
                              {(r.algo === 'encrypt' || r.algo === 'hash' || r.algo === 'shuffle') && (
                                <span className="text-[11px] text-slate-400">采用平台标准 KMS / 确定性算法</span>
                              )}
                            </div>
                          </div>
                          <div className="flex items-center gap-2 font-mono text-[11px] bg-white px-2.5 py-1 rounded border border-slate-200/70">
                            <span className="text-slate-400">预览: {prev.before}</span>
                            <span className="text-indigo-500">→</span>
                            <span className="text-emerald-700 font-bold">{prev.after}</span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* STEP 3: 脱敏存储目标 */}
              {wizardStep === 3 && (
                <div className="space-y-4">
                  <div className="space-y-2">
                    <span className="font-bold text-slate-800">1. 选择脱敏后数据存储类型</span>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                      {STORAGE_TARGET_TYPES.map((st) => (
                        <button
                          key={st.id}
                          type="button"
                          onClick={() => {
                            setStorageType(st.id);
                            const shortName = (jobForm.source_asset || 'dataset').split('.').pop() || 'dataset';
                            setJobForm((p) => ({ ...p, target_destination: `${st.prefix}${shortName}${st.suffix}` }));
                          }}
                          className={`p-2.5 rounded-xl border text-left font-semibold cursor-pointer ${
                            storageType === st.id
                              ? 'bg-indigo-50 border-indigo-500 text-indigo-800'
                              : 'bg-white border-slate-200 text-slate-600 hover:bg-slate-50'
                          }`}
                        >
                          {st.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">脱敏任务名称 *</span>
                      <input
                        required
                        value={jobForm.name}
                        onChange={(e) => setJobForm((p) => ({ ...p, name: e.target.value }))}
                        placeholder="如：生产用户表脱敏同步至测试库"
                        className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-slate-700">目标库表 / 存储路径 *</span>
                      <input
                        required
                        value={jobForm.target_destination}
                        onChange={(e) => setJobForm((p) => ({ ...p, target_destination: e.target.value }))}
                        placeholder="sandbox_pg.users_masked"
                        className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                      />
                    </label>
                  </div>

                  <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 font-semibold">
                    <input
                      type="checkbox"
                      checked={runImmediately}
                      onChange={(e) => setRunImmediately(e.target.checked)}
                      className="accent-indigo-600"
                    />
                    创建完成后立即执行脱敏任务并生成脱敏前后对比预览
                  </label>

                  {/* Final Summary Box */}
                  <div className="rounded-xl border border-indigo-200 bg-indigo-50/50 p-3.5 space-y-1.5">
                    <div className="font-bold text-indigo-900">任务配置确认摘要</div>
                    <div className="text-[11px] text-slate-700">
                      源数据资产：<code className="font-mono font-bold text-indigo-700">{jobForm.source_asset}</code>
                      <span className="mx-2 text-indigo-400">→</span>
                      存储目标：<code className="font-mono font-bold text-emerald-700">{jobForm.target_destination}</code>
                    </div>
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {jobForm.rules.map((r, i) => (
                        <span key={i} className="px-2 py-0.5 rounded bg-white border border-indigo-200 font-mono text-[10px] text-slate-700">
                          {r.column}: <b className="text-indigo-700">{JOB_ALGO_LABEL[r.algo] || r.algo}</b>
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Wizard Footer Navigation */}
            <div className="px-5 py-3 border-t border-slate-100 bg-slate-50 flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => setJobModalOpen(false)}
                className="px-3.5 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-600 font-semibold cursor-pointer"
              >
                取消
              </button>
              <div className="flex items-center gap-2">
                {wizardStep > 1 && (
                  <button
                    type="button"
                    onClick={() => setWizardStep((s) => (s === 3 ? 2 : 1))}
                    className="px-3.5 py-1.5 rounded-lg bg-white border border-slate-300 text-slate-700 font-semibold cursor-pointer"
                  >
                    ← 上一步
                  </button>
                )}
                {wizardStep === 1 && (
                  <button
                    type="button"
                    onClick={() => {
                      if (!jobForm.source_asset.trim() || jobForm.rules.length === 0) {
                        onNotice('请先选择源资产并至少勾选 1 个脱敏字段');
                        return;
                      }
                      setWizardStep(2);
                    }}
                    className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
                  >
                    下一步：算法选择 →
                  </button>
                )}
                {wizardStep === 2 && (
                  <button
                    type="button"
                    onClick={() => setWizardStep(3)}
                    className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
                  >
                    下一步：脱敏存储目标 →
                  </button>
                )}
                {wizardStep === 3 && (
                  <button
                    disabled={busy}
                    type="submit"
                    className="px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer disabled:opacity-50"
                  >
                    {runImmediately ? '确认创建并立即执行' : '确认创建任务'}
                  </button>
                )}
              </div>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
