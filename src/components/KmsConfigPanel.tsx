import React, { useState } from 'react';
import { confirmDialog } from './UiFeedback';
import {
  CheckCircle2,
  Edit3,
  KeyRound,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Trash2,
  Unlock,
  X,
  XCircle,
} from 'lucide-react';
import {
  createKmsKeyApi,
  createKmsProviderApi,
  deleteKmsProviderApi,
  executeKmsColumnCryptoApi,
  rotateKmsKeyApi,
  testKmsProviderApi,
  updateKmsProviderApi,
  type KmsColumnCryptoResult,
  type KmsKeyItem,
  type KmsProviderItem,
} from '../api';
import { RiskConfirmModal } from './RiskConfirmModal';

interface KmsConfigPanelProps {
  providers: KmsProviderItem[];
  keys: KmsKeyItem[];
  onReload: () => Promise<void> | void;
  onNotice: (msg: string) => void;
}

const PROVIDER_TYPE_META: Record<string, { label: string; hint: string; endpointPlaceholder: string }> = {
  local_vault: {
    label: '平台内置 KMS（信封加密）',
    hint: '开箱即用：主密钥 KEK 包裹随机 DEK，AES-256-GCM 认证加密，支持多版本无缝轮转',
    endpointPlaceholder: 'internal://aegisops-kms/v1',
  },
  hashicorp_vault: {
    label: 'HashiCorp Vault Transit',
    hint: '标准 Transit Secrets Engine（POST /v1/transit/encrypt/:key 与 /decrypt/:key）',
    endpointPlaceholder: 'https://vault.corp.local:8200',
  },
  aliyun_kms: {
    label: '阿里云 KMS',
    hint: '对接阿里云密钥管理服务（支持 AK/SK 鉴权与专属 KMS 网关代理）',
    endpointPlaceholder: 'https://kms.cn-hangzhou.aliyuncs.com',
  },
  aws_kms: {
    label: 'AWS KMS',
    hint: '对接 AWS Key Management Service 或内部 KMS 代理网关',
    endpointPlaceholder: 'https://kms.us-east-1.amazonaws.com',
  },
  custom_http: {
    label: '企业自建 HTTP KMS 网关',
    hint: '标准 REST 接口：POST {endpoint}/encrypt 与 /decrypt，入参 keyId/plaintext',
    endpointPlaceholder: 'https://kms-gateway.corp.local/api/v1',
  },
};

export const KmsConfigPanel: React.FC<KmsConfigPanelProps> = ({
  providers,
  keys,
  onReload,
  onNotice,
}) => {
  const [busy, setBusy] = useState(false);

  // Provider Modal
  const [providerModalOpen, setProviderModalOpen] = useState(false);
  const [editingProviderId, setEditingProviderId] = useState<string | null>(null);
  const [pForm, setPForm] = useState({
    name: '',
    provider_type: 'hashicorp_vault' as KmsProviderItem['provider_type'],
    endpoint_url: '',
    region: 'cn-hangzhou',
    namespace: '',
    auth_mode: 'token' as KmsProviderItem['auth_mode'],
    access_key_id: '',
    secret: '',
    default_key_id: '',
    is_default: false,
  });

  // Key Modal
  const [keyModalOpen, setKeyModalOpen] = useState(false);
  const [kForm, setKForm] = useState({
    provider_id: providers[0]?.id || 'kms_local_builtin',
    key_alias: 'alias/aegisops-biz-cmk',
    external_key_id: '',
    key_spec: 'AES_256_GCM',
    rotation_days: 90,
    description: '',
  });
  const [pendingRotateKey, setPendingRotateKey] = useState<KmsKeyItem | null>(null);

  // Live Envelope Encrypt/Decrypt Testbench
  const [selectedKeyId, setSelectedKeyId] = useState<string>(keys[0]?.id || 'cmk_aegis_pii_01');
  const [cryptoAction, setCryptoAction] = useState<'encrypt' | 'decrypt'>('encrypt');
  const [cryptoInput, setCryptoInput] = useState('13800138001');
  const [cryptoResult, setCryptoResult] = useState<KmsColumnCryptoResult | null>(null);

  const openNewProvider = () => {
    setEditingProviderId(null);
    setPForm({
      name: '',
      provider_type: 'hashicorp_vault',
      endpoint_url: 'https://vault.corp.local:8200',
      region: 'cn-hangzhou',
      namespace: '',
      auth_mode: 'token',
      access_key_id: '',
      secret: '',
      default_key_id: '',
      is_default: false,
    });
    setProviderModalOpen(true);
  };

  const openEditProvider = (p: KmsProviderItem) => {
    setEditingProviderId(p.id);
    setPForm({
      name: p.name,
      provider_type: p.provider_type,
      endpoint_url: p.endpoint_url || '',
      region: p.region || 'cn-hangzhou',
      namespace: p.namespace || '',
      auth_mode: p.auth_mode || 'token',
      access_key_id: p.access_key_id || '',
      secret: '',
      default_key_id: p.default_key_id || '',
      is_default: p.is_default,
    });
    setProviderModalOpen(true);
  };

  const handleSaveProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      if (editingProviderId) {
        await updateKmsProviderApi(editingProviderId, pForm);
        onNotice('KMS 接口配置已更新');
      } else {
        await createKmsProviderApi(pForm);
        onNotice('已新增 KMS 服务接口配置');
      }
      setProviderModalOpen(false);
      await onReload();
    } catch (err: any) {
      onNotice(`保存 KMS 配置失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleTestProvider = async (p: KmsProviderItem) => {
    setBusy(true);
    try {
      const res = await testKmsProviderApi(p.id);
      onNotice(`${p.name}：${res.message}`);
      await onReload();
    } catch (err: any) {
      onNotice(`连通性测试失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteProvider = async (p: KmsProviderItem) => {
    if (!(await confirmDialog(`确认删除 KMS 实例「${p.name}」及其关联密钥配置？`, { danger: true }))) return;
    setBusy(true);
    try {
      await deleteKmsProviderApi(p.id);
      onNotice(`已删除 KMS 实例：${p.name}`);
      await onReload();
    } catch (err: any) {
      onNotice(`删除失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await createKmsKeyApi(kForm);
      setKeyModalOpen(false);
      onNotice(`已创建 CMK 主密钥：${kForm.key_alias}`);
      await onReload();
    } catch (err: any) {
      onNotice(`创建密钥失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmRotate = async () => {
    if (!pendingRotateKey) return;
    setBusy(true);
    try {
      const res = await rotateKmsKeyApi(pendingRotateKey.id);
      onNotice(`密钥 ${res.key.key_alias} 已轮转至 v${res.key.key_version}（历史版本密文仍可无缝解密）`);
      setPendingRotateKey(null);
      await onReload();
    } catch (err: any) {
      onNotice(`密钥轮转失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRunCrypto = async () => {
    setBusy(true);
    try {
      const keyObj = keys.find((k) => k.id === selectedKeyId) || keys[0];
      const res = await executeKmsColumnCryptoApi({
        action: cryptoAction,
        providerId: keyObj?.provider_id,
        keyId: keyObj?.id,
        keyAlias: keyObj?.key_alias,
        value: cryptoInput,
      });
      setCryptoResult(res);
      onNotice(`KMS ${cryptoAction === 'encrypt' ? '信封加密' : '解密'}成功（${res.elapsedMs}ms）`);
    } catch (err: any) {
      onNotice(`KMS 加解密失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      <RiskConfirmModal
        open={Boolean(pendingRotateKey)}
        title="确认执行 KMS 主密钥轮转"
        description={`即将把主密钥「${pendingRotateKey?.key_alias || ''}」从 v${pendingRotateKey?.key_version || 1} 轮转至 v${(pendingRotateKey?.key_version || 1) + 1}。`}
        impactItems={[
          '新写入的列加密数据将立即使用新版本 KEK 包裹 DEK',
          '历史密文头携带版本号（kms:v1:...），轮转后仍可兼容解密，不影响存量业务读取',
        ]}
        confirmLabel="确认轮转主密钥"
        busy={busy}
        onCancel={() => setPendingRotateKey(null)}
        onConfirm={handleConfirmRotate}
      />

      {/* 1. KMS Providers List */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
              <Server className="w-4 h-4 text-indigo-600" />
              KMS 密钥管理服务接口配置（{providers.length}）
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              打通底层 KMS 服务（内置信封加密 / HashiCorp Vault / 阿里云 KMS / AWS KMS / 自建 HTTP KMS），为列加密与 TDE 提供可落地的密钥托管能力
            </div>
          </div>
          <button
            type="button"
            onClick={openNewProvider}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> 新增 KMS 接口配置
          </button>
        </div>

        <div className="divide-y divide-slate-100">
          {providers.map((p) => (
            <div key={p.id} className="p-4 flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1.5 flex-1 min-w-[260px]">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-bold text-slate-900">{p.name}</span>
                  <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-semibold text-[10px]">
                    {PROVIDER_TYPE_META[p.provider_type]?.label || p.provider_type}
                  </span>
                  {p.is_default && (
                    <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 font-bold text-[10px]">
                      默认 KMS
                    </span>
                  )}
                  <span
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-semibold ${
                      p.status === 'connected'
                        ? 'bg-emerald-50 text-emerald-700'
                        : p.status === 'error'
                        ? 'bg-rose-50 text-rose-700'
                        : 'bg-slate-100 text-slate-500'
                    }`}
                  >
                    {p.status === 'connected' ? <CheckCircle2 className="w-3 h-3" /> : p.status === 'error' ? <XCircle className="w-3 h-3" /> : null}
                    {p.status === 'connected' ? '已连通' : p.status === 'error' ? '连接异常' : '待测试'}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 flex flex-wrap gap-x-4 gap-y-1">
                  <span>Endpoint：<code className="font-mono text-slate-700">{p.endpoint_url || '-'}</code></span>
                  <span>区域/命名空间：<code className="font-mono text-slate-700">{p.region || '-'}{p.namespace ? ` / ${p.namespace}` : ''}</code></span>
                  <span>鉴权方式：<code className="font-mono text-slate-700">{p.auth_mode}</code>{p.has_secret ? '（凭证已加密托管）' : ''}</span>
                  <span>托管 CMK：<b className="text-slate-900">{p.key_count ?? 0}</b> 个</span>
                </div>
                {p.last_test_message && (
                  <div className="text-[11px] text-slate-500">
                    最近探测：{p.last_test_message}
                  </div>
                )}
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleTestProvider(p)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-50 hover:bg-emerald-100 text-emerald-700 font-semibold cursor-pointer disabled:opacity-50"
                >
                  <ShieldCheck className="w-3.5 h-3.5" /> 测试连通
                </button>
                <button
                  type="button"
                  onClick={() => openEditProvider(p)}
                  className="p-1.5 rounded-lg bg-slate-100 hover:bg-indigo-50 text-slate-600 hover:text-indigo-700 cursor-pointer"
                  title="编辑 KMS 配置"
                >
                  <Edit3 className="w-3.5 h-3.5" />
                </button>
                {p.id !== 'kms_local_builtin' && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleDeleteProvider(p)}
                    className="p-1.5 rounded-lg bg-slate-100 hover:bg-rose-50 text-slate-500 hover:text-rose-700 cursor-pointer"
                    title="删除 KMS 配置"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 2. CMK Keys + Live Envelope Crypto Testbench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: CMK Keys */}
        <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between gap-2">
            <span className="font-bold text-slate-900 flex items-center gap-1.5">
              <KeyRound className="w-4 h-4 text-indigo-600" /> CMK 主密钥台账与版本轮转（{keys.length}）
            </span>
            <button
              type="button"
              onClick={() => {
                setKForm({
                  provider_id: providers[0]?.id || 'kms_local_builtin',
                  key_alias: 'alias/aegisops-custom-cmk',
                  external_key_id: '',
                  key_spec: 'AES_256_GCM',
                  rotation_days: 90,
                  description: '',
                });
                setKeyModalOpen(true);
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-indigo-50 text-slate-700 hover:text-indigo-700 font-semibold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> 新建 / 注册 CMK
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="py-2 px-3">密钥别名 / 用途</th>
                  <th className="py-2 px-3">所属 KMS</th>
                  <th className="py-2 px-3">算法规格</th>
                  <th className="py-2 px-3">版本 / 周期</th>
                  <th className="py-2 px-3 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {keys.map((k) => (
                  <tr key={k.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-3">
                      <div className="font-mono font-bold text-indigo-700">{k.key_alias}</div>
                      {k.description && <div className="text-[11px] text-slate-500">{k.description}</div>}
                    </td>
                    <td className="py-2.5 px-3 text-slate-700">{k.provider_name || k.provider_id}</td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600">{k.key_spec}</td>
                    <td className="py-2.5 px-3">
                      <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono font-bold text-[10px]">
                        v{k.key_version}
                      </span>
                      <span className="ml-1.5 text-[11px] text-slate-500">{k.rotation_days}天</span>
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => setPendingRotateKey(k)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-amber-50 hover:bg-amber-100 text-amber-800 font-semibold cursor-pointer"
                      >
                        <RefreshCw className="w-3 h-3" /> 轮转
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: Envelope Encrypt / Decrypt Live Verifier */}
        <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h4 className="font-bold text-slate-900 flex items-center gap-1.5">
              <Lock className="w-4 h-4 text-emerald-600" /> KMS 列级信封加解密实时验证
            </h4>
            <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-slate-100 text-slate-600">
              POST /api/data-security/kms/column-crypto
            </span>
          </div>

          <label className="block space-y-1">
            <span className="font-semibold text-slate-600">选择绑定 CMK 主密钥</span>
            <select
              value={selectedKeyId}
              onChange={(e) => setSelectedKeyId(e.target.value)}
              className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-mono"
            >
              {keys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.key_alias} (v{k.key_version} · {k.provider_name || k.provider_id})
                </option>
              ))}
            </select>
          </label>

          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => setCryptoAction('encrypt')}
              className={`py-1.5 rounded-lg font-semibold flex items-center justify-center gap-1 cursor-pointer ${
                cryptoAction === 'encrypt' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600'
              }`}
            >
              <Lock className="w-3.5 h-3.5" /> 信封加密 (Encrypt)
            </button>
            <button
              type="button"
              onClick={() => setCryptoAction('decrypt')}
              className={`py-1.5 rounded-lg font-semibold flex items-center justify-center gap-1 cursor-pointer ${
                cryptoAction === 'decrypt' ? 'bg-emerald-600 text-white' : 'bg-slate-100 text-slate-600'
              }`}
            >
              <Unlock className="w-3.5 h-3.5" /> 密文解密 (Decrypt)
            </button>
          </div>

          <label className="block space-y-1">
            <span className="font-semibold text-slate-600">
              {cryptoAction === 'encrypt' ? '待加密字段明文' : '待解密 KMS 信封密文（kms:v1:...）'}
            </span>
            <textarea
              rows={3}
              value={cryptoInput}
              onChange={(e) => setCryptoInput(e.target.value)}
              className="w-full p-2.5 border border-slate-200 rounded-lg font-mono text-[11px]"
            />
          </label>

          <button
            type="button"
            disabled={busy}
            onClick={handleRunCrypto}
            className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            调用 KMS 执行{cryptoAction === 'encrypt' ? '加密' : '解密'}
          </button>

          {cryptoResult && (
            <div className="p-3 rounded-lg bg-slate-900 text-emerald-300 space-y-1.5">
              <div className="flex items-center justify-between text-[10px] text-slate-400">
                <span>{cryptoResult.providerName} · {cryptoResult.keyAlias} (v{cryptoResult.keyVersion})</span>
                <span>{cryptoResult.elapsedMs}ms</span>
              </div>
              <div className="font-mono text-[11px] break-all select-all">{cryptoResult.result}</div>
              {cryptoResult.action === 'encrypt' && (
                <button
                  type="button"
                  onClick={() => {
                    setCryptoAction('decrypt');
                    setCryptoInput(cryptoResult.result);
                  }}
                  className="text-[11px] text-indigo-300 hover:text-indigo-200 underline cursor-pointer"
                >
                  回填此密文并切换为解密验证 →
                </button>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Add / Edit KMS Provider Modal */}
      {providerModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/45 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveProvider}
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-xl overflow-hidden text-xs"
          >
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">
                {editingProviderId ? '编辑 KMS 服务接口配置' : '新增 KMS 服务接口配置'}
              </h3>
              <button type="button" onClick={() => setProviderModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">KMS 实例名称 *</span>
                  <input
                    required
                    value={pForm.name}
                    onChange={(e) => setPForm((p) => ({ ...p, name: e.target.value }))}
                    placeholder="如：生产 HashiCorp Vault KMS"
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">KMS 服务类型</span>
                  <select
                    value={pForm.provider_type}
                    onChange={(e) => {
                      const nextType = e.target.value as KmsProviderItem['provider_type'];
                      setPForm((p) => ({
                        ...p,
                        provider_type: nextType,
                        endpoint_url: PROVIDER_TYPE_META[nextType]?.endpointPlaceholder || p.endpoint_url,
                      }));
                    }}
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white"
                  >
                    {Object.entries(PROVIDER_TYPE_META).map(([k, v]) => (
                      <option key={k} value={k}>{v.label}</option>
                    ))}
                  </select>
                </label>
              </div>
              <div className="text-[11px] text-slate-500 bg-slate-50 px-3 py-1.5 rounded-lg border border-slate-200/70">
                {PROVIDER_TYPE_META[pForm.provider_type]?.hint}
              </div>
              <label className="block space-y-1">
                <span className="font-semibold text-slate-700">服务 Endpoint URL *</span>
                <input
                  required={pForm.provider_type !== 'local_vault'}
                  value={pForm.endpoint_url}
                  onChange={(e) => setPForm((p) => ({ ...p, endpoint_url: e.target.value }))}
                  placeholder={PROVIDER_TYPE_META[pForm.provider_type]?.endpointPlaceholder}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              </label>
              <div className="grid grid-cols-3 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">Region / 区域</span>
                  <input
                    value={pForm.region}
                    onChange={(e) => setPForm((p) => ({ ...p, region: e.target.value }))}
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">Namespace（可选）</span>
                  <input
                    value={pForm.namespace}
                    onChange={(e) => setPForm((p) => ({ ...p, namespace: e.target.value }))}
                    placeholder="Vault Namespace"
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">认证方式</span>
                  <select
                    value={pForm.auth_mode}
                    onChange={(e) => setPForm((p) => ({ ...p, auth_mode: e.target.value as any }))}
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="token">API Token / Vault Token</option>
                    <option value="ak_sk">AccessKey + Secret (AK/SK)</option>
                    <option value="bearer">Bearer Token</option>
                  </select>
                </label>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">AccessKey ID（AK/SK 模式）</span>
                  <input
                    value={pForm.access_key_id}
                    onChange={(e) => setPForm((p) => ({ ...p, access_key_id: e.target.value }))}
                    placeholder="LTAI5t... / AKIA..."
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">
                    Token / AccessKey Secret {editingProviderId ? '（留空保持不变）' : ''}
                  </span>
                  <input
                    type="password"
                    value={pForm.secret}
                    onChange={(e) => setPForm((p) => ({ ...p, secret: e.target.value }))}
                    placeholder="将使用本地根密钥加密存储"
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
              </div>
              <label className="inline-flex items-center gap-2 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={pForm.is_default}
                  onChange={(e) => setPForm((p) => ({ ...p, is_default: e.target.checked }))}
                />
                <span className="font-semibold text-slate-700">设为平台默认 KMS 服务</span>
              </label>
            </div>
            <div className="px-5 py-3 bg-slate-50 border-t border-slate-100 flex justify-end gap-2">
              <button type="button" onClick={() => setProviderModalOpen(false)} className="px-4 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-700 font-semibold cursor-pointer">
                取消
              </button>
              <button type="submit" disabled={busy} className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50">
                保存 KMS 配置
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Create CMK Key Modal */}
      {keyModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/45 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateKey}
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden text-xs"
          >
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">新建 / 注册 CMK 主密钥</h3>
              <button type="button" onClick={() => setKeyModalOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3">
              <label className="block space-y-1">
                <span className="font-semibold text-slate-700">所属 KMS 实例 *</span>
                <select
                  value={kForm.provider_id}
                  onChange={(e) => setKForm((p) => ({ ...p, provider_id: e.target.value }))}
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white"
                >
                  {providers.map((p) => (
                    <option key={p.id} value={p.id}>{p.name}</option>
                  ))}
                </select>
              </label>
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">密钥别名 (Key Alias) *</span>
                  <input
                    required
                    value={kForm.key_alias}
                    onChange={(e) => setKForm((p) => ({ ...p, key_alias: e.target.value }))}
                    placeholder="alias/order-pii-cmk"
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">外部 KMS KeyId（可选）</span>
                  <input
                    value={kForm.external_key_id}
                    onChange={(e) => setKForm((p) => ({ ...p, external_key_id: e.target.value }))}
                    placeholder="Vault key name / 云 KMS KeyId"
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">加密算法规格</span>
                  <select
                    value={kForm.key_spec}
                    onChange={(e) => setKForm((p) => ({ ...p, key_spec: e.target.value }))}
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white font-mono"
                  >
                    <option value="AES_256_GCM">AES_256_GCM</option>
                    <option value="SM4_GCM">SM4_GCM（国密）</option>
                    <option value="AES_128_CBC">AES_128_CBC</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">自动轮转周期（天）</span>
                  <input
                    type="number"
                    min={7}
                    max={3650}
                    value={kForm.rotation_days}
                    onChange={(e) => setKForm((p) => ({ ...p, rotation_days: Number(e.target.value) || 90 }))}
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
              </div>
              <label className="block space-y-1">
                <span className="font-semibold text-slate-700">用途说明</span>
                <input
                  value={kForm.description}
                  onChange={(e) => setKForm((p) => ({ ...p, description: e.target.value }))}
                  placeholder="如：用户表手机号/身份证号列加密专用主密钥"
                  className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                />
              </label>
            </div>
            <div className="px-5 py-3 bg-slate-50 border-t border-slate-100 flex justify-end gap-2">
              <button type="button" onClick={() => setKeyModalOpen(false)} className="px-4 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-700 font-semibold cursor-pointer">
                取消
              </button>
              <button type="submit" disabled={busy} className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50">
                创建 CMK
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
