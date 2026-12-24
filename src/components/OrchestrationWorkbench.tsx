import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  FileCheck2,
  FileSpreadsheet,
  GitBranch,
  GitMerge,
  Layers,
  ListChecks,
  Play,
  Plus,
  RefreshCw,
  Search,
  Send,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  Split,
  Users,
  Wrench,
  X,
} from 'lucide-react';
import {
  addOrchEvidenceApi,
  collideWorkItemAssetsApi,
  createOrchTaskApi,
  createOrchWorkItemApi,
  dispatchOrchImGroupApi,
  escalateOrchWorkItemApi,
  executeStandardConnectorActionApi,
  fetchDispatchDirectory,
  fetchOrchImConfig,
  fetchOrchOverview,
  fetchOrchWorkItemDetail,
  fetchOrchWorkItems,
  fetchStandardConnectorCatalog,
  mergeOrchWorkItemsApi,
  runOrchSlaCheckApi,
  saveOrchImConfigApi,
  splitOrchWorkItemApi,
  submitOrchStageFeedbackApi,
  syncOrchWorkItemsApi,
  transitionOrchWorkItemApi,
  updateOrchTaskApi,
  type AssetCollisionResult,
  type DispatchDirectoryResponse,
  type OrchDomain,
  type OrchImConfig,
  type OrchItemType,
  type OrchOverviewResponse,
  type OrchTask,
  type OrchWorkItem,
  type OrchWorkItemDetailResponse,
  type StandardConnectorCategory,
} from '../api';
import type { AuthUser } from '../types';

interface OrchestrationWorkbenchProps {
  bucket?: 'daily' | 'emergency' | 'history';
  currentUser?: AuthUser | null;
  onOpenSecDeptTicket: () => void;
  onOpenPlaybooks?: () => void;
  onJumpToSoarIncident?: (incidentId: string) => void;
  onSwitchToLegacyWarRoom?: () => void;
}

const EVENT_CATEGORY_TABS: Array<{ key: 'all' | 'intel' | 'netsec' | 'datasec'; label: string }> = [
  { key: 'all', label: '全部事件' },
  { key: 'intel', label: '情报' },
  { key: 'netsec', label: '网络安全事件' },
  { key: 'datasec', label: '数据安全事件' },
];

const EVENT_CAT_BADGE: Record<'intel' | 'netsec' | 'datasec', { label: string; cls: string }> = {
  intel: { label: '情报', cls: 'bg-purple-50 text-purple-700 border-purple-200' },
  netsec: { label: '网络安全事件', cls: 'bg-blue-50 text-blue-700 border-blue-200' },
  datasec: { label: '数据安全事件', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
};

const DOMAIN_BADGE: Record<OrchDomain, { label: string; cls: string }> = {
  risk_governance: { label: '风险治理', cls: 'bg-amber-50 text-amber-800 border-amber-200' },
  security_incident: { label: '安全事件', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
  rule_protection: { label: '规则防护', cls: 'bg-blue-50 text-blue-700 border-blue-200' },
  data_security: { label: '数据安全', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
};

const ITEM_TYPE_LABEL: Record<OrchItemType, string> = {
  risk_item: '风险治理事项',
  security_incident: '安全事件',
  detection_finding: '检测发现',
  protection_finding: '防护异常',
  data_security_finding: '数据安全风险',
};

const SEV_META: Record<string, { label: string; cls: string }> = {
  critical: { label: '严重', cls: 'bg-rose-600 text-white' },
  high: { label: '高危', cls: 'bg-orange-500 text-white' },
  medium: { label: '中危', cls: 'bg-amber-100 text-amber-800 border border-amber-200' },
  low: { label: '低危', cls: 'bg-slate-100 text-slate-600 border border-slate-200' },
};

const TASK_STATUS_LABEL: Record<OrchTask['status'], { label: string; cls: string }> = {
  pending: { label: '待接收', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  in_progress: { label: '处置中', cls: 'bg-blue-50 text-blue-700 border-blue-200' },
  reviewing: { label: '复核中', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  completed: { label: '已完成', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  rejected: { label: '已退回', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
};

type RoleView = 'admin' | 'executor';

export const OrchestrationWorkbench: React.FC<OrchestrationWorkbenchProps> = (props) => {
  const [view, setView] = useState<RoleView>('admin');
  const roleView = props.currentUser?.role === 'admin' ? view : 'executor';
  return <WorkbenchView key={`${props.currentUser?.id}-${roleView}`} {...props} roleView={roleView} setRoleView={setView} />;
};

const WorkbenchView: React.FC<OrchestrationWorkbenchProps & {
  roleView: RoleView;
  setRoleView: (view: RoleView) => void;
}> = ({
  roleView, setRoleView,
  bucket = 'daily',
  currentUser = null,
  onOpenSecDeptTicket,
  onOpenPlaybooks,
  onJumpToSoarIncident,
}) => {
  const isAdminUser = currentUser?.role === 'admin';
  const mine = roleView === 'executor';
  const [unlinked, setUnlinked] = useState(false);
  const [connectorCatalog, setConnectorCatalog] = useState<StandardConnectorCategory[]>([]);
  const [selConnCat, setSelConnCat] = useState<string>('edr_waf');
  const [selConnAction, setSelConnAction] = useState<string>('edr_scan_verify');
  const [connBusy, setConnBusy] = useState(false);
  const [collisionBusy, setCollisionBusy] = useState(false);
  const [collisionResult, setCollisionResult] = useState<AssetCollisionResult | null>(null);

  const [overview, setOverview] = useState<OrchOverviewResponse | null>(null);
  const [offset,setOffset] = useState(0);
  const [categoryCounts, setCategoryCounts] = useState<OrchOverviewResponse['event_category_counts']>();
  const [total,setTotal] = useState(0);
  const listRequest = React.useRef(0);
  const [items, setItems] = useState<OrchWorkItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<OrchWorkItemDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  // Filters
  const [eventCategory, setEventCategory] = useState<'all' | 'intel' | 'netsec' | 'datasec'>('all');
  const [domain] = useState<'all' | OrchDomain>('all');
  const [itemType, setItemType] = useState<string>('all');
  const [severity, setSeverity] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('active');
  const [q, setQ] = useState('');

  // Right workspace tab (simplified to 3 clear tabs; 'flow' is default)
  const [wsTab, setWsTab] = useState<'flow' | 'collab' | 'overview'>('flow');
  const activeStageKey = detail?.assignment?.key;
  const [stageFeedback, setStageFeedback] = useState<string>('');
  const [changeSystem, setChangeSystem] = useState<string>('ITSM 变更系统');
  const [changeTicketNo, setChangeTicketNo] = useState<string>('');
  const [stageSubmitting, setStageSubmitting] = useState(false);

  // IM War Group & Webhook Config, Timeline
  const [directory, setDirectory] = useState<DispatchDirectoryResponse | null>(null);
  const [imConfig, setImConfig] = useState<OrchImConfig | null>(null);
  const [imPlatform, setImPlatform] = useState<'feishu' | 'dingtalk' | 'wecom'>('feishu');
  const [imMembers, setImMembers] = useState<string[]>([]);
  const [imConfigOpen, setImConfigOpen] = useState(false);
  const [imBusy, setImBusy] = useState(false);
  const [timelineInput, setTimelineInput] = useState('');

  // Selection for merge
  const [checkedIds, setCheckedIds] = useState<string[]>([]);

  // Modals / forms
  const [createOpen, setCreateOpen] = useState(false);
  const [newForm, setNewForm] = useState({
    title: '',
    summary: '',
    domain: 'risk_governance' as OrchDomain,
    item_type: 'risk_item' as OrchItemType,
    severity: 'high' as 'critical' | 'high' | 'medium' | 'low',
    business_system: '核心业务系统',
    department: '安全运营中心',
    owner: '',
    exposed: false,
    exploitable: false,
  });

  const [taskDraft, setTaskDraft] = useState({
    title: '',
    assignee: '',
    department: '安全运营中心',
    role_code: 'L2_RESPONDER',
    note: '',
  });
  const [evDraft, setEvDraft] = useState({
    title: '',
    summary: '',
    verified_passed: 'note' as 'pass' | 'fail' | 'note',
  });

  const loadAll = useCallback(
    async (keepId?: string | null, start = offset) => {
      const request = ++listRequest.current;
      setLoading(true);
      try {
        const ov = mine ? null : await fetchOrchOverview();
        const listRes = await fetchOrchWorkItems({
          bucket,
          event_category: eventCategory,
          offset: start,
          domain,
          item_type: itemType,
          severity,
          status: bucket === 'history' ? 'all' : statusFilter,
          mine,
          q: q.trim() || undefined,
        });
        if (request !== listRequest.current) return;
        setUnlinked(Boolean(listRes.unlinked));
        setCategoryCounts(listRes.category_counts);
        setTotal(listRes.total);
        setOffset(start);
        setOverview(ov);
        setItems(listRes.items);
        const target = keepId ?? selectedId ?? listRes.items[0]?.id ?? null;
        if (target && listRes.items.some((i) => i.id === target)) {
          setSelectedId(target);
        } else {
          activeItem.current = listRes.items[0]?.id ?? null;
          setSelectedId(activeItem.current);
        }
      } catch (e) {
        setToast(`加载失败：${e instanceof Error ? e.message : String(e)}`);
      } finally {
        if (request === listRequest.current) setLoading(false);
      }
    },
    [bucket, eventCategory, domain, itemType, severity, statusFilter, mine, q, selectedId, offset]
  );

  const activeItem = React.useRef(selectedId);
  activeItem.current = selectedId;
  const loadDetail = useCallback(async (id: string) => {
    try {
      const d = await fetchOrchWorkItemDetail(id, mine);
      if (activeItem.current === id) {
        setDetail(d);
        const persistedCollision = d.item.domain_payload_json?.collision_result;
        if (persistedCollision && Array.isArray(persistedCollision.matched_assets)) {
          setCollisionResult(persistedCollision as AssetCollisionResult);
        } else {
          setCollisionResult(null);
        }
      }
    } catch {
      if (activeItem.current !== id) return;
      setToast(mine ? '待办可能已流转，请刷新列表' : '事项详情加载失败，请重试');
      setDetail(null);
    }
  }, [mine]);

  useEffect(() => {
    setCheckedIds([]);
    setCollisionResult(null);
    void loadAll(null, 0);
  }, [bucket, eventCategory, domain, itemType, severity, statusFilter, mine]);

  useEffect(() => {
    if (mine && !isAdminUser) return;
    void fetchDispatchDirectory()
      .then((dir) => {
        setDirectory(dir);
        setImMembers((dir.staff || []).slice(0, 6).map((s) => s.display_name));
      })
      .catch(() => {});
    void fetchOrchImConfig().then(setImConfig).catch(() => {});
    void fetchStandardConnectorCatalog()
      .then((res) => {
        setConnectorCatalog(res.categories || []);
        if (res.categories?.[0]) {
          setSelConnCat(res.categories[0].category);
          setSelConnAction(res.categories[0].actions?.[0]?.code || '');
        }
      })
      .catch(() => {});
  }, []);

  const [slaBusy, setSlaBusy] = useState(false);

  const handleRunSlaWatchdog = async () => {
    setSlaBusy(true);
    try {
      const res = await runOrchSlaCheckApi();
      setToast(
        `SLA 计时催办完成：已巡检 ${res.checked} 条事项，临期 ${res.approaching_count} 条，超期 ${res.overdue_count} 条，触发催办/升级 ${res.reminded_count} 条`
      );
      await loadAll(selectedId);
      if (selectedId) await loadDetail(selectedId);
    } catch (e) {
      setToast(`SLA 催办检查失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSlaBusy(false);
    }
  };

  const handleCollideAssets = async () => {
    if (!detail) return;
    setCollisionBusy(true);
    try {
      const res = await collideWorkItemAssetsApi(detail.item.id);
      setCollisionResult(res);
      setToast(
        res.sufficient_to_judge
          ? `指纹碰撞完成：命中 ${res.matched_count} 台受影响资产`
          : '资产指纹不足以自动判定范围，可调用标准化连接器补充探测'
      );
      await loadDetail(detail.item.id);
    } catch (e) {
      setToast(`碰撞失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setCollisionBusy(false);
    }
  };

  const handleRunConnectorAction = async (categoryOverride?: string, actionOverride?: string) => {
    if (!detail) return;
    const cat = categoryOverride || selConnCat;
    const act = actionOverride || selConnAction;
    if (!cat || !act) return;
    const autoTarget =
      collisionResult?.matched_assets?.length
        ? collisionResult.matched_assets.slice(0, 5).map((a) => `${a.hostname}(${a.ip})`).join(', ')
        : detail.item.business_system || detail.item.title;
    setConnBusy(true);
    try {
      const res = await executeStandardConnectorActionApi({
        work_item_id: detail.item.id,
        connector_category: cat,
        action_code: act,
        target: autoTarget,
        params: { change_ticket_no: changeTicketNo || undefined },
      });
      const receiptTag = res.receipt_id ? ` [回执 ${res.receipt_id}${res.receipt?.http_status ? ` · HTTP ${res.receipt.http_status}` : ''} · ${res.latency_ms}ms]` : '';
      setToast(`${res.action_label}${receiptTag}：${res.summary}${res.ok && act === 'itsm_submit_change' ? '，请填写 ITSM 返回的真实单号' : ''}`);
      if (res.ok && (act === 'scanner_vuln_rescan' || act === 'edr_scan_verify')) {
        setStageFeedback((prev) => (prev ? `${prev}\n[${res.action_label}${receiptTag}] ${res.summary}` : `[${res.action_label}${receiptTag}] ${res.summary}`));
      }
      await loadDetail(detail.item.id);
    } catch (e) {
      setToast(`连接器动作执行失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setConnBusy(false);
    }
  };

  const getFlowStages = (item: OrchWorkItem) =>
    (detail?.lifecycle || []).filter(stage => stage.key !== 'false_positive').map(stage => ({
      ...stage,
      isClose: stage.key === 'closed',
      requireChange: stage.key === 'canary_release' || Boolean(item.domain_payload_json?.stage_plan?.[stage.key]?.require_change),
      allowChange: stage.key === 'stop_bleeding',
      hint: stage.key === 'verifying' ? '先填写复测范围并发起复测，再单独登记结果和证据。'
        : stage.key === 'closed' ? '仅复测通过后可提交验收。' : '请记录本环节的处理过程和结论。',
    }));

  useEffect(() => {
    if (!detail) return;
    const rec = activeStageKey && detail.item.domain_payload_json?.stage_records?.[activeStageKey];
    setStageFeedback(rec?.feedback || '');
    setChangeTicketNo(rec?.change_ticket_no || detail.item.domain_payload_json?.change_ticket_no || '');
    setChangeSystem(rec?.change_system || detail.item.domain_payload_json?.change_system || 'ITSM 变更系统');
  }, [detail?.item.id, detail?.item.updated_at, activeStageKey]);

  const handleSubmitStageFeedback = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !activeStageKey) return;
    const stages = getFlowStages(detail.item);
    const curStage = stages.find((s) => s.key === activeStageKey);
    if (!curStage) return;
    if ((curStage as any).requireChange && !changeTicketNo.trim()) {
      setToast('「修复灰度发布」环节必须填写或关联流程系统变更单号');
      return;
    }
    setStageSubmitting(true);
    try {
      await submitOrchStageFeedbackApi(detail.item.id, {
        stage_key: curStage.key,
        stage_label: curStage.label,
        feedback: stageFeedback.trim(),
        change_ticket_no: changeTicketNo.trim() || undefined,
        change_system: changeTicketNo.trim() ? changeSystem : undefined,
        mark_closed: Boolean((curStage as any).isClose),
      });
      setToast(`已提交「${curStage.label}」反馈记录（处理人：${detail.assignment?.name}）`);
      await loadAll(detail.item.id);
      if (activeItem.current === detail.item.id) await loadDetail(detail.item.id);
    } catch (err) {
      setToast(`提交失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setStageSubmitting(false);
    }
  };

  const handleSaveImConfig = async () => {
    if (!imConfig) return;
    setImBusy(true);
    try {
      const res = await saveOrchImConfigApi(imConfig);
      setImConfig(res.config);
      setImConfigOpen(false);
      setToast('IM 机器人 Webhook 与应用凭证已保存');
    } catch (e) {
      setToast(`保存 IM 配置失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setImBusy(false);
    }
  };

  const handleLaunchImGroup = async () => {
    if (!detail) return;
    setImBusy(true);
    try {
      const res = await dispatchOrchImGroupApi(detail.item.id, {
        platform: imPlatform,
        members: imMembers,
      });
      setToast(res.message);
      await loadDetail(detail.item.id);
    } catch (e) {
      setToast(`推送失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setImBusy(false);
    }
  };

  const handlePostTimelineNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !timelineInput.trim()) return;
    try {
      await addOrchEvidenceApi(detail.item.id, {
        evidence_type: 'timeline_note',
        title: '作战进展反馈',
        summary: timelineInput.trim(),
        verified_passed: null,
      });
      setTimelineInput('');
      await loadDetail(detail.item.id);
    } catch (err) {
      setToast(`提交进展失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  useEffect(() => {
    setDetail(null);
    setEvDraft({title: '', summary: '', verified_passed: 'note'});
    if (selectedId) {
      void loadDetail(selectedId);
    } else {
      setDetail(null);
    }
  }, [selectedId, loadDetail]);

  const handleSyncDomains = async () => {
    setSyncing(true);
    try {
      const res = await syncOrchWorkItemsApi();
      setToast(
        `${res.failures?.length ? "部分来源同步失败（" + res.failures.join("、") + "）" : "同步完成"}：风险治理 ${res.synced.risk_governance || 0} · 安全事件 ${res.synced.security_incident || 0} · 规则防护 ${res.synced.rule_protection || 0} · 数据安全 ${res.synced.data_security || 0}`
      );
      await Promise.all([loadAll(), selectedId && loadDetail(selectedId)]);
    } catch (e) {
      setToast(`同步失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSyncing(false);
    }
  };

  const handleCreateItem = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newForm.title.trim()) return;
    try {
      const res = await createOrchWorkItemApi(newForm);
      setCreateOpen(false);
      setNewForm({ ...newForm, title: '', summary: '' });
      setToast(`已登记安全运营事项 ${res.item.item_no}`);
      await loadAll(res.item.id);
    } catch (err) {
      setToast(`创建失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleTransition = async (nextStatus: string) => {
    if (!detail) return;
    try {
      await transitionOrchWorkItemApi(detail.item.id, { status: nextStatus });
      setToast(`事项 ${detail.item.item_no} 状态已更新`);
      await Promise.all([loadAll(detail.item.id), loadDetail(detail.item.id)]);
    } catch (err) {
      setToast(`状态更新失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleEscalate = async () => {
    if (!detail) return;
    const reason = window.prompt('请输入升级为安全事件的原因（将保留原事项并建立溯源关联）：', '风险影响面扩大，需按安全事件启动应急遏制');
    if (reason === null) return;
    try {
      const res = await escalateOrchWorkItemApi(detail.item.id, { reason });
      setToast(`已将 ${detail.item.item_no} 关联至事件事项 ${res.incident.item_no}（尚未启动 SOAR）`);
      await loadAll(res.incident.id);
    } catch (err) {
      setToast(`升级失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSplit = async () => {
    if (!detail) return;
    const subTitle = window.prompt('请输入拆分后的子事项标题：', `${detail.item.title} - 专项处置项`);
    if (!subTitle?.trim()) return;
    try {
      const res = await splitOrchWorkItemApi(detail.item.id, { sub_title: subTitle.trim() });
      setToast(`已拆分出子事项 ${res.child.item_no}`);
      await Promise.all([loadAll(detail.item.id), loadDetail(detail.item.id)]);
    } catch (err) {
      setToast(`拆分失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleMergeSelected = async () => {
    if (checkedIds.length < 2) return;
    const targetId = checkedIds[0];
    const sourceIds = checkedIds.slice(1);
    const reason = window.prompt(`将把选中的 ${sourceIds.length} 条事项归并到首条事项中，请输入归并原因：`, '同源资产/同根因风险归并治理');
    if (reason === null) return;
    try {
      await mergeOrchWorkItemsApi({ target_id: targetId, source_ids: sourceIds, reason });
      setCheckedIds([]);
      setToast(`已归并 ${sourceIds.length} 条关联事项`);
      await loadAll(targetId);
    } catch (err) {
      setToast(`归并失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleCreateTask = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !taskDraft.title.trim()) return;
    try {
      await createOrchTaskApi(detail.item.id, taskDraft);
      setTaskDraft({ title: '', assignee: '', department: detail.item.department || '安全运营中心', role_code: 'L2_RESPONDER', note: '' });
      setToast('已派发人工处置任务');
      await loadAll(detail.item.id);
      if (activeItem.current === detail.item.id) await loadDetail(detail.item.id);
    } catch (err) {
      setToast(`派发任务失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleUpdateTaskStatus = async (taskId: string, status: OrchTask['status']) => {
    if (!detail) return;
    try {
      await updateOrchTaskApi(taskId, { status });
      await loadAll(detail.item.id);
      if (activeItem.current === detail.item.id) await loadDetail(detail.item.id);
    } catch (err) {
      setToast(`更新任务失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleAddEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !evDraft.title.trim() || evDraft.verified_passed === 'note') return;
    setStageSubmitting(true);
    try {
      await addOrchEvidenceApi(detail.item.id, {
        evidence_type: 'verification',
        title: evDraft.title.trim(),
        summary: evDraft.summary.trim(),
        verified_passed: evDraft.verified_passed === 'pass' ? true : evDraft.verified_passed === 'fail' ? false : null,
      });
      setEvDraft({ title: '', summary: '', verified_passed: 'note' });
      setToast('已留存执行证据与验证结果');
      await loadAll(detail.item.id);
      if (activeItem.current === detail.item.id) await loadDetail(detail.item.id);
    } catch (err) {
      setToast(`记录证据失败：${err instanceof Error ? err.message : String(err)}`);
    } finally { setStageSubmitting(false); }
  };

  const kpis = overview?.kpis;
  const domainCounts = overview?.domain_counts;

  const getStatusLabel = (item: OrchWorkItem) => {
    const ended: Record<string,string> = { merged:'已归并', closed:'已关闭', accepted_risk:'已接受风险', verified:'已验证', escalated:'已升级', false_positive:'误报关单' };
    if (ended[item.status]) return ended[item.status];
    const payload = item.domain_payload_json;
    const next = payload?.ordered_stages?.find((stage: {key:string}) => !payload.stage_records?.[stage.key]?.completed);
    if (next) return next.key === 'verifying' && item.verification_status === 'failed' ? '复测未通过' : next.label;
    if (!payload?.stage_plan) return '待编排';
    const stages = overview?.lifecycles?.[item.item_type] || [];
    return stages.find((s) => s.key === item.status)?.label || item.status;
  };

  return (
    <div className="space-y-4">
      {/* Role View Switcher & Bucket Context Bar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`px-2.5 py-1 rounded-lg font-bold ${
              bucket === 'emergency'
                ? 'bg-rose-50 text-rose-700 border border-rose-200'
                : bucket === 'history'
                ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                : 'bg-blue-50 text-blue-700 border border-blue-200'
            }`}
          >
            {mine ? `${bucket === 'history' ? '我的办理记录' : '我的待办'} (${total})` : bucket === 'emergency'
              ? `应急响应事件 (${overview?.bucket_counts?.emergency ?? items.length})`
              : bucket === 'history'
              ? `历史处理事件 (${overview?.bucket_counts?.history ?? items.length})`
              : `日常安全问题 (${overview?.bucket_counts?.daily ?? items.length})`}
          </span>
          <span className="text-[11px] text-slate-500">
            {mine ? (bucket === 'history' ? '查看本人办理过的已结束事项' : '仅显示当前指派给本人或所属角色的事项') : bucket === 'emergency'
              ? '汇聚高危情报、高危安全事件与安全部紧急工单 · 支持漏洞版本×资产指纹碰撞与标准化连接器调度'
              : bucket === 'history'
              ? '已验收关单的日常安全问题与应急响应事件归档记录'
              : '汇聚风险治理（漏洞/高危端口/弱口令/基线/ACL/数据安全）日常整改事项'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {isAdminUser ? (
          <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setRoleView('admin')}
              className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                roleView === 'admin' ? 'bg-slate-900 text-white' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              管理员视角
            </button>
            <button
              type="button"
              onClick={() => setRoleView('executor')}
              className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                roleView === 'executor' ? 'bg-blue-700 text-white' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {bucket === 'history' ? '我的办理记录' : '我的待办'}
            </button>
          </div>
          ) : <span className="text-xs font-semibold text-blue-700">{currentUser?.username} · {bucket === 'history' ? '我的办理记录' : '我的待办'}</span>}
          {roleView === 'admin' && onOpenPlaybooks && (
            <button
              type="button"
              onClick={onOpenPlaybooks}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-blue-200 bg-blue-50 hover:bg-blue-100 text-blue-700 font-semibold cursor-pointer"
            >
              <GitBranch className="w-3.5 h-3.5" /> 配置编排流程
            </button>
          )}
        </div>
      </div>

      {/* Top 6 Core KPI Cards (shown for Admin View only; Executor View stays focused on personal tasks) */}
      {roleView === 'admin' && (
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        {[
          {
            label: '活跃安全事项',
            value: kpis?.active_items ?? 0,
            sub: `全域累计 ${domainCounts?.all ?? 0}`,
            tone: 'text-blue-700',
            border: 'border-l-blue-600',
          },
          {
            label: '高危风险事项',
            value: kpis?.high_risk_items ?? 0,
            sub: '严重 + 高危未闭环',
            tone: 'text-rose-600',
            border: 'border-l-rose-600',
          },
          {
            label: '待处置任务',
            value: kpis?.pending_tasks ?? 0,
            sub: `含待审批 ${kpis?.pending_approvals ?? 0}`,
            tone: 'text-amber-700',
            border: 'border-l-amber-500',
          },
          {
            label: '超期事项',
            value: kpis?.overdue_items ?? 0,
            sub: '超过 SLA 截止线',
            tone: (kpis?.overdue_items ?? 0) > 0 ? 'text-rose-600' : 'text-slate-700',
            border: (kpis?.overdue_items ?? 0) > 0 ? 'border-l-rose-500' : 'border-l-slate-300',
          },
          {
            label: '自动化执行成功率',
            value: kpis?.automation_success_rate !== null && kpis?.automation_success_rate !== undefined ? `${kpis.automation_success_rate}%` : '暂无执行',
            sub: `累计动作 ${kpis?.total_action_runs ?? 0} 次`,
            tone: 'text-emerald-700',
            border: 'border-l-emerald-600',
          },
          {
            label: '风险治理完成率',
            value: `${kpis?.risk_completion_rate ?? 0}%`,
            sub: '风险治理域闭环占比',
            tone: 'text-slate-800',
            border: 'border-l-slate-600',
          },
        ].map((card) => (
          <div
            key={card.label}
            className={`bg-white rounded-xl border border-slate-200/80 border-l-4 ${card.border} px-4 py-3 shadow-2xs`}
          >
            <div className="text-[11px] text-slate-500 font-medium">{card.label}</div>
            <div className={`text-xl font-bold mt-1 tabular-nums ${card.tone}`}>{card.value}</div>
            <div className="text-[10px] text-slate-400 mt-0.5">{card.sub}</div>
          </div>
        ))}
      </div>
      )}

      {/* Domain Filter Bar & Action Toolbar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {EVENT_CATEGORY_TABS.filter((t) => {
              if (bucket === 'emergency') return t.key === 'all' || t.key === 'intel';
              if (bucket === 'daily') return t.key !== 'intel';
              return true;
            }).map((t) => {
              const count = categoryCounts?.[t.key] ?? 0;
              const active = eventCategory === t.key;
              return (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => setEventCategory(t.key)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                    active
                      ? 'bg-blue-700 text-white'
                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-slate-900'
                  }`}
                >
                  {t.label}
                  {!mine && <span className={`ml-1.5 text-[10px] px-1.5 py-0.5 rounded-full ${active ? 'bg-white/20 text-white' : 'bg-white text-slate-500'}`}>
                    {count}
                  </span>}
                </button>
              );
            })}
          </div>

          {!mine && (<div className="flex flex-wrap items-center gap-2 text-xs">
            {checkedIds.length >= 2 && (
              <button
                type="button"
                onClick={handleMergeSelected}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-semibold cursor-pointer"
              >
                <GitMerge className="w-3.5 h-3.5" /> 归并选中 ({checkedIds.length})
              </button>
            )}
            {roleView === 'admin' && (
              <button
                type="button"
                disabled={slaBusy}
                onClick={handleRunSlaWatchdog}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-amber-200 bg-amber-50 hover:bg-amber-100 text-amber-800 font-semibold cursor-pointer disabled:opacity-50"
                title="扫描所有未闭环事项的 SLA 计时器并触发临期预警 / 超时催办升级"
              >
                <Clock className="w-3.5 h-3.5" />
                {slaBusy ? '催办巡检中...' : 'SLA 计时催办'}
              </button>
            )}
            <button
              type="button"
              onClick={handleSyncDomains}
              disabled={syncing}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
              {syncing ? '同步中...' : '同步全域事项'}
            </button>
            <button
              type="button"
              onClick={onOpenSecDeptTicket}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-blue-200 bg-blue-50 hover:bg-blue-100 text-blue-700 font-semibold cursor-pointer"
            >
              <FileSpreadsheet className="w-3.5 h-3.5" /> 引入安全部工单
            </button>
            <button
              type="button"
              onClick={() => setCreateOpen(true)}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> 登记事项
            </button>
          </div>)}
        </div>

        {/* Multi-facet Filter Row */}
        <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-slate-100 text-xs">
          <div className="relative flex-1 min-w-[200px] max-w-sm">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void loadAll();
              }}
              placeholder="搜索事项编号、标题、来源系统..."
              className="w-full pl-8 pr-3 py-1.5 rounded-lg border border-slate-200 text-xs focus:outline-none focus:border-blue-500"
            />
          </div>
          <select
            value={itemType}
            onChange={(e) => setItemType(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-xs text-slate-700"
          >
            <option value="all">全部事项类型</option>
            <option value="risk_item">风险治理事项</option>
            <option value="security_incident">安全事件</option>
            <option value="detection_finding">检测发现</option>
            <option value="protection_finding">防护异常</option>
            <option value="data_security_finding">数据安全风险</option>
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-xs text-slate-700"
          >
            <option value="all">全部风险等级</option>
            <option value="critical">严重</option>
            <option value="high">高危</option>
            <option value="medium">中危</option>
            <option value="low">低危</option>
          </select>
          {bucket !== 'history' && <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-xs text-slate-700"
          >
            <option value="active">仅未闭环事项</option>
            <option value="overdue">仅超期事项</option>
          </select>}
          <button
            type="button"
            onClick={() => void loadAll(null,0)}
            className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-medium cursor-pointer"
          >
            筛选
          </button>
        </div>
      </div>

      {toast && (
        <div className="px-4 py-2 rounded-lg bg-blue-50 border border-blue-200 text-blue-900 text-xs flex items-center justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="text-blue-500 hover:text-blue-800 cursor-pointer">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Main Split: Left Work Item List (5 cols) + Right 11-Section Unified Workspace (7 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left List */}
        <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-4 py-2.5 border-b border-slate-100 flex items-center justify-between text-xs">
            <span className="font-bold text-slate-800 flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5 text-blue-700" />
              {mine ? (bucket === 'history' ? '我的办理记录' : '我的待办') : '统一安全运营事项'} ({total})
            </span>
            {(total > 100 || offset > 0) && <div className="flex gap-2">
              <button disabled={!offset || loading} onClick={() => void loadAll(null,offset-100)}>上一页</button>
              第 {1+offset/100} 页
              <button disabled={offset+100>=total || loading} onClick={() => void loadAll(null,offset+100)}>下一页</button>
            </div>}
          </div>
          <div className="divide-y divide-slate-100 max-h-[680px] overflow-y-auto">
            {loading && items.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">正在加载统一安全运营事项...</div>
            ) : items.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400 space-y-2">
                <div>{unlinked ? '登录账号未关联在岗人员，请联系管理员在「人员调度」中绑定账号。' : '当前筛选条件下暂无安全运营事项'}</div>
                {!mine && (<button
                  type="button"
                  onClick={handleSyncDomains}
                  className="px-3 py-1.5 rounded-lg bg-blue-50 text-blue-700 font-semibold hover:bg-blue-100 cursor-pointer"
                >
                  从四大安全域同步事项
                </button>)}
              </div>
            ) : (
              items.map((it) => {
                const active = it.id === selectedId;
                const dMeta = DOMAIN_BADGE[it.domain] || DOMAIN_BADGE.risk_governance;
                const sMeta = SEV_META[it.severity] || SEV_META.high;
                const checked = checkedIds.includes(it.id);
                return (
                  <div
                    key={it.id}
                    onClick={() => setSelectedId(it.id)}
                    className={`px-3.5 py-3 cursor-pointer transition-colors border-l-2 ${
                      active ? 'bg-blue-50/60 border-l-blue-700' : 'hover:bg-slate-50 border-l-transparent'
                    }`}
                  >
                    <div className="flex items-start gap-2">
                      {!mine && (<input
                        type="checkbox"
                        checked={checked}
                        onClick={(e) => e.stopPropagation()}
                        onChange={(e) => {
                          setCheckedIds((prev) =>
                            e.target.checked ? [...prev, it.id] : prev.filter((x) => x !== it.id)
                          );
                        }}
                        className="mt-1 rounded border-slate-300 cursor-pointer"
                        title="勾选用于同源事项归并"
                      />)}
                      <div className="flex-1 min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center justify-between gap-1.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[11px] font-bold text-slate-600">{it.item_no}</span>
                            {it.event_category && EVENT_CAT_BADGE[it.event_category] && (
                              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${EVENT_CAT_BADGE[it.event_category].cls}`}>
                                {EVENT_CAT_BADGE[it.event_category].label}
                              </span>
                            )}
                            {it.tech_risk_subtype && (
                              <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200 text-[10px] font-medium">
                                {it.tech_risk_subtype}
                              </span>
                            )}
                            <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${dMeta.cls}`}>
                              {dMeta.label}
                            </span>
                            <span className="text-[10px] text-slate-500">{ITEM_TYPE_LABEL[it.item_type]}</span>
                          </div>
                          <div className="flex items-center gap-1">
                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${sMeta.cls}`}>{sMeta.label}</span>
                            <span className="px-1.5 py-0.5 rounded bg-slate-900 text-white font-mono text-[10px] font-bold">
                              {it.risk_score}分
                            </span>
                          </div>
                        </div>
                        <div className="text-xs font-semibold text-slate-900 line-clamp-2 leading-snug">
                          {it.title}
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                          <span className="truncate">
                            {it.business_system} · {it.owner || '待指派'}
                          </span>
                          <div className="flex items-center gap-1.5 shrink-0">
                            {it.is_overdue && (
                              <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200 text-[10px] font-semibold">
                                超期
                              </span>
                            )}
                            <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-medium">
                              {getStatusLabel(it)}
                            </span>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right: 11-Section Unified Workspace */}
        <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          {!detail ? (
            <div className="p-12 text-center text-xs text-slate-400">请在左侧选择一条安全运营事项进入统一处置工作区</div>
          ) : (
            <div className="flex flex-col h-full">
              {/* Workspace Header */}
              <div className="px-5 py-4 border-b border-slate-100 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-xs font-bold text-blue-700">{detail.item.item_no}</span>
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${(DOMAIN_BADGE[detail.item.domain] || DOMAIN_BADGE.risk_governance).cls}`}>
                        {(DOMAIN_BADGE[detail.item.domain] || DOMAIN_BADGE.risk_governance).label}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                        {ITEM_TYPE_LABEL[detail.item.item_type]}
                      </span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${(SEV_META[detail.item.severity] || SEV_META.high).cls}`}>
                        {(SEV_META[detail.item.severity] || SEV_META.high).label} · {detail.item.risk_score}分
                      </span>
                    </div>
                    <h3 className="text-sm font-bold text-slate-900 leading-snug">{detail.item.title}</h3>
                    <div className="text-[11px] text-slate-500">
                      来源：{detail.item.source_system} · 业务系统：{detail.item.business_system} · 责任部门：{detail.item.department} · 责任人：{detail.item.owner || '待指派'}
                    </div>
                    {detail.item.domain_payload_json?.source_status && (
                      <div className="text-[11px] text-slate-500">来源事件状态：{detail.item.domain_payload_json.source_status}</div>
                    )}
                    {detail.item.domain_payload_json?.orchestrated_workflow_name && (
                      <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-blue-50 border border-blue-200 text-blue-800 text-[10px] font-semibold">
                          <GitBranch className="w-3 h-3" />
                          关联编排：{detail.item.domain_payload_json.orchestrated_workflow_name}
                        </span>
                        <span className="px-2 py-0.5 rounded-md bg-emerald-50 border border-emerald-200 text-emerald-700 text-[10px] font-semibold">
                          进度：{Object.values(detail.item.domain_payload_json?.stage_records || {}).filter((r: any) => r?.completed).length} / {(detail.lifecycle || []).filter((s) => s.key !== 'false_positive').length} 环节
                        </span>
                      </div>
                    )}
                  </div>

                  {!mine && (<div className="flex flex-wrap items-center gap-1.5 text-xs shrink-0">
                    {detail.item.linked_soar_incident_id && onJumpToSoarIncident && (
                      <button type="button" className="text-blue-700 font-semibold" onClick={() => onJumpToSoarIncident(detail.item.linked_soar_incident_id!)}>打开关联事件</button>
                    )}
                    {detail.item.item_type !== 'security_incident' && (
                      <button
                        type="button"
                        onClick={handleEscalate}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-rose-200 bg-rose-50 hover:bg-rose-100 text-rose-700 font-semibold cursor-pointer"
                      >
                        <ArrowUpRight className="w-3.5 h-3.5" /> 创建事件事项
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={handleSplit}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-medium cursor-pointer"
                    >
                      <Split className="w-3.5 h-3.5" /> 拆分
                    </button>
                  </div>)}
                </div>

                {/* Simplified 3-Tab Switcher */}
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  {[
                    { key: 'flow', label: mine ? (bucket === 'history' ? '办理记录' : '处置流转与反馈') : '编排进度与结论', icon: <ListChecks className="w-3.5 h-3.5" /> },
                    { key: 'collab', label: `协同·时间线与IM (${detail.evidences.length})`, icon: <Activity className="w-3.5 h-3.5" /> },
                    { key: 'overview', label: '概览与风险', icon: <ShieldAlert className="w-3.5 h-3.5" /> },
                  ].map((tb) => (
                    <button
                      key={tb.key}
                      type="button"
                      onClick={() => setWsTab(tb.key as typeof wsTab)}
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                        wsTab === tb.key
                          ? 'bg-slate-900 text-white'
                          : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                      }`}
                    >
                      {tb.icon}
                      {tb.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Workspace Body */}
              <div className="p-5 overflow-y-auto max-h-[560px] space-y-4 text-xs">
                {wsTab === 'flow' && (() => {
                  const stages = getFlowStages(detail.item);
                  const records = detail.item.domain_payload_json?.stage_records || {};
                  const curStage = stages.find((s) => s.key === activeStageKey) || stages[0];
                  if (!curStage) return <p>尚未配置处置环节</p>;
                  const terminal = ['closed','accepted_risk','escalated','false_positive','merged','verified'].includes(detail.item.status);
                  const next = stages.find(st => !records[st.key]?.completed);
                  const verify = curStage.key === 'verifying' && detail.item.status === 'verifying' && records.verifying;
                  const showChangeBox = Boolean((curStage as any).requireChange || (curStage as any).allowChange);
                  return (
                    <div className="space-y-4">
                      {!mine && detail.tasks.some(t => t.status !== 'completed' && t.status !== 'rejected') && (
                        <div className="rounded-lg border border-slate-200 divide-y divide-slate-100">
                          {detail.tasks.filter(t => t.status !== 'completed' && t.status !== 'rejected').map(t => (
                            <div className="flex items-center gap-2 p-2" key={t.id}>
                              <strong className="flex-1">{t.title}</strong>
                              <span>{t.assignee || '待认领'} · {TASK_STATUS_LABEL[t.status]?.label || t.status}</span>
                              {t.task_type === 'workflow_task' && <button type="button" className="text-blue-700"
                                onClick={() => handleUpdateTaskStatus(t.id, 'completed')}>确认完成任务</button>}
                            </div>
                          ))}
                        </div>
                      )}
                      {/* Emergency Response Exclusive: Automatic Full-Fleet CVE Version x Asset Fingerprint Collision Scope */}
                      {!mine && bucket === 'emergency' && (
                        <div className="p-3.5 rounded-xl border border-rose-200 bg-rose-50/40 space-y-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                              <div className="font-bold text-rose-900 text-xs flex items-center gap-1.5">
                                <Server className="w-3.5 h-3.5 text-rose-600" />
                                自动版本 × 资产指纹碰撞 · 影响资产范围
                              </div>
                              <div className="text-[11px] text-rose-700/80">
                                系统已自动对全量企业资产执行版本与指纹碰撞，无需人工选择资产；若指纹不足以判断，可直接调用下方 8 大类标准化连接器联动处置。
                              </div>
                            </div>
                            <button
                              type="button"
                              disabled={collisionBusy}
                              onClick={handleCollideAssets}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-rose-300 bg-white hover:bg-rose-50 text-rose-700 text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                            >
                              <RefreshCw className={`w-3 h-3 ${collisionBusy ? 'animate-spin' : ''}`} />
                              {collisionBusy ? '重新碰撞中...' : '重新全量碰撞'}
                            </button>
                          </div>

                          {collisionResult ? (
                            <div className="p-2.5 rounded-lg bg-white border border-rose-200 space-y-2 text-[11px]">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-bold text-slate-900">
                                  漏洞标识：{collisionResult.cve_id} · 全量扫描 {collisionResult.total_assets_scanned} 台资产 · 影响范围{' '}
                                  <span className={collisionResult.matched_count > 0 ? 'text-rose-600' : 'text-amber-600'}>
                                    {collisionResult.matched_count} 台
                                  </span>
                                </span>
                                {collisionResult.match_keywords.length > 0 && (
                                  <span className="text-[10px] text-slate-500 font-mono">
                                    碰撞特征：{collisionResult.match_keywords.slice(0, 6).join(', ')}
                                  </span>
                                )}
                              </div>
                              <div
                                className={`px-2.5 py-1.5 rounded text-[11px] ${
                                  collisionResult.sufficient_to_judge
                                    ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                                    : 'bg-amber-50 text-amber-800 border border-amber-200'
                                }`}
                              >
                                {collisionResult.recommendation}
                              </div>
                              {collisionResult.matched_assets.length > 0 && (
                                <div className="max-h-36 overflow-y-auto divide-y divide-slate-100 border border-slate-100 rounded">
                                  {collisionResult.matched_assets.map((ma) => (
                                    <div key={ma.asset_id} className="px-2.5 py-1.5 flex flex-wrap items-center justify-between gap-2">
                                      <span>
                                        <strong className="text-slate-900">{ma.hostname}</strong>{' '}
                                        <span className="font-mono text-slate-500">({ma.ip})</span> · {ma.business_system}
                                      </span>
                                      <span className="text-[10px] text-rose-700 font-mono">
                                        {ma.matched_components.map((c) => `${c.name} ${c.version}`).join(', ')} · 责任人:{ma.owner}
                                      </span>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          ) : (
                            <div className="px-3 py-2 rounded-lg bg-white border border-rose-200 text-[11px] text-slate-500">
                              正在自动计算全量资产影响范围...
                            </div>
                          )}

                          {/* Standardized 8-Category Connector Dispatcher (auto-targeted, decoupled from workflow engine) */}
                          <div className="pt-2 border-t border-rose-200/70 space-y-1.5">
                            <div className="text-[11px] font-semibold text-slate-700">
                              8 大类标准化连接器联动调度（自动作用于上述影响范围）：
                            </div>
                            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                              <select
                                value={selConnCat}
                                onChange={(e) => {
                                  const nextCat = e.target.value;
                                  setSelConnCat(nextCat);
                                  const found = connectorCatalog.find((c) => c.category === nextCat);
                                  setSelConnAction(found?.actions?.[0]?.code || '');
                                }}
                                className="sm:col-span-5 px-2 py-1.5 rounded-lg border border-slate-200 bg-white text-[11px]"
                              >
                                {connectorCatalog.map((c) => (
                                  <option key={c.category} value={c.category}>
                                    {c.label}
                                  </option>
                                ))}
                              </select>
                              <select
                                value={selConnAction}
                                onChange={(e) => setSelConnAction(e.target.value)}
                                className="sm:col-span-5 px-2 py-1.5 rounded-lg border border-slate-200 bg-white text-[11px]"
                              >
                                {(connectorCatalog.find((c) => c.category === selConnCat)?.actions || []).map((a) => (
                                  <option key={a.code} value={a.code}>
                                    [{a.risk}] {a.label}
                                  </option>
                                ))}
                              </select>
                              <button
                                type="button"
                                disabled={connBusy}
                                onClick={() => handleRunConnectorAction()}
                                className="sm:col-span-2 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-semibold cursor-pointer disabled:opacity-50"
                              >
                                {connBusy ? '执行中...' : '标准化执行'}
                              </button>
                            </div>
                          </div>
                        </div>
                      )}

                      {mine && (terminal ? (
                        <div className="space-y-3">
                          {stages.filter(st => records[st.key]?.updated_by === currentUser?.username).map(st => (
                            <div key={st.key} className="rounded-lg border border-slate-200 p-3">
                              <strong>{st.label}</strong>
                              <p className="mt-1 whitespace-pre-wrap">{records[st.key].feedback}</p>
                            </div>
                          ))}
                        </div>
                      ) : !detail.assignment || next?.key !== activeStageKey ? (
                        <div className="rounded-lg bg-slate-50 p-3">当前环节已转交，请刷新待办。</div>
                      ) : <>
                        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600">
                          <strong className="text-blue-700">当前办理人 · {detail.assignment.name}</strong>
                          <span>{detail.assignment.role ? `角色指派 · ${detail.assignment.role}` : '个人指派'}</span>
                        </div>
                        {verify ? (
                        <form onSubmit={handleAddEvidence} className="space-y-3 rounded-xl border border-blue-200 bg-blue-50/30 p-4">
                          <strong>{detail.item.verification_status === 'failed' ? '复测未通过，请整改后重新提交证据' : '登记复测结果'}</strong>
                          <input required value={evDraft.title} placeholder="复测目标或报告编号"
                            onChange={e => setEvDraft({...evDraft,title:e.target.value})} className="w-full p-2 border rounded-lg bg-white" />
                          <textarea required value={evDraft.summary} placeholder="填写复测时间、依据和实际结果"
                            onChange={e => setEvDraft({...evDraft,summary:e.target.value})} className="w-full p-2 border rounded-lg bg-white" />
                          <select required value={evDraft.verified_passed} onChange={e => setEvDraft({...evDraft, verified_passed:e.target.value as typeof evDraft.verified_passed})}
                            className="p-2 rounded-lg border bg-white">
                            <option value="note" disabled>选择复测结论</option><option value="fail">未通过</option><option value="pass">通过</option>
                          </select>
                          <button disabled={stageSubmitting || evDraft.verified_passed === 'note'} className="ml-2 bg-blue-700 text-white px-3 py-2 rounded-lg disabled:opacity-50">提交复测证据</button>
                        </form>
                      ) : <form onSubmit={handleSubmitStageFeedback} className="p-4 rounded-xl border border-blue-200 bg-blue-50/30 space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <div className="font-bold text-slate-900 text-sm">{curStage.label}</div>
                            <div className="text-[11px] text-slate-500 mt-0.5">{curStage.hint}</div>
                          </div>
                          {detail.item.domain_payload_json?.change_ticket_no && (
                            <span className="px-2 py-1 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800 font-mono text-[11px] font-semibold">
                              已关联变更单：{detail.item.domain_payload_json.change_system || 'ITSM'} · {detail.item.domain_payload_json.change_ticket_no}
                            </span>
                          )}
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                          {showChangeBox && (
                            <>
                              <div className="sm:col-span-3">
                                <label className="block text-[11px] font-semibold text-slate-700 mb-1">
                                  流程变更系统 {(curStage as any).requireChange ? '*' : '(可选)'}
                                </label>
                                <select
                                  value={changeSystem}
                                  onChange={(e) => setChangeSystem(e.target.value)}
                                  className="w-full px-2 py-1.5 rounded-lg border border-slate-200 bg-white text-xs text-slate-800"
                                >
                                  <option value="ITSM 变更系统">ITSM 变更系统</option>
                                  <option value="Jira 变更流程">Jira 变更流程</option>
                                  <option value="OA 审批系统">OA 审批系统</option>
                                  <option value="内部发布平台">内部发布平台</option>
                                </select>
                              </div>
                              <div className="sm:col-span-4">
                                <label className="block text-[11px] font-semibold text-slate-700 mb-1">
                                  关联发布变更单号 {(curStage as any).requireChange ? '*' : '(可选)'}
                                </label>
                                <div className="flex gap-1">
                                  <input
                                    value={changeTicketNo}
                                    onChange={(e) => setChangeTicketNo(e.target.value)}
                                    placeholder="如 CHG-20261223-001"
                                    className="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white font-mono text-xs"
                                  />
                                  <button
                                    type="button"
                                    disabled={connBusy}
                                    onClick={() => handleRunConnectorAction('itsm_collab', 'itsm_submit_change')}
                                    className="px-2 py-1.5 rounded-lg border border-blue-200 bg-white hover:bg-blue-50 text-blue-700 text-[11px] font-semibold shrink-0 cursor-pointer"
                                    title="通过标准 ITSM 连接器提交发布变更单"
                                  >
                                    提交变更单
                                  </button>
                                </div>
                              </div>
                            </>
                          )}
                        </div>

                        {/* Stage-Specific Integrated Tools driven by Orchestration Workflow Multi-Tool Config */}
                        {(() => {
                          const stageCfg = detail.item.domain_payload_json?.stage_plan?.[curStage.key];
                          const rawTools: string[] = Array.isArray(stageCfg?.tool_codes)
                            ? stageCfg.tool_codes
                            : stageCfg?.tool_code && stageCfg.tool_code !== 'none'
                            ? [stageCfg.tool_code]
                            : [];
                          const toolSet = new Set<string>(rawTools.filter((t) => t && t !== 'none'));
                          if (curStage.key === 'verifying') {
                            toolSet.add('scanner_rescan');
                            toolSet.add('edr_verify');
                          }
                          if (toolSet.size === 0) return null;
                          if (!isAdminUser) return <p className="text-xs text-slate-500">本环节工具由管理员执行，请在反馈中记录执行结果。</p>;
                          return (
                            <div className="p-2.5 rounded-lg bg-white border border-blue-200 flex flex-wrap items-center justify-between gap-2">
                              <span className="text-[11px] font-semibold text-slate-700 flex items-center gap-1">
                                <Wrench className="w-3.5 h-3.5 text-blue-600" />
                                编排集成工具（支持多工具联动，结果自动写入反馈）：
                              </span>
                              <div className="flex flex-wrap gap-1.5">
                                {toolSet.has('im_group') && (
                                  <button
                                    type="button"
                                    disabled={imBusy}
                                    onClick={handleLaunchImGroup}
                                    className="px-2.5 py-1 rounded-lg bg-amber-50 hover:bg-amber-100 border border-amber-200 text-amber-800 text-[11px] font-semibold cursor-pointer"
                                  >
                                    一键拉群 / 推送 IM 协同
                                  </button>
                                )}
                                {toolSet.has('itsm_change') && (
                                  <button
                                    type="button"
                                    disabled={connBusy}
                                    onClick={() => handleRunConnectorAction('itsm_collab', 'itsm_submit_change')}
                                    className="px-2.5 py-1 rounded-lg bg-sky-50 hover:bg-sky-100 border border-sky-200 text-sky-700 text-[11px] font-semibold cursor-pointer"
                                  >
                                    提交 ITSM 变更单
                                  </button>
                                )}
                                {toolSet.has('asset_collision') && (
                                  <button
                                    type="button"
                                    disabled={collisionBusy}
                                    onClick={handleCollideAssets}
                                    className="px-2.5 py-1 rounded-lg bg-rose-50 hover:bg-rose-100 border border-rose-200 text-rose-700 text-[11px] font-semibold cursor-pointer"
                                  >
                                    刷新全量资产指纹碰撞
                                  </button>
                                )}
                                {toolSet.has('scanner_rescan') && (
                                  <button
                                    type="button"
                                    disabled={connBusy}
                                    onClick={() => handleRunConnectorAction('security_device', 'scanner_vuln_rescan')}
                                    className="px-2.5 py-1 rounded-lg bg-blue-50 hover:bg-blue-100 border border-blue-200 text-blue-700 text-[11px] font-semibold cursor-pointer"
                                  >
                                    调用自动化扫描器复扫
                                  </button>
                                )}
                                {toolSet.has('edr_verify') && (
                                  <button
                                    type="button"
                                    disabled={connBusy}
                                    onClick={() => handleRunConnectorAction('edr_waf', 'edr_scan_verify')}
                                    className="px-2.5 py-1 rounded-lg bg-emerald-50 hover:bg-emerald-100 border border-emerald-200 text-emerald-700 text-[11px] font-semibold cursor-pointer"
                                  >
                                    调用 EDR 终端核查响应
                                  </button>
                                )}
                                {toolSet.has('waf_patch') && (
                                  <button
                                    type="button"
                                    disabled={connBusy}
                                    onClick={() => handleRunConnectorAction('edr_waf', 'waf_virtual_patch')}
                                    className="px-2.5 py-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 border border-indigo-200 text-indigo-700 text-[11px] font-semibold cursor-pointer"
                                  >
                                    下发 WAF 虚拟补丁拦截
                                  </button>
                                )}
                                {toolSet.has('fw_acl_block') && (
                                  <button
                                    type="button"
                                    disabled={connBusy}
                                    onClick={() => handleRunConnectorAction('network_device', 'fw_acl_block')}
                                    className="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 text-[11px] font-semibold cursor-pointer"
                                  >
                                    防火墙 ACL 策略收敛
                                  </button>
                                )}
                                {toolSet.has('iam_freeze') && (
                                  <button
                                    type="button"
                                    disabled={connBusy}
                                    onClick={() => handleRunConnectorAction('iam_pam', 'iam_freeze_user')}
                                    className="px-2.5 py-1 rounded-lg bg-purple-50 hover:bg-purple-100 border border-purple-200 text-purple-700 text-[11px] font-semibold cursor-pointer"
                                  >
                                    IAM 账号冻结 / 回收
                                  </button>
                                )}
                                {toolSet.has('fga_block') && (
                                  <button
                                    type="button"
                                    disabled={connBusy}
                                    onClick={() => handleRunConnectorAction('data_security', 'fga_block_export')}
                                    className="px-2.5 py-1 rounded-lg bg-teal-50 hover:bg-teal-100 border border-teal-200 text-teal-700 text-[11px] font-semibold cursor-pointer"
                                  >
                                    FGA 数据导出阻断
                                  </button>
                                )}
                                {toolSet.has('connector_dispatch') && (
                                  <button
                                    type="button"
                                    disabled={connBusy}
                                    onClick={() => handleRunConnectorAction()}
                                    className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-[11px] font-semibold cursor-pointer"
                                  >
                                    执行标准化连接器动作
                                  </button>
                                )}
                              </div>
                            </div>
                          );
                        })()}

                        <div>
                          <label className="block text-[11px] font-semibold text-slate-700 mb-1">
                            {curStage.key === 'test_fix'
                              ? '具体测试方案与验证结果回复 *'
                              : curStage.key === 'canary_release'
                              ? '灰度发布范围、变更观察与结论回复 *'
                              : curStage.key === 'verifying'
                              ? '验证测试结论（可结合上方扫描器 / EDR 结果） *'
                              : '本环节处置结论与反馈记录 *'}
                          </label>
                          <textarea
                            required
                            rows={2}
                            value={stageFeedback}
                            onChange={(e) => setStageFeedback(e.target.value)}
                            placeholder={
                              detail.item.domain_payload_json?.stage_plan?.[curStage.key]?.feedback_placeholder ||
                              (curStage.key === 'test_fix'
                                ? '填写具体测试方案、测试环境回归步骤、业务兼容性验证结果...'
                                : curStage.key === 'canary_release'
                                ? '填写灰度发布批次/范围、关联变更单审批情况及灰度监控结论...'
                                : curStage.key === 'verifying'
                                ? '填写自动化扫描器复扫结果或 EDR 核查结论...'
                                : `填写「${curStage.label}」的分析结论、修复方案或验收说明...`)
                            }
                            className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white text-xs focus:outline-none focus:border-blue-500"
                          />
                        </div>

                        <div className="flex items-center justify-end gap-2">
                          <button
                            type="submit"
                            disabled={stageSubmitting || !stageFeedback.trim()}
                            className="px-4 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer disabled:opacity-50"
                          >
                            {stageSubmitting
                              ? '提交中...'
                              : (curStage as any).isClose
                              ? '提交验收并正式关单'
                              : curStage.key === 'verifying' ? '发起复测' : '提交反馈并流转下一环节'}
                          </button>
                        </div>
                      </form>}

                      </>)}

                      {!mine && (
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <div className="font-bold text-slate-800">
                            管理员视角 · 编排处理进展与各环节结论总览
                          </div>
                          {roleView === 'admin' && onOpenPlaybooks && (
                            <button
                              type="button"
                              onClick={onOpenPlaybooks}
                              className="text-[11px] text-blue-700 hover:underline font-semibold cursor-pointer"
                            >
                              调整场景编排规则 →
                            </button>
                          )}
                        </div>
                        <div className="divide-y divide-slate-100 border border-slate-200 rounded-xl overflow-hidden">
                          {stages.map((st) => {
                            const rec = records[st.key];
                            const planEntry = detail.item.domain_payload_json?.stage_plan?.[st.key];
                            const isCurrent = next?.key === st.key && !terminal;
                            return (
                              <div
                                key={st.key}
                                className={`px-3.5 py-2.5 flex flex-wrap items-start justify-between gap-2 ${
                                  isCurrent ? 'bg-blue-50/40' : 'bg-white'
                                }`}
                              >
                                <div className="space-y-1 min-w-0 flex-1">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span className="font-semibold text-slate-900">{st.label}</span>
                                    {rec?.completed ? (
                                      <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">
                                        已完成 · 处理人：{rec.assignee}
                                      </span>
                                    ) : isCurrent ? (
                                      <span className="px-1.5 py-0.5 rounded bg-blue-100 text-blue-800 text-[10px] font-semibold">
                                        当前进行中 · {planEntry?.auto_dispatch !== false ? '自动派发：' : '待办：'}
                                        {planEntry?.assignee || detail.item.owner || '待指派'}
                                      </span>
                                    ) : (
                                      <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-500 text-[10px]">
                                        待流转 · 预设处理人：{planEntry?.assignee || '按编排角色分配'}
                                      </span>
                                    )}
                                    {planEntry?.dispatch_mode === 'oncall_role' && planEntry.role_code && (
                                      <span className="text-[11px] text-slate-500">责任角色 · {planEntry.role_code}</span>
                                    )}
                                    {planEntry?.tool_code && planEntry.tool_code !== 'none' && (
                                      <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-medium">
                                        工具：{Array.isArray(planEntry.tool_codes) && planEntry.tool_codes.length ? planEntry.tool_codes.join(', ') : planEntry.tool_code}
                                      </span>
                                    )}
                                    {planEntry?.condition_eval?.reasons?.length > 0 && (
                                      <span
                                        className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                                          planEntry.condition_eval.matched
                                            ? 'bg-purple-50 text-purple-700'
                                            : 'bg-amber-50 text-amber-700'
                                        }`}
                                      >
                                        条件：{planEntry.condition_eval.reasons[0]}
                                      </span>
                                    )}
                                    {rec?.change_ticket_no && (
                                      <span className="px-1.5 py-0.5 rounded bg-blue-50 text-blue-700 font-mono text-[10px] font-semibold">
                                        变更单：{rec.change_system} · {rec.change_ticket_no}
                                      </span>
                                    )}
                                  </div>
                                  {rec?.feedback ? (
                                    <div className="text-[11px] text-slate-700 bg-slate-50 px-2.5 py-1.5 rounded border border-slate-100">
                                      <span className="font-semibold text-slate-500">处理结论：</span>
                                      {rec.feedback}
                                    </div>
                                  ) : (
                                    <div className="text-[11px] text-slate-400">暂无结论反馈</div>
                                  )}
                                </div>
                                {rec?.updated_at && (
                                  <span className="text-[10px] text-slate-400 font-mono shrink-0">
                                    {new Date(rec.updated_at).toLocaleString('zh-CN')}
                                  </span>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>)}
                    </div>
                  );
                })()}
                {wsTab === 'overview' && (
                  <>
                    {/* 1. 事项概览 */}
                    <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200/80 space-y-1.5">
                      <div className="font-bold text-slate-800">1. 事项摘要与原生域上下文</div>
                      <p className="text-slate-600 leading-relaxed">{detail.item.summary || '暂无摘要说明'}</p>
                      {Object.keys(detail.item.domain_payload_json || {}).length > 0 && (
                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {Object.entries(detail.item.domain_payload_json).map(([k, v]) =>
                            v !== '' && v !== null && v !== undefined && typeof v !== 'object' ? (
                              <span key={k} className="px-2 py-0.5 rounded bg-white border border-slate-200 text-[11px] text-slate-700 font-mono">
                                {k}: {String(v)}
                              </span>
                            ) : null
                          )}
                        </div>
                      )}
                    </div>

                    {/* 2. 多维风险分析 */}
                    <div className="p-3.5 rounded-lg border border-slate-200 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-slate-800">2. 多维综合风险评分拆解（非单一 CVSS）</span>
                        <span className="font-mono font-bold text-blue-700">{detail.item.risk_score} / 100</span>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-[11px]">
                        {[
                          ['严重程度', detail.item.risk_factors_json?.severity_pts],
                          ['资产重要性', detail.item.risk_factors_json?.asset_criticality_pts],
                          ['暴露面可达性', detail.item.risk_factors_json?.exposure_pts],
                          ['利用证据', detail.item.risk_factors_json?.exploitability_pts],
                          ['数据敏感等级', detail.item.risk_factors_json?.data_sensitivity_pts],
                          ['防护缺口修正', detail.item.risk_factors_json?.defense_gap_pts],
                        ].map(([k, v]) => (
                          <div key={String(k)} className="px-2.5 py-1.5 rounded bg-slate-50 border border-slate-100 flex items-center justify-between">
                            <span className="text-slate-500">{k}</span>
                            <span className="font-mono font-bold text-slate-800">{v ?? '-'}</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* 3 & 4. 关联资产 & 关联业务系统 */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      <div className="p-3.5 rounded-lg border border-slate-200 space-y-1.5">
                        <div className="font-bold text-slate-800 flex items-center gap-1.5">
                          <Server className="w-3.5 h-3.5 text-blue-700" /> 3. 关联资产 ({detail.item.asset_refs_json?.length || 0})
                        </div>
                        {(detail.item.asset_refs_json || []).length === 0 ? (
                          <div className="text-slate-400 text-[11px]">暂未绑定具体主机/数据资产</div>
                        ) : (
                          detail.item.asset_refs_json.map((a, idx) => (
                            <div key={idx} className="text-[11px] text-slate-700 font-mono bg-slate-50 px-2 py-1 rounded">
                              {a.name || a.asset_uuid} {a.ip ? `(${a.ip}${a.port ? `:${a.port}` : ''})` : ''}
                            </div>
                          ))
                        )}
                      </div>
                      <div className="p-3.5 rounded-lg border border-slate-200 space-y-1.5">
                        <div className="font-bold text-slate-800 flex items-center gap-1.5">
                          <Shield className="w-3.5 h-3.5 text-blue-700" /> 4. 业务归属与 SLA
                        </div>
                        <div className="text-[11px] text-slate-600 space-y-1">
                          <div>业务系统：<strong className="text-slate-900">{detail.item.business_system}</strong></div>
                          <div>责任部门：<strong className="text-slate-900">{detail.item.department}</strong></div>
                          <div>SLA 截止：<span className="font-mono">{detail.item.sla_due_at ? new Date(detail.item.sla_due_at).toLocaleString('zh-CN') : '—'}</span></div>
                        </div>
                      </div>
                    </div>

                    {/* 关联/归并/升级链路 */}
                    {detail.links.length > 0 && (
                      <div className="p-3.5 rounded-lg border border-slate-200 space-y-2">
                        <div className="font-bold text-slate-800">跨域关联 / 归并 / 升级溯源 ({detail.links.length})</div>
                        {detail.links.map((lk) => (
                          <div key={lk.id} className="text-[11px] bg-slate-50 px-2.5 py-1.5 rounded flex items-center justify-between gap-2">
                            <span>
                              <span className="font-mono font-bold text-blue-700">{lk.source_item_no}</span>
                              <span className="mx-1.5 px-1.5 py-0.5 rounded bg-slate-200 text-slate-700 text-[10px]">{lk.relation_type}</span>
                              <span className="font-mono font-bold text-slate-800">{lk.target_item_no}</span>
                            </span>
                            <span className="text-slate-500 truncate">{lk.note}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                )}

                {wsTab === 'collab' && (
                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                    {/* Left: Real-time War Room Timeline */}
                    <div className={`${mine ? "lg:col-span-12" : "lg:col-span-7"} border border-slate-200 rounded-xl p-3.5 flex flex-col justify-between space-y-3`}>
                      <div className="space-y-3">
                        <div className="flex items-center justify-between">
                          <div className="font-bold text-slate-900 flex items-center gap-1.5">
                            <Activity className="w-4 h-4 text-blue-700" />
                            实时作战时间线
                          </div>
                          <span className="px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 text-[10px] font-semibold">
                            已同步 {detail.evidences.length} 条记录
                          </span>
                        </div>
                        <div className="space-y-2.5 max-h-[340px] overflow-y-auto pr-1">
                          {detail.evidences.length === 0 ? (
                            <div className="text-center py-8 text-slate-400 text-[11px]">暂无时间线记录，可在下方提交进展或推送战报</div>
                          ) : (
                            detail.evidences.map((ev, idx) => (
                              <div key={ev.id} className="relative pl-4 border-l-2 border-slate-200 pb-1">
                                <span
                                  className={`w-2.5 h-2.5 rounded-full absolute -left-[6px] top-1.5 ${
                                    ev.evidence_type === 'im_collab'
                                      ? 'bg-blue-600'
                                      : ev.verified_passed === true
                                      ? 'bg-emerald-600'
                                      : ev.evidence_type === 'action_log'
                                      ? 'bg-rose-500'
                                      : 'bg-slate-400'
                                  }`}
                                />
                                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200/70 space-y-1">
                                  <div className="flex items-center justify-between gap-2 text-[10px] text-slate-500">
                                    <span>
                                      {new Date(ev.created_at).toLocaleString('zh-CN')} · <strong className="text-slate-700">{ev.actor}</strong>
                                    </span>
                                    <span className="font-mono text-slate-400">#{detail.evidences.length - idx}</span>
                                  </div>
                                  <div className="font-semibold text-slate-900">{ev.title}</div>
                                  {ev.summary && <div className="text-[11px] text-slate-600">{ev.summary}</div>}
                                </div>
                              </div>
                            ))
                          )}
                        </div>
                      </div>
                      {(!mine || detail.assignment) && (<form onSubmit={handlePostTimelineNote} className="flex gap-2 pt-2 border-t border-slate-100">
                        <input
                          value={timelineInput}
                          onChange={(e) => setTimelineInput(e.target.value)}
                          placeholder="反馈应急处置进展并实时写入时间线..."
                          className="flex-1 px-3 py-1.5 rounded-lg border border-slate-200 text-xs focus:outline-none focus:border-blue-500"
                        />
                        <button
                          type="submit"
                          className="px-3.5 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
                        >
                          提交进展
                        </button>
                      </form>)}
                    </div>

                    {/* Right: One-Click IM War Group + Robot Webhook Config */}
                    {!mine && (<div className="lg:col-span-5 border border-slate-200 rounded-xl p-3.5 flex flex-col justify-between space-y-3">
                      <div className="space-y-3">
                        <div className="flex items-center justify-between">
                          <div className="font-bold text-slate-900 flex items-center gap-1.5">
                            <Users className="w-4 h-4 text-blue-700" />
                            应急战报（机器人推送）
                          </div>
                          <button
                            type="button"
                            onClick={() => setImConfigOpen((v) => !v)}
                            className="inline-flex items-center gap-1 text-[11px] font-semibold text-blue-700 hover:underline cursor-pointer"
                          >
                            <Settings className="w-3 h-3" /> 配置机器人 Webhook
                          </button>
                        </div>

                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1">
                            {(
                              [
                                ['feishu', '飞书'],
                                ['dingtalk', '钉钉'],
                                ['wecom', '企业微信'],
                              ] as const
                            ).map(([k, lbl]) => (
                              <button
                                key={k}
                                type="button"
                                onClick={() => setImPlatform(k)}
                                className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold cursor-pointer ${
                                  imPlatform === k
                                    ? 'bg-blue-700 text-white'
                                    : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                                }`}
                              >
                                {lbl}
                              </button>
                            ))}
                          </div>
                          <span className="text-[10px] text-slate-400">
                            {imConfig?.[imPlatform]?.webhook_url ? '已配置 Webhook' : '未配置 Webhook'}
                          </span>
                        </div>

                        {imConfigOpen && imConfig && (
                          <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 space-y-2 text-[11px]">
                            <div>
                              <label className="block text-[10px] text-slate-500 mb-0.5">
                                {imPlatform === 'feishu' ? '飞书' : imPlatform === 'dingtalk' ? '钉钉' : '企业微信'} 机器人 Webhook URL
                              </label>
                              <input
                                value={imConfig[imPlatform].webhook_url}
                                onChange={(e) =>
                                  setImConfig({
                                    ...imConfig,
                                    [imPlatform]: { ...imConfig[imPlatform], webhook_url: e.target.value },
                                  })
                                }
                                placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..."
                                className="w-full px-2 py-1 rounded border border-slate-200 bg-white font-mono text-[10px]"
                              />
                            </div>
                            <div className="grid grid-cols-2 gap-1.5">
                              <input
                                value={imConfig[imPlatform].app_id}
                                onChange={(e) =>
                                  setImConfig({
                                    ...imConfig,
                                    [imPlatform]: { ...imConfig[imPlatform], app_id: e.target.value },
                                  })
                                }
                                placeholder="AppID (可选)"
                                className="px-2 py-1 rounded border border-slate-200 bg-white text-[10px]"
                              />
                              <input
                                type="password"
                                value={imConfig[imPlatform].app_secret}
                                onChange={(e) =>
                                  setImConfig({
                                    ...imConfig,
                                    [imPlatform]: { ...imConfig[imPlatform], app_secret: e.target.value },
                                  })
                                }
                                placeholder="AppSecret (可选)"
                                className="px-2 py-1 rounded border border-slate-200 bg-white text-[10px]"
                              />
                            </div>
                            <button
                              type="button"
                              disabled={imBusy}
                              onClick={handleSaveImConfig}
                              className="w-full py-1 rounded bg-slate-900 text-white font-semibold cursor-pointer"
                            >
                              保存 Webhook 配置
                            </button>
                          </div>
                        )}

                        <div className="space-y-1.5">
                          <div className="text-[11px] text-slate-500">
                            勾选战报中列出的协同人员（按组织角色 · 已选 {imMembers.length} 人）：
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {(directory?.staff || []).filter(st => st.status === 'active').map((st) => {
                              const picked = imMembers.includes(st.display_name);
                              return (
                                <button
                                  key={st.id}
                                  type="button"
                                  onClick={() =>
                                    setImMembers((prev) =>
                                      picked ? prev.filter((x) => x !== st.display_name) : [...prev, st.display_name]
                                    )
                                  }
                                  className={`px-2 py-1 rounded-lg border text-[11px] font-medium cursor-pointer ${
                                    picked
                                      ? 'bg-blue-50 border-blue-300 text-blue-800'
                                      : 'bg-white border-slate-200 text-slate-500 hover:bg-slate-50'
                                  }`}
                                >
                                  {st.display_name} <span className="text-[10px] opacity-70">{st.role_codes_json?.[0] || st.org_unit_code}</span>
                                </button>
                              );
                            })}
                          </div>
                        </div>
                      </div>

                      <button
                        type="button"
                        disabled={imBusy}
                        onClick={handleLaunchImGroup}
                        className="w-full py-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-bold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                      >
                        <Send className="w-3.5 h-3.5" />
                        {imBusy
                          ? '推送中...'
                          : `向 ${imPlatform === 'feishu' ? '飞书' : imPlatform === 'dingtalk' ? '钉钉' : '企业微信'} 机器人推送战报`}
                      </button>
                    </div>)}
                  </div>
                )}

              </div>
            </div>
          )}
        </div>
      </div>

      {/* Create Work Item Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden text-xs">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
              <div className="font-bold text-sm text-slate-900 flex items-center gap-1.5">
                <Wrench className="w-4 h-4 text-blue-700" /> 登记统一安全运营事项
              </div>
              <button onClick={() => setCreateOpen(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateItem} className="p-4 space-y-3">
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 mb-1">事项标题 *</label>
                <input
                  required
                  value={newForm.title}
                  onChange={(e) => setNewForm({ ...newForm, title: e.target.value })}
                  placeholder="例如：核心网关 WAF 防护策略误报激增需调优"
                  className="w-full px-3 py-1.5 rounded-lg border border-slate-200"
                />
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">安全业务域</label>
                  <select
                    value={newForm.domain}
                    onChange={(e) => {
                      const d = e.target.value as OrchDomain;
                      const defaultType: Record<OrchDomain, OrchItemType> = {
                        risk_governance: 'risk_item',
                        security_incident: 'security_incident',
                        rule_protection: 'protection_finding',
                        data_security: 'data_security_finding',
                      };
                      setNewForm({ ...newForm, domain: d, item_type: defaultType[d] });
                    }}
                    className="w-full px-2 py-1.5 rounded-lg border border-slate-200 bg-white"
                  >
                    <option value="risk_governance">风险治理</option>
                    <option value="security_incident">安全事件</option>
                    <option value="rule_protection">规则防护</option>
                    <option value="data_security">数据安全</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">事项类型</label>
                  <select
                    value={newForm.item_type}
                    onChange={(e) => setNewForm({ ...newForm, item_type: e.target.value as OrchItemType })}
                    className="w-full px-2 py-1.5 rounded-lg border border-slate-200 bg-white"
                  >
                    <option value="risk_item">风险治理事项</option>
                    <option value="security_incident">安全事件</option>
                    <option value="detection_finding">检测发现</option>
                    <option value="protection_finding">防护异常</option>
                    <option value="data_security_finding">数据安全风险</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 mb-1">风险等级</label>
                  <select
                    value={newForm.severity}
                    onChange={(e) => setNewForm({ ...newForm, severity: e.target.value as any })}
                    className="w-full px-2 py-1.5 rounded-lg border border-slate-200 bg-white"
                  >
                    <option value="critical">严重</option>
                    <option value="high">高危</option>
                    <option value="medium">中危</option>
                    <option value="low">低危</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-3 gap-2">
                <input
                  value={newForm.business_system}
                  onChange={(e) => setNewForm({ ...newForm, business_system: e.target.value })}
                  placeholder="业务系统"
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
                <input
                  value={newForm.department}
                  onChange={(e) => setNewForm({ ...newForm, department: e.target.value })}
                  placeholder="责任部门"
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
                <input
                  value={newForm.owner}
                  onChange={(e) => setNewForm({ ...newForm, owner: e.target.value })}
                  placeholder="责任人"
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200"
                />
              </div>
              <textarea
                rows={3}
                value={newForm.summary}
                onChange={(e) => setNewForm({ ...newForm, summary: e.target.value })}
                placeholder="事项详细说明..."
                className="w-full px-3 py-1.5 rounded-lg border border-slate-200"
              />
              <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setCreateOpen(false)}
                  className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white font-semibold cursor-pointer"
                >
                  提交登记
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
