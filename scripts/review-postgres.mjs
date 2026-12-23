// Run inside the backend container with node --input-type=module -
// Use only session-local tables. A missing fixture must fail instead of falling back to public.
import assert from 'node:assert/strict';
import {pool} from './server/db.js';
import {createWorkItem, submitWorkItemStageFeedback, addWorkItemEvidence, syncWorkItemsFromDomains, listWorkItems, transitionWorkItemStatus} from './server/services/orchestrationEngine.js';
import {ensureDefaultWorkflows, batchExecuteWorkflow, executeWorkflowRun, resumeWorkflowRun, getUnifiedOrchMetrics} from './server/services/workflowDispatchEngine.js';
import {recalculateUnifiedRisks} from './server/services/riskEngine.js';
const client = await pool.connect();
let queue = Promise.resolve();
const query = (...args) => {
  const result = queue.then(() => client.query(...args));
  queue = result.catch(() => {});
  return result;
};
const db = {query, connect: async () => ({query:db.query,release(){}})};
try {
  await db.query('SET search_path TO pg_temp');
  for (const table of [
    'soc_work_items','soc_work_item_links','soc_work_item_evidences','orch_tasks','orch_org_units','orch_staff','orch_roles',
    'orch_oncall_schedules','orch_workflows','orch_workflow_runs','approval_records','workflow_action_runs',
    'platform_audit_logs','unified_risks','sec_dept_tickets','attack_surface_findings','security_events',
    'unified_alerts','incidents','defense_rules','acl_audit_alerts','dsc_risk_events','unified_assets','dsc_baselines'
  ]) await db.query(`CREATE TEMP TABLE ${table} (LIKE public.${table} INCLUDING ALL)`);
  await ensureDefaultWorkflows(db);
  const {id} = await createWorkItem(db,{title:'验收',domain:'data_security',item_type:'data_security_finding'});
  const stage = stage_key => submitWorkItemStageFeedback(db,id,{stage_key,assignee:'验收人员',feedback:'测试反馈'});
  const evidence = verified_passed => addWorkItemEvidence(db,id,{title:'复测报告',summary:'测试证据',evidence_type:'verification',verified_passed});
  const dispatch = () => batchExecuteWorkflow(db,'wf_std_6step',{work_item_ids:[id,id]});
  await dispatch();
  await dispatch();
  const pending = async () => (await db.query("SELECT * FROM orch_tasks WHERE status='pending' AND task_type='stage_dispatch'")).rows;
  assert.equal((await pending()).length,1);
  await assert.rejects(stage('closed'),{status:409});
  await assert.rejects(transitionWorkItemStatus(db,id,{status:'closed'}),{status:409});
  await assert.rejects(evidence(true),{status:409});
  await stage('confirm_truth');
  await stage('stop_bleeding');
  assert.equal((await stage('verifying')).item.verification_status,'pending');
  await evidence(false);
  await assert.rejects(stage('closed'),{status:409});
  await evidence(true);
  assert.equal((await stage('closed')).item.status,'closed');
  assert.equal((await pending()).length,0);
  console.log('PASS 重复分派、阶段顺序、失败复测、通过后关单');
  const item = await createWorkItem(db,{title:'编排验收'});
  const run = async nodes => {
    await db.query("UPDATE orch_workflows SET nodes_json=$1 WHERE id='wf_std_6step'",[JSON.stringify(nodes)]);
    return executeWorkflowRun(db,'wf_std_6step',{work_item_id:item.id});
  };
  const human={id:'one',category:'human',label:'人工审核',risk_level:'R1'};
  const action={id:'two',category:'action',label:'高风险动作',risk_level:'R4'};
  const r = await run([human,action,human]);
  assert.equal(r.status,'waiting_task');
  await assert.rejects(resumeWorkflowRun(db,r.id),{status:409});
  await db.query("UPDATE orch_tasks SET status='completed' WHERE id=$1",[r.node_logs_json[0].task_id]);
  assert.equal((await resumeWorkflowRun(db,r.id)).status,'waiting_approval');
  assert.equal((await resumeWorkflowRun(db,r.id,'alice')).status,'waiting_approval');
  await assert.rejects(resumeWorkflowRun(db,r.id,'alice'),{status:409});
  const blocked = await resumeWorkflowRun(db,r.id,'bob');
  assert.equal(blocked.status,'blocked');
  assert.equal(blocked.node_logs_json.length,2);
  assert.equal((await run([{...action,risk_level:'R1'}])).status,'blocked');
  await getUnifiedOrchMetrics(db);
  console.log('PASS 人工任务暂停、双人审批、重复审批拒绝、无执行器阻断、度量查询');
  await db.query(`INSERT INTO attack_surface_findings (id,category,source_type,title,status,severity,asset_name)
    SELECT 'test-'||i,'port_acl','manual_upload','测试端口'||i,'open','high','验收资产'||i FROM generate_series(1,60) i`);
  await recalculateUnifiedRisks(db);
  assert.equal((await db.query("SELECT * FROM unified_risks WHERE risk_type='port_exposure'")).rows.length,60);
  for (let i=0;i<2;i++) {
    const sync = await syncWorkItemsFromDomains(db);
    assert.deepEqual(sync.failures,[]);
    const page = await listWorkItems(db,{limit:10,offset:10});
    assert.equal(page.total,62);
    assert.equal(page.items.length,10);
    assert.equal((await db.query("SELECT * FROM soc_work_items WHERE source_ref_type='unified_risk'")).rows.length,60);
  }
  const {rows:[risk]} = await db.query("SELECT * FROM unified_risks LIMIT 1");
  const {rows:[wi]} = await db.query("SELECT id FROM soc_work_items WHERE source_ref_id=$1",[risk.risk_id]);
  const feedback = stage_key => submitWorkItemStageFeedback(db,wi.id,{stage_key,assignee:'验收人员',feedback:'反馈',change_ticket_no:'QA-1'});
  for (const key of ['confirm_scope','design_fix','test_fix','canary_release','verifying']) await feedback(key);
  const verifyRisk = () => addWorkItemEvidence(db,wi.id,{title:'报告',summary:'复测依据',verified_passed:true,evidence_type:'verification'});
  await syncWorkItemsFromDomains(db);
  await assert.rejects(verifyRisk(),{status:409});
  await assert.rejects(feedback('closed'),{status:409});
  await db.query("UPDATE attack_surface_findings SET status='fixed' WHERE id=$1",[risk.source_ref_id]);
  await recalculateUnifiedRisks(db);
  await verifyRisk();
  await feedback('closed');
  const {rows:[result]} = await db.query("SELECT * FROM unified_risks WHERE risk_id=$1",[risk.risk_id]);
  assert.equal(result.status,'closed');
  assert.equal(result.verification_evidence_json.work_item_id,wi.id);
  console.log('PASS 60 条发现分类、重复同步、分页、处置阶段保留、来源状态核查、风险回写');
} finally {
  client.release(true);
  await pool.end();
}
