// Run inside the backend container with node --input-type=module -
// Use only session-local tables. A missing fixture must fail instead of falling back to public.
import assert from 'node:assert/strict';
import {pool} from './server/db.js';
import {createWorkItem, submitWorkItemStageFeedback, addWorkItemEvidence, syncWorkItemsFromDomains, listWorkItems, getOrchestrationOverview, mergeWorkItems, transitionWorkItemStatus} from './server/services/orchestrationEngine.js';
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
    'unified_alerts','incidents','defense_rules','acl_audit_alerts','dsc_risk_events','unified_assets','dsc_baselines','vulnerabilities'
  ]) await db.query(`CREATE TEMP TABLE ${table} (LIKE public.${table} INCLUDING ALL)`);
  await ensureDefaultWorkflows(db);
  const created = await createWorkItem(db,{title:'验收',domain:'data_security',item_type:'data_security_finding'});
  const {id} = created;
  assert.equal(created.domain_payload_json.orchestrated_workflow_id,'wf_datasec_6step');
  assert.equal(created.owner,'王芳');
  await assert.rejects(batchExecuteWorkflow(db,'wf_netsec_6step',{work_item_ids:[id]}),{status:409});
  const stage = (stage_key, change_ticket_no) => submitWorkItemStageFeedback(db,id,
    {stage_key,feedback:'测试反馈',change_ticket_no},stage_key === 'test_fix' ? 'yuhao' : 'wangfang');
  const evidence = verified_passed => addWorkItemEvidence(db,id,{title:'复测报告',summary:'测试证据',evidence_type:'verification',verified_passed},'wangfang');
  const dispatch = () => batchExecuteWorkflow(db,'wf_datasec_6step',{work_item_ids:[id,id]});
  await dispatch();
  await dispatch();
  const pending = async () => (await db.query("SELECT * FROM orch_tasks WHERE status='pending' AND task_type='stage_dispatch'")).rows;
  assert.equal((await pending()).length,1);
  await assert.rejects(stage('closed'),{status:409});
  await assert.rejects(transitionWorkItemStatus(db,id,{status:'closed'}),{status:409});
  await assert.rejects(evidence(true),{status:403});
  await stage('confirm_scope');
  await stage('design_fix');
  await stage('test_fix');
  await assert.rejects(stage('canary_release'),{status:409});
  await stage('canary_release','QA-DS');
  assert.equal((await stage('verifying')).item.verification_status,'pending');
  await evidence(false);
  await assert.rejects(stage('closed'),{status:409});
  await evidence(true);
  assert.equal((await stage('closed')).item.status,'closed');
  assert.equal((await pending()).length,0);
  console.log('PASS 重复分派、阶段顺序、失败复测、通过后关单');
  const item = await createWorkItem(db,{title:'编排验收'});
  const original = (await db.query("SELECT nodes_json FROM orch_workflows WHERE id='wf_netsec_6step'")).rows[0].nodes_json;
  const run = async nodes => {
    await db.query("UPDATE orch_workflows SET nodes_json=$1 WHERE id='wf_netsec_6step'",[JSON.stringify(nodes)]);
    return executeWorkflowRun(db,'wf_netsec_6step',{work_item_id:item.id});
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
  await db.query("UPDATE orch_workflows SET nodes_json=$1 WHERE id='wf_netsec_6step'",[JSON.stringify(original)]);
  await getUnifiedOrchMetrics(db);
  console.log('PASS 人工任务暂停、双人审批、重复审批拒绝、无执行器阻断、度量查询');
  await db.query(`INSERT INTO attack_surface_findings (id,category,source_type,title,status,severity,asset_name)
    SELECT 'test-'||i,'port_acl','manual_upload','测试端口'||i,'open','high','验收资产'||i FROM generate_series(1,65) i`);
  await recalculateUnifiedRisks(db);
  assert.equal((await db.query("SELECT * FROM unified_risks WHERE risk_type='port_exposure'")).rows.length,65);
  for (let i=0;i<2;i++) {
    const sync = await syncWorkItemsFromDomains(db);
    assert.deepEqual(sync.failures,[]);
    const page = await listWorkItems(db,{limit:10,offset:10});
    assert.equal(page.total,67);
    assert.equal(page.items.length,10);
    assert.equal((await pending()).length,66);
    assert.equal((await listWorkItems(db,{mine:true,username:'chenjie',bucket:'daily'})).total,66);
    assert.equal((await db.query("SELECT * FROM soc_work_items WHERE source_ref_type='unified_risk'")).rows.length,65);
  }
  const {rows:[risk]} = await db.query("SELECT * FROM unified_risks LIMIT 1");
  const {rows:[wi]} = await db.query("SELECT id FROM soc_work_items WHERE source_ref_id=$1",[risk.risk_id]);
  const actors = {confirm_scope:'chenjie',design_fix:'zhangwei',test_fix:'yuhao',canary_release:'liming',verifying:'zhangwei',closed:'zhangwei'};
  const feedback = stage_key => submitWorkItemStageFeedback(db,wi.id,{stage_key,feedback:'反馈',change_ticket_no:'QA-1'},actors[stage_key]);
  for (const key of ['confirm_scope','design_fix','test_fix','canary_release','verifying']) await feedback(key);
  const verifyRisk = () => addWorkItemEvidence(db,wi.id,{title:'报告',summary:'复测依据',verified_passed:true,evidence_type:'verification'},'zhangwei');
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
  console.log('PASS 65 条发现分类、重复同步、分页、处置阶段保留、来源状态核查、风险回写');
  await db.query(`INSERT INTO incidents
    (id,tenant_id,incident_no,title,summary,severity,status,commander,trigger_source,linked_rule_ids,battle_report_snapshot,battle_report_revision)
    VALUES (gen_random_uuid(),gen_random_uuid(),'QA-SOAR','QA 事件','','high','remediating','test','manual','[]','{}',0)`);
  await db.query("INSERT INTO dsc_risk_events(id,event_type,severity,asset_name,status) VALUES ('qa-dsc','数据批量导出','high','qa','open')");
  await db.query("INSERT INTO security_events(id,event_no,title,status) VALUES ('qa-event','QA-1','QA 事件','open')");
  await db.query("INSERT INTO vulnerabilities(cve_id,title,severity,published_date,updated_date,is_kev) VALUES ('QA-intel','情报验收','HIGH','2026-01-01','2026-01-01',1)");
  assert.deepEqual((await syncWorkItemsFromDomains(db)).failures,[]);
  const daily = await listWorkItems(db,{bucket:'daily'});
  const emergency = await listWorkItems(db,{bucket:'emergency'});
  const history = await listWorkItems(db,{bucket:'history'});
  const overview = await getOrchestrationOverview(db);
  assert.deepEqual(overview.bucket_counts,{daily:daily.total,emergency:emergency.total,history:history.total});
  assert.deepEqual(daily.category_counts,{all:68,netsec:67,datasec:1,intel:0});
  assert.equal(emergency.total,1);
  assert.equal(history.total,2);
  const empty = await listWorkItems(db,{bucket:'daily',event_category:'netsec',q:'数据批量导出'});
  assert.equal(empty.total,0);
  assert.equal(empty.category_counts.datasec,1);
  const incident = daily.items.find(row=>row.source_ref_type==='soar_incident');
  assert.equal(incident.domain_payload_json.source_status,'remediating');
  const handle = (key,actor=actors[key]) => submitWorkItemStageFeedback(db,incident.id,
    {stage_key:key,feedback:'已处置',change_ticket_no:'QA-2'},actor);
  await assert.rejects(handle('confirm_scope','wangfang'),{status:403});
  for (const key of ['confirm_scope','design_fix','test_fix','canary_release','verifying']) {
    const queue = await listWorkItems(db,{mine:true,username:actors[key],bucket:'daily',q:'QA 事件'});
    assert.ok(queue.items.some(row=>row.id===incident.id));
    await handle(key);
    await assert.rejects(handle(key),{status:409});
  }
  await addWorkItemEvidence(db,incident.id,{title:'复测',summary:'通过',verified_passed:true,evidence_type:'verification'},'zhangwei');
  await assert.rejects(handle('closed'),{status:409});
  await db.query("UPDATE incidents SET status='closed'");
  await syncWorkItemsFromDomains(db);
  assert.equal((await handle('closed')).item.status,'closed');
  assert.ok((await listWorkItems(db,{bucket:'history',mine:true,username:'chenjie'})).items.some(row=>row.id===incident.id));
  const data = daily.items.find(row=>row.source_ref_type==='dsc_risk_event');
  const event = daily.items.find(row=>row.source_ref_type==='security_event');
  for (const source of [data,event]) {
    const actor = key => source === data && key !== 'test_fix' ? 'wangfang' : actors[key];
    const submit = key => submitWorkItemStageFeedback(db,source.id,
      {stage_key:key,feedback:'事件处置记录',change_ticket_no:'QA-3'},actor(key));
    for (const key of ['confirm_scope','design_fix','test_fix','canary_release','verifying']) await submit(key);
    await addWorkItemEvidence(db,source.id,{title:'复测',summary:'通过',verified_passed:true,evidence_type:'verification'},actor('verifying'));
    await assert.rejects(submit('closed'),{status:409});
    if (source === data) await db.query("UPDATE dsc_risk_events SET status='resolved'");
    else await db.query("UPDATE security_events SET status='closed'");
    await syncWorkItemsFromDomains(db);
    assert.equal((await submit('closed')).item.status,'closed');
  }
  await db.query("INSERT INTO security_events(id,event_no,title,status) VALUES ('qa-cancel','QA-2','提前结束','open')");
  await syncWorkItemsFromDomains(db);
  await db.query("UPDATE security_events SET status='closed' WHERE id='qa-cancel'");
  await syncWorkItemsFromDomains(db);
  const cancelled = (await listWorkItems(db,{bucket:'history',q:'提前结束'})).items[0];
  assert.equal(cancelled.status,'closed');
  assert.equal(cancelled.open_task_count,0);
  const terminal = [incident.id,data.id,event.id];
  assert.equal((await db.query("SELECT count(*)::int n FROM soc_work_items WHERE id=ANY($1) AND status='closed'",[terminal])).rows[0].n,3);
  assert.ok(!(await pending()).some(row=>terminal.includes(row.work_item_id)));
  const duplicate = await createWorkItem(db,{title:'归并验收'});
  await mergeWorkItems(db,{target_id:item.id,source_ids:[duplicate.id]});
  assert.ok(!(await pending()).some(row=>row.work_item_id===duplicate.id));
  console.log('PASS 三类事件、分类与分页、跨角色交接、越权/重复提交、SOAR 关单前置、个人归档和任务清理');
} finally {
  client.release(true);
  await pool.end();
}
