// Offline product acceptance checks. Capture SQL arguments without a DB or external services.
import { registerHooks } from 'node:module';
// Stub the transitive database singleton as well as injecting the fake pool.
const dbUrl = new URL('../server/db.js', import.meta.url).href;
registerHooks({
  load(url, context, next) {
    if (url === dbUrl) return {format:'module', shortCircuit:true, source:'export const pool = Object.freeze({});'};
    return next(url, context);
  }
});
const { executeWorkflowRun, resumeWorkflowRun } = await import('../server/services/workflowDispatchEngine.js');
const { submitWorkItemStageFeedback } = await import('../server/services/orchestrationEngine.js');

const calls = [];
const first = {id:'a', category:'action', node_type:'notify', label:'通知', risk_level:'R1'};
const next = {id:'b', category:'action', node_type:'approval', label:'第二次审批', risk_level:'R4'};
const workflow = {id:'wf', version:1, status:'published', nodes_json:[first]};
const pool = {async connect() {return this;}, release() {}, async query(sql, params = []) {
  calls.push({sql, params});
  if (sql.includes('SELECT * FROM orch_workflows')) return {rows:[workflow]};
  if (sql.includes('SELECT * FROM orch_workflow_runs')) return {rows:[{
    id:'run', workflow_id:'wf', current_node_id:'a', status:'waiting_approval',
    node_logs_json:[{node_id:'a', status:'waiting_approval', approval_id:'approval', action_run_id:'action'}],
  }]};
  if (sql.includes('SELECT * FROM approval_records')) return {rows:[{
    id:'approval', action_risk_level:'R3', params_snapshot_json:{node_id:'a'},
  }]};
  if (sql.includes('SELECT * FROM soc_work_items')) return {rows:[{
    id:'wi', item_type:'risk_item', status:'canary_release', verification_status:'pending',
    domain_payload_json:{stage_records:Object.fromEntries(['confirm_scope','design_fix','test_fix','canary_release'].map(key=>[key,{completed:true}]))},
  }]};
  return {rows:[]};
}};
function check(description, ok) {
  console.log(ok ? 'PASS' : 'FAIL', description);
  if (!ok) process.exitCode = 1;
}
await executeWorkflowRun(pool,'wf',{work_item_id:'wi'});
const action = calls.find(c=>c.sql.includes('INSERT INTO workflow_action_runs'));
const run = calls.find(c=>c.sql.includes('INSERT INTO orch_workflow_runs'));
check('无连接器不能报告流程成功或动作已验证', !!run && run.params[6] !== 'succeeded' &&
  !action?.params.some(v=>String(v).includes('"verified":true')));
calls.length=0;
workflow.nodes_json = [{...first,risk_level:'R3'},next];
await resumeWorkflowRun(pool,'run');
const resume = calls.find(c=>c.sql.includes('UPDATE orch_workflow_runs'));
check('恢复后不能跳过第二个 R4 审批', !!resume && resume.params[2] === 'blocked' && !JSON.parse(resume.params[1]).some(n=>n.node_id==='b' && n.status==='succeeded'));
calls.length=0;
await submitWorkItemStageFeedback(pool,'wi',{stage_key:'verifying',assignee:'验收人员',feedback:'准备复测'});
const update = calls.find(c=>c.sql.includes('UPDATE soc_work_items'));
check('仅进入复测环节不能算验证通过', !!update && update.params[4]!=='passed');
