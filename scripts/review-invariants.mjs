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
const { submitWorkItemStageFeedback, assignedStage, addWorkItemEvidence, listWorkItems, getWorkItemDetail } = await import('../server/services/orchestrationEngine.js');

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
  if (sql.includes('FROM orch_staff')) return { rows: params[0] === 'tester' ? [{
    display_name:'验收人员', unique_name:true, role_codes_json:['VERIFY']
  }] : [] };
  if (sql.includes('SELECT * FROM soc_work_items')) return {rows:[{
    id:'wi', owner:'验收人员', item_type:'risk_item', status:'canary_release', verification_status:'pending',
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
await submitWorkItemStageFeedback(pool,'wi',{stage_key:'verifying',assignee:'其他人员',feedback:'准备复测'},'tester');
const update = calls.find(c=>c.sql.includes('UPDATE soc_work_items'));
check('仅进入复测环节不能算验证通过', !!update && update.params[4]!=='passed');

const record = JSON.parse(update.params[3]).stage_records.verifying;
check('按登录账号记录真实处理人', record.assignee === '验收人员' && record.updated_by === 'tester');
const member = { display_name:'甲', unique_name:true, role_codes_json:['VERIFY'] };
const plan = { dispatch_mode:'fixed', assignee:'乙', role_code:'VERIFY' };
const item = { status:'open', owner:'甲', domain_payload_json:{
  ordered_stages:[{key:'review'}, {key:'next'}], stage_plan:{review:plan, next:{assignee:'乙'}}
}};
check('固定指派不允许同角色代办', !assignedStage(item,member));
plan.assignee = '甲';
check('固定指派只匹配唯一姓名', assignedStage(item,member)?.key === 'review' && !assignedStage(item,{...member,unique_name:false}));
plan.dispatch_mode = 'oncall_role';
plan.assignee = '乙';
check('角色指派允许同角色成员办理', assignedStage(item,member)?.role === 'VERIFY');
check('其他角色和未关联账号不可办理', !assignedStage(item,{...member,role_codes_json:[]}) && !assignedStage(item,null));
item.domain_payload_json.stage_records = { review:{completed:true} };
check('流转后上一环节处理人失去办理权', !assignedStage(item,member));
item.status = 'closed';
check('归档事项不可再办理', !assignedStage(item,{...member,display_name:'乙'}));
check('未绑定账号无待办', (await listWorkItems(pool,{mine:true,username:'unknown'})).unlinked);
for (const [label, action] of [
  ['反馈', () => submitWorkItemStageFeedback(pool,'wi',{stage_key:'verifying',feedback:'准备复测'},'admin')],
  ['复测', () => addWorkItemEvidence(pool,'wi',{verified_passed:true,evidence_type:'verification'},'admin')],
]) {
  calls.length = 0;
  const status = await action().then(() => 200, error => error.status);
  check('未指派管理员不能代交' + label, status === 403 && calls.at(-1).sql === 'ROLLBACK');
}

calls.length = 0;
const denied = await getWorkItemDetail(pool,'wi','unknown').then(() => false, e => e.status === 403);
check('未指派账号在自动编排前被拒绝', denied && calls.length === 2);

const { executeStandardConnectorAction } = await import('../server/services/standardConnectorAdapter.js');
calls.length = 0;
const scan = await executeStandardConnectorAction(pool, {
  work_item_id:'wi', connector_category:'security_device', action_code:'scanner_vuln_rescan',
});
const scanLog = calls.find(c => c.sql.includes('INSERT INTO soc_work_item_evidences'));
check('未接入扫描器时不报告成功、不产生复测通过证据', !scan.ok && scan.status === 'blocked' && scanLog?.params[4] === null);
