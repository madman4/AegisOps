// Read-only comparison of workbench queues, dispatcher state and authoritative sources.
import assert from 'node:assert/strict';
import { pool } from '../server/db.js';
import { listWorkItems, CLOSED_STATUSES } from '../server/services/orchestrationEngine.js';

const client = await pool.connect();
try {
  await client.query('BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
  const query = async sql => (await client.query(sql)).rows;
  let total = 0;
  for (const bucket of ['daily', 'emergency', 'history']) {
    const list = await listWorkItems(client, {bucket});
    const counts = list.category_counts;
    assert.equal(counts.all, counts.intel + counts.netsec + counts.datasec);
    for (const event_category of ['intel','netsec','datasec']) {
      const filtered = await listWorkItems(client, {bucket,event_category});
      assert.equal(filtered.total, counts[event_category]);
      assert.ok(filtered.items.every(row => row.event_category === event_category));
    }
    total += list.total;
    console.log(bucket, counts);
  }
  assert.equal(total, (await query('SELECT count(*)::int n FROM soc_work_items'))[0].n);
  const {rows:[stats]} = await client.query(`
    WITH active AS (
      SELECT w.*,domain_payload_json->>'orchestrated_workflow_id' wf,
        (SELECT count(*) FROM orch_tasks t WHERE t.work_item_id=w.id AND t.task_type='stage_dispatch' AND t.status='pending') pending
      FROM soc_work_items w WHERE status<>ALL($1::text[])
    )
    SELECT count(*)::int active,
      count(*) FILTER(WHERE wf IS NULL)::int unbound,
      count(*) FILTER(WHERE wf IS NOT NULL AND NOT EXISTS(SELECT 1 FROM orch_workflows o WHERE o.id=wf))::int old_template,
      count(*) FILTER(WHERE pending>1)::int duplicate_dispatch,
      count(*) FILTER(WHERE pending=1)::int single_dispatch,
      count(*) FILTER(WHERE sla_due_at<NOW())::int overdue,
      count(*) FILTER(WHERE is_overdue)::int stored_overdue,
      count(*) FILTER(WHERE domain_payload_json ? 'stage_records')::int started
    FROM active`,[[...CLOSED_STATUSES]]);
  console.log(stats);
  console.log((await query(`SELECT count(*)::int active_staff, count(u.id)::int linked_accounts
    FROM orch_staff s LEFT JOIN users u ON s.username=u.username AND u.status='ACTIVE'
    WHERE s.status='active'`))[0]);
  const conflicts = await query(`
    SELECT w.item_no,w.source_ref_type,w.status,i.status AS source_status
    FROM soc_work_items w JOIN incidents i ON w.source_ref_type='soar_incident' AND i.id::text=w.source_ref_id
    WHERE w.status='closed' AND i.status<>'closed'
    UNION ALL
    SELECT w.item_no,w.source_ref_type,w.status,e.status
    FROM soc_work_items w JOIN security_events e ON w.source_ref_type='security_event' AND e.id=w.source_ref_id
    WHERE w.status='closed' AND e.status NOT IN ('closed','resolved')
    UNION ALL
    SELECT w.item_no,w.source_ref_type,w.status,d.status
    FROM soc_work_items w JOIN dsc_risk_events d ON w.source_ref_type='dsc_risk_event' AND d.id=w.source_ref_id
    WHERE w.status='closed' AND d.status NOT IN ('closed','resolved')`);
  console.table(conflicts);
} finally {
  await client.query('ROLLBACK');
  client.release();
  await pool.end();
}
