import { resolveRiskWorkItem, listWorkItems } from '../server/services/orchestrationEngine.js';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { columns, inventoryFields, mapInventory, readInventory, riskLookup } from '../src/utils/assetInventory.ts';
import { inventoryDetails, inventoryValues, saveInventory } from '../server/services/assetInventory.js';

const csv = new File(['\uFEFF主机名,服务器IP,"操作系统\n账号",备注,其他\r\nnode,,ops,"中文,多行\n备注",x'], 'test.csv');
const parsed = await readInventory('hosts', csv);
assert.deepEqual(parsed.rows, [{ hostname:'node',ip_address:'',os_account:'ops',notes:'中文,多行\n备注' }]);
assert.deepEqual(parsed.ignored, ['其他']);
assert.throws(() => mapInventory('hosts',[['主机名','hostname'], ['a','b']]), /重复/);
assert.throws(() => mapInventory('websites',[['主机名'], ['a']]), /未识别/);
assert.throws(() => inventoryValues('unknown',{},true), /未知/);
assert.throws(() => inventoryValues('databases',{port:'65536'},true), /端口/);
assert.equal(inventoryValues('databases',{name:'a'},true).values.port, null);
const lookup = riskLookup([
  {risk_id:'1',asset_uuid:'abc',asset_name:'old'},
  {risk_id:'2',asset_uuid:'',asset_name:'NODE'},
  {risk_id:'3',asset_uuid:'other',asset_name:'node'},
]);
assert.deepEqual(lookup({hostname:'node',asset_uuid:'abc'},{}).map(r => r.risk_id), ['1','2']);

const examples = {};
for (const [kind, schema] of Object.entries(columns)) {
  const expected = Object.fromEntries(Object.keys(schema).map(k => [k, ({
    port:'8080', url:'https://example.org/app', protocol:'https', host:'10.0.0.2',
  })[k] || '示例' + k]));
  const {rows} = mapInventory(kind,[Object.values(schema),Object.values(expected)]);
  assert.deepEqual(rows[0],expected);
  const {values,fields} = inventoryValues(kind,rows[0],true);
  assert.deepEqual(inventoryFields(kind,values,fields),expected);
  examples[kind] = expected;
}
console.log('PASS 三类字段映射、CSV、空值、重复表头、端口与风险匹配');

if (process.argv.includes('--postgres')) {
  const {pool} = await import('../server/db.js');
  const db = await pool.connect();
  const test = { query: db.query.bind(db), connect: async () => ({query:db.query.bind(db),release(){}}) };
  try {
    await db.query('SET search_path TO pg_temp');
    const schema = readFileSync(new URL('../server/db.js',import.meta.url),'utf8');
    const definitions = schema.slice(schema.indexOf('CREATE TABLE IF NOT EXISTS asset_platform_hosts'),schema.indexOf('CREATE TABLE IF NOT EXISTS asset_business_profiles'));
    assert.ok(definitions.includes('asset_inventory_details'));
    await db.query(definitions.replaceAll('CREATE TABLE','CREATE TEMP TABLE'));
    await db.query(`CREATE TEMP TABLE unified_risks(asset_uuid text, asset_name text, risk_level text, risk_id text, title text, status text, score int);
      INSERT INTO unified_risks(status) VALUES ('open'), ('verified'), ('closed'), ('accepted_exception')`);
    const workSchema = schema.slice(schema.indexOf('CREATE TABLE IF NOT EXISTS soc_work_items'),schema.indexOf('CREATE TABLE IF NOT EXISTS soc_work_item_links'));
    await db.query(workSchema.replaceAll('CREATE TABLE','CREATE TEMP TABLE'));
    await db.query(`CREATE TEMP TABLE orch_tasks(work_item_id text, status text);
      CREATE TEMP TABLE soc_work_item_evidences(work_item_id text);
      CREATE TEMP TABLE soc_work_item_links(source_item_id text,target_item_id text);
      UPDATE unified_risks SET title='测试事项',risk_id='risk_1',risk_level='high',score=80 WHERE status='open'`);
    await assert.rejects(resolveRiskWorkItem(test,'risk_1',{role:'secops'}),e => e.status === 403);
    const admin = { role:'admin' };
    const item = await resolveRiskWorkItem(test,'risk_1',admin);
    assert.equal(item.archived,false);
    assert.deepEqual(await resolveRiskWorkItem(test,'risk_1',admin),item);
    const daily = await listWorkItems(test,{bucket:'daily',status:'active',q:item.number});
    assert.equal(daily.total,1);
    assert.equal(daily.items[0].source_ref_id,'risk_1');
    console.log('PASS 处置事项按需同步、重复点击复用和运营工作台定位');
    for (const [kind, row] of Object.entries(examples)) {
      await saveInventory(test,kind,{rows:[row],source:'file'});
      const {details,risks} = await inventoryDetails(test,kind);
      assert.equal(risks.length,1);
      assert.equal(details.length,1);
      const {id,fields} = details[0];
      const result = await db.query('SELECT * FROM asset_platform_'+kind);
      assert.deepEqual(inventoryFields(kind,result.rows[0],fields),row);
      await saveInventory(test,kind,{id,rows:[{notes:'更新'}]});
      assert.equal((await inventoryDetails(test,kind)).details[0].fields.notes,'更新');
      await db.query('DELETE FROM asset_platform_'+kind+' WHERE id=$1',[id]);
      assert.equal((await inventoryDetails(test,kind)).details.length,0);
    }
    await assert.rejects(saveInventory(test,'databases',{rows:[{name:'valid'},{port:'invalid'}]}),/第 2/);
    assert.equal((await db.query('SELECT * FROM asset_platform_databases')).rowCount,0);
    console.log('PASS PostgreSQL 临时表新增、编辑、级联删除、风险状态过滤和批量回滚');
  } finally {
    db.release(true);
    await pool.end();
  }
}
