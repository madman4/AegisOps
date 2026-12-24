import { randomUUID } from 'node:crypto';
import { assertNotMetadataTarget, parseWebTargetInput } from './assetPlatformEngine.js';

// Keep account names and other extensions out of the public platform list APIs.
const models = {
  hosts: {
    fk: 'host_id',
    columns: ['hostname','ip_address','public_ip','business_system','environment','os_name','region','ports'],
    extra: ['purpose','os_account','cpu','memory','system_disk','data_disk','notes','activation','antivirus','software'],
  },
  databases: {
    fk: 'database_id',
    columns: ['environment','host','name','port'],
    extra: ['architecture','instance','autostart','archive','autoextend','activation','schema','dba','notes'],
  },
  websites: {
    fk: 'website_id',
    columns: ['protocol','port'],
    extra: ['service_type','service_name','url','middleware','admin_account','test_account','lb_ip','waf_vip','gateway_ip','internal_protocol','internal_port','app_ips','db_ips','access','framework','notes'],
  },
};

function check(condition, message) {
  if (!condition) throw Object.assign(new Error(message), { status: 400 });
}

function modelFor(kind) {
  check(Object.hasOwn(models, kind), '未知资产类型');
  return models[kind];
}

export async function inventoryDetails(pool, kind) {
  const { fk } = modelFor(kind);
  const { rows } = await pool.query(
    `SELECT ${fk} AS id, fields FROM asset_inventory_details WHERE ${fk} IS NOT NULL`
  );
  const risks = await pool.query(
    `SELECT asset_uuid, asset_name, risk_level, risk_id, title FROM unified_risks
     WHERE status NOT IN ('closed','accepted_exception','verified') ORDER BY score DESC, risk_id`
  );
  return { details: rows, risks: risks.rows };
}

export function inventoryValues(kind, input, creating) {
  const { columns, extra } = modelFor(kind);
  check(input && typeof input === 'object' && !Array.isArray(input), '资产字段格式错误');
  const values = {}, fields = {};
  for (const key of [...columns, ...extra]) {
    if (!creating && !Object.hasOwn(input, key)) continue;
    const value = input[key] ?? '';
    check(typeof value === 'string' && value.length <= 10000, '字段须为不超过 10000 字的文本');
    (columns.includes(key) ? values : fields)[key] = value.trim();
  }
  if (creating) {
    check(Object.values({...values, ...fields}).some(Boolean), '不能添加空白资产');
    values.status = 'pending';
    if (kind === 'databases') values.engine = '';
  }
  if ('port' in values) {
    const p = values.port;
    if (kind === 'websites') fields.external_port = p;
    const valid = /^\d+$/.test(p) && Number(p) > 0 && Number(p) <= 65535;
    check(!p || valid || kind === 'websites', '数据库端口范围为 1–65535');
    values.port = valid ? Number(p) : null;
  }
  if (values.host) assertNotMetadataTarget(values.host);
  if ('url' in fields) {
    const first = fields.url.split(/[\s,，;；]/)[0];
    const parsed = first && !/^(?!https?:)\w+:\/\//i.test(first) ? parseWebTargetInput(first) : null;
    values.target = parsed?.target || '';
    values.root_domain = parsed?.root_domain || '';
    values.target_type = parsed?.target_type || 'domain';
  }
  if ('protocol' in values) {
    fields.protocol = values.protocol;
    values.protocol = values.protocol.toLowerCase();
  }
  return { values, fields };
}

export async function saveInventory(pool, kind, { id, rows, source }) {
  const { fk } = modelFor(kind);
  check(Array.isArray(rows) && rows.length && rows.length <= 2000, '每次请提交 1–2000 条资产');
  check(id === undefined || (typeof id === 'string' && id && rows.length === 1), '编辑时请选择单条资产');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (const [i, row] of rows.entries()) {
      const key = id || randomUUID();
      let data;
      try {
        data = inventoryValues(kind, row, !id);
      } catch (err) {
        throw Object.assign(new Error(`第 ${i+1} 条数据：${err.message}`), {status: 400});
      }
      const { values, fields } = data;
      if (!id) values.source_type = source === 'file' ? 'file' : 'manual';
      const cols = Object.keys(values);
      const args = [key, ...Object.values(values)];
      const params = cols.map((_, j) => '$' + (j+2));
      // kind and columns only come from the model allowlist above.
      const sql = id
        ? `UPDATE asset_platform_${kind} SET ${cols.map((col,j) => col+'='+params[j]).join(',') || 'id=id'} WHERE id=$1`
        : `INSERT INTO asset_platform_${kind} (id,${cols.join(',')}) VALUES ($1,${params.join(',')})`;
      const result = await client.query(sql, args);
      check(result.rowCount, '资产已不存在，请刷新');
      await client.query(
        `INSERT INTO asset_inventory_details (${fk},fields) VALUES ($1,$2)
         ON CONFLICT (${fk}) DO UPDATE SET fields=asset_inventory_details.fields || EXCLUDED.fields`,
        [key, JSON.stringify(fields)]
      );
    }
    await client.query('COMMIT');
    return { count: rows.length };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
