import type { InventoryFields, InventoryKind, InventoryRisk, PlatformHost, PlatformDatabase, PlatformWebsite } from '../api';

export const names = { hosts: '主机', databases: '数据库', websites: '应用' };
export const columns: Record<InventoryKind, Record<string, string>> = {
  hosts: {
    hostname: '主机名', ip_address: '服务器IP', environment: '环境', business_system: '系统名称',
    public_ip: 'EIP', purpose: '用途', os_account: '操作系统账号', os_name: 'OS（版本）',
    cpu: 'CPU', memory: '内存', system_disk: '系统盘', data_disk: '数据盘', region: '位置',
    ports: '运维端口', notes: '备注', activation: '激活情况', antivirus: '是否安装杀毒软件',
    software: '安装的主要软件及版本（中间件、SDK版本、数据库、其他组件）',
  },
  databases: {
    name: '数据库名称（版本）', host: '主机IP地址', environment: '环境', port: '端口',
    architecture: '架构', instance: '实例名', autostart: '是否开机自启动', archive: '是否开启归档',
    autoextend: '表空间是否自动扩展', activation: '激活情况', schema: 'User/Schema',
    dba: '是否有DBA权限', notes: '备注',
  },
  websites: {
    service_name: '应用或服务名称', url: '访问入口域名及URL', service_type: '应用或服务类型',
    middleware: '中间件', admin_account: '系统管理员账号', test_account: '测试账号',
    protocol: '外网协议', port: '外网端口', lb_ip: '负载均衡IP', waf_vip: 'WAF-VIP',
    gateway_ip: '安全认证网关IP', internal_protocol: '内网协议', internal_port: '内网端口',
    app_ips: '涉及应用服务器IP', db_ips: '涉及数据库服务器IP', access: '访问限制',
    framework: '开发框架', notes: '备注',
  },
};

const aliases: Record<InventoryKind, Record<string,string>> = {
  hosts: {
    IP:'ip_address', 主机IP:'ip_address', 服务器IP地址:'ip_address', 公网IP:'public_ip',
    操作系统:'os_name', OS:'os_name', 操作系统版本:'os_name', 系统名:'business_system',
    安装的主要软件及版本:'software', 主要软件及版本:'software', 软件及版本:'software',
  },
  databases: { IP:'host', 主机IP:'host', 服务器IP:'host', 数据库名称:'name', 数据库名:'name', 用户:'schema' },
  websites: {
    应用名称:'service_name', 服务名称:'service_name', 应用类型:'service_type', 服务类型:'service_type',
    域名:'url', 访问入口:'url', target:'url', 访问URL:'url', 应用服务器IP:'app_ips', 数据库服务器IP:'db_ips',
  },
};
const normalize = (s: string) => s.normalize('NFKC').toLowerCase().replace(/[\s()、,/_\\"-]/g, '');
const cell = (v: unknown) => v instanceof Date ? v.toISOString().slice(0,10) : String(v ?? '').trim();

export function mapInventory(kind: InventoryKind, matrix: unknown[][]) {
  const lookup = new Map<string,string>();
  for (const [key,label] of Object.entries(columns[kind])) {
    lookup.set(normalize(label), key);
    lookup.set(normalize(key), key);
  }
  for (const [label,key] of Object.entries(aliases[kind])) lookup.set(normalize(label),key);
  const [header = [], ...body] = matrix.filter(row => row.some(v => cell(v)));
  const keys = header.map(v => lookup.get(normalize(cell(v))));
  const mapped = keys.filter(Boolean);
  if (!mapped.length) throw new Error('未识别表头，请检查资产类型或使用模板');
  if (new Set(mapped).size !== mapped.length) throw new Error('多个表头对应同一字段，请合并重复列');
  const rows: InventoryFields[] = [];
  for (const row of body) {
    const data: InventoryFields = {};
    keys.forEach((key,i) => { if (key) data[key] = cell(row[i]); });
    if (Object.values(data).some(Boolean)) rows.push(data);
  }
  if (!rows.length || rows.length > 2000) throw new Error('请提供 1–2000 条有效数据');
  return { rows, mapped: mapped.length, ignored: header.filter((v,i) => cell(v) && !keys[i]).map(cell), skipped: body.length - rows.length };
}

export async function readInventory(kind: InventoryKind, file: File) {
  if (file.size > 5 * 1024 * 1024) throw new Error('文件过大，请拆分为 5 MB 以内的文件');
  if (/\.xlsx$/i.test(file.name)) {
    const { readSheet } = await import('read-excel-file/browser');
    return mapInventory(kind, await readSheet(file));
  }
  if (!/\.(csv|tsv)$/i.test(file.name)) throw new Error('请上传 .xlsx、.csv 或 .tsv 文件');
  const { default: Papa } = await import('papaparse');
  const bytes = await file.arrayBuffer();
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { text = new TextDecoder('gb18030').decode(bytes); }
  const parsed = Papa.parse<string[]>(text, { skipEmptyLines: 'greedy', delimitersToGuess: [',','\t',';'] });
  if (parsed.errors.some(e => e.type === 'Quotes')) throw new Error('文件引号未配对，请检查 CSV 格式');
  return mapInventory(kind, parsed.data);
}

export type PlatformAsset = (PlatformHost | PlatformDatabase | PlatformWebsite) & {asset_uuid?: string};
export function inventoryFields(kind: InventoryKind, asset: PlatformAsset, details: InventoryFields) {
  const data: Record<string, unknown> = { ...asset };
  if ('hostname' in asset) {
    data.software = asset.components_json?.map(c => [c.name || c.component_name,c.version].filter(Boolean).join(' ')).join('、');
  } else if ('target' in asset) {
    data.service_name = asset.title;
    data.url = asset.target;
    data.framework = asset.tech_stack;
    data.middleware = asset.server_header;
    data.port = details.external_port ?? asset.port;
  } else if (asset.version) {
    data.name = asset.name.includes(asset.version) ? asset.name : [asset.name, asset.engine, asset.version].filter(Boolean).join(' ');
  }
  return Object.fromEntries(Object.keys(columns[kind]).map(k => [k, cell(details[k] ?? data[k])]));
}

export function riskLookup(risks: InventoryRisk[]) {
  const index = new Map<string, InventoryRisk[]>();
  for (const risk of risks) {
    const key = risk.asset_uuid ? "id:" + risk.asset_uuid : risk.asset_name?.trim().toLowerCase();
    if (!key) continue;
    if (!index.has(key)) index.set(key, []);
    index.get(key)!.push(risk);
  }
  return (asset: PlatformAsset, fields: InventoryFields) => {
    const labels = 'target' in asset ? [asset.target, fields.service_name, fields.url]
      : 'hostname' in asset ? [asset.hostname,asset.ip_address,asset.public_ip] : [asset.name,fields.instance];
    const keys = new Set([asset.asset_uuid && "id:" + asset.asset_uuid,...labels.map(s => s?.trim().toLowerCase())]);
    return [...keys].flatMap(key => key ? index.get(key) || [] : []);
  };
}
