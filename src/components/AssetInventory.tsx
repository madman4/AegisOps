import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Download, Plus, RefreshCw, Upload, X } from 'lucide-react';
import {
  deletePlatformDatabase, deletePlatformHost, deletePlatformWebsite, fetchInventoryDetails, saveInventory, resolveRiskWorkItem,
  type InventoryFields, type InventoryKind, type InventoryRisk,
} from '../api';
import { columns, inventoryFields, names, readInventory, riskLookup, type PlatformAsset } from '../utils/assetInventory';
import { confirmDialog } from './UiFeedback';

type Preview = Awaited<ReturnType<typeof readInventory>>;
type Editor = { id?: string; initial: InventoryFields; fields: InventoryFields };
const button = 'inline-flex items-center justify-center gap-1 rounded-lg border border-slate-200 bg-white px-3 py-2 font-medium text-slate-700 hover:bg-slate-50 cursor-pointer disabled:opacity-50';
const primary = 'inline-flex items-center justify-center gap-1 rounded-lg bg-indigo-600 px-3 py-2 text-white font-semibold hover:bg-indigo-700 cursor-pointer disabled:opacity-50';
const remove = { hosts: deletePlatformHost, databases: deletePlatformDatabase, websites: deletePlatformWebsite };

function RiskActions({ risks, open }: { risks: InventoryRisk[]; open: (id:string) => void }) {
  const levels = [
    ['高','text-rose-700 bg-rose-50',risks.filter(r => ['critical','high'].includes(r.risk_level))],
    ['中','text-amber-700 bg-amber-50',risks.filter(r => r.risk_level === 'medium')],
    ['低','text-sky-700 bg-sky-50',risks.filter(r => r.risk_level === 'low')],
  ] as const;
  return <div className="flex items-center gap-1 tabular-nums">
    {levels.map(([label, color, items]) => <span key={label} className={`rounded px-1.5 py-1 ${color}`}>{label} {items.length}</span>)}
    <button className="ml-2 font-semibold text-indigo-700 cursor-pointer disabled:cursor-default disabled:text-slate-400"
      disabled={!risks.length} onClick={() => open(risks[0].risk_id)}
      title={risks.length ? '前往运营中心处置最高分风险：' + risks[0].title : '暂无待处置风险'}>处置</button>
    {risks.length > 1 && <select className="w-5 cursor-pointer" aria-label="选择其他风险处置" value=""
      onChange={e => { if (e.target.value) open(e.target.value); }}>
      <option value="" disabled>选择风险</option>
      {levels.map(([label,,items]) => items.map(r => <option key={r.risk_id} value={r.risk_id}>{label}危 · {r.title}</option>))}
    </select>}
  </div>;
}

export function AssetInventory({ kind, assets, reload, open, loading, query, setQuery }: {
  kind: InventoryKind; assets: PlatformAsset[]; reload: () => Promise<void>; open: (number:string, archived:boolean) => void;
  loading: boolean; query: string; setQuery: (value:string) => void;
}) {
  const name = names[kind];
  const cols = Object.entries(columns[kind]);
  const [meta, setMeta] = useState<Awaited<ReturnType<typeof fetchInventoryDetails>>>();
  const [editor, setEditor] = useState<Editor>();
  const [preview, setPreview] = useState<Preview>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [page, setPage] = useState(0);
  const picker = useRef<HTMLInputElement>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const modal = !!(editor || preview);
  useEffect(() => {
    if (modal) dialog.current?.showModal();
    else dialog.current?.close();
  }, [modal]);
  useEffect(() => {
    let active = true;
    setError('');
    setMeta(undefined);
    fetchInventoryDetails(kind).then(result => { if (active) setMeta(result); })
      .catch(e => { if (active) setError(e.message); });
    return () => { active = false; };
  }, [kind, assets]);

  const rows = useMemo(() => {
    if (!meta) return [];
    const details = new Map(meta.details.map(d => [d.id,d.fields]));
    const risks = riskLookup(meta.risks);
    const order = new Map(meta.risks.map((r,i) => [r.risk_id,i]));
    const terms = query.trim().toLowerCase().split(/\s+/);
    return assets.map(asset => {
      const fields = inventoryFields(kind,asset,details.get(asset.id) || {});
      const search = [...Object.values(fields),asset.owner,asset.business_unit,...(asset.tags_json || [])].join(' ').toLowerCase();
      return { id: asset.id, fields, search, risks: risks(asset,fields).sort((a,b) => order.get(a.risk_id)! - order.get(b.risk_id)!) };
    }).filter(r => terms.every(term => r.search.includes(term)));
  }, [assets,kind,meta,query]);

  const pages = Math.max(1,Math.ceil(rows.length/25));
  const current = Math.min(page,pages-1);
  function close() { setEditor(undefined); setPreview(undefined); setError(''); }
  async function run(action: () => Promise<void>) {
    setError(''); setNotice(''); setBusy(true);
    try { await action(); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  }
  function handleRisk(id: string) {
    if (busy) return;
    void run(async () => {
      const item = await resolveRiskWorkItem(id);
      open(item.number, item.archived);
    });
  }
  function submit() {
    void run(async () => {
      if (preview) {
        await saveInventory(kind,preview.rows,undefined,'file');
        setNotice(`已新增 ${preview.rows.length} 条${name}资产`);
      } else if (editor) {
        if (!Object.values(editor.fields).some(v => v.trim())) throw new Error('请至少填写一个字段');
        const changes = Object.fromEntries(Object.entries(editor.fields).filter(([k,v]) => editor.initial[k] !== v));
        if (Object.keys(changes).length) await saveInventory(kind,[changes],editor.id);
        setNotice('已保存' + name + '资产');
      }
      if (!editor?.id) { setQuery(''); setPage(0); }
      close();
      await reload();
    });
  }
  const warning = error && <p role="alert" className="rounded-lg bg-rose-50 text-rose-700 p-3">{error}</p>;
  return <section className="min-w-0 rounded-xl border border-slate-200 bg-white text-xs shadow-sm">
    <div className="p-4 flex flex-wrap items-center gap-2">
      <h2 className="font-bold text-slate-900 text-sm mr-2">{name}台账 · {rows.length}</h2>
      <input className="border border-slate-200 rounded-lg p-2 flex-1 min-w-36 max-w-xs" placeholder="搜索字段、负责人或标签" value={query}
        onChange={e => {setQuery(e.target.value); setPage(0);}} />
      <div className="flex-1" />
      <button className={button} onClick={() => {
        const a = document.createElement('a');
        a.href = 'data:text/csv;charset=utf-8,' + encodeURIComponent('\uFEFF' + cols.map(([,label]) => label).join(',') + '\r\n');
        a.download = name + '资产模板.csv'; a.click();
      }}><Download size={14}/>下载模板</button>
      <input ref={picker} hidden type="file" accept=".xlsx,.csv,.tsv" onChange={e => {
        const file = e.target.files?.[0]; e.target.value = '';
        if (file) void run(async () => setPreview(await readInventory(kind,file)));
      }}/>
      <button title="首行为表头，支持 .xlsx（第一张表）、.csv、.tsv，每次最多 2000 条" className={button} disabled={busy || !meta?.canEdit} onClick={() => picker.current?.click()}><Upload size={14}/>导入 Excel / CSV</button>
      <button className={primary} disabled={busy || !meta?.canEdit} onClick={() => {close(); setEditor({initial:{},fields:{}});}}><Plus size={14}/>新增{name}</button>
      <button className={button} disabled={loading || busy} onClick={() => run(reload)} aria-label="刷新"><RefreshCw size={14} className={loading ? 'animate-spin' : ''}/></button>
    </div>
    {!modal && warning}
    {notice && <p role="status" className="px-4 py-2 text-emerald-700">{notice}</p>}
    <div className="overflow-auto max-h-[62vh]">
      <table className="w-full whitespace-nowrap text-left">
        <thead className="sticky top-0 z-10 bg-slate-50 text-slate-600"><tr>
          {cols.map(([key,label],i) => <React.Fragment key={key}>
            <th className="px-4 py-3">{label}</th>
            {i === 1 && <th className="px-4 py-3">待处置风险</th>}
          </React.Fragment>)}
          <th className="sticky right-0 bg-slate-50 px-4">操作</th>
        </tr></thead>
        <tbody className="divide-y divide-slate-100">
          {rows.slice(current*25,current*25+25).map(row => <tr key={row.id} className="hover:bg-slate-50 text-slate-700">
            {cols.map(([key],i) => <React.Fragment key={key}>
              <td title={row.fields[key]} className="max-w-64 truncate px-4 py-3">{row.fields[key] || <span className="text-slate-300">—</span>}</td>
              {i === 1 && <td className="px-4"><RiskActions risks={row.risks} open={handleRisk}/></td>}
            </React.Fragment>)}
            <td className="sticky right-0 bg-white px-4 border-l border-slate-100">
              <button className="text-indigo-700 cursor-pointer mr-3" disabled={busy} onClick={() => {close(); setEditor({id:row.id,initial:row.fields,fields:row.fields});}}>{meta?.canEdit ? '编辑' : '查看'}</button>
              <button hidden={!meta?.canEdit} className="text-rose-600 cursor-pointer" disabled={busy} onClick={async () => {
                if (await confirmDialog('确认删除' + name + '「' + (Object.values(row.fields).find(Boolean) || row.id) + '」？', { danger: true })) {
                  void run(async () => { await remove[kind](row.id); setNotice('已删除'); await reload(); });
                }
              }}>删除</button>
            </td>
          </tr>)}
        </tbody>
      </table>
    </div>
    {!rows.length && !error && <p className="p-8 text-center text-slate-500">{loading || busy || !meta ? '正在加载…' : query ? '没有匹配资产' : '暂无台账记录，可手工新增或下载模板导入'}</p>}
    <div className="flex flex-wrap items-center gap-3 p-3 text-slate-500">
      <span className="mr-auto">高危含严重风险 · 处置默认打开最高分风险 · 横向滚动查看全部字段</span>
      <button className={button} disabled={!current} onClick={() => setPage(current-1)}>上一页</button>{current+1} / {pages}
      <button className={button} disabled={current+1 >= pages} onClick={() => setPage(current+1)}>下一页</button>
    </div>
    <dialog ref={dialog} className="m-auto rounded-2xl w-[min(92vw,900px)] max-h-[90vh] backdrop:bg-slate-950/40 text-slate-800"
      onCancel={e => { e.preventDefault(); if (!busy) close(); }}>
      <div className="p-5 flex flex-col gap-4 max-h-[88vh]">
        <div className="flex justify-between items-center"><h3 className="font-bold text-base">{preview ? '导入预览 · ' : editor?.id ? (meta?.canEdit ? '编辑' : '查看') : '新增'}{name}</h3>
          <button disabled={busy} aria-label="关闭" onClick={close}><X size={18}/></button></div>
        {preview && <>
          <p>将新增 {preview.rows.length} 条，识别 {preview.mapped} / {cols.length} 个字段，跳过 {preview.skipped} 条无匹配数据的记录。仅导入首张表，缺列留空，重复导入会新增记录。下方展示前 5 条。</p>
          {!!preview.ignored.length && <p className="text-amber-700">忽略列：{preview.ignored.join('、')}</p>}
          <div className="overflow-auto"><table className="text-left whitespace-nowrap"><tbody>
            {cols.map(([key,label]) => <tr key={key} className="border-b border-slate-100"><th className="p-2 bg-slate-50">{label}</th>
              {preview.rows.slice(0,5).map((row,i) => <td className="p-2 max-w-xs truncate" title={row[key]} key={i}>{row[key] || '—'}</td>)}</tr>)}
          </tbody></table></div>
        </>}
        {editor && <>
          <p className="text-slate-500">缺少的字段可留空。账号字段仅填写账号名，请勿录入密码。</p>
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4 overflow-auto p-1">
            {cols.map(([key,label]) => {
              const multiline = ['notes','software','url','app_ips','db_ips'].includes(key);
              const Control = multiline ? 'textarea' : 'input';
              return <label key={key} className={multiline ? 'col-span-full' : ''}>{label}
                <Control readOnly={!meta?.canEdit} autoComplete="off" maxLength={10000} className="w-full mt-1 border border-slate-200 p-2 rounded-lg focus:outline-indigo-500"
                  value={editor.fields[key] || ''} onChange={e => setEditor({...editor,fields:{...editor.fields,[key]:e.target.value}})} />
              </label>;
            })}
          </div>
        </>}
        {warning}
        <div className="flex justify-end gap-2">
          <button className={button} disabled={busy} onClick={close}>取消</button>
          <button hidden={!meta?.canEdit} className={primary} disabled={busy} onClick={submit}>{busy ? '正在保存…' : preview ? '确认导入' : '保存'}</button>
        </div>
      </div>
    </dialog>
  </section>;
}
