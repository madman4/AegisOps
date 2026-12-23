import React, { useEffect, useState } from 'react';
import { Copy, Download, FileSpreadsheet, Inbox, Play, Upload, Webhook, X } from 'lucide-react';
import {
  fetchSecTicketConfig,
  ingestSecDeptTicketApi,
  type SecDeptTicketRecord,
} from '../api';

interface SecDeptTicketModalProps {
  open: boolean;
  onClose: () => void;
  onImported: (incidentId: string, incidentNo: string, woCount: number) => void;
}

const SAMPLE_CSV = `漏洞名称,漏洞影响等级,漏洞分类,漏洞状态,主机IP,是否逾期
Elastic Kibana 授权问题漏洞(CVE-2026-7201),高危,主机漏洞,待处置,172.22.19.41,否
Elastic Kibana 安全漏洞(CVE-2026-26936),高危,主机漏洞,待处置,172.22.19.41,否
Elastic Kibana 输出处理不当漏洞(CVE-2026-20215),高危,主机漏洞,待处置,172.22.19.41,否
Elastic Kibana Fleet 安全漏洞(CVE-2026-4102),高危,主机漏洞,待处置,172.22.19.41,否
Elastic Kibana 侧信道信息泄露漏洞(CVE-2026-21908),高危,主机漏洞,待处置,172.22.19.41,否`;

export const SecDeptTicketModal: React.FC<SecDeptTicketModalProps> = ({
  open,
  onClose,
  onImported,
}) => {
  const [tab, setTab] = useState<'manual' | 'api'>('manual');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [ingestPath, setIngestPath] = useState('/api/soar/sec-ticket/ingest');
  const [ingestToken, setIngestToken] = useState('aegisops-sec-ticket-2026');
  const [history, setHistory] = useState<SecDeptTicketRecord[]>([]);

  const [form, setForm] = useState({
    ticket_no: '',
    title: '',
    department: '',
    business_system: '',
    discovery_method: '季度主机漏洞扫描',
    vuln_type: '主机漏洞',
    requester: '',
    verifier: '',
    assignees: '',
    cc_list: '',
    remediation_advice: '',
    description: '',
    csv_content: '',
  });

  useEffect(() => {
    if (!open) return;
    setMsg(null);
    fetchSecTicketConfig()
      .then((res) => {
        setIngestPath(res.ingestPath || '/api/soar/sec-ticket/ingest');
        setIngestToken(res.ingestToken || 'aegisops-sec-ticket-2026');
        setHistory(res.items || []);
      })
      .catch(() => {});
  }, [open]);

  if (!open) return null;

  const fillSample = () => {
    setForm({
      ticket_no: `LDCZ${new Date().toISOString().slice(0, 10).replace(/-/g, '')}0001`,
      title: '(2026第四季度主机漏洞)-二分中心-卫健委和民族宗教局团队-上海市卫生健康数据融合平台',
      department: '卫健委和民族宗教局团队',
      business_system: '上海市卫生健康数据融合平台',
      discovery_method: '季度主机漏洞扫描',
      vuln_type: '主机漏洞',
      requester: '安宇威',
      verifier: '郑轶文',
      assignees: '于灏,韦鹏飞,苏宁,吉木你布',
      cc_list: '李游洪,钱申强,杜朝龙',
      remediation_advice: '请尽快升级 Kibana 至最新安全版本并完成复测验收',
      description: '安全部门季度主机漏洞扫描下发整改工单',
      csv_content: SAMPLE_CSV,
    });
    setMsg('已填充标准安全部下发工单示例，可直接点击「导入并生成委派工单」');
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    if (file.name.toLowerCase().endsWith('.json')) {
      try {
        const j = JSON.parse(text);
        const itemsArr = Array.isArray(j.items) ? j.items : Array.isArray(j['资产漏洞']) ? j['资产漏洞'] : [];
        const csvLines = [
          '漏洞名称,漏洞影响等级,漏洞分类,漏洞状态,主机IP,是否逾期',
          ...itemsArr.map((it: any) =>
            [
              it.vuln_name || it['漏洞名称'] || '',
              it.severity || it['漏洞影响等级'] || '高危',
              it.vuln_category || it['漏洞分类'] || '主机漏洞',
              it.status || it['漏洞状态'] || '待处置',
              it.host_ip || it['主机IP'] || '',
              it.overdue || it['是否逾期'] || '否',
            ].join(',')
          ),
        ].join('\n');
        setForm((p) => ({
          ...p,
          ticket_no: j.ticket_no || j['工单编号'] || p.ticket_no,
          title: j.title || j['工单标题'] || p.title,
          department: j.department || j['所属部门'] || p.department,
          business_system: j.business_system || j['所属系统'] || p.business_system,
          discovery_method: j.discovery_method || j['发现方式'] || p.discovery_method,
          vuln_type: j.vuln_type || j['漏洞类型'] || p.vuln_type,
          requester: j.requester || j['发起人'] || p.requester,
          verifier: j.verifier || j['复验人'] || p.verifier,
          assignees: j.assignees || j['处置人'] || p.assignees,
          cc_list: j.cc_list || j['抄送人'] || p.cc_list,
          csv_content: itemsArr.length > 0 ? csvLines : p.csv_content,
        }));
        setMsg(`已解析 JSON 工单文件（含 ${itemsArr.length} 条资产漏洞明细）`);
      } catch {
        setMsg('JSON 文件格式解析失败，请检查内容');
      }
    } else {
      setForm((p) => ({ ...p, csv_content: text }));
      const rowCnt = Math.max(0, text.split(/\r?\n/).filter((l) => l.trim()).length - 1);
      setMsg(`已加载 CSV 漏洞明细文件：${file.name}（共 ${rowCnt} 条漏洞记录）`);
    }
    e.target.value = '';
  };

  const downloadCsvTemplate = () => {
    const blob = new Blob([`\uFEFF${SAMPLE_CSV}`], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sec_dept_ticket_vulns_template.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.title.trim() && !form.ticket_no.trim()) {
      setMsg('请填写工单编号或工单标题');
      return;
    }
    setBusy(true);
    setMsg(null);
    try {
      const res = await ingestSecDeptTicketApi({
        ...form,
        ticket_no: form.ticket_no.trim() || `LDCZ${Date.now()}`,
        title: form.title.trim() || `${form.vuln_type}-${form.business_system}`,
        department: form.department.trim() || '业务部门',
        business_system: form.business_system.trim() || '核心业务系统',
        source_mode: 'manual_upload',
      });
      onImported(res.incident_id, res.incident_no, res.work_orders_created);
      onClose();
    } catch (err: any) {
      setMsg(`导入失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080';
  const curlExample = `curl -sS -X POST "${origin}${ingestPath}" \\
  -H "Content-Type: application/json" \\
  -H "X-Ingest-Token: ${ingestToken}" \\
  -d '{
    "ticket_no": "LDCZ202612150001",
    "title": "(2026第四季度主机漏洞)-二分中心-上海市卫生健康数据融合平台",
    "department": "卫健委和民族宗教局团队",
    "business_system": "上海市卫生健康数据融合平台",
    "discovery_method": "季度主机漏洞扫描",
    "vuln_type": "主机漏洞",
    "requester": "安宇威",
    "verifier": "郑轶文",
    "assignees": "于灏,韦鹏飞,苏宁,吉木你布",
    "cc_list": "李游洪,钱申强",
    "items": [
      {
        "vuln_name": "Elastic Kibana 授权问题漏洞(CVE-2026-7201)",
        "severity": "高危",
        "vuln_category": "主机漏洞",
        "status": "待处置",
        "host_ip": "172.22.19.41",
        "overdue": "否"
      }
    ]
  }'`;

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/45 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="bg-white rounded-xl border border-slate-200 shadow-2xl w-full max-w-3xl max-h-[90vh] flex flex-col overflow-hidden text-xs">
        <div className="px-5 py-3.5 bg-white border-b border-slate-200 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
              <Inbox className="w-4 h-4 text-indigo-600" />
              引入安全部门下发工单（人工上传 / API 对接）
            </h3>
            <p className="text-[11px] text-slate-500 mt-0.5">
              自动将安全部下发的工单与资产漏洞明细转为应急响应事件，并按处置人拆分为可委派/转派的处置工单
            </p>
          </div>
          <button type="button" onClick={onClose} className="text-slate-400 hover:text-slate-700 cursor-pointer">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Mode Switcher */}
        <div className="px-5 py-2.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setTab('manual')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                tab === 'manual' ? 'bg-indigo-600 text-white' : 'bg-white border border-slate-200 text-slate-700'
              }`}
            >
              <FileSpreadsheet className="w-3.5 h-3.5" /> 人工上传 / 录入工单
            </button>
            <button
              type="button"
              onClick={() => setTab('api')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                tab === 'api' ? 'bg-indigo-600 text-white' : 'bg-white border border-slate-200 text-slate-700'
              }`}
            >
              <Webhook className="w-3.5 h-3.5" /> API 推送对接与导入记录 ({history.length})
            </button>
          </div>
          {tab === 'manual' && (
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={downloadCsvTemplate}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-100 text-slate-700 font-semibold cursor-pointer"
              >
                <Download className="w-3 h-3" /> 下载 CSV 模板
              </button>
              <button
                type="button"
                onClick={fillSample}
                className="px-2.5 py-1 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer"
              >
                填充示例工单
              </button>
            </div>
          )}
        </div>

        {msg && (
          <div className="mx-5 mt-3 px-3 py-2 rounded-lg bg-indigo-50 border border-indigo-200 text-indigo-800 text-[11px] font-medium">
            {msg}
          </div>
        )}

        <div className="p-5 overflow-y-auto flex-1">
          {tab === 'manual' ? (
            <form id="sec-ticket-form" onSubmit={handleSubmit} className="space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">工单编号 *</span>
                  <input
                    value={form.ticket_no}
                    onChange={(e) => setForm((p) => ({ ...p, ticket_no: e.target.value }))}
                    placeholder="LDCZ202612150001"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                </label>
                <label className="sm:col-span-2 space-y-1">
                  <span className="font-semibold text-slate-700">工单标题 *</span>
                  <input
                    required
                    value={form.title}
                    onChange={(e) => setForm((p) => ({ ...p, title: e.target.value }))}
                    placeholder="(2026第四季度主机漏洞)-所属部门-所属系统"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                  />
                </label>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">所属部门</span>
                  <input
                    value={form.department}
                    onChange={(e) => setForm((p) => ({ ...p, department: e.target.value }))}
                    placeholder="如：卫健委团队"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">所属系统</span>
                  <input
                    value={form.business_system}
                    onChange={(e) => setForm((p) => ({ ...p, business_system: e.target.value }))}
                    placeholder="如：数据融合平台"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">发现方式</span>
                  <input
                    value={form.discovery_method}
                    onChange={(e) => setForm((p) => ({ ...p, discovery_method: e.target.value }))}
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">漏洞类型</span>
                  <select
                    value={form.vuln_type}
                    onChange={(e) => setForm((p) => ({ ...p, vuln_type: e.target.value }))}
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="主机漏洞">主机漏洞</option>
                    <option value="Web应用漏洞">Web应用漏洞</option>
                    <option value="弱口令风险">弱口令风险</option>
                    <option value="高危端口暴露">高危端口暴露</option>
                    <option value="防火墙ACL合规">防火墙ACL合规</option>
                    <option value="数据安全整改">数据安全整改</option>
                  </select>
                </label>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">发起人</span>
                  <input
                    value={form.requester}
                    onChange={(e) => setForm((p) => ({ ...p, requester: e.target.value }))}
                    placeholder="安宇威"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-semibold text-slate-700">复验人</span>
                  <input
                    value={form.verifier}
                    onChange={(e) => setForm((p) => ({ ...p, verifier: e.target.value }))}
                    placeholder="郑轶文"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                  />
                </label>
                <label className="sm:col-span-2 space-y-1">
                  <span className="font-semibold text-slate-700">处置人（逗号分隔，自动轮询委派给对应工单）</span>
                  <input
                    value={form.assignees}
                    onChange={(e) => setForm((p) => ({ ...p, assignees: e.target.value }))}
                    placeholder="于灏,韦鹏飞,苏宁,吉木你布"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                  />
                </label>
              </div>

              <div className="space-y-1.5 pt-1">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-700">资产漏洞明细（支持上传 CSV / JSON 文件或直接粘贴 CSV）</span>
                  <label className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold cursor-pointer">
                    <Upload className="w-3.5 h-3.5" /> 上传 CSV / JSON 文件
                    <input type="file" accept=".csv,.json,.txt" onChange={handleFileUpload} className="hidden" />
                  </label>
                </div>
                <textarea
                  rows={6}
                  value={form.csv_content}
                  onChange={(e) => setForm((p) => ({ ...p, csv_content: e.target.value }))}
                  placeholder="漏洞名称,漏洞影响等级,漏洞分类,漏洞状态,主机IP,是否逾期&#10;Elastic Kibana 授权问题漏洞(CVE-2026-7201),高危,主机漏洞,待处置,172.22.19.41,否"
                  className="w-full p-2.5 border border-slate-200 rounded-lg font-mono text-[11px]"
                />
              </div>
            </form>
          ) : (
            <div className="space-y-4">
              <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-slate-900">外部安全工单平台 API 推送接入配置</span>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(curlExample);
                      setMsg('已复制完整 curl API 推送示例命令');
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-white border border-slate-200 hover:bg-slate-100 text-slate-700 font-semibold cursor-pointer"
                  >
                    <Copy className="w-3 h-3" /> 复制 curl 示例
                  </button>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-[11px]">
                  <div className="bg-white px-2.5 py-1.5 rounded border border-slate-200">
                    <span className="text-slate-400">POST 接口：</span>
                    <span className="text-indigo-700 font-semibold">{origin}{ingestPath}</span>
                  </div>
                  <div className="bg-white px-2.5 py-1.5 rounded border border-slate-200">
                    <span className="text-slate-400">Header X-Ingest-Token：</span>
                    <span className="text-emerald-700 font-semibold">{ingestToken}</span>
                  </div>
                </div>
                <pre className="p-3 rounded-lg bg-slate-900 text-emerald-300 font-mono text-[10px] overflow-x-auto max-h-56">
                  {curlExample}
                </pre>
              </div>

              <div className="space-y-2">
                <div className="font-bold text-slate-800">最近引入的安全部门工单 ({history.length})</div>
                {history.length === 0 ? (
                  <div className="p-6 text-center text-slate-400 border border-dashed border-slate-200 rounded-lg">
                    暂无导入记录，可通过上方 API 推送或切换至「人工上传」导入
                  </div>
                ) : (
                  <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
                    {history.map((h) => (
                      <div key={h.id} className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 bg-white">
                        <div className="min-w-0 flex-1">
                          <div className="font-semibold text-slate-900 truncate">{h.title}</div>
                          <div className="text-[10px] text-slate-500 font-mono">
                            单号 {h.ticket_no} · {h.department} · {h.business_system} · 漏洞 {h.vuln_count} 项 · 处置人 {h.assignees}
                          </div>
                        </div>
                        <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-semibold">
                          {h.source_mode === 'api_push' ? 'API 推送' : '人工上传'}
                        </span>
                        {h.soar_incident_id && (
                          <button
                            type="button"
                            onClick={() => {
                              onImported(h.soar_incident_id, h.soar_incident_no, h.vuln_count);
                              onClose();
                            }}
                            className="px-2.5 py-1 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer"
                          >
                            打开作战室 →
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        <div className="px-5 py-3 bg-slate-50 border-t border-slate-200 flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-700 font-semibold cursor-pointer"
          >
            关闭
          </button>
          {tab === 'manual' && (
            <button
              type="submit"
              form="sec-ticket-form"
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {busy ? '正在导入并生成工单...' : '导入并生成应急事件与委派工单'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
