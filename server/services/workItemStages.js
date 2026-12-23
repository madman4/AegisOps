/**
 * Independent business lifecycle per Security Work Item type.
 * Closed states are explicitly flagged so metrics & gates stay accurate.
 */
export const WORK_ITEM_LIFECYCLES = {
  risk_item: [
    { key: 'confirm_scope', label: '① 确认影响范围/是否属实' },
    { key: 'design_fix', label: '② 制定修复方案' },
    { key: 'test_fix', label: '③ 测试修复方案' },
    { key: 'canary_release', label: '④ 修复灰度发布' },
    { key: 'verifying', label: '⑤ 验证' },
    { key: 'closed', label: '⑥ 关单', closed: true },
  ],
  data_security_finding: [
    { key: 'confirm_truth', label: '① 确认问题是否属实' },
    { key: 'stop_bleeding', label: '② 止血处理' },
    { key: 'verifying', label: '③ 验证' },
    { key: 'closed', label: '④ 关单', closed: true },
  ],
  security_incident: [
    { key: 'confirm_truth', label: '① 确认是否属实' },
    { key: 'stop_bleeding', label: '② 止血遏制' },
    { key: 'remediating', label: '③ 根除修复' },
    { key: 'verifying', label: '④ 验证' },
    { key: 'closed', label: '⑤ 关单', closed: true },
  ],
  detection_finding: [
    { key: 'confirm_truth', label: '① 确认是否属实' },
    { key: 'stop_bleeding', label: '② 止血遏制' },
    { key: 'verifying', label: '③ 验证' },
    { key: 'false_positive', label: '误报关单', closed: true },
    { key: 'closed', label: '④ 关单', closed: true },
  ],
  protection_finding: [
    { key: 'confirm_scope', label: '① 确认影响范围' },
    { key: 'design_fix', label: '② 制定策略方案' },
    { key: 'canary_release', label: '③ 策略灰度发布' },
    { key: 'verifying', label: '④ 验证' },
    { key: 'closed', label: '⑤ 关单', closed: true },
  ],
};


export function stagesFor(item) {
  const plan = item.domain_payload_json?.ordered_stages;
  return plan?.length ? plan : WORK_ITEM_LIFECYCLES[item.item_type] || WORK_ITEM_LIFECYCLES.risk_item;
}
