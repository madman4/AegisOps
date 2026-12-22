import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, FolderTree, Plus, Tag, X } from 'lucide-react';

export interface AssetTagTreeBranch {
  id: string;
  label: string;
  badgeCls: string;
  tags: string[];
}

export const ASSET_TAG_TREE_STANDARD: AssetTagTreeBranch[] = [
  {
    id: 'business_domain',
    label: '业务属性域',
    badgeCls: 'bg-indigo-50 text-indigo-700 border-indigo-200',
    tags: ['核心交易', '支付结算', '统一认证', '客户服务', '数据中台', '经营分析', '运营平台'],
  },
  {
    id: 'security_compliance',
    label: '安全与合规要求',
    badgeCls: 'bg-rose-50 text-rose-700 border-rose-200',
    tags: ['等保三级', '等保四级', 'PCI-DSS', '个人隐私PII', '公网暴露', '高危重点保障', '需双因子认证'],
  },
  {
    id: 'arch_role',
    label: '架构与部署角色',
    badgeCls: 'bg-sky-50 text-sky-700 border-sky-200',
    tags: ['API网关', '应用服务', '数据库主库', '数据库从库', '消息中间件', '容器宿主机', '大数据Hive节点'],
  },
  {
    id: 'lifecycle',
    label: '生命周期状态',
    badgeCls: 'bg-amber-50 text-amber-700 border-amber-200',
    tags: ['正式投产', '灰度验证', '迁移中', '待下线', '容灾备份'],
  },
];

interface TagTreePickerProps {
  selectedTags: string[];
  onChange: (nextTags: string[]) => void;
  maxHeightClass?: string;
}

export const TagTreePicker: React.FC<TagTreePickerProps> = ({
  selectedTags,
  onChange,
  maxHeightClass = 'max-h-52',
}) => {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({
    business_domain: true,
    security_compliance: true,
    arch_role: false,
    lifecycle: false,
  });
  const [customTag, setCustomTag] = useState('');

  const selectedSet = useMemo(
    () => new Set(selectedTags.map((t) => t.trim())),
    [selectedTags]
  );

  const toggleTag = (tag: string) => {
    const clean = tag.trim();
    if (!clean) return;
    if (selectedSet.has(clean)) {
      onChange(selectedTags.filter((t) => t !== clean));
    } else if (selectedTags.length < 24) {
      onChange([...selectedTags, clean]);
    }
  };

  const addCustomTag = () => {
    const parts = customTag
      .split(/[,，;\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!parts.length) return;
    const next = [...selectedTags];
    for (const p of parts) {
      if (!next.includes(p) && next.length < 24) next.push(p);
    }
    onChange(next);
    setCustomTag('');
  };

  return (
    <div className="space-y-2 text-xs">
      {/* Selected Tags Chips */}
      <div className="flex flex-wrap items-center gap-1.5 min-h-[28px] px-2.5 py-1.5 rounded-lg border border-slate-200 bg-slate-50/70">
        {selectedTags.length === 0 ? (
          <span className="text-[11px] text-slate-400">尚未选择标签，可在下方标准树勾选或输入自定义标签</span>
        ) : (
          selectedTags.map((tag) => (
            <span
              key={tag}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-indigo-100 text-indigo-800 border border-indigo-200 text-[11px] font-semibold"
            >
              <Tag className="w-2.5 h-2.5" />
              {tag}
              <button
                type="button"
                onClick={() => toggleTag(tag)}
                className="text-indigo-500 hover:text-rose-600 cursor-pointer"
                title="移除标签"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          ))
        )}
      </div>

      {/* Tree Standard Selector */}
      <div className={`rounded-lg border border-slate-200 bg-white overflow-y-auto divide-y divide-slate-100 ${maxHeightClass}`}>
        <div className="px-3 py-1.5 bg-slate-50 flex items-center justify-between text-[11px] font-bold text-slate-600 sticky top-0 z-10">
          <span className="inline-flex items-center gap-1.5">
            <FolderTree className="w-3.5 h-3.5 text-indigo-600" />
            企业资产标准标签树
          </span>
          <span className="font-mono text-[10px] text-slate-400">已选 {selectedTags.length}/24</span>
        </div>
        {ASSET_TAG_TREE_STANDARD.map((branch) => {
          const isOpen = Boolean(expanded[branch.id]);
          const branchSelected = branch.tags.filter((t) => selectedSet.has(t)).length;
          return (
            <div key={branch.id}>
              <button
                type="button"
                onClick={() => setExpanded((p) => ({ ...p, [branch.id]: !isOpen }))}
                className="w-full px-3 py-1.5 flex items-center justify-between hover:bg-slate-50 cursor-pointer text-left"
              >
                <div className="flex items-center gap-1.5">
                  {isOpen ? (
                    <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
                  ) : (
                    <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
                  )}
                  <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${branch.badgeCls}`}>
                    {branch.label}
                  </span>
                </div>
                {branchSelected > 0 && (
                  <span className="px-1.5 py-0.5 rounded-full bg-indigo-600 text-white font-mono text-[10px] font-bold">
                    {branchSelected}
                  </span>
                )}
              </button>
              {isOpen && (
                <div className="px-6 pb-2.5 pt-1 flex flex-wrap gap-1.5 border-t border-slate-50 bg-slate-50/30">
                  {branch.tags.map((tag) => {
                    const active = selectedSet.has(tag);
                    return (
                      <button
                        key={tag}
                        type="button"
                        onClick={() => toggleTag(tag)}
                        className={`px-2 py-0.5 rounded-md border text-[11px] cursor-pointer transition-colors ${
                          active
                            ? 'bg-indigo-600 text-white border-indigo-600 font-semibold shadow-2xs'
                            : 'bg-white text-slate-700 border-slate-200 hover:border-indigo-300 hover:bg-indigo-50/50'
                        }`}
                      >
                        {active ? '✓ ' : '+ '}
                        {tag}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Custom Tag Input */}
      <div className="flex items-center gap-2">
        <input
          value={customTag}
          onChange={(e) => setCustomTag(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              addCustomTag();
            }
          }}
          placeholder="输入自定义标签（支持逗号分隔），回车添加"
          className="flex-1 px-2.5 py-1.5 rounded-lg border border-slate-200 text-[11px] focus:outline-none focus:border-indigo-500"
        />
        <button
          type="button"
          onClick={addCustomTag}
          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-indigo-200 bg-indigo-50 hover:bg-indigo-100 text-indigo-700 text-[11px] font-semibold cursor-pointer shrink-0"
        >
          <Plus className="w-3 h-3" /> 添加
        </button>
      </div>
    </div>
  );
};
