import React, { useEffect, useState } from 'react';
import { Clock } from 'lucide-react';

function formatNaturalTime(d: Date) {
  const pad = (n: number) => String(n).padStart(2, '0');
  const weeks = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())} ${weeks[d.getDay()]}`;
}

/**
 * Isolated 1-second live clock component so ticking never re-renders the root App tree.
 */
export const LiveClock: React.FC = React.memo(() => {
  const [now, setNow] = useState<Date>(() => new Date());

  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  return (
    <div
      className="hidden xl:flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200/80 text-[11px] font-mono text-slate-600 tabular-nums select-none"
      title="当前系统时间"
    >
      <Clock className="w-3.5 h-3.5 text-slate-400" />
      <span>{formatNaturalTime(now)}</span>
    </div>
  );
});
LiveClock.displayName = 'LiveClock';
