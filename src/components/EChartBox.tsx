import React, { useEffect, useRef } from 'react';
import echarts, { type ECharts } from '../utils/echarts';
import type { EChartsOption } from 'echarts';
import { useI18n } from '../i18n/I18nContext';
import { translateZhToEn } from '../i18n/translations';

interface EChartBoxProps {
  option: EChartsOption;
  height?: number | string;
  className?: string;
  onChartClick?: (params: any) => void;
  onDataZoomChange?: (startPct: number, endPct: number) => void;
}

function translateChartValue(val: any, depth = 0): any {
  if (depth > 8 || val == null) return val;
  if (typeof val === 'string') return translateZhToEn(val);
  if (typeof val === 'function') {
    return (...args: any[]) => {
      const res = val(...args);
      return typeof res === 'string' ? translateZhToEn(res) : res;
    };
  }
  if (Array.isArray(val)) {
    return val.map((item) => translateChartValue(item, depth + 1));
  }
  if (typeof val === 'object') {
    const out: Record<string, any> = {};
    for (const k of Object.keys(val)) {
      // Preserve raw color/style/numeric keys directly; translate text-bearing structures
      if (k === 'color' || k === 'backgroundColor' || k === 'borderColor' || k === 'type' || k === 'id') {
        out[k] = val[k];
      } else {
        out[k] = translateChartValue(val[k], depth + 1);
      }
    }
    return out;
  }
  return val;
}

export const EChartBox: React.FC<EChartBoxProps> = React.memo(({
  option,
  height = 280,
  className = '',
  onChartClick,
  onDataZoomChange,
}) => {
  const { lang } = useI18n();
  const containerRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<ECharts | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const chart = echarts.init(el, undefined, { renderer: 'svg' });
    chartRef.current = chart;

    const observer = new ResizeObserver(() => {
      chart.resize();
    });
    observer.observe(el);

    return () => {
      observer.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    const finalOption = lang === 'en' ? (translateChartValue(option) as EChartsOption) : option;
    chart.setOption(finalOption, { notMerge: true });
  }, [option, lang]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || !onChartClick) return;
    chart.off('click');
    chart.on('click', onChartClick);
    return () => {
      chart.off('click');
    };
  }, [onChartClick]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || !onDataZoomChange) return;
    const handler = (params: any) => {
      const batch = params?.batch?.[0];
      const start = typeof batch?.start === 'number' ? batch.start : typeof params?.start === 'number' ? params.start : 0;
      const end = typeof batch?.end === 'number' ? batch.end : typeof params?.end === 'number' ? params.end : 100;
      onDataZoomChange(start, end);
    };
    chart.off('datazoom');
    chart.on('datazoom', handler);
    return () => {
      chart.off('datazoom');
    };
  }, [onDataZoomChange]);

  return (
    <div
      ref={containerRef}
      style={{ height: typeof height === 'number' ? `${height}px` : height, width: '100%' }}
      className={className}
    />
  );
});
EChartBox.displayName = 'EChartBox';
