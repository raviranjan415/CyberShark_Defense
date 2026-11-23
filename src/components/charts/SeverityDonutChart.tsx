import React from 'react';
import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip } from 'recharts';
import { Severity } from '../../types';
import { cn } from '../../utils/cn';

export interface SeverityDonutChartProps {
  onSelectSeverity?: (sev: Severity) => void;
  className?: string;
}

export const SeverityDonutChart: React.FC<SeverityDonutChartProps> = ({
  onSelectSeverity,
  className,
}) => {
  const data = [
    { name: 'Critical', value: 23, color: '#ef4444', key: 'critical' as Severity },
    { name: 'High', value: 89, color: '#f97316', key: 'high' as Severity },
    { name: 'Medium', value: 312, color: '#f59e0b', key: 'medium' as Severity },
    { name: 'Low', value: 1420, color: '#10b981', key: 'low' as Severity },
    { name: 'Info', value: 26699, color: '#06b6d4', key: 'info' as Severity },
  ];

  const total = data.reduce((acc, curr) => acc + curr.value, 0);

  return (
    <div className={cn('bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 flex flex-col', className)}>
      <div className="border-b border-[#182235] pb-3 mb-3">
        <h3 className="text-xs font-semibold text-slate-200 tracking-wider uppercase">
          EVENT SEVERITY SPECTRUM
        </h3>
        <p className="text-[11px] text-slate-400 mt-0.5">
          Distribution across 28,543 processed security events.
        </p>
      </div>

      <div className="flex flex-col sm:flex-row items-center justify-between gap-4">
        {/* Donut Chart Container */}
        <div className="w-44 h-44 relative">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={data}
                cx="50%"
                cy="50%"
                innerRadius={50}
                outerRadius={68}
                paddingAngle={3}
                dataKey="value"
                onClick={(entry) => onSelectSeverity?.(entry.key)}
                className="cursor-pointer"
              >
                {data.map((entry) => (
                  <Cell
                    key={entry.name}
                    fill={entry.color}
                    stroke="#0e1526"
                    strokeWidth={2}
                    className="hover:opacity-80 transition-opacity"
                  />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0c121e',
                  borderColor: '#1f2d47',
                  borderRadius: '6px',
                  color: '#e2e8f0',
                  fontSize: '11px',
                  fontFamily: 'JetBrains Mono',
                }}
              />
            </PieChart>
          </ResponsiveContainer>

          {/* Centered Total Count */}
          <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none text-center">
            <span className="text-[10px] font-mono text-slate-400 uppercase">TOTAL</span>
            <span className="text-sm font-bold font-mono text-slate-100">
              {(total / 1000).toFixed(1)}k
            </span>
          </div>
        </div>

        {/* Legend Breakdown */}
        <div className="flex-1 w-full space-y-1.5 font-mono text-xs">
          {data.map((item) => (
            <button
              key={item.name}
              onClick={() => onSelectSeverity?.(item.key)}
              className="w-full flex items-center justify-between p-1.5 rounded hover:bg-[#121b2f] transition-colors text-left"
            >
              <div className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: item.color }} />
                <span className="text-slate-300 font-sans">{item.name}</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="font-semibold text-slate-200">{item.value.toLocaleString()}</span>
                <span className="text-[10px] text-slate-500 w-10 text-right">
                  {((item.value / total) * 100).toFixed(1)}%
                </span>
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
};
