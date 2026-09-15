import React, { useState } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import { cn } from '../../utils/cn';

export interface EventsOverTimeChartProps {
  onTimeSelect?: (timeWindow: string) => void;
  className?: string;
}

export const EventsOverTimeChart: React.FC<EventsOverTimeChartProps> = ({
  onTimeSelect,
  className,
}) => {
  const [activeRange, setActiveRange] = useState<'15m' | '1h' | '24h' | '7d'>('24h');

  // Realistic mock time-series data
  const data24h = [
    { time: '10:00', eps: 29420, critical: 4, high: 12, volume: 18200 },
    { time: '11:00', eps: 31100, critical: 3, high: 18, volume: 19400 },
    { time: '12:00', eps: 30850, critical: 6, high: 15, volume: 18900 },
    { time: '13:00', eps: 32400, critical: 8, high: 24, volume: 21300 },
    { time: '14:00', eps: 34150, critical: 14, high: 32, volume: 24500 }, // attack spike
    { time: '15:00', eps: 33800, critical: 11, high: 28, volume: 23100 },
    { time: '16:00', eps: 31900, critical: 7, high: 19, volume: 19800 },
    { time: '17:00', eps: 30400, critical: 4, high: 14, volume: 18500 },
    { time: '18:00', eps: 29800, critical: 3, high: 10, volume: 17900 },
    { time: '19:00', eps: 31200, critical: 5, high: 16, volume: 19100 },
    { time: '20:00', eps: 32800, critical: 9, high: 21, volume: 20400 },
    { time: '21:00', eps: 31327, critical: 7, high: 18, volume: 19500 },
  ];

  const ranges = ['15m', '1h', '24h', '7d'] as const;

  return (
    <div className={cn('bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 flex flex-col', className)}>
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-xs font-semibold text-slate-200 tracking-wider uppercase">
              SECURITY EVENTS & EPS FLOW OVER TIME
            </h3>
            <span className="text-[10px] font-mono px-1.5 py-0.2 bg-cyan-950/60 border border-cyan-800/80 text-cyan-300 rounded">
              REAL-TIME OSCILLATION
            </span>
          </div>
          <p className="text-[11px] text-slate-400 mt-0.5">
            Throughput index with correlated anomaly detection markers.
          </p>
        </div>

        {/* Time range selector pills */}
        <div className="flex items-center gap-1 bg-[#090e18] border border-[#182235] p-0.5 rounded">
          {ranges.map((r) => (
            <button
              key={r}
              onClick={() => {
                setActiveRange(r);
                onTimeSelect?.(r);
              }}
              className={cn(
                'px-2.5 py-1 text-[11px] font-mono rounded transition-colors',
                activeRange === r
                  ? 'bg-cyan-600 text-white font-semibold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-[#121b2f]'
              )}
            >
              {r.toUpperCase()}
            </button>
          ))}
        </div>
      </div>

      {/* Chart */}
      <div className="w-full h-56 font-mono text-[11px]">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data24h} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="epsGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4} />
                <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.0} />
              </linearGradient>
              <linearGradient id="critGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ef4444" stopOpacity={0.6} />
                <stop offset="95%" stopColor="#ef4444" stopOpacity={0.0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#182235" vertical={false} />
            <XAxis dataKey="time" stroke="#475569" tick={{ fill: '#64748b', fontSize: 10 }} />
            <YAxis stroke="#475569" tick={{ fill: '#64748b', fontSize: 10 }} />
            <Tooltip
              contentStyle={{
                backgroundColor: '#0c121e',
                borderColor: '#1f2d47',
                borderRadius: '6px',
                color: '#e2e8f0',
                fontSize: '11px',
                fontFamily: 'JetBrains Mono',
              }}
              itemStyle={{ color: '#06b6d4' }}
            />
            <Area
              type="monotone"
              dataKey="eps"
              name="EPS Stream"
              stroke="#06b6d4"
              strokeWidth={2}
              fillOpacity={1}
              fill="url(#epsGradient)"
            />
            <Area
              type="monotone"
              dataKey="critical"
              name="Critical Alerts"
              stroke="#ef4444"
              strokeWidth={1.5}
              fillOpacity={1}
              fill="url(#critGradient)"
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      {/* Legend & Stats Summary */}
      <div className="flex items-center justify-between border-t border-[#182235] pt-3 mt-2 text-[11px] font-mono text-slate-400">
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-cyan-400" />
            <span>Telemetry EPS</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-red-500" />
            <span>Critical Alert Volume</span>
          </div>
        </div>
        <div>
          Peak: <strong className="text-cyan-300">34,150 EPS</strong> at 14:00 UTC
        </div>
      </div>
    </div>
  );
};
