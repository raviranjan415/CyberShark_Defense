import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import { apiClient } from '../../services/api/client';
import { cn } from '../../utils/cn';

export interface TimelineBucketPoint {
  start?: string;
  timestamp?: string;
  count: number;
  critical?: number;
  high?: number;
}

export interface EventsOverTimeChartProps {
  onTimeSelect?: (timeWindow: string) => void;
  className?: string;
  timeline?: TimelineBucketPoint[];
  title?: string;
  subtitle?: string;
  totalEventsOverride?: number;
  hideTimeSelector?: boolean;
}

const RANGE_TO_HOURS: Record<'15m' | '1h' | '24h' | '7d', number> = {
  '15m': 1,
  '1h': 1,
  '24h': 24,
  '7d': 168,
};

function formatBucketLabel(bucket: TimelineBucketPoint, idx: number): string {
  if (bucket.start) return bucket.start;
  if (bucket.timestamp) {
    const parsed = new Date(bucket.timestamp);
    if (!Number.isNaN(parsed.getTime())) {
      return parsed.toISOString().slice(11, 16);
    }
    return bucket.timestamp;
  }
  return `T+${idx}`;
}

export const EventsOverTimeChart: React.FC<EventsOverTimeChartProps> = ({
  onTimeSelect,
  className,
  timeline: externalTimeline,
  title,
  subtitle,
  totalEventsOverride,
  hideTimeSelector = false,
}) => {
  const [activeRange, setActiveRange] = useState<'15m' | '1h' | '24h' | '7d'>('24h');
  const hours = RANGE_TO_HOURS[activeRange];
  const hasExternalTimeline = Array.isArray(externalTimeline);

  const { data: agg } = useQuery({
    queryKey: ['events-aggregations-timeline', hours],
    queryFn: async () => {
      const res = await apiClient.get(`/events/aggregations?timeWindowHours=${hours}`);
      return res.data;
    },
    refetchInterval: hasExternalTimeline ? false : 5000,
    enabled: !hasExternalTimeline,
  });

  const rawTimeline: TimelineBucketPoint[] = hasExternalTimeline
    ? externalTimeline!
    : Array.isArray(agg?.timeline)
      ? agg.timeline
      : [];

  const timeline = rawTimeline.map((b, idx) => ({
    start: formatBucketLabel(b, idx),
    count: b.count || 0,
    critical: b.critical || 0,
    high: b.high || 0,
  }));

  const totalWindowEvents =
    typeof totalEventsOverride === 'number'
      ? totalEventsOverride
      : timeline.reduce((sum, b) => sum + (b.count || 0), 0);

  return (
    <div className={cn('bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 flex flex-col', className)}>
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-xs font-semibold text-slate-200 tracking-wider uppercase">
              {title || 'SECURITY EVENTS & SEVERITY FLOW OVER TIME'}
            </h3>
            {!hasExternalTimeline && (
              <span className="text-[10px] font-mono px-1.5 py-0.2 bg-cyan-950/60 border border-cyan-800/80 text-cyan-300 rounded">
                EPS: {Number(agg?.eps ?? 0).toFixed(2)}
              </span>
            )}
          </div>
          <p className="text-[11px] text-slate-400 mt-0.5">
            {subtitle || `Stored events in selected window (${totalWindowEvents.toLocaleString()} events).`}
          </p>
        </div>

        {/* Time range selector pills */}
        {!hideTimeSelector && (
          <div className="flex items-center gap-1 bg-[#090e18] border border-[#182235] p-0.5 rounded">
            {(['15m', '1h', '24h', '7d'] as const).map((r) => (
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
        )}
      </div>

      {/* Chart or Empty State */}
      <div className="w-full h-56 font-mono text-[11px]">
        {totalWindowEvents === 0 ? (
          <div className="w-full h-full flex flex-col items-center justify-center text-slate-500 border border-dashed border-[#182235] rounded">
            <span>No telemetry events recorded in the selected time window.</span>
            <span className="text-[10px] text-slate-600 mt-1">
              Live EPS is 0.00 — enroll an endpoint forwarder to begin streaming real events.
            </span>
          </div>
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={timeline} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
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
              <XAxis dataKey="start" stroke="#475569" tick={{ fill: '#64748b', fontSize: 10 }} />
              <YAxis stroke="#475569" tick={{ fill: '#64748b', fontSize: 10 }} allowDecimals={false} />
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
                dataKey="count"
                name="Events"
                stroke="#06b6d4"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#epsGradient)"
              />
              <Area
                type="monotone"
                dataKey="critical"
                name="Critical"
                stroke="#ef4444"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#critGradient)"
              />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
    </div>
  );
};
