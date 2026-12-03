import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip } from 'recharts';
import { apiClient, USE_MOCK_API } from '../../services/api/client';
import { Severity } from '../../types';
import { cn } from '../../utils/cn';

export interface SeverityDonutChartProps {
  onSelectSeverity?: (sev: Severity) => void;
  className?: string;
  countsBySeverity?: Record<string, number>;
  title?: string;
  subtitle?: string;
}

export const SeverityDonutChart: React.FC<SeverityDonutChartProps> = ({
  onSelectSeverity,
  className,
  countsBySeverity,
  title,
  subtitle,
}) => {
  const hasExternalCounts = countsBySeverity !== undefined;

  const { data: agg, isError, refetch } = useQuery({
    queryKey: ['events-aggregations-severity'],
    queryFn: async () => {
      if (USE_MOCK_API) {
        return { by_severity: {} };
      }
      const res = await apiClient.get('/events/aggregations?timeWindowHours=24');
      return res.data;
    },
    refetchInterval: hasExternalCounts ? false : 5000,
    enabled: !hasExternalCounts,
    retry: false,
  });

  const sevMap = (hasExternalCounts ? countsBySeverity : agg?.by_severity) || {};
  const data = [
    { name: 'Critical', value: Number(sevMap.critical || 0), color: '#ef4444', key: 'critical' as Severity },
    { name: 'High', value: Number(sevMap.high || 0), color: '#f97316', key: 'high' as Severity },
    { name: 'Medium', value: Number(sevMap.medium || 0), color: '#f59e0b', key: 'medium' as Severity },
    { name: 'Low', value: Number(sevMap.low || 0), color: '#10b981', key: 'low' as Severity },
    { name: 'Info', value: Number(sevMap.info || 0), color: '#06b6d4', key: 'info' as Severity },
  ];

  const total = data.reduce((acc, curr) => acc + curr.value, 0);
  const nonZeroData = data.filter((d) => d.value > 0);
  const resolvedTitle = title || (hasExternalCounts ? 'OPEN INCIDENTS BY SEVERITY' : 'EVENT SEVERITY SPECTRUM');
  const resolvedSubtitle =
    subtitle ||
    (hasExternalCounts
      ? `Distribution across ${total.toLocaleString()} active open incidents.`
      : `Distribution across ${total.toLocaleString()} indexed security events (24h).`);

  return (
    <div className={cn('bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 flex flex-col', className)}>
      <div className="border-b border-[#182235] pb-3 mb-3 flex items-start justify-between gap-2">
        <div>
          <h3 className="text-xs font-semibold text-slate-200 tracking-wider uppercase">
            {resolvedTitle}
          </h3>
          <p className="text-[11px] text-slate-400 mt-0.5">{resolvedSubtitle}</p>
        </div>
        {!hasExternalCounts && isError && (
          <button
            onClick={() => refetch()}
            className="text-[10px] font-mono text-red-300 underline hover:text-white"
          >
            Retry
          </button>
        )}
      </div>

      {!hasExternalCounts && isError ? (
        <div className="p-4 bg-red-950/40 border border-red-800/70 rounded text-xs font-mono text-red-200">
          Severity aggregation unavailable. Check backend /events/aggregations connectivity.
        </div>
      ) : (
        <div className="flex flex-col sm:flex-row items-center justify-between gap-4">
          {/* Donut Chart Container */}
          <div className="w-44 h-44 relative flex items-center justify-center">
            {total === 0 ? (
              <div className="w-32 h-32 rounded-full border-4 border-dashed border-[#1e2d47] flex flex-col items-center justify-center text-center">
                <span className="text-[10px] font-mono text-slate-500 uppercase">TOTAL</span>
                <span className="text-sm font-bold font-mono text-slate-300">0</span>
              </div>
            ) : (
              <>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={nonZeroData}
                      cx="50%"
                      cy="50%"
                      innerRadius={50}
                      outerRadius={68}
                      paddingAngle={3}
                      dataKey="value"
                      onClick={(entry) => onSelectSeverity?.(entry.key)}
                      className="cursor-pointer"
                    >
                      {nonZeroData.map((entry) => (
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

                <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none text-center">
                  <span className="text-[10px] font-mono text-slate-400 uppercase">TOTAL</span>
                  <span className="text-sm font-bold font-mono text-slate-100">
                    {total >= 1000 ? `${(total / 1000).toFixed(1)}k` : total}
                  </span>
                </div>
              </>
            )}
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
                    {total > 0 ? `${((item.value / total) * 100).toFixed(1)}%` : '0.0%'}
                  </span>
                </div>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
