'use client';

import { useEffect, useMemo, useState } from 'react';
import { ChevronDown } from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { SkeletonBlock } from '@/components/loading-skeleton';

interface EventChartProps {
  data: { hour: string; events: number }[];
}

type WindowOption = '24h' | '12h' | '6h';

export function EventChart({ data }: EventChartProps) {
  const [mounted, setMounted] = useState(false);
  const [windowRange, setWindowRange] = useState<WindowOption>('24h');

  useEffect(() => {
    setMounted(true);
  }, []);

  const visibleData = useMemo(() => {
    if (!data?.length) return [];
    if (windowRange === '6h') return data.slice(-6);
    if (windowRange === '12h') return data.slice(-12);
    return data;
  }, [data, windowRange]);

  return (
    <section className="panel flex flex-col p-4 sm:p-5">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="m-0 text-[13px] font-semibold" style={{ color: 'var(--text)' }}>
            Security event volume
          </h2>
          <div className="muted mt-1 text-[11px]">
            Events monitored <span style={{ color: '#d7dce4' }}>· {windowRange === '24h' ? '24 hours' : windowRange === '12h' ? '12 hours' : '6 hours'}</span>
          </div>
        </div>
        <div className="relative">
          <select
            aria-label="Chart time range"
            value={windowRange}
            onChange={(e) => setWindowRange(e.target.value as WindowOption)}
            className="appearance-none rounded-md py-1.5 pr-7 pl-2.5 text-[11px] outline-none"
            style={{
              color: '#b4bdca',
              backgroundColor: '#171d25',
              border: '1px solid var(--line)',
            }}
          >
            <option value="24h">Last 24 hours</option>
            <option value="12h">Last 12 hours</option>
            <option value="6h">Last 6 hours</option>
          </select>
          <ChevronDown
            size={12}
            className="pointer-events-none absolute top-1/2 right-2 -translate-y-1/2"
            style={{ color: 'var(--muted)' }}
          />
        </div>
      </div>

      <div className="h-[185px] w-full">
        {!mounted ? (
          <SkeletonBlock className="h-full w-full" />
        ) : visibleData.length === 0 ? (
          <div className="muted flex h-full items-center justify-center text-[11px]">
            No hourly event telemetry available
          </div>
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={visibleData} margin={{ top: 8, right: 6, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="sentinelGreenFade" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#b6f36b" stopOpacity={0.26} />
                  <stop offset="95%" stopColor="#b6f36b" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="#202833" strokeDasharray="3 5" vertical={false} />
              <XAxis
                dataKey="hour"
                interval={windowRange === '24h' ? 3 : windowRange === '12h' ? 1 : 0}
                tick={{ fill: '#77818f', fontSize: 10, fontFamily: 'DM Mono, monospace' }}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                tick={{ fill: '#77818f', fontSize: 10, fontFamily: 'DM Mono, monospace' }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#141a21',
                  border: '1px solid #2c3540',
                  borderRadius: '6px',
                  color: '#e8edf4',
                  fontSize: '11px',
                }}
                labelStyle={{ color: '#828c9c', fontFamily: 'DM Mono, monospace', marginBottom: 2 }}
              />
              <Area
                type="monotone"
                dataKey="events"
                name="Events"
                stroke="#b6f36b"
                strokeWidth={2}
                fill="url(#sentinelGreenFade)"
                activeDot={{ r: 4, fill: '#b6f36b', stroke: '#080b10', strokeWidth: 2 }}
              />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
    </section>
  );
}
