'use client';

import { useEffect, useState } from 'react';
import { Ellipsis } from 'lucide-react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { SkeletonBlock } from '@/components/loading-skeleton';

interface ThreatDonutProps {
  breakdown: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}

const SEGMENTS = [
  { key: 'critical', label: 'Critical', color: '#ff6170' },
  { key: 'high', label: 'High', color: '#ffb761' },
  { key: 'medium', label: 'Medium', color: '#e8cb4a' },
  { key: 'low', label: 'Low', color: '#62c77b' },
] as const;

export function ThreatDonut({ breakdown }: ThreatDonutProps) {
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const total =
    breakdown.critical + breakdown.high + breakdown.medium + breakdown.low;

  const chartData =
    total > 0
      ? SEGMENTS.map((seg) => ({
          name: seg.label,
          value: breakdown[seg.key],
          color: seg.color,
        }))
      : [{ name: 'No detections', value: 1, color: '#202833' }];

  return (
    <section className="panel flex flex-col justify-between p-4 sm:p-5">
      <div className="mb-3 flex items-start justify-between">
        <div>
          <h2 className="m-0 text-[13px] font-semibold" style={{ color: 'var(--text)' }}>
            Threat landscape
          </h2>
          <div className="muted mt-1 text-[11px]">Detections by severity</div>
        </div>
        <Ellipsis size={17} className="muted" />
      </div>

      <div className="my-2 flex items-center gap-5">
        <div className="relative h-[122px] w-[122px] shrink-0">
          {!mounted ? (
            <SkeletonBlock className="h-full w-full rounded-full" />
          ) : (
            <>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={chartData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={38}
                    outerRadius={54}
                    paddingAngle={total > 0 ? 2 : 0}
                    stroke="none"
                    isAnimationActive={false}
                  >
                    {chartData.map((entry, idx) => (
                      <Cell key={idx} fill={entry.color} />
                    ))}
                  </Pie>
                  {total > 0 ? (
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#141a21',
                        border: '1px solid #2c3540',
                        borderRadius: '6px',
                        color: '#e8edf4',
                        fontSize: '11px',
                      }}
                    />
                  ) : null}
                </PieChart>
              </ResponsiveContainer>
              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
                <strong
                  className="heading text-[22px] leading-none font-semibold"
                  style={{ color: 'var(--text)' }}
                >
                  {total}
                </strong>
                <span className="muted mt-1 text-[10px]">detections</span>
              </div>
            </>
          )}
        </div>

        <div className="grid flex-1 gap-2.5">
          {SEGMENTS.map((seg) => (
            <div key={seg.key} className="flex items-center gap-2 text-[11px]">
              <span
                className="h-2 w-2 shrink-0 rounded-full"
                style={{ backgroundColor: seg.color }}
              />
              <span className="flex-1" style={{ color: '#b4bdc9' }}>
                {seg.label}
              </span>
              <span className="mono font-medium" style={{ color: 'var(--text)' }}>
                {breakdown[seg.key]}
              </span>
            </div>
          ))}
        </div>
      </div>

      <div
        className="mt-3 flex items-center justify-between border-t pt-3 text-[11px]"
        style={{ borderColor: 'var(--line)' }}
      >
        <span className="muted">High &amp; critical share</span>
        <span
          className="mono font-medium"
          style={{
            color:
              breakdown.critical + breakdown.high > 0 ? 'var(--red)' : 'var(--lime)',
          }}
        >
          {total > 0
            ? `${Math.round(((breakdown.critical + breakdown.high) / total) * 100)}%`
            : '0%'}
        </span>
      </div>
    </section>
  );
}
