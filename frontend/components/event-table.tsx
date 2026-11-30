'use client';

import { Activity, Globe2 } from 'lucide-react';
import { EmptyState } from '@/components/empty-state';
import type { SecurityEvent } from '@/lib/types';
import { formatTimeOnly, getRiskColor } from '@/lib/utils';

interface EventTableProps {
  events: SecurityEvent[];
  compact?: boolean;
  onResetFilters?: () => void;
}

export function EventTable({
  events,
  compact = false,
  onResetFilters,
}: EventTableProps) {
  if (events.length === 0) {
    return (
      <EmptyState
        title="No security events found"
        description="Try adjusting your search query or outcome/source filters."
        icon={<Activity size={20} />}
        action={
          onResetFilters ? (
            <button
              type="button"
              onClick={onResetFilters}
              className="rounded-md px-3 py-1.5 text-[11px] font-medium"
              style={{
                backgroundColor: '#161d27',
                border: '1px solid var(--line)',
                color: 'var(--lime)',
              }}
            >
              Clear filters
            </button>
          ) : undefined
        }
      />
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[760px] border-collapse text-left">
        <thead>
          <tr
            className="text-[10px] tracking-[0.07em] uppercase"
            style={{ backgroundColor: '#0d1117', color: '#788392' }}
          >
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Time</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Identity</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Action</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Source IP</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Location</th>
            {!compact ? (
              <th className="px-4 py-2.5 font-medium whitespace-nowrap">Device</th>
            ) : null}
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Risk</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Result</th>
          </tr>
        </thead>
        <tbody>
          {events.map((evt) => {
            const isFailure = evt.outcome === 'Failure';
            return (
              <tr
                key={evt.id}
                className="border-t transition-colors hover:bg-white/[0.02]"
                style={{ borderColor: '#1c242e' }}
              >
                <td className="mono muted px-4 py-2.5 text-[11px] whitespace-nowrap">
                  {formatTimeOnly(evt.timestamp)}
                </td>
                <td className="mono px-4 py-2.5 text-[11px] whitespace-nowrap" style={{ color: 'var(--text)' }}>
                  {evt.user_principal}
                </td>
                <td className="px-4 py-2.5 text-[11px] whitespace-nowrap" style={{ color: '#d0d7e2' }}>
                  <span>{evt.action}</span>
                  {!compact && evt.source ? (
                    <span
                      className="mono ml-2 rounded px-1.5 py-0.5 text-[9px]"
                      style={{
                        backgroundColor: '#151c25',
                        border: '1px solid var(--line)',
                        color: 'var(--muted)',
                      }}
                    >
                      {evt.source}
                    </span>
                  ) : null}
                </td>
                <td className="mono px-4 py-2.5 text-[11px] whitespace-nowrap" style={{ color: '#b1bac6' }}>
                  {evt.source_ip}
                </td>
                <td className="px-4 py-2.5 text-[11px] whitespace-nowrap" style={{ color: '#a5aebb' }}>
                  <span className="inline-flex items-center gap-1.5">
                    <Globe2 size={12} />
                    {evt.location}
                  </span>
                </td>
                {!compact ? (
                  <td className="px-4 py-2.5 text-[11px] whitespace-nowrap" style={{ color: '#9ca6b4' }}>
                    {evt.device}
                  </td>
                ) : null}
                <td
                  className="mono px-4 py-2.5 text-[11px] font-semibold whitespace-nowrap"
                  style={{ color: getRiskColor(evt.risk_score) }}
                >
                  {evt.risk_score}
                </td>
                <td className="px-4 py-2.5 whitespace-nowrap">
                  <span
                    className="inline-flex items-center gap-1.5 text-[11px] font-medium"
                    style={{ color: isFailure ? 'var(--red)' : '#91d4a3' }}
                  >
                    <span aria-hidden="true">●</span>
                    <span>{evt.outcome}</span>
                  </span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
