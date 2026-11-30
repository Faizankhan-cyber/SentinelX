'use client';

import React, { useState } from 'react';
import { ChevronDown, ChevronRight, Database } from 'lucide-react';
import { EmptyState } from '@/components/empty-state';
import type { AuditLog } from '@/lib/types';
import { formatDate } from '@/lib/utils';

interface AuditTableProps {
  logs: AuditLog[];
  onResetFilters?: () => void;
}

export function AuditTable({ logs, onResetFilters }: AuditTableProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (logs.length === 0) {
    return (
      <EmptyState
        title="No audit records found"
        description="Audit logs record incident status updates, authentication events, and policy changes."
        icon={<Database size={20} />}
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
              Clear search
            </button>
          ) : undefined
        }
      />
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[820px] border-collapse text-left">
        <thead>
          <tr
            className="text-[10px] tracking-[0.07em] uppercase"
            style={{ backgroundColor: '#0d1117', color: '#788392' }}
          >
            <th className="w-9 px-3 py-2.5" aria-label="Expand" />
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Timestamp</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">User</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Action</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Resource</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Details</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">IP Address</th>
          </tr>
        </thead>
        <tbody>
          {logs.map((log) => {
            const isExpanded = expandedId === log.id;
            const detailEntries = Object.entries(log.details || {});
            const detailSummary =
              detailEntries.length > 0
                ? detailEntries
                    .slice(0, 2)
                    .map(([k, v]) => `${k}: ${String(v)}`)
                    .join(' · ')
                : '—';

            return (
              <React.Fragment key={log.id}>
                <tr
                  onClick={() => setExpandedId(isExpanded ? null : log.id)}
                  className="cursor-pointer border-t transition-colors hover:bg-white/[0.02]"
                  style={{ borderColor: '#1c242e' }}
                >
                  <td className="px-3 py-3 text-center">
                    <span className="muted inline-flex items-center">
                      {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                    </span>
                  </td>
                  <td className="mono muted px-4 py-3 text-[11px] whitespace-nowrap">
                    {formatDate(log.timestamp)}
                  </td>
                  <td className="mono px-4 py-3 text-[11px] whitespace-nowrap" style={{ color: 'var(--text)' }}>
                    {log.user_email}
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <span
                      className="mono rounded px-2 py-0.5 text-[10px]"
                      style={{
                        backgroundColor: 'rgba(126, 167, 255, 0.1)',
                        border: '1px solid rgba(126, 167, 255, 0.24)',
                        color: 'var(--blue)',
                      }}
                    >
                      {log.action}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-[11px] whitespace-nowrap">
                    <span style={{ color: '#c4cdd9' }}>{log.resource_type}</span>
                    <span className="muted mx-1">/</span>
                    <span className="mono muted text-[10px]">{log.resource_id}</span>
                  </td>
                  <td className="muted max-w-xs truncate px-4 py-3 text-[11px]">
                    {detailSummary}
                  </td>
                  <td className="mono px-4 py-3 text-[11px] whitespace-nowrap" style={{ color: '#b1bac6' }}>
                    {log.ip_address}
                  </td>
                </tr>
                {isExpanded ? (
                  <tr style={{ backgroundColor: '#0b0f15' }}>
                    <td
                      colSpan={7}
                      className="border-t px-6 py-3.5"
                      style={{ borderColor: '#1c242e' }}
                    >
                      <div className="mono muted mb-1.5 text-[10px] uppercase">
                        Audit Payload ({log.id})
                      </div>
                      <pre
                        className="mono m-0 overflow-x-auto rounded-md p-3 text-[11px]"
                        style={{
                          backgroundColor: '#111720',
                          border: '1px solid var(--line)',
                          color: '#c4cdd9',
                        }}
                      >
                        {JSON.stringify(log.details ?? {}, null, 2)}
                      </pre>
                    </td>
                  </tr>
                ) : null}
              </React.Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
