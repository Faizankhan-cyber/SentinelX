'use client';

import { useRouter } from 'next/navigation';
import { ArrowRight, Clock3, ShieldCheck } from 'lucide-react';
import { EmptyState } from '@/components/empty-state';
import { SeverityBadge } from '@/components/severity-badge';
import { StatusBadge } from '@/components/status-badge';
import type { Incident } from '@/lib/types';
import { formatRelativeTime } from '@/lib/utils';

interface IncidentTableProps {
  incidents: Incident[];
  emptyTitle?: string;
  emptyDescription?: string;
  onResetFilters?: () => void;
}

export function IncidentTable({
  incidents,
  emptyTitle = 'No incidents match this view',
  emptyDescription = 'Try selecting another severity level or clearing your search query.',
  onResetFilters,
}: IncidentTableProps) {
  const router = useRouter();

  if (incidents.length === 0) {
    return (
      <EmptyState
        title={emptyTitle}
        description={emptyDescription}
        icon={<ShieldCheck size={20} />}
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
              Reset filters
            </button>
          ) : undefined
        }
      />
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[720px] border-collapse text-left">
        <thead>
          <tr
            className="text-[10px] tracking-[0.07em] uppercase"
            style={{ backgroundColor: '#0d1117', color: '#788392' }}
          >
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Severity</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Incident</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Identity</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">MITRE ATT&amp;CK</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Detected</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Status</th>
            <th className="px-4 py-2.5 font-medium" aria-label="Details" />
          </tr>
        </thead>
        <tbody>
          {incidents.map((inc) => (
            <tr
              key={inc.id}
              onClick={() => router.push(`/dashboard/incidents/${encodeURIComponent(inc.id)}`)}
              className="cursor-pointer border-t transition-colors hover:bg-white/[0.03]"
              style={{ borderColor: '#1c242e' }}
            >
              <td className="px-4 py-3">
                <SeverityBadge severity={inc.severity} />
              </td>
              <td className="px-4 py-3">
                <div className="text-[12px] font-medium whitespace-nowrap" style={{ color: 'var(--text)' }}>
                  {inc.title}
                </div>
                {inc.description ? (
                  <div className="muted mt-0.5 max-w-xs truncate text-[11px]">
                    {inc.description}
                  </div>
                ) : null}
              </td>
              <td className="mono px-4 py-3 text-[11px] whitespace-nowrap" style={{ color: '#a8b1bd' }}>
                {inc.assigned_to || 'Unassigned'}
              </td>
              <td className="mono px-4 py-3 text-[11px] whitespace-nowrap" style={{ color: '#9fa9b7' }}>
                {inc.mitre_technique}
                {inc.technique_name ? ` · ${inc.technique_name}` : ''}
              </td>
              <td className="muted px-4 py-3 text-[11px] whitespace-nowrap">
                <span className="inline-flex items-center gap-1.5">
                  <Clock3 size={12} />
                  {formatRelativeTime(inc.created_at)}
                </span>
              </td>
              <td className="px-4 py-3">
                <StatusBadge status={inc.status} />
              </td>
              <td className="px-4 py-3 text-right">
                <ArrowRight size={14} className="muted inline-block" />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
