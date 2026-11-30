'use client';

import { Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { Download, RefreshCw } from 'lucide-react';
import { ErrorState } from '@/components/error-state';
import { IncidentTable } from '@/components/incident-table';
import { KpiRowSkeleton, TableSkeleton } from '@/components/loading-skeleton';
import { PageHeader } from '@/components/page-header';
import { SearchInput } from '@/components/search-input';
import { ApiError, sentinelApi } from '@/lib/api';
import { SEVERITY_ORDER } from '@/lib/constants';
import type { Incident } from '@/lib/types';
import { exportToJson } from '@/lib/utils';

type SeverityFilter = 'All' | 'Critical' | 'High' | 'Medium' | 'Low';

function IncidentsContent() {
  const searchParams = useSearchParams();
  const initialQuery = searchParams.get('q') || '';

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('All');
  const [searchQuery, setSearchQuery] = useState(initialQuery);

  useEffect(() => {
    const qParam = searchParams.get('q');
    if (qParam !== null) {
      setSearchQuery(qParam);
    }
  }, [searchParams]);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await sentinelApi.getIncidents();
      setIncidents(data);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.detail : 'Unable to retrieve incidents from SentinelX API.'
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  const stats = useMemo(() => {
    const open = incidents.filter((i) => i.status === 'open').length;
    const critical = incidents.filter((i) => i.severity === 'critical').length;
    const investigating = incidents.filter((i) => i.status === 'investigating').length;
    return { open, critical, investigating };
  }, [incidents]);

  const filteredIncidents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return [...incidents]
      .filter((inc) => {
        if (severityFilter !== 'All' && inc.severity !== severityFilter.toLowerCase()) {
          return false;
        }
        if (!q) return true;
        return [
          inc.id,
          inc.title,
          inc.description,
          inc.assigned_to || '',
          inc.mitre_technique,
          inc.technique_name,
        ]
          .join(' ')
          .toLowerCase()
          .includes(q);
      })
      .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  }, [incidents, severityFilter, searchQuery]);

  function resetFilters() {
    setSeverityFilter('All');
    setSearchQuery('');
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Incident management"
        subtitle="Investigate, prioritize and resolve cloud security threats."
        actions={
          <>
            <button
              type="button"
              onClick={loadIncidents}
              disabled={loading}
              className="inline-flex h-8.5 items-center gap-1.5 rounded-md px-3 text-[11px] font-medium disabled:opacity-50"
              style={{
                backgroundColor: '#121820',
                border: '1px solid var(--line)',
                color: 'var(--text)',
              }}
            >
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={() => exportToJson('sentinelx-incidents.json', filteredIncidents)}
              disabled={loading || filteredIncidents.length === 0}
              className="inline-flex h-8.5 items-center gap-1.5 rounded-md px-3 text-[11px] font-medium disabled:opacity-50"
              style={{
                backgroundColor: '#121820',
                border: '1px solid var(--line)',
                color: '#c3cad5',
              }}
            >
              <Download size={13} />
              <span>Export</span>
            </button>
          </>
        }
      />

      {error ? (
        <ErrorState
          title="Failed to load incidents"
          message={error}
          onRetry={loadIncidents}
        />
      ) : loading ? (
        <div className="space-y-4">
          <KpiRowSkeleton count={3} />
          <TableSkeleton rows={6} columns={6} />
        </div>
      ) : (
        <>
          {/* Stats Cards */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="panel px-4 py-3.5">
              <div className="muted text-[11px]">Open incidents</div>
              <div className="heading mt-1.5 text-[24px] font-semibold" style={{ color: 'var(--text)' }}>
                {stats.open}
              </div>
              <div className="mono mt-1 text-[10px]" style={{ color: 'var(--muted)' }}>
                Awaiting triage
              </div>
            </div>
            <div className="panel px-4 py-3.5">
              <div className="muted text-[11px]">Critical severity</div>
              <div className="heading mt-1.5 text-[24px] font-semibold" style={{ color: 'var(--red)' }}>
                {stats.critical}
              </div>
              <div className="mono mt-1 text-[10px]" style={{ color: 'var(--red)' }}>
                Immediate response required
              </div>
            </div>
            <div className="panel px-4 py-3.5">
              <div className="muted text-[11px]">Investigating</div>
              <div className="heading mt-1.5 text-[24px] font-semibold" style={{ color: 'var(--orange)' }}>
                {stats.investigating}
              </div>
              <div className="mono mt-1 text-[10px]" style={{ color: 'var(--muted)' }}>
                Active analyst review
              </div>
            </div>
          </div>

          {/* Filter & Search Toolbar */}
          <div className="panel flex flex-col justify-between gap-3 p-3.5 sm:flex-row sm:items-center">
            <div className="flex flex-wrap items-center gap-1.5">
              {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((level) => {
                const active = severityFilter === level;
                return (
                  <button
                    key={level}
                    type="button"
                    onClick={() => setSeverityFilter(level)}
                    className="rounded-md px-3 py-1.5 text-[11px] font-medium transition-colors"
                    style={{
                      backgroundColor: active ? 'rgba(182, 243, 107, 0.1)' : '#141a23',
                      border: active
                        ? '1px solid rgba(182, 243, 107, 0.35)'
                        : '1px solid var(--line)',
                      color: active ? 'var(--lime)' : '#a0a8b5',
                    }}
                  >
                    {level}
                  </button>
                );
              })}
            </div>
            <div className="w-full sm:w-72">
              <SearchInput
                value={searchQuery}
                onChange={setSearchQuery}
                placeholder="Search title, identity, MITRE ID..."
              />
            </div>
          </div>

          {/* Incidents Table */}
          <div className="panel overflow-hidden">
            <IncidentTable
              incidents={filteredIncidents}
              onResetFilters={
                severityFilter !== 'All' || searchQuery ? resetFilters : undefined
              }
            />
          </div>
        </>
      )}
    </div>
  );
}

export default function IncidentsPage() {
  return (
    <Suspense
      fallback={
        <div className="space-y-4">
          <KpiRowSkeleton count={3} />
          <TableSkeleton rows={6} columns={6} />
        </div>
      }
    >
      <IncidentsContent />
    </Suspense>
  );
}
