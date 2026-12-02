'use client';

import { Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { ChevronLeft, ChevronRight, Download, RefreshCw, Zap } from 'lucide-react';
import { ErrorState } from '@/components/error-state';
import { EventTable } from '@/components/event-table';
import { TableSkeleton } from '@/components/loading-skeleton';
import { PageHeader } from '@/components/page-header';
import { SearchInput } from '@/components/search-input';
import { ApiError, sentinelApi } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { EVENT_OUTCOMES, EVENT_SOURCES } from '@/lib/constants';
import type { SecurityEvent } from '@/lib/types';
import { exportToJson } from '@/lib/utils';

function ActivityContent() {
  const searchParams = useSearchParams();
  const initialQuery = searchParams.get('q') || '';
  const { user } = useAuth();
  const canSimulate = user?.role === 'admin' || user?.role === 'analyst';

  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [simScenario, setSimScenario] = useState<
    'brute_force' | 'suspicious_login' | 'privilege_escalation' | 'data_exfiltration'
  >('brute_force');
  const [simulating, setSimulating] = useState(false);
  const [simNotice, setSimNotice] = useState<{
    detail: string;
    incidentIds: string[];
  } | null>(null);

  const [searchQuery, setSearchQuery] = useState(initialQuery);
  const [outcomeFilter, setOutcomeFilter] = useState<string>('All');
  const [sourceFilter, setSourceFilter] = useState<string>('All');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  useEffect(() => {
    const qParam = searchParams.get('q');
    if (qParam !== null) {
      setSearchQuery(qParam);
      setPage(1);
    }
  }, [searchParams]);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await sentinelApi.getEvents({
        q: searchQuery.trim() || undefined,
        outcome: outcomeFilter !== 'All' ? outcomeFilter : undefined,
        source: sourceFilter !== 'All' ? sourceFilter : undefined,
        limit: 100,
      });
      setEvents(res.items);
      setTotalCount(res.total);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.detail : 'Unable to fetch security activity telemetry.'
      );
    } finally {
      setLoading(false);
    }
  }, [searchQuery, outcomeFilter, sourceFilter]);

  useEffect(() => {
    loadEvents();
  }, [loadEvents]);

  // Apply client-side refinement in case backend ignores source/q filtering
  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((evt) => {
      if (outcomeFilter !== 'All' && evt.outcome.toLowerCase() !== outcomeFilter.toLowerCase()) {
        return false;
      }
      if (sourceFilter !== 'All' && evt.source.toLowerCase() !== sourceFilter.toLowerCase()) {
        return false;
      }
      if (!q) return true;
      return [
        evt.id,
        evt.user_principal,
        evt.action,
        evt.source_ip,
        evt.location,
        evt.device,
        evt.source,
      ]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [events, searchQuery, outcomeFilter, sourceFilter]);

  const effectiveTotal = Math.max(filteredEvents.length, 0);
  const totalPages = Math.max(1, Math.ceil(effectiveTotal / pageSize));
  const safePage = Math.min(page, totalPages);

  const paginatedEvents = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredEvents.slice(start, start + pageSize);
  }, [filteredEvents, safePage, pageSize]);

  function resetFilters() {
    setSearchQuery('');
    setOutcomeFilter('All');
    setSourceFilter('All');
    setPage(1);
  }

  async function handleSimulateAttack() {
    if (!canSimulate || simulating) return;
    setSimulating(true);
    setSimNotice(null);
    try {
      const res = await sentinelApi.simulateAttack({ scenario: simScenario });
      setSimNotice({ detail: res.detail, incidentIds: res.incident_ids });
      setPage(1);
      await loadEvents();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Unable to simulate attack telemetry.');
    } finally {
      setSimulating(false);
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Security activity"
        subtitle="Full telemetry stream across Microsoft Entra ID, Azure Activity, and Microsoft 365."
        actions={
          <>
            {canSimulate ? (
              <div className="flex items-center gap-1.5">
                <select
                  aria-label="Attack simulation scenario"
                  value={simScenario}
                  onChange={(e) => setSimScenario(e.target.value as typeof simScenario)}
                  className="h-8.5 rounded-md px-2.5 text-[11px] font-medium outline-none"
                  style={{
                    backgroundColor: '#121820',
                    border: '1px solid var(--line)',
                    color: 'var(--text)',
                  }}
                >
                  <option value="brute_force">Brute Force (T1110)</option>
                  <option value="suspicious_login">Suspicious Login (T1078)</option>
                  <option value="privilege_escalation">Privilege Escalation (T1098)</option>
                  <option value="data_exfiltration">Data Exfiltration (T1530)</option>
                </select>
                <button
                  type="button"
                  onClick={handleSimulateAttack}
                  disabled={simulating}
                  className="inline-flex h-8.5 items-center gap-1.5 rounded-md px-3 text-[11px] font-semibold disabled:opacity-50"
                  style={{
                    backgroundColor: 'rgba(182, 243, 107, 0.14)',
                    border: '1px solid rgba(182, 243, 107, 0.35)',
                    color: 'var(--lime)',
                  }}
                >
                  <Zap size={13} />
                  <span>{simulating ? 'Simulating…' : 'Simulate Attack'}</span>
                </button>
              </div>
            ) : null}
            <button
              type="button"
              onClick={loadEvents}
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
              onClick={() => exportToJson('sentinelx-events.json', filteredEvents)}
              disabled={loading || filteredEvents.length === 0}
              className="inline-flex h-8.5 items-center gap-1.5 rounded-md px-3 text-[11px] font-medium disabled:opacity-50"
              style={{
                backgroundColor: '#121820',
                border: '1px solid var(--line)',
                color: '#c3cad5',
              }}
            >
              <Download size={13} />
              <span>Export JSON</span>
            </button>
          </>
        }
      />

      {/* Filter Bar */}
      {simNotice ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md px-3.5 py-2.5 text-[12px]"
          style={{
            backgroundColor: 'rgba(182, 243, 107, 0.09)',
            border: '1px solid rgba(182, 243, 107, 0.28)',
            color: 'var(--lime)',
          }}
        >
          <span>{simNotice.detail}</span>
          {simNotice.incidentIds.length > 0 ? (
            <Link
              href={`/dashboard/incidents/${encodeURIComponent(simNotice.incidentIds[0])}`}
              className="mono font-semibold underline"
              style={{ color: 'var(--lime)' }}
            >
              Inspect {simNotice.incidentIds[0]} →
            </Link>
          ) : null}
        </div>
      ) : null}
      <div className="panel flex flex-col gap-3 p-3.5 lg:flex-row lg:items-center lg:justify-between">
        <div className="w-full lg:max-w-sm">
          <SearchInput
            value={searchQuery}
            onChange={(val) => {
              setSearchQuery(val);
              setPage(1);
            }}
            placeholder="Search identity, IP, location, action..."
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {/* Outcome Filter */}
          <div className="flex items-center gap-1.5">
            <span className="mono muted text-[10px] uppercase">Outcome:</span>
            <div className="flex gap-1">
              {EVENT_OUTCOMES.map((out) => {
                const active = outcomeFilter === out;
                return (
                  <button
                    key={out}
                    type="button"
                    onClick={() => {
                      setOutcomeFilter(out);
                      setPage(1);
                    }}
                    className="rounded px-2.5 py-1 text-[11px] font-medium transition-colors"
                    style={{
                      backgroundColor: active ? 'rgba(182, 243, 107, 0.1)' : '#141a23',
                      border: active
                        ? '1px solid rgba(182, 243, 107, 0.35)'
                        : '1px solid var(--line)',
                      color: active ? 'var(--lime)' : '#a0a8b5',
                    }}
                  >
                    {out}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Source Filter */}
          <div className="flex items-center gap-1.5">
            <label
              htmlFor="source-filter-select"
              className="mono muted text-[10px] uppercase"
            >
              Source:
            </label>
            <select
              id="source-filter-select"
              value={sourceFilter}
              onChange={(e) => {
                setSourceFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-md px-2.5 py-1 text-[11px] outline-none"
              style={{
                backgroundColor: '#141a23',
                border: '1px solid var(--line)',
                color: 'var(--text)',
              }}
            >
              {EVENT_SOURCES.map((src) => (
                <option key={src} value={src}>
                  {src}
                </option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {error ? (
        <ErrorState
          title="Unable to load security events"
          message={error}
          onRetry={loadEvents}
        />
      ) : loading ? (
        <TableSkeleton rows={8} columns={8} />
      ) : (
        <div className="panel overflow-hidden">
          <EventTable
            events={paginatedEvents}
            onResetFilters={
              searchQuery || outcomeFilter !== 'All' || sourceFilter !== 'All'
                ? resetFilters
                : undefined
            }
          />

          {/* Pagination Footer */}
          {effectiveTotal > 0 ? (
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-t px-4 py-3 text-[11px]"
              style={{ borderColor: 'var(--line)' }}
            >
              <div className="muted">
                Showing{' '}
                <span className="mono" style={{ color: 'var(--text)' }}>
                  {(safePage - 1) * pageSize + 1}–
                  {Math.min(safePage * pageSize, effectiveTotal)}
                </span>{' '}
                of{' '}
                <span className="mono" style={{ color: 'var(--text)' }}>
                  {Math.max(effectiveTotal, totalCount > events.length ? totalCount : effectiveTotal)}
                </span>{' '}
                events
              </div>

              <div className="flex items-center gap-3">
                <div className="flex items-center gap-1.5">
                  <span className="muted text-[10px]">Rows:</span>
                  <select
                    aria-label="Events per page"
                    value={pageSize}
                    onChange={(e) => {
                      setPageSize(Number(e.target.value));
                      setPage(1);
                    }}
                    className="rounded px-2 py-1 text-[11px] outline-none"
                    style={{
                      backgroundColor: '#141a23',
                      border: '1px solid var(--line)',
                      color: 'var(--text)',
                    }}
                  >
                    {[5, 10, 25, 50].map((size) => (
                      <option key={size} value={size}>
                        {size}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    aria-label="Previous page"
                    className="inline-flex h-7 w-7 items-center justify-center rounded disabled:opacity-40"
                    style={{
                      backgroundColor: '#141a23',
                      border: '1px solid var(--line)',
                      color: 'var(--text)',
                    }}
                  >
                    <ChevronLeft size={14} />
                  </button>
                  <span className="mono px-2 text-[11px]" style={{ color: '#c4cdd9' }}>
                    {safePage} / {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    aria-label="Next page"
                    className="inline-flex h-7 w-7 items-center justify-center rounded disabled:opacity-40"
                    style={{
                      backgroundColor: '#141a23',
                      border: '1px solid var(--line)',
                      color: 'var(--text)',
                    }}
                  >
                    <ChevronRight size={14} />
                  </button>
                </div>
              </div>
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}

export default function ActivityPage() {
  return (
    <Suspense fallback={<TableSkeleton rows={8} columns={8} />}>
      <ActivityContent />
    </Suspense>
  );
}
