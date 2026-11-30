'use client';

import { Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { ChevronLeft, ChevronRight, Download, RefreshCw } from 'lucide-react';
import { AuditTable } from '@/components/audit-table';
import { ErrorState } from '@/components/error-state';
import { TableSkeleton } from '@/components/loading-skeleton';
import { PageHeader } from '@/components/page-header';
import { SearchInput } from '@/components/search-input';
import { ApiError, sentinelApi } from '@/lib/api';
import type { AuditLog } from '@/lib/types';
import { exportToJson } from '@/lib/utils';

function AuditContent() {
  const searchParams = useSearchParams();
  const initialQuery = searchParams.get('q') || '';

  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState(initialQuery);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  useEffect(() => {
    const qParam = searchParams.get('q');
    if (qParam !== null) {
      setSearchQuery(qParam);
      setPage(1);
    }
  }, [searchParams]);

  const loadAuditLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await sentinelApi.getAuditLogs({
        q: searchQuery.trim() || undefined,
      });
      setLogs(res.items);
      setTotalCount(res.total);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.detail
          : 'Unable to retrieve audit trail logs.'
      );
    } finally {
      setLoading(false);
    }
  }, [searchQuery]);

  useEffect(() => {
    loadAuditLogs();
  }, [loadAuditLogs]);

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return logs;
    return logs.filter((log) =>
      [
        log.id,
        log.user_email,
        log.action,
        log.resource_type,
        log.resource_id,
        log.ip_address,
        JSON.stringify(log.details ?? {}),
      ]
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }, [logs, searchQuery]);

  const effectiveTotal = filteredLogs.length;
  const totalPages = Math.max(1, Math.ceil(effectiveTotal / pageSize));
  const safePage = Math.min(page, totalPages);

  const paginatedLogs = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredLogs.slice(start, start + pageSize);
  }, [filteredLogs, safePage, pageSize]);

  return (
    <div className="space-y-4">
      <PageHeader
        title="Audit trail"
        subtitle="Immutable record of analyst investigations, incident state updates, and workspace access."
        actions={
          <>
            <button
              type="button"
              onClick={loadAuditLogs}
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
              onClick={() => exportToJson('sentinelx-audit-trail.json', filteredLogs)}
              disabled={loading || filteredLogs.length === 0}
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

      {/* Search Toolbar */}
      <div className="panel flex flex-col justify-between gap-3 p-3.5 sm:flex-row sm:items-center">
        <div className="w-full sm:max-w-md">
          <SearchInput
            value={searchQuery}
            onChange={(val) => {
              setSearchQuery(val);
              setPage(1);
            }}
            placeholder="Search actor, action, resource ID, IP address..."
          />
        </div>
        <div className="mono muted text-[11px]">
          {effectiveTotal} audit record{effectiveTotal === 1 ? '' : 's'}
        </div>
      </div>

      {error ? (
        <ErrorState
          title="Unable to load audit trail"
          message={error}
          onRetry={loadAuditLogs}
        />
      ) : loading ? (
        <TableSkeleton rows={7} columns={6} />
      ) : (
        <div className="panel overflow-hidden">
          <AuditTable
            logs={paginatedLogs}
            onResetFilters={searchQuery ? () => setSearchQuery('') : undefined}
          />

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
                  {Math.max(effectiveTotal, totalCount > logs.length ? totalCount : effectiveTotal)}
                </span>{' '}
                entries
              </div>

              <div className="flex items-center gap-3">
                <div className="flex items-center gap-1.5">
                  <span className="muted text-[10px]">Rows:</span>
                  <select
                    aria-label="Audit logs per page"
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

export default function AuditPage() {
  return (
    <Suspense fallback={<TableSkeleton rows={7} columns={6} />}>
      <AuditContent />
    </Suspense>
  );
}
