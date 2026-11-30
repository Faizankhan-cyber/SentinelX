'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { ErrorState } from '@/components/error-state';
import { IdentityTable } from '@/components/identity-table';
import { TableSkeleton } from '@/components/loading-skeleton';
import { PageHeader } from '@/components/page-header';
import { SearchInput } from '@/components/search-input';
import { ApiError, sentinelApi } from '@/lib/api';
import { SEVERITY_ORDER } from '@/lib/constants';
import type { Identity } from '@/lib/types';

type RiskFilter = 'All' | 'Critical' | 'High' | 'Medium' | 'Low';

export default function IdentitiesPage() {
  const [identities, setIdentities] = useState<Identity[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('All');

  const loadIdentities = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await sentinelApi.getIdentities();
      setIdentities(data);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.detail
          : 'Unable to fetch directory identity posture.'
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadIdentities();
  }, [loadIdentities]);

  const highRiskIdentities = useMemo(
    () =>
      identities.filter(
        (id) => id.risk_level === 'critical' || id.risk_level === 'high'
      ),
    [identities]
  );

  const missingMfaCount = useMemo(
    () => identities.filter((id) => !id.mfa_enabled).length,
    [identities]
  );

  const filteredIdentities = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return [...identities]
      .filter((id) => {
        if (riskFilter !== 'All' && id.risk_level !== riskFilter.toLowerCase()) {
          return false;
        }
        if (!q) return true;
        return [
          id.user_principal,
          id.display_name,
          id.role,
          id.privilege_type,
        ]
          .join(' ')
          .toLowerCase()
          .includes(q);
      })
      .sort((a, b) => SEVERITY_ORDER[a.risk_level] - SEVERITY_ORDER[b.risk_level]);
  }, [identities, searchQuery, riskFilter]);

  function resetFilters() {
    setSearchQuery('');
    setRiskFilter('All');
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Identity security"
        subtitle="Risk posture, role exposure, and least-privilege insights across Entra ID."
        actions={
          <button
            type="button"
            onClick={loadIdentities}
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
        }
      />

      {error ? (
        <ErrorState
          title="Unable to load identity posture"
          message={error}
          onRetry={loadIdentities}
        />
      ) : loading ? (
        <TableSkeleton rows={5} columns={6} />
      ) : (
        <>
          {/* Alert Banner */}
          <div
            className="panel flex flex-col gap-3 p-4 sm:flex-row sm:items-center"
            style={{
              borderColor:
                highRiskIdentities.length > 0
                  ? 'rgba(255, 97, 112, 0.28)'
                  : 'rgba(182, 243, 107, 0.25)',
            }}
          >
            <div
              className="grid h-10 w-10 shrink-0 place-items-center rounded-lg"
              style={{
                backgroundColor:
                  highRiskIdentities.length > 0
                    ? 'rgba(255, 97, 112, 0.14)'
                    : 'rgba(182, 243, 107, 0.12)',
                color: highRiskIdentities.length > 0 ? 'var(--red)' : 'var(--lime)',
              }}
            >
              <AlertTriangle size={18} />
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-semibold" style={{ color: 'var(--text)' }}>
                {highRiskIdentities.length} high-risk{' '}
                {highRiskIdentities.length === 1 ? 'identity requires' : 'identities require'}{' '}
                review
              </div>
              <div className="muted mt-0.5 text-[11px]">
                {missingMfaCount > 0
                  ? `${missingMfaCount} privileged account(s) without MFA enforcement detected. Click any row to inspect posture and linked telemetry.`
                  : 'Click any identity row to expand privilege posture and investigate linked events.'}
              </div>
            </div>
          </div>

          {/* Search & Filter */}
          <div className="panel flex flex-col justify-between gap-3 p-3.5 sm:flex-row sm:items-center">
            <div className="flex flex-wrap items-center gap-1.5">
              {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((tier) => {
                const active = riskFilter === tier;
                return (
                  <button
                    key={tier}
                    type="button"
                    onClick={() => setRiskFilter(tier)}
                    className="rounded-md px-3 py-1.5 text-[11px] font-medium transition-colors"
                    style={{
                      backgroundColor: active ? 'rgba(182, 243, 107, 0.1)' : '#141a23',
                      border: active
                        ? '1px solid rgba(182, 243, 107, 0.35)'
                        : '1px solid var(--line)',
                      color: active ? 'var(--lime)' : '#a0a8b5',
                    }}
                  >
                    {tier}
                  </button>
                );
              })}
            </div>
            <div className="w-full sm:w-72">
              <SearchInput
                value={searchQuery}
                onChange={setSearchQuery}
                placeholder="Search identity, role, privilege..."
              />
            </div>
          </div>

          <div className="panel overflow-hidden">
            <IdentityTable
              identities={filteredIdentities}
              onResetFilters={
                searchQuery || riskFilter !== 'All' ? resetFilters : undefined
              }
            />
          </div>
        </>
      )}
    </div>
  );
}
