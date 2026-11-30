'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import { Cloud, Layers, RefreshCw, Server, ShieldAlert } from 'lucide-react';
import { EmptyState } from '@/components/empty-state';
import { ErrorState } from '@/components/error-state';
import { KpiCard } from '@/components/kpi-card';
import { KpiRowSkeleton, TableSkeleton } from '@/components/loading-skeleton';
import { PageHeader } from '@/components/page-header';
import { SearchInput } from '@/components/search-input';
import { SeverityBadge } from '@/components/severity-badge';
import { ApiError, sentinelApi } from '@/lib/api';
import { SEVERITY_ORDER } from '@/lib/constants';
import type { CloudAsset } from '@/lib/types';

type RiskFilter = 'All' | 'Critical' | 'High' | 'Medium' | 'Low';

export default function AssetsPage() {
  const [assets, setAssets] = useState<CloudAsset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('All');

  const loadAssets = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await sentinelApi.getAssets();
      setAssets(data);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.detail
          : 'Unable to retrieve Azure cloud asset inventory.'
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAssets();
  }, [loadAssets]);

  const metrics = useMemo(() => {
    const subscriptions = new Set(assets.map((a) => a.subscription).filter(Boolean)).size;
    const findings = assets.filter(
      (a) => a.risk_level === 'critical' || a.risk_level === 'high'
    ).length;
    const criticalFindings = assets.filter((a) => a.risk_level === 'critical').length;
    return {
      subscriptions,
      totalResources: assets.length,
      findings,
      criticalFindings,
    };
  }, [assets]);

  const filteredAssets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return [...assets]
      .filter((asset) => {
        if (riskFilter !== 'All' && asset.risk_level !== riskFilter.toLowerCase()) {
          return false;
        }
        if (!q) return true;
        return [
          asset.name,
          asset.resource_type,
          asset.region,
          asset.status,
          asset.subscription,
        ]
          .join(' ')
          .toLowerCase()
          .includes(q);
      })
      .sort((a, b) => SEVERITY_ORDER[a.risk_level] - SEVERITY_ORDER[b.risk_level]);
  }, [assets, searchQuery, riskFilter]);

  function resetFilters() {
    setSearchQuery('');
    setRiskFilter('All');
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Cloud assets"
        subtitle="Connected Azure subscriptions and monitored resource inventory."
        actions={
          <button
            type="button"
            onClick={loadAssets}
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
          title="Unable to load cloud assets"
          message={error}
          onRetry={loadAssets}
        />
      ) : loading ? (
        <div className="space-y-4">
          <KpiRowSkeleton count={3} />
          <TableSkeleton rows={6} columns={6} />
        </div>
      ) : (
        <>
          {/* 3 KPI Cards */}
          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-3">
            <KpiCard
              icon={<Layers size={15} />}
              label="Azure Subscriptions"
              value={metrics.subscriptions}
              change="All connected"
              accent="var(--lime)"
              trend="up"
              trendGood
            />
            <KpiCard
              icon={<Server size={15} />}
              label="Monitored Resources"
              value={metrics.totalResources}
              change="Active telemetry coverage"
              accent="var(--blue)"
              trend="up"
              trendGood
            />
            <KpiCard
              icon={<ShieldAlert size={15} />}
              label="Configuration Findings"
              value={metrics.findings}
              change={`${metrics.criticalFindings} critical posture risk`}
              accent={metrics.findings > 0 ? 'var(--orange)' : 'var(--lime)'}
              trend={metrics.findings > 0 ? 'up' : 'down'}
              trendGood={metrics.findings === 0}
            />
          </div>

          {/* Filter & Search Bar */}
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
                placeholder="Search asset, type, region, subscription..."
              />
            </div>
          </div>

          {/* Assets Table */}
          <div className="panel overflow-hidden">
            {filteredAssets.length === 0 ? (
              <EmptyState
                title="No cloud assets match this filter"
                description="Try selecting another risk level or clearing your search query."
                icon={<Cloud size={20} />}
                action={
                  searchQuery || riskFilter !== 'All' ? (
                    <button
                      type="button"
                      onClick={resetFilters}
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
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[740px] border-collapse text-left">
                  <thead>
                    <tr
                      className="text-[10px] tracking-[0.07em] uppercase"
                      style={{ backgroundColor: '#0d1117', color: '#788392' }}
                    >
                      <th className="px-4 py-2.5 font-medium whitespace-nowrap">Name</th>
                      <th className="px-4 py-2.5 font-medium whitespace-nowrap">Type</th>
                      <th className="px-4 py-2.5 font-medium whitespace-nowrap">Region</th>
                      <th className="px-4 py-2.5 font-medium whitespace-nowrap">Status</th>
                      <th className="px-4 py-2.5 font-medium whitespace-nowrap">Risk Level</th>
                      <th className="px-4 py-2.5 font-medium whitespace-nowrap">Subscription</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredAssets.map((asset) => {
                      const statusLower = asset.status.toLowerCase();
                      const isHealthy =
                        statusLower === 'healthy' ||
                        statusLower === 'compliant' ||
                        statusLower === 'active' ||
                        statusLower === 'protected';
                      return (
                        <tr
                          key={asset.id}
                          className="border-t transition-colors hover:bg-white/[0.02]"
                          style={{ borderColor: '#1c242e' }}
                        >
                          <td className="px-4 py-3 text-[12px] font-medium whitespace-nowrap" style={{ color: 'var(--text)' }}>
                            {asset.name}
                          </td>
                          <td className="mono muted px-4 py-3 text-[11px] whitespace-nowrap">
                            {asset.resource_type}
                          </td>
                          <td className="mono px-4 py-3 text-[11px] whitespace-nowrap" style={{ color: '#b4bdc9' }}>
                            {asset.region}
                          </td>
                          <td className="px-4 py-3 text-[11px] whitespace-nowrap">
                            <span
                              className="inline-flex items-center gap-1.5 font-medium"
                              style={{
                                color: isHealthy ? 'var(--lime)' : 'var(--orange)',
                              }}
                            >
                              <span aria-hidden="true">●</span>
                              <span>{asset.status}</span>
                            </span>
                          </td>
                          <td className="px-4 py-3">
                            <SeverityBadge severity={asset.risk_level} />
                          </td>
                          <td className="px-4 py-3 text-[11px] whitespace-nowrap" style={{ color: '#c4cdd9' }}>
                            {asset.subscription}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Info Panel */}
          <section className="panel flex flex-col gap-3 p-5 sm:flex-row sm:items-start">
            <div
              className="grid h-10 w-10 shrink-0 place-items-center rounded-lg"
              style={{
                backgroundColor: 'rgba(182, 243, 107, 0.1)',
                border: '1px solid rgba(182, 243, 107, 0.25)',
                color: 'var(--lime)',
              }}
            >
              <Cloud size={20} />
            </div>
            <div>
              <h2 className="m-0 text-[14px] font-semibold" style={{ color: 'var(--text)' }}>
                Azure infrastructure connected
              </h2>
              <p className="muted mt-1.5 mb-0 max-w-3xl text-[12px] leading-relaxed">
                SentinelX monitors connected Azure subscriptions across Entra ID, Azure Activity Logs,
                Key Vault, Storage Accounts, and Virtual Machines. Connect Azure Event Hubs and Microsoft
                Graph Data Connect in production to stream continuous real-time control-plane telemetry.
              </p>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
