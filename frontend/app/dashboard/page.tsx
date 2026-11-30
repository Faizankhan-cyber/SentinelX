'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  ArrowRight,
  Download,
  Fingerprint,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ErrorState } from '@/components/error-state';
import { EventChart } from '@/components/event-chart';
import { EventTable } from '@/components/event-table';
import { IncidentTable } from '@/components/incident-table';
import { KpiCard } from '@/components/kpi-card';
import {
  ChartSkeleton,
  KpiRowSkeleton,
  TableSkeleton,
} from '@/components/loading-skeleton';
import { ThreatDonut } from '@/components/threat-donut';
import { ApiError, sentinelApi } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import type { Incident, OverviewData, SecurityEvent } from '@/lib/types';
import { exportToJson, formatNumber, getFirstName } from '@/lib/utils';

type SeverityFilter = 'All' | 'Critical' | 'High' | 'Medium';

export default function DashboardOverviewPage() {
  const { user } = useAuth();
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('All');
  const [notice, setNotice] = useState<string | null>(null);
  const [todayBanner, setTodayBanner] = useState('AZURE TENANT');

  useEffect(() => {
    const formatted = new Intl.DateTimeFormat('en-US', {
      weekday: 'long',
      month: 'long',
      day: 'numeric',
      year: 'numeric',
    })
      .format(new Date())
      .toUpperCase();
    setTodayBanner(`${formatted} • AZURE TENANT`);
  }, []);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [overviewRes, incidentsRes, eventsRes] = await Promise.all([
        sentinelApi.getOverview(),
        sentinelApi.getIncidents(),
        sentinelApi.getEvents({ limit: 10 }),
      ]);
      setOverview(overviewRes);
      setIncidents(incidentsRes);
      setEvents(eventsRes.items);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.detail);
      } else {
        setError('Unable to load dashboard security posture.');
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  const filteredIncidents = useMemo(() => {
    const list =
      severityFilter === 'All'
        ? incidents
        : incidents.filter((inc) => inc.severity === severityFilter.toLowerCase());
    return list.slice(0, 5);
  }, [incidents, severityFilter]);

  const topEvents = useMemo(() => events.slice(0, 5), [events]);

  function handleExportReport() {
    exportToJson('sentinelx-security-report.json', {
      exported_at: new Date().toISOString(),
      overview,
      incidents,
      recent_events: events,
    });
    setNotice('Security posture report exported successfully.');
    setTimeout(() => setNotice(null), 3500);
  }

  const firstName = getFirstName(user?.full_name, user?.email);

  return (
    <div className="space-y-4">
      {notice ? (
        <div
          role="status"
          className="rounded-md px-3.5 py-2.5 text-[12px]"
          style={{
            backgroundColor: 'rgba(182, 243, 107, 0.1)',
            border: '1px solid rgba(182, 243, 107, 0.3)',
            color: 'var(--lime)',
          }}
        >
          {notice}
        </div>
      ) : null}

      {/* Header */}
      <div className="mb-2 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="mono muted mb-1.5 text-[10px] tracking-[0.12em]">
            {todayBanner}
          </div>
          <h1
            className="heading m-0 text-[24px] font-semibold tracking-[-0.04em] sm:text-[26px]"
            style={{ color: 'var(--text)' }}
          >
            Good morning, {firstName}{' '}
            <span style={{ color: 'var(--lime)' }} aria-hidden="true">
              ↗
            </span>
          </h1>
          <p className="muted mt-1 text-[12px]">
            Here&apos;s your cloud security posture at a glance.
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportReport}
          disabled={loading || !overview}
          className="inline-flex h-9 items-center gap-2 self-start rounded-md px-3.5 text-[12px] font-medium transition-colors hover:border-[#394658] disabled:opacity-50 sm:self-auto"
          style={{
            backgroundColor: '#121820',
            color: '#c3cad5',
            border: '1px solid #29323d',
          }}
        >
          <Download size={14} />
          <span>Export report</span>
        </button>
      </div>

      {error ? (
        <ErrorState
          title="Unable to load overview telemetry"
          message={error}
          onRetry={loadDashboard}
        />
      ) : loading ? (
        <div className="space-y-4">
          <KpiRowSkeleton count={4} />
          <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-[minmax(0,1.72fr)_minmax(285px,0.88fr)]">
            <ChartSkeleton />
            <ChartSkeleton />
          </div>
          <TableSkeleton rows={5} columns={6} />
          <TableSkeleton rows={5} columns={7} />
        </div>
      ) : overview ? (
        <>
          {/* 4 KPI Cards */}
          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
            <KpiCard
              icon={<ShieldAlert size={15} />}
              label="Open incidents"
              value={formatNumber(overview.total_incidents)}
              change={`${overview.critical_incidents} critical · need attention`}
              accent="var(--red)"
              trend="up"
            />
            <KpiCard
              icon={<Activity size={15} />}
              label="Events · 24h"
              value={formatNumber(overview.total_events)}
              change="12.4% vs yesterday"
              accent="var(--blue)"
              trend="up"
              trendGood={false}
            />
            <KpiCard
              icon={<Fingerprint size={15} />}
              label="Identity risk score"
              value={overview.identity_risk_score.toFixed(1)}
              change="↓ 1.8 this week"
              accent="var(--orange)"
              trend="down"
              trendGood
            />
            <KpiCard
              icon={<ShieldCheck size={15} />}
              label="Security coverage"
              value={`${overview.security_coverage.toFixed(1)}%`}
              change="+2.1% this month"
              accent="var(--lime)"
              trend="up"
              trendGood
            />
          </div>

          {/* Charts Row */}
          <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-[minmax(0,1.72fr)_minmax(290px,0.88fr)]">
            <EventChart data={overview.events_by_hour} />
            <ThreatDonut breakdown={overview.severity_breakdown} />
          </div>

          {/* Active Incidents */}
          <section className="panel overflow-hidden">
            <div className="flex flex-wrap items-center gap-3 px-4 py-3.5 sm:px-5">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <h2 className="m-0 text-[13px] font-semibold" style={{ color: 'var(--text)' }}>
                    Active incidents
                  </h2>
                  <span className="mono muted text-[11px]">
                    {filteredIncidents.length} shown
                  </span>
                </div>
                <p className="muted mt-0.5 text-[11px]">
                  Prioritized findings requiring your attention
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-1">
                {(['All', 'Critical', 'High', 'Medium'] as const).map((level) => {
                  const active = severityFilter === level;
                  return (
                    <button
                      key={level}
                      type="button"
                      onClick={() => setSeverityFilter(level)}
                      className="rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors"
                      style={{
                        border: active
                          ? '1px solid rgba(182, 243, 107, 0.35)'
                          : '1px solid transparent',
                        color: active ? 'var(--lime)' : '#9aa4b1',
                        backgroundColor: active ? 'rgba(182, 243, 107, 0.08)' : 'transparent',
                      }}
                    >
                      {level}
                    </button>
                  );
                })}
              </div>

              <Link
                href="/dashboard/incidents"
                className="inline-flex items-center gap-1 text-[11px] font-medium no-underline hover:underline"
                style={{ color: 'var(--lime)' }}
              >
                <span>View all</span>
                <ArrowRight size={12} />
              </Link>
            </div>

            <IncidentTable
              incidents={filteredIncidents}
              onResetFilters={
                severityFilter !== 'All' ? () => setSeverityFilter('All') : undefined
              }
            />
          </section>

          {/* Live Security Activity */}
          <section className="panel overflow-hidden">
            <div className="flex flex-wrap items-center gap-3 px-4 py-3.5 sm:px-5">
              <div className="min-w-0 flex-1">
                <h2 className="m-0 text-[13px] font-semibold" style={{ color: 'var(--text)' }}>
                  Live security activity
                </h2>
                <p className="muted mt-0.5 text-[11px]">
                  Recent events from connected Azure sources
                </p>
              </div>

              <span
                className="mono inline-flex items-center gap-1.5 text-[10px] font-semibold"
                style={{ color: 'var(--lime)' }}
              >
                <span
                  className="live-dot h-1.5 w-1.5 rounded-full"
                  style={{
                    backgroundColor: 'var(--lime)',
                    boxShadow: '0 0 8px var(--lime)',
                  }}
                />
                LIVE
              </span>

              <Link
                href="/dashboard/activity"
                className="inline-flex items-center gap-1 text-[11px] font-medium no-underline hover:underline"
                style={{ color: 'var(--lime)' }}
              >
                <span>All activity</span>
                <ArrowRight size={12} />
              </Link>
            </div>

            <EventTable events={topEvents} compact />
          </section>
        </>
      ) : null}
    </div>
  );
}
