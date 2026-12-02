'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Clock3,
  Globe2,
  Layers,
  Loader2,
  ShieldAlert,
} from 'lucide-react';
import { AiAnalysis } from '@/components/ai-analysis';
import { EmptyState } from '@/components/empty-state';
import { ErrorState } from '@/components/error-state';
import { DetailSkeleton } from '@/components/loading-skeleton';
import { SeverityBadge } from '@/components/severity-badge';
import { StatusBadge } from '@/components/status-badge';
import { ApiError, sentinelApi } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import type { Incident, IncidentStatus, SecurityEvent } from '@/lib/types';
import { formatDate, formatRelativeTime, getRiskColor } from '@/lib/utils';

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const incidentId = decodeURIComponent(params.id || '');
  const { user } = useAuth();

  const [incident, setIncident] = useState<Incident | null>(null);
  const [relatedEvents, setRelatedEvents] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [updatingStatus, setUpdatingStatus] = useState(false);
  const [containingAction, setContainingAction] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<{
    type: 'success' | 'error';
    text: string;
  } | null>(null);

  const canModifyStatus = user?.role === 'admin' || user?.role === 'analyst';

  const loadIncident = useCallback(async () => {
    if (!incidentId) return;
    setLoading(true);
    setError(null);
    try {
      const detail = await sentinelApi.getIncident(incidentId);
      setIncident(detail);

      if (detail.events && detail.events.length > 0) {
        setRelatedEvents(detail.events);
      } else if (detail.assigned_to) {
        try {
          const eventsRes = await sentinelApi.getEvents({ q: detail.assigned_to });
          setRelatedEvents(eventsRes.items);
        } catch {
          setRelatedEvents([]);
        }
      } else {
        setRelatedEvents([]);
      }
    } catch (err) {
      setError(
        err instanceof ApiError ? err.detail : 'Unable to load incident investigation details.'
      );
    } finally {
      setLoading(false);
    }
  }, [incidentId]);

  useEffect(() => {
    loadIncident();
  }, [loadIncident]);

  async function handleStatusChange(nextStatus: IncidentStatus) {
    if (!incident || !canModifyStatus || nextStatus === incident.status) return;
    const previousStatus = incident.status;
    setUpdatingStatus(true);
    setStatusMessage(null);
    setIncident({ ...incident, status: nextStatus });

    try {
      const updated = await sentinelApi.updateIncidentStatus(incident.id, nextStatus);
      setIncident((prev) =>
        prev
          ? {
              ...prev,
              status: updated.status,
              updated_at: updated.updated_at || prev.updated_at,
            }
          : prev
      );
      setStatusMessage({
        type: 'success',
        text: `Incident status updated to "${updated.status}".`,
      });
    } catch (err) {
      setIncident((prev) => (prev ? { ...prev, status: previousStatus } : prev));
      setStatusMessage({
        type: 'error',
        text:
          err instanceof ApiError
            ? err.detail
            : 'Unable to update incident status.',
      });
    } finally {
      setUpdatingStatus(false);
    }
  }

  async function handleContain(
    action: 'revoke_sessions' | 'enforce_mfa' | 'block_ip' | 'disable_account'
  ) {
    if (!incident || !canModifyStatus || containingAction) return;
    setContainingAction(action);
    setStatusMessage(null);
    try {
      const res = await sentinelApi.containIncident(incident.id, action);
      setIncident((prev) =>
        prev
          ? {
              ...prev,
              status: prev.status === 'open' ? 'investigating' : prev.status,
              updated_at: res.updated_at || prev.updated_at,
            }
          : prev
      );
      setStatusMessage({ type: 'success', text: res.detail });
    } catch (err) {
      setStatusMessage({
        type: 'error',
        text: err instanceof ApiError ? err.detail : 'Unable to execute containment action.',
      });
    } finally {
      setContainingAction(null);
    }
  }

  const evidenceSummary = useMemo(() => {
    if (relatedEvents.length === 0) return [];
    const ips = Array.from(new Set(relatedEvents.map((e) => e.source_ip)));
    const locations = Array.from(new Set(relatedEvents.map((e) => e.location)));
    const failures = relatedEvents.filter((e) => e.outcome === 'Failure').length;
    const peakRisk = Math.max(...relatedEvents.map((e) => e.risk_score));
    const sources = Array.from(new Set(relatedEvents.map((e) => e.source)));

    return [
      {
        label: 'Source IP addresses',
        value: ips.join(', '),
        badge: `${ips.length} distinct`,
        tone: ips.length > 1 ? 'var(--orange)' : 'var(--text)',
      },
      {
        label: 'Geographic origins',
        value: locations.join(' · '),
        badge: `${locations.length} location${locations.length === 1 ? '' : 's'}`,
        tone: 'var(--text)',
      },
      {
        label: 'Telemetry outcomes',
        value: `${failures} failed / ${relatedEvents.length - failures} succeeded`,
        badge: `Peak risk ${peakRisk}`,
        tone: peakRisk > 70 ? 'var(--red)' : 'var(--orange)',
      },
      {
        label: 'Signal sources',
        value: sources.join(', '),
        badge: `${relatedEvents.length} records`,
        tone: 'var(--lime)',
      },
    ];
  }, [relatedEvents]);

  const sortedTimeline = useMemo(
    () =>
      [...relatedEvents].sort(
        (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
      ),
    [relatedEvents]
  );

  return (
    <div className="space-y-4">
      <Link
        href="/dashboard/incidents"
        className="inline-flex items-center gap-1.5 text-[12px] font-medium no-underline hover:underline"
        style={{ color: 'var(--lime)' }}
      >
        <ArrowLeft size={14} />
        <span>Back to incidents</span>
      </Link>

      {error ? (
        <ErrorState
          title="Unable to load incident"
          message={error}
          onRetry={loadIncident}
        />
      ) : loading ? (
        <DetailSkeleton />
      ) : incident ? (
        <>
          {/* Header Row */}
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-start">
            <div className="min-w-0 flex-1">
              <div className="mono muted mb-2 text-[10px] tracking-[0.08em] uppercase">
                {incident.id} · DETECTED {formatRelativeTime(incident.created_at).toUpperCase()}
              </div>
              <h1
                className="heading m-0 mb-2.5 text-[24px] font-semibold tracking-[-0.03em] sm:text-[26px]"
                style={{ color: 'var(--text)' }}
              >
                {incident.title}
              </h1>
              <div className="flex flex-wrap items-center gap-2.5">
                <SeverityBadge severity={incident.severity} showSuffix />
                <StatusBadge status={incident.status} />
                <span className="mono muted text-[11px]">
                  {incident.mitre_technique}
                  {incident.technique_name ? ` · ${incident.technique_name}` : ''}
                </span>
              </div>
            </div>

            <div className="flex flex-col items-start gap-1.5 sm:items-end">
              <div className="flex items-center gap-2">
                <label
                  htmlFor="incident-status-select"
                  className="mono muted text-[10px] uppercase"
                >
                  Status
                </label>
                <div className="relative flex items-center gap-2">
                  <select
                    id="incident-status-select"
                    aria-label="Incident status"
                    value={incident.status}
                    disabled={!canModifyStatus || updatingStatus}
                    onChange={(e) => handleStatusChange(e.target.value as IncidentStatus)}
                    className="rounded-md px-3 py-2 text-[12px] font-medium capitalize outline-none disabled:cursor-not-allowed disabled:opacity-60"
                    style={{
                      backgroundColor: '#151b23',
                      border: '1px solid var(--line)',
                      color: 'var(--text)',
                    }}
                  >
                    <option value="open">open</option>
                    <option value="investigating">investigating</option>
                    <option value="resolved">resolved</option>
                  </select>
                  {updatingStatus ? (
                    <Loader2 size={14} className="animate-spin" style={{ color: 'var(--lime)' }} />
                  ) : null}
                </div>
              </div>
              {!canModifyStatus ? (
                <span className="muted text-[10px]">
                  Viewer role has read-only access
                </span>
              ) : null}
            </div>
          </div>

          {canModifyStatus ? (
            <div className="panel flex flex-wrap items-center justify-between gap-3 px-4 py-3">
              <div className="mono muted text-[10px] tracking-[0.08em] uppercase">
                SOAR Containment Actions
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {(
                  [
                    ['revoke_sessions', 'Revoke Sessions'],
                    ['enforce_mfa', 'Enforce MFA'],
                    ['block_ip', 'Block Source IP'],
                    ['disable_account', 'Disable Account'],
                  ] as const
                ).map(([actionKey, label]) => (
                  <button
                    key={actionKey}
                    type="button"
                    disabled={containingAction !== null}
                    onClick={() => handleContain(actionKey)}
                    className="inline-flex h-8 items-center gap-1.5 rounded-md px-3 text-[11px] font-medium transition-colors disabled:opacity-50"
                    style={{
                      backgroundColor:
                        actionKey === 'disable_account'
                          ? 'rgba(255, 97, 112, 0.1)'
                          : '#141a23',
                      border:
                        actionKey === 'disable_account'
                          ? '1px solid rgba(255, 97, 112, 0.28)'
                          : '1px solid var(--line)',
                      color: actionKey === 'disable_account' ? '#ff8a95' : 'var(--text)',
                    }}
                  >
                    {containingAction === actionKey ? (
                      <Loader2 size={12} className="animate-spin" />
                    ) : null}
                    <span>{label}</span>
                  </button>
                ))}
              </div>
            </div>
          ) : null}

          {statusMessage ? (
            <div
              role="status"
              className="flex items-center gap-2 rounded-md px-3.5 py-2.5 text-[12px]"
              style={{
                backgroundColor:
                  statusMessage.type === 'success'
                    ? 'rgba(182, 243, 107, 0.09)'
                    : 'rgba(255, 97, 112, 0.1)',
                border:
                  statusMessage.type === 'success'
                    ? '1px solid rgba(182, 243, 107, 0.28)'
                    : '1px solid rgba(255, 97, 112, 0.28)',
                color: statusMessage.type === 'success' ? 'var(--lime)' : '#ff8a95',
              }}
            >
              {statusMessage.type === 'success' ? (
                <CheckCircle2 size={14} />
              ) : (
                <AlertCircle size={14} />
              )}
              <span>{statusMessage.text}</span>
            </div>
          ) : null}

          {/* AI Analysis + Incident Context */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1.55fr)_minmax(270px,0.85fr)]">
            <AiAnalysis incident={incident} />

            <aside className="panel p-5">
              <h2 className="m-0 mb-3 text-[13px] font-semibold" style={{ color: 'var(--text)' }}>
                Incident context
              </h2>
              <dl className="m-0 divide-y" style={{ borderColor: 'var(--line)' }}>
                {[
                  ['Identity', incident.assigned_to || 'Unassigned'],
                  [
                    'MITRE technique',
                    `${incident.mitre_technique}${
                      incident.technique_name ? ` · ${incident.technique_name}` : ''
                    }`,
                  ],
                  ['MITRE tactic', incident.mitre_tactic],
                  ['Status', incident.status],
                  ['Source', relatedEvents[0]?.source || 'Microsoft Entra ID'],
                  ['Correlated events', String(incident.event_count || relatedEvents.length)],
                  ['Detected at', formatDate(incident.created_at)],
                  ['Last updated', formatDate(incident.updated_at)],
                ].map(([label, val]) => (
                  <div
                    key={label}
                    className="py-2.5 first:pt-2"
                    style={{ borderColor: 'var(--line)' }}
                  >
                    <dt className="muted mb-1 text-[10px] uppercase">{label}</dt>
                    <dd
                      className="mono m-0 text-[12px] break-all capitalize"
                      style={{ color: 'var(--text)' }}
                    >
                      {val}
                    </dd>
                  </div>
                ))}
              </dl>
            </aside>
          </div>

          {/* Correlated Evidence */}
          <section className="panel p-5">
            <div className="mb-3.5 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Layers size={15} style={{ color: 'var(--lime)' }} />
                <h2 className="m-0 text-[13px] font-semibold" style={{ color: 'var(--text)' }}>
                  Correlated evidence
                </h2>
              </div>
              <span className="mono muted text-[11px]">
                {relatedEvents.length} telemetry signal{relatedEvents.length === 1 ? '' : 's'}
              </span>
            </div>

            {evidenceSummary.length === 0 ? (
              <EmptyState
                title="No correlated telemetry artifacts attached"
                description="Additional telemetry evidence will appear here once events are linked to this incident."
                className="py-6"
              />
            ) : (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {evidenceSummary.map((item) => (
                  <div
                    key={item.label}
                    className="flex items-center justify-between gap-3 rounded-lg p-3.5"
                    style={{
                      backgroundColor: '#0c1017',
                      border: '1px solid var(--line)',
                    }}
                  >
                    <div className="min-w-0">
                      <div className="muted text-[10px] uppercase">{item.label}</div>
                      <div
                        className="mono mt-1 truncate text-[12px]"
                        style={{ color: 'var(--text)' }}
                        title={item.value}
                      >
                        {item.value}
                      </div>
                    </div>
                    <span
                      className="mono shrink-0 rounded px-2 py-0.5 text-[10px]"
                      style={{
                        backgroundColor: '#151c26',
                        border: '1px solid var(--line)',
                        color: item.tone,
                      }}
                    >
                      {item.badge}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Timeline of Related Events */}
          <section className="panel p-5">
            <div className="mb-4 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Clock3 size={15} style={{ color: 'var(--blue)' }} />
                <h2 className="m-0 text-[13px] font-semibold" style={{ color: 'var(--text)' }}>
                  Timeline of related events
                </h2>
              </div>
              <span className="mono muted text-[10px]">CHRONOLOGICAL (NEWEST FIRST)</span>
            </div>

            {sortedTimeline.length === 0 ? (
              <EmptyState
                title="No timeline events recorded"
                description="No associated sign-in or control-plane events were returned for this incident."
                className="py-6"
              />
            ) : (
              <ol className="relative m-0 list-none space-y-3 pl-5">
                <div
                  className="absolute top-2 bottom-2 left-1.5 w-px"
                  style={{ backgroundColor: 'var(--line)' }}
                  aria-hidden="true"
                />
                {sortedTimeline.map((evt) => {
                  const isFailure = evt.outcome === 'Failure';
                  return (
                    <li
                      key={evt.id}
                      className="relative rounded-lg p-3.5"
                      style={{
                        backgroundColor: '#0c1017',
                        border: '1px solid var(--line)',
                      }}
                    >
                      <span
                        className="absolute top-4.5 -left-[18px] h-2.5 w-2.5 rounded-full border-2"
                        style={{
                          backgroundColor: isFailure ? 'var(--red)' : 'var(--lime)',
                          borderColor: '#080b10',
                        }}
                        aria-hidden="true"
                      />
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[12px] font-semibold" style={{ color: 'var(--text)' }}>
                            {evt.action}
                          </span>
                          <span
                            className="mono rounded px-1.5 py-0.5 text-[10px]"
                            style={{
                              backgroundColor: isFailure
                                ? 'rgba(255, 97, 112, 0.12)'
                                : 'rgba(145, 212, 163, 0.12)',
                              color: isFailure ? 'var(--red)' : '#91d4a3',
                            }}
                          >
                            {evt.outcome}
                          </span>
                          <span
                            className="mono rounded px-1.5 py-0.5 text-[10px]"
                            style={{
                              backgroundColor: '#151b24',
                              color: getRiskColor(evt.risk_score),
                            }}
                          >
                            Risk {evt.risk_score}
                          </span>
                        </div>
                        <span className="mono muted text-[10px]">
                          {formatDate(evt.timestamp)}
                        </span>
                      </div>

                      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]">
                        <span className="mono" style={{ color: '#c4cdd9' }}>
                          {evt.user_principal}
                        </span>
                        <span className="mono muted">{evt.source_ip}</span>
                        <span className="muted inline-flex items-center gap-1">
                          <Globe2 size={11} />
                          {evt.location}
                        </span>
                        <span className="muted">{evt.device}</span>
                        <span className="mono muted inline-flex items-center gap-1">
                          <ShieldAlert size={11} />
                          {evt.source}
                        </span>
                      </div>
                    </li>
                  );
                })}
              </ol>
            )}
          </section>
        </>
      ) : null}
    </div>
  );
}
