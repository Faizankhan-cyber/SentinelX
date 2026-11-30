'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import {
  ArrowUpRight,
  ChevronDown,
  ChevronRight,
  Fingerprint,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { EmptyState } from '@/components/empty-state';
import { SeverityBadge } from '@/components/severity-badge';
import type { Identity } from '@/lib/types';

interface IdentityTableProps {
  identities: Identity[];
  onResetFilters?: () => void;
}

export function IdentityTable({ identities, onResetFilters }: IdentityTableProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (identities.length === 0) {
    return (
      <EmptyState
        title="No identities match this filter"
        description="Try clearing the search query or selecting a different risk tier."
        icon={<Fingerprint size={20} />}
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
      <table className="w-full min-w-[740px] border-collapse text-left">
        <thead>
          <tr
            className="text-[10px] tracking-[0.07em] uppercase"
            style={{ backgroundColor: '#0d1117', color: '#788392' }}
          >
            <th className="w-9 px-3 py-2.5" aria-label="Expand" />
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Identity</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Assigned role</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Risk</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Last active</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">MFA</th>
            <th className="px-4 py-2.5 font-medium whitespace-nowrap">Privilege type</th>
          </tr>
        </thead>
        <tbody>
          {identities.map((identity) => {
            const isExpanded = expandedId === identity.id;
            const isStanding = identity.privilege_type.toLowerCase() === 'standing';
            return (
              <React.Fragment key={identity.id}>
                <tr
                  onClick={() => setExpandedId(isExpanded ? null : identity.id)}
                  className="cursor-pointer border-t transition-colors hover:bg-white/[0.03]"
                  style={{ borderColor: '#1c242e' }}
                >
                  <td className="px-3 py-3 text-center">
                    <span className="muted inline-flex items-center">
                      {isExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <div className="text-[12px] font-medium" style={{ color: 'var(--text)' }}>
                      {identity.display_name}
                    </div>
                    <div className="mono muted mt-0.5 text-[10px]">
                      {identity.user_principal}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-[12px] whitespace-nowrap" style={{ color: '#d0d7e2' }}>
                    {identity.role}
                  </td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={identity.risk_level} />
                  </td>
                  <td className="muted px-4 py-3 text-[11px] whitespace-nowrap">
                    {identity.last_active}
                  </td>
                  <td className="px-4 py-3 text-[11px] font-medium whitespace-nowrap">
                    {identity.mfa_enabled ? (
                      <span
                        className="inline-flex items-center gap-1.5"
                        style={{ color: 'var(--lime)' }}
                      >
                        <ShieldCheck size={13} />
                        Enabled
                      </span>
                    ) : (
                      <span
                        className="inline-flex items-center gap-1.5"
                        style={{ color: 'var(--red)' }}
                      >
                        <ShieldAlert size={13} />
                        Not enabled
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-[11px] whitespace-nowrap">
                    <span
                      className="mono rounded px-2 py-0.5 text-[10px]"
                      style={{
                        backgroundColor: isStanding ? 'rgba(255, 183, 97, 0.1)' : '#151b24',
                        border: isStanding
                          ? '1px solid rgba(255, 183, 97, 0.25)'
                          : '1px solid var(--line)',
                        color: isStanding ? 'var(--orange)' : '#a9b3c1',
                      }}
                    >
                      {identity.privilege_type}
                    </span>
                  </td>
                </tr>
                {isExpanded ? (
                  <tr style={{ backgroundColor: '#0b0f15' }}>
                    <td
                      colSpan={7}
                      className="border-t px-6 py-4"
                      style={{ borderColor: '#1c242e' }}
                    >
                      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                        <div
                          className="rounded-md p-3"
                          style={{ backgroundColor: '#111720', border: '1px solid var(--line)' }}
                        >
                          <div className="mono muted mb-1 text-[10px] uppercase">
                            Principal Metadata
                          </div>
                          <div className="mono text-[11px]" style={{ color: 'var(--text)' }}>
                            {identity.user_principal}
                          </div>
                          <div className="muted mt-1 text-[11px]">
                            ID: <span className="mono">{identity.id}</span>
                          </div>
                        </div>

                        <div
                          className="rounded-md p-3"
                          style={{ backgroundColor: '#111720', border: '1px solid var(--line)' }}
                        >
                          <div className="mono muted mb-1 flex items-center gap-1.5 text-[10px] uppercase">
                            <KeyRound size={11} />
                            Posture Assessment
                          </div>
                          <p className="m-0 text-[11px] leading-relaxed" style={{ color: '#c4cdd9' }}>
                            {!identity.mfa_enabled
                              ? 'Phishing-resistant MFA is missing on a privileged account. Enforce Conditional Access MFA immediately.'
                              : isStanding
                              ? 'Standing role assignment increases blast radius. Convert to PIM just-in-time eligible access.'
                              : 'MFA is enforced with eligible privilege posture. Continue routine telemetry monitoring.'}
                          </p>
                        </div>

                        <div
                          className="flex flex-col justify-between rounded-md p-3"
                          style={{ backgroundColor: '#111720', border: '1px solid var(--line)' }}
                        >
                          <div className="mono muted mb-1 text-[10px] uppercase">
                            Investigate Telemetry
                          </div>
                          <div className="flex flex-wrap gap-2">
                            <Link
                              href={`/dashboard/activity?q=${encodeURIComponent(
                                identity.user_principal
                              )}`}
                              className="inline-flex items-center gap-1 rounded px-2.5 py-1.5 text-[11px] font-medium no-underline"
                              style={{
                                backgroundColor: 'rgba(182, 243, 107, 0.1)',
                                border: '1px solid rgba(182, 243, 107, 0.25)',
                                color: 'var(--lime)',
                              }}
                            >
                              View events
                              <ArrowUpRight size={12} />
                            </Link>
                            <Link
                              href={`/dashboard/incidents?q=${encodeURIComponent(
                                identity.user_principal
                              )}`}
                              className="inline-flex items-center gap-1 rounded px-2.5 py-1.5 text-[11px] font-medium no-underline"
                              style={{
                                backgroundColor: '#161d27',
                                border: '1px solid var(--line)',
                                color: 'var(--text)',
                              }}
                            >
                              Related incidents
                              <ArrowUpRight size={12} />
                            </Link>
                          </div>
                        </div>
                      </div>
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
