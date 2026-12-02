'use client';

import { CheckCircle2, KeyRound, Settings2, Shield } from 'lucide-react';
import { PageHeader } from '@/components/page-header';
import { useAuth } from '@/lib/auth';
import { API_BASE_URL, TENANT_INFO } from '@/lib/constants';
import { formatRoleLabel } from '@/lib/utils';

export default function SettingsPage() {
  const { user } = useAuth();

  return (
    <div className="space-y-4">
      <PageHeader
        title="Settings"
        subtitle="Workspace configuration, session context, and connected security telemetry sources."
        eyebrow="SENTINELX / MANAGE"
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section className="panel p-5">
          <div className="flex items-start gap-3">
            <div
              className="grid h-10 w-10 shrink-0 place-items-center rounded-lg"
              style={{
                backgroundColor: 'rgba(182, 243, 107, 0.12)',
                color: 'var(--lime)',
              }}
            >
              <Settings2 size={18} />
            </div>
            <div>
              <h2 className="m-0 text-[14px] font-semibold" style={{ color: 'var(--text)' }}>
                {TENANT_INFO.name} · {TENANT_INFO.cloud} {TENANT_INFO.environment}
              </h2>
              <p className="muted mt-1 text-[12px]">
                Tenant ID: <span className="mono">{TENANT_INFO.tenantId}</span>
              </p>
            </div>
          </div>

          <div
            className="mt-4 space-y-2 border-t pt-4"
            style={{ borderColor: 'var(--line)' }}
          >
            <div className="mono muted text-[10px] uppercase">Connected Telemetry Providers</div>
            {[
              'Microsoft Entra ID · Sign-In & Risk Logs',
              'Azure Activity · Control Plane Audit',
              'Microsoft 365 · Workload & Mailbox Events',
            ].map((connector) => (
              <div key={connector} className="flex items-center gap-2 text-[12px]" style={{ color: '#c4cdd9' }}>
                <CheckCircle2 size={14} style={{ color: 'var(--lime)' }} />
                <span>{connector}</span>
              </div>
            ))}
          </div>
        </section>

        <section className="panel p-5">
          <div className="flex items-start gap-3">
            <div
              className="grid h-10 w-10 shrink-0 place-items-center rounded-lg"
              style={{
                backgroundColor: 'rgba(126, 167, 255, 0.12)',
                color: 'var(--blue)',
              }}
            >
              <KeyRound size={18} />
            </div>
            <div>
              <h2 className="m-0 text-[14px] font-semibold" style={{ color: 'var(--text)' }}>
                Active Analyst Session
              </h2>
              <p className="muted mt-1 text-[12px]">
                Role-scoped JWT authentication via SentinelX API
              </p>
            </div>
          </div>

          <dl
            className="m-0 mt-4 divide-y border-t"
            style={{ borderColor: 'var(--line)' }}
          >
            {[
              ['Signed in as', user?.full_name || '—'],
              ['Email', user?.email || '—'],
              ['Assigned role', formatRoleLabel(user?.role)],
              [
                'API endpoint',
                API_BASE_URL ||
                  (typeof window !== 'undefined' ? `${window.location.origin}/api/v1` : '/api/v1'),
              ],
            ].map(([label, val]) => (
              <div key={label} className="flex items-center justify-between py-2.5 text-[12px]" style={{ borderColor: 'var(--line)' }}>
                <dt className="muted">{label}</dt>
                <dd className="mono m-0" style={{ color: 'var(--text)' }}>
                  {val}
                </dd>
              </div>
            ))}
          </dl>
        </section>
      </div>

      <section className="panel flex items-start gap-3 p-5">
        <Shield size={18} className="mt-0.5 shrink-0" style={{ color: 'var(--lime)' }} />
        <p className="muted m-0 text-[12px] leading-relaxed">
          Authentication is enforced server-side with role-based access control. Admin and Analyst
          roles can triage and update incident statuses; Viewer accounts are restricted to read-only
          telemetry inspection.
        </p>
      </section>
    </div>
  );
}
