'use client';

import Link from 'next/link';
import { BookOpen, ShieldAlert, Terminal } from 'lucide-react';
import { PageHeader } from '@/components/page-header';

const DETECTION_RULES = [
  {
    technique: 'T1110 · Brute Force',
    severity: 'Critical',
    description:
      'Triggers when 5 or more failed interactive sign-ins are detected for an identity within the telemetry window.',
  },
  {
    technique: 'T1078 · Valid Accounts',
    severity: 'High',
    description:
      'Triggers when high-risk sign-ins (risk score >= 75) occur from atypical locations or unmanaged devices.',
  },
  {
    technique: 'T1098 · Account Manipulation',
    severity: 'Critical',
    description:
      'Triggers on privileged role assignments, permission grants, or unauthorized administrative consent operations.',
  },
  {
    technique: 'T1078.004 · Cloud Accounts',
    severity: 'Medium',
    description:
      'Triggers when an identity accesses cloud resources across 3 or more distinct source IP addresses.',
  },
];

export default function DocsPage() {
  return (
    <div className="space-y-4">
      <PageHeader
        title="Documentation"
        subtitle="Detection engineering reference, MITRE ATT&CK mappings, and SOC triage playbooks."
        eyebrow="SENTINELX / MANAGE"
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {DETECTION_RULES.map((rule) => (
          <div key={rule.technique} className="panel p-5">
            <div className="mb-2 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert size={15} style={{ color: 'var(--lime)' }} />
                <span className="mono text-[12px] font-semibold" style={{ color: 'var(--text)' }}>
                  {rule.technique}
                </span>
              </div>
              <span className={`tag ${rule.severity.toLowerCase()}`}>{rule.severity}</span>
            </div>
            <p className="muted m-0 text-[12px] leading-relaxed">{rule.description}</p>
          </div>
        ))}
      </div>

      <section className="panel p-5">
        <div className="mb-3 flex items-center gap-2">
          <BookOpen size={16} style={{ color: 'var(--lime)' }} />
          <h2 className="m-0 text-[14px] font-semibold" style={{ color: 'var(--text)' }}>
            Operational Playbook Shortcuts
          </h2>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          {[
            {
              title: 'Triage Open Incidents',
              desc: 'Review prioritized MITRE detections and update status.',
              href: '/dashboard/incidents',
            },
            {
              title: 'Inspect Raw Telemetry',
              desc: 'Filter Entra ID and Azure Activity sign-in events.',
              href: '/dashboard/activity',
            },
            {
              title: 'Review Privileged Identities',
              desc: 'Audit standing privileges and missing MFA controls.',
              href: '/dashboard/identities',
            },
          ].map((item) => (
            <Link
              key={item.href}
              href={item.href}
              className="rounded-lg p-3.5 no-underline transition-colors hover:border-[#b6f36b55]"
              style={{
                backgroundColor: '#0c1017',
                border: '1px solid var(--line)',
              }}
            >
              <div className="flex items-center gap-2 text-[12px] font-semibold" style={{ color: 'var(--text)' }}>
                <Terminal size={13} style={{ color: 'var(--lime)' }} />
                <span>{item.title}</span>
              </div>
              <p className="muted mt-1 mb-0 text-[11px]">{item.desc}</p>
            </Link>
          ))}
        </div>
      </section>
    </div>
  );
}
