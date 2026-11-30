import type { IncidentStatus, Severity } from '@/lib/types';

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/+$/, '') ||
  (process.env.NODE_ENV === 'production' ? '' : 'http://localhost:8000');

export const TOKEN_STORAGE_KEY = 'sentinelx_token';
export const USER_STORAGE_KEY = 'sentinelx_user';

export const TENANT_INFO = {
  name: 'Northstar Systems',
  cloud: 'Azure',
  environment: 'Production',
  tenantId: '7f8b2a19-4c3e-4e92-a8d1-northstar',
  subscriptions: [
    'Northstar Production (East US)',
    'Northstar Security & Logging',
    'Northstar Identity Core',
  ],
};

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export const SEVERITY_META: Record<
  Severity,
  { label: string; color: string; bg: string; border: string }
> = {
  critical: {
    label: 'Critical',
    color: '#ff6170',
    bg: 'rgba(255, 97, 112, 0.12)',
    border: 'rgba(255, 97, 112, 0.28)',
  },
  high: {
    label: 'High',
    color: '#ffb761',
    bg: 'rgba(255, 183, 97, 0.12)',
    border: 'rgba(255, 183, 97, 0.28)',
  },
  medium: {
    label: 'Medium',
    color: '#e8cb4a',
    bg: 'rgba(232, 203, 74, 0.12)',
    border: 'rgba(232, 203, 74, 0.28)',
  },
  low: {
    label: 'Low',
    color: '#62c77b',
    bg: 'rgba(98, 199, 123, 0.12)',
    border: 'rgba(98, 199, 123, 0.28)',
  },
};

export const STATUS_META: Record<
  IncidentStatus,
  { label: string; color: string; bg: string; border: string; symbol: string }
> = {
  open: {
    label: 'Open',
    color: '#ff7884',
    bg: 'rgba(255, 97, 112, 0.1)',
    border: 'rgba(255, 97, 112, 0.25)',
    symbol: '○',
  },
  investigating: {
    label: 'Investigating',
    color: '#ffb761',
    bg: 'rgba(255, 183, 97, 0.1)',
    border: 'rgba(255, 183, 97, 0.25)',
    symbol: '◉',
  },
  resolved: {
    label: 'Resolved',
    color: '#b6f36b',
    bg: 'rgba(182, 243, 107, 0.1)',
    border: 'rgba(182, 243, 107, 0.25)',
    symbol: '✓',
  },
};

export const EVENT_SOURCES = ['All', 'Entra ID', 'Azure Activity', 'Microsoft 365'] as const;
export const EVENT_OUTCOMES = ['All', 'Success', 'Failure'] as const;

export const MITRE_TACTICS_MAP: Record<string, string> = {
  T1110: 'Credential Access',
  T1078: 'Initial Access / Defense Evasion',
  'T1078.004': 'Defense Evasion / Cloud Accounts',
  T1098: 'Persistence / Privilege Escalation',
  T1059: 'Execution',
  T1530: 'Collection',
  T1562: 'Defense Evasion',
};

export const DEV_CREDENTIALS = [
  {
    label: 'Admin',
    email: 'admin@sentinelx.io',
    password: 'Password123!',
    role: 'admin' as const,
  },
  {
    label: 'Analyst',
    email: 'analyst@sentinelx.io',
    password: 'Password123!',
    role: 'analyst' as const,
  },
];
