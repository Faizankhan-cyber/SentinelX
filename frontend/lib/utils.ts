import { MITRE_TACTICS_MAP } from '@/lib/constants';
import type { Severity, UserRole } from '@/lib/types';

export function cn(...classes: Array<string | undefined | null | false>): string {
  return classes.filter(Boolean).join(' ');
}

export function formatDate(
  value: string | number | Date | null | undefined,
  options?: Intl.DateTimeFormatOptions
): string {
  if (!value) return '—';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);

  return new Intl.DateTimeFormat(
    'en-US',
    options ?? {
      month: 'short',
      day: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }
  ).format(date);
}

export function formatTimeOnly(value: string | null | undefined): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(date);
}

export function formatRelativeTime(value: string | null | undefined): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const diffSeconds = Math.floor((Date.now() - date.getTime()) / 1000);
  if (diffSeconds < 60) return `${Math.max(diffSeconds, 0)}s ago`;
  const diffMinutes = Math.floor(diffSeconds / 60);
  if (diffMinutes < 60) return `${diffMinutes} min ago`;
  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) return `${diffHours}h ago`;
  const diffDays = Math.floor(diffHours / 24);
  return `${diffDays}d ago`;
}

export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '0';
  return new Intl.NumberFormat('en-US').format(value);
}

export function getInitials(name: string | null | undefined): string {
  if (!name) return 'SX';
  const parts = name
    .trim()
    .split(/[\s.@_-]+/)
    .filter(Boolean);
  if (parts.length === 0) return 'SX';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function getFirstName(fullName: string | null | undefined, email?: string): string {
  if (fullName && fullName.trim()) {
    return fullName.trim().split(/\s+/)[0];
  }
  if (email) {
    const local = email.split('@')[0];
    return local.charAt(0).toUpperCase() + local.slice(1);
  }
  return 'Analyst';
}

export function formatDisplayNameFromPrincipal(principal: string): string {
  if (!principal) return 'Unknown Identity';
  const local = principal.split('@')[0];
  if (local.startsWith('svc-')) {
    return `Service · ${local.replace('svc-', '')}`;
  }
  return local
    .split(/[._-]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}

export function formatRoleLabel(role: UserRole | string | undefined): string {
  switch (role) {
    case 'admin':
      return 'Security Admin';
    case 'analyst':
      return 'Security Analyst';
    case 'viewer':
      return 'Security Viewer';
    default:
      return role || 'Security Analyst';
  }
}

export function inferMitreTactic(technique: string | undefined): string {
  if (!technique) return 'Initial Access';
  const normalized = technique.trim().toUpperCase();
  if (MITRE_TACTICS_MAP[normalized]) return MITRE_TACTICS_MAP[normalized];
  const base = normalized.split('.')[0];
  return MITRE_TACTICS_MAP[base] || 'Cloud Threat Activity';
}

export function normalizeSeverity(value: string | undefined): Severity {
  const lower = String(value || 'low').toLowerCase();
  if (lower === 'critical' || lower === 'high' || lower === 'medium' || lower === 'low') {
    return lower;
  }
  return 'low';
}

export function getRiskColor(score: number): string {
  if (score > 70) return 'var(--red)';
  if (score > 40) return 'var(--orange)';
  return 'var(--lime)';
}

export function exportToJson(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
