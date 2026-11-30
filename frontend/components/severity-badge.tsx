import { SEVERITY_META } from '@/lib/constants';
import type { Severity } from '@/lib/types';
import { cn } from '@/lib/utils';

interface SeverityBadgeProps {
  severity: Severity | string;
  showSuffix?: boolean;
  className?: string;
}

export function SeverityBadge({ severity, showSuffix = false, className }: SeverityBadgeProps) {
  const normalized = (String(severity).toLowerCase() as Severity) in SEVERITY_META
    ? (String(severity).toLowerCase() as Severity)
    : 'low';
  const meta = SEVERITY_META[normalized];

  return (
    <span
      className={cn('tag', normalized, className)}
      style={{
        color: meta.color,
        backgroundColor: meta.bg,
        borderColor: meta.border,
      }}
    >
      {meta.label}
      {showSuffix ? ' severity' : ''}
    </span>
  );
}
