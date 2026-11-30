import { STATUS_META } from '@/lib/constants';
import type { IncidentStatus } from '@/lib/types';
import { cn } from '@/lib/utils';

interface StatusBadgeProps {
  status: IncidentStatus | string;
  className?: string;
}

export function StatusBadge({ status, className }: StatusBadgeProps) {
  const normalized = (String(status).toLowerCase() as IncidentStatus) in STATUS_META
    ? (String(status).toLowerCase() as IncidentStatus)
    : 'open';
  const meta = STATUS_META[normalized];

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-[11px] font-medium whitespace-nowrap',
        className
      )}
      style={{
        color: meta.color,
        backgroundColor: meta.bg,
        border: `1px solid ${meta.border}`,
      }}
    >
      <span aria-hidden="true" className="text-[10px] leading-none">
        {meta.symbol}
      </span>
      <span>{meta.label}</span>
    </span>
  );
}
