import React from 'react';
import { ShieldCheck } from 'lucide-react';
import { cn } from '@/lib/utils';

interface EmptyStateProps {
  title?: string;
  description?: string;
  icon?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
}

export function EmptyState({
  title = 'Nothing to show',
  description = 'Try adjusting your filters or search criteria.',
  icon,
  action,
  className,
}: EmptyStateProps) {
  return (
    <div
      className={cn(
        'flex flex-col items-center justify-center px-6 py-10 text-center',
        className
      )}
    >
      <div
        className="mb-3 grid h-10 w-10 place-items-center rounded-lg"
        style={{
          backgroundColor: 'rgba(182, 243, 107, 0.08)',
          border: '1px solid rgba(182, 243, 107, 0.2)',
          color: 'var(--lime)',
        }}
      >
        {icon ?? <ShieldCheck size={20} />}
      </div>
      <div className="text-[13px] font-medium" style={{ color: 'var(--text)' }}>
        {title}
      </div>
      <div className="muted mt-1 max-w-sm text-[11px] leading-relaxed">{description}</div>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}
