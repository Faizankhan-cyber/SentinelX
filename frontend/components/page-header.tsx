import React from 'react';
import { cn } from '@/lib/utils';

interface PageHeaderProps {
  title: string;
  subtitle: string;
  eyebrow?: string;
  actions?: React.ReactNode;
  className?: string;
}

export function PageHeader({
  title,
  subtitle,
  eyebrow = 'SENTINELX / OPERATIONS',
  actions,
  className,
}: PageHeaderProps) {
  return (
    <div
      className={cn(
        'mb-6 flex flex-col justify-between gap-4 sm:flex-row sm:items-end',
        className
      )}
    >
      <div>
        <div
          className="mono muted mb-1.5 text-[10px] tracking-[0.12em] uppercase"
        >
          {eyebrow}
        </div>
        <h1
          className="heading m-0 text-[24px] font-semibold tracking-[-0.03em] sm:text-[26px]"
          style={{ color: 'var(--text)' }}
        >
          {title}
        </h1>
        <p className="muted mt-1 text-[12px]">{subtitle}</p>
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}
