'use client';

import { AlertTriangle, RefreshCw } from 'lucide-react';
import { cn } from '@/lib/utils';

interface ErrorStateProps {
  title?: string;
  message?: string;
  onRetry?: () => void;
  retryLabel?: string;
  className?: string;
}

export function ErrorState({
  title = 'Failed to load telemetry',
  message = 'An unexpected error occurred while querying the SentinelX API.',
  onRetry,
  retryLabel = 'Retry request',
  className,
}: ErrorStateProps) {
  return (
    <div
      role="alert"
      className={cn(
        'panel flex flex-col items-center justify-center px-6 py-10 text-center',
        className
      )}
      style={{ borderColor: 'rgba(255, 97, 112, 0.28)' }}
    >
      <div
        className="mb-3 grid h-10 w-10 place-items-center rounded-lg"
        style={{
          backgroundColor: 'rgba(255, 97, 112, 0.12)',
          border: '1px solid rgba(255, 97, 112, 0.25)',
          color: 'var(--red)',
        }}
      >
        <AlertTriangle size={20} />
      </div>
      <div className="heading text-[14px] font-semibold" style={{ color: 'var(--text)' }}>
        {title}
      </div>
      <p className="muted mt-1.5 max-w-md text-[12px] leading-relaxed">{message}</p>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="mt-4 inline-flex items-center gap-2 rounded-md px-3.5 py-2 text-[12px] font-medium transition-colors"
          style={{
            backgroundColor: '#161d27',
            border: '1px solid #2b3544',
            color: 'var(--text)',
          }}
        >
          <RefreshCw size={13} style={{ color: 'var(--lime)' }} />
          <span>{retryLabel}</span>
        </button>
      ) : null}
    </div>
  );
}
