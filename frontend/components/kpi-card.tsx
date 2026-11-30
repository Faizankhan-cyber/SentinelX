import React from 'react';
import { ArrowDownRight, ArrowUpRight, Ellipsis } from 'lucide-react';
import { cn } from '@/lib/utils';

interface KpiCardProps {
  icon: React.ReactNode;
  label: string;
  value: string | number;
  change: string;
  accent: string;
  trend?: 'up' | 'down';
  trendGood?: boolean;
  className?: string;
}

export function KpiCard({
  icon,
  label,
  value,
  change,
  accent,
  trend = 'up',
  trendGood,
  className,
}: KpiCardProps) {
  const changeColor =
    trendGood !== undefined
      ? trendGood
        ? 'var(--lime)'
        : accent
      : trend === 'down'
      ? 'var(--lime)'
      : accent;

  return (
    <div className={cn('panel p-4 transition-colors hover:border-[#2c3747]', className)}>
      <div className="flex items-center gap-2 text-[11px]" style={{ color: accent }}>
        <span className="shrink-0">{icon}</span>
        <span className="truncate font-medium" style={{ color: '#aab3bf' }}>
          {label}
        </span>
        <Ellipsis size={14} className="ml-auto shrink-0" style={{ color: '#667180' }} />
      </div>
      <div
        className="heading my-2.5 text-[26px] font-semibold tracking-[-0.04em]"
        style={{ color: 'var(--text)' }}
      >
        {value}
      </div>
      <div className="flex items-center gap-1 text-[10px]" style={{ color: changeColor }}>
        {trend === 'down' ? <ArrowDownRight size={13} /> : <ArrowUpRight size={13} />}
        <span>{change}</span>
      </div>
    </div>
  );
}
