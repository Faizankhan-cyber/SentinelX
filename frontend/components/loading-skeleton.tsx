import { cn } from '@/lib/utils';

export function SkeletonBlock({ className }: { className?: string }) {
  return (
    <div
      className={cn('animate-pulse rounded-md', className)}
      style={{ backgroundColor: '#1a222d' }}
    />
  );
}

export function KpiRowSkeleton({ count = 4 }: { count?: number }) {
  return (
    <div
      className={cn(
        'grid gap-3.5',
        count === 3
          ? 'grid-cols-1 sm:grid-cols-3'
          : 'grid-cols-1 sm:grid-cols-2 lg:grid-cols-4'
      )}
    >
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="panel p-4">
          <div className="flex items-center gap-2">
            <SkeletonBlock className="h-4 w-4 rounded" />
            <SkeletonBlock className="h-3 w-24" />
          </div>
          <SkeletonBlock className="mt-3 h-7 w-20" />
          <SkeletonBlock className="mt-2.5 h-3 w-28" />
        </div>
      ))}
    </div>
  );
}

export function ChartSkeleton({ height = 180 }: { height?: number }) {
  return (
    <div className="panel p-4">
      <div className="mb-4 flex items-center justify-between">
        <div className="space-y-2">
          <SkeletonBlock className="h-3.5 w-36" />
          <SkeletonBlock className="h-2.5 w-24" />
        </div>
        <SkeletonBlock className="h-6 w-24" />
      </div>
      <SkeletonBlock className="w-full" />
      <div style={{ height: Math.max(height - 32, 80) }} className="mt-2">
        <SkeletonBlock className="h-full w-full" />
      </div>
    </div>
  );
}

export function TableSkeleton({ rows = 5, columns = 6 }: { rows?: number; columns?: number }) {
  return (
    <div className="panel overflow-hidden">
      <div
        className="flex items-center justify-between border-b px-4 py-3.5"
        style={{ borderColor: 'var(--line)' }}
      >
        <div className="space-y-1.5">
          <SkeletonBlock className="h-3.5 w-32" />
          <SkeletonBlock className="h-2.5 w-48" />
        </div>
        <SkeletonBlock className="h-6 w-20" />
      </div>
      <div className="divide-y" style={{ borderColor: '#1c242e' }}>
        {Array.from({ length: rows }).map((_, r) => (
          <div key={r} className="flex items-center gap-4 px-4 py-3.5">
            {Array.from({ length: columns }).map((__, c) => (
              <SkeletonBlock
                key={c}
                className={cn(
                  'h-3.5',
                  c === 0 ? 'w-16' : c === 1 ? 'flex-1' : 'w-24 hidden sm:block'
                )}
              />
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}

export function DetailSkeleton() {
  return (
    <div className="space-y-4">
      <SkeletonBlock className="h-4 w-32" />
      <div className="space-y-2">
        <SkeletonBlock className="h-3 w-48" />
        <SkeletonBlock className="h-7 w-72" />
        <div className="flex gap-2">
          <SkeletonBlock className="h-5 w-24" />
          <SkeletonBlock className="h-5 w-32" />
        </div>
      </div>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="panel p-5 lg:col-span-2 space-y-3">
          <SkeletonBlock className="h-4 w-40" />
          <SkeletonBlock className="h-3 w-full" />
          <SkeletonBlock className="h-3 w-11/12" />
          <SkeletonBlock className="h-3 w-4/5" />
          <SkeletonBlock className="mt-4 h-20 w-full" />
        </div>
        <div className="panel p-5 space-y-3">
          <SkeletonBlock className="h-4 w-32" />
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="border-t pt-3" style={{ borderColor: 'var(--line)' }}>
              <SkeletonBlock className="h-2.5 w-20" />
              <SkeletonBlock className="mt-1.5 h-3.5 w-36" />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
