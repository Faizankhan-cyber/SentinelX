'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { Bell, Menu, ShieldAlert } from 'lucide-react';
import { SearchInput } from '@/components/search-input';
import type { Incident } from '@/lib/types';
import { formatRelativeTime } from '@/lib/utils';

interface TopbarProps {
  onOpenSidebar: () => void;
  recentIncidents?: Incident[];
}

const BREADCRUMB_MAP: Record<string, string> = {
  '/dashboard': 'Overview',
  '/dashboard/incidents': 'Incidents',
  '/dashboard/activity': 'Activity',
  '/dashboard/identities': 'Identities',
  '/dashboard/assets': 'Cloud Assets',
  '/dashboard/audit': 'Audit Trail',
  '/dashboard/settings': 'Settings',
  '/dashboard/docs': 'Documentation',
};

export function Topbar({ onOpenSidebar, recentIncidents = [] }: TopbarProps) {
  const pathname = usePathname();
  const router = useRouter();
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const [query, setQuery] = useState('');
  const [notifOpen, setNotifOpen] = useState(false);
  const [dateLabel, setDateLabel] = useState('');

  useEffect(() => {
    setDateLabel(
      new Intl.DateTimeFormat('en-US', {
        weekday: 'short',
        month: 'short',
        day: '2-digit',
        year: 'numeric',
      })
        .format(new Date())
        .toUpperCase()
    );
  }, []);

  useEffect(() => {
    function handleKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
      if (e.key === 'Escape') {
        setNotifOpen(false);
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const breadcrumbs = useMemo(() => {
    if (BREADCRUMB_MAP[pathname]) {
      return [{ label: BREADCRUMB_MAP[pathname], href: pathname }];
    }
    if (pathname.startsWith('/dashboard/incidents/')) {
      const incidentId = decodeURIComponent(pathname.replace('/dashboard/incidents/', ''));
      return [
        { label: 'Incidents', href: '/dashboard/incidents' },
        { label: incidentId, href: pathname },
      ];
    }
    return [{ label: 'Overview', href: '/dashboard' }];
  }, [pathname]);

  const activeAlerts = useMemo(
    () => recentIncidents.filter((inc) => inc.status !== 'resolved').slice(0, 4),
    [recentIncidents]
  );

  function handleSearchKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'Enter' && query.trim()) {
      const trimmed = query.trim();
      const target = pathname.startsWith('/dashboard/incidents')
        ? `/dashboard/incidents?q=${encodeURIComponent(trimmed)}`
        : pathname.startsWith('/dashboard/audit')
        ? `/dashboard/audit?q=${encodeURIComponent(trimmed)}`
        : `/dashboard/activity?q=${encodeURIComponent(trimmed)}`;
      router.push(target);
    }
  }

  return (
    <header
      className="sticky top-0 z-20 flex h-15 items-center gap-3 px-4 sm:px-7"
      style={{
        backgroundColor: 'rgba(8, 11, 16, 0.9)',
        backdropFilter: 'blur(8px)',
        borderBottom: '1px solid var(--line)',
      }}
    >
      <button
        type="button"
        onClick={onOpenSidebar}
        aria-label="Open navigation menu"
        className="rounded-md p-1.5 lg:hidden"
        style={{
          color: 'var(--text)',
          backgroundColor: '#121821',
          border: '1px solid var(--line)',
        }}
      >
        <Menu size={16} />
      </button>

      {/* Breadcrumbs */}
      <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-2 text-[12px]">
        <Link
          href="/dashboard"
          className="muted hidden no-underline hover:text-[#e8edf4] sm:inline"
        >
          Workspace
        </Link>
        <span className="muted hidden sm:inline">/</span>
        {breadcrumbs.map((crumb, idx) => (
          <React.Fragment key={crumb.href}>
            {idx > 0 ? <span className="muted">/</span> : null}
            <Link
              href={crumb.href}
              className="truncate font-semibold no-underline"
              style={{
                color: idx === breadcrumbs.length - 1 ? 'var(--text)' : 'var(--muted)',
              }}
            >
              {crumb.label}
            </Link>
          </React.Fragment>
        ))}
      </nav>

      <div className="flex-1" />

      {/* Global Search */}
      <div className="w-40 sm:w-64">
        <SearchInput
          inputRef={searchInputRef}
          value={query}
          onChange={setQuery}
          onKeyDown={handleSearchKeyDown}
          placeholder="Search events, users..."
          shortcut="⌘K"
          ariaLabel="Global security search"
        />
      </div>

      {/* Notifications */}
      <div className="relative">
        <button
          type="button"
          aria-label="Notifications"
          aria-expanded={notifOpen}
          onClick={() => setNotifOpen((prev) => !prev)}
          className="relative rounded-md p-2 transition-colors hover:bg-white/[0.05]"
          style={{ color: '#aab1bd', background: 'transparent', border: 0 }}
        >
          <Bell size={16} />
          <span
            className="live-dot absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full"
            style={{ backgroundColor: 'var(--lime)' }}
          />
        </button>

        {notifOpen ? (
          <div
            className="absolute right-0 z-30 mt-2 w-80 rounded-lg p-3 shadow-2xl"
            style={{
              backgroundColor: '#111720',
              border: '1px solid #2a3444',
            }}
          >
            <div className="mb-2.5 flex items-center justify-between">
              <span className="text-[12px] font-semibold" style={{ color: 'var(--text)' }}>
                Security Alerts
              </span>
              <span className="mono text-[10px]" style={{ color: 'var(--lime)' }}>
                {activeAlerts.length} active
              </span>
            </div>
            {activeAlerts.length === 0 ? (
              <div className="muted py-4 text-center text-[11px]">
                You are all caught up. No unresolved notifications.
              </div>
            ) : (
              <div className="space-y-2">
                {activeAlerts.map((inc) => (
                  <Link
                    key={inc.id}
                    href={`/dashboard/incidents/${encodeURIComponent(inc.id)}`}
                    onClick={() => setNotifOpen(false)}
                    className="flex items-start gap-2.5 rounded-md p-2 no-underline transition-colors hover:bg-white/[0.04]"
                    style={{ border: '1px solid #1d2531' }}
                  >
                    <ShieldAlert
                      size={14}
                      className="mt-0.5 shrink-0"
                      style={{
                        color:
                          inc.severity === 'critical'
                            ? 'var(--red)'
                            : inc.severity === 'high'
                            ? 'var(--orange)'
                            : 'var(--lime)',
                      }}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[11px] font-medium" style={{ color: 'var(--text)' }}>
                        {inc.title}
                      </div>
                      <div className="mono muted mt-0.5 truncate text-[10px]">
                        {inc.mitre_technique} · {formatRelativeTime(inc.created_at)}
                      </div>
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </div>
        ) : null}
      </div>

      {/* Date Display */}
      <div
        className="hidden h-5 w-px md:block"
        style={{ backgroundColor: 'var(--line)' }}
      />
      <div className="mono muted hidden text-[10px] whitespace-nowrap md:block">
        {dateLabel || 'SENTINELX SOC'}
      </div>
    </header>
  );
}
