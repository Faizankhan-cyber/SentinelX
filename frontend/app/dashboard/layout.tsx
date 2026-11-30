'use client';

import React, { useEffect, useState } from 'react';
import { Shield } from 'lucide-react';
import { Sidebar } from '@/components/sidebar';
import { Topbar } from '@/components/topbar';
import { sentinelApi } from '@/lib/api';
import { AuthProvider, useAuth } from '@/lib/auth';
import type { Incident } from '@/lib/types';

function DashboardShell({ children }: { children: React.ReactNode }) {
  const { token, isLoading } = useAuth();
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);
  const [incidents, setIncidents] = useState<Incident[]>([]);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    sentinelApi
      .getIncidents()
      .then((rows) => {
        if (!cancelled) setIncidents(rows);
      })
      .catch(() => {
        // Individual pages display explicit error states with retry
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  if (isLoading || !token) {
    return (
      <div
        className="soc-grid-bg flex min-h-screen flex-col items-center justify-center px-4"
        style={{ backgroundColor: 'var(--bg)' }}
      >
        <div
          className="mb-3 grid h-11 w-11 place-items-center rounded-xl"
          style={{ backgroundColor: 'var(--lime)', color: '#101710' }}
        >
          <Shield size={22} />
        </div>
        <div className="mono muted text-[11px] tracking-[0.1em] uppercase">
          Verifying SentinelX session...
        </div>
      </div>
    );
  }

  const openCount = incidents.filter((inc) => inc.status !== 'resolved').length;

  return (
    <div className="flex min-h-screen" style={{ backgroundColor: 'var(--bg)' }}>
      <Sidebar
        incidentCount={openCount || undefined}
        mobileOpen={mobileSidebarOpen}
        onClose={() => setMobileSidebarOpen(false)}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          onOpenSidebar={() => setMobileSidebarOpen(true)}
          recentIncidents={incidents}
        />
        <main className="mx-auto w-full max-w-[1500px] flex-1 px-4 py-6 sm:px-7 sm:py-7">
          {children}
        </main>
      </div>
    </div>
  );
}

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  return (
    <AuthProvider>
      <DashboardShell>{children}</DashboardShell>
    </AuthProvider>
  );
}
