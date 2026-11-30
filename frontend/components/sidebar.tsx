'use client';

import { useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Activity,
  CheckCircle2,
  ChevronDown,
  CircleHelp,
  Cloud,
  Database,
  Fingerprint,
  LayoutDashboard,
  LogOut,
  Settings2,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useAuth } from '@/lib/auth';
import { TENANT_INFO } from '@/lib/constants';
import { cn, formatRoleLabel, getInitials } from '@/lib/utils';

interface SidebarProps {
  incidentCount?: number;
  mobileOpen: boolean;
  onClose: () => void;
}

export function Sidebar({ incidentCount, mobileOpen, onClose }: SidebarProps) {
  const pathname = usePathname();
  const { user, logout } = useAuth();
  const [tenantMenuOpen, setTenantMenuOpen] = useState(false);

  const navItems = [
    { href: '/dashboard', label: 'Overview', icon: LayoutDashboard, exact: true },
    {
      href: '/dashboard/incidents',
      label: 'Incidents',
      icon: ShieldAlert,
      count: incidentCount,
    },
    { href: '/dashboard/activity', label: 'Activity', icon: Activity },
    { href: '/dashboard/identities', label: 'Identities', icon: Fingerprint },
    { href: '/dashboard/assets', label: 'Cloud Assets', icon: Cloud },
    { href: '/dashboard/audit', label: 'Audit Trail', icon: Database },
  ];

  const manageItems = [
    { href: '/dashboard/settings', label: 'Settings', icon: Settings2 },
    { href: '/dashboard/docs', label: 'Documentation', icon: CircleHelp },
  ];

  const isActive = (href: string, exact = false) => {
    if (exact) return pathname === href;
    return pathname === href || pathname.startsWith(`${href}/`);
  };

  const sidebarContent = (
    <div
      className="flex h-full w-[240px] flex-col px-3 py-5"
      style={{
        backgroundColor: '#0b0e13',
        borderRight: '1px solid var(--line)',
      }}
    >
      {/* Brand Header */}
      <div className="mb-6 flex items-center justify-between px-2.5">
        <Link href="/dashboard" onClick={onClose} className="flex items-center gap-2.5 no-underline">
          <div
            className="grid h-8 w-8 place-items-center rounded-lg"
            style={{ backgroundColor: 'var(--lime)', color: '#101710' }}
          >
            <Shield size={18} />
          </div>
          <div>
            <div
              className="heading text-[17px] leading-tight font-bold tracking-[0.02em]"
              style={{ color: 'var(--text)' }}
            >
              sentinel<span style={{ color: 'var(--lime)' }}>x</span>
            </div>
            <div className="mono muted text-[9px] tracking-[0.12em]">
              SECURITY OPERATIONS
            </div>
          </div>
        </Link>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close navigation menu"
          className="rounded-md p-1 lg:hidden"
          style={{ color: 'var(--muted)', background: 'transparent', border: 0 }}
        >
          <X size={16} />
        </button>
      </div>

      {/* Tenant Selector */}
      <div className="relative mb-4 px-1.5">
        <button
          type="button"
          onClick={() => setTenantMenuOpen((prev) => !prev)}
          aria-expanded={tenantMenuOpen}
          className="flex w-full items-center gap-2.5 rounded-lg p-2.5 text-left transition-colors hover:border-[#2e3a4b]"
          style={{
            backgroundColor: '#141a21',
            border: '1px solid var(--line)',
            color: 'var(--text)',
          }}
        >
          <div
            className="grid h-6.5 w-6.5 shrink-0 place-items-center rounded-md"
            style={{ backgroundColor: '#1b2a22', color: 'var(--lime)' }}
          >
            <Cloud size={14} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="truncate text-[11px] font-semibold">{TENANT_INFO.name}</div>
            <div className="muted truncate text-[10px]">
              {TENANT_INFO.cloud} · {TENANT_INFO.environment}
            </div>
          </div>
          <ChevronDown
            size={14}
            className={cn('muted shrink-0 transition-transform', tenantMenuOpen && 'rotate-180')}
          />
        </button>

        {tenantMenuOpen ? (
          <div
            className="absolute right-1.5 left-1.5 z-30 mt-1.5 rounded-lg p-2.5 shadow-xl"
            style={{
              backgroundColor: '#121821',
              border: '1px solid #2b3545',
            }}
          >
            <div className="mono muted mb-2 text-[9px] tracking-[0.1em] uppercase">
              Connected Subscriptions
            </div>
            <div className="space-y-1.5">
              {TENANT_INFO.subscriptions.map((sub) => (
                <div
                  key={sub}
                  className="flex items-center gap-2 rounded px-1.5 py-1 text-[11px]"
                  style={{ color: '#c4cdd9' }}
                >
                  <CheckCircle2 size={12} style={{ color: 'var(--lime)' }} />
                  <span className="truncate">{sub}</span>
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </div>

      {/* Primary Navigation */}
      <div className="mono muted px-3 pt-2 pb-1.5 text-[9px] tracking-[0.13em]">
        WORKSPACE
      </div>
      <nav aria-label="Primary navigation" className="space-y-0.5">
        {navItems.map((item) => {
          const active = isActive(item.href, item.exact);
          const Icon = item.icon;
          return (
            <Link
              key={item.href}
              href={item.href}
              onClick={onClose}
              className="flex h-9.5 items-center gap-2.5 rounded-md px-3 text-[12px] no-underline transition-colors"
              style={{
                color: active ? 'var(--lime)' : '#a0a8b5',
                backgroundColor: active ? 'rgba(182, 243, 107, 0.08)' : 'transparent',
                fontWeight: active ? 600 : 400,
              }}
            >
              <Icon size={16} className="shrink-0" />
              <span className="flex-1 truncate">{item.label}</span>
              {typeof item.count === 'number' && item.count > 0 ? (
                <span
                  className="mono rounded px-1.5 py-0.5 text-[10px]"
                  style={{
                    color: active ? '#0d150c' : '#c4cbd4',
                    backgroundColor: active ? 'var(--lime)' : '#202732',
                  }}
                >
                  {item.count}
                </span>
              ) : null}
            </Link>
          );
        })}
      </nav>

      {/* Manage Links */}
      <div className="mono muted px-3 pt-6 pb-1.5 text-[9px] tracking-[0.13em]">
        MANAGE
      </div>
      <nav aria-label="Management navigation" className="space-y-0.5">
        {manageItems.map((item) => {
          const active = isActive(item.href);
          const Icon = item.icon;
          return (
            <Link
              key={item.href}
              href={item.href}
              onClick={onClose}
              className="flex h-9 items-center gap-2.5 rounded-md px-3 text-[12px] no-underline transition-colors"
              style={{
                color: active ? 'var(--lime)' : '#929baa',
                backgroundColor: active ? 'rgba(182, 243, 107, 0.08)' : 'transparent',
                fontWeight: active ? 600 : 400,
              }}
            >
              <Icon size={16} className="shrink-0" />
              <span>{item.label}</span>
            </Link>
          );
        })}
      </nav>

      {/* User Footer */}
      <div
        className="mt-auto flex items-center gap-2.5 border-t px-2 pt-3.5"
        style={{ borderColor: 'var(--line)' }}
      >
        <div
          className="grid h-8 w-8 shrink-0 place-items-center rounded-full text-[11px] font-bold text-white"
          style={{ background: 'linear-gradient(135deg, #795cff, #e38eae)' }}
        >
          {getInitials(user?.full_name || user?.email)}
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-[11px] font-semibold" style={{ color: 'var(--text)' }}>
            {user?.full_name || 'Security Analyst'}
          </div>
          <div className="muted truncate text-[10px]">
            {formatRoleLabel(user?.role)}
          </div>
        </div>
        <button
          type="button"
          onClick={logout}
          title="Sign out"
          aria-label="Sign out"
          className="rounded-md p-1.5 transition-colors hover:bg-white/[0.06] hover:text-[#ff7884]"
          style={{ color: 'var(--muted)', background: 'transparent', border: 0 }}
        >
          <LogOut size={15} />
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop persistent sidebar */}
      <aside className="hidden shrink-0 lg:block lg:h-screen lg:sticky lg:top-0">
        {sidebarContent}
      </aside>

      {/* Mobile slide-over drawer */}
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={onClose}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{sidebarContent}</div>
        </div>
      ) : null}
    </>
  );
}
