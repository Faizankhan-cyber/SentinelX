'use client';

import { useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { Shield } from 'lucide-react';
import { getStoredToken } from '@/lib/api';

export default function RootPage() {
  const router = useRouter();

  useEffect(() => {
    const token = getStoredToken();
    if (token) {
      router.replace('/dashboard');
    } else {
      router.replace('/login');
    }
  }, [router]);

  return (
    <div
      className="soc-grid-bg flex min-h-screen flex-col items-center justify-center px-4"
      style={{ backgroundColor: 'var(--bg)' }}
    >
      <div
        className="mb-4 grid h-12 w-12 place-items-center rounded-xl"
        style={{ backgroundColor: 'var(--lime)', color: '#101710' }}
      >
        <Shield size={24} />
      </div>
      <div className="heading text-[20px] font-bold tracking-[0.02em]" style={{ color: 'var(--text)' }}>
        sentinel<span style={{ color: 'var(--lime)' }}>x</span>
      </div>
      <div className="mono muted mt-2 text-[11px] tracking-[0.1em] uppercase">
        Initializing security workspace...
      </div>
    </div>
  );
}
