'use client';

import React, { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  AlertCircle,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  Mail,
  Shield,
  Terminal,
} from 'lucide-react';
import { ApiError, getStoredToken } from '@/lib/api';
import { AuthProvider, useAuth } from '@/lib/auth';
import { DEV_CREDENTIALS } from '@/lib/constants';

function LoginForm() {
  const router = useRouter();
  const { login } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isDev = process.env.NODE_ENV === 'development';

  useEffect(() => {
    if (getStoredToken()) {
      router.replace('/dashboard');
    }
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (!email.trim() || !password) {
      setError('Please enter both your email address and password.');
      return;
    }

    setSubmitting(true);
    try {
      await login(email.trim(), password);
      router.replace('/dashboard');
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.detail || 'Authentication failed. Check your credentials.');
      } else {
        setError('Unable to sign in. Verify the SentinelX API is reachable.');
      }
      setSubmitting(false);
    }
  }

  return (
    <div
      className="soc-grid-bg flex min-h-screen flex-col items-center justify-center px-4 py-10"
      style={{ backgroundColor: 'var(--bg)' }}
    >
      <div className="w-full max-w-[410px]">
        {/* Brand mark */}
        <div className="mb-7 flex flex-col items-center text-center">
          <div
            className="mb-3.5 grid h-12 w-12 place-items-center rounded-xl shadow-lg"
            style={{
              backgroundColor: 'var(--lime)',
              color: '#101710',
              boxShadow: '0 0 28px rgba(182, 243, 107, 0.22)',
            }}
          >
            <Shield size={24} />
          </div>
          <div className="heading text-[22px] font-bold tracking-[0.02em]" style={{ color: 'var(--text)' }}>
            sentinel<span style={{ color: 'var(--lime)' }}>x</span>
          </div>
          <div className="mono muted mt-1 text-[10px] tracking-[0.14em] uppercase">
            Cloud Security Operations Center
          </div>
        </div>

        {/* Centered Auth Card */}
        <div
          className="panel p-6 sm:p-7"
          style={{
            backgroundColor: '#10151d',
            borderColor: '#232c39',
            boxShadow: '0 24px 60px rgba(0, 0, 0, 0.55)',
          }}
        >
          <div className="mb-5">
            <h1
              className="heading m-0 text-[20px] font-semibold tracking-[-0.02em]"
              style={{ color: 'var(--text)' }}
            >
              Sign in to SentinelX
            </h1>
            <p className="muted mt-1 text-[12px]">
              Access tenant telemetry, threat detections, and incident response.
            </p>
          </div>

          {error ? (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2.5 rounded-lg p-3 text-[12px]"
              style={{
                backgroundColor: 'rgba(255, 97, 112, 0.1)',
                border: '1px solid rgba(255, 97, 112, 0.28)',
                color: '#ff8a95',
              }}
            >
              <AlertCircle size={15} className="mt-0.5 shrink-0" style={{ color: 'var(--red)' }} />
              <span>{error}</span>
            </div>
          ) : null}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label
                htmlFor="login-email"
                className="mb-1.5 block text-[11px] font-medium"
                style={{ color: '#c4cdd9' }}
              >
                Work email
              </label>
              <div
                className="flex h-10 items-center gap-2.5 rounded-lg px-3 transition-colors focus-within:border-[#b6f36b66]"
                style={{
                  backgroundColor: '#0b0e14',
                  border: '1px solid var(--line)',
                }}
              >
                <Mail size={15} className="muted shrink-0" />
                <input
                  id="login-email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@northstar.io"
                  className="w-full border-0 bg-transparent text-[13px] outline-none placeholder:text-[#556070]"
                  style={{ color: 'var(--text)' }}
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="login-password"
                className="mb-1.5 block text-[11px] font-medium"
                style={{ color: '#c4cdd9' }}
              >
                Password
              </label>
              <div
                className="flex h-10 items-center gap-2.5 rounded-lg px-3 transition-colors focus-within:border-[#b6f36b66]"
                style={{
                  backgroundColor: '#0b0e14',
                  border: '1px solid var(--line)',
                }}
              >
                <Lock size={15} className="muted shrink-0" />
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full border-0 bg-transparent text-[13px] outline-none placeholder:text-[#556070]"
                  style={{ color: 'var(--text)' }}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="muted rounded p-1 hover:text-[#e8edf4]"
                  style={{ background: 'transparent', border: 0 }}
                >
                  {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="flex h-10 w-full items-center justify-center gap-2 rounded-lg text-[13px] font-semibold transition-opacity disabled:opacity-60"
              style={{
                backgroundColor: 'var(--lime)',
                color: '#0e150c',
                border: 0,
              }}
            >
              {submitting ? (
                <>
                  <Loader2 size={15} className="animate-spin" />
                  <span>Signing in...</span>
                </>
              ) : (
                <span>Sign in</span>
              )}
            </button>
          </form>

          {isDev ? (
            <div
              className="mt-5 rounded-lg p-3.5"
              style={{
                backgroundColor: '#0b0f16',
                border: '1px dashed #273242',
              }}
            >
              <div className="mb-2 flex items-center gap-1.5 text-[10px] font-semibold tracking-[0.08em] uppercase" style={{ color: 'var(--lime)' }}>
                <Terminal size={12} />
                <span>Development Credentials</span>
              </div>
              <div className="space-y-2">
                {DEV_CREDENTIALS.map((cred) => (
                  <div
                    key={cred.email}
                    className="flex items-center justify-between gap-2 rounded px-2 py-1.5 text-[11px]"
                    style={{ backgroundColor: '#121822' }}
                  >
                    <div className="min-w-0">
                      <span className="font-semibold" style={{ color: 'var(--text)' }}>
                        {cred.label}:{' '}
                      </span>
                      <span className="mono muted truncate text-[10px]">
                        {cred.email} / {cred.password}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setEmail(cred.email);
                        setPassword(cred.password);
                        setError(null);
                      }}
                      className="mono shrink-0 rounded px-2 py-0.5 text-[10px] font-medium"
                      style={{
                        backgroundColor: 'rgba(182, 243, 107, 0.12)',
                        color: 'var(--lime)',
                        border: '1px solid rgba(182, 243, 107, 0.25)',
                      }}
                    >
                      Fill
                    </button>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </div>

        <p className="mono muted mt-5 text-center text-[10px]">
          Northstar Systems · Azure Security Workspace · Protected Session
        </p>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <AuthProvider>
      <LoginForm />
    </AuthProvider>
  );
}
