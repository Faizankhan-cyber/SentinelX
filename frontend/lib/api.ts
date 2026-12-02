import { API_BASE_URL, TOKEN_STORAGE_KEY, USER_STORAGE_KEY } from '@/lib/constants';
import type {
  AuditLog,
  CloudAsset,
  Identity,
  Incident,
  IncidentStatus,
  LoginResponse,
  OverviewData,
  PaginatedResult,
  SecurityEvent,
  User,
} from '@/lib/types';
import { formatDisplayNameFromPrincipal, inferMitreTactic, normalizeSeverity } from '@/lib/utils';

export class ApiError extends Error {
  status: number;
  detail: string;
  data: unknown;

  constructor(status: number, message: string, data?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.detail = message;
    this.data = data;
  }
}

export interface RequestOptions extends Omit<RequestInit, 'method' | 'body'> {
  skipAuthRedirect?: boolean;
  params?: Record<string, string | number | boolean | undefined | null>;
}

export function getStoredToken(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } catch {
    // ignore storage errors
  }
}

export function getStoredUser(): User | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.localStorage.getItem(USER_STORAGE_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as User;
  } catch {
    return null;
  }
}

export function setStoredUser(user: User): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
  } catch {
    // ignore storage errors
  }
}

export function clearAuthStorage(): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.removeItem(TOKEN_STORAGE_KEY);
    window.localStorage.removeItem(USER_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}

function buildUrl(
  path: string,
  params?: Record<string, string | number | boolean | undefined | null>
): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const base =
    API_BASE_URL ||
    (typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000');
  const url = new URL(`${API_BASE_URL}${normalizedPath}`, base);
  if (params) {
    for (const [key, val] of Object.entries(params)) {
      if (val !== undefined && val !== null && val !== '') {
        url.searchParams.set(key, String(val));
      }
    }
  }
  return API_BASE_URL ? url.toString() : `${url.pathname}${url.search}`;
}

function extractErrorMessage(payload: unknown, fallbackStatus: number): string {
  if (payload && typeof payload === 'object') {
    const record = payload as Record<string, unknown>;
    if (typeof record.detail === 'string' && record.detail.trim()) return record.detail;
    if (typeof record.message === 'string' && record.message.trim()) return record.message;
    if (typeof record.error === 'string' && record.error.trim()) return record.error;
    if (Array.isArray(record.detail) && record.detail.length > 0) {
      const first = record.detail[0] as Record<string, unknown>;
      if (first && typeof first.msg === 'string') return first.msg;
    }
  }
  if (fallbackStatus === 401) return 'Authentication required or session expired.';
  if (fallbackStatus === 403) return 'You do not have permission to perform this action.';
  if (fallbackStatus === 404) return 'Requested resource was not found.';
  if (fallbackStatus >= 500) return 'SentinelX API server error. Please try again.';
  return `Request failed with status ${fallbackStatus}`;
}

async function request<T>(
  method: 'GET' | 'POST' | 'PATCH',
  path: string,
  body?: unknown,
  options: RequestOptions = {}
): Promise<T> {
  const { skipAuthRedirect = false, params, headers: customHeaders, ...fetchOptions } = options;
  const token = getStoredToken();

  const headers = new Headers(customHeaders);
  if (!headers.has('Accept')) {
    headers.set('Accept', 'application/json');
  }
  if (body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  let response: Response;
  try {
    response = await fetch(buildUrl(path, params), {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      ...fetchOptions,
    });
  } catch (err) {
    throw new ApiError(
      0,
      err instanceof Error
        ? `Unable to reach SentinelX API (${err.message}). Verify the backend server is running at ${API_BASE_URL}.`
        : `Unable to reach SentinelX API at ${API_BASE_URL}.`
    );
  }

  const contentType = response.headers.get('content-type') || '';
  let payload: unknown = null;
  if (contentType.includes('application/json')) {
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
  } else {
    try {
      const text = await response.text();
      payload = text ? { detail: text } : null;
    } catch {
      payload = null;
    }
  }

  if (response.status === 401) {
    if (!skipAuthRedirect) {
      clearAuthStorage();
      if (typeof window !== 'undefined' && window.location.pathname !== '/login') {
        window.location.replace('/login');
      }
    }
    throw new ApiError(401, extractErrorMessage(payload, 401), payload);
  }

  if (!response.ok) {
    throw new ApiError(response.status, extractErrorMessage(payload, response.status), payload);
  }

  return payload as T;
}

export const api = {
  get: <T>(path: string, options?: RequestOptions) => request<T>('GET', path, undefined, options),
  post: <T>(path: string, body?: unknown, options?: RequestOptions) =>
    request<T>('POST', path, body, options),
  patch: <T>(path: string, body?: unknown, options?: RequestOptions) =>
    request<T>('PATCH', path, body, options),
};

// --- Normalizers so both canonical and compact backend schemas work seamlessly ---

type RawRecord = Record<string, unknown>;

function normalizeEvent(raw: RawRecord): SecurityEvent {
  const rawOutcome = String(raw.outcome ?? 'Success');
  return {
    id: String(raw.id ?? ''),
    timestamp: String(raw.timestamp ?? raw.time ?? new Date().toISOString()),
    user_principal: String(raw.user_principal ?? raw.user ?? 'unknown'),
    source_ip: String(raw.source_ip ?? raw.ip ?? '0.0.0.0'),
    location: String(raw.location ?? 'Unknown'),
    action: String(raw.action ?? 'Security event'),
    outcome: rawOutcome.toLowerCase() === 'failure' ? 'Failure' : 'Success',
    risk_score: Number(raw.risk_score ?? raw.risk ?? 0),
    source: String(raw.source ?? 'Entra ID'),
    device: String(raw.device ?? 'Unknown'),
  };
}

function normalizeIncident(raw: RawRecord): Incident {
  const technique = String(raw.mitre_technique ?? raw.technique ?? 'T1078');
  const statusRaw = String(raw.status ?? 'open').toLowerCase();
  const status: IncidentStatus =
    statusRaw === 'investigating' || statusRaw === 'resolved' ? statusRaw : 'open';

  const events = Array.isArray(raw.events)
    ? raw.events.map((e) => normalizeEvent(e as RawRecord))
    : undefined;

  const assignedRaw = raw.assigned_to ?? raw.user ?? null;

  return {
    id: String(raw.id ?? ''),
    title: String(raw.title ?? 'Security Incident'),
    description: String(raw.description ?? raw.summary ?? ''),
    severity: normalizeSeverity(String(raw.severity ?? 'medium')),
    status,
    assigned_to: assignedRaw ? String(assignedRaw) : null,
    mitre_technique: technique,
    mitre_tactic: String(raw.mitre_tactic ?? inferMitreTactic(technique)),
    technique_name: String(raw.technique_name ?? ''),
    event_count: Number(raw.event_count ?? events?.length ?? 0),
    recommendation: String(
      raw.recommendation ??
        'Revoke active sessions, validate user activity out-of-band, and enforce phishing-resistant MFA.'
    ),
    ai_analysis: String(raw.ai_analysis ?? raw.analysis ?? raw.description ?? raw.summary ?? ''),
    created_at: String(raw.created_at ?? new Date().toISOString()),
    updated_at: String(raw.updated_at ?? raw.created_at ?? new Date().toISOString()),
    events,
  };
}

function normalizeIdentity(raw: RawRecord, index: number): Identity {
  const upn = String(raw.user_principal ?? raw.user ?? `identity-${index}`);
  return {
    id: String(raw.id ?? upn),
    user_principal: upn,
    display_name: String(raw.display_name ?? formatDisplayNameFromPrincipal(upn)),
    role: String(raw.role ?? 'User'),
    risk_level: normalizeSeverity(String(raw.risk_level ?? raw.risk ?? 'low')),
    last_active: String(raw.last_active ?? 'Recently'),
    mfa_enabled: Boolean(raw.mfa_enabled ?? raw.mfa ?? false),
    privilege_type: String(raw.privilege_type ?? raw.privilege ?? 'Eligible'),
  };
}

function normalizeAsset(raw: RawRecord, index: number): CloudAsset {
  return {
    id: String(raw.id ?? `asset-${index}`),
    name: String(raw.name ?? 'Unnamed Resource'),
    resource_type: String(raw.resource_type ?? raw.type ?? 'Azure Resource'),
    region: String(raw.region ?? 'eastus'),
    status: String(raw.status ?? 'Healthy'),
    risk_level: normalizeSeverity(String(raw.risk_level ?? raw.risk ?? 'low')),
    subscription: String(raw.subscription ?? 'Northstar Production'),
  };
}

function normalizeAuditLog(raw: RawRecord, index: number): AuditLog {
  const rawDetails = raw.details;
  const details =
    rawDetails && typeof rawDetails === 'object' && !Array.isArray(rawDetails)
      ? (rawDetails as Record<string, unknown>)
      : rawDetails
      ? { summary: String(rawDetails) }
      : {};

  return {
    id: String(raw.id ?? `audit-${index}`),
    user_email: String(raw.user_email ?? raw.actor ?? raw.user ?? 'system@northstar.io'),
    action: String(raw.action ?? 'Unknown action'),
    resource_type: String(raw.resource_type ?? raw.target_type ?? 'Incident'),
    resource_id: String(raw.resource_id ?? raw.target ?? '—'),
    details,
    ip_address: String(raw.ip_address ?? raw.ip ?? '—'),
    timestamp: String(raw.timestamp ?? raw.occurred_at ?? raw.created_at ?? new Date().toISOString()),
  };
}

function normalizeOverview(raw: RawRecord): OverviewData {
  const breakdown = (raw.severity_breakdown as Record<string, unknown>) || {};
  const hourly = Array.isArray(raw.events_by_hour)
    ? raw.events_by_hour.map((pt) => {
        const p = pt as RawRecord;
        return {
          hour: String(p.hour ?? p.time ?? '00:00'),
          events: Number(p.events ?? p.count ?? 0),
        };
      })
    : [];

  return {
    total_events: Number(raw.total_events ?? raw.events_24h ?? 0),
    total_incidents: Number(raw.total_incidents ?? raw.alerts ?? 0),
    critical_incidents: Number(raw.critical_incidents ?? raw.critical ?? 0),
    identity_risk_score: Number(raw.identity_risk_score ?? raw.identity_risk ?? 0),
    security_coverage: Number(raw.security_coverage ?? raw.coverage ?? 0),
    events_by_hour: hourly,
    severity_breakdown: {
      critical: Number(breakdown.critical ?? 0),
      high: Number(breakdown.high ?? 0),
      medium: Number(breakdown.medium ?? 0),
      low: Number(breakdown.low ?? 0),
    },
  };
}

function extractArray(payload: unknown, keys: string[]): RawRecord[] {
  if (Array.isArray(payload)) return payload as RawRecord[];
  if (payload && typeof payload === 'object') {
    const rec = payload as RawRecord;
    for (const key of keys) {
      if (Array.isArray(rec[key])) return rec[key] as RawRecord[];
    }
  }
  return [];
}

export const sentinelApi = {
  async login(email: string, password: string): Promise<LoginResponse> {
    return api.post<LoginResponse>(
      '/api/v1/auth/login',
      { email, password },
      { skipAuthRedirect: true }
    );
  },

  async getMe(): Promise<User> {
    return api.get<User>('/api/v1/auth/me');
  },

  async getOverview(): Promise<OverviewData> {
    const raw = await api.get<RawRecord>('/api/v1/overview');
    return normalizeOverview(raw);
  },

  async getIncidents(params?: {
    severity?: string;
    status?: string;
    q?: string;
  }): Promise<Incident[]> {
    const raw = await api.get<unknown>('/api/v1/incidents', {
      params: {
        severity: params?.severity && params.severity !== 'all' ? params.severity : undefined,
        status: params?.status && params.status !== 'all' ? params.status : undefined,
        q: params?.q || undefined,
      },
    });
    return extractArray(raw, ['items', 'incidents', 'data']).map(normalizeIncident);
  },

  async getIncident(id: string): Promise<Incident> {
    const raw = await api.get<RawRecord>(`/api/v1/incidents/${encodeURIComponent(id)}`);
    return normalizeIncident(raw);
  },

  async updateIncidentStatus(
    id: string,
    status: IncidentStatus
  ): Promise<{ id: string; status: IncidentStatus; updated_at: string }> {
    const raw = await api.patch<RawRecord>(`/api/v1/incidents/${encodeURIComponent(id)}`, {
      status,
    });
    return {
      id: String(raw.id ?? id),
      status: (String(raw.status ?? status).toLowerCase() as IncidentStatus) || status,
      updated_at: String(raw.updated_at ?? new Date().toISOString()),
    };
  },

  async getEvents(params?: {
    q?: string;
    outcome?: string;
    source?: string;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResult<SecurityEvent>> {
    const raw = await api.get<unknown>('/api/v1/events', {
      params: {
        q: params?.q || undefined,
        outcome: params?.outcome && params.outcome.toLowerCase() !== 'all' ? params.outcome : undefined,
        source: params?.source && params.source.toLowerCase() !== 'all' ? params.source : undefined,
        limit: params?.limit,
        offset: params?.offset,
      },
    });
    const items = extractArray(raw, ['items', 'events', 'data']).map(normalizeEvent);
    const total =
      raw && typeof raw === 'object' && 'total' in (raw as RawRecord)
        ? Number((raw as RawRecord).total ?? items.length)
        : items.length;
    return { items, total };
  },

  async getIdentities(): Promise<Identity[]> {
    const raw = await api.get<unknown>('/api/v1/identity');
    return extractArray(raw, ['items', 'identities', 'data']).map(normalizeIdentity);
  },

  async getAssets(): Promise<CloudAsset[]> {
    const raw = await api.get<unknown>('/api/v1/assets');
    return extractArray(raw, ['items', 'assets', 'data']).map(normalizeAsset);
  },

  async getAuditLogs(params?: {
    q?: string;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResult<AuditLog>> {
    const raw = await api.get<unknown>('/api/v1/audit', {
      params: {
        q: params?.q || undefined,
        limit: params?.limit,
        offset: params?.offset,
      },
    });
    const items = extractArray(raw, ['items', 'logs', 'audit_logs', 'data']).map(normalizeAuditLog);
    const total =
      raw && typeof raw === 'object' && 'total' in (raw as RawRecord)
        ? Number((raw as RawRecord).total ?? items.length)
        : items.length;
    return { items, total };
  },

  async simulateAttack(payload: {
    scenario: 'brute_force' | 'suspicious_login' | 'privilege_escalation' | 'data_exfiltration';
    target_user?: string;
  }): Promise<{
    scenario: string;
    events_created: number;
    incidents_created: number;
    incident_ids: string[];
    detail: string;
  }> {
    return api.post('/api/v1/events/simulate', payload);
  },

  async containIncident(
    incidentId: string,
    action: 'revoke_sessions' | 'enforce_mfa' | 'block_ip' | 'disable_account'
  ): Promise<{
    incident_id: string;
    action: string;
    target_user?: string | null;
    detail: string;
    updated_at: string;
  }> {
    return api.post(`/api/v1/incidents/${encodeURIComponent(incidentId)}/contain`, { action });
  },
};
