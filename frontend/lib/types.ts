export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type IncidentStatus = 'open' | 'investigating' | 'resolved';
export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  user_principal: string;
  source_ip: string;
  location: string;
  action: string;
  outcome: 'Success' | 'Failure';
  risk_score: number;
  source: string;
  device: string;
}

export interface Incident {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: IncidentStatus;
  assigned_to: string | null;
  mitre_technique: string;
  mitre_tactic: string;
  technique_name: string;
  event_count: number;
  recommendation: string;
  ai_analysis: string;
  created_at: string;
  updated_at: string;
  events?: SecurityEvent[];
}

export interface Identity {
  id: string;
  user_principal: string;
  display_name: string;
  role: string;
  risk_level: Severity;
  last_active: string;
  mfa_enabled: boolean;
  privilege_type: string;
}

export interface AuditLog {
  id: string;
  user_email: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details: Record<string, unknown>;
  ip_address: string;
  timestamp: string;
}

export interface CloudAsset {
  id: string;
  name: string;
  resource_type: string;
  region: string;
  status: string;
  risk_level: Severity;
  subscription: string;
}

export interface OverviewData {
  total_events: number;
  total_incidents: number;
  critical_incidents: number;
  identity_risk_score: number;
  security_coverage: number;
  events_by_hour: { hour: string; events: number }[];
  severity_breakdown: { critical: number; high: number; medium: number; low: number };
}

export interface LoginResponse {
  access_token?: string;
  token?: string;
  token_type?: string;
  user?: User;
}

export interface PaginatedResult<T> {
  items: T[];
  total: number;
}
