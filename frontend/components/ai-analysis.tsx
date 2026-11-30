import { CheckCircle2, ShieldAlert, Sparkles } from 'lucide-react';
import type { Incident } from '@/lib/types';

interface AiAnalysisProps {
  incident: Incident;
}

export function AiAnalysis({ incident }: AiAnalysisProps) {
  const analysisText =
    incident.ai_analysis ||
    `SentinelX correlated ${incident.event_count} cloud telemetry records associated with this finding. The observed activity maps to MITRE ATT&CK ${incident.mitre_technique}${
      incident.technique_name ? ` (${incident.technique_name})` : ''
    } under ${incident.mitre_tactic}. ${incident.description}`;

  return (
    <section className="panel p-5">
      <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <div
            className="grid h-7 w-7 place-items-center rounded-md"
            style={{
              backgroundColor: 'rgba(182, 243, 107, 0.12)',
              color: 'var(--lime)',
            }}
          >
            <Sparkles size={15} />
          </div>
          <div>
            <h2 className="m-0 text-[13px] font-semibold" style={{ color: 'var(--text)' }}>
              AI analyst investigation
            </h2>
            <div className="mono muted text-[10px]">
              CORRELATED TELEMETRY SYNTHESIS
            </div>
          </div>
        </div>
        <span
          className="mono inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10px]"
          style={{
            backgroundColor: '#151c26',
            border: '1px solid var(--line)',
            color: '#a8b2c0',
          }}
        >
          <ShieldAlert size={11} style={{ color: 'var(--lime)' }} />
          {incident.mitre_technique}
          {incident.technique_name ? ` · ${incident.technique_name}` : ''}
        </span>
      </div>

      <p
        className="m-0 mb-4 text-[13px] leading-[1.75]"
        style={{ color: '#c4cdd9' }}
      >
        {analysisText}
      </p>

      {incident.description && incident.ai_analysis && incident.description !== incident.ai_analysis ? (
        <div
          className="mb-4 rounded-md px-3.5 py-2.5 text-[12px]"
          style={{
            backgroundColor: '#0c1017',
            border: '1px solid var(--line)',
            color: '#a4aebc',
          }}
        >
          <span className="mono mr-2 text-[10px] uppercase" style={{ color: 'var(--muted)' }}>
            Detection Summary:
          </span>
          {incident.description}
        </div>
      ) : null}

      <div
        className="rounded-lg p-3.5"
        style={{
          backgroundColor: 'rgba(182, 243, 107, 0.05)',
          border: '1px solid rgba(182, 243, 107, 0.2)',
        }}
      >
        <div
          className="mb-1.5 flex items-center gap-1.5 text-[12px] font-semibold"
          style={{ color: 'var(--lime)' }}
        >
          <CheckCircle2 size={14} />
          <span>Recommended response</span>
        </div>
        <p className="m-0 text-[12px] leading-[1.65]" style={{ color: '#c5d0dc' }}>
          {incident.recommendation}
        </p>
      </div>
    </section>
  );
}
