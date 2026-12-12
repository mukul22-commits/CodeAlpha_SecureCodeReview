import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Info, MinusCircle, ShieldAlert } from 'lucide-react';
import { api } from '../api.ts';
import type { Assessment, PrioritizedFinding, RiskIntelligenceResponse } from '../types.ts';

interface RiskIntelligenceViewProps {
  assessments: Assessment[];
  onInspectFinding: (findingId: string) => void;
  onNavigate: (tab: string) => void;
}

const SEVERITY_TEXT: Record<string, string> = {
  Critical: 'text-red-400',
  High: 'text-orange-400',
  Medium: 'text-amber-400',
  Low: 'text-sky-400',
  Informational: 'text-slate-400',
};

const TIER_TEXT: Record<string, string> = {
  'P1 - Critical Action': 'text-red-400',
  'P2 - High Priority': 'text-orange-400',
  'P3 - Scheduled': 'text-amber-400',
  'P4 - Monitored': 'text-sky-400',
  'Closed / Mitigated': 'text-emerald-400',
};

export const RiskIntelligenceView: React.FC<RiskIntelligenceViewProps> = ({
  assessments,
  onInspectFinding,
  onNavigate,
}) => {
  const [assessmentId, setAssessmentId] = useState<string>('ALL');
  const [data, setData] = useState<RiskIntelligenceResponse | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<PrioritizedFinding | null>(null);
  const [queueTab, setQueueTab] = useState<'all' | 'critical' | 'high'>('all');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const qs = assessmentId !== 'ALL' ? `?assessment_id=${encodeURIComponent(assessmentId)}` : '';
      const res = await api.request<RiskIntelligenceResponse>(`/api/v12/risk-intelligence${qs}`);
      setData(res);
      setSelectedFinding((prev) => {
        if (prev && res.prioritizedFindings.some((f) => f.id === prev.id)) {
          return res.prioritizedFindings.find((f) => f.id === prev.id) || res.prioritizedFindings[0] || null;
        }
        return res.prioritizedFindings[0] || null;
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load risk intelligence');
    } finally {
      setLoading(false);
    }
  }, [assessmentId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const queueList =
    queueTab === 'critical'
      ? data?.criticalQueue || []
      : queueTab === 'high'
        ? data?.highQueue || []
        : data?.prioritizedFindings || [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-400">
            Module 01 · Deterministic Prioritization Engine
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100 mt-1">
            Risk Intelligence Center
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            Explainable risk scoring driven exclusively by verified SQLite signals (CVSS 4.0, lifecycle urgency, explicit asset criticality & exposure). Unconfigured external feeds remain strictly marked Unavailable.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label="Filter risk intelligence by assessment"
            value={assessmentId}
            onChange={(e) => setAssessmentId(e.target.value)}
            className="bg-[#0B1120] border border-slate-700 rounded-md px-3 py-1.5 text-xs text-slate-100 max-w-full"
          >
            <option value="ALL">All Assessments (Workspace)</option>
            {assessments.map((a) => (
              <option key={a.id} value={a.id}>
                {a.id} — {a.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => onNavigate('assessments')}
            className="px-3 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 text-cyan-300 border border-slate-700 rounded-md cursor-pointer whitespace-nowrap"
          >
            Configure Asset Context
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3.5 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{error}</div>
      )}

      {/* Priority KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3.5">
        {[
          { label: 'Active Risk Queue', val: data?.summary.activeRiskCount ?? 0, tone: 'text-slate-100' },
          { label: 'P1 Critical Action', val: data?.summary.p1Count ?? 0, tone: 'text-red-400' },
          { label: 'P2 High Priority', val: data?.summary.p2Count ?? 0, tone: 'text-orange-400' },
          { label: 'P3 Scheduled', val: data?.summary.p3Count ?? 0, tone: 'text-amber-400' },
          { label: 'P4 Monitored', val: data?.summary.p4Count ?? 0, tone: 'text-sky-400' },
          { label: 'Closed / Mitigated', val: data?.summary.closedCount ?? 0, tone: 'text-emerald-400' },
        ].map((kpi) => (
          <div key={kpi.label} className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
            <div className="text-[11px] font-medium text-slate-400">{kpi.label}</div>
            <div className={`text-2xl font-semibold font-mono tabular-nums mt-1.5 ${kpi.tone}`}>
              {loading && !data ? '—' : kpi.val}
            </div>
          </div>
        ))}
      </div>

      {/* Signal Availability Matrix */}
      <section className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Intelligence Signal Availability</h2>
            <p className="text-xs text-slate-400">
              Audit transparency guarantee — unconfigured or offline external feeds are never fabricated
            </p>
          </div>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {(data?.signalAvailability || []).map((sig) => (
            <div
              key={sig.name}
              className="bg-[#0B1120] border border-slate-800 rounded-md p-3 flex flex-col justify-between gap-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-200">{sig.name}</span>
                {sig.available ? (
                  <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-400 shrink-0">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Active
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-[11px] font-mono text-slate-400 shrink-0">
                    <MinusCircle className="w-3.5 h-3.5" />
                    Unavailable
                  </span>
                )}
              </div>
              <div className="text-[11px] text-slate-400 leading-relaxed">{sig.source}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Priority Queues & Explainable Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <section className="lg:col-span-7 bg-[#0F172A] border border-slate-800/90 rounded-lg overflow-hidden flex flex-col">
          <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-slate-100">Prioritized Risk Queue</h2>
            <div className="flex flex-wrap items-center gap-1 bg-[#0B1120] border border-slate-800 rounded-md p-1">
              {[
                { id: 'all', label: `All (${data?.prioritizedFindings.length ?? 0})` },
                { id: 'critical', label: `Critical Queue (${data?.criticalQueue.length ?? 0})` },
                { id: 'high', label: `High Queue (${data?.highQueue.length ?? 0})` },
              ].map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setQueueTab(t.id as 'all' | 'critical' | 'high')}
                  className={`px-2.5 py-1 text-xs rounded cursor-pointer whitespace-nowrap ${
                    queueTab === t.id ? 'bg-cyan-500/15 text-cyan-300 font-medium' : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>
          </div>

          {queueList.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">No findings in this priority queue.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-900/40 text-slate-400">
                    <th className="py-2.5 px-3.5 font-medium">Priority</th>
                    <th className="py-2.5 px-3.5 font-medium">Finding & Asset</th>
                    <th className="py-2.5 px-3.5 font-medium text-right">CVSS 4.0</th>
                    <th className="py-2.5 px-3.5 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {queueList.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => setSelectedFinding(f)}
                      className={`cursor-pointer hover:bg-slate-900/40 ${
                        selectedFinding?.id === f.id ? 'bg-cyan-950/25' : ''
                      }`}
                    >
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <div className="font-mono tabular-nums font-semibold text-slate-100">
                          {f.priority_score.toFixed(1)}
                          <span className="text-slate-500 text-[10px]">/100</span>
                        </div>
                        <div className={`text-[11px] ${TIER_TEXT[f.priority_tier] || 'text-slate-400'}`}>
                          {f.priority_tier.split(' - ')[0]}
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5">
                        <div className="font-medium text-slate-100">{f.title}</div>
                        <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                          {f.id} · {f.assessment_id} · {f.cwe_id} · {f.owasp_id}
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 text-right font-mono tabular-nums whitespace-nowrap">
                        <span className="text-slate-100 font-semibold">{f.cvss_score.toFixed(1)}</span>
                        <div className={`text-[11px] ${SEVERITY_TEXT[f.severity] || 'text-slate-400'}`}>
                          {f.severity}
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 text-slate-300 whitespace-nowrap">{f.validation_status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Priority Explanation Panel */}
        <section className="lg:col-span-5 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 space-y-4">
          {!selectedFinding ? (
            <div className="text-xs text-slate-500 py-8 text-center">
              Select a finding from the priority queue to inspect its deterministic score breakdown.
            </div>
          ) : (
            <>
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="text-[11px] font-mono text-cyan-400">
                    {selectedFinding.id} · {selectedFinding.assessment_id}
                  </div>
                  <h3 className="text-sm font-semibold text-slate-100 mt-1">{selectedFinding.title}</h3>
                </div>
                <div className="text-right shrink-0">
                  <div className="text-xl font-semibold font-mono tabular-nums text-slate-100">
                    {selectedFinding.priority_score.toFixed(1)}
                  </div>
                  <div className={`text-[11px] font-medium ${TIER_TEXT[selectedFinding.priority_tier]}`}>
                    {selectedFinding.priority_tier}
                  </div>
                </div>
              </div>

              <div className="bg-[#0B1120] border border-slate-800 rounded-md p-3 text-xs space-y-1.5">
                <div className="flex items-center gap-1.5 text-cyan-300 font-medium">
                  <Info className="w-3.5 h-3.5 shrink-0" />
                  Priority Rationale
                </div>
                <p className="text-slate-300 leading-relaxed">{selectedFinding.priority_explanation}</p>
                <div className="text-[11px] font-mono text-slate-400 pt-1">
                  Asset: {selectedFinding.target_name} ({selectedFinding.affected_location})
                </div>
                <div className="text-[11px] font-mono text-slate-400">
                  Criticality: {selectedFinding.asset_criticality} · Exposure: {selectedFinding.exposure_context}
                </div>
              </div>

              <div className="space-y-2">
                <div className="text-xs font-medium text-slate-300">Per-Signal Attribution</div>
                <div className="divide-y divide-slate-800/80 border border-slate-800 rounded-md bg-[#0B1120]">
                  {selectedFinding.signals.map((sig) => (
                    <div key={sig.signal} className="p-2.5 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-200">{sig.signal}</span>
                        <span
                          className={`font-mono tabular-nums text-[11px] ${
                            sig.available ? 'text-cyan-300' : 'text-slate-500'
                          }`}
                        >
                          {sig.available ? `+${sig.points} pts` : 'Unavailable'}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 flex items-center justify-between gap-2">
                        <span>{sig.explanation}</span>
                        <span className="font-mono text-slate-300 shrink-0">{sig.value}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="pt-2 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800">
                <span className="text-[11px] font-mono text-slate-400">
                  {selectedFinding.cwe_id} · {selectedFinding.owasp_id}
                </span>
                <button
                  type="button"
                  onClick={() => onInspectFinding(selectedFinding.id)}
                  className="px-3 py-1.5 text-xs font-medium bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 rounded-md cursor-pointer"
                >
                  Open in Findings & Evidence
                </button>
              </div>
            </>
          )}
        </section>
      </div>

      {/* CWE Correlation & OWASP Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <section className="lg:col-span-7 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5">
          <div className="flex items-center gap-2 mb-3">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">CWE Weakness Correlation</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3 font-medium">CWE</th>
                  <th className="py-2 pr-3 font-medium">OWASP</th>
                  <th className="py-2 pr-3 font-medium text-right">Open / Total</th>
                  <th className="py-2 pr-3 font-medium text-right">Max CVSS</th>
                  <th className="py-2 font-medium">Assessments Affected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {(data?.cweCorrelations || []).map((c) => (
                  <tr key={c.cwe_id}>
                    <td className="py-2.5 pr-3">
                      <span className="font-mono text-cyan-300">{c.cwe_id}</span>
                      <div className="text-[11px] text-slate-400 truncate max-w-[240px]">{c.cwe_name}</div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300 whitespace-nowrap">{c.owasp_id}</td>
                    <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-slate-200 whitespace-nowrap">
                      {c.openCount} / {c.count}
                    </td>
                    <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-slate-100">
                      {c.maxCvss.toFixed(1)}
                    </td>
                    <td className="py-2.5 font-mono text-[11px] text-slate-400">
                      {c.assessmentsAffected.join(', ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="lg:col-span-5 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5">
          <div className="flex items-center gap-2 mb-3">
            <AlertTriangle className="w-4 h-4 text-amber-400" />
            <h2 className="text-sm font-semibold text-slate-100">OWASP Top 10 Exposure Map</h2>
          </div>
          <div className="space-y-2.5">
            {(data?.owaspBreakdown || []).map((o) => {
              const maxCount = Math.max(1, ...(data?.owaspBreakdown.map((x) => x.count) || [1]));
              const pct = Math.round((o.count / maxCount) * 100);
              return (
                <div key={o.owasp_id} className="space-y-1">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="text-slate-200 truncate">
                      <span className="font-mono text-cyan-300 mr-1.5">{o.owasp_id}</span>
                      {o.owasp_name}
                    </span>
                    <span className="font-mono tabular-nums text-[11px] text-slate-400 shrink-0">
                      {o.openCount} open · {o.count} total · max {o.maxCvss.toFixed(1)}
                    </span>
                  </div>
                  <div className="h-1.5 bg-slate-800 rounded-sm overflow-hidden">
                    <div className="h-full bg-cyan-500/80" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      </div>
    </div>
  );
};
