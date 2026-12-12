import React, { useCallback, useEffect, useState } from 'react';
import { BarChart3, Calendar, FileCheck2, ShieldAlert } from 'lucide-react';
import { api } from '../api.ts';
import type { ExecutiveAnalyticsResponse } from '../types.ts';

export const ExecutiveAnalyticsView: React.FC = () => {
  const [range, setRange] = useState<'7d' | '30d' | '90d' | 'custom'>('30d');
  const [customStart, setCustomStart] = useState(() => {
    const d = new Date(Date.now() - 30 * 86400 * 1000);
    return d.toISOString().slice(0, 10);
  });
  const [customEnd, setCustomEnd] = useState(() => new Date().toISOString().slice(0, 10));
  const [data, setData] = useState<ExecutiveAnalyticsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const loadAnalytics = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = new URLSearchParams({ range });
      if (range === 'custom') {
        params.set('start', customStart);
        params.set('end', customEnd);
      }
      const res = await api.request<ExecutiveAnalyticsResponse>(`/api/v12/analytics?${params.toString()}`);
      setData(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load executive analytics');
    } finally {
      setLoading(false);
    }
  }, [range, customStart, customEnd]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  const maxTrendVal = Math.max(
    1,
    ...(data?.trends.map((t) => Math.max(t.findings, t.scans, t.assessments)) || [1])
  );

  return (
    <div className="space-y-6">
      {/* Header & Time Window Selector */}
      <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-400">
            Module 05 · Evidence-Traceable Executive Posture
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100 mt-1">
            Executive Security Analytics
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            Time-windowed posture coverage, remediation throughput, OWASP concentration, cross-assessment recurrence, and audit-verifiable executive statements.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1 bg-[#0B1120] border border-slate-800 rounded-md p-1">
            {(['7d', '30d', '90d', 'custom'] as const).map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRange(r)}
                className={`px-2.5 py-1 text-xs rounded cursor-pointer uppercase font-mono ${
                  range === r ? 'bg-cyan-500/15 text-cyan-300 font-medium' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {r}
              </button>
            ))}
          </div>

          {range === 'custom' && (
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="date"
                aria-label="Analytics start date"
                value={customStart}
                onChange={(e) => setCustomStart(e.target.value)}
                className="bg-[#0B1120] border border-slate-700 rounded-md px-2.5 py-1 text-xs font-mono text-slate-100"
              />
              <span className="text-xs text-slate-500">to</span>
              <input
                type="date"
                aria-label="Analytics end date"
                value={customEnd}
                onChange={(e) => setCustomEnd(e.target.value)}
                className="bg-[#0B1120] border border-slate-700 rounded-md px-2.5 py-1 text-xs font-mono text-slate-100"
              />
            </div>
          )}
        </div>
      </div>

      {error && <div className="p-3.5 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{error}</div>}

      {/* Posture KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3.5">
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Authorization Coverage</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-400 mt-1">
            {data?.posture.authorizationCoveragePct ?? 0}%
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
            {data?.posture.authorizedAssessments ?? 0}/{data?.posture.totalAssessments ?? 0} scopes
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Open Exposure</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-100 mt-1">
            {data?.posture.openFindings ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
            {data?.posture.criticalOpenCount ?? 0} crit · {data?.posture.highOpenCount ?? 0} high
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Remediation Rate</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-cyan-400 mt-1">
            {data?.posture.remediationRatePct ?? 0}%
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
            {data?.posture.fixedCount ?? 0} of {data?.posture.totalFindings ?? 0}
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Mean Time to Fix</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-100 mt-1">
            {data?.posture.meanRemediationHours !== null && data?.posture.meanRemediationHours !== undefined
              ? `${data.posture.meanRemediationHours}h`
              : 'N/A'}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">Fixed findings only</div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Accepted Risk</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-amber-400 mt-1">
            {data?.posture.acceptedRiskCount ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">Admin approved</div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Recurring Classes</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-orange-400 mt-1">
            {data?.posture.recurringPatternCount ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">Cross-assessment</div>
        </div>
      </div>

      {/* Traceable Executive Brief */}
      <section className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FileCheck2 className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">Evidence-Traceable Executive Summary</h2>
          </div>
          <span className="text-[11px] font-mono text-slate-400 flex items-center gap-1">
            <Calendar className="w-3.5 h-3.5" />
            {data?.window.start} → {data?.window.end}
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {(data?.traceableBrief || []).map((item) => (
            <div key={item.id} className="bg-[#0B1120] border border-slate-800 rounded-md p-3.5 space-y-1.5">
              <div className="text-[11px] font-mono text-cyan-400">{item.id}</div>
              <p className="text-xs text-slate-100 leading-relaxed">{item.statement}</p>
              <div className="text-[11px] font-mono text-slate-400 break-all">
                Evidence Refs: {item.evidenceRef}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Trends & OWASP Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <section className="lg:col-span-7 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5">
          <div className="flex items-center gap-2 mb-3">
            <BarChart3 className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">Daily Assessment, Finding & Scan Activity</h2>
          </div>
          {loading && !data ? (
            <p className="text-xs text-slate-500 py-8">Loading window telemetry...</p>
          ) : (data?.trends.length ?? 0) === 0 ? (
            <p className="text-xs text-slate-500 py-8">No recorded events inside selected window.</p>
          ) : (
            <div className="space-y-3">
              {data?.trends.map((t) => (
                <div key={t.date} className="space-y-1 text-xs">
                  <div className="flex items-center justify-between font-mono text-[11px] text-slate-300">
                    <span>{t.date}</span>
                    <span className="tabular-nums text-slate-400">
                      {t.findings} findings · {t.scans} scans · {t.assessments} assessments
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-1.5 h-2">
                    <div className="bg-slate-800 rounded-sm overflow-hidden">
                      <div
                        className="h-full bg-cyan-400"
                        style={{ width: `${Math.round((t.findings / maxTrendVal) * 100)}%` }}
                      />
                    </div>
                    <div className="bg-slate-800 rounded-sm overflow-hidden">
                      <div
                        className="h-full bg-emerald-400"
                        style={{ width: `${Math.round((t.scans / maxTrendVal) * 100)}%` }}
                      />
                    </div>
                    <div className="bg-slate-800 rounded-sm overflow-hidden">
                      <div
                        className="h-full bg-amber-400"
                        style={{ width: `${Math.round((t.assessments / maxTrendVal) * 100)}%` }}
                      />
                    </div>
                  </div>
                </div>
              ))}
              <div className="pt-2 flex flex-wrap gap-4 text-[11px] text-slate-400">
                <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2 bg-cyan-400 inline-block" /> Findings</span>
                <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2 bg-emerald-400 inline-block" /> Scans</span>
                <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2 bg-amber-400 inline-block" /> Assessments</span>
              </div>
            </div>
          )}
        </section>

        <section className="lg:col-span-5 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-3">OWASP Category Distribution (Window)</h2>
          {(data?.owaspDistribution.length ?? 0) === 0 ? (
            <p className="text-xs text-slate-500 py-8">No findings inside selected window.</p>
          ) : (
            <div className="space-y-2.5">
              {data?.owaspDistribution.map((o) => {
                const max = Math.max(1, ...(data?.owaspDistribution.map((x) => x.count) || [1]));
                return (
                  <div key={o.category} className="space-y-1 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-200 truncate">{o.category}</span>
                      <span className="font-mono tabular-nums text-cyan-300 shrink-0">{o.count}</span>
                    </div>
                    <div className="h-1.5 bg-slate-800 rounded-sm overflow-hidden">
                      <div className="h-full bg-cyan-500/80" style={{ width: `${Math.round((o.count / max) * 100)}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* Cross-Assessment Recurrence & Risk Acceptance Ledger */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-5">
          <div className="flex items-center gap-2 mb-3">
            <ShieldAlert className="w-4 h-4 text-orange-400" />
            <h2 className="text-sm font-semibold text-slate-100">Cross-Assessment Weakness Recurrence</h2>
          </div>
          {(data?.recurringPatterns.length ?? 0) === 0 ? (
            <p className="text-xs text-slate-500 py-4">No cross-assessment recurring weakness classes in window.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2 pr-3 font-medium">Weakness Class</th>
                    <th className="py-2 pr-3 font-medium text-right">Assessments</th>
                    <th className="py-2 font-medium text-right">Findings</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {data?.recurringPatterns.map((r) => (
                    <tr key={`${r.cwe_id}-${r.category}`}>
                      <td className="py-2 pr-3">
                        <span className="font-mono text-cyan-300">{r.cwe_id}</span> · {r.category}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono tabular-nums text-slate-200">{r.assessmentCount}</td>
                      <td className="py-2 text-right font-mono tabular-nums text-slate-200">{r.findingCount}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-3">Admin-Approved Risk Acceptance Ledger</h2>
          {(data?.acceptedRiskFindings.length ?? 0) === 0 ? (
            <p className="text-xs text-slate-500 py-4">No findings have been marked Accepted Risk in this window.</p>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {data?.acceptedRiskFindings.map((f) => (
                <div key={f.id} className="py-2.5 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-100">{f.title}</span>
                    <span className="font-mono text-amber-300 shrink-0">{f.id}</span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Approved by {f.risk_accepted_by || 'Admin'} · {f.risk_acceptance_reason || 'Recorded in audit trail'}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
