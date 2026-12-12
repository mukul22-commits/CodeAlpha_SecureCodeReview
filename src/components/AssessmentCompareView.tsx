import React, { useCallback, useEffect, useState } from 'react';
import { ArrowDownRight, ArrowRight, ArrowUpRight, GitCompare, Minus } from 'lucide-react';
import { api } from '../api.ts';
import type { Assessment, AssessmentComparisonResponse } from '../types.ts';

interface AssessmentCompareViewProps {
  assessments: Assessment[];
}

function DeltaIndicator({ value, invertGood = false, suffix = '' }: { value: number; invertGood?: boolean; suffix?: string }) {
  if (value === 0) {
    return (
      <span className="inline-flex items-center gap-1 font-mono tabular-nums text-xs text-slate-400">
        <Minus className="w-3.5 h-3.5" />0{suffix}
      </span>
    );
  }
  const positiveIsGood = invertGood ? value > 0 : value < 0;
  const color = positiveIsGood ? 'text-emerald-400' : 'text-red-400';
  const Icon = value > 0 ? ArrowUpRight : ArrowDownRight;
  return (
    <span className={`inline-flex items-center gap-0.5 font-mono tabular-nums text-xs font-medium ${color}`}>
      <Icon className="w-3.5 h-3.5" />
      {value > 0 ? `+${value}` : value}
      {suffix}
    </span>
  );
}

export const AssessmentCompareView: React.FC<AssessmentCompareViewProps> = ({ assessments }) => {
  const defaultBaseline = assessments.find((a) => a.id === 'ASM-LAB-VULN')?.id || assessments[0]?.id || '';
  const defaultTarget =
    assessments.find((a) => a.id === 'ASM-LAB-FIXED')?.id ||
    assessments.find((a) => a.id !== defaultBaseline)?.id ||
    defaultBaseline;

  const [baselineId, setBaselineId] = useState(defaultBaseline);
  const [targetId, setTargetId] = useState(defaultTarget);
  const [result, setResult] = useState<AssessmentComparisonResponse | null>(null);
  const [activeBucket, setActiveBucket] = useState<'resolved' | 'new' | 'recurring' | 'owasp'>('resolved');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!baselineId && assessments.length > 0) setBaselineId(assessments[0].id);
    if (!targetId && assessments.length > 1) setTargetId(assessments[1].id);
  }, [assessments, baselineId, targetId]);

  const runCompare = useCallback(async () => {
    if (!baselineId || !targetId) return;
    setLoading(true);
    setError('');
    try {
      const res = await api.request<AssessmentComparisonResponse>(
        `/api/v12/compare?baseline_id=${encodeURIComponent(baselineId)}&target_id=${encodeURIComponent(targetId)}`
      );
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to compare assessments');
    } finally {
      setLoading(false);
    }
  }, [baselineId, targetId]);

  useEffect(() => {
    runCompare();
  }, [runCompare]);

  return (
    <div className="space-y-6">
      {/* Header & Selector Bar */}
      <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-400">
              Module 02 · Deterministic Structural Comparison
            </div>
            <h1 className="text-xl font-semibold tracking-tight text-slate-100 mt-1">
              Assessment Comparison Engine
            </h1>
            <p className="text-xs text-slate-400 mt-1 max-w-2xl">
              Compare baseline vs target security engagements across severity, CVSS 4.0 posture, OWASP/CWE shifts, resolved vulnerabilities, newly introduced risks, and recurring findings.
            </p>
          </div>
          <button
            type="button"
            onClick={runCompare}
            disabled={loading || !baselineId || !targetId}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 rounded-md cursor-pointer self-start lg:self-auto"
          >
            <GitCompare className="w-3.5 h-3.5" />
            {loading ? 'Comparing...' : 'Recompute Comparison'}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-11 gap-3 items-center pt-2 border-t border-slate-800">
          <div className="md:col-span-5">
            <label className="block text-[11px] text-slate-400 mb-1">Baseline Assessment (Before)</label>
            <select
              aria-label="Baseline Assessment"
              value={baselineId}
              onChange={(e) => setBaselineId(e.target.value)}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-md px-3 py-2 text-xs text-slate-100"
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.id} — {a.name}
                </option>
              ))}
            </select>
          </div>
          <div className="hidden md:flex md:col-span-1 justify-center pt-4">
            <ArrowRight className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="md:col-span-5">
            <label className="block text-[11px] text-slate-400 mb-1">Target Assessment (After)</label>
            <select
              aria-label="Target Assessment"
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-md px-3 py-2 text-xs text-slate-100"
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.id} — {a.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {result && (
          <div className="bg-[#0B1120] border border-slate-800 rounded-md px-3.5 py-2.5 text-[11px] text-slate-400">
            <span className="font-mono text-cyan-400 mr-1.5">MATCHING ALGORITHM:</span>
            {result.algorithm}
          </div>
        )}
      </div>

      {error && (
        <div className="p-3.5 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{error}</div>
      )}

      {result && (
        <>
          {/* Side-by-side Metrics Table */}
          <section className="bg-[#0F172A] border border-slate-800/90 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Side-by-Side Security Outcome Matrix</h2>
              <span className="text-[11px] font-mono text-slate-400">
                {result.baseline.assessment.id} → {result.target.assessment.id}
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-900/40 text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Dimension</th>
                    <th className="py-2.5 px-4 font-medium text-right">{result.baseline.assessment.id} (Baseline)</th>
                    <th className="py-2.5 px-4 font-medium text-right">{result.target.assessment.id} (Target)</th>
                    <th className="py-2.5 px-4 font-medium text-right">Delta</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {[
                    {
                      label: 'Total Findings',
                      base: result.baseline.metrics.total,
                      targ: result.target.metrics.total,
                      delta: result.deltas.totalFindings,
                    },
                    {
                      label: 'Critical Severity',
                      base: result.baseline.metrics.severity.Critical,
                      targ: result.target.metrics.severity.Critical,
                      delta: result.deltas.critical,
                    },
                    {
                      label: 'High Severity',
                      base: result.baseline.metrics.severity.High,
                      targ: result.target.metrics.severity.High,
                      delta: result.deltas.high,
                    },
                    {
                      label: 'Medium Severity',
                      base: result.baseline.metrics.severity.Medium,
                      targ: result.target.metrics.severity.Medium,
                      delta: result.deltas.medium,
                    },
                    {
                      label: 'Low Severity',
                      base: result.baseline.metrics.severity.Low,
                      targ: result.target.metrics.severity.Low,
                      delta: result.deltas.low,
                    },
                    {
                      label: 'Mean CVSS 4.0 Score',
                      base: result.baseline.metrics.meanCvss.toFixed(2),
                      targ: result.target.metrics.meanCvss.toFixed(2),
                      delta: result.deltas.meanCvss,
                    },
                    {
                      label: 'Max CVSS 4.0 Score',
                      base: result.baseline.metrics.maxCvss.toFixed(1),
                      targ: result.target.metrics.maxCvss.toFixed(1),
                      delta: result.deltas.maxCvss,
                    },
                    {
                      label: 'Remediation Progress',
                      base: `${result.baseline.metrics.remediationPct}%`,
                      targ: `${result.target.metrics.remediationPct}%`,
                      delta: result.deltas.remediationPct,
                      invertGood: true,
                      suffix: '%',
                    },
                  ].map((row) => (
                    <tr key={row.label} className="hover:bg-slate-900/30">
                      <td className="py-2.5 px-4 font-medium text-slate-200">{row.label}</td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-300">{row.base}</td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-100">{row.targ}</td>
                      <td className="py-2.5 px-4 text-right">
                        <DeltaIndicator value={row.delta} invertGood={row.invertGood} suffix={row.suffix || ''} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Classification Tabs */}
          <section className="bg-[#0F172A] border border-slate-800/90 rounded-lg overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1.5">
                {[
                  { id: 'resolved', label: `Resolved (${result.resolvedFindings.length})` },
                  { id: 'new', label: `Newly Discovered (${result.newlyDiscovered.length})` },
                  { id: 'recurring', label: `Recurring (${result.recurringFindings.length})` },
                  { id: 'owasp', label: `OWASP & CWE Deltas (${result.owaspDeltas.length})` },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveBucket(tab.id as 'resolved' | 'new' | 'recurring' | 'owasp')}
                    className={`px-3 py-1.5 text-xs rounded-md cursor-pointer whitespace-nowrap ${
                      activeBucket === tab.id
                        ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-medium'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              {activeBucket === 'resolved' && (
                result.resolvedFindings.length === 0 ? (
                  <p className="p-6 text-xs text-slate-500 text-center">No resolved findings between these assessments.</p>
                ) : (
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-slate-900/40 text-slate-400">
                        <th className="py-2.5 px-4 font-medium">Finding</th>
                        <th className="py-2.5 px-4 font-medium">CWE</th>
                        <th className="py-2.5 px-4 font-medium text-right">Baseline CVSS</th>
                        <th className="py-2.5 px-4 font-medium">Resolution Basis</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {result.resolvedFindings.map((f) => (
                        <tr key={f.id}>
                          <td className="py-2.5 px-4">
                            <div className="font-medium text-slate-100">{f.title}</div>
                            <div className="text-[11px] font-mono text-slate-400">{f.id} · {f.affected_location}</div>
                          </td>
                          <td className="py-2.5 px-4 font-mono text-cyan-300 whitespace-nowrap">{f.cwe_id}</td>
                          <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-200">
                            {Number(f.cvss_score).toFixed(1)} ({f.severity})
                          </td>
                          <td className="py-2.5 px-4 text-emerald-400">{f.resolution_basis}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )
              )}

              {activeBucket === 'new' && (
                result.newlyDiscovered.length === 0 ? (
                  <p className="p-6 text-xs text-slate-500 text-center">No newly introduced vulnerabilities detected in target assessment.</p>
                ) : (
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-slate-900/40 text-slate-400">
                        <th className="py-2.5 px-4 font-medium">New Finding</th>
                        <th className="py-2.5 px-4 font-medium">CWE / OWASP</th>
                        <th className="py-2.5 px-4 font-medium text-right">CVSS 4.0</th>
                        <th className="py-2.5 px-4 font-medium">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {result.newlyDiscovered.map((f) => (
                        <tr key={f.id}>
                          <td className="py-2.5 px-4">
                            <div className="font-medium text-slate-100">{f.title}</div>
                            <div className="text-[11px] font-mono text-slate-400">{f.id} · {f.affected_location}</div>
                          </td>
                          <td className="py-2.5 px-4 font-mono text-slate-300 whitespace-nowrap">{f.cwe_id} · {f.owasp_id}</td>
                          <td className="py-2.5 px-4 text-right font-mono tabular-nums text-red-400">
                            {Number(f.cvss_score).toFixed(1)} ({f.severity})
                          </td>
                          <td className="py-2.5 px-4 text-slate-300">{f.validation_status}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )
              )}

              {activeBucket === 'recurring' && (
                result.recurringFindings.length === 0 ? (
                  <p className="p-6 text-xs text-slate-500 text-center">No recurring findings matched across both assessments.</p>
                ) : (
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-slate-900/40 text-slate-400">
                        <th className="py-2.5 px-4 font-medium">Recurring Vulnerability</th>
                        <th className="py-2.5 px-4 font-medium">Match Tier</th>
                        <th className="py-2.5 px-4 font-medium text-right">CVSS (Base → Target)</th>
                        <th className="py-2.5 px-4 font-medium text-right">CVSS Delta</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {result.recurringFindings.map((r) => (
                        <tr key={`${r.baseline_id}-${r.target_id}`}>
                          <td className="py-2.5 px-4">
                            <div className="font-medium text-slate-100">{r.title}</div>
                            <div className="text-[11px] font-mono text-slate-400">
                              {r.baseline_id} → {r.target_id} · {r.cwe_id} · {r.affected_location}
                            </div>
                          </td>
                          <td className="py-2.5 px-4 font-mono text-[11px] text-cyan-300">{r.matchTier}</td>
                          <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-200">
                            {r.baseline_cvss.toFixed(1)} → {r.target_cvss.toFixed(1)}
                          </td>
                          <td className="py-2.5 px-4 text-right">
                            <DeltaIndicator value={r.cvssDelta} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )
              )}

              {activeBucket === 'owasp' && (
                <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
                  <div className="p-4">
                    <h3 className="text-xs font-semibold text-slate-200 mb-3">OWASP Top 10 Category Shifts</h3>
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400">
                          <th className="py-2 font-medium">Category</th>
                          <th className="py-2 text-right font-medium">Base</th>
                          <th className="py-2 text-right font-medium">Target</th>
                          <th className="py-2 text-right font-medium">Delta</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {result.owaspDeltas.map((o) => (
                          <tr key={o.category}>
                            <td className="py-2 text-slate-200">{o.category}</td>
                            <td className="py-2 text-right font-mono tabular-nums text-slate-400">{o.baseline}</td>
                            <td className="py-2 text-right font-mono tabular-nums text-slate-100">{o.target}</td>
                            <td className="py-2 text-right"><DeltaIndicator value={o.delta} /></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div className="p-4">
                    <h3 className="text-xs font-semibold text-slate-200 mb-3">CWE Distribution Shifts</h3>
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400">
                          <th className="py-2 font-medium">CWE ID</th>
                          <th className="py-2 text-right font-medium">Base</th>
                          <th className="py-2 text-right font-medium">Target</th>
                          <th className="py-2 text-right font-medium">Delta</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {result.cweDeltas.map((c) => (
                          <tr key={c.cwe_id}>
                            <td className="py-2 font-mono text-cyan-300">{c.cwe_id}</td>
                            <td className="py-2 text-right font-mono tabular-nums text-slate-400">{c.baseline}</td>
                            <td className="py-2 text-right font-mono tabular-nums text-slate-100">{c.target}</td>
                            <td className="py-2 text-right"><DeltaIndicator value={c.delta} /></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
};
