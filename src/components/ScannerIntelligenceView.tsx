import React, { useCallback, useEffect, useState } from 'react';
import { Activity, AlertCircle, CheckCircle2, MinusCircle, RefreshCw, Terminal } from 'lucide-react';
import { api } from '../api.ts';
import type { Assessment, ScannerIntelligenceResponse } from '../types.ts';

interface ScannerIntelligenceViewProps {
  assessments: Assessment[];
  onNavigate: (tab: string) => void;
}

export const ScannerIntelligenceView: React.FC<ScannerIntelligenceViewProps> = ({ assessments, onNavigate }) => {
  const [assessmentId, setAssessmentId] = useState('ALL');
  const [data, setData] = useState<ScannerIntelligenceResponse | null>(null);
  const [compareLeftId, setCompareLeftId] = useState('');
  const [compareRightId, setCompareRightId] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const qs = assessmentId !== 'ALL' ? `?assessment_id=${encodeURIComponent(assessmentId)}` : '';
      const res = await api.request<ScannerIntelligenceResponse>(`/api/v12/scanners${qs}`);
      setData(res);
      if (res.scans.length >= 2) {
        setCompareLeftId((prev) => (prev && res.scans.some((s) => s.id === prev) ? prev : res.scans[1].id));
        setCompareRightId((prev) => (prev && res.scans.some((s) => s.id === prev) ? prev : res.scans[0].id));
      } else if (res.scans.length === 1) {
        setCompareLeftId(res.scans[0].id);
        setCompareRightId(res.scans[0].id);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load scanner intelligence');
    } finally {
      setLoading(false);
    }
  }, [assessmentId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const leftScan = data?.scans.find((s) => s.id === compareLeftId) || null;
  const rightScan = data?.scans.find((s) => s.id === compareRightId) || null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-400">
            Module 04 · Scanner Runtime & Job Diagnostics
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100 mt-1">
            Scanner Intelligence Center
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            Verified runtime availability from Python <code className="text-slate-200">doctor</code> diagnostics, execution durations, failure notices, and scan-to-scan delta analysis.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label="Filter scanner intelligence by assessment"
            value={assessmentId}
            onChange={(e) => setAssessmentId(e.target.value)}
            className="bg-[#0B1120] border border-slate-700 rounded-md px-3 py-1.5 text-xs text-slate-100"
          >
            <option value="ALL">All Assessments</option>
            {assessments.map((a) => (
              <option key={a.id} value={a.id}>
                {a.id} — {a.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={loadData}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 rounded-md cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh Doctor
          </button>
          <button
            type="button"
            onClick={() => onNavigate('sast')}
            className="px-3 py-1.5 text-xs font-medium bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 rounded-md cursor-pointer"
          >
            Launch Scan
          </button>
        </div>
      </div>

      {error && <div className="p-3.5 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{error}</div>}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5">
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Logged Scan Jobs</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-100 mt-1">
            {data?.summary.totalJobs ?? 0}
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Execution Success Rate</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-400 mt-1">
            {data?.summary.successRatePct !== null && data?.summary.successRatePct !== undefined
              ? `${data.summary.successRatePct}%`
              : 'N/A'}
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Avg Duration</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-cyan-400 mt-1">
            {data?.summary.avgDurationSec !== null && data?.summary.avgDurationSec !== undefined
              ? `${data.summary.avgDurationSec}s`
              : 'N/A'}
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Failures / Unavailable</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-amber-400 mt-1">
            {(data?.summary.failedJobs ?? 0) + (data?.summary.unavailableJobs ?? 0)}
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Host Binaries Ready</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-200 mt-1">
            {data?.summary.installedToolCount ?? 0}/{data?.summary.totalToolCount ?? 0}
          </div>
        </div>
      </div>

      {/* Scanner Availability Matrix */}
      <section className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-5">
        <div className="flex items-center gap-2 mb-3">
          <Terminal className="w-4 h-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-slate-100">Engine Readiness & Runtime Availability</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-4 font-medium">Scanner</th>
                <th className="py-2 pr-4 font-medium">Category</th>
                <th className="py-2 pr-4 font-medium">Installed</th>
                <th className="py-2 pr-4 font-medium">Latest Phase</th>
                <th className="py-2 pr-4 font-medium text-right">Runs</th>
                <th className="py-2 font-medium">Runtime Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {(data?.engineCatalog || []).map((eng) => (
                <tr key={eng.scanner}>
                  <td className="py-2.5 pr-4 font-mono font-medium text-slate-100 whitespace-nowrap">{eng.scanner}</td>
                  <td className="py-2.5 pr-4 text-slate-400 whitespace-nowrap">{eng.category}</td>
                  <td className="py-2.5 pr-4 whitespace-nowrap">
                    {eng.installed ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400 font-mono">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Installed
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-slate-400 font-mono">
                        <MinusCircle className="w-3.5 h-3.5" />
                        Unavailable
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 pr-4 text-slate-200 whitespace-nowrap">{eng.lastStatus}</td>
                  <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-300">{eng.totalRuns}</td>
                  <td className="py-2.5 text-slate-400">{eng.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Scan-to-Scan Comparison & Failures/Warnings */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <section className="lg:col-span-6 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">Scan-to-Scan Comparison</h2>
          </div>

          {(data?.scans.length ?? 0) === 0 ? (
            <p className="text-xs text-slate-500">Run at least one scan job to compare telemetry.</p>
          ) : (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Baseline Scan Job</label>
                  <select
                    aria-label="Baseline scan job"
                    value={compareLeftId}
                    onChange={(e) => setCompareLeftId(e.target.value)}
                    className="w-full bg-[#0B1120] border border-slate-700 rounded-md px-2.5 py-1.5 text-xs text-slate-100 font-mono"
                  >
                    {data?.scans.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.id} · {s.scanner} ({s.findings_count})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Comparison Scan Job</label>
                  <select
                    aria-label="Target scan job"
                    value={compareRightId}
                    onChange={(e) => setCompareRightId(e.target.value)}
                    className="w-full bg-[#0B1120] border border-slate-700 rounded-md px-2.5 py-1.5 text-xs text-slate-100 font-mono"
                  >
                    {data?.scans.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.id} · {s.scanner} ({s.findings_count})
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {leftScan && rightScan && (
                <div className="overflow-x-auto border border-slate-800 rounded-md bg-[#0B1120]">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2 px-3 font-medium">Metric</th>
                        <th className="py-2 px-3 font-medium font-mono">{leftScan.id}</th>
                        <th className="py-2 px-3 font-medium font-mono">{rightScan.id}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      <tr>
                        <td className="py-2 px-3 text-slate-400">Scanner</td>
                        <td className="py-2 px-3 font-mono text-slate-200">{leftScan.scanner}</td>
                        <td className="py-2 px-3 font-mono text-slate-200">{rightScan.scanner}</td>
                      </tr>
                      <tr>
                        <td className="py-2 px-3 text-slate-400">Lifecycle Phase</td>
                        <td className="py-2 px-3 text-slate-200">{leftScan.lifecycle_phase}</td>
                        <td className="py-2 px-3 text-slate-200">{rightScan.lifecycle_phase}</td>
                      </tr>
                      <tr>
                        <td className="py-2 px-3 text-slate-400">Findings Count</td>
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-200">{leftScan.findings_count}</td>
                        <td className="py-2 px-3 font-mono tabular-nums text-cyan-300">
                          {rightScan.findings_count}{' '}
                          <span className="text-[11px] text-slate-400">
                            ({rightScan.findings_count - leftScan.findings_count >= 0 ? '+' : ''}
                            {rightScan.findings_count - leftScan.findings_count})
                          </span>
                        </td>
                      </tr>
                      <tr>
                        <td className="py-2 px-3 text-slate-400">Duration</td>
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-200">
                          {leftScan.duration_seconds !== null ? `${leftScan.duration_seconds}s` : 'N/A'}
                        </td>
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-200">
                          {rightScan.duration_seconds !== null ? `${rightScan.duration_seconds}s` : 'N/A'}
                        </td>
                      </tr>
                      <tr>
                        <td className="py-2 px-3 text-slate-400">Target</td>
                        <td className="py-2 px-3 font-mono text-[11px] text-slate-300 break-all">{leftScan.target || '—'}</td>
                        <td className="py-2 px-3 font-mono text-[11px] text-slate-300 break-all">{rightScan.target || '—'}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </section>

        <section className="lg:col-span-6 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 space-y-3">
          <div className="flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-amber-400" />
            <h2 className="text-sm font-semibold text-slate-100">Failures & Unavailable Scanner Notices</h2>
          </div>

          {(data?.failuresAndWarnings.length ?? 0) === 0 ? (
            <p className="text-xs text-slate-500 py-6">No failed jobs or unavailable binary warnings in current filter.</p>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-72 overflow-y-auto">
              {data?.failuresAndWarnings.map((s) => (
                <div key={s.id} className="py-2.5 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-slate-200">
                      {s.id} · {s.scanner}
                    </span>
                    <span className="font-mono text-[11px] text-amber-300">{s.lifecycle_phase}</span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {s.warnings.join(' · ') || s.error_message || 'Completed with diagnostic notice'}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Full Job Ledger */}
      <section className="bg-[#0F172A] border border-slate-800/90 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-slate-100">Execution Job Ledger</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-900/40 text-slate-400">
                <th className="py-2.5 px-4 font-medium">Job ID</th>
                <th className="py-2.5 px-4 font-medium">Scanner</th>
                <th className="py-2.5 px-4 font-medium">Assessment</th>
                <th className="py-2.5 px-4 font-medium">Phase</th>
                <th className="py-2.5 px-4 font-medium text-right">Findings</th>
                <th className="py-2.5 px-4 font-medium text-right">Duration</th>
                <th className="py-2.5 px-4 font-medium">Started</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {(data?.scans || []).map((s) => (
                <tr key={s.id} className="hover:bg-slate-900/30">
                  <td className="py-2.5 px-4 font-mono text-cyan-300 whitespace-nowrap">{s.id}</td>
                  <td className="py-2.5 px-4 text-slate-100 whitespace-nowrap">
                    {s.scanner} <span className="text-[11px] text-slate-500">v{s.scanner_version}</span>
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-300 whitespace-nowrap">{s.assessment_id || 'Workspace'}</td>
                  <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">{s.lifecycle_phase}</td>
                  <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-100">{s.findings_count}</td>
                  <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">
                    {s.duration_seconds !== null ? `${s.duration_seconds}s` : 'N/A'}
                  </td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {s.started_at.slice(0, 19).replace('T', ' ')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
