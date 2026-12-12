import React from 'react';
import type { OverviewData } from '../types.ts';

interface OverviewViewProps {
  data: OverviewData | null;
  loading: boolean;
  error: string;
  onNavigate: (tab: string) => void;
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#DC2626',
  High: '#EA580C',
  Medium: '#D97706',
  Low: '#0284C7',
  Informational: '#64748B',
};

const BarChartBlock: React.FC<{
  title: string;
  subtitle: string;
  entries: Array<[string, number]>;
  colorForKey?: (k: string) => string;
}> = ({ title, subtitle, entries, colorForKey }) => {
  const maxVal = Math.max(1, ...entries.map(([, v]) => v));

  return (
    <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
      <div className="mb-4">
        <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
        <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>
      </div>
      {entries.length === 0 ? (
        <p className="text-xs text-slate-500 py-6">No recorded data available yet.</p>
      ) : (
        <div className="space-y-3">
          {entries.map(([label, val]) => (
            <div key={label} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-300 truncate max-w-[80%]">{label}</span>
                <span className="font-mono tabular-nums text-slate-200">{val}</span>
              </div>
              <div className="h-2 w-full bg-slate-900 rounded-sm overflow-hidden">
                <div
                  className="h-full transition-all duration-200"
                  style={{
                    width: `${Math.max(4, Math.round((val / maxVal) * 100))}%`,
                    backgroundColor: colorForKey ? colorForKey(label) : '#0EA5E9',
                  }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export const OverviewView: React.FC<OverviewViewProps> = ({ data, loading, error, onNavigate }) => {
  if (loading) {
    return (
      <div className="space-y-4">
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="h-24 bg-[#111827] border border-slate-800 rounded-lg animate-pulse" />
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="h-64 bg-[#111827] border border-slate-800 rounded-lg animate-pulse" />
          <div className="h-64 bg-[#111827] border border-slate-800 rounded-lg animate-pulse" />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-5 bg-red-950/40 border border-red-800/60 rounded-lg text-sm text-red-200">
        Failed to load dashboard metrics: {error}
      </div>
    );
  }

  if (!data) {
    return (
      <div className="p-8 bg-[#111827] border border-slate-800 rounded-lg text-center">
        <p className="text-sm text-slate-300 mb-3">No assessment telemetry recorded yet.</p>
        <button
          type="button"
          onClick={() => onNavigate('assessments')}
          className="px-4 py-2 text-xs font-medium bg-sky-600 text-white rounded-md hover:bg-sky-500 cursor-pointer"
        >
          Create First Assessment
        </button>
      </div>
    );
  }

  const m = data.metrics;
  const kpis = [
    { label: 'Total Assessments', value: m.totalAssessments, note: `${m.authorizedAssessments} authorized · ${m.completedAssessments} completed` },
    { label: 'Total Findings', value: m.totalFindings, note: `${m.criticalFindings} critical · ${m.highFindings} high` },
    { label: 'Pending Validation', value: m.pendingValidation, note: 'New & Needs Review queue' },
    { label: 'Fixed Vulnerabilities', value: m.fixedVulnerabilities, note: 'Verified or marked fixed' },
    { label: 'Retest Pending', value: m.retestPending, note: 'Awaiting retest confirmation' },
  ];

  const severityEntries = Object.entries(data.charts.severityCounts);
  const categoryEntries = Object.entries(data.charts.categoryCounts).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const owaspEntries = Object.entries(data.charts.owaspCounts).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const remediationEntries = Object.entries(data.charts.statusCounts).sort((a, b) => b[1] - a[1]);
  const assessProgressEntries = Object.entries(data.charts.assessmentStatusCounts);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Security Assessment Overview</h2>
          <p className="text-xs text-slate-400">
            All metrics and charts are computed directly from SQLite assessment, finding, and scan execution records.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => onNavigate('sast')}
            className="px-3.5 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md cursor-pointer whitespace-nowrap"
          >
            Run SAST Scan
          </button>
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="px-3.5 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md cursor-pointer whitespace-nowrap"
          >
            Generate Report
          </button>
        </div>
      </div>

      {/* Real KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        {kpis.map((item) => (
          <div key={item.label} className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-medium">{item.label}</div>
            <div className="text-2xl font-semibold text-slate-100 font-mono tabular-nums mt-1.5">
              {item.value}
            </div>
            <div className="text-xs text-slate-500 mt-1">{item.note}</div>
          </div>
        ))}
      </div>

      {/* 6 Visualizations derived from DB */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <BarChartBlock
          title="Vulnerabilities by Severity"
          subtitle="Normalized CVSS 4.0 severity breakdown across all assessments"
          entries={severityEntries}
          colorForKey={(k) => SEVERITY_COLORS[k] || '#0EA5E9'}
        />
        <BarChartBlock
          title="OWASP Distribution"
          subtitle="Mappings to OWASP Top 10:2025 and API Top 10:2023"
          entries={owaspEntries}
          colorForKey={() => '#38BDF8'}
        />
        <BarChartBlock
          title="Findings by Category"
          subtitle="Weakness classes observed in code and HTTP inspection"
          entries={categoryEntries}
          colorForKey={() => '#6366F1'}
        />
        <BarChartBlock
          title="Finding Remediation Status"
          subtitle="Validation & retest lifecycle distribution"
          entries={remediationEntries}
          colorForKey={(k) => (k === 'Fixed' || k === 'Retested' ? '#16A34A' : k === 'Confirmed' ? '#DC2626' : '#D97706')}
        />
        <BarChartBlock
          title="Assessment Progress"
          subtitle="Current authorization and completion status"
          entries={assessProgressEntries}
          colorForKey={(k) => (k === 'Completed' ? '#16A34A' : k === 'Authorized' || k === 'In Progress' ? '#0EA5E9' : '#64748B')}
        />

        {/* Scanner Results Over Time */}
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-slate-100">Scanner Executions</h3>
            <p className="text-xs text-slate-400 mt-0.5">Recent real tool executions & availability status</p>
          </div>
          {data.charts.recentScans.length === 0 ? (
            <p className="text-xs text-slate-500 py-6">No scans executed yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2 pr-3 font-medium">Scanner</th>
                    <th className="py-2 pr-3 font-medium">Mode</th>
                    <th className="py-2 pr-3 font-medium">Status</th>
                    <th className="py-2 text-right font-medium">Hits</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data.charts.recentScans.slice(0, 6).map((job) => (
                    <tr key={job.id} className="hover:bg-slate-900/40">
                      <td className="py-2 pr-3 text-slate-200 font-medium">{job.scanner}</td>
                      <td className="py-2 pr-3 text-slate-400 font-mono">{job.scan_mode}</td>
                      <td className="py-2 pr-3 text-slate-300">
                        {job.status === 'unavailable' ? 'Unavailable (not installed)' : job.status.replace(/_/g, ' ')}
                      </td>
                      <td className="py-2 text-right font-mono tabular-nums text-slate-200">{job.findings_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
