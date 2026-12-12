import React, { useEffect, useState } from 'react';
import { Play } from 'lucide-react';
import { api } from '../api.ts';
import type { Assessment, AuthUser, DependencyItem, DoctorReport, ScanJob } from '../types.ts';

interface ScannersViewProps {
  mode: 'sast' | 'dast' | 'dependencies' | 'history';
  user: AuthUser;
  assessments: Assessment[];
  onRefresh: () => Promise<void>;
}

export const ScannersView: React.FC<ScannersViewProps> = ({ mode, user, assessments, onRefresh }) => {
  const canRun = user.role === 'Admin' || user.role === 'Tester';
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [deps, setDeps] = useState<DependencyItem[]>([]);
  const [selectedAssessment, setSelectedAssessment] = useState<string>(assessments[0]?.id || 'ASM-LAB-VULN');
  const [sastPath, setSastPath] = useState('lab/vulnerable_app.py');
  const [dastTarget, setDastTarget] = useState('http://127.0.0.1:3000/lab/vulnerable');
  const [dastMode, setDastMode] = useState<'passive' | 'active'>('passive');
  const [depPath, setDepPath] = useState('.');
  const [running, setRunning] = useState(false);
  const [outputJson, setOutputJson] = useState('');
  const [error, setError] = useState('');

  const loadData = async () => {
    try {
      const [docRes, scansRes, depsRes] = await Promise.all([
        api.request<DoctorReport>('/api/scanners/doctor'),
        api.request<{ scans: ScanJob[] }>('/api/scans'),
        api.request<{ dependencies: DependencyItem[] }>('/api/dependencies'),
      ]);
      setDoctor(docRes);
      setScans(scansRes.scans);
      setDeps(depsRes.dependencies);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load scanner data');
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleRunSast = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setRunning(true);
    try {
      const res = await api.request<unknown>('/api/scanners/sast', {
        method: 'POST',
        body: JSON.stringify({ path: sastPath, assessment_id: selectedAssessment }),
      });
      setOutputJson(JSON.stringify(res, null, 2));
      await loadData();
      await onRefresh();
    } catch (e2) {
      setError(e2 instanceof Error ? e2.message : 'SAST execution failed');
    } finally {
      setRunning(false);
    }
  };

  const handleRunDast = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setRunning(true);
    try {
      const res = await api.request<unknown>('/api/scanners/dast', {
        method: 'POST',
        body: JSON.stringify({ target: dastTarget, assessment_id: selectedAssessment, mode: dastMode }),
      });
      setOutputJson(JSON.stringify(res, null, 2));
      await loadData();
      await onRefresh();
    } catch (e2) {
      setError(e2 instanceof Error ? e2.message : 'DAST execution failed');
    } finally {
      setRunning(false);
    }
  };

  const handleRunDeps = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setRunning(true);
    try {
      const res = await api.request<unknown>('/api/scanners/dependencies', {
        method: 'POST',
        body: JSON.stringify({ path: depPath, assessment_id: selectedAssessment }),
      });
      setOutputJson(JSON.stringify(res, null, 2));
      await loadData();
      await onRefresh();
    } catch (e2) {
      setError(e2 instanceof Error ? e2.message : 'Dependency audit failed');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">
          {mode === 'sast' && 'SAST Scanner Engine'}
          {mode === 'dast' && 'DAST & Educational Lab Scanner'}
          {mode === 'dependencies' && 'Dependency & Infrastructure Security'}
          {mode === 'history' && 'Scan Execution History'}
        </h2>
        <p className="text-xs text-slate-400">
          Real tool execution with honest availability reporting, strict subprocess argument lists, and scope checks.
        </p>
      </div>

      {error && <div className="p-3.5 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{error}</div>}

      {mode === 'sast' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <form onSubmit={handleRunSast} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
            <h3 className="text-sm font-semibold text-slate-100">Execute SAST Pipeline</h3>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Assessment</label>
              <select
                value={selectedAssessment}
                onChange={(e) => setSelectedAssessment(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
              >
                {assessments.map((a) => (
                  <option key={a.id} value={a.id}>{a.id} — {a.name}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Workspace Target Path</label>
              <input
                value={sastPath}
                onChange={(e) => setSastPath(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
              />
              <div className="flex gap-2 mt-2">
                <button type="button" onClick={() => setSastPath('lab/vulnerable_app.py')} className="px-2 py-1 text-[11px] bg-slate-800 text-slate-300 rounded cursor-pointer">
                  lab/vulnerable_app.py
                </button>
                <button type="button" onClick={() => setSastPath('lab/fixed_app.py')} className="px-2 py-1 text-[11px] bg-slate-800 text-slate-300 rounded cursor-pointer">
                  lab/fixed_app.py
                </button>
              </div>
            </div>
            <button
              type="submit"
              disabled={!canRun || running}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md disabled:opacity-50 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              {running ? 'Scanning...' : 'Run SAST Analyzers'}
            </button>
          </form>

          <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
            <h3 className="text-sm font-semibold text-slate-100 mb-3">Installed Scanner Availability (Doctor)</h3>
            {!doctor ? (
              <p className="text-xs text-slate-500">Checking environment...</p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-1.5 font-medium">Tool</th>
                    <th className="py-1.5 font-medium">Status</th>
                    <th className="py-1.5 font-medium">Version</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {doctor.tools.map((t) => (
                    <tr key={t.name}>
                      <td className="py-1.5 font-mono text-slate-200">{t.name}</td>
                      <td className={`py-1.5 ${t.installed ? 'text-emerald-400' : 'text-slate-400'}`}>
                        {t.installed ? 'Installed' : 'Unavailable'}
                      </td>
                      <td className="py-1.5 font-mono text-slate-400">{t.version}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {mode === 'dast' && (
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-100">Scoped Passive DAST & Local Lab Inspector</h3>
          <p className="text-xs text-slate-400">
            Executes SSRF-safe HTTP inspection (redirects blocked) against explicitly authorized lab targets. Compare{' '}
            <code className="text-slate-200">/lab/vulnerable</code> vs <code className="text-slate-200">/lab/fixed</code> live.
          </p>
          <form onSubmit={handleRunDast} className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Authorized Assessment</label>
              <select
                value={selectedAssessment}
                onChange={(e) => {
                  setSelectedAssessment(e.target.value);
                  const found = assessments.find((a) => a.id === e.target.value);
                  if (found) setDastTarget(found.target_url);
                }}
                className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
              >
                {assessments.map((a) => (
                  <option key={a.id} value={a.id}>{a.id} — {a.authorization_status}</option>
                ))}
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">Target URL</label>
              <input
                value={dastTarget}
                onChange={(e) => setDastTarget(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Scan Mode</label>
              <select
                value={dastMode}
                onChange={(e) => setDastMode(e.target.value as 'passive' | 'active')}
                className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
              >
                <option value="passive">Passive HTTP Inspection</option>
                <option value="active">Active (Requires Approval)</option>
              </select>
            </div>
            <div className="md:col-span-4 flex flex-wrap items-center gap-2">
              <button
                type="submit"
                disabled={!canRun || running}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md disabled:opacity-50 cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                {running ? 'Running Scan...' : 'Execute Scoped Scan'}
              </button>
              <a
                href="/lab/vulnerable"
                target="_blank"
                rel="noreferrer"
                className="px-3 py-2 text-xs bg-slate-800 text-slate-300 rounded-md hover:bg-slate-700"
              >
                Open Vulnerable Lab Endpoint
              </a>
              <a
                href="/lab/fixed"
                target="_blank"
                rel="noreferrer"
                className="px-3 py-2 text-xs bg-slate-800 text-slate-300 rounded-md hover:bg-slate-700"
              >
                Open Hardened Lab Endpoint
              </a>
            </div>
          </form>
        </div>
      )}

      {mode === 'dependencies' && (
        <div className="space-y-4">
          <form onSubmit={handleRunDeps} className="bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-wrap gap-3 items-end">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Assessment</label>
              <select
                value={selectedAssessment}
                onChange={(e) => setSelectedAssessment(e.target.value)}
                className="px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
              >
                {assessments.map((a) => (
                  <option key={a.id} value={a.id}>{a.id}</option>
                ))}
              </select>
            </div>
            <div className="flex-1 min-w-[200px]">
              <label className="block text-xs text-slate-400 mb-1">Manifest Path</label>
              <input
                value={depPath}
                onChange={(e) => setDepPath(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
              />
            </div>
            <button
              type="submit"
              disabled={!canRun || running}
              className="px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md disabled:opacity-50 cursor-pointer"
            >
              {running ? 'Auditing...' : 'Run Dependency Inventory'}
            </button>
          </form>

          <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/50 text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Ecosystem</th>
                  <th className="py-2.5 px-4 font-medium">Package</th>
                  <th className="py-2.5 px-4 font-medium">Version</th>
                  <th className="py-2.5 px-4 font-medium">Advisory / Source</th>
                  <th className="py-2.5 px-4 font-medium">Provenance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {deps.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-500">No dependency records collected yet.</td>
                  </tr>
                ) : (
                  deps.map((d) => (
                    <tr key={d.id}>
                      <td className="py-2 px-4 font-mono text-sky-400">{d.ecosystem}</td>
                      <td className="py-2 px-4 font-mono text-slate-200">{d.package_name}</td>
                      <td className="py-2 px-4 font-mono text-slate-300">{d.installed_version}</td>
                      <td className="py-2 px-4 text-slate-400">{d.vuln_id || d.advisory_source}</td>
                      <td className="py-2 px-4 text-slate-400">{d.scanner_provenance}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {outputJson && mode !== 'history' && (
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs font-semibold text-slate-200 mb-2">Execution Output</div>
          <pre className="p-3 bg-[#0B1120] border border-slate-800 rounded text-[11px] font-mono text-slate-300 overflow-x-auto max-h-72">
            {outputJson}
          </pre>
        </div>
      )}

      {(mode === 'history' || scans.length > 0) && (
        <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 text-xs font-semibold text-slate-200">
            Scan Execution Log
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/50 text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Job ID</th>
                  <th className="py-2.5 px-4 font-medium">Scanner</th>
                  <th className="py-2.5 px-4 font-medium">Mode</th>
                  <th className="py-2.5 px-4 font-medium">Target</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Hits</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {scans.map((s) => (
                  <tr key={s.id}>
                    <td className="py-2.5 px-4 font-mono text-sky-400">{s.id}</td>
                    <td className="py-2.5 px-4 text-slate-200">
                      {s.scanner} <span className="text-slate-500 font-mono">({s.scanner_version})</span>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-400">{s.scan_mode}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-300 truncate max-w-[260px]">{s.target}</td>
                    <td className="py-2.5 px-4 text-slate-300">
                      {s.status}
                      {s.error_message ? <div className="text-[11px] text-slate-500">{s.error_message}</div> : null}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-200">{s.findings_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
