import React, { useEffect, useState } from 'react';
import { Calculator, Download, Plus, Search, X } from 'lucide-react';
import { api } from '../api.ts';
import type { Assessment, AuthUser, Finding, FindingHistoryEntry } from '../types.ts';
import { DEFAULT_CVSS4_METRICS, evaluateCvss4Metrics, type Cvss4Evaluation } from '../utils/cvss4.ts';
import { Cvss4Modal } from './Cvss4Modal.tsx';

interface FindingsViewProps {
  user: AuthUser;
  assessments: Assessment[];
  findings: Finding[];
  initialSelectedId?: string;
  onRefresh: () => Promise<void>;
}

const VALIDATION_STATUSES = [
  'New',
  'Triaged',
  'Needs Review',
  'Confirmed',
  'Assigned',
  'In Progress',
  'Remediation Required',
  'Fixed',
  'Retest Requested',
  'Retested',
  'False Positive',
  'Accepted Risk',
];

const SEVERITIES: Array<Finding['severity']> = ['Critical', 'High', 'Medium', 'Low', 'Informational'];

const SEVERITY_TEXT: Record<string, string> = {
  Critical: 'text-red-400',
  High: 'text-orange-400',
  Medium: 'text-amber-400',
  Low: 'text-sky-400',
  Informational: 'text-slate-400',
};

const SEVERITY_BADGE: Record<string, string> = {
  Critical: 'bg-red-950/70 text-red-300 border-red-700/70',
  High: 'bg-orange-950/70 text-orange-300 border-orange-700/70',
  Medium: 'bg-amber-950/70 text-amber-300 border-amber-700/70',
  Low: 'bg-sky-950/70 text-sky-300 border-sky-700/70',
  Informational: 'bg-slate-900 text-slate-300 border-slate-700',
};

const COMMON_CWES = [
  { id: 'CWE-89', label: 'CWE-89 — SQL Injection' },
  { id: 'CWE-79', label: 'CWE-79 — Cross-Site Scripting (XSS)' },
  { id: 'CWE-78', label: 'CWE-78 — OS Command Injection' },
  { id: 'CWE-22', label: 'CWE-22 — Path Traversal' },
  { id: 'CWE-639', label: 'CWE-639 — Insecure Direct Object Reference (BOLA)' },
  { id: 'CWE-918', label: 'CWE-918 — Server-Side Request Forgery (SSRF)' },
  { id: 'CWE-798', label: 'CWE-798 — Hardcoded Credentials' },
  { id: 'CWE-693', label: 'CWE-693 — Protection Mechanism Failure' },
  { id: 'CWE-287', label: 'CWE-287 — Improper Authentication' },
];

export const FindingsView: React.FC<FindingsViewProps> = ({
  user,
  assessments,
  findings,
  initialSelectedId,
  onRefresh,
}) => {
  const canEdit = user.role === 'Admin' || user.role === 'Tester';
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [assessmentFilter, setAssessmentFilter] = useState<string>('ALL');
  const [selectedId, setSelectedId] = useState<string>(initialSelectedId || findings[0]?.id || '');

  useEffect(() => {
    if (initialSelectedId) {
      setSelectedId(initialSelectedId);
    }
  }, [initialSelectedId]);
  const [history, setHistory] = useState<FindingHistoryEntry[]>([]);
  const [nextStatus, setNextStatus] = useState<string>('');
  const [nextSeverity, setNextSeverity] = useState<string>('');
  const [reason, setReason] = useState<string>('');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  // Create Finding Modal State
  const [createOpen, setCreateOpen] = useState(false);
  const [cvssModalOpen, setCvssModalOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createErr, setCreateErr] = useState('');

  const defaultEval = evaluateCvss4Metrics(DEFAULT_CVSS4_METRICS);
  const [formAssessment, setFormAssessment] = useState<string>(assessments[0]?.id || 'ASM-LAB-VULN');
  const [formTitle, setFormTitle] = useState('');
  const [formCategory, setFormCategory] = useState('Broken Access Control');
  const [formCwe, setFormCwe] = useState('CWE-639');
  const [formLocation, setFormLocation] = useState('');
  const [formParam, setFormParam] = useState('');
  const [formDescription, setFormDescription] = useState('');
  const [formEvidence, setFormEvidence] = useState('');
  const [formImpact, setFormImpact] = useState('');
  const [formRemediation, setFormRemediation] = useState('');
  const [formRepro, setFormRepro] = useState('');
  const [formConfidence, setFormConfidence] = useState<'High' | 'Medium' | 'Low'>('High');
  const [formStatus, setFormStatus] = useState('Needs Review');
  const [cvssEval, setCvssEval] = useState<Cvss4Evaluation>(defaultEval);
  const [formRationale, setFormRationale] = useState('');

  useEffect(() => {
    if (!formAssessment && assessments.length > 0) {
      setFormAssessment(assessments[0].id);
    }
  }, [assessments, formAssessment]);

  const filtered = findings.filter((f) => {
    if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
    if (assessmentFilter !== 'ALL' && f.assessment_id !== assessmentFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        f.title.toLowerCase().includes(q) ||
        f.cwe_id.toLowerCase().includes(q) ||
        f.affected_location.toLowerCase().includes(q) ||
        f.id.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const selected = findings.find((f) => f.id === selectedId) || filtered[0] || null;

  useEffect(() => {
    if (!selected) return;
    setNextStatus(selected.validation_status);
    setNextSeverity(selected.severity);
    api
      .request<{ finding: Finding; history: FindingHistoryEntry[] }>(`/api/findings/${encodeURIComponent(selected.id)}`)
      .then((res) => setHistory(res.history))
      .catch(() => setHistory([]));
  }, [selected?.id]);

  const handleUpdateFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setErr('');
    setMsg('');
    try {
      await api.request(`/api/findings/${encodeURIComponent(selected.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({
          validation_status: nextStatus,
          severity: nextSeverity,
          reason,
        }),
      });
      setReason('');
      setMsg(`Updated ${selected.id}.`);
      await onRefresh();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Update failed');
    }
  };

  const handleImportBandit = async () => {
    setErr('');
    setMsg('');
    try {
      const res = await api.request<{ imported: number }>('/api/findings/import-bandit-baseline', {
        method: 'POST',
        body: JSON.stringify({ assessment_id: assessmentFilter === 'ALL' ? 'ASM-LAB-VULN' : assessmentFilter }),
      });
      setMsg(`Ingested ${res.imported} Bandit 1.9.4 baseline findings with deduplication.`);
      await onRefresh();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Import failed');
    }
  };

  const openCreateModal = () => {
    setCreateErr('');
    if (assessmentFilter !== 'ALL') {
      setFormAssessment(assessmentFilter);
    } else if (assessments.length > 0 && !assessments.some((a) => a.id === formAssessment)) {
      setFormAssessment(assessments[0].id);
    }
    setCreateOpen(true);
  };

  const handleCreateFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateErr('');
    setCreating(true);
    try {
      const res = await api.request<{ id: string; cvss_score: number; severity: string }>('/api/findings', {
        method: 'POST',
        body: JSON.stringify({
          assessment_id: formAssessment,
          title: formTitle,
          category: formCategory,
          cwe_id: formCwe,
          affected_location: formLocation,
          affected_parameter: formParam,
          description: formDescription,
          evidence_summary: formEvidence,
          impact: formImpact,
          remediation: formRemediation,
          reproduction_steps: formRepro,
          cvss_vector: cvssEval.vector,
          scoring_rationale: formRationale || cvssEval.rationale,
          confidence: formConfidence,
          validation_status: formStatus,
        }),
      });
      setCreateOpen(false);
      setFormTitle('');
      setFormLocation('');
      setFormParam('');
      setFormDescription('');
      setFormEvidence('');
      setFormImpact('');
      setFormRemediation('');
      setFormRepro('');
      setFormRationale('');
      setMsg(`Created finding ${res.id} (CVSS 4.0: ${res.cvss_score.toFixed(1)} · ${res.severity}).`);
      await onRefresh();
      setSelectedId(res.id);
    } catch (e2) {
      setCreateErr(e2 instanceof Error ? e2.message : 'Failed to create finding');
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Vulnerability Findings</h2>
          <p className="text-xs text-slate-400">
            Standardized CVSS 4.0 findings with CWE/OWASP mapping, evidence preservation, and validation lifecycle.
          </p>
        </div>
        {canEdit && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleImportBandit}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Ingest Bandit Baseline JSON
            </button>
            <button
              type="button"
              onClick={openCreateModal}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              New Finding
            </button>
          </div>
        )}
      </div>

      {err && <div className="p-3 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{err}</div>}
      {msg && <div className="p-3 bg-emerald-950/40 border border-emerald-800/60 rounded-lg text-xs text-emerald-200">{msg}</div>}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-3 bg-[#111827] border border-slate-800 rounded-lg p-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by ID, title, CWE, or file/URL..."
            className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
          />
        </div>
        <select
          value={assessmentFilter}
          onChange={(e) => setAssessmentFilter(e.target.value)}
          className="bg-[#0B1120] border border-slate-700 rounded-md px-3 py-1.5 text-xs text-slate-200"
        >
          <option value="ALL">All Assessments</option>
          {assessments.map((a) => (
            <option key={a.id} value={a.id}>
              {a.id}
            </option>
          ))}
        </select>
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1120] border border-slate-800 rounded-md">
          {['ALL', ...SEVERITIES].map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`px-2.5 py-1 text-xs rounded cursor-pointer whitespace-nowrap ${
                severityFilter === sev ? 'bg-slate-800 text-slate-100 font-medium' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Findings Table */}
        <div className="lg:col-span-7 bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          {filtered.length === 0 ? (
            <p className="p-8 text-xs text-slate-500 text-center">No findings match the current filter.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-900/50 text-slate-400">
                    <th className="py-2.5 px-3 font-medium">Finding</th>
                    <th className="py-2.5 px-3 font-medium">Severity</th>
                    <th className="py-2.5 px-3 font-medium text-right">CVSS 4.0</th>
                    <th className="py-2.5 px-3 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {filtered.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => setSelectedId(f.id)}
                      className={`cursor-pointer hover:bg-slate-900/50 ${
                        selected?.id === f.id ? 'bg-slate-900/80' : ''
                      }`}
                    >
                      <td className="py-2.5 px-3">
                        <div className="font-medium text-slate-100">{f.title}</div>
                        <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                          {f.id} · {f.cwe_id} · {f.affected_location}
                        </div>
                      </td>
                      <td className={`py-2.5 px-3 font-medium ${SEVERITY_TEXT[f.severity] || 'text-slate-300'}`}>
                        {f.severity}
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-200">
                        {f.cvss_score.toFixed(1)}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">{f.validation_status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Finding Detail & Lifecycle */}
        <div className="lg:col-span-5 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          {!selected ? (
            <p className="text-xs text-slate-500">Select a finding to inspect evidence and manage validation status.</p>
          ) : (
            <>
              <div>
                <div className="text-xs text-slate-400 font-mono">
                  {selected.id} · {selected.assessment_id} · {selected.discovery_source}
                </div>
                <h3 className="text-base font-semibold text-slate-100 mt-1">{selected.title}</h3>
                <div className="text-xs text-slate-400 mt-1">
                  <span className={SEVERITY_TEXT[selected.severity]}>{selected.severity}</span>
                  <span className="mx-1.5">·</span>
                  <span className="font-mono tabular-nums text-slate-200">CVSS {selected.cvss_version}: {selected.cvss_score.toFixed(1)}</span>
                  <span className="mx-1.5">·</span>
                  <span>{selected.cwe_id}</span>
                  <span className="mx-1.5">·</span>
                  <span>{selected.owasp_id}</span>
                </div>
              </div>

              <div className="text-xs space-y-2 border-t border-slate-800 pt-3">
                <div>
                  <span className="text-slate-400">CVSS 4.0 Vector:</span>{' '}
                  <code className="font-mono text-sky-300 break-all">{selected.cvss_vector}</code>
                </div>
                <div className="text-slate-400">{selected.scoring_rationale}</div>
                <div>
                  <span className="text-slate-400">Location:</span>{' '}
                  <code className="font-mono text-slate-200">{selected.affected_location}</code>
                </div>
                <div>
                  <span className="text-slate-400">Description:</span>{' '}
                  <span className="text-slate-200">{selected.description}</span>
                </div>
                <div>
                  <span className="text-slate-400">Supporting Evidence:</span>
                  <pre className="mt-1 p-2.5 bg-[#0B1120] border border-slate-800 rounded text-[11px] font-mono text-slate-200 overflow-x-auto whitespace-pre-wrap">
                    {selected.evidence_summary}
                  </pre>
                </div>
                <div>
                  <span className="text-slate-400">Impact:</span>{' '}
                  <span className="text-slate-300">{selected.impact}</span>
                </div>
                <div>
                  <span className="text-slate-400">Remediation:</span>{' '}
                  <span className="text-slate-200">{selected.remediation}</span>
                </div>
              </div>

              {canEdit && (
                <form onSubmit={handleUpdateFinding} className="border-t border-slate-800 pt-3 space-y-3">
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Validation Status</label>
                      <select
                        value={nextStatus}
                        onChange={(e) => setNextStatus(e.target.value)}
                        className="w-full bg-[#0B1120] border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-200"
                      >
                        {VALIDATION_STATUSES.map((st) => (
                          <option key={st} value={st} disabled={st === 'Accepted Risk' && user.role !== 'Admin'}>
                            {st === 'Accepted Risk' && user.role !== 'Admin' ? 'Accepted Risk (Admin Only)' : st}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Severity Adjustment</label>
                      <select
                        value={nextSeverity}
                        onChange={(e) => setNextSeverity(e.target.value)}
                        className="w-full bg-[#0B1120] border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-200"
                      >
                        {SEVERITIES.map((s) => (
                          <option key={s} value={s}>{s}</option>
                        ))}
                      </select>
                    </div>
                  </div>
                  <input
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    required={nextStatus === 'Accepted Risk'}
                    placeholder={
                      nextStatus === 'Accepted Risk'
                        ? 'Required: Admin risk acceptance justification (min 10 chars)...'
                        : 'Audit justification / validation note...'
                    }
                    className="w-full px-3 py-1.5 text-xs bg-[#0B1120] border border-slate-700 rounded text-slate-100"
                  />
                  <button
                    type="submit"
                    className="px-3.5 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded cursor-pointer"
                  >
                    Update Finding State
                  </button>
                </form>
              )}

              {history.length > 0 && (
                <div className="border-t border-slate-800 pt-3 space-y-1.5">
                  <div className="text-xs font-medium text-slate-300">Audit Trail</div>
                  {history.map((h) => (
                    <div key={h.id} className="text-[11px] text-slate-400">
                      <span className="font-mono text-slate-500">{h.changed_at.slice(0, 19)}</span> ·{' '}
                      <span className="text-slate-200">{h.changed_by}</span> changed {h.field_name} from{' '}
                      <span className="text-slate-300">{h.old_value}</span> to{' '}
                      <span className="text-sky-300">{h.new_value}</span>
                      {h.reason ? ` (${h.reason})` : ''}
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* Create Finding Modal */}
      {createOpen && (
        <div
          className="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="create-finding-title"
          onClick={(e) => {
            if (e.target === e.currentTarget && !cvssModalOpen) setCreateOpen(false);
          }}
        >
          <div className="w-full max-w-3xl max-h-[92vh] flex flex-col bg-[#111827] border border-slate-700 rounded-xl shadow-2xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
              <div>
                <h3 id="create-finding-title" className="text-sm font-semibold text-slate-100">
                  Create Vulnerability Finding
                </h3>
                <p className="text-[11px] text-slate-400">
                  Record a verified finding with CWE/OWASP mapping and interactive CVSS v4.0 scoring.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                aria-label="Close finding creation modal"
                className="p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleCreateFinding} className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
              {createErr && (
                <div className="p-3 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">
                  {createErr}
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Assessment *</label>
                  <select
                    required
                    value={formAssessment}
                    onChange={(e) => setFormAssessment(e.target.value)}
                    className="w-full px-3 py-2 bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
                  >
                    {assessments.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.id} — {a.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">CWE Identifier *</label>
                  <select
                    value={COMMON_CWES.some((c) => c.id === formCwe) ? formCwe : 'CUSTOM'}
                    onChange={(e) => {
                      if (e.target.value !== 'CUSTOM') setFormCwe(e.target.value);
                    }}
                    className="w-full px-3 py-2 bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
                  >
                    {COMMON_CWES.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.label}
                      </option>
                    ))}
                    <option value="CUSTOM">Custom CWE ID...</option>
                  </select>
                </div>
              </div>

              {!COMMON_CWES.some((c) => c.id === formCwe) && (
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Custom CWE ID *</label>
                  <input
                    required
                    value={formCwe}
                    onChange={(e) => setFormCwe(e.target.value)}
                    placeholder="CWE-200"
                    className="w-full px-3 py-2 font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Finding Title *</label>
                  <input
                    required
                    value={formTitle}
                    onChange={(e) => setFormTitle(e.target.value)}
                    placeholder="e.g. Broken Object Level Authorization in /orders/{id}"
                    className="w-full px-3 py-2 bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Category *</label>
                  <input
                    required
                    value={formCategory}
                    onChange={(e) => setFormCategory(e.target.value)}
                    placeholder="Broken Access Control"
                    className="w-full px-3 py-2 bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Affected Location (File or Endpoint) *</label>
                  <input
                    required
                    value={formLocation}
                    onChange={(e) => setFormLocation(e.target.value)}
                    placeholder="/workshop/api/shop/orders/1042"
                    className="w-full px-3 py-2 font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Affected Parameter</label>
                  <input
                    value={formParam}
                    onChange={(e) => setFormParam(e.target.value)}
                    placeholder="order_id"
                    className="w-full px-3 py-2 font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
              </div>

              {/* Interactive CVSS 4.0 Score Panel */}
              <div className="bg-[#0B1120] border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">
                      CVSS v4.0 Assessment
                    </div>
                    <span className="font-mono tabular-nums text-sm font-bold text-slate-100">
                      {cvssEval.score.toFixed(1)}
                    </span>
                    <span className={`px-2 py-0.5 text-[11px] font-semibold border rounded ${SEVERITY_BADGE[cvssEval.severity]}`}>
                      {cvssEval.severity}
                    </span>
                    <span className="text-[11px] font-mono text-slate-500">
                      {cvssEval.nomenclature} · MV {cvssEval.macrovector}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setCvssModalOpen(true)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-sky-600/20 hover:bg-sky-600/30 text-sky-300 border border-sky-500/40 rounded-md cursor-pointer"
                  >
                    <Calculator className="w-3.5 h-3.5" />
                    Calculate CVSS 4.0
                  </button>
                </div>
                <div className="font-mono text-[11px] text-sky-300 break-all bg-[#111827] border border-slate-800 rounded px-2.5 py-1.5">
                  {cvssEval.vector}
                </div>
                <input
                  value={formRationale}
                  onChange={(e) => setFormRationale(e.target.value)}
                  placeholder={`Scoring rationale (default: ${cvssEval.rationale})`}
                  className="w-full px-2.5 py-1.5 text-xs bg-[#111827] border border-slate-700 rounded text-slate-100 placeholder:text-slate-500"
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Confidence</label>
                  <select
                    value={formConfidence}
                    onChange={(e) => setFormConfidence(e.target.value as 'High' | 'Medium' | 'Low')}
                    className="w-full px-3 py-2 bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
                  >
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Initial Validation Status</label>
                  <select
                    value={formStatus}
                    onChange={(e) => setFormStatus(e.target.value)}
                    className="w-full px-3 py-2 bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
                  >
                    <option value="Needs Review">Needs Review</option>
                    <option value="Confirmed">Confirmed</option>
                    <option value="Remediation Required">Remediation Required</option>
                    <option value="New">New</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Technical Description *</label>
                <textarea
                  required
                  rows={2}
                  value={formDescription}
                  onChange={(e) => setFormDescription(e.target.value)}
                  placeholder="Describe the root cause and observable security weakness..."
                  className="w-full p-2.5 bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                />
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Supporting Evidence *</label>
                <textarea
                  required
                  rows={2}
                  value={formEvidence}
                  onChange={(e) => setFormEvidence(e.target.value)}
                  placeholder="HTTP trace, code snippet, or observed response (sensitive tokens are redacted on report export)..."
                  className="w-full p-2.5 font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Impact *</label>
                  <textarea
                    required
                    rows={2}
                    value={formImpact}
                    onChange={(e) => setFormImpact(e.target.value)}
                    placeholder="Business and technical security impact..."
                    className="w-full p-2.5 bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Remediation Guidance *</label>
                  <textarea
                    required
                    rows={2}
                    value={formRemediation}
                    onChange={(e) => setFormRemediation(e.target.value)}
                    placeholder="Concrete engineering remediation steps..."
                    className="w-full p-2.5 bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Reproduction Steps (Optional)</label>
                <textarea
                  rows={2}
                  value={formRepro}
                  onChange={(e) => setFormRepro(e.target.value)}
                  placeholder="Step-by-step verification instructions..."
                  className="w-full p-2.5 bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                />
              </div>

              <div className="pt-2 border-t border-slate-800 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setCreateOpen(false)}
                  className="px-3.5 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
                >
                  {creating ? 'Saving...' : 'Create Finding'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Interactive CVSS 4.0 Score Calculation Modal */}
      <Cvss4Modal
        open={cvssModalOpen}
        initialVector={cvssEval.vector}
        initialRationale={formRationale}
        onClose={() => setCvssModalOpen(false)}
        onApply={(evaluation) => {
          setCvssEval(evaluation);
          if (evaluation.rationale && evaluation.rationale !== formRationale) {
            setFormRationale(evaluation.rationale);
          }
        }}
      />
    </div>
  );
};
