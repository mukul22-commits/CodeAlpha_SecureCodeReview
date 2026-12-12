import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Clock, ShieldCheck, UserCheck } from 'lucide-react';
import { api } from '../api.ts';
import type { Assessment, AuthUser, Finding, FindingHistoryEntry, LifecycleOverviewResponse } from '../types.ts';

interface LifecycleManagementViewProps {
  user: AuthUser;
  assessments: Assessment[];
  onRefresh: () => Promise<void>;
}

const LIFECYCLE_STATUSES = [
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

const SEVERITY_TEXT: Record<string, string> = {
  Critical: 'text-red-400',
  High: 'text-orange-400',
  Medium: 'text-amber-400',
  Low: 'text-sky-400',
  Informational: 'text-slate-400',
};

export const LifecycleManagementView: React.FC<LifecycleManagementViewProps> = ({
  user,
  assessments,
  onRefresh,
}) => {
  const canEdit = user.role === 'Admin' || user.role === 'Tester';
  const isAdmin = user.role === 'Admin';

  const [assessmentId, setAssessmentId] = useState('ALL');
  const [queueTab, setQueueTab] = useState<'all' | 'overdue' | 'awaiting' | 'unassigned' | 'critical_unowned'>('all');
  const [data, setData] = useState<LifecycleOverviewResponse | null>(null);
  const [selectedId, setSelectedId] = useState('');
  const [history, setHistory] = useState<FindingHistoryEntry[]>([]);

  // Lifecycle editor form
  const [status, setStatus] = useState('Triaged');
  const [assignedTo, setAssignedTo] = useState('');
  const [dueDate, setDueDate] = useState('');
  const [remediationNotes, setRemediationNotes] = useState('');
  const [retestResult, setRetestResult] = useState('');
  const [riskReason, setRiskReason] = useState('');
  const [reason, setReason] = useState('');

  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const loadLifecycle = useCallback(async () => {
    setErr('');
    try {
      const qs = assessmentId !== 'ALL' ? `?assessment_id=${encodeURIComponent(assessmentId)}` : '';
      const res = await api.request<LifecycleOverviewResponse>(`/api/v12/lifecycle${qs}`);
      setData(res);
      setSelectedId((prev) => (prev && res.findings.some((f) => f.id === prev) ? prev : res.findings[0]?.id || ''));
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load lifecycle overview');
    }
  }, [assessmentId]);

  useEffect(() => {
    loadLifecycle();
  }, [loadLifecycle]);

  const queueItems: Finding[] =
    queueTab === 'overdue'
      ? data?.queues.overdueFindings || []
      : queueTab === 'awaiting'
        ? data?.queues.awaitingValidation || []
        : queueTab === 'unassigned'
          ? data?.queues.unassignedFindings || []
          : queueTab === 'critical_unowned'
            ? data?.queues.criticalWithoutOwner || []
            : data?.findings || [];

  const selected = (data?.findings || []).find((f) => f.id === selectedId) || queueItems[0] || null;

  useEffect(() => {
    if (!selected) return;
    setStatus(selected.validation_status);
    setAssignedTo(selected.assigned_to || '');
    setDueDate(selected.due_date || '');
    setRemediationNotes(selected.remediation_notes || '');
    setRetestResult(selected.retest_result || '');
    setRiskReason(selected.risk_acceptance_reason || '');
    setReason('');

    api
      .request<{ finding: Finding; history: FindingHistoryEntry[] }>(`/api/findings/${encodeURIComponent(selected.id)}`)
      .then((res) => setHistory(res.history))
      .catch(() => setHistory([]));
  }, [selected?.id, selected?.updated_at]);

  const handleSaveLifecycle = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setSaving(true);
    setErr('');
    setMsg('');
    try {
      await api.request(`/api/findings/${encodeURIComponent(selected.id)}/lifecycle`, {
        method: 'PATCH',
        body: JSON.stringify({
          validation_status: status,
          assigned_to: assignedTo,
          due_date: dueDate,
          remediation_notes: remediationNotes,
          retest_result: retestResult,
          risk_acceptance_reason: riskReason,
          reason,
        }),
      });
      setMsg(`Lifecycle updated for ${selected.id} (${status}).`);
      await Promise.all([loadLifecycle(), onRefresh()]);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Failed to update finding lifecycle');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-400">
            Module 03 · Remediation Ownership & Retest Governance
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100 mt-1">
            Vulnerability Lifecycle Management
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            Manage triage, owner assignment, SLA due dates, remediation notes, retest verification, and Admin-governed risk acceptance with immutable audit trails.
          </p>
        </div>

        <select
          aria-label="Filter lifecycle by assessment"
          value={assessmentId}
          onChange={(e) => setAssessmentId(e.target.value)}
          className="bg-[#0B1120] border border-slate-700 rounded-md px-3 py-1.5 text-xs text-slate-100 self-start lg:self-auto"
        >
          <option value="ALL">All Assessments</option>
          {assessments.map((a) => (
            <option key={a.id} value={a.id}>
              {a.id} — {a.name}
            </option>
          ))}
        </select>
      </div>

      {err && <div className="p-3.5 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{err}</div>}
      {msg && <div className="p-3.5 bg-emerald-950/40 border border-emerald-800/60 rounded-lg text-xs text-emerald-200">{msg}</div>}

      {/* Operational KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5">
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Remediation Progress</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-cyan-400 mt-1">
            {data?.summary.remediationProgressPct ?? 0}%
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Overdue SLA</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-red-400 mt-1">
            {data?.summary.overdueCount ?? 0}
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Awaiting Validation / Retest</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-amber-400 mt-1">
            {data?.summary.awaitingValidationCount ?? 0}
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Unassigned Open Findings</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-100 mt-1">
            {data?.summary.unassignedCount ?? 0}
          </div>
        </div>
        <div className="bg-[#0F172A] border border-slate-800/90 rounded-lg p-4">
          <div className="text-[11px] text-slate-400">Critical Without Owner</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-red-400 mt-1">
            {data?.summary.criticalWithoutOwnerCount ?? 0}
          </div>
        </div>
      </div>

      {/* Queue Tabs + Table + Editor */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <section className="lg:col-span-7 bg-[#0F172A] border border-slate-800/90 rounded-lg overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex flex-wrap items-center gap-1.5">
            {[
              { id: 'all', label: `All (${data?.summary.totalFindings ?? 0})` },
              { id: 'overdue', label: `Overdue (${data?.summary.overdueCount ?? 0})` },
              { id: 'awaiting', label: `Awaiting Validation (${data?.summary.awaitingValidationCount ?? 0})` },
              { id: 'unassigned', label: `Unassigned (${data?.summary.unassignedCount ?? 0})` },
              { id: 'critical_unowned', label: `Critical No Owner (${data?.summary.criticalWithoutOwnerCount ?? 0})` },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setQueueTab(t.id as typeof queueTab)}
                className={`px-2.5 py-1 text-xs rounded-md cursor-pointer whitespace-nowrap ${
                  queueTab === t.id
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-medium'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {queueItems.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">No findings currently match this operational queue.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-900/40 text-slate-400">
                    <th className="py-2.5 px-3.5 font-medium">Finding</th>
                    <th className="py-2.5 px-3.5 font-medium">Stage</th>
                    <th className="py-2.5 px-3.5 font-medium">Owner</th>
                    <th className="py-2.5 px-3.5 font-medium">Due Date</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {queueItems.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => setSelectedId(f.id)}
                      className={`cursor-pointer hover:bg-slate-900/40 ${
                        selected?.id === f.id ? 'bg-cyan-950/25' : ''
                      }`}
                    >
                      <td className="py-2.5 px-3.5">
                        <div className="font-medium text-slate-100">{f.title}</div>
                        <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                          <span className={SEVERITY_TEXT[f.severity]}>{f.severity}</span> · {f.cvss_score.toFixed(1)} · {f.id}
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 text-slate-200 whitespace-nowrap">{f.validation_status}</td>
                      <td className="py-2.5 px-3.5 font-mono text-slate-300 whitespace-nowrap">
                        {f.assigned_to || <span className="text-slate-500">Unassigned</span>}
                      </td>
                      <td className="py-2.5 px-3.5 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {f.due_date || '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Interactive Lifecycle Editor */}
        <section className="lg:col-span-5 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 space-y-4">
          {!selected ? (
            <div className="text-xs text-slate-500 py-8 text-center">Select a finding to manage its lifecycle.</div>
          ) : (
            <>
              <div>
                <div className="text-[11px] font-mono text-cyan-400">
                  {selected.id} · {selected.assessment_id} · {selected.cwe_id}
                </div>
                <h3 className="text-sm font-semibold text-slate-100 mt-1">{selected.title}</h3>
                <div className="text-[11px] text-slate-400 mt-1 flex flex-wrap items-center gap-3">
                  <span className="inline-flex items-center gap-1">
                    <UserCheck className="w-3.5 h-3.5 text-slate-500" />
                    Owner: {selected.assigned_to || 'Unassigned'}
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <Clock className="w-3.5 h-3.5 text-slate-500" />
                    SLA: {selected.due_date || 'Not set'}
                  </span>
                  {selected.verified_by && (
                    <span className="inline-flex items-center gap-1 text-emerald-400">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Verified by {selected.verified_by}
                    </span>
                  )}
                </div>
              </div>

              {canEdit ? (
                <form onSubmit={handleSaveLifecycle} className="space-y-3 border-t border-slate-800 pt-3 text-xs">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Lifecycle Stage</label>
                      <select
                        value={status}
                        onChange={(e) => setStatus(e.target.value)}
                        className="w-full bg-[#0B1120] border border-slate-700 rounded-md px-2.5 py-1.5 text-slate-100"
                      >
                        {LIFECYCLE_STATUSES.map((st) => (
                          <option key={st} value={st} disabled={st === 'Accepted Risk' && !isAdmin}>
                            {st === 'Accepted Risk' && !isAdmin ? 'Accepted Risk (Admin Only)' : st}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Assigned Owner</label>
                      <select
                        value={assignedTo}
                        onChange={(e) => setAssignedTo(e.target.value)}
                        className="w-full bg-[#0B1120] border border-slate-700 rounded-md px-2.5 py-1.5 text-slate-100"
                      >
                        <option value="">Unassigned</option>
                        {(data?.users || []).map((u) => (
                          <option key={u.username} value={u.username}>
                            {u.username} ({u.role})
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">SLA Due Date</label>
                      <input
                        type="date"
                        value={dueDate}
                        onChange={(e) => setDueDate(e.target.value)}
                        className="w-full bg-[#0B1120] border border-slate-700 rounded-md px-2.5 py-1.5 text-slate-100 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">
                        Retest Outcome {status === 'Retested' ? '(Required)' : ''}
                      </label>
                      <select
                        value={retestResult}
                        onChange={(e) => setRetestResult(e.target.value)}
                        required={status === 'Retested'}
                        className="w-full bg-[#0B1120] border border-slate-700 rounded-md px-2.5 py-1.5 text-slate-100"
                      >
                        <option value="">Not recorded</option>
                        <option value="Passed - Verified Fixed">Passed — Fix Verified</option>
                        <option value="Failed - Still Vulnerable">Failed — Vulnerability Persists</option>
                      </select>
                    </div>
                  </div>

                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Remediation & Verification Notes</label>
                    <textarea
                      rows={2}
                      value={remediationNotes}
                      onChange={(e) => setRemediationNotes(e.target.value)}
                      placeholder="Patch commit reference, PR ID, or verification steps..."
                      className="w-full bg-[#0B1120] border border-slate-700 rounded-md p-2 text-slate-100"
                    />
                  </div>

                  {status === 'Accepted Risk' && (
                    <div className="p-3 bg-amber-950/25 border border-amber-800/50 rounded-md space-y-1.5">
                      <div className="flex items-center gap-1.5 text-amber-300 font-medium text-[11px]">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Admin Risk Acceptance Justification (Min 10 characters)
                      </div>
                      <textarea
                        required
                        minLength={10}
                        rows={2}
                        value={riskReason}
                        onChange={(e) => setRiskReason(e.target.value)}
                        placeholder="Compensating controls and business approval justification..."
                        className="w-full bg-[#0B1120] border border-amber-800/60 rounded-md p-2 text-slate-100"
                      />
                    </div>
                  )}

                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Audit Reason (Optional)</label>
                    <input
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                      placeholder="Summary for audit log..."
                      className="w-full bg-[#0B1120] border border-slate-700 rounded-md px-2.5 py-1.5 text-slate-100"
                    />
                  </div>

                  <button
                    type="submit"
                    disabled={saving}
                    className="w-full px-4 py-2 text-xs font-medium bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
                  >
                    {saving ? 'Updating Lifecycle...' : 'Apply Lifecycle Update'}
                  </button>
                </form>
              ) : (
                <div className="p-3 bg-[#0B1120] border border-slate-800 rounded-md text-xs text-slate-400">
                  Viewer role has read-only access to remediation workflow history.
                </div>
              )}

              {history.length > 0 && (
                <div className="border-t border-slate-800 pt-3 space-y-1.5 max-h-48 overflow-y-auto">
                  <div className="text-xs font-medium text-slate-300">Lifecycle History</div>
                  {history.map((h) => (
                    <div key={h.id} className="text-[11px] text-slate-400">
                      <span className="font-mono text-slate-500">{h.changed_at.slice(0, 19)}</span> ·{' '}
                      <span className="text-slate-200">{h.changed_by}</span> · {h.field_name}:{' '}
                      <span className="text-slate-400">{h.old_value || '—'}</span> →{' '}
                      <span className="text-cyan-300">{h.new_value || '—'}</span>
                      {h.reason ? ` (${h.reason})` : ''}
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </section>
      </div>
    </div>
  );
};
