import React, { useEffect, useState } from 'react';
import { CheckCircle2, Plus, ShieldAlert, Trash2 } from 'lucide-react';
import { api } from '../api.ts';
import type { Assessment, AuthUser, ScopeRule } from '../types.ts';

interface AssessmentsScopeViewProps {
  mode: 'assessments' | 'scope';
  user: AuthUser;
  assessments: Assessment[];
  onRefresh: () => Promise<void>;
}

const STATUS_OPTIONS = [
  'Draft',
  'Awaiting Authorization',
  'Authorized',
  'In Progress',
  'Validation Pending',
  'Completed',
  'Archived',
];

export const AssessmentsScopeView: React.FC<AssessmentsScopeViewProps> = ({
  mode,
  user,
  assessments,
  onRefresh,
}) => {
  const canEdit = user.role === 'Admin' || user.role === 'Tester';
  const isAdmin = user.role === 'Admin';

  // Assessment creation form
  const [name, setName] = useState('');
  const [targetName, setTargetName] = useState('');
  const [targetUrl, setTargetUrl] = useState('http://127.0.0.1:3000/lab/vulnerable');
  const [targetOwner, setTargetOwner] = useState('');
  const [methodology, setMethodology] = useState('OWASP WSTG v4.2 + Static Analysis');
  const [permittedMethods, setPermittedMethods] = useState('SAST, Passive DAST, Manual Validation');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  // Scope manager state
  const [selectedId, setSelectedId] = useState<string>(assessments[0]?.id || '');
  const [rules, setRules] = useState<ScopeRule[]>([]);
  const [ruleType, setRuleType] = useState<'domain' | 'url' | 'ip_cidr' | 'exclude'>('url');
  const [pattern, setPattern] = useState('');
  const [allowActive, setAllowActive] = useState(false);

  // Live SSRF & Scope validator
  const [testTarget, setTestTarget] = useState('http://169.254.169.254/latest/meta-data/');
  const [testMode, setTestMode] = useState<'passive' | 'active'>('passive');
  const [validationResult, setValidationResult] = useState<{
    allowed: boolean;
    reason: string;
    normalized_target: string;
    resolved_ips: string[];
  } | null>(null);

  useEffect(() => {
    if (!selectedId && assessments.length > 0) {
      setSelectedId(assessments[0].id);
    }
  }, [assessments, selectedId]);

  const loadRules = async (aid: string) => {
    if (!aid) return;
    try {
      const data = await api.request<{ rules: ScopeRule[] }>(`/api/scope/${encodeURIComponent(aid)}`);
      setRules(data.rules);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load scope rules');
    }
  };

  useEffect(() => {
    if (mode === 'scope' && selectedId) {
      loadRules(selectedId);
    }
  }, [mode, selectedId]);

  const handleCreateAssessment = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setMessage('');
    try {
      const res = await api.request<{ id: string }>('/api/assessments', {
        method: 'POST',
        body: JSON.stringify({
          name,
          target_name: targetName,
          target_url: targetUrl,
          target_owner: targetOwner,
          methodology,
          permitted_methods: permittedMethods,
        }),
      });
      setMessage(`Created assessment ${res.id} (Awaiting Authorization).`);
      setName('');
      setTargetName('');
      setTargetOwner('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create assessment');
    }
  };

  const handleAuthorize = async (id: string) => {
    setError('');
    setMessage('');
    try {
      await api.request(`/api/assessments/${encodeURIComponent(id)}/authorize`, { method: 'POST' });
      setMessage(`Assessment ${id} explicitly authorized.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authorization failed');
    }
  };

  const handleStatusChange = async (id: string, nextStatus: string) => {
    setError('');
    try {
      await api.request(`/api/assessments/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ authorization_status: nextStatus }),
      });
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update status');
    }
  };

  const handleContextChange = async (
    id: string,
    field: 'asset_criticality' | 'exposure_context',
    value: string
  ) => {
    setError('');
    setMessage('');
    try {
      const current = assessments.find((a) => a.id === id);
      await api.request(`/api/assessments/${encodeURIComponent(id)}/context`, {
        method: 'PATCH',
        body: JSON.stringify({
          asset_criticality: field === 'asset_criticality' ? value : current?.asset_criticality || '',
          exposure_context: field === 'exposure_context' ? value : current?.exposure_context || '',
        }),
      });
      setMessage(`Updated risk context for ${id}.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update context');
    }
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedId) return;
    setError('');
    try {
      await api.request(`/api/scope/${encodeURIComponent(selectedId)}/rules`, {
        method: 'POST',
        body: JSON.stringify({ rule_type: ruleType, pattern, allow_active: allowActive }),
      });
      setPattern('');
      setAllowActive(false);
      await loadRules(selectedId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add scope rule');
    }
  };

  const handleDeleteRule = async (ruleId: number) => {
    setError('');
    try {
      await api.request(`/api/scope/rules/${ruleId}`, { method: 'DELETE' });
      await loadRules(selectedId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete scope rule');
    }
  };

  const handleValidateScope = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedId) return;
    setError('');
    try {
      const data = await api.request<{
        allowed: boolean;
        reason: string;
        normalized_target: string;
        resolved_ips: string[];
      }>('/api/scope/validate', {
        method: 'POST',
        body: JSON.stringify({ target: testTarget, assessment_id: selectedId, mode: testMode }),
      });
      setValidationResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scope validation failed');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">
          {mode === 'assessments' ? 'Assessment Management' : 'Security Scope & SSRF Manager'}
        </h2>
        <p className="text-xs text-slate-400">
          {mode === 'assessments'
            ? 'Track engagement metadata, target ownership, testing windows, and explicit authorization gates.'
            : 'Enforce domain/URL/CIDR allowlists, exclusions, active-scan approval, and SSRF protections before scanning.'}
        </p>
      </div>

      {error && (
        <div className="p-3.5 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{error}</div>
      )}
      {message && (
        <div className="p-3.5 bg-emerald-950/40 border border-emerald-800/60 rounded-lg text-xs text-emerald-200">
          {message}
        </div>
      )}

      {mode === 'assessments' ? (
        <>
          {canEdit && (
            <form onSubmit={handleCreateAssessment} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-100">New Assessment</h3>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Assessment Name</label>
                  <input
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="e.g. Q4 API Security Assessment"
                    className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Target Name</label>
                  <input
                    required
                    value={targetName}
                    onChange={(e) => setTargetName(e.target.value)}
                    placeholder="e.g. Local Lab App"
                    className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Target URL</label>
                  <input
                    required
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Target Owner</label>
                  <input
                    required
                    value={targetOwner}
                    onChange={(e) => setTargetOwner(e.target.value)}
                    placeholder="e.g. Security Engineering Team"
                    className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Methodology</label>
                  <input
                    value={methodology}
                    onChange={(e) => setMethodology(e.target.value)}
                    className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Permitted Methods</label>
                  <input
                    value={permittedMethods}
                    onChange={(e) => setPermittedMethods(e.target.value)}
                    className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
              </div>
              <button
                type="submit"
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                Create Assessment
              </button>
            </form>
          )}

          <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-900/50 text-slate-400">
                    <th className="py-3 px-4 font-medium">ID</th>
                    <th className="py-3 px-4 font-medium">Assessment & Target</th>
                    <th className="py-3 px-4 font-medium">Owner / Assessor</th>
                    <th className="py-3 px-4 font-medium">Risk Context (Crit / Exposure)</th>
                    <th className="py-3 px-4 font-medium">Authorization</th>
                    <th className="py-3 px-4 font-medium">Expires</th>
                    <th className="py-3 px-4 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {assessments.map((a) => (
                    <tr key={a.id} className="hover:bg-slate-900/30">
                      <td className="py-3 px-4 font-mono text-sky-400 whitespace-nowrap">{a.id}</td>
                      <td className="py-3 px-4">
                        <div className="font-medium text-slate-100">{a.name}</div>
                        <div className="text-slate-400 font-mono mt-0.5">{a.target_url}</div>
                      </td>
                      <td className="py-3 px-4 text-slate-300">
                        <div>{a.target_owner}</div>
                        <div className="text-slate-500">Assessor: {a.assessor}</div>
                      </td>
                      <td className="py-3 px-4">
                        {canEdit ? (
                          <div className="flex flex-col gap-1.5 min-w-[160px]">
                            <select
                              aria-label={`Asset criticality for ${a.id}`}
                              value={a.asset_criticality || ''}
                              onChange={(e) => handleContextChange(a.id, 'asset_criticality', e.target.value)}
                              className="bg-[#0B1120] border border-slate-700 rounded px-2 py-1 text-[11px] text-slate-200"
                            >
                              <option value="">Criticality: Unconfigured</option>
                              <option value="Critical">Critical</option>
                              <option value="High">High</option>
                              <option value="Medium">Medium</option>
                              <option value="Low">Low</option>
                            </select>
                            <select
                              aria-label={`Exposure context for ${a.id}`}
                              value={a.exposure_context || ''}
                              onChange={(e) => handleContextChange(a.id, 'exposure_context', e.target.value)}
                              className="bg-[#0B1120] border border-slate-700 rounded px-2 py-1 text-[11px] text-slate-200"
                            >
                              <option value="">Exposure: Unconfigured</option>
                              <option value="Internet-Facing">Internet-Facing</option>
                              <option value="Partner API">Partner API</option>
                              <option value="Internal">Internal</option>
                              <option value="Isolated Lab">Isolated Lab</option>
                            </select>
                          </div>
                        ) : (
                          <div className="text-[11px] text-slate-300 space-y-0.5">
                            <div>Crit: {a.asset_criticality || 'Unconfigured'}</div>
                            <div className="text-slate-500">Exp: {a.exposure_context || 'Unconfigured'}</div>
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        {canEdit ? (
                          <select
                            value={a.authorization_status}
                            onChange={(e) => handleStatusChange(a.id, e.target.value)}
                            className="bg-[#0B1120] border border-slate-700 rounded px-2 py-1 text-xs text-slate-200"
                          >
                            {STATUS_OPTIONS.map((opt) => (
                              <option key={opt} value={opt} disabled={opt === 'Authorized' && !isAdmin}>
                                {opt}
                              </option>
                            ))}
                          </select>
                        ) : (
                          <span className="text-slate-200">{a.authorization_status}</span>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {a.expires_at.slice(0, 10)}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {isAdmin && a.authorization_status !== 'Authorized' && (
                          <button
                            type="button"
                            onClick={() => handleAuthorize(a.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium bg-emerald-600/20 text-emerald-300 border border-emerald-700/50 rounded hover:bg-emerald-600/30 cursor-pointer"
                          >
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            Authorize
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Scope Rules Management */}
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between gap-4">
              <h3 className="text-sm font-semibold text-slate-100">Assessment Scope Rules</h3>
              <select
                value={selectedId}
                onChange={(e) => setSelectedId(e.target.value)}
                className="bg-[#0B1120] border border-slate-700 rounded-md px-3 py-1.5 text-xs text-slate-200"
              >
                {assessments.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.id} — {a.name}
                  </option>
                ))}
              </select>
            </div>

            {canEdit && (
              <form onSubmit={handleAddRule} className="space-y-3 border-t border-slate-800 pt-4">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <select
                    value={ruleType}
                    onChange={(e) => setRuleType(e.target.value as 'domain' | 'url' | 'ip_cidr' | 'exclude')}
                    className="bg-[#0B1120] border border-slate-700 rounded-md px-3 py-2 text-xs text-slate-200"
                  >
                    <option value="url">URL Prefix</option>
                    <option value="domain">Domain</option>
                    <option value="ip_cidr">IP / CIDR</option>
                    <option value="exclude">Exclude</option>
                  </select>
                  <input
                    required
                    value={pattern}
                    onChange={(e) => setPattern(e.target.value)}
                    placeholder="e.g. http://127.0.0.1:3000/lab"
                    className="sm:col-span-2 px-3 py-2 text-xs font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                  />
                </div>
                <div className="flex items-center justify-between">
                  <label className="inline-flex items-center gap-2 text-xs text-slate-300">
                    <input
                      type="checkbox"
                      checked={allowActive}
                      disabled={!isAdmin}
                      onChange={(e) => setAllowActive(e.target.checked)}
                    />
                    Approve active scanning (Admin only)
                  </label>
                  <button
                    type="submit"
                    className="px-3.5 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md cursor-pointer"
                  >
                    Add Rule
                  </button>
                </div>
              </form>
            )}

            <div className="border-t border-slate-800 pt-3">
              {rules.length === 0 ? (
                <p className="text-xs text-slate-500 py-4">No scope rules defined for this assessment.</p>
              ) : (
                <ul className="divide-y divide-slate-800">
                  {rules.map((r) => (
                    <li key={r.id} className="py-2.5 flex items-center justify-between gap-3 text-xs">
                      <div>
                        <span className="font-mono text-sky-400 uppercase">{r.rule_type}</span>
                        <span className="mx-2 text-slate-600">·</span>
                        <code className="text-slate-200">{r.pattern}</code>
                        <span className="mx-2 text-slate-600">·</span>
                        <span className="text-slate-400">
                          {r.allow_active ? 'Active Approved' : 'Passive Only'}
                        </span>
                      </div>
                      {canEdit && (
                        <button
                          type="button"
                          onClick={() => handleDeleteRule(r.id)}
                          className="text-slate-400 hover:text-red-400 p-1 cursor-pointer"
                          title="Delete rule"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* Live SSRF & Scope Validator */}
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-sky-400" />
              <h3 className="text-sm font-semibold text-slate-100">Live Scope & SSRF Validator</h3>
            </div>
            <p className="text-xs text-slate-400">
              Test target URLs against the Python <code className="text-slate-200">ScopeManager</code> before scanning. Blocks cloud metadata (169.254.169.254), userinfo tricks, alternate IP encodings, and unapproved private networks.
            </p>
            <form onSubmit={handleValidateScope} className="space-y-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Target URL to Test</label>
                <input
                  required
                  value={testTarget}
                  onChange={(e) => setTestTarget(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setTestTarget('http://127.0.0.1:3000/lab/vulnerable')}
                  className="px-2.5 py-1 text-xs bg-slate-800 text-slate-300 rounded hover:bg-slate-700 cursor-pointer"
                >
                  Local Lab URL
                </button>
                <button
                  type="button"
                  onClick={() => setTestTarget('http://169.254.169.254/latest/meta-data/')}
                  className="px-2.5 py-1 text-xs bg-slate-800 text-slate-300 rounded hover:bg-slate-700 cursor-pointer"
                >
                  Metadata SSRF
                </button>
                <button
                  type="button"
                  onClick={() => setTestTarget('http://0x7f000001/admin')}
                  className="px-2.5 py-1 text-xs bg-slate-800 text-slate-300 rounded hover:bg-slate-700 cursor-pointer"
                >
                  Hex IP Bypass
                </button>
                <select
                  value={testMode}
                  onChange={(e) => setTestMode(e.target.value as 'passive' | 'active')}
                  className="ml-auto bg-[#0B1120] border border-slate-700 rounded px-2.5 py-1 text-xs text-slate-200"
                >
                  <option value="passive">Passive Mode</option>
                  <option value="active">Active Mode</option>
                </select>
              </div>
              <button
                type="submit"
                className="px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md cursor-pointer"
              >
                Validate Target Scope
              </button>
            </form>

            {validationResult && (
              <div
                className={`p-4 rounded-lg border text-xs space-y-1 ${
                  validationResult.allowed
                    ? 'bg-emerald-950/30 border-emerald-800/60 text-emerald-200'
                    : 'bg-red-950/30 border-red-800/60 text-red-200'
                }`}
              >
                <div className="font-semibold">
                  Decision: {validationResult.allowed ? 'ALLOWED WITHIN SCOPE' : 'BLOCKED BY SCOPE POLICY'}
                </div>
                <div>Reason: {validationResult.reason}</div>
                <div className="font-mono text-[11px] opacity-80">
                  Normalized: {validationResult.normalized_target}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
