import React, { useEffect, useState } from 'react';
import { FileDown, ShieldCheck, Trash2, Upload } from 'lucide-react';
import { api } from '../api.ts';
import type { ApiEndpoint, Assessment, AuthUser, EvidenceItem, ReportRecord } from '../types.ts';

interface ApiEvidenceReportsViewProps {
  mode: 'api' | 'evidence' | 'reports';
  user: AuthUser;
  assessments: Assessment[];
}

const SAMPLE_CRAPI_OPENAPI = JSON.stringify(
  {
    openapi: '3.0.3',
    info: { title: 'OWASP crAPI Training Profile', version: '1.0.0' },
    paths: {
      '/identity/api/v2/user/dashboard': {
        get: { summary: 'Get authenticated user dashboard', security: [{ bearerAuth: [] }] },
      },
      '/workshop/api/shop/orders/{order_id}': {
        get: { summary: 'Retrieve order by ID (Review for BOLA)', security: [{ bearerAuth: [] }] },
      },
      '/identity/api/auth/login': {
        post: { summary: 'Authenticate user and issue JWT' },
      },
      '/community/api/v2/community/posts/{postId}': {
        put: { summary: 'Modify community post (Review for BOPLA/BOLA)', security: [{ bearerAuth: [] }] },
      },
    },
  },
  null,
  2
);

const OWASP_API_CATEGORIES = [
  'API1:2023 Broken Object Level Authorization',
  'API2:2023 Broken Authentication',
  'API3:2023 Broken Object Property Level Authorization',
  'API4:2023 Unrestricted Resource Consumption',
  'API5:2023 Broken Function Level Authorization',
  'API6:2023 Unrestricted Access to Sensitive Business Flows',
  'API7:2023 Server Side Request Forgery',
  'API8:2023 Security Misconfiguration',
  'API9:2023 Improper Inventory Management',
  'API10:2023 Unsafe Consumption of APIs',
];

export const ApiEvidenceReportsView: React.FC<ApiEvidenceReportsViewProps> = ({ mode, user, assessments }) => {
  const canEdit = user.role === 'Admin' || user.role === 'Tester';
  const [selectedAssessment, setSelectedAssessment] = useState<string>(assessments[0]?.id || 'ASM-LAB-VULN');
  const [endpoints, setEndpoints] = useState<ApiEndpoint[]>([]);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [specText, setSpecText] = useState('');
  const [evTitle, setEvTitle] = useState('');
  const [evFilename, setEvFilename] = useState('http_trace.txt');
  const [evContent, setEvContent] = useState('');
  const [verifyMsg, setVerifyMsg] = useState('');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const loadAll = async () => {
    try {
      const [apiRes, evRes, repRes] = await Promise.all([
        api.request<{ endpoints: ApiEndpoint[] }>('/api/api-security'),
        api.request<{ evidence: EvidenceItem[] }>('/api/evidence'),
        api.request<{ reports: ReportRecord[] }>('/api/reports'),
      ]);
      setEndpoints(apiRes.endpoints);
      setEvidence(evRes.evidence);
      setReports(repRes.reports);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load data');
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleImportSpec = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setMsg('');
    try {
      const res = await api.request<{ importedCount: number }>('/api/api-security/import', {
        method: 'POST',
        body: JSON.stringify({ assessment_id: selectedAssessment, spec_text: specText }),
      });
      setMsg(`Imported ${res.importedCount} API endpoints into manual review queue.`);
      setSpecText('');
      await loadAll();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Spec import failed');
    }
  };

  const handleUpdateEndpoint = async (id: string, testStatus: string, category: string) => {
    setErr('');
    try {
      await api.request(`/api/api-security/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ test_status: testStatus, owasp_api_category: category }),
      });
      await loadAll();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Endpoint update failed');
    }
  };

  const handleUploadEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setMsg('');
    try {
      const res = await api.request<{ id: string; sha256_hash: string }>('/api/evidence', {
        method: 'POST',
        body: JSON.stringify({
          assessment_id: selectedAssessment,
          title: evTitle,
          evidence_type: 'HTTP Request / Log',
          filename: evFilename,
          content: evContent,
        }),
      });
      setMsg(`Stored ${res.id} with SHA-256 ${res.sha256_hash.slice(0, 16)}... and automatic secret redaction.`);
      setEvTitle('');
      setEvContent('');
      await loadAll();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Evidence upload failed');
    }
  };

  const handleVerifyIntegrity = async (id: string) => {
    setVerifyMsg('');
    try {
      const res = await api.request<{ valid: boolean; actual?: string; reason?: string }>(`/api/evidence/${encodeURIComponent(id)}/verify`);
      setVerifyMsg(
        res.valid && res.actual
          ? `${id}: Integrity VERIFIED (SHA-256 matches ${res.actual.slice(0, 16)}...)`
          : `${id}: INTEGRITY CHECK FAILED${res.reason ? ` (${res.reason})` : ''}`
      );
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Verification failed');
    }
  };

  const handleDeleteEvidence = async (id: string) => {
    setErr('');
    setMsg('');
    try {
      await api.request(`/api/evidence/${encodeURIComponent(id)}`, { method: 'DELETE' });
      setMsg(`Deleted evidence ${id}.`);
      await loadAll();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Failed to delete evidence');
    }
  };

  const handleGenerateReport = async (format: 'html' | 'pdf' | 'json') => {
    setErr('');
    setMsg('');
    try {
      const res = await api.request<{ id: string; format: string; sha256_hash: string }>('/api/reports/generate', {
        method: 'POST',
        body: JSON.stringify({ assessment_id: selectedAssessment, format }),
      });
      setMsg(`Generated ${res.format.toUpperCase()} report ${res.id} (SHA-256: ${res.sha256_hash.slice(0, 16)}...).`);
      await loadAll();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Report generation failed');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">
          {mode === 'api' && 'API Security Assessment (OWASP API Top 10:2023)'}
          {mode === 'evidence' && 'Evidence Vault & Integrity Verification'}
          {mode === 'reports' && 'Assessment Report Generator'}
        </h2>
        <p className="text-xs text-slate-400">
          {mode === 'api' && 'Import OpenAPI 3.x or Postman collections, catalog auth controls, and perform manual BOLA/BOPLA verification.'}
          {mode === 'evidence' && 'Path-confined evidence repository with SHA-256 checksums and automatic token/credential redaction.'}
          {mode === 'reports' && 'Generate honest 16-section HTML, PDF 1.4, and JSON security assessment deliverables.'}
        </p>
      </div>

      {err && <div className="p-3.5 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{err}</div>}
      {msg && <div className="p-3.5 bg-emerald-950/40 border border-emerald-800/60 rounded-lg text-xs text-emerald-200">{msg}</div>}
      {verifyMsg && <div className="p-3.5 bg-sky-950/40 border border-sky-800/60 rounded-lg text-xs text-sky-200 font-mono">{verifyMsg}</div>}

      {mode === 'api' && (
        <div className="space-y-5">
          {canEdit && (
            <form onSubmit={handleImportSpec} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h3 className="text-sm font-semibold text-slate-100">Import OpenAPI 3.x / Postman v2.1 JSON</h3>
                <button
                  type="button"
                  onClick={() => setSpecText(SAMPLE_CRAPI_OPENAPI)}
                  className="px-2.5 py-1 text-xs bg-slate-800 text-slate-300 rounded hover:bg-slate-700 cursor-pointer"
                >
                  Load OWASP crAPI Sample Spec
                </button>
              </div>
              <select
                value={selectedAssessment}
                onChange={(e) => setSelectedAssessment(e.target.value)}
                className="px-3 py-1.5 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
              >
                {assessments.map((a) => (
                  <option key={a.id} value={a.id}>{a.id} — {a.name}</option>
                ))}
              </select>
              <textarea
                rows={5}
                required
                value={specText}
                onChange={(e) => setSpecText(e.target.value)}
                placeholder="Paste OpenAPI 3.x or Postman Collection v2.1 JSON..."
                className="w-full p-3 text-xs font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
              />
              <button
                type="submit"
                className="px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md cursor-pointer"
              >
                Import Endpoints
              </button>
            </form>
          )}

          <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/50 text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Method & Endpoint</th>
                  <th className="py-2.5 px-4 font-medium">Auth Declared</th>
                  <th className="py-2.5 px-4 font-medium">OWASP API Category</th>
                  <th className="py-2.5 px-4 font-medium">Validation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {endpoints.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-6 text-center text-slate-500">No API endpoints imported yet.</td>
                  </tr>
                ) : (
                  endpoints.map((ep) => (
                    <tr key={ep.id}>
                      <td className="py-2.5 px-4">
                        <span className="font-mono font-semibold text-sky-400 mr-2">{ep.method}</span>
                        <code className="font-mono text-slate-200">{ep.path}</code>
                        <div className="text-[11px] text-slate-500 mt-0.5">{ep.summary}</div>
                      </td>
                      <td className="py-2.5 px-4 text-slate-300">
                        {ep.auth_required ? 'Required' : 'None Declared'}
                      </td>
                      <td className="py-2.5 px-4">
                        {canEdit ? (
                          <select
                            value={ep.owasp_api_category}
                            onChange={(e) => handleUpdateEndpoint(ep.id, ep.test_status, e.target.value)}
                            className="bg-[#0B1120] border border-slate-700 rounded px-2 py-1 text-xs text-slate-200 max-w-[220px]"
                          >
                            {OWASP_API_CATEGORIES.map((c) => (
                              <option key={c} value={c}>{c}</option>
                            ))}
                          </select>
                        ) : (
                          ep.owasp_api_category
                        )}
                      </td>
                      <td className="py-2.5 px-4">
                        {canEdit ? (
                          <select
                            value={ep.test_status}
                            onChange={(e) => handleUpdateEndpoint(ep.id, e.target.value, ep.owasp_api_category)}
                            className="bg-[#0B1120] border border-slate-700 rounded px-2 py-1 text-xs text-slate-200"
                          >
                            {['Needs Review', 'Tested Safe', 'Vulnerable', 'Not Applicable'].map((st) => (
                              <option key={st} value={st}>{st}</option>
                            ))}
                          </select>
                        ) : (
                          ep.test_status
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {mode === 'evidence' && (
        <div className="space-y-5">
          {canEdit && (
            <form onSubmit={handleUploadEvidence} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">Store Evidence Artifact</h3>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <select
                  value={selectedAssessment}
                  onChange={(e) => setSelectedAssessment(e.target.value)}
                  className="px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
                >
                  {assessments.map((a) => (
                    <option key={a.id} value={a.id}>{a.id}</option>
                  ))}
                </select>
                <input
                  required
                  value={evTitle}
                  onChange={(e) => setEvTitle(e.target.value)}
                  placeholder="Evidence title (e.g. Lab HTTP Response)"
                  className="px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                />
                <input
                  required
                  value={evFilename}
                  onChange={(e) => setEvFilename(e.target.value)}
                  placeholder="http_trace.txt"
                  className="px-3 py-2 text-xs font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
                />
              </div>
              <textarea
                rows={4}
                required
                value={evContent}
                onChange={(e) => setEvContent(e.target.value)}
                placeholder="Paste HTTP request/response or log excerpt (Bearer tokens, cookies, and API keys are automatically redacted in previews & reports)..."
                className="w-full p-3 text-xs font-mono bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
              />
              <button
                type="submit"
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" />
                Save & Hash Evidence
              </button>
            </form>
          )}

          <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/50 text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Artifact</th>
                  <th className="py-2.5 px-4 font-medium">SHA-256 Digest</th>
                  <th className="py-2.5 px-4 font-medium">Redacted Preview</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {evidence.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-6 text-center text-slate-500">No evidence artifacts stored yet.</td>
                  </tr>
                ) : (
                  evidence.map((ev) => (
                    <tr key={ev.id}>
                      <td className="py-2.5 px-4">
                        <div className="font-medium text-slate-100">{ev.title}</div>
                        <div className="text-[11px] text-slate-400 font-mono">
                          {ev.id} · {ev.filename} · {ev.file_size} bytes
                        </div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">{ev.sha256_hash.slice(0, 24)}...</td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-300 max-w-xs truncate">
                        {ev.redacted_preview}
                      </td>
                      <td className="py-2.5 px-4 text-right space-x-1.5 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => handleVerifyIntegrity(ev.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 rounded cursor-pointer"
                        >
                          <ShieldCheck className="w-3.5 h-3.5" />
                          Verify SHA-256
                        </button>
                        <button
                          type="button"
                          onClick={() => api.downloadFile(`/api/evidence/${encodeURIComponent(ev.id)}/download`, ev.filename)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 rounded cursor-pointer"
                        >
                          <FileDown className="w-3.5 h-3.5" />
                          Download
                        </button>
                        {canEdit && (
                          <button
                            type="button"
                            onClick={() => handleDeleteEvidence(ev.id)}
                            className="inline-flex items-center gap-1 px-2 py-1 text-xs bg-red-950/60 hover:bg-red-900/60 text-red-300 border border-red-800/50 rounded cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {mode === 'reports' && (
        <div className="space-y-5">
          {canEdit && (
            <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <label className="text-xs text-slate-400">Assessment:</label>
                <select
                  value={selectedAssessment}
                  onChange={(e) => setSelectedAssessment(e.target.value)}
                  className="px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
                >
                  {assessments.map((a) => (
                    <option key={a.id} value={a.id}>{a.id} — {a.name}</option>
                  ))}
                </select>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleGenerateReport('html')}
                  className="px-3.5 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md cursor-pointer"
                >
                  Generate HTML Report
                </button>
                <button
                  type="button"
                  onClick={() => handleGenerateReport('pdf')}
                  className="px-3.5 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md cursor-pointer"
                >
                  Generate PDF Report
                </button>
                <button
                  type="button"
                  onClick={() => handleGenerateReport('json')}
                  className="px-3.5 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md cursor-pointer"
                >
                  Export JSON
                </button>
              </div>
            </div>
          )}

          <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/50 text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Report ID</th>
                  <th className="py-2.5 px-4 font-medium">Assessment</th>
                  <th className="py-2.5 px-4 font-medium">Format</th>
                  <th className="py-2.5 px-4 font-medium">SHA-256 Digest</th>
                  <th className="py-2.5 px-4 font-medium text-right">Download</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {reports.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-500">No assessment reports generated yet.</td>
                  </tr>
                ) : (
                  reports.map((r) => (
                    <tr key={r.id}>
                      <td className="py-2.5 px-4 font-mono text-sky-400">{r.id}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-200">{r.assessment_id}</td>
                      <td className="py-2.5 px-4 uppercase font-mono text-slate-300">{r.format}</td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">{r.sha256_hash.slice(0, 24)}...</td>
                      <td className="py-2.5 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => api.downloadFile(`/api/reports/${encodeURIComponent(r.id)}/download`, `auditpro_${r.id}.${r.format}`)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 rounded cursor-pointer"
                        >
                          <FileDown className="w-3.5 h-3.5" />
                          Download
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
