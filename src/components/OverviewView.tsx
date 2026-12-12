import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  FileCheck2,
  FolderGit2,
  Lock,
  MinusCircle,
  Play,
  Plus,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type {
  Assessment,
  AuditLogEntry,
  AuthUser,
  DoctorReport,
  Finding,
  OverviewData,
  ScanJob,
} from '../types.ts';

interface OverviewViewProps {
  data: OverviewData | null;
  assessments: Assessment[];
  findings: Finding[];
  auditLogs: AuditLogEntry[];
  doctor: DoctorReport | null;
  user: AuthUser;
  loading: boolean;
  error: string;
  onRefresh: () => void;
  onNavigate: (tab: string) => void;
}

const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Informational'] as const;

const SEVERITY_COLOR: Record<string, string> = {
  Critical: '#EF4444',
  High: '#F97316',
  Medium: '#F59E0B',
  Low: '#38BDF8',
  Informational: '#64748B',
};

const SEVERITY_TEXT: Record<string, string> = {
  Critical: 'text-red-400',
  High: 'text-orange-400',
  Medium: 'text-amber-400',
  Low: 'text-sky-400',
  Informational: 'text-slate-400',
};

const VALIDATION_COLOR: Record<string, string> = {
  Confirmed: '#EF4444',
  New: '#F59E0B',
  'Needs Review': '#FB923C',
  Fixed: '#06B6D4',
  Retested: '#10B981',
  'Accepted Risk': '#64748B',
  'False Positive': '#475569',
};

function formatDateShort(iso: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
  return d.toISOString().slice(0, 10);
}

function formatDateTimeCompact(iso: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(0, 10)} ${d.toISOString().slice(11, 16)} UTC`;
}

function statusIconAndClass(status: string): { icon: React.ReactNode; textClass: string; label: string } {
  switch (status) {
    case 'Authorized':
    case 'Completed':
    case 'completed_clean':
      return {
        icon: <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />,
        textClass: 'text-emerald-400',
        label: status === 'completed_clean' ? 'Clean' : status,
      };
    case 'In Progress':
    case 'running':
      return {
        icon: <Activity className="w-3.5 h-3.5 text-cyan-400 shrink-0" />,
        textClass: 'text-cyan-300',
        label: status === 'running' ? 'Running' : status,
      };
    case 'completed_with_findings':
      return {
        icon: <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />,
        textClass: 'text-amber-300',
        label: 'Findings Found',
      };
    case 'unavailable':
      return {
        icon: <MinusCircle className="w-3.5 h-3.5 text-slate-500 shrink-0" />,
        textClass: 'text-slate-400',
        label: 'Unavailable',
      };
    case 'failed':
      return {
        icon: <AlertCircle className="w-3.5 h-3.5 text-red-400 shrink-0" />,
        textClass: 'text-red-400',
        label: 'Failed',
      };
    default:
      return {
        icon: <Clock className="w-3.5 h-3.5 text-slate-400 shrink-0" />,
        textClass: 'text-slate-300',
        label: status.replace(/_/g, ' '),
      };
  }
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  data,
  assessments,
  findings,
  auditLogs,
  doctor,
  user,
  loading,
  error,
  onRefresh,
  onNavigate,
}) => {
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string>('ALL');
  const [chartTab, setChartTab] = useState<'severity' | 'category'>('severity');
  const [hoveredSeverity, setHoveredSeverity] = useState<string | null>(null);
  const [hoveredStage, setHoveredStage] = useState<string | null>(null);
  const [hoveredOwasp, setHoveredOwasp] = useState<string | null>(null);
  const [hoveredCategory, setHoveredCategory] = useState<string | null>(null);

  const canMutate = user.role === 'Admin' || user.role === 'Tester';

  const scopedAssessments = useMemo(() => {
    if (selectedAssessmentId === 'ALL') return assessments;
    return assessments.filter((a) => a.id === selectedAssessmentId);
  }, [assessments, selectedAssessmentId]);

  const scopedFindings = useMemo(() => {
    if (selectedAssessmentId === 'ALL') return findings;
    return findings.filter((f) => f.assessment_id === selectedAssessmentId);
  }, [findings, selectedAssessmentId]);

  const scopedScans = useMemo<ScanJob[]>(() => {
    const scans = data?.charts.recentScans || [];
    if (selectedAssessmentId === 'ALL') return scans;
    return scans.filter((s) => !s.assessment_id || s.assessment_id === selectedAssessmentId);
  }, [data, selectedAssessmentId]);

  const scopedAuditLogs = useMemo<AuditLogEntry[]>(() => {
    if (selectedAssessmentId === 'ALL') return auditLogs;
    const findingIds = new Set(scopedFindings.map((f) => f.id));
    return auditLogs.filter(
      (log) =>
        log.resource_id === selectedAssessmentId ||
        findingIds.has(log.resource_id) ||
        (log.details || '').includes(selectedAssessmentId)
    );
  }, [auditLogs, selectedAssessmentId, scopedFindings]);

  const metrics = useMemo(() => {
    const totalAssessments = scopedAssessments.length;
    const authorizedAssessments = scopedAssessments.filter(
      (a) => ['Authorized', 'In Progress', 'Completed'].includes(a.authorization_status) || Boolean(a.authorized_at)
    ).length;
    const completedAssessments = scopedAssessments.filter(
      (a) => a.status === 'Completed' || a.authorization_status === 'Completed'
    ).length;

    const totalFindings = scopedFindings.length;
    const severityCounts: Record<string, number> = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Informational: 0,
    };
    const statusCounts: Record<string, number> = {};
    const categoryCounts: Record<string, number> = {};
    const categoryMaxCvss: Record<string, number> = {};
    const owaspMap = new Map<string, { code: string; name: string; count: number; maxCvss: number }>();

    let openCount = 0;
    let openCvssSum = 0;
    let fixedCount = 0;
    let pendingValidation = 0;
    let retestPending = 0;
    let openCritHigh = 0;
    let openMedLowInfo = 0;

    for (const f of scopedFindings) {
      severityCounts[f.severity] = (severityCounts[f.severity] || 0) + 1;
      statusCounts[f.validation_status] = (statusCounts[f.validation_status] || 0) + 1;
      categoryCounts[f.category] = (categoryCounts[f.category] || 0) + 1;
      categoryMaxCvss[f.category] = Math.max(categoryMaxCvss[f.category] || 0, f.cvss_score);

      const owaspKey = f.owasp_id || 'Unmapped';
      const existingOwasp = owaspMap.get(owaspKey);
      if (existingOwasp) {
        existingOwasp.count += 1;
        existingOwasp.maxCvss = Math.max(existingOwasp.maxCvss, f.cvss_score);
      } else {
        owaspMap.set(owaspKey, {
          code: owaspKey,
          name: f.owasp_name || 'Other Security Category',
          count: 1,
          maxCvss: f.cvss_score,
        });
      }

      if (['Fixed', 'Retested'].includes(f.validation_status)) {
        fixedCount += 1;
      } else if (f.validation_status !== 'False Positive' && f.validation_status !== 'Accepted Risk') {
        openCount += 1;
        openCvssSum += f.cvss_score;
        if (f.severity === 'Critical' || f.severity === 'High') {
          openCritHigh += 1;
        } else {
          openMedLowInfo += 1;
        }
      }

      if (['New', 'Needs Review', 'Triaged'].includes(f.validation_status)) {
        pendingValidation += 1;
      }
      if (['Fixed', 'Retest Requested'].includes(f.validation_status)) {
        retestPending += 1;
      }
    }

    const remediatedPct = totalFindings > 0 ? Math.round((fixedCount / totalFindings) * 100) : 0;
    const authCoveragePct = totalAssessments > 0 ? Math.round((authorizedAssessments / totalAssessments) * 100) : 0;
    const meanOpenCvss = openCount > 0 ? (openCvssSum / openCount).toFixed(1) : '0.0';

    const owaspEntries = Array.from(owaspMap.values()).sort((a, b) => b.count - a.count).slice(0, 6);
    const categoryEntries = Object.entries(categoryCounts).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const stageEntries = Object.entries(statusCounts).sort((a, b) => b[1] - a[1]);

    return {
      totalAssessments,
      authorizedAssessments,
      completedAssessments,
      totalFindings,
      criticalFindings: severityCounts.Critical,
      highFindings: severityCounts.High,
      pendingValidation,
      fixedCount,
      retestPending,
      openCount,
      openCritHigh,
      openMedLowInfo,
      remediatedPct,
      authCoveragePct,
      meanOpenCvss,
      severityCounts,
      statusCounts,
      categoryEntries,
      categoryMaxCvss,
      owaspEntries,
      stageEntries,
    };
  }, [scopedAssessments, scopedFindings]);

  const assessmentRows = useMemo(() => {
    const byAsm = new Map<string, { total: number; open: number; maxCvss: number; maxSev: string }>();
    for (const f of findings) {
      const cur = byAsm.get(f.assessment_id) || { total: 0, open: 0, maxCvss: 0, maxSev: 'Informational' };
      cur.total += 1;
      if (!['Fixed', 'Retested', 'False Positive', 'Accepted Risk'].includes(f.validation_status)) {
        cur.open += 1;
      }
      if (f.cvss_score >= cur.maxCvss) {
        cur.maxCvss = f.cvss_score;
        cur.maxSev = f.severity;
      }
      byAsm.set(f.assessment_id, cur);
    }
    return scopedAssessments.slice(0, 6).map((a) => ({
      assessment: a,
      stats: byAsm.get(a.id) || { total: 0, open: 0, maxCvss: 0, maxSev: 'Informational' },
    }));
  }, [scopedAssessments, findings]);

  const timelineEvents = useMemo(() => {
    const events: Array<{
      id: string;
      timestamp: string;
      title: string;
      detail: string;
      kind: 'assessment' | 'auth' | 'scan';
    }> = [];

    for (const a of scopedAssessments) {
      events.push({
        id: `asm-create-${a.id}`,
        timestamp: a.created_at,
        title: `Assessment Registered: ${a.name}`,
        detail: `${a.id} · Target ${a.target_url} · Assessor ${a.assessor}`,
        kind: 'assessment',
      });
      if (a.authorized_at) {
        events.push({
          id: `asm-auth-${a.id}`,
          timestamp: a.authorized_at,
          title: `Scope Authorized (${a.authorization_status})`,
          detail: `${a.id} · Approved by ${a.authorized_by || 'Admin'}`,
          kind: 'auth',
        });
      }
    }

    for (const s of scopedScans.slice(0, 8)) {
      events.push({
        id: `scan-${s.id}`,
        timestamp: s.started_at,
        title: `${s.scanner} (${s.scan_mode || 'scan'}) — ${statusIconAndClass(s.status).label}`,
        detail: `${s.assessment_id || 'Workspace'} · ${s.findings_count} finding(s)${s.target ? ` · ${s.target}` : ''}`,
        kind: 'scan',
      });
    }

    return events
      .filter((e) => Boolean(e.timestamp))
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
      .slice(0, 8);
  }, [scopedAssessments, scopedScans]);

  const installedTools = useMemo(() => {
    if (!doctor) return { installed: 0, total: 0, externalMissing: [] as string[] };
    const installed = doctor.tools.filter((t) => t.installed).length;
    const externalMissing = doctor.tools.filter((t) => !t.installed).map((t) => t.name);
    return { installed, total: doctor.tools.length, externalMissing };
  }, [doctor]);

  if (loading && !data) {
    return (
      <div className="space-y-4">
        <div className="h-24 bg-[#0F172A] border border-slate-800/80 rounded-lg animate-pulse" />
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="h-28 bg-[#0F172A] border border-slate-800/80 rounded-lg animate-pulse" />
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-5 h-72 bg-[#0F172A] border border-slate-800/80 rounded-lg animate-pulse" />
          <div className="lg:col-span-7 h-72 bg-[#0F172A] border border-slate-800/80 rounded-lg animate-pulse" />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-6 bg-red-950/30 border border-red-800/60 rounded-lg flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold text-red-200">Unable to load security overview</h3>
          <p className="text-xs text-red-300/80 mt-1">{error}</p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="px-3.5 py-2 text-xs font-medium bg-red-900/50 hover:bg-red-900/80 text-red-100 border border-red-700/60 rounded-md cursor-pointer"
        >
          Retry Sync
        </button>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="p-10 bg-[#0F172A] border border-slate-800/90 rounded-lg text-center">
        <ShieldCheck className="w-8 h-8 text-cyan-400 mx-auto mb-3" />
        <h3 className="text-sm font-semibold text-slate-100">No assessment telemetry recorded yet</h3>
        <p className="text-xs text-slate-400 mt-1 mb-4">
          Register a target assessment and define scope rules to begin SAST, passive DAST, and CVSS 4.0 triage.
        </p>
        <button
          type="button"
          onClick={() => onNavigate('assessments')}
          className="px-4 py-2 text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white rounded-md cursor-pointer"
        >
          Create First Assessment
        </button>
      </div>
    );
  }

  // SVG Donut Geometry for Severity Chart
  const donutRadius = 54;
  const donutCirc = 2 * Math.PI * donutRadius;
  const totalForDonut = Math.max(1, metrics.totalFindings);
  let cumulativeArc = 0;
  const donutSegments = SEVERITY_ORDER.map((sev) => {
    const count = metrics.severityCounts[sev] || 0;
    const fraction = metrics.totalFindings > 0 ? count / totalForDonut : 0;
    const dash = fraction * donutCirc;
    const offset = -cumulativeArc;
    cumulativeArc += dash;
    return { sev, count, fraction, dash, offset };
  });

  const activeSeverityInspect = hoveredSeverity
    ? {
        sev: hoveredSeverity,
        count: metrics.severityCounts[hoveredSeverity] || 0,
        pct:
          metrics.totalFindings > 0
            ? Math.round(((metrics.severityCounts[hoveredSeverity] || 0) / metrics.totalFindings) * 100)
            : 0,
      }
    : null;

  // Posture Radial Gauge (remediation rate)
  const postureRadius = 44;
  const postureCirc = 2 * Math.PI * postureRadius;
  const postureDash = (metrics.remediatedPct / 100) * postureCirc;

  const kpiCards = [
    {
      label: 'Assessments',
      value: metrics.totalAssessments,
      sub: `${metrics.authorizedAssessments} authorized · ${metrics.completedAssessments} completed`,
      accent: 'text-cyan-400',
      nav: 'assessments',
    },
    {
      label: 'Indexed Findings',
      value: metrics.totalFindings,
      sub: `${metrics.criticalFindings} critical · ${metrics.highFindings} high`,
      accent: metrics.criticalFindings > 0 ? 'text-red-400' : 'text-slate-100',
      nav: 'findings',
    },
    {
      label: 'Pending Validation',
      value: metrics.pendingValidation,
      sub: 'New & Needs Review queue',
      accent: metrics.pendingValidation > 0 ? 'text-amber-400' : 'text-slate-100',
      nav: 'findings',
    },
    {
      label: 'Remediated Findings',
      value: metrics.fixedCount,
      sub: `${metrics.remediatedPct}% verified or fixed`,
      accent: 'text-emerald-400',
      nav: 'findings',
    },
    {
      label: 'Retest Pending',
      value: metrics.retestPending,
      sub: 'Fixed awaiting retest sign-off',
      accent: metrics.retestPending > 0 ? 'text-sky-400' : 'text-slate-100',
      nav: 'findings',
    },
  ];

  const maxOwaspCount = Math.max(1, ...metrics.owaspEntries.map((o) => o.count));
  const maxCategoryCount = Math.max(1, ...metrics.categoryEntries.map(([, v]) => v));

  return (
    <div className="space-y-5">
      {/* 1. Command Center Header */}
      <section className="bg-[#0F172A] border border-slate-800/90 rounded-lg px-5 py-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-lg font-semibold tracking-tight text-slate-100 text-balance">
              Security Command Center
            </h1>
            <span className="text-xs text-slate-500">·</span>
            <span className="text-xs font-mono text-cyan-400/90 tabular-nums">
              {metrics.totalAssessments} Assessments · {metrics.totalFindings} Findings · {scopedScans.length} Scans
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Live vulnerability posture, CVSS 4.0 risk distribution, OWASP mappings, and scanner telemetry directly from SQLite.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <label className="sr-only" htmlFor="overview-assessment-filter">
            Filter command center by assessment
          </label>
          <select
            id="overview-assessment-filter"
            value={selectedAssessmentId}
            onChange={(e) => setSelectedAssessmentId(e.target.value)}
            className="h-8 px-2.5 text-xs bg-[#070B14] border border-slate-700/90 hover:border-slate-600 rounded-md text-slate-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
          >
            <option value="ALL">All Assessments ({assessments.length})</option>
            {assessments.map((a) => (
              <option key={a.id} value={a.id}>
                {a.id} — {a.name}
              </option>
            ))}
          </select>

          {canMutate && (
            <button
              type="button"
              onClick={() => onNavigate('sast')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800/80 hover:bg-slate-800 text-slate-200 border border-slate-700/80 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
            >
              <Play className="w-3.5 h-3.5 text-cyan-400" />
              Run SAST
            </button>
          )}

          {canMutate && (
            <button
              type="button"
              onClick={() => onNavigate('findings')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800/80 hover:bg-slate-800 text-slate-200 border border-slate-700/80 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
            >
              <Plus className="w-3.5 h-3.5 text-cyan-400" />
              Log Finding
            </button>
          )}

          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <FileCheck2 className="w-3.5 h-3.5" />
            Generate Report
          </button>
        </div>
      </section>

      {/* 2. Compact, Equal-Height Premium KPI Strip */}
      <section aria-label="Key Security Metrics" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5">
        {kpiCards.map((card) => (
          <button
            key={card.label}
            type="button"
            onClick={() => onNavigate(card.nav)}
            className="group text-left bg-[#0F172A] border border-slate-800/90 hover:border-cyan-500/40 rounded-lg p-4 flex flex-col justify-between transition-colors duration-150 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
          >
            <div className="flex items-center justify-between gap-2 w-full">
              <span className="text-xs font-medium text-slate-400 group-hover:text-slate-300 transition-colors">
                {card.label}
              </span>
              <ArrowRight className="w-3.5 h-3.5 text-slate-600 group-hover:text-cyan-400 group-hover:translate-x-0.5 transition-all shrink-0" />
            </div>
            <div className={`text-2xl font-semibold font-mono tabular-nums mt-2.5 ${card.accent}`}>
              {card.value}
            </div>
            <div className="text-[11px] text-slate-400 mt-1.5 truncate w-full">{card.sub}</div>
          </button>
        ))}
      </section>

      {/* 3 & 4. Security Posture + Interactive Severity / Category Visualization */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* 3. Security Posture Visualization */}
        <div className="lg:col-span-5 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col justify-between h-full">
          <div>
            <div className="flex items-start justify-between gap-3 mb-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Security Posture & Exposure</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Computed from real remediation ratio & open CVSS 4.0 severity
                </p>
              </div>
              <span className="text-[11px] font-mono text-slate-400 tabular-nums whitespace-nowrap">
                Mean Open CVSS {metrics.meanOpenCvss}
              </span>
            </div>

            <div className="flex items-center gap-6 py-2">
              {/* SVG Remediation Gauge */}
              <div className="relative w-28 h-28 shrink-0 flex items-center justify-center">
                <svg viewBox="0 0 110 110" className="w-full h-full -rotate-90" aria-hidden="true">
                  <circle
                    cx="55"
                    cy="55"
                    r={postureRadius}
                    fill="none"
                    stroke="#1E293B"
                    strokeWidth="9"
                  />
                  <circle
                    cx="55"
                    cy="55"
                    r={postureRadius}
                    fill="none"
                    stroke="#06B6D4"
                    strokeWidth="9"
                    strokeLinecap="round"
                    strokeDasharray={`${postureDash} ${postureCirc}`}
                    className="transition-all duration-300"
                  />
                </svg>
                <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                  <span className="text-xl font-semibold font-mono tabular-nums text-slate-100">
                    {metrics.remediatedPct}%
                  </span>
                  <span className="text-[10px] text-slate-400">Remediated</span>
                </div>
              </div>

              <div className="flex-1 min-w-0 divide-y divide-slate-800/70 text-xs">
                <div className="py-2 flex items-center justify-between gap-2">
                  <span className="text-slate-400">Open Critical / High</span>
                  <span className="font-mono tabular-nums font-medium text-red-400">
                    {metrics.openCritHigh}
                  </span>
                </div>
                <div className="py-2 flex items-center justify-between gap-2">
                  <span className="text-slate-400">Open Med / Low / Info</span>
                  <span className="font-mono tabular-nums font-medium text-amber-300">
                    {metrics.openMedLowInfo}
                  </span>
                </div>
                <div className="py-2 flex items-center justify-between gap-2">
                  <span className="text-slate-400">Scope Authorization</span>
                  <span className="font-mono tabular-nums font-medium text-cyan-300">
                    {metrics.authCoveragePct}% ({metrics.authorizedAssessments}/{metrics.totalAssessments})
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Exposure Distribution Strip */}
          <div className="pt-4 mt-4 border-t border-slate-800/80">
            <div className="flex items-center justify-between text-[11px] text-slate-400 mb-2">
              <span>Finding Exposure Mix</span>
              <span className="font-mono tabular-nums">
                {metrics.openCount} Open · {metrics.fixedCount} Fixed/Retested
              </span>
            </div>
            <div className="h-2.5 w-full bg-slate-900 rounded-sm overflow-hidden flex">
              {metrics.totalFindings === 0 ? (
                <div className="h-full w-full bg-slate-800" />
              ) : (
                <>
                  {metrics.openCritHigh > 0 && (
                    <div
                      title={`Open Critical/High: ${metrics.openCritHigh}`}
                      className="h-full bg-red-500 transition-all duration-200"
                      style={{ width: `${(metrics.openCritHigh / metrics.totalFindings) * 100}%` }}
                    />
                  )}
                  {metrics.openMedLowInfo > 0 && (
                    <div
                      title={`Open Medium/Low/Info: ${metrics.openMedLowInfo}`}
                      className="h-full bg-amber-500 transition-all duration-200"
                      style={{ width: `${(metrics.openMedLowInfo / metrics.totalFindings) * 100}%` }}
                    />
                  )}
                  {metrics.fixedCount > 0 && (
                    <div
                      title={`Fixed/Retested: ${metrics.fixedCount}`}
                      className="h-full bg-cyan-500 transition-all duration-200"
                      style={{ width: `${(metrics.fixedCount / metrics.totalFindings) * 100}%` }}
                    />
                  )}
                </>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-4 mt-2.5 text-[11px] text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-xs bg-red-500" aria-hidden="true" />
                Open Crit/High
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-xs bg-amber-500" aria-hidden="true" />
                Open Med/Low
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-xs bg-cyan-500" aria-hidden="true" />
                Fixed / Retested
              </span>
            </div>
          </div>
        </div>

        {/* 4. Interactive Severity & Weakness Distribution */}
        <div className="lg:col-span-7 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col justify-between h-full">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                {chartTab === 'severity' ? 'Vulnerability Severity Distribution' : 'Weakness Category Breakdown'}
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                {chartTab === 'severity'
                  ? 'Hover or select a CVSS 4.0 tier to inspect proportional risk share'
                  : 'Primary weakness classes observed across code & passive HTTP analysis'}
              </p>
            </div>

            <div className="inline-flex items-center p-0.5 bg-[#070B14] border border-slate-800 rounded-md">
              <button
                type="button"
                onClick={() => setChartTab('severity')}
                className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-colors cursor-pointer whitespace-nowrap ${
                  chartTab === 'severity'
                    ? 'bg-slate-800 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                CVSS 4.0 Severity
              </button>
              <button
                type="button"
                onClick={() => setChartTab('category')}
                className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-colors cursor-pointer whitespace-nowrap ${
                  chartTab === 'category'
                    ? 'bg-slate-800 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Weakness Class
              </button>
            </div>
          </div>

          {chartTab === 'severity' ? (
            <div className="grid grid-cols-1 md:grid-cols-12 gap-5 items-center my-auto">
              {/* Interactive SVG Donut */}
              <div className="md:col-span-5 flex flex-col items-center justify-center relative">
                <div className="relative w-36 h-36 flex items-center justify-center">
                  <svg viewBox="0 0 140 140" className="w-full h-full -rotate-90" role="img" aria-label="CVSS Severity Donut">
                    <circle cx="70" cy="70" r={donutRadius} fill="none" stroke="#1E293B" strokeWidth="14" />
                    {metrics.totalFindings > 0 &&
                      donutSegments.map((seg) =>
                        seg.count > 0 ? (
                          <circle
                            key={seg.sev}
                            cx="70"
                            cy="70"
                            r={donutRadius}
                            fill="none"
                            stroke={SEVERITY_COLOR[seg.sev]}
                            strokeWidth={hoveredSeverity === seg.sev ? '17' : '14'}
                            strokeDasharray={`${seg.dash} ${donutCirc}`}
                            strokeDashoffset={seg.offset}
                            onMouseEnter={() => setHoveredSeverity(seg.sev)}
                            onMouseLeave={() => setHoveredSeverity(null)}
                            onClick={() => onNavigate('findings')}
                            className="cursor-pointer transition-all duration-150"
                          />
                        ) : null
                      )}
                  </svg>
                  <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none text-center px-3">
                    <span className="text-xl font-semibold font-mono tabular-nums text-slate-100">
                      {activeSeverityInspect ? activeSeverityInspect.count : metrics.totalFindings}
                    </span>
                    <span className="text-[11px] text-slate-400 truncate max-w-[92px]">
                      {activeSeverityInspect
                        ? `${activeSeverityInspect.sev} (${activeSeverityInspect.pct}%)`
                        : 'Total Findings'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Interactive Severity Bars */}
              <div className="md:col-span-7 space-y-2.5">
                {SEVERITY_ORDER.map((sev) => {
                  const count = metrics.severityCounts[sev] || 0;
                  const pct = metrics.totalFindings > 0 ? Math.round((count / metrics.totalFindings) * 100) : 0;
                  const isHighlighted = hoveredSeverity === sev;
                  return (
                    <button
                      key={sev}
                      type="button"
                      onMouseEnter={() => setHoveredSeverity(sev)}
                      onMouseLeave={() => setHoveredSeverity(null)}
                      onFocus={() => setHoveredSeverity(sev)}
                      onBlur={() => setHoveredSeverity(null)}
                      onClick={() => onNavigate('findings')}
                      className={`w-full text-left px-2.5 py-1.5 rounded-md transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                        isHighlighted ? 'bg-slate-800/70' : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className={`font-medium ${SEVERITY_TEXT[sev]}`}>{sev}</span>
                        <span className="font-mono tabular-nums text-slate-300">
                          {count} <span className="text-slate-500">({pct}%)</span>
                        </span>
                      </div>
                      <div className="h-1.5 w-full bg-slate-900 rounded-sm overflow-hidden">
                        <div
                          className="h-full transition-all duration-200"
                          style={{
                            width: `${count > 0 ? Math.max(4, pct) : 0}%`,
                            backgroundColor: SEVERITY_COLOR[sev],
                          }}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="space-y-3 my-auto">
              {metrics.categoryEntries.length === 0 ? (
                <p className="text-xs text-slate-500 py-8 text-center">No categorized findings yet.</p>
              ) : (
                metrics.categoryEntries.map(([cat, count]) => {
                  const pct = Math.round((count / maxCategoryCount) * 100);
                  const maxCvss = metrics.categoryMaxCvss[cat] ?? 0;
                  const hovered = hoveredCategory === cat;
                  return (
                    <div
                      key={cat}
                      onMouseEnter={() => setHoveredCategory(cat)}
                      onMouseLeave={() => setHoveredCategory(null)}
                      className={`px-2.5 py-1.5 rounded-md transition-colors ${
                        hovered ? 'bg-slate-800/60' : ''
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="text-slate-200 font-medium truncate max-w-[65%]">{cat}</span>
                        <span className="font-mono tabular-nums text-slate-400">
                          {hovered ? `Peak CVSS ${maxCvss.toFixed(1)} · ` : ''}
                          <span className="text-slate-200">{count}</span>
                        </span>
                      </div>
                      <div className="h-2 w-full bg-slate-900 rounded-sm overflow-hidden">
                        <div
                          className="h-full bg-cyan-500 transition-all duration-200"
                          style={{ width: `${Math.max(4, pct)}%` }}
                        />
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          )}
        </div>
      </section>

      {/* 6 & 7. Remediation Progress Visualization + OWASP Distribution */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* 6. Remediation Progress Visualization */}
        <div className="lg:col-span-6 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col justify-between h-full">
          <div>
            <div className="flex items-start justify-between gap-3 mb-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Remediation Progress</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Validation & retest lifecycle state across indexed findings
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('findings')}
                className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer whitespace-nowrap"
              >
                Triage Queue
              </button>
            </div>

            {/* Segmented Pipeline Bar */}
            <div className="h-3 w-full bg-slate-900 rounded-sm overflow-hidden flex mb-4">
              {metrics.totalFindings === 0 ? (
                <div className="w-full h-full bg-slate-800" />
              ) : (
                metrics.stageEntries.map(([stage, count]) => (
                  <div
                    key={stage}
                    title={`${stage}: ${count}`}
                    onMouseEnter={() => setHoveredStage(stage)}
                    onMouseLeave={() => setHoveredStage(null)}
                    className="h-full transition-all duration-200 cursor-pointer"
                    style={{
                      width: `${(count / metrics.totalFindings) * 100}%`,
                      backgroundColor: VALIDATION_COLOR[stage] || '#38BDF8',
                      opacity: hoveredStage && hoveredStage !== stage ? 0.45 : 1,
                    }}
                  />
                ))
              )}
            </div>

            {metrics.stageEntries.length === 0 ? (
              <p className="text-xs text-slate-500 py-6">No finding lifecycle telemetry recorded yet.</p>
            ) : (
              <div className="divide-y divide-slate-800/70">
                {metrics.stageEntries.map(([stage, count]) => {
                  const pct = metrics.totalFindings > 0 ? Math.round((count / metrics.totalFindings) * 100) : 0;
                  return (
                    <div
                      key={stage}
                      onMouseEnter={() => setHoveredStage(stage)}
                      onMouseLeave={() => setHoveredStage(null)}
                      className={`py-2.5 px-2 rounded-sm flex items-center justify-between gap-3 text-xs transition-colors ${
                        hoveredStage === stage ? 'bg-slate-800/50' : ''
                      }`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span
                          className="w-2.5 h-2.5 rounded-xs shrink-0"
                          style={{ backgroundColor: VALIDATION_COLOR[stage] || '#38BDF8' }}
                          aria-hidden="true"
                        />
                        <span className="text-slate-200 font-medium truncate">{stage}</span>
                      </div>
                      <div className="flex items-center gap-4 shrink-0 font-mono tabular-nums">
                        <span className="text-slate-400">{pct}%</span>
                        <span className="text-slate-100 w-8 text-right">{count}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="pt-3 mt-3 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400">
            <span>Verified Remediated</span>
            <span className="font-mono tabular-nums text-emerald-400">
              {metrics.fixedCount} / {metrics.totalFindings} findings
            </span>
          </div>
        </div>

        {/* 7. Polished OWASP Distribution Panel */}
        <div className="lg:col-span-6 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col justify-between h-full">
          <div>
            <div className="flex items-start justify-between gap-3 mb-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">OWASP Risk Distribution</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Mappings across OWASP Top 10:2025 & API Security Top 10:2023
                </p>
              </div>
              <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                {metrics.owaspEntries.length} Categories
              </span>
            </div>

            {metrics.owaspEntries.length === 0 ? (
              <p className="text-xs text-slate-500 py-8">No OWASP category mappings recorded yet.</p>
            ) : (
              <div className="space-y-3">
                {metrics.owaspEntries.map((item) => {
                  const pct = Math.round((item.count / maxOwaspCount) * 100);
                  const share = metrics.totalFindings > 0 ? Math.round((item.count / metrics.totalFindings) * 100) : 0;
                  const active = hoveredOwasp === item.code;
                  return (
                    <div
                      key={item.code}
                      onMouseEnter={() => setHoveredOwasp(item.code)}
                      onMouseLeave={() => setHoveredOwasp(null)}
                      className={`px-2.5 py-1.5 rounded-md transition-colors ${
                        active ? 'bg-slate-800/60' : ''
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs mb-1">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="font-mono text-cyan-400 shrink-0">{item.code}</span>
                          <span className="text-slate-400" aria-hidden="true">·</span>
                          <span className="text-slate-200 truncate">{item.name}</span>
                        </div>
                        <span className="font-mono tabular-nums text-slate-300 shrink-0">
                          {active ? `Peak ${item.maxCvss.toFixed(1)} · ` : ''}
                          {item.count} <span className="text-slate-500">({share}%)</span>
                        </span>
                      </div>
                      <div className="h-1.5 w-full bg-slate-900 rounded-sm overflow-hidden">
                        <div
                          className="h-full bg-cyan-500/85 transition-all duration-200"
                          style={{ width: `${Math.max(4, pct)}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="pt-3 mt-3 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400">
            <span>CWE-to-OWASP Normalization</span>
            <span className="font-mono text-slate-300">2025 Standard</span>
          </div>
        </div>
      </section>

      {/* 8 & 9. Recent Assessments Table + Real Scanner Execution Status */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* 9. Highly Readable Recent Assessments Table */}
        <div className="lg:col-span-7 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col justify-between h-full">
          <div>
            <div className="flex items-center justify-between gap-3 mb-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Recent Assessments</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Scope authorization, target endpoints, and peak CVSS exposure
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('assessments')}
                className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer whitespace-nowrap"
              >
                Manage All
              </button>
            </div>

            {assessmentRows.length === 0 ? (
              <p className="text-xs text-slate-500 py-8">No assessments registered yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2 pr-3 font-medium">Assessment</th>
                      <th className="py-2 pr-3 font-medium">Target</th>
                      <th className="py-2 pr-3 font-medium">Status</th>
                      <th className="py-2 pr-3 text-right font-medium">Open / Total</th>
                      <th className="py-2 pr-3 text-right font-medium">Peak CVSS</th>
                      <th className="py-2 text-right font-medium">Expires</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {assessmentRows.map(({ assessment: a, stats }) => {
                      const st = statusIconAndClass(a.authorization_status);
                      return (
                        <tr
                          key={a.id}
                          onClick={() => onNavigate('assessments')}
                          className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                        >
                          <td className="py-2.5 pr-3">
                            <div className="font-medium text-slate-100 truncate max-w-[190px]">{a.name}</div>
                            <div className="text-[11px] font-mono text-slate-500">{a.id}</div>
                          </td>
                          <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300 truncate max-w-[170px]">
                            {a.target_url}
                          </td>
                          <td className="py-2.5 pr-3 whitespace-nowrap">
                            <span className={`inline-flex items-center gap-1.5 ${st.textClass}`}>
                              {st.icon}
                              <span>{st.label}</span>
                            </span>
                          </td>
                          <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-slate-200">
                            {stats.open} <span className="text-slate-500">/ {stats.total}</span>
                          </td>
                          <td
                            className={`py-2.5 pr-3 text-right font-mono tabular-nums font-medium ${
                              stats.total > 0 ? SEVERITY_TEXT[stats.maxSev] : 'text-slate-500'
                            }`}
                          >
                            {stats.total > 0 ? stats.maxCvss.toFixed(1) : '0.0'}
                          </td>
                          <td className="py-2.5 text-right font-mono tabular-nums text-slate-400 whitespace-nowrap">
                            {formatDateShort(a.expires_at)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        {/* 8. Real Scanner Execution Status & Toolchain Readiness */}
        <div className="lg:col-span-5 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col justify-between h-full">
          <div>
            <div className="flex items-center justify-between gap-3 mb-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Scanner Executions</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Real scan job ledger & installed CLI engine readiness
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('history')}
                className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer whitespace-nowrap"
              >
                Scan History
              </button>
            </div>

            {doctor && (
              <div className="mb-3 pb-3 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                <span className="inline-flex items-center gap-1.5 text-slate-300">
                  <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                  <span>
                    Core Runtime: {installedTools.installed}/{installedTools.total} CLI tools installed
                  </span>
                </span>
                <span className="text-slate-500">
                  Built-in AST SAST · Passive HTTP · Manifest Parser active
                </span>
              </div>
            )}

            {scopedScans.length === 0 ? (
              <p className="text-xs text-slate-500 py-8">No scan executions recorded for this selection yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2 pr-2 font-medium">Scanner</th>
                      <th className="py-2 pr-2 font-medium">Mode</th>
                      <th className="py-2 pr-2 font-medium">Status</th>
                      <th className="py-2 text-right font-medium">Hits</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {scopedScans.slice(0, 6).map((job) => {
                      const st = statusIconAndClass(job.status);
                      return (
                        <tr key={job.id} className="hover:bg-slate-800/40 transition-colors">
                          <td className="py-2 pr-2">
                            <div className="text-slate-200 font-medium truncate max-w-[140px]">{job.scanner}</div>
                            <div className="text-[11px] font-mono text-slate-500">
                              {formatDateShort(job.started_at)}
                            </div>
                          </td>
                          <td className="py-2 pr-2 font-mono text-[11px] text-slate-400">
                            {job.scan_mode || 'scan'}
                          </td>
                          <td className="py-2 pr-2 whitespace-nowrap">
                            <span className={`inline-flex items-center gap-1.5 ${st.textClass}`}>
                              {st.icon}
                              <span>{st.label}</span>
                            </span>
                          </td>
                          <td className="py-2 text-right font-mono tabular-nums text-slate-200">
                            {job.findings_count}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {installedTools.externalMissing.length > 0 && (
            <div className="pt-3 mt-3 border-t border-slate-800/80 text-[11px] text-slate-500 truncate">
              Not installed in container: {installedTools.externalMissing.join(', ')}
            </div>
          )}
        </div>
      </section>

      {/* 5 & 10. Assessment Activity Timeline + Security Activity Feed */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* 5. Assessment Activity Timeline */}
        <div className="lg:col-span-6 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col justify-between h-full">
          <div>
            <div className="flex items-center justify-between gap-3 mb-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Assessment & Scan Timeline</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Chronological milestones from assessment registration, authorization & scans
                </p>
              </div>
              <FolderGit2 className="w-4 h-4 text-slate-500 shrink-0" />
            </div>

            {timelineEvents.length === 0 ? (
              <p className="text-xs text-slate-500 py-6">No timeline milestones recorded yet.</p>
            ) : (
              <div className="relative pl-5 space-y-4 before:content-[''] before:absolute before:left-[7px] before:top-1.5 before:bottom-1.5 before:w-px before:bg-slate-800">
                {timelineEvents.map((ev) => (
                  <div key={ev.id} className="relative">
                    <span
                      className={`absolute -left-5 top-1.5 w-2.5 h-2.5 rounded-full border-2 border-[#0F172A] ${
                        ev.kind === 'auth'
                          ? 'bg-emerald-400'
                          : ev.kind === 'scan'
                          ? 'bg-cyan-400'
                          : 'bg-slate-400'
                      }`}
                      aria-hidden="true"
                    />
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span className="text-xs font-medium text-slate-200">{ev.title}</span>
                      <span className="text-[11px] font-mono tabular-nums text-slate-500">
                        {formatDateTimeCompact(ev.timestamp)}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-0.5 truncate">{ev.detail}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* 10. Clean & Useful Security Activity Feed */}
        <div className="lg:col-span-6 bg-[#0F172A] border border-slate-800/90 rounded-lg p-5 flex flex-col justify-between h-full">
          <div>
            <div className="flex items-center justify-between gap-3 mb-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Security Activity Feed</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Recent authentication, authorization, scan & evidence audit log events
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('logs')}
                className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer whitespace-nowrap"
              >
                Full Audit Logs
              </button>
            </div>

            {scopedAuditLogs.length === 0 ? (
              <p className="text-xs text-slate-500 py-6">
                {selectedAssessmentId === 'ALL'
                  ? 'No audit events recorded yet.'
                  : `No audit events recorded for ${selectedAssessmentId} yet.`}
              </p>
            ) : (
              <div className="divide-y divide-slate-800/70">
                {scopedAuditLogs.slice(0, 7).map((log) => (
                  <div key={log.id} className="py-2.5 flex items-start justify-between gap-3 text-xs">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Lock className="w-3 h-3 text-cyan-400 shrink-0" />
                        <span className="font-mono text-[11px] font-medium text-slate-200">{log.action}</span>
                        <span className="text-slate-600">·</span>
                        <span className="text-slate-300">{log.actor}</span>
                        <span className="text-slate-500">({log.actor_role})</span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-0.5 truncate">
                        {log.details || `${log.resource_type} ${log.resource_id}`}
                      </p>
                    </div>
                    <div className="text-right shrink-0">
                      <div className="text-[11px] font-mono tabular-nums text-slate-400">
                        {formatDateTimeCompact(log.created_at)}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500">{log.ip_address}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
};
