import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

export const CLOSED_FINDING_STATUSES = new Set(['Fixed', 'Retested', 'False Positive', 'Accepted Risk']);

export function isLabAssessment(asmOrId?: { id?: string; exposure_context?: string } | string | null): boolean {
  if (!asmOrId) return false;
  if (typeof asmOrId === 'string') return asmOrId.startsWith('ASM-LAB-');
  return Boolean((asmOrId.id && asmOrId.id.startsWith('ASM-LAB-')) || asmOrId.exposure_context === 'Isolated Lab');
}

export const ALL_LIFECYCLE_STATUSES = [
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
] as const;

export interface FindingRow {
  id: string;
  assessment_id: string;
  scan_job_id: string;
  fingerprint: string;
  title: string;
  category: string;
  description: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
  cvss_version: string;
  cvss_score: number;
  cvss_vector: string;
  scoring_rationale: string;
  cwe_id: string;
  cwe_name: string;
  owasp_id: string;
  owasp_name: string;
  owasp_version: string;
  affected_location: string;
  affected_parameter: string;
  evidence_summary: string;
  impact: string;
  remediation: string;
  reproduction_steps: string;
  references_json: string;
  discovery_source: string;
  confidence: string;
  validation_status: string;
  retest_status: string;
  assigned_to: string;
  due_date: string;
  remediation_notes: string;
  retest_requested_by: string;
  retest_requested_at: string;
  retest_result: string;
  verified_by: string;
  verified_at: string;
  risk_acceptance_reason: string;
  risk_accepted_by: string;
  risk_accepted_at: string;
  created_at: string;
  updated_at: string;
}

export interface AssessmentRow {
  id: string;
  name: string;
  target_name: string;
  target_url: string;
  target_owner: string;
  authorization_status: string;
  status: string;
  methodology: string;
  assessor: string;
  authorized_by: string;
  authorized_at: string;
  expires_at: string;
  testing_window: string;
  permitted_methods: string;
  asset_criticality: string;
  exposure_context: string;
  created_at: string;
  updated_at: string;
}

export interface ScanJobRow {
  id: string;
  assessment_id: string;
  scanner: string;
  scanner_version: string;
  scan_mode: string;
  target: string;
  status: string;
  findings_count: number;
  summary_json: string;
  raw_output_path: string;
  error_message: string;
  started_at: string;
  finished_at: string;
}

export interface DoctorTool {
  name: string;
  installed: boolean;
  path: string;
  version: string;
}

export interface DoctorPayload {
  python: string;
  platform: string;
  database: string;
  tools: DoctorTool[];
}

// ---------------------------------------------------------------------------
// MODULE 1: Risk Intelligence Engine (Explainable, Real Signals Only)
// ---------------------------------------------------------------------------

export function buildRiskIntelligence(db: DatabaseSync, assessmentId?: string, allowedOrgIds?: string[]) {
  const allAssessments = (
    assessmentId
      ? db.prepare('SELECT * FROM assessments WHERE id = ?').all(assessmentId)
      : db.prepare('SELECT * FROM assessments').all()
  ) as unknown as (AssessmentRow & { organization_id?: string })[];
  const assessments = allowedOrgIds
    ? allAssessments.filter((a) => allowedOrgIds.includes(a.organization_id || 'ORG-DEFAULT'))
    : allAssessments;
  const asmMap = new Map(assessments.map((a) => [a.id, a]));
  const allowedAsmIds = new Set(assessments.map((a) => a.id));

  const allFindings = (
    assessmentId
      ? db.prepare('SELECT * FROM findings WHERE assessment_id = ?').all(assessmentId)
      : db.prepare('SELECT * FROM findings').all()
  ) as unknown as FindingRow[];
  const findings = allFindings.filter((f) => allowedAsmIds.has(f.assessment_id));

  const allDepCves = (
    assessmentId
      ? db.prepare("SELECT assessment_id, package_name, vuln_id, severity FROM dependencies WHERE assessment_id = ? AND vuln_id != ''").all(assessmentId)
      : db.prepare("SELECT assessment_id, package_name, vuln_id, severity FROM dependencies WHERE vuln_id != ''").all()
  ) as Array<{ assessment_id: string; package_name: string; vuln_id: string; severity: string }>;
  const depCves = allDepCves.filter((d) => allowedAsmIds.has(d.assessment_id));

  const depByAsm = new Map<string, number>();
  for (const d of depCves) {
    depByAsm.set(d.assessment_id, (depByAsm.get(d.assessment_id) || 0) + 1);
  }

  const pipAuditInstalled = db
    .prepare("SELECT COUNT(*) AS cnt FROM scan_jobs WHERE scanner = 'pip-audit' AND status != 'unavailable'")
    .get() as { cnt: number };

  const criticalityPoints: Record<string, number> = {
    Critical: 15,
    High: 11,
    Medium: 7,
    Low: 3,
  };
  const exposurePoints: Record<string, number> = {
    'Internet-Facing': 10,
    'Partner API': 7,
    Internal: 4,
    'Isolated Lab': 1,
  };

  const cweMap = new Map<
    string,
    {
      cwe_id: string;
      cwe_name: string;
      owasp_id: string;
      count: number;
      openCount: number;
      maxCvss: number;
      assessmentsAffected: Set<string>;
      findingIds: string[];
    }
  >();
  const owaspMap = new Map<string, { owasp_id: string; owasp_name: string; count: number; openCount: number; maxCvss: number }>();

  let configuredCriticalityCount = 0;
  let configuredExposureCount = 0;

  const prioritized = findings.map((f) => {
    const asm = asmMap.get(f.assessment_id);
    const isClosed = CLOSED_FINDING_STATUSES.has(f.validation_status);

    const cvssContrib = Number(((Number(f.cvss_score || 0) / 10) * 55).toFixed(1));
    let lifecycleContrib = 0;
    let lifecycleReason = `Closed/mitigated (${f.validation_status})`;
    if (!isClosed) {
      if (['Confirmed', 'Remediation Required', 'In Progress', 'Assigned', 'Retest Requested'].includes(f.validation_status)) {
        lifecycleContrib = 20;
        lifecycleReason = `Active unfixed finding (${f.validation_status})`;
      } else {
        lifecycleContrib = 15;
        lifecycleReason = `Pending validation (${f.validation_status})`;
      }
    }

    const critVal = asm?.asset_criticality || '';
    const critContrib = !isClosed && critVal && criticalityPoints[critVal] ? criticalityPoints[critVal] : 0;
    if (critVal) configuredCriticalityCount += 1;

    const expVal = asm?.exposure_context || '';
    const expContrib = !isClosed && expVal && exposurePoints[expVal] ? exposurePoints[expVal] : 0;
    if (expVal) configuredExposureCount += 1;

    const rawScore = isClosed ? 0 : Math.min(100, Number((cvssContrib + lifecycleContrib + critContrib + expContrib).toFixed(1)));

    let priorityTier: string;
    if (isClosed) {
      priorityTier = 'Closed / Mitigated';
    } else if (rawScore >= 65 || f.severity === 'Critical') {
      priorityTier = 'P1 - Critical Action';
    } else if (rawScore >= 45 || f.severity === 'High') {
      priorityTier = 'P2 - High Priority';
    } else if (rawScore >= 25 || f.severity === 'Medium') {
      priorityTier = 'P3 - Scheduled';
    } else {
      priorityTier = 'P4 - Monitored';
    }

    const signals = [
      {
        signal: 'CVSS 4.0 Severity',
        available: true,
        value: `${Number(f.cvss_score).toFixed(1)} (${f.severity})`,
        points: isClosed ? 0 : cvssContrib,
        explanation: `FIRST CVSS 4.0 score weighted at ${cvssContrib} pts${isClosed ? ' (suppressed because finding is closed)' : ''}`,
      },
      {
        signal: 'Lifecycle State',
        available: true,
        value: f.validation_status,
        points: lifecycleContrib,
        explanation: lifecycleReason,
      },
      {
        signal: 'Asset Criticality',
        available: Boolean(critVal),
        value: critVal || 'Unavailable (not configured)',
        points: critContrib,
        explanation: critVal
          ? `Configured on ${f.assessment_id} (+${critContrib} pts)`
          : 'Not configured on assessment; 0 points assumed',
      },
      {
        signal: 'Exposure Context',
        available: Boolean(expVal),
        value: expVal || 'Unavailable (not configured)',
        points: expContrib,
        explanation: expVal
          ? `Configured as ${expVal} (+${expContrib} pts)`
          : 'Not configured on assessment; 0 points assumed',
      },
      {
        signal: 'Dependency CVE Reachability',
        available: (depByAsm.get(f.assessment_id) || 0) > 0,
        value:
          (depByAsm.get(f.assessment_id) || 0) > 0
            ? `${depByAsm.get(f.assessment_id)} package advisory(ies)`
            : 'Unavailable (no active CVE advisories)',
        points: 0,
        explanation:
          (depByAsm.get(f.assessment_id) || 0) > 0
            ? 'Linked dependency advisories exist on target assessment'
            : 'No verified CVE advisories recorded for this assessment',
      },
      {
        signal: 'EPSS & CISA KEV / Exploit Intel',
        available: false,
        value: 'Unavailable (offline environment)',
        points: 0,
        explanation: 'External EPSS percentile and CISA KEV catalog feeds are not configured',
      },
    ];

    // CWE Correlation
    const curCwe = cweMap.get(f.cwe_id);
    if (curCwe) {
      curCwe.count += 1;
      if (!isClosed) curCwe.openCount += 1;
      curCwe.maxCvss = Math.max(curCwe.maxCvss, f.cvss_score);
      curCwe.assessmentsAffected.add(f.assessment_id);
      curCwe.findingIds.push(f.id);
    } else {
      cweMap.set(f.cwe_id, {
        cwe_id: f.cwe_id,
        cwe_name: f.cwe_name,
        owasp_id: f.owasp_id,
        count: 1,
        openCount: isClosed ? 0 : 1,
        maxCvss: f.cvss_score,
        assessmentsAffected: new Set([f.assessment_id]),
        findingIds: [f.id],
      });
    }

    // OWASP Mapping
    const curOwasp = owaspMap.get(f.owasp_id);
    if (curOwasp) {
      curOwasp.count += 1;
      if (!isClosed) curOwasp.openCount += 1;
      curOwasp.maxCvss = Math.max(curOwasp.maxCvss, f.cvss_score);
    } else {
      owaspMap.set(f.owasp_id, {
        owasp_id: f.owasp_id,
        owasp_name: f.owasp_name,
        count: 1,
        openCount: isClosed ? 0 : 1,
        maxCvss: f.cvss_score,
      });
    }

    return {
      ...f,
      is_lab: isLabAssessment(asm || f.assessment_id),
      assessment_name: asm?.name || f.assessment_id,
      target_name: asm?.target_name || '',
      target_url: asm?.target_url || '',
      asset_criticality: critVal || 'Unavailable',
      exposure_context: expVal || 'Unavailable',
      priority_score: rawScore,
      priority_tier: priorityTier,
      signals,
      priority_explanation: `${priorityTier} (score ${rawScore}/100): ${signals
        .filter((s) => s.points > 0)
        .map((s) => `${s.signal}=${s.value} (+${s.points})`)
        .join(', ') || 'Mitigated/Closed lifecycle state'}`,
    };
  });

  prioritized.sort((a, b) => b.priority_score - a.priority_score || b.cvss_score - a.cvss_score);

  const criticalQueue = prioritized.filter((f) => !CLOSED_FINDING_STATUSES.has(f.validation_status) && (f.priority_tier.startsWith('P1') || f.severity === 'Critical'));
  const highQueue = prioritized.filter((f) => !CLOSED_FINDING_STATUSES.has(f.validation_status) && !criticalQueue.includes(f) && (f.priority_tier.startsWith('P2') || f.severity === 'High'));

  return {
    summary: {
      totalFindings: prioritized.length,
      activeRiskCount: prioritized.filter((f) => !CLOSED_FINDING_STATUSES.has(f.validation_status)).length,
      p1Count: prioritized.filter((f) => f.priority_tier === 'P1 - Critical Action').length,
      p2Count: prioritized.filter((f) => f.priority_tier === 'P2 - High Priority').length,
      p3Count: prioritized.filter((f) => f.priority_tier === 'P3 - Scheduled').length,
      p4Count: prioritized.filter((f) => f.priority_tier === 'P4 - Monitored').length,
      closedCount: prioritized.filter((f) => f.priority_tier === 'Closed / Mitigated').length,
    },
    signalAvailability: [
      { name: 'FIRST CVSS 4.0 Vector & Score', available: true, source: 'SQLite findings (authoritative server calculation)' },
      { name: 'Finding Lifecycle & Validation State', available: true, source: 'SQLite findings.validation_status' },
      {
        name: 'Asset Criticality Context',
        available: configuredCriticalityCount > 0,
        source: configuredCriticalityCount > 0 ? 'Configured per assessment in SQLite' : 'Not Configured on assessments (set in Assessments & Scope)',
      },
      {
        name: 'Exposure Context',
        available: configuredExposureCount > 0,
        source: configuredExposureCount > 0 ? 'Configured per assessment in SQLite' : 'Not Configured on assessments (set in Assessments & Scope)',
      },
      {
        name: 'Dependency CVE Reachability',
        available: pipAuditInstalled.cnt > 0 || depCves.length > 0,
        source: depCves.length > 0 ? 'SQLite dependencies CVE inventory' : 'Not Available (pip-audit not installed; manifest inventory only)',
      },
      { name: 'EPSS Score', available: false, source: 'Not Configured (no external FIRST EPSS feed configured)' },
      { name: 'CISA KEV Catalog', available: false, source: 'Not Configured (no external CISA KEV feed configured)' },
      { name: 'Public Exploit Intelligence', available: false, source: 'Not Configured (no external exploit feed configured)' },
    ],
    prioritizedFindings: prioritized,
    criticalQueue,
    highQueue,
    cweCorrelations: Array.from(cweMap.values())
      .map((c) => ({ ...c, assessmentsAffected: Array.from(c.assessmentsAffected) }))
      .sort((a, b) => b.openCount - a.openCount || b.maxCvss - a.maxCvss),
    owaspBreakdown: Array.from(owaspMap.values()).sort((a, b) => b.count - a.count),
  };
}

// ---------------------------------------------------------------------------
// MODULE 2: Assessment Comparison Engine (Deterministic Structural Identity)
// ---------------------------------------------------------------------------

function normalizeLocationExact(loc: string): string {
  return String(loc || '').trim().toLowerCase();
}

function normalizeLocationLeaf(loc: string): string {
  const clean = String(loc || '').trim().toLowerCase();
  // Extract path without scheme/host if URL, or basename if file path
  try {
    if (clean.startsWith('http://') || clean.startsWith('https://')) {
      const u = new URL(clean);
      return u.pathname.replace(/\/+$/, '') || '/';
    }
  } catch {
    // fallback to string normalization
  }
  const parts = clean.split('/').filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : clean;
}

function tier1Key(f: FindingRow): string {
  return crypto
    .createHash('sha256')
    .update(`${f.cwe_id.toUpperCase()}|${normalizeLocationExact(f.affected_location)}|${(f.affected_parameter || '').trim().toLowerCase()}|${f.category.trim().toLowerCase()}`)
    .digest('hex')
    .slice(0, 20);
}

function tier2Key(f: FindingRow): string {
  return crypto
    .createHash('sha256')
    .update(`${f.cwe_id.toUpperCase()}|${normalizeLocationLeaf(f.affected_location)}|${(f.affected_parameter || '').trim().toLowerCase()}|${f.category.trim().toLowerCase()}`)
    .digest('hex')
    .slice(0, 20);
}

function summarizeAssessmentFindings(rows: FindingRow[]) {
  const sev: Record<string, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
  const owasp: Record<string, number> = {};
  const cwe: Record<string, number> = {};
  let cvssSum = 0;
  let maxCvss = 0;
  let fixedCount = 0;

  for (const f of rows) {
    sev[f.severity] = (sev[f.severity] || 0) + 1;
    owasp[`${f.owasp_id} ${f.owasp_name}`] = (owasp[`${f.owasp_id} ${f.owasp_name}`] || 0) + 1;
    cwe[f.cwe_id] = (cwe[f.cwe_id] || 0) + 1;
    cvssSum += Number(f.cvss_score || 0);
    maxCvss = Math.max(maxCvss, Number(f.cvss_score || 0));
    if (['Fixed', 'Retested'].includes(f.validation_status)) fixedCount += 1;
  }

  return {
    total: rows.length,
    severity: sev,
    owasp,
    cwe,
    meanCvss: rows.length > 0 ? Number((cvssSum / rows.length).toFixed(2)) : 0,
    maxCvss: Number(maxCvss.toFixed(1)),
    fixedCount,
    remediationPct: rows.length > 0 ? Math.round((fixedCount / rows.length) * 100) : 0,
  };
}

export function compareAssessments(db: DatabaseSync, baselineId: string, targetId: string, allowedOrgIds?: string[]) {
  const baselineAsm = db.prepare('SELECT * FROM assessments WHERE id = ?').get(baselineId) as unknown as (AssessmentRow & { organization_id?: string }) | undefined;
  const targetAsm = db.prepare('SELECT * FROM assessments WHERE id = ?').get(targetId) as unknown as (AssessmentRow & { organization_id?: string }) | undefined;
  if (!baselineAsm || !targetAsm) {
    return null;
  }
  if (allowedOrgIds) {
    if (!allowedOrgIds.includes(baselineAsm.organization_id || 'ORG-DEFAULT') || !allowedOrgIds.includes(targetAsm.organization_id || 'ORG-DEFAULT')) {
      return null;
    }
  }

  const baseFindings = db.prepare('SELECT * FROM findings WHERE assessment_id = ? ORDER BY cvss_score DESC').all(baselineId) as unknown as FindingRow[];
  const targFindings = db.prepare('SELECT * FROM findings WHERE assessment_id = ? ORDER BY cvss_score DESC').all(targetId) as unknown as FindingRow[];

  const matchedPairs: Array<{
    matchTier: 'Tier1_ExactLocation' | 'Tier2_CWE_Artifact_Param';
    baseline: FindingRow;
    target: FindingRow;
    cvssDelta: number;
    state: 'recurring' | 'resolved';
  }> = [];

  const matchedBaseIds = new Set<string>();
  const matchedTargIds = new Set<string>();

  // Pass 1: Exact structural key (CWE + exact affected_location + parameter + category)
  for (const bf of baseFindings) {
    const bKey = tier1Key(bf);
    const match = targFindings.find((tf) => !matchedTargIds.has(tf.id) && tier1Key(tf) === bKey);
    if (match) {
      matchedBaseIds.add(bf.id);
      matchedTargIds.add(match.id);
      const isResolvedInTarget = ['Fixed', 'Retested'].includes(match.validation_status) && !['Fixed', 'Retested'].includes(bf.validation_status);
      matchedPairs.push({
        matchTier: 'Tier1_ExactLocation',
        baseline: bf,
        target: match,
        cvssDelta: Number((match.cvss_score - bf.cvss_score).toFixed(1)),
        state: isResolvedInTarget ? 'resolved' : 'recurring',
      });
    }
  }

  // Pass 2: Normalized route/leaf key (CWE + normalized path leaf + parameter + category)
  for (const bf of baseFindings) {
    if (matchedBaseIds.has(bf.id)) continue;
    const bKey = tier2Key(bf);
    const match = targFindings.find((tf) => !matchedTargIds.has(tf.id) && tier2Key(tf) === bKey);
    if (match) {
      matchedBaseIds.add(bf.id);
      matchedTargIds.add(match.id);
      const isResolvedInTarget = ['Fixed', 'Retested'].includes(match.validation_status) && !['Fixed', 'Retested'].includes(bf.validation_status);
      matchedPairs.push({
        matchTier: 'Tier2_CWE_Artifact_Param',
        baseline: bf,
        target: match,
        cvssDelta: Number((match.cvss_score - bf.cvss_score).toFixed(1)),
        state: isResolvedInTarget ? 'resolved' : 'recurring',
      });
    }
  }

  const newlyDiscovered = targFindings.filter((tf) => !matchedTargIds.has(tf.id));
  const eliminatedFromTarget = baseFindings.filter((bf) => !matchedBaseIds.has(bf.id));

  const resolvedFindings = [
    ...eliminatedFromTarget.map((bf) => ({
      id: bf.id,
      title: bf.title,
      severity: bf.severity,
      cvss_score: bf.cvss_score,
      cwe_id: bf.cwe_id,
      affected_location: bf.affected_location,
      resolution_basis: 'Not detected in target assessment',
    })),
    ...matchedPairs
      .filter((p) => p.state === 'resolved')
      .map((p) => ({
        id: p.target.id,
        title: p.target.title,
        severity: p.target.severity,
        cvss_score: p.target.cvss_score,
        cwe_id: p.target.cwe_id,
        affected_location: p.target.affected_location,
        resolution_basis: `Marked ${p.target.validation_status} in target assessment`,
      })),
  ];

  const recurringFindings = matchedPairs
    .filter((p) => p.state === 'recurring')
    .map((p) => ({
      baseline_id: p.baseline.id,
      target_id: p.target.id,
      title: p.target.title,
      cwe_id: p.target.cwe_id,
      baseline_severity: p.baseline.severity,
      target_severity: p.target.severity,
      baseline_cvss: p.baseline.cvss_score,
      target_cvss: p.target.cvss_score,
      cvssDelta: p.cvssDelta,
      matchTier: p.matchTier,
      affected_location: p.target.affected_location,
    }));

  const baseSum = summarizeAssessmentFindings(baseFindings);
  const targSum = summarizeAssessmentFindings(targFindings);

  const allOwasp = Array.from(new Set([...Object.keys(baseSum.owasp), ...Object.keys(targSum.owasp)]));
  const owaspDeltas = allOwasp.map((k) => ({
    category: k,
    baseline: baseSum.owasp[k] || 0,
    target: targSum.owasp[k] || 0,
    delta: (targSum.owasp[k] || 0) - (baseSum.owasp[k] || 0),
  }));

  const allCwes = Array.from(new Set([...Object.keys(baseSum.cwe), ...Object.keys(targSum.cwe)]));
  const cweDeltas = allCwes.map((k) => ({
    cwe_id: k,
    baseline: baseSum.cwe[k] || 0,
    target: targSum.cwe[k] || 0,
    delta: (targSum.cwe[k] || 0) - (baseSum.cwe[k] || 0),
  }));

  return {
    algorithm:
      'Deterministic 2-tier structural matching: Tier 1 matches SHA-256(CWE + exact affected_location + parameter + category); Tier 2 matches SHA-256(CWE + normalized path leaf + parameter + category). Findings are never classified solely by title.',
    baseline: { assessment: { ...baselineAsm, is_lab: isLabAssessment(baselineAsm) }, metrics: baseSum },
    target: { assessment: { ...targetAsm, is_lab: isLabAssessment(targetAsm) }, metrics: targSum },
    deltas: {
      totalFindings: targSum.total - baseSum.total,
      critical: targSum.severity.Critical - baseSum.severity.Critical,
      high: targSum.severity.High - baseSum.severity.High,
      medium: targSum.severity.Medium - baseSum.severity.Medium,
      low: targSum.severity.Low - baseSum.severity.Low,
      informational: targSum.severity.Informational - baseSum.severity.Informational,
      meanCvss: Number((targSum.meanCvss - baseSum.meanCvss).toFixed(2)),
      maxCvss: Number((targSum.maxCvss - baseSum.maxCvss).toFixed(1)),
      remediationPct: targSum.remediationPct - baseSum.remediationPct,
    },
    newlyDiscovered,
    resolvedFindings,
    recurringFindings,
    owaspDeltas,
    cweDeltas,
  };
}

// ---------------------------------------------------------------------------
// MODULE 3: Vulnerability Lifecycle Management Overview
// ---------------------------------------------------------------------------

export function buildLifecycleOverview(db: DatabaseSync, assessmentId?: string, allowedOrgIds?: string[]) {
  const allAssessments = db.prepare('SELECT id, organization_id FROM assessments').all() as Array<{ id: string; organization_id?: string }>;
  const allowedAsmIds = new Set(
    (allowedOrgIds ? allAssessments.filter((a) => allowedOrgIds.includes(a.organization_id || 'ORG-DEFAULT')) : allAssessments).map((a) => a.id)
  );
  const findings = (
    (assessmentId
      ? db.prepare('SELECT * FROM findings WHERE assessment_id = ? ORDER BY cvss_score DESC').all(assessmentId)
      : db.prepare('SELECT * FROM findings ORDER BY cvss_score DESC').all()) as unknown as FindingRow[]
  ).filter((f) => allowedAsmIds.has(f.assessment_id));

  const users = db.prepare('SELECT username, role FROM users ORDER BY username ASC').all() as Array<{
    username: string;
    role: string;
  }>;

  const today = new Date().toISOString().slice(0, 10);

  const overdueFindings = findings.filter(
    (f) => Boolean(f.due_date) && f.due_date < today && !CLOSED_FINDING_STATUSES.has(f.validation_status)
  );
  const awaitingValidation = findings.filter((f) =>
    ['New', 'Needs Review', 'Triaged', 'Retest Requested'].includes(f.validation_status)
  );
  const unassignedFindings = findings.filter(
    (f) => !f.assigned_to && !CLOSED_FINDING_STATUSES.has(f.validation_status)
  );
  const criticalWithoutOwner = findings.filter(
    (f) => f.severity === 'Critical' && !f.assigned_to && !CLOSED_FINDING_STATUSES.has(f.validation_status)
  );

  const stageCounts: Record<string, number> = {};
  for (const st of ALL_LIFECYCLE_STATUSES) stageCounts[st] = 0;
  for (const f of findings) stageCounts[f.validation_status] = (stageCounts[f.validation_status] || 0) + 1;

  const fixedOrRetested = findings.filter((f) => ['Fixed', 'Retested'].includes(f.validation_status)).length;

  return {
    summary: {
      totalFindings: findings.length,
      overdueCount: overdueFindings.length,
      awaitingValidationCount: awaitingValidation.length,
      unassignedCount: unassignedFindings.length,
      criticalWithoutOwnerCount: criticalWithoutOwner.length,
      remediationProgressPct: findings.length > 0 ? Math.round((fixedOrRetested / findings.length) * 100) : 0,
      stageCounts,
    },
    queues: {
      overdueFindings,
      awaitingValidation,
      unassignedFindings,
      criticalWithoutOwner,
    },
    findings,
    users,
  };
}

// ---------------------------------------------------------------------------
// MODULE 4: Scanner Intelligence Center
// ---------------------------------------------------------------------------

export function buildScannerIntelligence(db: DatabaseSync, doctor: DoctorPayload, assessmentId?: string, allowedOrgIds?: string[]) {
  const allAssessments = db.prepare('SELECT id, name, organization_id FROM assessments').all() as Array<{
    id: string;
    name: string;
    organization_id?: string;
  }>;
  const assessments = allowedOrgIds
    ? allAssessments.filter((a) => allowedOrgIds.includes(a.organization_id || 'ORG-DEFAULT'))
    : allAssessments;
  const allowedAsmIds = new Set(assessments.map((a) => a.id));

  const scans = (
    (assessmentId
      ? db.prepare('SELECT * FROM scan_jobs WHERE assessment_id = ? ORDER BY started_at DESC').all(assessmentId)
      : db.prepare('SELECT * FROM scan_jobs ORDER BY started_at DESC').all()) as unknown as ScanJobRow[]
  ).filter((s) => !s.assessment_id || allowedAsmIds.has(s.assessment_id));

  const asmNameMap = new Map(assessments.map((a) => [a.id, a.name]));

  const doctorMap = new Map(doctor.tools.map((t) => [t.name.toLowerCase(), t]));

  const enrichedScans = scans.map((s) => {
    let durationSeconds: number | null = null;
    if (s.started_at && s.finished_at) {
      const startMs = new Date(s.started_at).getTime();
      const endMs = new Date(s.finished_at).getTime();
      if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
        durationSeconds = Number(((endMs - startMs) / 1000).toFixed(2));
      }
    }
    let summaryObj: Record<string, unknown> = {};
    try {
      summaryObj = JSON.parse(s.summary_json || '{}');
    } catch {
      summaryObj = {};
    }

    const warnings: string[] = [];
    if (typeof summaryObj.note === 'string' && summaryObj.note.trim()) warnings.push(summaryObj.note.trim());
    if (s.status === 'unavailable' && s.error_message) warnings.push(s.error_message);

    return {
      ...s,
      assessment_name: asmNameMap.get(s.assessment_id) || s.assessment_id,
      duration_seconds: durationSeconds,
      summary: summaryObj,
      warnings,
      lifecycle_phase:
        s.status === 'queued'
          ? 'Scan Requested'
          : s.status === 'running'
            ? 'Scan Running'
            : s.status === 'completed_clean' || s.status === 'completed_with_findings'
              ? 'Scan Completed'
              : s.status === 'failed'
                ? 'Scan Failed'
                : 'Tool Unavailable',
    };
  });

  const executed = enrichedScans.filter((s) => ['completed_clean', 'completed_with_findings', 'failed'].includes(s.status));
  const succeeded = enrichedScans.filter((s) => ['completed_clean', 'completed_with_findings'].includes(s.status));
  const failed = enrichedScans.filter((s) => s.status === 'failed');
  const unavailable = enrichedScans.filter((s) => s.status === 'unavailable');
  const durations = enrichedScans.map((s) => s.duration_seconds).filter((d): d is number => d !== null);

  const engineCatalog = [
    {
      scanner: 'AuditPro-AST-SAST',
      displayName: 'SentinelSec AST SAST',
      category: 'SAST (Built-In)',
      installed: true,
      configured: true,
      note: 'Python 3.11 AST analyzer active without external binaries',
    },
    {
      scanner: 'AuditPro-Passive-HTTP',
      displayName: 'SentinelSec Passive HTTP',
      category: 'DAST (Built-In)',
      installed: true,
      configured: true,
      note: 'IP-pinned SSRF-safe HTTP inspector with redirects disabled',
    },
    {
      scanner: 'AuditPro-Manifest-Parser',
      displayName: 'SentinelSec Manifest Inventory',
      category: 'SCA Inventory (Built-In)',
      installed: true,
      configured: true,
      note: 'Parses package.json & requirements.txt without fabricating CVEs',
    },
    ...['bandit', 'semgrep', 'pip-audit', 'gitleaks', 'trivy', 'checkov', 'zaproxy'].map((name) => {
      const tool = doctorMap.get(name);
      return {
        scanner: name,
        displayName: name,
        category: 'External CLI Scanner',
        installed: Boolean(tool?.installed),
        configured: Boolean(tool?.installed),
        note: tool?.installed ? `Installed (${tool.version})` : 'Scanner Not Installed in runtime container',
      };
    }),
  ].map((entry) => {
    const runs = enrichedScans.filter((s) => s.scanner.toLowerCase().includes(entry.scanner.toLowerCase()));
    const latest = runs[0] || null;
    return {
      ...entry,
      totalRuns: runs.length,
      lastRunAt: latest?.started_at || null,
      lastStatus: latest?.lifecycle_phase || (entry.installed ? 'Not Yet Tested' : 'Scanner Not Installed'),
      findingsTotal: runs.reduce((acc, r) => acc + (r.findings_count || 0), 0),
    };
  });

  return {
    summary: {
      totalJobs: enrichedScans.length,
      executedJobs: executed.length,
      succeededJobs: succeeded.length,
      failedJobs: failed.length,
      unavailableJobs: unavailable.length,
      successRatePct: executed.length > 0 ? Math.round((succeeded.length / executed.length) * 100) : null,
      avgDurationSec: durations.length > 0 ? Number((durations.reduce((a, b) => a + b, 0) / durations.length).toFixed(2)) : null,
      installedToolCount: doctor.tools.filter((t) => t.installed).length,
      totalToolCount: doctor.tools.length,
    },
    engineCatalog,
    scans: enrichedScans,
    failuresAndWarnings: enrichedScans.filter((s) => s.status === 'failed' || s.status === 'unavailable' || s.warnings.length > 0),
  };
}

// ---------------------------------------------------------------------------
// MODULE 5: Executive Security Analytics (Time-Filtered, Traceable)
// ---------------------------------------------------------------------------

export function buildExecutiveAnalytics(
  db: DatabaseSync,
  range: string,
  customStart?: string,
  customEnd?: string,
  allowedOrgIds?: string[]
) {
  const now = new Date();
  let startDate: Date | null = null;
  let endDate: Date | null = now;
  let effectiveRange = range;

  if (range === '7d') {
    startDate = new Date(now.getTime() - 7 * 86400 * 1000);
  } else if (range === '30d') {
    startDate = new Date(now.getTime() - 30 * 86400 * 1000);
  } else if (range === '90d') {
    startDate = new Date(now.getTime() - 90 * 86400 * 1000);
  } else if (range === 'custom' && customStart) {
    const s = new Date(customStart);
    const e = customEnd ? new Date(`${customEnd}T23:59:59.999Z`) : now;
    if (!Number.isNaN(s.getTime()) && !Number.isNaN(e.getTime())) {
      startDate = s;
      endDate = e;
    } else {
      effectiveRange = '30d';
      startDate = new Date(now.getTime() - 30 * 86400 * 1000);
    }
  } else {
    effectiveRange = '30d';
    startDate = new Date(now.getTime() - 30 * 86400 * 1000);
  }

  const inRange = (iso: string): boolean => {
    if (!iso || !startDate || !endDate) return true;
    const t = new Date(iso).getTime();
    return Number.isFinite(t) && t >= startDate.getTime() && t <= endDate.getTime();
  };

  const rawAssessments = db.prepare('SELECT * FROM assessments ORDER BY created_at DESC').all() as unknown as (AssessmentRow & { organization_id?: string })[];
  const allAssessments = allowedOrgIds
    ? rawAssessments.filter((a) => allowedOrgIds.includes(a.organization_id || 'ORG-DEFAULT'))
    : rawAssessments;
  const allowedAsmIds = new Set(allAssessments.map((a) => a.id));

  const allFindings = (db.prepare('SELECT * FROM findings ORDER BY cvss_score DESC').all() as unknown as FindingRow[]).filter((f) =>
    allowedAsmIds.has(f.assessment_id)
  );
  const allScans = (db.prepare('SELECT * FROM scan_jobs ORDER BY started_at DESC').all() as unknown as ScanJobRow[]).filter(
    (s) => !s.assessment_id || allowedAsmIds.has(s.assessment_id)
  );

  const assessments = allAssessments.filter((a) => inRange(a.created_at));
  const findings = allFindings.filter((f) => inRange(f.created_at));
  const scans = allScans.filter((s) => inRange(s.started_at));

  const authorizedCount = assessments.filter(
    (a) => ['Authorized', 'In Progress', 'Completed'].includes(a.authorization_status) || Boolean(a.authorized_at)
  ).length;

  const openFindings = findings.filter((f) => !CLOSED_FINDING_STATUSES.has(f.validation_status));
  const criticalOpen = openFindings.filter((f) => f.severity === 'Critical');
  const highOpen = openFindings.filter((f) => f.severity === 'High');
  const fixedFindings = findings.filter((f) => ['Fixed', 'Retested'].includes(f.validation_status));
  const acceptedRiskFindings = findings.filter((f) => f.validation_status === 'Accepted Risk');

  // Recurrence: structural (cwe_id + category) observed in >= 2 distinct assessments
  const crossAsmMap = new Map<string, { cwe_id: string; category: string; assessments: Set<string>; findingIds: string[] }>();
  for (const f of findings) {
    const key = `${f.cwe_id}|${f.category}`;
    const cur = crossAsmMap.get(key);
    if (cur) {
      cur.assessments.add(f.assessment_id);
      cur.findingIds.push(f.id);
    } else {
      crossAsmMap.set(key, { cwe_id: f.cwe_id, category: f.category, assessments: new Set([f.assessment_id]), findingIds: [f.id] });
    }
  }
  const recurringPatterns = Array.from(crossAsmMap.values())
    .filter((p) => p.assessments.size >= 2)
    .map((p) => ({
      cwe_id: p.cwe_id,
      category: p.category,
      assessmentCount: p.assessments.size,
      findingCount: p.findingIds.length,
      findingIds: p.findingIds,
    }));

  // Mean remediation duration across fixed findings (hours)
  const remediationHours: number[] = [];
  for (const f of fixedFindings) {
    const startMs = new Date(f.created_at).getTime();
    const endMs = new Date(f.verified_at || f.updated_at).getTime();
    if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
      remediationHours.push((endMs - startMs) / 3600_000);
    }
  }
  const meanRemediationHours =
    remediationHours.length > 0
      ? Number((remediationHours.reduce((a, b) => a + b, 0) / remediationHours.length).toFixed(1))
      : null;

  // Daily trends
  const dayTrendMap = new Map<string, { date: string; assessments: number; findings: number; scans: number }>();
  const touchDay = (iso: string, key: 'assessments' | 'findings' | 'scans') => {
    const day = (iso || '').slice(0, 10);
    if (!day) return;
    const cur = dayTrendMap.get(day) || { date: day, assessments: 0, findings: 0, scans: 0 };
    cur[key] += 1;
    dayTrendMap.set(day, cur);
  };
  assessments.forEach((a) => touchDay(a.created_at, 'assessments'));
  findings.forEach((f) => touchDay(f.created_at, 'findings'));
  scans.forEach((s) => touchDay(s.started_at, 'scans'));
  const trends = Array.from(dayTrendMap.values()).sort((a, b) => a.date.localeCompare(b.date));

  // OWASP breakdown
  const owaspCounts: Record<string, number> = {};
  for (const f of findings) {
    const key = `${f.owasp_id} ${f.owasp_name}`;
    owaspCounts[key] = (owaspCounts[key] || 0) + 1;
  }

  // Evidence-traceable executive summaries (every claim cites exact counts & IDs)
  const traceableBrief: Array<{ id: string; statement: string; evidenceRef: string }> = [
    {
      id: 'POSTURE-01',
      statement: `${assessments.length} assessment(s) evaluated in window (${authorizedCount} authorized); ${findings.length} finding(s) recorded with ${fixedFindings.length} remediated (${findings.length > 0 ? Math.round((fixedFindings.length / findings.length) * 100) : 0}%).`,
      evidenceRef: assessments.slice(0, 4).map((a) => a.id).join(', ') || 'No assessments in window',
    },
    {
      id: 'EXPOSURE-02',
      statement: `${criticalOpen.length} open Critical and ${highOpen.length} open High finding(s) remain unclosed.`,
      evidenceRef:
        [...criticalOpen, ...highOpen]
          .slice(0, 5)
          .map((f) => `${f.id} (${f.cwe_id}, CVSS ${f.cvss_score.toFixed(1)})`)
          .join(', ') || 'Zero open Critical/High findings in window',
    },
    {
      id: 'RECURRENCE-03',
      statement:
        recurringPatterns.length > 0
          ? `${recurringPatterns.length} weakness class(es) recur across multiple assessments.`
          : 'No cross-assessment recurring weakness patterns detected in window.',
      evidenceRef:
        recurringPatterns
          .slice(0, 4)
          .map((r) => `${r.cwe_id} (${r.assessmentCount} assessments)`)
          .join(', ') || '0 cross-assessment pairs',
    },
    {
      id: 'SCANS-04',
      statement: `${scans.length} scanner execution job(s) logged (${scans.filter((s) => s.status === 'unavailable').length} unavailable external binary notice(s), ${scans.filter((s) => s.status === 'failed').length} failed).`,
      evidenceRef: scans.slice(0, 4).map((s) => `${s.id}:${s.scanner}`).join(', ') || 'No scan jobs in window',
    },
  ];

  return {
    window: {
      range: effectiveRange,
      start: startDate ? startDate.toISOString().slice(0, 10) : '',
      end: endDate ? endDate.toISOString().slice(0, 10) : '',
    },
    posture: {
      totalAssessments: assessments.length,
      authorizedAssessments: authorizedCount,
      authorizationCoveragePct: assessments.length > 0 ? Math.round((authorizedCount / assessments.length) * 100) : 0,
      totalFindings: findings.length,
      openFindings: openFindings.length,
      criticalOpenCount: criticalOpen.length,
      highOpenCount: highOpen.length,
      fixedCount: fixedFindings.length,
      remediationRatePct: findings.length > 0 ? Math.round((fixedFindings.length / findings.length) * 100) : 0,
      meanRemediationHours,
      acceptedRiskCount: acceptedRiskFindings.length,
      recurringPatternCount: recurringPatterns.length,
    },
    owaspDistribution: Object.entries(owaspCounts)
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count),
    trends,
    acceptedRiskFindings,
    recurringPatterns,
    traceableBrief,
    historicalComparison: assessments.length >= 2 ? 'Compare assessments in Assessment Comparison module' : 'No Historical Comparison',
  };
}
