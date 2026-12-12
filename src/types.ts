export type UserRole = 'Admin' | 'Tester' | 'Viewer';

export interface AuthUser {
  username: string;
  role: UserRole;
}

export interface Assessment {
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
  asset_criticality?: string;
  exposure_context?: string;
  is_lab?: boolean;
  created_at: string;
  updated_at: string;
}

export interface ScopeRule {
  id: number;
  assessment_id: string;
  rule_type: 'domain' | 'url' | 'ip_cidr' | 'exclude';
  pattern: string;
  allow_active: number;
  created_at: string;
}

export interface Finding {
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
  assigned_to?: string;
  due_date?: string;
  remediation_notes?: string;
  retest_requested_by?: string;
  retest_requested_at?: string;
  retest_result?: string;
  verified_by?: string;
  verified_at?: string;
  risk_acceptance_reason?: string;
  risk_accepted_by?: string;
  risk_accepted_at?: string;
  is_lab?: boolean;
  created_at: string;
  updated_at: string;
}

export interface FindingHistoryEntry {
  id: number;
  finding_id: string;
  changed_by: string;
  field_name: string;
  old_value: string;
  new_value: string;
  reason: string;
  changed_at: string;
}

export interface ScanJob {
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
  is_lab?: boolean;
}

export interface DependencyItem {
  id: string;
  assessment_id: string;
  ecosystem: string;
  package_name: string;
  installed_version: string;
  affected_range: string;
  vuln_id: string;
  fixed_version: string;
  advisory_source: string;
  severity: string;
  scanner_provenance: string;
  detected_at: string;
}

export interface ApiEndpoint {
  id: string;
  assessment_id: string;
  method: string;
  path: string;
  summary: string;
  auth_required: number;
  security_scheme: string;
  owasp_api_category: string;
  test_status: string;
  notes: string;
  created_at: string;
}

export interface EvidenceItem {
  id: string;
  assessment_id: string;
  finding_id: string;
  title: string;
  evidence_type: string;
  filename: string;
  stored_path: string;
  file_size: number;
  mime_type: string;
  sha256_hash: string;
  redacted_preview: string;
  uploaded_by: string;
  created_at: string;
}

export interface ReportRecord {
  id: string;
  assessment_id: string;
  format: 'html' | 'pdf' | 'json';
  report_type?: string;
  file_path: string;
  sha256_hash: string;
  generated_by: string;
  created_at: string;
}

export interface AuditLogEntry {
  id: number;
  actor: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details: string;
  ip_address: string;
  created_at: string;
}

export interface DoctorReport {
  python: string;
  platform: string;
  database: string;
  tools: Array<{
    name: string;
    installed: boolean;
    path: string;
    version: string;
  }>;
}

export interface OverviewData {
  metrics: {
    totalAssessments: number;
    productionAssessments?: number;
    labAssessments?: number;
    authorizedAssessments: number;
    completedAssessments: number;
    totalFindings: number;
    openFindings?: number;
    criticalFindings: number;
    highFindings: number;
    unknownSeverityCount?: number;
    pendingValidation: number;
    fixedVulnerabilities: number;
    retestPending: number;
    meanOpenCvss?: number;
    maxCvss?: number;
    remediationRatePct?: number;
  };
  postureEvaluation?: {
    status: 'Evaluated' | 'Insufficient Verified Data';
    scorePct: number | null;
    message: string;
    formula: string;
    includedAssessments: number;
    excludedAssessments: number;
    executedScans: number;
    calculatedAt: string;
    historicalComparison: string;
  };
  charts: {
    severityCounts: Record<string, number>;
    categoryCounts: Record<string, number>;
    owaspCounts: Record<string, number>;
    owaspWebCounts?: Record<string, number>;
    owaspApiCounts?: Record<string, number>;
    cweCounts?: Record<string, number>;
    statusCounts: Record<string, number>;
    assessmentStatusCounts: Record<string, number>;
    recentScans: ScanJob[];
  };
}

export interface RiskSignal {
  signal: string;
  available: boolean;
  value: string;
  points: number;
  explanation: string;
}

export interface PrioritizedFinding extends Finding {
  assessment_name: string;
  target_name: string;
  target_url: string;
  asset_criticality: string;
  exposure_context: string;
  priority_score: number;
  priority_tier: string;
  signals: RiskSignal[];
  priority_explanation: string;
}

export interface RiskIntelligenceResponse {
  summary: {
    totalFindings: number;
    activeRiskCount: number;
    p1Count: number;
    p2Count: number;
    p3Count: number;
    p4Count: number;
    closedCount: number;
  };
  signalAvailability: Array<{ name: string; available: boolean; source: string }>;
  prioritizedFindings: PrioritizedFinding[];
  criticalQueue: PrioritizedFinding[];
  highQueue: PrioritizedFinding[];
  cweCorrelations: Array<{
    cwe_id: string;
    cwe_name: string;
    owasp_id: string;
    count: number;
    openCount: number;
    maxCvss: number;
    assessmentsAffected: string[];
    findingIds: string[];
  }>;
  owaspBreakdown: Array<{
    owasp_id: string;
    owasp_name: string;
    count: number;
    openCount: number;
    maxCvss: number;
  }>;
}

export interface AssessmentCompareSide {
  assessment: Assessment;
  metrics: {
    total: number;
    severity: Record<string, number>;
    owasp: Record<string, number>;
    cwe: Record<string, number>;
    meanCvss: number;
    maxCvss: number;
    fixedCount: number;
    remediationPct: number;
  };
}

export interface AssessmentComparisonResponse {
  algorithm: string;
  baseline: AssessmentCompareSide;
  target: AssessmentCompareSide;
  deltas: {
    totalFindings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    informational: number;
    meanCvss: number;
    maxCvss: number;
    remediationPct: number;
  };
  newlyDiscovered: Finding[];
  resolvedFindings: Array<{
    id: string;
    title: string;
    severity: string;
    cvss_score: number;
    cwe_id: string;
    affected_location: string;
    resolution_basis: string;
  }>;
  recurringFindings: Array<{
    baseline_id: string;
    target_id: string;
    title: string;
    cwe_id: string;
    baseline_severity: string;
    target_severity: string;
    baseline_cvss: number;
    target_cvss: number;
    cvssDelta: number;
    matchTier: string;
    affected_location: string;
  }>;
  owaspDeltas: Array<{ category: string; baseline: number; target: number; delta: number }>;
  cweDeltas: Array<{ cwe_id: string; baseline: number; target: number; delta: number }>;
}

export interface LifecycleOverviewResponse {
  summary: {
    totalFindings: number;
    overdueCount: number;
    awaitingValidationCount: number;
    unassignedCount: number;
    criticalWithoutOwnerCount: number;
    remediationProgressPct: number;
    stageCounts: Record<string, number>;
  };
  queues: {
    overdueFindings: Finding[];
    awaitingValidation: Finding[];
    unassignedFindings: Finding[];
    criticalWithoutOwner: Finding[];
  };
  findings: Finding[];
  users: Array<{ username: string; role: string }>;
}

export interface EnrichedScanJob extends ScanJob {
  assessment_name: string;
  duration_seconds: number | null;
  summary: Record<string, unknown>;
  warnings: string[];
  lifecycle_phase: string;
}

export interface ScannerIntelligenceResponse {
  summary: {
    totalJobs: number;
    executedJobs: number;
    succeededJobs: number;
    failedJobs: number;
    unavailableJobs: number;
    successRatePct: number | null;
    avgDurationSec: number | null;
    installedToolCount: number;
    totalToolCount: number;
  };
  engineCatalog: Array<{
    scanner: string;
    displayName?: string;
    category: string;
    installed: boolean;
    configured: boolean;
    note: string;
    totalRuns: number;
    lastRunAt: string | null;
    lastStatus: string;
    findingsTotal: number;
  }>;
  scans: EnrichedScanJob[];
  failuresAndWarnings: EnrichedScanJob[];
}

export interface ExecutiveAnalyticsResponse {
  window: { range: string; start: string; end: string };
  posture: {
    totalAssessments: number;
    authorizedAssessments: number;
    authorizationCoveragePct: number;
    totalFindings: number;
    openFindings: number;
    criticalOpenCount: number;
    highOpenCount: number;
    fixedCount: number;
    remediationRatePct: number;
    meanRemediationHours: number | null;
    acceptedRiskCount: number;
    recurringPatternCount: number;
  };
  owaspDistribution: Array<{ category: string; count: number }>;
  trends: Array<{ date: string; assessments: number; findings: number; scans: number }>;
  acceptedRiskFindings: Finding[];
  recurringPatterns: Array<{
    cwe_id: string;
    category: string;
    assessmentCount: number;
    findingCount: number;
    findingIds: string[];
  }>;
  traceableBrief: Array<{ id: string; statement: string; evidenceRef: string }>;
  historicalComparison?: string;
}

export interface GlobalSearchResponse {
  query: string;
  assessments: Array<{ id: string; name: string; target_name: string; target_url: string; authorization_status: string }>;
  findings: Array<{ id: string; assessment_id: string; title: string; severity: string; cvss_score: number; cwe_id: string; validation_status: string }>;
  scans: Array<{ id: string; assessment_id: string; scanner: string; target: string; status: string; started_at: string }>;
  evidence: Array<{ id: string; assessment_id: string; finding_id: string; title: string; filename: string }>;
}
