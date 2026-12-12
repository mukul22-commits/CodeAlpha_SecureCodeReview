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
    authorizedAssessments: number;
    completedAssessments: number;
    totalFindings: number;
    criticalFindings: number;
    highFindings: number;
    pendingValidation: number;
    fixedVulnerabilities: number;
    retestPending: number;
  };
  charts: {
    severityCounts: Record<string, number>;
    categoryCounts: Record<string, number>;
    owaspCounts: Record<string, number>;
    statusCounts: Record<string, number>;
    assessmentStatusCounts: Record<string, number>;
    recentScans: ScanJob[];
  };
}
