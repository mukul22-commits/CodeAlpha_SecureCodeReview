import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import {
  ALL_LIFECYCLE_STATUSES,
  buildExecutiveAnalytics,
  buildLifecycleOverview,
  buildRiskIntelligence,
  buildScannerIntelligence,
  compareAssessments,
  type DoctorPayload,
  type FindingRow,
} from './server/v12_intelligence.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const NODE_ENV = process.env.NODE_ENV || 'development';
const DB_PATH = process.env.AUDITPRO_DB_PATH || path.join(__dirname, 'data', 'auditpro.db');
const EVIDENCE_ROOT = path.resolve(process.env.AUDITPRO_EVIDENCE_DIR || path.join(__dirname, 'evidence'));
const REPORTS_ROOT = path.resolve(process.env.AUDITPRO_REPORTS_DIR || path.join(__dirname, 'reports', 'generated'));
const WORKSPACE_ROOT = path.resolve(__dirname);

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
fs.mkdirSync(EVIDENCE_ROOT, { recursive: true });
fs.mkdirSync(REPORTS_ROOT, { recursive: true });

// ---------------------------------------------------------------------------
// Shared SQLite Initialization (identical schema to auditpro/database.py)
// ---------------------------------------------------------------------------

const db = new DatabaseSync(DB_PATH);
db.exec(`
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('Admin', 'Tester', 'Viewer')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_name TEXT NOT NULL,
    target_url TEXT NOT NULL,
    target_owner TEXT NOT NULL,
    authorization_status TEXT NOT NULL DEFAULT 'Draft'
        CHECK(authorization_status IN (
            'Draft', 'Awaiting Authorization', 'Authorized',
            'In Progress', 'Validation Pending', 'Completed', 'Archived'
        )),
    status TEXT NOT NULL DEFAULT 'Draft',
    methodology TEXT NOT NULL,
    assessor TEXT NOT NULL,
    authorized_by TEXT DEFAULT '',
    authorized_at TEXT DEFAULT '',
    expires_at TEXT NOT NULL,
    testing_window TEXT NOT NULL,
    permitted_methods TEXT NOT NULL,
    asset_criticality TEXT NOT NULL DEFAULT '',
    exposure_context TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    rule_type TEXT NOT NULL CHECK(rule_type IN ('domain', 'url', 'ip_cidr', 'exclude')),
    pattern TEXT NOT NULL,
    allow_active INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    scanner TEXT NOT NULL,
    scanner_version TEXT NOT NULL DEFAULT 'unknown',
    scan_mode TEXT NOT NULL DEFAULT 'passive' CHECK(scan_mode IN ('passive', 'active', 'sast', 'dependency', 'api')),
    target TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed_with_findings', 'completed_clean', 'failed', 'unavailable')),
    findings_count INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    raw_output_path TEXT DEFAULT '',
    error_message TEXT DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT '',
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    scan_job_id TEXT DEFAULT '',
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
    cvss_version TEXT NOT NULL DEFAULT '4.0',
    cvss_score REAL NOT NULL,
    cvss_vector TEXT NOT NULL,
    scoring_rationale TEXT NOT NULL,
    cwe_id TEXT NOT NULL,
    cwe_name TEXT NOT NULL,
    owasp_id TEXT NOT NULL,
    owasp_name TEXT NOT NULL,
    owasp_version TEXT NOT NULL DEFAULT '2025',
    affected_location TEXT NOT NULL,
    affected_parameter TEXT DEFAULT '',
    evidence_summary TEXT NOT NULL,
    impact TEXT NOT NULL,
    remediation TEXT NOT NULL,
    reproduction_steps TEXT DEFAULT '',
    references_json TEXT NOT NULL DEFAULT '[]',
    discovery_source TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK(confidence IN ('High', 'Medium', 'Low')),
    validation_status TEXT NOT NULL DEFAULT 'New'
        CHECK(validation_status IN (
            'New', 'Triaged', 'Needs Review', 'Confirmed', 'Assigned', 'In Progress',
            'Remediation Required', 'Fixed', 'Retest Requested', 'Retested',
            'False Positive', 'Accepted Risk'
        )),
    retest_status TEXT NOT NULL DEFAULT 'Not Retested',
    assigned_to TEXT NOT NULL DEFAULT '',
    due_date TEXT NOT NULL DEFAULT '',
    remediation_notes TEXT NOT NULL DEFAULT '',
    retest_requested_by TEXT NOT NULL DEFAULT '',
    retest_requested_at TEXT NOT NULL DEFAULT '',
    retest_result TEXT NOT NULL DEFAULT '',
    verified_by TEXT NOT NULL DEFAULT '',
    verified_at TEXT NOT NULL DEFAULT '',
    risk_acceptance_reason TEXT NOT NULL DEFAULT '',
    risk_accepted_by TEXT NOT NULL DEFAULT '',
    risk_accepted_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(assessment_id, fingerprint);

CREATE TABLE IF NOT EXISTS finding_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    field_name TEXT NOT NULL,
    old_value TEXT NOT NULL,
    new_value TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    changed_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence_items (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    finding_id TEXT DEFAULT '',
    title TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    mime_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    redacted_preview TEXT NOT NULL DEFAULT '',
    uploaded_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS api_endpoints (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    auth_required INTEGER NOT NULL DEFAULT 0,
    security_scheme TEXT NOT NULL DEFAULT 'None',
    owasp_api_category TEXT NOT NULL DEFAULT 'API1:2023 Broken Object Level Authorization',
    test_status TEXT NOT NULL DEFAULT 'Needs Review'
        CHECK(test_status IN ('Needs Review', 'Tested Safe', 'Vulnerable', 'Not Applicable')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dependencies (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package_name TEXT NOT NULL,
    installed_version TEXT NOT NULL,
    affected_range TEXT DEFAULT '',
    vuln_id TEXT DEFAULT '',
    fixed_version TEXT DEFAULT '',
    advisory_source TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'Informational',
    scanner_provenance TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    format TEXT NOT NULL CHECK(format IN ('html', 'pdf', 'json')),
    report_type TEXT NOT NULL DEFAULT 'technical',
    file_path TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    generated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
    created_at TEXT NOT NULL
);
`);

function migrateDatabaseSchema(): void {
  const asmCols = new Set(
    (db.prepare('PRAGMA table_info(assessments)').all() as Array<{ name: string }>).map((r) => r.name)
  );
  if (!asmCols.has('asset_criticality')) {
    db.exec("ALTER TABLE assessments ADD COLUMN asset_criticality TEXT NOT NULL DEFAULT ''");
  }
  if (!asmCols.has('exposure_context')) {
    db.exec("ALTER TABLE assessments ADD COLUMN exposure_context TEXT NOT NULL DEFAULT ''");
  }

  const repCols = new Set(
    (db.prepare('PRAGMA table_info(reports)').all() as Array<{ name: string }>).map((r) => r.name)
  );
  if (!repCols.has('report_type')) {
    db.exec("ALTER TABLE reports ADD COLUMN report_type TEXT NOT NULL DEFAULT 'technical'");
  }

  const tblRow = db
    .prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='findings'")
    .get() as { sql?: string } | undefined;
  if (tblRow?.sql && !tblRow.sql.includes("'Triaged'")) {
    const existingCols = new Set(
      (db.prepare('PRAGMA table_info(findings)').all() as Array<{ name: string }>).map((r) => r.name)
    );
    const newColDefaults: Array<[string, string]> = [
      ['assigned_to', "''"],
      ['due_date', "''"],
      ['remediation_notes', "''"],
      ['retest_requested_by', "''"],
      ['retest_requested_at', "''"],
      ['retest_result', "''"],
      ['verified_by', "''"],
      ['verified_at', "''"],
      ['risk_acceptance_reason', "''"],
      ['risk_accepted_by', "''"],
      ['risk_accepted_at', "''"],
    ];
    const baseCols = [
      'id', 'assessment_id', 'scan_job_id', 'fingerprint', 'title', 'category', 'description',
      'severity', 'cvss_version', 'cvss_score', 'cvss_vector', 'scoring_rationale',
      'cwe_id', 'cwe_name', 'owasp_id', 'owasp_name', 'owasp_version',
      'affected_location', 'affected_parameter', 'evidence_summary', 'impact', 'remediation',
      'reproduction_steps', 'references_json', 'discovery_source', 'confidence',
      'validation_status', 'retest_status',
      ...newColDefaults.map(([c]) => c),
      'created_at', 'updated_at',
    ];
    const defaultsMap = new Map(newColDefaults);
    const selectExprs = baseCols.map((col) => (existingCols.has(col) ? col : `${defaultsMap.get(col) || "''"} AS ${col}`));

    db.exec('PRAGMA foreign_keys = OFF');
    try {
      db.exec('BEGIN IMMEDIATE');
      db.exec(`
        CREATE TABLE findings_v12_tmp (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            scan_job_id TEXT DEFAULT '',
            fingerprint TEXT NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
            cvss_version TEXT NOT NULL DEFAULT '4.0',
            cvss_score REAL NOT NULL,
            cvss_vector TEXT NOT NULL,
            scoring_rationale TEXT NOT NULL,
            cwe_id TEXT NOT NULL,
            cwe_name TEXT NOT NULL,
            owasp_id TEXT NOT NULL,
            owasp_name TEXT NOT NULL,
            owasp_version TEXT NOT NULL DEFAULT '2025',
            affected_location TEXT NOT NULL,
            affected_parameter TEXT DEFAULT '',
            evidence_summary TEXT NOT NULL,
            impact TEXT NOT NULL,
            remediation TEXT NOT NULL,
            reproduction_steps TEXT DEFAULT '',
            references_json TEXT NOT NULL DEFAULT '[]',
            discovery_source TEXT NOT NULL,
            confidence TEXT NOT NULL CHECK(confidence IN ('High', 'Medium', 'Low')),
            validation_status TEXT NOT NULL DEFAULT 'New'
                CHECK(validation_status IN (
                    'New', 'Triaged', 'Needs Review', 'Confirmed', 'Assigned', 'In Progress',
                    'Remediation Required', 'Fixed', 'Retest Requested', 'Retested',
                    'False Positive', 'Accepted Risk'
                )),
            retest_status TEXT NOT NULL DEFAULT 'Not Retested',
            assigned_to TEXT NOT NULL DEFAULT '',
            due_date TEXT NOT NULL DEFAULT '',
            remediation_notes TEXT NOT NULL DEFAULT '',
            retest_requested_by TEXT NOT NULL DEFAULT '',
            retest_requested_at TEXT NOT NULL DEFAULT '',
            retest_result TEXT NOT NULL DEFAULT '',
            verified_by TEXT NOT NULL DEFAULT '',
            verified_at TEXT NOT NULL DEFAULT '',
            risk_acceptance_reason TEXT NOT NULL DEFAULT '',
            risk_accepted_by TEXT NOT NULL DEFAULT '',
            risk_accepted_at TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
        );
      `);
      db.exec(`INSERT INTO findings_v12_tmp (${baseCols.join(', ')}) SELECT ${selectExprs.join(', ')} FROM findings`);
      db.exec('DROP TABLE findings');
      db.exec('ALTER TABLE findings_v12_tmp RENAME TO findings');
      db.exec('CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id)');
      db.exec('CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(assessment_id, fingerprint)');
      db.exec('COMMIT');
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore rollback error
      }
      throw err;
    } finally {
      db.exec('PRAGMA foreign_keys = ON');
    }
  }
}

migrateDatabaseSchema();

// ---------------------------------------------------------------------------
// Helpers: Python CLI runner, Crypto, Redaction, Validation, Audit Logging
// ---------------------------------------------------------------------------

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAXMEM = 32 * 1024 * 1024;

function runPythonCli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(
      'python3',
      [path.join(WORKSPACE_ROOT, 'secureaudit.py'), '--db', DB_PATH, ...args],
      { cwd: WORKSPACE_ROOT, timeout: 45000, maxBuffer: 4 * 1024 * 1024 },
      (err, stdout, stderr) => {
        const code = err && typeof (err as { code?: unknown }).code === 'number' ? Number((err as { code: number }).code) : err ? 1 : 0;
        resolve({ code, stdout: stdout || '', stderr: stderr || '' });
      }
    );
  });
}

function hashScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto
    .scryptSync(password, salt, 64, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, maxmem: SCRYPT_MAXMEM })
    .toString('hex');
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt}$${derived}`;
}

function verifyScrypt(password: string, stored: string): boolean {
  if (stored.startsWith('scrypt$')) {
    const parts = stored.split('$');
    if (parts.length !== 6) return false;
    const N = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    const salt = parts[4];
    const hexDigest = parts[5];
    if (!Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p) || N < 1024) return false;
    const derived = crypto.scryptSync(password, salt, 64, { N, r, p, maxmem: SCRYPT_MAXMEM });
    const expected = Buffer.from(hexDigest, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  }
  const parts = stored.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hexDigest] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hexDigest, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function redactSensitiveText(text: string): string {
  return text
    .replace(/(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9._-]+/gi, '$1[REDACTED_BEARER_TOKEN]')
    .replace(/(Authorization\s*:\s*Basic\s+)[A-Za-z0-9+/=]+/gi, '$1[REDACTED_BASIC_AUTH]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]')
    .replace(/(Cookie\s*:\s*)[^\r\n]+/gi, '$1[REDACTED_COOKIE_HEADER]')
    .replace(/(Set-Cookie\s*:\s*)([^\r\n;]+)/gi, '$1[REDACTED_SESSION_COOKIE]')
    .replace(/(["']?(?:password|passwd|pwd|secret|api_key|apikey|token|x-api-key)["']?\s*[:=]\s*["']?)([^"'\s,}]+)/gi, '$1[REDACTED]')
    .replace(/\b(AIza[0-9A-Za-z\-_]{20,}|sk-[0-9A-Za-z]{16,}|ghp_[0-9A-Za-z]{20,}|AKIA[0-9A-Z]{16})\b/g, '[REDACTED_API_KEY]')
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '[REDACTED_EMAIL]');
}

function assessmentExists(assessmentId: string): boolean {
  const row = db.prepare('SELECT 1 FROM assessments WHERE id = ?').get(assessmentId);
  return Boolean(row);
}

function validateHttpUrl(rawUrl: string): boolean {
  if (!rawUrl || /\s/.test(rawUrl)) return false;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    return Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

function sanitizeSafeSegment(raw: string, fallback = 'item'): string {
  const base = path.basename(String(raw || '')).replace(/[^A-Za-z0-9._-]/g, '_').replace(/^[._]+|[._]+$/g, '');
  return base || fallback;
}

function resolveConfinedNonSymlink(rootDir: string, storedPath: string): string | null {
  try {
    const realRoot = fs.realpathSync(rootDir);
    const stat = fs.lstatSync(storedPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      return null;
    }
    const realTarget = fs.realpathSync(storedPath);
    if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
      return null;
    }
    return realTarget;
  } catch {
    return null;
  }
}

function logAudit(
  actor: string,
  actorRole: string,
  action: string,
  resourceType: string,
  resourceId: string,
  details: string,
  ip: string
): void {
  db.prepare(
    `INSERT INTO audit_logs (actor, actor_role, action, resource_type, resource_id, details, ip_address, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(actor, actorRole, action, resourceType, resourceId, details, ip, new Date().toISOString());
}

// ---------------------------------------------------------------------------
// Bootstrap initial educational lab assessments & real SAST scan on first boot
// ---------------------------------------------------------------------------

async function bootstrapInitialLabData(): Promise<void> {
  const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM assessments').get() as { cnt: number };
  if (countRow.cnt > 0) return;

  const now = new Date();
  const nowIso = now.toISOString();
  const expiresIso = new Date(now.getTime() + 90 * 86400 * 1000).toISOString();

  db.prepare(
    `INSERT INTO assessments (
      id, name, target_name, target_url, target_owner, authorization_status, status,
      methodology, assessor, authorized_by, authorized_at, expires_at,
      testing_window, permitted_methods, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    'ASM-LAB-VULN',
    'CodeAlpha Lab — Vulnerable Baseline',
    'lab/vulnerable_app.py & /lab/vulnerable',
    `http://127.0.0.1:${PORT}/lab/vulnerable`,
    'Mukul Sharma (Educational Lab)',
    'Authorized',
    'In Progress',
    'OWASP WSTG v4.2 + Python AST SAST + Passive HTTP Review',
    'Mukul Sharma',
    'Mukul Sharma',
    nowIso,
    expiresIso,
    '24/7 Isolated Localhost Lab',
    'SAST, Passive DAST, Manual Validation',
    nowIso,
    nowIso
  );

  db.prepare(
    `INSERT INTO scope_rules (assessment_id, rule_type, pattern, allow_active, created_at)
     VALUES (?, ?, ?, ?, ?)`
  ).run('ASM-LAB-VULN', 'url', `http://127.0.0.1:${PORT}/lab/vulnerable`, 0, nowIso);

  db.prepare(
    `INSERT INTO assessments (
      id, name, target_name, target_url, target_owner, authorization_status, status,
      methodology, assessor, authorized_by, authorized_at, expires_at,
      testing_window, permitted_methods, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    'ASM-LAB-FIXED',
    'CodeAlpha Lab — Hardened Implementation',
    'lab/fixed_app.py & /lab/fixed',
    `http://127.0.0.1:${PORT}/lab/fixed`,
    'Mukul Sharma (Educational Lab)',
    'Authorized',
    'Completed',
    'OWASP WSTG v4.2 + Python AST SAST + Passive HTTP Review',
    'Mukul Sharma',
    'Mukul Sharma',
    nowIso,
    expiresIso,
    '24/7 Isolated Localhost Lab',
    'SAST, Passive DAST, Regression Verification',
    nowIso,
    nowIso
  );

  db.prepare(
    `INSERT INTO scope_rules (assessment_id, rule_type, pattern, allow_active, created_at)
     VALUES (?, ?, ?, ?, ?)`
  ).run('ASM-LAB-FIXED', 'url', `http://127.0.0.1:${PORT}/lab/fixed`, 0, nowIso);

  await runPythonCli(['sast', '--path', 'lab/vulnerable_app.py', '--assessment-id', 'ASM-LAB-VULN']);
  await runPythonCli(['sast', '--path', 'lab/fixed_app.py', '--assessment-id', 'ASM-LAB-FIXED']);
  await runPythonCli(['dependencies', '--path', '.', '--assessment-id', 'ASM-LAB-FIXED']);

  logAudit('system', 'Admin', 'BOOTSTRAP_LAB_ASSESSMENTS', 'assessment', 'ASM-LAB-VULN', 'Initialized educational lab baseline and executed real AST SAST scan', '127.0.0.1');
}

// ---------------------------------------------------------------------------
// In-Memory Auth Sessions & Sliding-Window Rate Limiting
// ---------------------------------------------------------------------------

type UserRole = 'Admin' | 'Tester' | 'Viewer';

interface AuthSession {
  username: string;
  role: UserRole;
  expiresAt: number;
}

const activeSessions = new Map<string, AuthSession>();
const rateBuckets = new Map<string, number[]>();

function revokeUserSessions(username: string): number {
  let count = 0;
  for (const [token, sess] of activeSessions.entries()) {
    if (sess.username === username) {
      activeSessions.delete(token);
      count++;
    }
  }
  return count;
}

function checkBucket(key: string, maxRequests: number, windowMs: number): boolean {
  const now = Date.now();
  const list = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
  rateBuckets.set(key, list);
  return list.length >= maxRequests;
}

function recordBucketHit(key: string, windowMs: number): void {
  const now = Date.now();
  const list = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
  list.push(now);
  rateBuckets.set(key, list);
}

function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || '127.0.0.1';
}

function createSlidingRateLimiter(prefix: string, maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = `${prefix}:${getClientIp(req)}`;
    if (checkBucket(key, maxRequests, windowMs)) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait and try again.' });
      return;
    }
    recordBucketHit(key, windowMs);
    next();
  };
}

interface AuthedRequest extends Request {
  user?: AuthSession;
}

function requireAuth(allowedRoles?: UserRole[]) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const session = token ? activeSessions.get(token) : undefined;
    if (!session || Date.now() > session.expiresAt) {
      if (token) activeSessions.delete(token);
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    if (allowedRoles && !allowedRoles.includes(session.role)) {
      res.status(403).json({ error: `Role '${session.role}' is not permitted to perform this action` });
      return;
    }
    req.user = session;
    next();
  };
}

// ---------------------------------------------------------------------------
// Express App Setup
// ---------------------------------------------------------------------------

const app = express();
// Disable proxy header trust by default so X-Forwarded-For cannot spoof client IP
app.set('trust proxy', process.env.AUDITPRO_TRUST_PROXY === 'loopback' ? 'loopback' : false);
app.use(express.json({ limit: '6mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

app.use((req: Request, res: Response, next: NextFunction) => {
  if (!req.path.startsWith('/lab/vulnerable')) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    if (NODE_ENV === 'production') {
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
      );
    }
  }
  next();
});

// ---------------------------------------------------------------------------
// Auth & RBAC Endpoints
// ---------------------------------------------------------------------------

app.get('/api/auth/status', (req: Request, res: Response) => {
  const adminRow = db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'Admin'").get() as { cnt: number };
  const hasEnvPasscode = Boolean(process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length > 0);
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const sess = token ? activeSessions.get(token) : undefined;
  const user = sess && Date.now() <= sess.expiresAt ? { username: sess.username, role: sess.role } : null;

  res.json({
    adminClaimed: adminRow.cnt > 0 || hasEnvPasscode,
    user,
  });
});

app.post('/api/auth/setup-admin', createSlidingRateLimiter('setup-admin', 10, 300_000), (req: Request, res: Response) => {
  const hasEnvPasscode = Boolean(process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length > 0);
  if (hasEnvPasscode) {
    res.status(409).json({ error: 'Administrator account has already been claimed' });
    return;
  }

  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!/^[A-Za-z0-9_]{3,32}$/.test(username)) {
    res.status(400).json({ error: 'Username must be 3-32 alphanumeric or underscore characters' });
    return;
  }
  if (password.length < 8 || password.length > 128) {
    res.status(400).json({ error: 'Password must be 8-128 characters' });
    return;
  }

  const now = new Date().toISOString();
  const pwHash = hashScrypt(password);

  // Atomic check-and-insert under SQLite BEGIN IMMEDIATE lock prevents concurrent bootstrap race
  let inserted = false;
  let conflictMessage = '';
  db.exec('BEGIN IMMEDIATE');
  try {
    const adminRow = db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'Admin'").get() as { cnt: number };
    if (adminRow.cnt > 0) {
      conflictMessage = 'Administrator account has already been claimed';
      db.exec('ROLLBACK');
    } else {
      db.prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)').run(
        username,
        pwHash,
        'Admin',
        now
      );
      db.exec('COMMIT');
      inserted = true;
    }
  } catch {
    try {
      db.exec('ROLLBACK');
    } catch {
      // ignore rollback if already rolled back
    }
    conflictMessage = 'Administrator account has already been claimed';
  }

  if (!inserted) {
    res.status(409).json({ error: conflictMessage || 'Administrator account has already been claimed' });
    return;
  }

  const token = crypto.randomBytes(32).toString('base64url');
  activeSessions.set(token, { username, role: 'Admin', expiresAt: Date.now() + 8 * 3600 * 1000 });
  logAudit(username, 'Admin', 'ADMIN_BOOTSTRAP', 'user', username, 'First-run administrator account claimed', getClientIp(req));
  res.status(201).json({ token, user: { username, role: 'Admin' } });
});

app.post('/api/auth/login', (req: Request, res: Response) => {
  const ip = getClientIp(req);
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  const ipKey = `login_ip:${ip}`;
  const acctKey = `login_acct:${username.toLowerCase() || '__empty__'}`;
  if (checkBucket(ipKey, 10, 300_000) || checkBucket(acctKey, 8, 300_000)) {
    res.status(429).json({ error: 'Too many login attempts. Please wait and try again.' });
    return;
  }

  const envPasscode = process.env.ADMIN_PASSCODE?.trim();
  if (envPasscode && username === 'admin' && password.length === envPasscode.length &&
      crypto.timingSafeEqual(Buffer.from(password, 'utf8'), Buffer.from(envPasscode, 'utf8'))) {
    const token = crypto.randomBytes(32).toString('base64url');
    activeSessions.set(token, { username: 'admin', role: 'Admin', expiresAt: Date.now() + 8 * 3600 * 1000 });
    logAudit('admin', 'Admin', 'LOGIN_SUCCESS', 'session', 'admin', 'Authenticated via environment ADMIN_PASSCODE', ip);
    res.json({ token, user: { username: 'admin', role: 'Admin' } });
    return;
  }

  const row = db.prepare('SELECT username, password_hash, role FROM users WHERE username = ?').get(username) as
    | { username: string; password_hash: string; role: UserRole }
    | undefined;

  if (!row || !verifyScrypt(password, row.password_hash)) {
    recordBucketHit(ipKey, 300_000);
    recordBucketHit(acctKey, 300_000);
    logAudit(username || 'unknown', 'Anonymous', 'LOGIN_FAILED', 'session', username || 'unknown', 'Invalid credentials', ip);
    res.status(401).json({ error: 'Invalid username or password' });
    return;
  }

  const token = crypto.randomBytes(32).toString('base64url');
  activeSessions.set(token, { username: row.username, role: row.role, expiresAt: Date.now() + 8 * 3600 * 1000 });
  logAudit(row.username, row.role, 'LOGIN_SUCCESS', 'session', row.username, 'Signed in successfully', ip);
  res.json({ token, user: { username: row.username, role: row.role } });
});

app.post('/api/auth/logout', requireAuth(), (req: AuthedRequest, res: Response) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (token) activeSessions.delete(token);
  if (req.user) {
    logAudit(req.user.username, req.user.role, 'LOGOUT', 'session', req.user.username, 'Signed out', getClientIp(req));
  }
  res.json({ ok: true });
});

app.post('/api/auth/revoke-sessions', requireAuth(), (req: AuthedRequest, res: Response) => {
  const requestedUser = typeof req.body?.username === 'string' ? req.body.username.trim() : req.user!.username;
  if (requestedUser !== req.user!.username && req.user!.role !== 'Admin') {
    res.status(403).json({ error: 'Only Admin users can revoke sessions for other accounts' });
    return;
  }
  const revoked = revokeUserSessions(requestedUser);
  logAudit(req.user!.username, req.user!.role, 'REVOKE_SESSIONS', 'user', requestedUser, `Revoked ${revoked} active sessions`, getClientIp(req));
  res.json({ ok: true, revoked });
});

app.get('/api/users', requireAuth(['Admin']), (_req: Request, res: Response) => {
  const rows = db.prepare('SELECT id, username, role, created_at FROM users ORDER BY id ASC').all();
  res.json({ users: rows });
});

app.post('/api/users', requireAuth(['Admin']), (req: AuthedRequest, res: Response) => {
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const role = req.body?.role as UserRole;

  if (!/^[A-Za-z0-9_]{3,32}$/.test(username)) {
    res.status(400).json({ error: 'Username must be 3-32 alphanumeric or underscore characters' });
    return;
  }
  if (password.length < 8 || password.length > 128) {
    res.status(400).json({ error: 'Password must be 8-128 characters' });
    return;
  }
  if (!['Admin', 'Tester', 'Viewer'].includes(role)) {
    res.status(400).json({ error: 'Invalid role' });
    return;
  }

  try {
    db.prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)').run(
      username,
      hashScrypt(password),
      role,
      new Date().toISOString()
    );
    logAudit(req.user!.username, req.user!.role, 'CREATE_USER', 'user', username, `Created ${role} user`, getClientIp(req));
    res.status(201).json({ ok: true, username, role });
  } catch {
    res.status(409).json({ error: 'Username already exists' });
  }
});

app.patch('/api/users/:username/role', requireAuth(['Admin']), (req: AuthedRequest, res: Response) => {
  const targetUsername = String(req.params.username).trim();
  const nextRole = req.body?.role as UserRole;
  if (!['Admin', 'Tester', 'Viewer'].includes(nextRole)) {
    res.status(400).json({ error: 'Invalid role' });
    return;
  }

  const targetUser = db.prepare('SELECT username, role FROM users WHERE username = ?').get(targetUsername) as
    | { username: string; role: UserRole }
    | undefined;
  if (!targetUser) {
    res.status(404).json({ error: 'User not found' });
    return;
  }

  if (targetUser.role === 'Admin' && nextRole !== 'Admin') {
    const adminCnt = db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'Admin'").get() as { cnt: number };
    if (adminCnt.cnt <= 1) {
      res.status(400).json({ error: 'Cannot demote the last remaining Administrator account' });
      return;
    }
  }

  db.prepare('UPDATE users SET role = ? WHERE username = ?').run(nextRole, targetUsername);
  const revoked = revokeUserSessions(targetUsername);
  logAudit(
    req.user!.username,
    req.user!.role,
    'UPDATE_USER_ROLE',
    'user',
    targetUsername,
    `Changed role ${targetUser.role} -> ${nextRole}; revoked ${revoked} sessions`,
    getClientIp(req)
  );
  res.json({ ok: true, username: targetUsername, role: nextRole, revokedSessions: revoked });
});

// ---------------------------------------------------------------------------
// Overview Analytics (100% SQLite-derived)
// ---------------------------------------------------------------------------

app.get('/api/overview', requireAuth(), (req: Request, res: Response) => {
  const scopeFilter = typeof req.query.scope === 'string' ? req.query.scope.trim().toLowerCase() : 'all';
  const assessmentFilter = typeof req.query.assessment_id === 'string' && req.query.assessment_id !== 'ALL'
    ? req.query.assessment_id.trim()
    : '';

  const allAssessments = db
    .prepare('SELECT id, authorization_status, status, authorized_at, exposure_context FROM assessments')
    .all() as Array<{
    id: string;
    authorization_status: string;
    status: string;
    authorized_at: string;
    exposure_context: string;
  }>;

  const isLabAsm = (a: { id: string; exposure_context?: string }) =>
    a.id.startsWith('ASM-LAB-') || a.exposure_context === 'Isolated Lab';

  const assessments = allAssessments.filter((a) => {
    if (assessmentFilter && a.id !== assessmentFilter) return false;
    if (scopeFilter === 'production') return !isLabAsm(a);
    if (scopeFilter === 'lab') return isLabAsm(a);
    return true;
  });
  const includedIds = new Set(assessments.map((a) => a.id));

  const allFindings = db
    .prepare('SELECT assessment_id, severity, category, cwe_id, cwe_name, owasp_id, owasp_name, owasp_version, validation_status, retest_status, cvss_score FROM findings')
    .all() as Array<{
    assessment_id: string;
    severity: string;
    category: string;
    cwe_id: string;
    cwe_name: string;
    owasp_id: string;
    owasp_name: string;
    owasp_version: string;
    validation_status: string;
    retest_status: string;
    cvss_score: number;
  }>;
  const findings = allFindings.filter((f) => includedIds.has(f.assessment_id));

  const allScanJobs = db
    .prepare(
      'SELECT id, assessment_id, scanner, scanner_version, scan_mode, target, status, findings_count, started_at, finished_at FROM scan_jobs ORDER BY started_at DESC LIMIT 40'
    )
    .all() as Array<{
    id: string;
    assessment_id: string;
    scanner: string;
    scanner_version: string;
    scan_mode: string;
    target: string;
    status: string;
    findings_count: number;
    started_at: string;
    finished_at: string;
  }>;
  const scanJobs = allScanJobs
    .filter((s) => includedIds.has(s.assessment_id))
    .slice(0, 20)
    .map((s) => ({ ...s, is_lab: s.assessment_id.startsWith('ASM-LAB-') }));

  const severityCounts: Record<string, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
  let unknownSeverityCount = 0;
  const categoryCounts: Record<string, number> = {};
  const owaspCounts: Record<string, number> = {};
  const owaspWebCounts: Record<string, number> = {};
  const owaspApiCounts: Record<string, number> = {};
  const cweCounts: Record<string, number> = {};
  const statusCounts: Record<string, number> = {};

  let openFindingsCount = 0;
  let openCvssSum = 0;
  let maxCvss = 0;

  for (const f of findings) {
    if (f.severity in severityCounts) {
      severityCounts[f.severity] += 1;
    } else {
      unknownSeverityCount += 1;
    }
    categoryCounts[f.category] = (categoryCounts[f.category] || 0) + 1;
    const owaspKey = `${f.owasp_id} ${f.owasp_name}`;
    owaspCounts[owaspKey] = (owaspCounts[owaspKey] || 0) + 1;
    if (String(f.owasp_id || '').toUpperCase().startsWith('API')) {
      owaspApiCounts[owaspKey] = (owaspApiCounts[owaspKey] || 0) + 1;
    } else {
      owaspWebCounts[owaspKey] = (owaspWebCounts[owaspKey] || 0) + 1;
    }
    const cweKey = f.cwe_name ? `${f.cwe_id} ${f.cwe_name}` : f.cwe_id;
    cweCounts[cweKey] = (cweCounts[cweKey] || 0) + 1;
    statusCounts[f.validation_status] = (statusCounts[f.validation_status] || 0) + 1;
    maxCvss = Math.max(maxCvss, Number(f.cvss_score || 0));
    if (!['Fixed', 'Retested', 'False Positive', 'Accepted Risk'].includes(f.validation_status)) {
      openFindingsCount += 1;
      openCvssSum += Number(f.cvss_score || 0);
    }
  }

  const assessmentStatusCounts: Record<string, number> = {};
  for (const a of assessments) {
    assessmentStatusCounts[a.authorization_status] = (assessmentStatusCounts[a.authorization_status] || 0) + 1;
  }

  const authorizedAssessments = assessments.filter(
    (a) => ['Authorized', 'In Progress', 'Completed'].includes(a.authorization_status) || Boolean(a.authorized_at)
  ).length;
  const completedAssessments = assessments.filter(
    (a) => a.status === 'Completed' || a.authorization_status === 'Completed'
  ).length;
  const fixedVulnerabilities = findings.filter((f) => ['Fixed', 'Retested'].includes(f.validation_status)).length;
  const executedScans = scanJobs.filter((s) => ['completed_clean', 'completed_with_findings'].includes(s.status)).length;
  const labAssessments = allAssessments.filter(isLabAsm).length;
  const productionAssessments = allAssessments.length - labAssessments;

  const hasVerifiedData = assessments.length > 0 && (findings.length > 0 || executedScans > 0);
  const remediationRatePct = findings.length > 0 ? Math.round((fixedVulnerabilities / findings.length) * 100) : 0;
  const authCoveragePct = assessments.length > 0 ? Math.round((authorizedAssessments / assessments.length) * 100) : 0;
  const postureScorePct = hasVerifiedData
    ? Math.max(0, Math.min(100, Math.round(authCoveragePct * 0.35 + (findings.length > 0 ? remediationRatePct : 100) * 0.65)))
    : null;

  res.json({
    metrics: {
      totalAssessments: assessments.length,
      productionAssessments,
      labAssessments,
      authorizedAssessments,
      completedAssessments,
      totalFindings: findings.length,
      openFindings: openFindingsCount,
      meanOpenCvss: openFindingsCount > 0 ? Number((openCvssSum / openFindingsCount).toFixed(1)) : 0,
      maxCvss: Number(maxCvss.toFixed(1)),
      remediationRatePct,
      criticalFindings: severityCounts.Critical,
      highFindings: severityCounts.High,
      unknownSeverityCount,
      pendingValidation: findings.filter((f) => ['New', 'Needs Review', 'Triaged'].includes(f.validation_status)).length,
      fixedVulnerabilities,
      retestPending: findings.filter((f) => ['Fixed', 'Retest Requested'].includes(f.validation_status)).length,
    },
    postureEvaluation: {
      status: hasVerifiedData ? 'Evaluated' : 'Insufficient Verified Data',
      scorePct: postureScorePct,
      message: hasVerifiedData
        ? `Evaluated from ${assessments.length} assessment(s), ${findings.length} finding(s), and ${executedScans} completed scan(s).`
        : 'Security Posture Cannot Yet Be Determined — no executed scans or verified findings exist in the selected scope.',
      formula: '0.35 × Authorization Coverage % + 0.65 × Verified Remediation % (capped 0–100%, requires >=1 completed scan or finding)',
      includedAssessments: assessments.length,
      excludedAssessments: allAssessments.length - assessments.length,
      executedScans,
      calculatedAt: new Date().toISOString(),
      historicalComparison: allAssessments.length >= 2 ? 'Available in Assessment Comparison' : 'No Historical Comparison',
    },
    charts: {
      severityCounts,
      categoryCounts,
      owaspCounts,
      owaspWebCounts,
      owaspApiCounts,
      cweCounts,
      statusCounts,
      assessmentStatusCounts,
      recentScans: scanJobs,
    },
  });
});

app.get('/api/search', requireAuth(), (req: Request, res: Response) => {
  const rawQ = typeof req.query.q === 'string' ? req.query.q.trim() : '';
  if (!rawQ || rawQ.length < 2) {
    res.json({ query: rawQ, assessments: [], findings: [], scans: [], evidence: [] });
    return;
  }
  const like = `%${rawQ.slice(0, 80)}%`;
  const assessments = db
    .prepare('SELECT id, name, target_name, target_url, authorization_status FROM assessments WHERE id LIKE ? OR name LIKE ? OR target_name LIKE ? OR target_url LIKE ? LIMIT 6')
    .all(like, like, like, like);
  const findings = db
    .prepare('SELECT id, assessment_id, title, severity, cvss_score, cwe_id, validation_status FROM findings WHERE id LIKE ? OR title LIKE ? OR cwe_id LIKE ? OR affected_location LIKE ? LIMIT 10')
    .all(like, like, like, like);
  const scans = db
    .prepare('SELECT id, assessment_id, scanner, status, target, started_at FROM scan_jobs WHERE id LIKE ? OR scanner LIKE ? OR target LIKE ? LIMIT 5')
    .all(like, like, like);
  const evidence = db
    .prepare('SELECT id, assessment_id, finding_id, title, filename FROM evidence_items WHERE id LIKE ? OR title LIKE ? OR filename LIKE ? LIMIT 5')
    .all(like, like, like);

  res.json({
    query: rawQ,
    assessments,
    findings,
    scans,
    evidence,
  });
});

// ---------------------------------------------------------------------------
// Assessments & Scope Manager
// ---------------------------------------------------------------------------

app.get('/api/assessments', requireAuth(), (_req: Request, res: Response) => {
  const rows = (db.prepare('SELECT * FROM assessments ORDER BY created_at DESC').all() as Array<Record<string, unknown>>).map((r) => ({
    ...r,
    is_lab: String(r.id || '').startsWith('ASM-LAB-') || r.exposure_context === 'Isolated Lab',
  }));
  res.json({ assessments: rows });
});

app.post('/api/assessments', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const { name, target_name, target_url, target_owner, methodology, testing_window, permitted_methods, expires_days } = req.body || {};
  if (!name || !target_name || !target_url || !target_owner) {
    res.status(400).json({ error: 'name, target_name, target_url, and target_owner are required' });
    return;
  }
  const cleanUrl = String(target_url).trim();
  if (!validateHttpUrl(cleanUrl)) {
    res.status(400).json({ error: 'target_url must be a valid http:// or https:// URL without userinfo or whitespace' });
    return;
  }
  const now = new Date();
  const days = Math.max(1, Math.min(365, Number(expires_days || 30)));
  const expiresAt = new Date(now.getTime() + days * 86400 * 1000).toISOString();
  const id = `ASM-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;

  db.prepare(
    `INSERT INTO assessments (
      id, name, target_name, target_url, target_owner, authorization_status, status,
      methodology, assessor, authorized_by, authorized_at, expires_at,
      testing_window, permitted_methods, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, 'Awaiting Authorization', 'Awaiting Authorization', ?, ?, '', '', ?, ?, ?, ?, ?)`
  ).run(
    id,
    String(name).trim().slice(0, 180),
    String(target_name).trim().slice(0, 180),
    cleanUrl,
    String(target_owner).trim().slice(0, 140),
    String(methodology || 'OWASP WSTG v4.2 + Static Analysis').slice(0, 240),
    req.user!.username,
    expiresAt,
    String(testing_window || '09:00-18:00 UTC').slice(0, 120),
    String(permitted_methods || 'SAST, Passive DAST, Manual Validation').slice(0, 240),
    now.toISOString(),
    now.toISOString()
  );

  logAudit(req.user!.username, req.user!.role, 'CREATE_ASSESSMENT', 'assessment', id, `Created assessment '${String(name).trim()}'`, getClientIp(req));
  res.status(201).json({ id });
});

app.post('/api/assessments/:id/authorize', requireAuth(['Admin']), (req: AuthedRequest, res: Response) => {
  const id = String(req.params.id);
  const now = new Date().toISOString();
  const info = db
    .prepare(
      `UPDATE assessments
       SET authorization_status = 'Authorized', status = 'Authorized', authorized_by = ?, authorized_at = ?, updated_at = ?
       WHERE id = ?`
    )
    .run(req.user!.username, now, now, id);
  if (info.changes === 0) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  logAudit(req.user!.username, req.user!.role, 'AUTHORIZE_ASSESSMENT', 'assessment', id, 'Explicitly authorized assessment scope', getClientIp(req));
  res.json({ ok: true });
});

app.patch('/api/assessments/:id', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const id = String(req.params.id);
  const status = req.body?.authorization_status;
  const allowed = ['Draft', 'Awaiting Authorization', 'Authorized', 'In Progress', 'Validation Pending', 'Completed', 'Archived'];
  if (!allowed.includes(status)) {
    res.status(400).json({ error: 'Invalid status' });
    return;
  }
  if (status === 'Authorized' && req.user!.role !== 'Admin') {
    res.status(403).json({ error: 'Only Admin users can grant scope authorization' });
    return;
  }
  const now = new Date().toISOString();
  const info = db
    .prepare('UPDATE assessments SET authorization_status = ?, status = ?, updated_at = ? WHERE id = ?')
    .run(status, status, now, id);
  if (info.changes === 0) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  logAudit(req.user!.username, req.user!.role, 'UPDATE_ASSESSMENT_STATUS', 'assessment', id, `Changed status to ${status}`, getClientIp(req));
  res.json({ ok: true });
});

app.patch('/api/assessments/:id/context', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const id = String(req.params.id);
  const critRaw = typeof req.body?.asset_criticality === 'string' ? req.body.asset_criticality.trim() : '';
  const expRaw = typeof req.body?.exposure_context === 'string' ? req.body.exposure_context.trim() : '';
  const validCrit = ['', 'Critical', 'High', 'Medium', 'Low'];
  const validExp = ['', 'Internet-Facing', 'Partner API', 'Internal', 'Isolated Lab'];
  if (!validCrit.includes(critRaw) || !validExp.includes(expRaw)) {
    res.status(400).json({ error: 'Invalid asset_criticality or exposure_context value' });
    return;
  }
  const now = new Date().toISOString();
  const info = db
    .prepare('UPDATE assessments SET asset_criticality = ?, exposure_context = ?, updated_at = ? WHERE id = ?')
    .run(critRaw, expRaw, now, id);
  if (info.changes === 0) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  logAudit(
    req.user!.username,
    req.user!.role,
    'UPDATE_ASSESSMENT_CONTEXT',
    'assessment',
    id,
    `criticality=${critRaw || 'Unconfigured'}, exposure=${expRaw || 'Unconfigured'}`,
    getClientIp(req)
  );
  res.json({ ok: true, asset_criticality: critRaw, exposure_context: expRaw });
});

app.get('/api/scope/:assessmentId', requireAuth(), (req: Request, res: Response) => {
  const rules = db.prepare('SELECT * FROM scope_rules WHERE assessment_id = ? ORDER BY id ASC').all(String(req.params.assessmentId));
  res.json({ rules });
});

app.post('/api/scope/:assessmentId/rules', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const assessmentId = String(req.params.assessmentId);
  if (!assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  const { rule_type, pattern, allow_active } = req.body || {};
  if (!['domain', 'url', 'ip_cidr', 'exclude'].includes(rule_type) || !pattern || typeof pattern !== 'string' || !pattern.trim()) {
    res.status(400).json({ error: 'Valid rule_type and non-empty pattern are required' });
    return;
  }
  if (allow_active && req.user!.role !== 'Admin') {
    res.status(403).json({ error: 'Only Admin users can enable active scan authorization on scope rules' });
    return;
  }
  const info = db
    .prepare('INSERT INTO scope_rules (assessment_id, rule_type, pattern, allow_active, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(assessmentId, rule_type, pattern.trim().slice(0, 300), allow_active ? 1 : 0, new Date().toISOString());

  logAudit(req.user!.username, req.user!.role, 'ADD_SCOPE_RULE', 'scope_rule', String(info.lastInsertRowid), `${rule_type}: ${pattern.trim()}`, getClientIp(req));
  res.status(201).json({ id: info.lastInsertRowid });
});

app.delete('/api/scope/rules/:ruleId', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const ruleId = String(req.params.ruleId);
  const numericId = Number(ruleId);
  if (!Number.isInteger(numericId) || numericId <= 0) {
    res.status(400).json({ error: 'Invalid scope rule ID' });
    return;
  }
  const info = db.prepare('DELETE FROM scope_rules WHERE id = ?').run(numericId);
  if (info.changes === 0) {
    res.status(404).json({ error: 'Scope rule not found' });
    return;
  }
  logAudit(req.user!.username, req.user!.role, 'DELETE_SCOPE_RULE', 'scope_rule', ruleId, 'Removed scope rule', getClientIp(req));
  res.json({ ok: true });
});

app.post('/api/scope/validate', requireAuth(), async (req: Request, res: Response) => {
  const { target, assessment_id, mode } = req.body || {};
  if (!target || !assessment_id) {
    res.status(400).json({ error: 'target and assessment_id are required' });
    return;
  }
  const scanMode = mode === 'active' ? 'active' : 'passive';
  const result = await runPythonCli(['validate-scope', '--target', String(target), '--assessment-id', String(assessment_id), '--mode', scanMode]);
  try {
    res.status(200).json(JSON.parse(result.stdout));
  } catch {
    res.status(500).json({ error: 'Scope validation failed' });
  }
});

// ---------------------------------------------------------------------------
// Vulnerability Findings Engine
// ---------------------------------------------------------------------------

app.get('/api/findings', requireAuth(), (req: Request, res: Response) => {
  const assessmentId = typeof req.query.assessment_id === 'string' ? req.query.assessment_id : '';
  const rows = (
    assessmentId
      ? db.prepare('SELECT * FROM findings WHERE assessment_id = ? ORDER BY cvss_score DESC, created_at DESC').all(assessmentId)
      : db.prepare('SELECT * FROM findings ORDER BY cvss_score DESC, created_at DESC').all()
  ) as Array<Record<string, unknown>>;
  res.json({
    findings: rows.map((f) => ({
      ...f,
      is_lab: String(f.assessment_id || '').startsWith('ASM-LAB-'),
    })),
  });
});

app.post('/api/findings', requireAuth(['Admin', 'Tester']), async (req: AuthedRequest, res: Response) => {
  const body = req.body || {};
  const assessmentId = typeof body.assessment_id === 'string' ? body.assessment_id.trim() : '';
  const title = typeof body.title === 'string' ? body.title.trim() : '';
  const category = typeof body.category === 'string' ? body.category.trim() : '';
  const cweId = typeof body.cwe_id === 'string' ? body.cwe_id.trim() : String(body.cwe_id || '').trim();
  const affectedLocation = typeof body.affected_location === 'string' ? body.affected_location.trim() : '';
  const affectedParameter = typeof body.affected_parameter === 'string' ? body.affected_parameter.trim() : '';
  const description = typeof body.description === 'string' ? body.description.trim() : '';
  const evidenceSummary = typeof body.evidence_summary === 'string' ? body.evidence_summary.trim() : '';
  const impact = typeof body.impact === 'string' ? body.impact.trim() : '';
  const remediation = typeof body.remediation === 'string' ? body.remediation.trim() : '';
  const reproductionSteps = typeof body.reproduction_steps === 'string' ? body.reproduction_steps.trim() : '';
  const cvssVector = typeof body.cvss_vector === 'string' ? body.cvss_vector.trim() : '';
  const scoringRationale = typeof body.scoring_rationale === 'string' ? body.scoring_rationale.trim() : '';
  const confidence = ['High', 'Medium', 'Low'].includes(body.confidence) ? body.confidence : 'High';
  const validationStatus = ['New', 'Needs Review', 'Confirmed', 'Remediation Required'].includes(body.validation_status)
    ? body.validation_status
    : 'Needs Review';

  if (!assessmentId || !title || !category || !cweId || !affectedLocation || !description || !evidenceSummary || !impact || !remediation || !cvssVector) {
    res.status(400).json({
      error: 'assessment_id, title, category, cwe_id, affected_location, description, evidence_summary, impact, remediation, and cvss_vector are required',
    });
    return;
  }
  if (!assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }

  const cliArgs = [
    'findings',
    'create',
    '--assessment-id', assessmentId,
    '--title', title.slice(0, 200),
    '--category', category.slice(0, 100),
    '--cwe-id', cweId.slice(0, 32),
    '--affected-location', affectedLocation.slice(0, 300),
    '--affected-parameter', affectedParameter.slice(0, 120),
    '--description', description.slice(0, 4000),
    '--evidence-summary', evidenceSummary.slice(0, 8000),
    '--impact', impact.slice(0, 2000),
    '--remediation', remediation.slice(0, 2000),
    '--reproduction-steps', reproductionSteps.slice(0, 4000),
    '--cvss-vector', cvssVector,
    '--scoring-rationale', scoringRationale.slice(0, 1000),
    '--discovery-source', `Manual (${req.user!.username})`,
    '--confidence', confidence,
    '--validation-status', validationStatus,
  ];

  const result = await runPythonCli(cliArgs);
  if (result.code !== 0) {
    let errMsg = 'Invalid CVSS 4.0 vector or finding parameters';
    try {
      const errJson = JSON.parse(result.stderr || '{}');
      if (errJson.error) errMsg = String(errJson.error);
    } catch {
      // keep generic error message
    }
    res.status(400).json({ error: errMsg });
    return;
  }

  try {
    const parsed = JSON.parse(result.stdout) as { id: string; cvss_score: number; severity: string };
    logAudit(
      req.user!.username,
      req.user!.role,
      'CREATE_FINDING',
      'finding',
      parsed.id,
      `Created finding '${title}' (${parsed.severity}, CVSS ${parsed.cvss_score})`,
      getClientIp(req)
    );
    res.status(201).json(parsed);
  } catch {
    res.status(500).json({ error: 'Failed to create finding' });
  }
});

app.get('/api/findings/:id', requireAuth(), (req: Request, res: Response) => {
  const id = String(req.params.id);
  const finding = db.prepare('SELECT * FROM findings WHERE id = ?').get(id);
  if (!finding) {
    res.status(404).json({ error: 'Finding not found' });
    return;
  }
  const history = db.prepare('SELECT * FROM finding_history WHERE finding_id = ? ORDER BY changed_at DESC').all(id);
  res.json({ finding, history });
});

app.patch('/api/findings/:id', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const id = String(req.params.id);
  const row = db.prepare('SELECT * FROM findings WHERE id = ?').get(id) as unknown as FindingRow | undefined;
  if (!row) {
    res.status(404).json({ error: 'Finding not found' });
    return;
  }

  const newStatus = req.body?.validation_status;
  const newSeverity = req.body?.severity;
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : '';

  const validStatuses = ALL_LIFECYCLE_STATUSES as readonly string[];
  const validSeverities = ['Critical', 'High', 'Medium', 'Low', 'Informational'];

  if (newStatus && !validStatuses.includes(newStatus)) {
    res.status(400).json({ error: 'Invalid validation_status' });
    return;
  }
  if (newSeverity && !validSeverities.includes(newSeverity)) {
    res.status(400).json({ error: 'Invalid severity' });
    return;
  }
  if (newStatus === 'Accepted Risk') {
    if (req.user!.role !== 'Admin') {
      res.status(403).json({ error: 'Only Admin users can approve Accepted Risk status' });
      return;
    }
    if (reason.length < 10) {
      res.status(400).json({ error: 'Accepted Risk requires a justification reason of at least 10 characters' });
      return;
    }
  }

  const now = new Date().toISOString();
  const finalStatus = newStatus || row.validation_status;
  const finalSeverity = newSeverity || row.severity;
  const finalRetest = finalStatus === 'Retested' ? 'Verified Fixed' : row.retest_status;

  if (finalStatus !== row.validation_status) {
    db.prepare(
      'INSERT INTO finding_history (finding_id, changed_by, field_name, old_value, new_value, reason, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(id, req.user!.username, 'validation_status', row.validation_status, finalStatus, reason, now);
  }
  if (finalSeverity !== row.severity) {
    db.prepare(
      'INSERT INTO finding_history (finding_id, changed_by, field_name, old_value, new_value, reason, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(id, req.user!.username, 'severity', row.severity, finalSeverity, reason || 'Manual severity override', now);
  }

  const acceptedBy = finalStatus === 'Accepted Risk' ? req.user!.username : row.risk_accepted_by;
  const acceptedAt = finalStatus === 'Accepted Risk' ? now : row.risk_accepted_at;
  const acceptedReason = finalStatus === 'Accepted Risk' ? reason : row.risk_acceptance_reason;
  const verifiedBy = finalStatus === 'Retested' ? req.user!.username : row.verified_by;
  const verifiedAt = finalStatus === 'Retested' ? now : row.verified_at;

  db.prepare(
    `UPDATE findings
     SET validation_status = ?, severity = ?, retest_status = ?,
         risk_accepted_by = ?, risk_accepted_at = ?, risk_acceptance_reason = ?,
         verified_by = ?, verified_at = ?, updated_at = ?
     WHERE id = ?`
  ).run(finalStatus, finalSeverity, finalRetest, acceptedBy, acceptedAt, acceptedReason, verifiedBy, verifiedAt, now, id);

  logAudit(req.user!.username, req.user!.role, 'UPDATE_FINDING', 'finding', id, `status=${finalStatus}, severity=${finalSeverity}`, getClientIp(req));
  res.json({ ok: true });
});

app.patch('/api/findings/:id/lifecycle', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const id = String(req.params.id);
  const row = db.prepare('SELECT * FROM findings WHERE id = ?').get(id) as unknown as FindingRow | undefined;
  if (!row) {
    res.status(404).json({ error: 'Finding not found' });
    return;
  }

  const body = req.body || {};
  const nextStatus = typeof body.validation_status === 'string' ? body.validation_status.trim() : row.validation_status;
  const assignedTo = typeof body.assigned_to === 'string' ? body.assigned_to.trim() : row.assigned_to;
  const dueDate = typeof body.due_date === 'string' ? body.due_date.trim() : row.due_date;
  const remediationNotes = typeof body.remediation_notes === 'string' ? body.remediation_notes.trim().slice(0, 2000) : row.remediation_notes;
  const retestResult = typeof body.retest_result === 'string' ? body.retest_result.trim() : '';
  const riskReason = typeof body.risk_acceptance_reason === 'string' ? body.risk_acceptance_reason.trim().slice(0, 1000) : '';
  const reason = typeof body.reason === 'string' ? body.reason.trim().slice(0, 500) : '';

  if (!(ALL_LIFECYCLE_STATUSES as readonly string[]).includes(nextStatus)) {
    res.status(400).json({ error: 'Invalid lifecycle validation_status' });
    return;
  }
  if (dueDate && !/^\d{4}-\d{2}-\d{2}$/.test(dueDate)) {
    res.status(400).json({ error: 'due_date must use YYYY-MM-DD format' });
    return;
  }
  if (assignedTo) {
    const userRow = db.prepare('SELECT username FROM users WHERE username = ?').get(assignedTo);
    if (!userRow) {
      res.status(400).json({ error: `Assignee '${assignedTo}' is not a registered user` });
      return;
    }
  }
  if (nextStatus === 'Accepted Risk') {
    if (req.user!.role !== 'Admin') {
      res.status(403).json({ error: 'Only Admin users can approve Accepted Risk exceptions' });
      return;
    }
    if (riskReason.length < 10) {
      res.status(400).json({ error: 'Risk acceptance requires justification of at least 10 characters' });
      return;
    }
  }
  if (nextStatus === 'Fixed' && !remediationNotes && !row.remediation_notes) {
    res.status(400).json({ error: 'Marking a finding Fixed requires remediation_notes documenting the fix' });
    return;
  }
  const normalizedRetest =
    retestResult === 'Passed'
      ? 'Passed - Verified Fixed'
      : retestResult === 'Failed'
        ? 'Failed - Still Vulnerable'
        : retestResult;

  if (nextStatus === 'Retested' && !['Passed - Verified Fixed', 'Failed - Still Vulnerable'].includes(normalizedRetest)) {
    res.status(400).json({ error: 'Retest verification requires retest_result ("Passed" or "Failed")' });
    return;
  }

  const now = new Date().toISOString();
  let effectiveStatus = nextStatus;
  let effectiveRetestStatus = row.retest_status;
  let retestRequestedBy = row.retest_requested_by;
  let retestRequestedAt = row.retest_requested_at;
  let finalRetestResult = row.retest_result;
  let verifiedBy = row.verified_by;
  let verifiedAt = row.verified_at;
  let acceptedBy = row.risk_accepted_by;
  let acceptedAt = row.risk_accepted_at;
  let finalRiskReason = row.risk_acceptance_reason;

  if (nextStatus === 'Retest Requested') {
    retestRequestedBy = req.user!.username;
    retestRequestedAt = now;
    effectiveRetestStatus = 'Retest Requested';
  } else if (nextStatus === 'Retested') {
    verifiedBy = req.user!.username;
    verifiedAt = now;
    finalRetestResult = normalizedRetest;
    if (normalizedRetest === 'Passed - Verified Fixed') {
      effectiveStatus = 'Retested';
      effectiveRetestStatus = 'Verified Fixed';
    } else {
      effectiveStatus = 'Remediation Required';
      effectiveRetestStatus = 'Retest Failed - Reopened';
    }
  } else if (nextStatus === 'Accepted Risk') {
    acceptedBy = req.user!.username;
    acceptedAt = now;
    finalRiskReason = riskReason;
  }

  db.exec('BEGIN IMMEDIATE');
  try {
    const recordChange = (field: string, oldVal: string, newVal: string, note: string) => {
      if (oldVal !== newVal) {
        db.prepare(
          'INSERT INTO finding_history (finding_id, changed_by, field_name, old_value, new_value, reason, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
        ).run(id, req.user!.username, field, oldVal, newVal, note, now);
      }
    };
    recordChange('validation_status', row.validation_status, effectiveStatus, reason || retestResult || riskReason || remediationNotes);
    recordChange('assigned_to', row.assigned_to, assignedTo, reason || 'Owner updated');
    recordChange('due_date', row.due_date, dueDate, reason || 'SLA deadline updated');
    if (remediationNotes && remediationNotes !== row.remediation_notes) {
      recordChange('remediation_notes', row.remediation_notes, remediationNotes, reason || 'Remediation note logged');
    }

    db.prepare(
      `UPDATE findings
       SET validation_status = ?, retest_status = ?, assigned_to = ?, due_date = ?,
           remediation_notes = ?, retest_requested_by = ?, retest_requested_at = ?,
           retest_result = ?, verified_by = ?, verified_at = ?,
           risk_acceptance_reason = ?, risk_accepted_by = ?, risk_accepted_at = ?, updated_at = ?
       WHERE id = ?`
    ).run(
      effectiveStatus,
      effectiveRetestStatus,
      assignedTo,
      dueDate,
      remediationNotes,
      retestRequestedBy,
      retestRequestedAt,
      finalRetestResult,
      verifiedBy,
      verifiedAt,
      finalRiskReason,
      acceptedBy,
      acceptedAt,
      now,
      id
    );
    db.exec('COMMIT');
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // ignore
    }
    throw err;
  }

  logAudit(
    req.user!.username,
    req.user!.role,
    'LIFECYCLE_TRANSITION',
    'finding',
    id,
    `status=${effectiveStatus}, assigned_to=${assignedTo || 'unassigned'}, due=${dueDate || 'none'}`,
    getClientIp(req)
  );
  res.json({ ok: true, validation_status: effectiveStatus, retest_status: effectiveRetestStatus });
});

app.post('/api/findings/import-bandit-baseline', requireAuth(['Admin', 'Tester']), async (req: AuthedRequest, res: Response) => {
  const assessmentId = typeof req.body?.assessment_id === 'string' && req.body.assessment_id.trim()
    ? req.body.assessment_id.trim()
    : 'ASM-LAB-VULN';
  if (!assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  const baselinePath = path.join(WORKSPACE_ROOT, 'reports', 'bandit_vulnerable_baseline.json');
  if (!fs.existsSync(baselinePath)) {
    res.status(404).json({ error: 'Historical Bandit baseline JSON not found' });
    return;
  }

  const result = await runPythonCli([
    'findings',
    'import-bandit',
    '--assessment-id',
    assessmentId,
    '--file',
    baselinePath,
  ]);
  if (result.code !== 0) {
    res.status(500).json({ error: 'Failed to ingest Bandit baseline artifact' });
    return;
  }
  try {
    const parsed = JSON.parse(result.stdout);
    logAudit(req.user!.username, req.user!.role, 'IMPORT_BANDIT_BASELINE', 'assessment', assessmentId, 'Ingested historical Bandit 1.9.4 JSON artifact', getClientIp(req));
    res.json(parsed);
  } catch {
    res.status(500).json({ error: 'Invalid Bandit ingestion output' });
  }
});

// ---------------------------------------------------------------------------
// Scanners (SAST, DAST, Dependencies, Doctor, History)
// ---------------------------------------------------------------------------

app.get('/api/scanners/doctor', requireAuth(), async (_req: Request, res: Response) => {
  const result = await runPythonCli(['doctor']);
  try {
    res.json(JSON.parse(result.stdout));
  } catch {
    res.status(500).json({ error: 'Doctor check failed' });
  }
});

app.post('/api/scanners/sast', requireAuth(['Admin', 'Tester']), createSlidingRateLimiter('scan-sast', 20, 60_000), async (req: AuthedRequest, res: Response) => {
  const relPath = typeof req.body?.path === 'string' ? req.body.path.trim() : 'lab';
  const assessmentId = typeof req.body?.assessment_id === 'string' ? req.body.assessment_id.trim() : '';
  if (assessmentId && !assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  const resolved = path.resolve(WORKSPACE_ROOT, relPath);
  if (resolved !== WORKSPACE_ROOT && !resolved.startsWith(WORKSPACE_ROOT + path.sep)) {
    res.status(403).json({ error: 'Target path must remain inside workspace root' });
    return;
  }

  const args = ['sast', '--path', resolved];
  if (assessmentId) args.push('--assessment-id', assessmentId);
  const result = await runPythonCli(args);
  try {
    const parsed = JSON.parse(result.stdout);
    logAudit(req.user!.username, req.user!.role, 'RUN_SAST_SCAN', 'assessment', parsed.assessment_id || assessmentId, `Scanned ${relPath}`, getClientIp(req));
    res.json(parsed);
  } catch {
    res.status(500).json({ error: 'SAST execution failed' });
  }
});

app.post('/api/scanners/dast', requireAuth(['Admin', 'Tester']), createSlidingRateLimiter('scan-dast', 20, 60_000), async (req: AuthedRequest, res: Response) => {
  const target = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
  const assessmentId = typeof req.body?.assessment_id === 'string' ? req.body.assessment_id.trim() : '';
  const mode = req.body?.mode === 'active' ? 'active' : 'passive';
  if (!target || !assessmentId) {
    res.status(400).json({ error: 'target and assessment_id are required' });
    return;
  }
  if (!assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  const result = await runPythonCli(['scan', '--target', target, '--assessment-id', assessmentId, '--mode', mode]);
  if (result.code === 2) {
    let reason = 'Target failed scope authorization check';
    try {
      const errObj = JSON.parse(result.stderr || '{}');
      if (errObj.reason) reason = String(errObj.reason);
    } catch {
      // keep default
    }
    res.status(403).json({ error: reason });
    return;
  }
  try {
    const parsed = JSON.parse(result.stdout);
    logAudit(req.user!.username, req.user!.role, 'RUN_DAST_SCAN', 'assessment', assessmentId, `${mode} scan on ${target}`, getClientIp(req));
    res.json(parsed);
  } catch {
    res.status(500).json({ error: 'DAST execution failed' });
  }
});

app.post('/api/scanners/dependencies', requireAuth(['Admin', 'Tester']), createSlidingRateLimiter('scan-dep', 20, 60_000), async (req: AuthedRequest, res: Response) => {
  const relPath = typeof req.body?.path === 'string' ? req.body.path.trim() : '.';
  const assessmentId = typeof req.body?.assessment_id === 'string' ? req.body.assessment_id.trim() : '';
  if (assessmentId && !assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  const resolved = path.resolve(WORKSPACE_ROOT, relPath);
  if (resolved !== WORKSPACE_ROOT && !resolved.startsWith(WORKSPACE_ROOT + path.sep)) {
    res.status(403).json({ error: 'Target path must remain inside workspace root' });
    return;
  }
  const args = ['dependencies', '--path', resolved];
  if (assessmentId) args.push('--assessment-id', assessmentId);
  const result = await runPythonCli(args);
  try {
    const parsed = JSON.parse(result.stdout);
    logAudit(req.user!.username, req.user!.role, 'RUN_DEPENDENCY_AUDIT', 'assessment', parsed.assessment_id || assessmentId, `Inventoried ${relPath}`, getClientIp(req));
    res.json(parsed);
  } catch {
    res.status(500).json({ error: 'Dependency audit failed' });
  }
});

app.get('/api/scans', requireAuth(), (_req: Request, res: Response) => {
  const scans = db.prepare('SELECT * FROM scan_jobs ORDER BY started_at DESC').all();
  res.json({ scans });
});

app.get('/api/dependencies', requireAuth(), (_req: Request, res: Response) => {
  const dependencies = db.prepare('SELECT * FROM dependencies ORDER BY detected_at DESC').all();
  res.json({ dependencies });
});

// ---------------------------------------------------------------------------
// API Security Module (OpenAPI 3.x & Postman Collection v2.1 Import)
// ---------------------------------------------------------------------------

app.get('/api/api-security', requireAuth(), (_req: Request, res: Response) => {
  const endpoints = db.prepare('SELECT * FROM api_endpoints ORDER BY created_at DESC').all();
  res.json({ endpoints });
});

app.post('/api/api-security/import', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const { assessment_id, spec_text } = req.body || {};
  const assessmentId = typeof assessment_id === 'string' ? assessment_id.trim() : '';
  if (!assessmentId || typeof spec_text !== 'string') {
    res.status(400).json({ error: 'assessment_id and spec_text JSON are required' });
    return;
  }
  if (!assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(spec_text) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      res.status(400).json({ error: 'Specification root must be a JSON object' });
      return;
    }
  } catch {
    res.status(400).json({ error: 'Specification must be valid JSON (OpenAPI 3.x or Postman v2.1)' });
    return;
  }

  const MAX_ENDPOINTS = 500;
  const MAX_DEPTH = 10;
  const now = new Date().toISOString();
  const imported: Array<{ method: string; path: string }> = [];

  if (parsed.paths && typeof parsed.paths === 'object' && !Array.isArray(parsed.paths)) {
    const pathsObj = parsed.paths as Record<string, Record<string, { summary?: string; security?: unknown[] }>>;
    const globalSec = Array.isArray(parsed.security) && parsed.security.length > 0;
    for (const [epPath, methodsObj] of Object.entries(pathsObj)) {
      if (imported.length >= MAX_ENDPOINTS) break;
      if (!methodsObj || typeof methodsObj !== 'object') continue;
      for (const [method, details] of Object.entries(methodsObj)) {
        if (imported.length >= MAX_ENDPOINTS) break;
        const mUpper = method.toUpperCase();
        if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'].includes(mUpper)) continue;
        const opSec = Array.isArray(details?.security) ? details.security.length > 0 : globalSec;
        const hasIdParam = /\{[^}]+\}/.test(epPath);
        const category = hasIdParam
          ? 'API1:2023 Broken Object Level Authorization'
          : !opSec
            ? 'API2:2023 Broken Authentication'
            : 'API5:2023 Broken Function Level Authorization';

        db.prepare(
          `INSERT INTO api_endpoints (
            id, assessment_id, method, path, summary, auth_required, security_scheme,
            owasp_api_category, test_status, notes, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Needs Review', ?, ?)`
        ).run(
          `API-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
          assessmentId,
          mUpper,
          epPath.slice(0, 300),
          String(details?.summary || '').slice(0, 300),
          opSec ? 1 : 0,
          opSec ? 'Declared Security Scheme' : 'None Declared',
          category,
          'Imported from OpenAPI specification — manual authorization verification required.',
          now
        );
        imported.push({ method: mUpper, path: epPath });
      }
    }
  } else if (Array.isArray(parsed.item)) {
    const walkPostman = (items: Array<Record<string, unknown>>, depth: number) => {
      if (depth > MAX_DEPTH || imported.length >= MAX_ENDPOINTS) return;
      for (const item of items) {
        if (imported.length >= MAX_ENDPOINTS) break;
        if (!item || typeof item !== 'object') continue;
        if (Array.isArray(item.item)) {
          walkPostman(item.item as Array<Record<string, unknown>>, depth + 1);
        } else if (item.request && typeof item.request === 'object') {
          const reqObj = item.request as { method?: string; url?: { raw?: string } | string; auth?: unknown };
          const method = String(reqObj.method || 'GET').toUpperCase().slice(0, 16);
          const rawUrl = typeof reqObj.url === 'string' ? reqObj.url : String(reqObj.url?.raw || '/');
          const authReq = Boolean(reqObj.auth);
          db.prepare(
            `INSERT INTO api_endpoints (
              id, assessment_id, method, path, summary, auth_required, security_scheme,
              owasp_api_category, test_status, notes, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Needs Review', ?, ?)`
          ).run(
            `API-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
            assessmentId,
            method,
            rawUrl.slice(0, 300),
            String(item.name || '').slice(0, 300),
            authReq ? 1 : 0,
            authReq ? 'Postman Auth Configured' : 'Unauthenticated / Inherited',
            'API1:2023 Broken Object Level Authorization',
            'Imported from Postman collection — manual validation pending.',
            now
          );
          imported.push({ method, path: rawUrl });
        }
      }
    };
    walkPostman(parsed.item as Array<Record<string, unknown>>, 0);
  } else {
    res.status(400).json({ error: 'Unrecognized JSON format. Provide OpenAPI ("paths") or Postman Collection ("item").' });
    return;
  }

  logAudit(req.user!.username, req.user!.role, 'IMPORT_API_SPEC', 'assessment', assessmentId, `Imported ${imported.length} API endpoints`, getClientIp(req));
  res.status(201).json({ importedCount: imported.length, endpoints: imported });
});

app.patch('/api/api-security/:id', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const id = String(req.params.id);
  const { test_status, owasp_api_category, notes } = req.body || {};
  if (!['Needs Review', 'Tested Safe', 'Vulnerable', 'Not Applicable'].includes(test_status)) {
    res.status(400).json({ error: 'Invalid test_status' });
    return;
  }
  const info = db
    .prepare('UPDATE api_endpoints SET test_status = ?, owasp_api_category = ?, notes = ? WHERE id = ?')
    .run(test_status, String(owasp_api_category || 'API1:2023 Broken Object Level Authorization'), String(notes || ''), id);
  if (info.changes === 0) {
    res.status(404).json({ error: 'API endpoint not found' });
    return;
  }
  logAudit(req.user!.username, req.user!.role, 'UPDATE_API_ENDPOINT', 'api_endpoint', id, `Updated status to ${test_status}`, getClientIp(req));
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Evidence Vault (SHA-256 + Confinement + Symlink Rejection + Redaction)
// ---------------------------------------------------------------------------

app.get('/api/evidence', requireAuth(), (_req: Request, res: Response) => {
  const items = db.prepare('SELECT * FROM evidence_items ORDER BY created_at DESC').all();
  res.json({ evidence: items });
});

app.post('/api/evidence', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const { assessment_id, finding_id, title, evidence_type, filename, content } = req.body || {};
  const assessmentId = typeof assessment_id === 'string' ? assessment_id.trim() : '';
  if (!assessmentId || !title || !filename || typeof content !== 'string') {
    res.status(400).json({ error: 'assessment_id, title, filename, and content are required' });
    return;
  }
  if (!assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  if (content.includes('\0')) {
    res.status(400).json({ error: 'Text evidence content must not contain NUL bytes' });
    return;
  }

  const contentBytes = Buffer.from(content, 'utf8');
  if (contentBytes.length > 5 * 1024 * 1024) {
    res.status(400).json({ error: 'Evidence exceeds 5 MB size limit' });
    return;
  }

  const safeFilename = sanitizeSafeSegment(String(filename), 'evidence.txt');
  const ext = path.extname(safeFilename).toLowerCase();
  const allowedExt = new Set(['.txt', '.log', '.json', '.http', '.md', '.xml', '.csv']);
  if (!allowedExt.has(ext)) {
    res.status(400).json({ error: `Unsupported extension '${ext}'. Allowed text evidence extensions: ${Array.from(allowedExt).join(', ')}` });
    return;
  }

  const safeAssess = sanitizeSafeSegment(assessmentId, 'assessment');
  const assessDir = path.resolve(EVIDENCE_ROOT, safeAssess);
  if (assessDir === EVIDENCE_ROOT || !assessDir.startsWith(EVIDENCE_ROOT + path.sep)) {
    res.status(403).json({ error: 'Invalid assessment path' });
    return;
  }
  if (fs.existsSync(assessDir) && fs.lstatSync(assessDir).isSymbolicLink()) {
    res.status(403).json({ error: 'Symlinked evidence directory rejected' });
    return;
  }
  fs.mkdirSync(assessDir, { recursive: true });

  const id = `EVD-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
  const targetPath = path.resolve(assessDir, `${id}_${safeFilename}`);
  if (!targetPath.startsWith(assessDir + path.sep)) {
    res.status(403).json({ error: 'Path traversal blocked' });
    return;
  }

  fs.writeFileSync(targetPath, contentBytes, { mode: 0o600 });
  const sha256 = crypto.createHash('sha256').update(contentBytes).digest('hex');
  const redacted = redactSensitiveText(content.slice(0, 4000));
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO evidence_items (
      id, assessment_id, finding_id, title, evidence_type, filename,
      stored_path, file_size, mime_type, sha256_hash, redacted_preview, uploaded_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'text/plain', ?, ?, ?, ?)`
  ).run(
    id,
    assessmentId,
    String(finding_id || ''),
    String(title).trim().slice(0, 180),
    String(evidence_type || 'HTTP Request / Log').slice(0, 80),
    safeFilename,
    targetPath,
    contentBytes.length,
    sha256,
    redacted,
    req.user!.username,
    now
  );

  logAudit(req.user!.username, req.user!.role, 'UPLOAD_EVIDENCE', 'evidence', id, `Stored ${safeFilename} (sha256:${sha256.slice(0, 12)})`, getClientIp(req));
  res.status(201).json({ id, sha256_hash: sha256, redacted_preview: redacted });
});

app.get('/api/evidence/:id/verify', requireAuth(), (req: Request, res: Response) => {
  const row = db.prepare('SELECT stored_path, sha256_hash FROM evidence_items WHERE id = ?').get(String(req.params.id)) as
    | { stored_path: string; sha256_hash: string }
    | undefined;
  if (!row) {
    res.status(404).json({ error: 'Evidence not found' });
    return;
  }
  const safePath = resolveConfinedNonSymlink(EVIDENCE_ROOT, row.stored_path);
  if (!safePath) {
    res.json({ valid: false, reason: 'File missing, symlinked, or outside confined vault' });
    return;
  }
  const actual = crypto.createHash('sha256').update(fs.readFileSync(safePath)).digest('hex');
  res.json({
    valid: actual === row.sha256_hash,
    expected: row.sha256_hash,
    actual,
  });
});

app.get('/api/evidence/:id/download', requireAuth(), (req: Request, res: Response) => {
  const row = db.prepare('SELECT filename, stored_path FROM evidence_items WHERE id = ?').get(String(req.params.id)) as
    | { filename: string; stored_path: string }
    | undefined;
  if (!row) {
    res.status(404).json({ error: 'Evidence not found' });
    return;
  }
  const safePath = resolveConfinedNonSymlink(EVIDENCE_ROOT, row.stored_path);
  if (!safePath) {
    res.status(404).json({ error: 'Evidence file unavailable' });
    return;
  }
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.download(safePath, sanitizeSafeSegment(row.filename, 'evidence.txt'));
});

app.delete('/api/evidence/:id', requireAuth(['Admin', 'Tester']), (req: AuthedRequest, res: Response) => {
  const id = String(req.params.id);
  const row = db.prepare('SELECT stored_path, filename FROM evidence_items WHERE id = ?').get(id) as
    | { stored_path: string; filename: string }
    | undefined;
  if (!row) {
    res.status(404).json({ error: 'Evidence not found' });
    return;
  }
  const safePath = resolveConfinedNonSymlink(EVIDENCE_ROOT, row.stored_path);
  if (safePath) {
    fs.unlinkSync(safePath);
  }
  db.prepare('DELETE FROM evidence_items WHERE id = ?').run(id);
  logAudit(req.user!.username, req.user!.role, 'DELETE_EVIDENCE', 'evidence', id, `Deleted evidence ${row.filename}`, getClientIp(req));
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Report Generation & Downloads (HTML, PDF, JSON)
// ---------------------------------------------------------------------------

app.get('/api/reports', requireAuth(), (_req: Request, res: Response) => {
  const rows = db.prepare('SELECT * FROM reports ORDER BY created_at DESC').all();
  res.json({ reports: rows });
});

app.post('/api/reports/generate', requireAuth(['Admin', 'Tester']), createSlidingRateLimiter('gen-report', 20, 60_000), async (req: AuthedRequest, res: Response) => {
  const assessmentId = typeof req.body?.assessment_id === 'string' ? req.body.assessment_id.trim() : '';
  const format = ['html', 'pdf', 'json'].includes(req.body?.format) ? req.body.format : 'html';
  const validTypes = ['executive', 'technical', 'vulnerability', 'remediation', 'evidence', 'comparison'];
  const reportType = validTypes.includes(req.body?.report_type) ? req.body.report_type : 'technical';
  const compareId = typeof req.body?.compare_assessment_id === 'string' ? req.body.compare_assessment_id.trim() : '';
  if (!assessmentId) {
    res.status(400).json({ error: 'assessment_id is required' });
    return;
  }
  if (!assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  if (compareId && !assessmentExists(compareId)) {
    res.status(404).json({ error: 'Comparison assessment not found' });
    return;
  }
  const cliArgs = [
    'report',
    '--assessment-id',
    assessmentId,
    '--format',
    format,
    '--report-type',
    reportType,
    '--output-dir',
    REPORTS_ROOT,
  ];
  if (compareId) {
    cliArgs.push('--compare-assessment-id', compareId);
  }
  const result = await runPythonCli(cliArgs);
  if (result.code !== 0) {
    res.status(500).json({ error: 'Report generation failed' });
    return;
  }
  try {
    const parsed = JSON.parse(result.stdout);
    logAudit(
      req.user!.username,
      req.user!.role,
      'GENERATE_REPORT',
      'report',
      parsed.id,
      `Generated ${reportType} ${format.toUpperCase()} report for ${assessmentId}`,
      getClientIp(req)
    );
    res.status(201).json(parsed);
  } catch {
    res.status(500).json({ error: 'Invalid report generator output' });
  }
});

app.get('/api/reports/:id/download', requireAuth(), (req: Request, res: Response) => {
  const row = db.prepare('SELECT format, file_path FROM reports WHERE id = ?').get(String(req.params.id)) as
    | { format: string; file_path: string }
    | undefined;
  if (!row) {
    res.status(404).json({ error: 'Report not found' });
    return;
  }
  const safePath = resolveConfinedNonSymlink(REPORTS_ROOT, row.file_path);
  if (!safePath) {
    res.status(404).json({ error: 'Report file unavailable' });
    return;
  }
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.download(safePath);
});

// ---------------------------------------------------------------------------
// Audit Logs (IP addresses masked for Viewer role)
// ---------------------------------------------------------------------------

app.get('/api/audit-logs', requireAuth(), (req: AuthedRequest, res: Response) => {
  const logs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200').all() as Array<{
    id: number;
    actor: string;
    actor_role: string;
    action: string;
    resource_type: string;
    resource_id: string;
    details: string;
    ip_address: string;
    created_at: string;
  }>;
  if (req.user?.role === 'Viewer') {
    res.json({ logs: logs.map((l) => ({ ...l, ip_address: '[MASKED]' })) });
    return;
  }
  res.json({ logs });
});

// ---------------------------------------------------------------------------
// AuditPro v1.2 — Enterprise Security Intelligence Center APIs
// ---------------------------------------------------------------------------

app.get('/api/v12/risk-intelligence', requireAuth(), (req: Request, res: Response) => {
  const assessmentId = typeof req.query.assessment_id === 'string' && req.query.assessment_id !== 'ALL'
    ? req.query.assessment_id.trim()
    : undefined;
  if (assessmentId && !assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  res.json(buildRiskIntelligence(db, assessmentId));
});

app.get('/api/v12/compare', requireAuth(), (req: Request, res: Response) => {
  const baselineId =
    typeof req.query.baseline_id === 'string'
      ? req.query.baseline_id.trim()
      : typeof req.query.baselineId === 'string'
        ? req.query.baselineId.trim()
        : '';
  const targetId =
    typeof req.query.target_id === 'string'
      ? req.query.target_id.trim()
      : typeof req.query.targetId === 'string'
        ? req.query.targetId.trim()
        : '';
  if (!baselineId || !targetId) {
    res.status(400).json({ error: 'baseline_id and target_id query parameters are required' });
    return;
  }
  const comparison = compareAssessments(db, baselineId, targetId);
  if (!comparison) {
    res.status(404).json({ error: 'One or both assessments were not found' });
    return;
  }
  res.json(comparison);
});

app.get('/api/v12/lifecycle', requireAuth(), (req: Request, res: Response) => {
  const assessmentId = typeof req.query.assessment_id === 'string' && req.query.assessment_id !== 'ALL'
    ? req.query.assessment_id.trim()
    : undefined;
  if (assessmentId && !assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  res.json(buildLifecycleOverview(db, assessmentId));
});

app.get('/api/v12/scanners', requireAuth(), async (req: Request, res: Response) => {
  const assessmentId = typeof req.query.assessment_id === 'string' && req.query.assessment_id !== 'ALL'
    ? req.query.assessment_id.trim()
    : undefined;
  if (assessmentId && !assessmentExists(assessmentId)) {
    res.status(404).json({ error: 'Assessment not found' });
    return;
  }
  const docCli = await runPythonCli(['doctor']);
  let doctor: DoctorPayload = { python: '', platform: '', database: '', tools: [] };
  try {
    doctor = JSON.parse(docCli.stdout) as DoctorPayload;
  } catch {
    // keep empty doctor fallback
  }
  res.json(buildScannerIntelligence(db, doctor, assessmentId));
});

app.get('/api/v12/analytics', requireAuth(), (req: Request, res: Response) => {
  const range = typeof req.query.range === 'string' ? req.query.range.trim() : '30d';
  const start = typeof req.query.start === 'string' ? req.query.start.trim() : undefined;
  const end = typeof req.query.end === 'string' ? req.query.end.trim() : undefined;
  res.json(buildExecutiveAnalytics(db, range, start, end));
});

// ---------------------------------------------------------------------------
// Isolated Educational Lab Targets (/lab/vulnerable & /lab/fixed)
// ---------------------------------------------------------------------------

app.get('/lab/vulnerable', (_req: Request, res: Response) => {
  res.setHeader('X-Powered-By', 'Flask/Lab-Vulnerable-Demo');
  res.cookie('lab_session', 'demo-insecure-cookie', { httpOnly: false });
  res.status(200).send(
    '<html><body><h1>Isolated Vulnerable Lab Target</h1><p>Educational demo only. Missing CSP, X-Content-Type-Options, Referrer-Policy, and HttpOnly cookie flags.</p></body></html>'
  );
});

app.get('/lab/fixed', (_req: Request, res: Response) => {
  res.setHeader('Content-Security-Policy', "default-src 'self'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.cookie('lab_secure_session', 'signed-demo-cookie', { httpOnly: true, sameSite: 'lax' });
  res.status(200).send(
    '<html><body><h1>Isolated Hardened Lab Target</h1><p>Defensive security headers and HttpOnly cookies enforced.</p></body></html>'
  );
});

// API 404 fallback (prevent SPA HTML fallback on unknown /api routes)
app.all('/api/{*splat}', (_req: Request, res: Response) => {
  res.status(404).json({ error: 'API endpoint not found' });
});

// Global Express JSON / Error Handler (never leak stack traces or internal paths)
app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  const typedErr = err as { type?: string; status?: number };
  if (typedErr?.type === 'entity.parse.failed' || typedErr?.status === 400) {
    res.status(400).json({ error: 'Malformed JSON request body' });
    return;
  }
  if (typedErr?.type === 'entity.too.large' || typedErr?.status === 413) {
    res.status(413).json({ error: 'Request payload exceeds maximum allowed size' });
    return;
  }
  res.status(500).json({ error: 'Internal server error' });
});

// ---------------------------------------------------------------------------
// Frontend Hosting (Vite Middleware in Dev, Static dist/ in Production)
// ---------------------------------------------------------------------------

async function startServer(): Promise<void> {
  await bootstrapInitialLabData();

  if (NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SENTINELSEC platform listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start SENTINELSEC server:', err);
  process.exit(1);
});
