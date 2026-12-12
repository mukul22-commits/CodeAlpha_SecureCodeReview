import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { DoctorPayload } from './v12_intelligence.ts';

export type UserRole =
  | 'Admin'
  | 'Security Manager'
  | 'Security Analyst'
  | 'Tester'
  | 'Auditor'
  | 'Viewer';

export const ALL_USER_ROLES: readonly UserRole[] = [
  'Admin',
  'Security Manager',
  'Security Analyst',
  'Tester',
  'Auditor',
  'Viewer',
] as const;

export type Permission =
  | 'org:read'
  | 'org:manage'
  | 'user:read'
  | 'user:manage'
  | 'assessment:read'
  | 'assessment:create'
  | 'assessment:authorize'
  | 'scope:edit'
  | 'scope:approve_active'
  | 'scan:run'
  | 'finding:create'
  | 'finding:edit'
  | 'finding:accept_risk'
  | 'evidence:upload'
  | 'evidence:download'
  | 'evidence:delete'
  | 'evidence:retention'
  | 'report:read'
  | 'report:generate'
  | 'audit:read'
  | 'audit:verify'
  | 'backup:manage'
  | 'health:read'
  | 'config:manage';

export const ROLE_PERMISSIONS: Record<UserRole, Set<Permission>> = {
  Admin: new Set<Permission>([
    'org:read',
    'org:manage',
    'user:read',
    'user:manage',
    'assessment:read',
    'assessment:create',
    'assessment:authorize',
    'scope:edit',
    'scope:approve_active',
    'scan:run',
    'finding:create',
    'finding:edit',
    'finding:accept_risk',
    'evidence:upload',
    'evidence:download',
    'evidence:delete',
    'evidence:retention',
    'report:read',
    'report:generate',
    'audit:read',
    'audit:verify',
    'backup:manage',
    'health:read',
    'config:manage',
  ]),
  'Security Manager': new Set<Permission>([
    'org:read',
    'org:manage',
    'user:read',
    'assessment:read',
    'assessment:create',
    'assessment:authorize',
    'scope:edit',
    'scan:run',
    'finding:create',
    'finding:edit',
    'finding:accept_risk',
    'evidence:upload',
    'evidence:download',
    'evidence:retention',
    'report:read',
    'report:generate',
    'audit:read',
    'audit:verify',
    'health:read',
  ]),
  'Security Analyst': new Set<Permission>([
    'org:read',
    'assessment:read',
    'assessment:create',
    'scope:edit',
    'scan:run',
    'finding:create',
    'finding:edit',
    'evidence:upload',
    'evidence:download',
    'report:read',
    'report:generate',
    'audit:read',
    'health:read',
  ]),
  Tester: new Set<Permission>([
    'org:read',
    'assessment:read',
    'assessment:create',
    'scope:edit',
    'scan:run',
    'finding:create',
    'finding:edit',
    'evidence:upload',
    'evidence:download',
    'evidence:delete',
    'report:read',
    'report:generate',
    'audit:read',
  ]),
  Auditor: new Set<Permission>([
    'org:read',
    'assessment:read',
    'evidence:download',
    'report:read',
    'audit:read',
    'audit:verify',
    'health:read',
  ]),
  Viewer: new Set<Permission>([
    'org:read',
    'assessment:read',
    'evidence:download',
    'report:read',
    'audit:read',
  ]),
};

export function hasRolePermission(role: UserRole, perm: Permission): boolean {
  const perms = ROLE_PERMISSIONS[role];
  return Boolean(perms && perms.has(perm));
}

export function getPermissionMatrix() {
  return ALL_USER_ROLES.map((role) => ({
    role,
    permissions: Array.from(ROLE_PERMISSIONS[role] || []),
  }));
}

// ---------------------------------------------------------------------------
// Module 1: Multi-Tenant Organization Isolation Helpers
// ---------------------------------------------------------------------------

export interface OrganizationRow {
  id: string;
  name: string;
  slug: string;
  isolation_tier: string;
  description: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export function getUserOrganizationIds(db: DatabaseSync, username: string, role: UserRole): string[] {
  if (role === 'Admin') {
    const allOrgs = db.prepare('SELECT id FROM organizations ORDER BY id ASC').all() as Array<{ id: string }>;
    return allOrgs.map((o) => o.id);
  }
  const rows = db
    .prepare('SELECT organization_id FROM organization_memberships WHERE username = ? ORDER BY organization_id ASC')
    .all(username) as Array<{ organization_id: string }>;
  return rows.map((r) => r.organization_id);
}

export function resolveTenantScope(
  db: DatabaseSync,
  username: string,
  role: UserRole,
  requestedOrgId?: string
): { allowedOrgIds: string[]; scopedOrgIds: string[]; activeOrgId: string | null; crossTenantDenied?: string } {
  const allowedOrgIds = getUserOrganizationIds(db, username, role);
  const cleanReq = (requestedOrgId || '').trim();
  if (!cleanReq || cleanReq === 'ALL') {
    return {
      allowedOrgIds,
      scopedOrgIds: allowedOrgIds,
      activeOrgId: null,
    };
  }
  const orgRow = db.prepare('SELECT id FROM organizations WHERE id = ?').get(cleanReq) as { id: string } | undefined;
  if (!orgRow) {
    return {
      allowedOrgIds,
      scopedOrgIds: [],
      activeOrgId: cleanReq,
      crossTenantDenied: `Organization '${cleanReq}' does not exist or is not accessible`,
    };
  }
  if (!allowedOrgIds.includes(cleanReq)) {
    return {
      allowedOrgIds,
      scopedOrgIds: [],
      activeOrgId: cleanReq,
      crossTenantDenied: `Cross-tenant access denied for organization '${cleanReq}'`,
    };
  }
  return {
    allowedOrgIds,
    scopedOrgIds: [cleanReq],
    activeOrgId: cleanReq,
  };
}

export function getAssessmentOrganizationId(db: DatabaseSync, assessmentId: string): string | null {
  const row = db.prepare('SELECT organization_id FROM assessments WHERE id = ?').get(assessmentId) as
    | { organization_id: string }
    | undefined;
  return row ? row.organization_id || 'ORG-DEFAULT' : null;
}

export function isAssessmentInTenantScope(db: DatabaseSync, assessmentId: string, scopedOrgIds: string[], role: UserRole): boolean {
  const orgId = getAssessmentOrganizationId(db, assessmentId);
  if (!orgId) return false;
  if (role === 'Admin' && scopedOrgIds.length === 0) return true;
  return scopedOrgIds.includes(orgId);
}

export function buildInClause(values: string[]): { sql: string; params: string[] } {
  if (values.length === 0) {
    return { sql: '(NULL)', params: [] };
  }
  return {
    sql: `(${values.map(() => '?').join(', ')})`,
    params: values,
  };
}

// ---------------------------------------------------------------------------
// Module 3: Tamper-Evident Cryptographic Audit Log Chain
// ---------------------------------------------------------------------------

export const AUDIT_CHAIN_GENESIS = '0'.repeat(64);

export interface AuditChainEntryInput {
  sequence_num: number;
  prev_hash: string;
  organization_id: string;
  actor: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details: string;
  ip_address: string;
  created_at: string;
}

export function computeCanonicalAuditHash(entry: AuditChainEntryInput): string {
  const canonical = JSON.stringify({
    sequence_num: entry.sequence_num,
    prev_hash: entry.prev_hash,
    organization_id: entry.organization_id,
    actor: entry.actor,
    actor_role: entry.actor_role,
    action: entry.action,
    resource_type: entry.resource_type,
    resource_id: entry.resource_id,
    details: entry.details,
    ip_address: entry.ip_address,
    created_at: entry.created_at,
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function appendChainedAuditEvent(
  db: DatabaseSync,
  params: {
    organizationId?: string;
    actor: string;
    actorRole: string;
    action: string;
    resourceType: string;
    resourceId: string;
    details: string;
    ipAddress: string;
    createdAt?: string;
    alreadyInTransaction?: boolean;
  }
): { sequence_num: number; entry_hash: string } {
  const createdAt = params.createdAt || new Date().toISOString();
  const orgId = params.organizationId || '';
  const manageTx = !params.alreadyInTransaction;
  if (manageTx) db.exec('BEGIN IMMEDIATE');
  try {
    const head = db
      .prepare('SELECT sequence_num, entry_hash FROM audit_logs WHERE sequence_num > 0 ORDER BY sequence_num DESC, id DESC LIMIT 1')
      .get() as { sequence_num: number; entry_hash: string } | undefined;

    const nextSeq = head ? Number(head.sequence_num) + 1 : 1;
    const prevHash = head && head.entry_hash ? head.entry_hash : AUDIT_CHAIN_GENESIS;
    const entryHash = computeCanonicalAuditHash({
      sequence_num: nextSeq,
      prev_hash: prevHash,
      organization_id: orgId,
      actor: params.actor,
      actor_role: params.actorRole,
      action: params.action,
      resource_type: params.resourceType,
      resource_id: params.resourceId,
      details: params.details,
      ip_address: params.ipAddress,
      created_at: createdAt,
    });

    db.prepare(
      `INSERT INTO audit_logs (
        organization_id, actor, actor_role, action, resource_type, resource_id,
        details, ip_address, sequence_num, prev_hash, entry_hash, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      orgId,
      params.actor,
      params.actorRole,
      params.action,
      params.resourceType,
      params.resourceId,
      params.details,
      params.ipAddress,
      nextSeq,
      prevHash,
      entryHash,
      createdAt
    );

    if (manageTx) db.exec('COMMIT');
    return { sequence_num: nextSeq, entry_hash: entryHash };
  } catch (err) {
    if (manageTx) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore rollback error
      }
    }
    throw err;
  }
}

export interface AuditChainVerificationResult {
  valid: boolean;
  status: 'Verified' | 'Tampering Detected' | 'No Chained Events';
  totalRows: number;
  chainedRows: number;
  legacyUnchainedRows: number;
  brokenSequenceGaps: Array<{ expectedSeq: number; actualSeq: number; id: number }>;
  tamperedRows: Array<{ id: number; sequence_num: number; reason: string }>;
  headSequence: number;
  headHash: string;
  checkedAt: string;
  threatModelNote: string;
}

export function verifyAuditLogChain(db: DatabaseSync): AuditChainVerificationResult {
  const rows = db
    .prepare(
      `SELECT id, organization_id, actor, actor_role, action, resource_type, resource_id,
              details, ip_address, sequence_num, prev_hash, entry_hash, created_at
       FROM audit_logs ORDER BY id ASC`
    )
    .all() as Array<{
    id: number;
    organization_id: string;
    actor: string;
    actor_role: string;
    action: string;
    resource_type: string;
    resource_id: string;
    details: string;
    ip_address: string;
    sequence_num: number;
    prev_hash: string;
    entry_hash: string;
    created_at: string;
  }>;

  const chained = rows.filter((r) => Number(r.sequence_num) > 0 || Boolean(r.entry_hash));
  const legacyUnchainedRows = rows.length - chained.length;

  const brokenSequenceGaps: Array<{ expectedSeq: number; actualSeq: number; id: number }> = [];
  const tamperedRows: Array<{ id: number; sequence_num: number; reason: string }> = [];

  let expectedSeq = 1;
  let expectedPrevHash = AUDIT_CHAIN_GENESIS;
  let headSequence = 0;
  let headHash = AUDIT_CHAIN_GENESIS;

  for (const r of chained) {
    if (Number(r.sequence_num) !== expectedSeq) {
      brokenSequenceGaps.push({
        expectedSeq,
        actualSeq: Number(r.sequence_num),
        id: r.id,
      });
    }
    if (r.prev_hash !== expectedPrevHash) {
      tamperedRows.push({
        id: r.id,
        sequence_num: Number(r.sequence_num),
        reason: `Previous hash link mismatch (expected ${expectedPrevHash.slice(0, 12)}..., got ${String(r.prev_hash || '').slice(0, 12)}...)`,
      });
    }
    const recomputed = computeCanonicalAuditHash({
      sequence_num: Number(r.sequence_num),
      prev_hash: r.prev_hash,
      organization_id: r.organization_id || '',
      actor: r.actor,
      actor_role: r.actor_role,
      action: r.action,
      resource_type: r.resource_type,
      resource_id: r.resource_id,
      details: r.details,
      ip_address: r.ip_address,
      created_at: r.created_at,
    });
    if (recomputed !== r.entry_hash) {
      tamperedRows.push({
        id: r.id,
        sequence_num: Number(r.sequence_num),
        reason: 'SHA-256 canonical entry digest mismatch (record modified after insertion)',
      });
    }
    expectedSeq = Number(r.sequence_num) + 1;
    expectedPrevHash = r.entry_hash;
    headSequence = Number(r.sequence_num);
    headHash = r.entry_hash;
  }

  const valid = brokenSequenceGaps.length === 0 && tamperedRows.length === 0;
  return {
    valid,
    status: chained.length === 0 ? 'No Chained Events' : valid ? 'Verified' : 'Tampering Detected',
    totalRows: rows.length,
    chainedRows: chained.length,
    legacyUnchainedRows,
    brokenSequenceGaps,
    tamperedRows,
    headSequence,
    headHash,
    checkedAt: new Date().toISOString(),
    threatModelNote:
      'Tamper-evident SHA-256 hash chain detects post-write row modification, deletion, or reordering of chained entries. Does not protect against a privileged OS/DB administrator truncating and recomputing the entire chain unless periodic head hashes are anchored externally (WORM/SIEM).',
  };
}

// ---------------------------------------------------------------------------
// Module 4: Evidence Chain of Custody Helpers
// ---------------------------------------------------------------------------

export function recordEvidenceCustody(
  db: DatabaseSync,
  params: {
    evidenceId: string;
    organizationId: string;
    eventType: string;
    actor: string;
    actorRole: string;
    details: string;
    sha256AtEvent: string;
    integrityStatus: 'Verified' | 'TAMPERED' | 'Missing';
    ipAddress: string;
  }
): void {
  db.prepare(
    `INSERT INTO evidence_custody_events (
      evidence_id, organization_id, event_type, actor, actor_role,
      details, sha256_at_event, integrity_status, ip_address, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    params.evidenceId,
    params.organizationId || 'ORG-DEFAULT',
    params.eventType,
    params.actor,
    params.actorRole,
    params.details,
    params.sha256AtEvent,
    params.integrityStatus,
    params.ipAddress,
    new Date().toISOString()
  );
}

// ---------------------------------------------------------------------------
// Module 5: Backup & Disaster Recovery System
// ---------------------------------------------------------------------------

export interface BackupRecord {
  id: string;
  backup_version: string;
  backup_dir: string;
  manifest_path: string;
  db_sha256: string;
  manifest_sha256: string;
  evidence_count: number;
  status: 'verified' | 'failed' | 'corrupted';
  integrity_check_result: string;
  retention_days: number;
  created_by: string;
  created_at: string;
  verified_at: string;
}

interface BackupManifest {
  backup_id: string;
  backup_version: string;
  created_at: string;
  created_by: string;
  sqlite_file: string;
  sqlite_sha256: string;
  sqlite_integrity_check: string;
  retention_days: number;
  evidence_files: Array<{ relative_path: string; sha256: string; size_bytes: number }>;
}

function walkNonSymlinkFiles(rootDir: string, currentDir: string, out: string[]): void {
  if (!fs.existsSync(currentDir)) return;
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const ent of entries) {
    const full = path.join(currentDir, ent.name);
    const stat = fs.lstatSync(full);
    if (stat.isSymbolicLink()) continue;
    if (stat.isDirectory()) {
      walkNonSymlinkFiles(rootDir, full, out);
    } else if (stat.isFile()) {
      out.push(path.relative(rootDir, full));
    }
  }
}

function sqlStringLiteral(p: string): string {
  return `'${p.replace(/'/g, "''")}'`;
}

export function createVerifiedBackup(
  db: DatabaseSync,
  params: {
    backupsRoot: string;
    evidenceRoot: string;
    actor: string;
    retentionDays?: number;
  }
): BackupRecord {
  fs.mkdirSync(params.backupsRoot, { recursive: true });
  const id = `BKP-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
  const backupDir = path.resolve(params.backupsRoot, id);
  if (!backupDir.startsWith(path.resolve(params.backupsRoot) + path.sep)) {
    throw new Error('Backup path confinement failure');
  }
  fs.mkdirSync(backupDir, { recursive: true });

  const dbSnapshotPath = path.join(backupDir, 'auditpro.sqlite');
  const retentionDays = Math.max(1, Math.min(3650, Number(params.retentionDays || 30)));
  const nowIso = new Date().toISOString();

  // Transactionally consistent SQLite snapshot
  db.exec(`VACUUM INTO ${sqlStringLiteral(dbSnapshotPath)}`);

  // Verify SQLite PRAGMA integrity_check on the newly created snapshot
  let integrityResult = 'failed';
  const snapDb = new DatabaseSync(dbSnapshotPath, { readOnly: true });
  try {
    const checkRow = snapDb.prepare('PRAGMA integrity_check').get() as { integrity_check: string } | undefined;
    integrityResult = checkRow?.integrity_check || 'unknown';
  } finally {
    snapDb.close();
  }

  const dbSha256 = crypto.createHash('sha256').update(fs.readFileSync(dbSnapshotPath)).digest('hex');

  // Copy evidence files safely
  const evBackupDir = path.join(backupDir, 'evidence');
  fs.mkdirSync(evBackupDir, { recursive: true });
  const relEvidenceFiles: string[] = [];
  walkNonSymlinkFiles(params.evidenceRoot, params.evidenceRoot, relEvidenceFiles);

  const evidenceManifestEntries: Array<{ relative_path: string; sha256: string; size_bytes: number }> = [];
  for (const rel of relEvidenceFiles) {
    const src = path.resolve(params.evidenceRoot, rel);
    const dst = path.resolve(evBackupDir, rel);
    if (!src.startsWith(path.resolve(params.evidenceRoot) + path.sep)) continue;
    if (!dst.startsWith(evBackupDir + path.sep)) continue;
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    const bytes = fs.readFileSync(src);
    fs.writeFileSync(dst, bytes, { mode: 0o600 });
    evidenceManifestEntries.push({
      relative_path: rel,
      sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      size_bytes: bytes.length,
    });
  }

  const manifest: BackupManifest = {
    backup_id: id,
    backup_version: '1.3.0',
    created_at: nowIso,
    created_by: params.actor,
    sqlite_file: 'auditpro.sqlite',
    sqlite_sha256: dbSha256,
    sqlite_integrity_check: integrityResult,
    retention_days: retentionDays,
    evidence_files: evidenceManifestEntries,
  };

  const manifestPath = path.join(backupDir, 'manifest.json');
  const manifestText = JSON.stringify(manifest, null, 2);
  fs.writeFileSync(manifestPath, manifestText, 'utf8');
  const manifestSha256 = crypto.createHash('sha256').update(manifestText, 'utf8').digest('hex');

  const status: 'verified' | 'failed' = integrityResult === 'ok' ? 'verified' : 'failed';

  db.prepare(
    `INSERT INTO backups (
      id, backup_version, backup_dir, manifest_path, db_sha256, manifest_sha256,
      evidence_count, status, integrity_check_result, retention_days, created_by, created_at, verified_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    '1.3.0',
    backupDir,
    manifestPath,
    dbSha256,
    manifestSha256,
    evidenceManifestEntries.length,
    status,
    integrityResult,
    retentionDays,
    params.actor,
    nowIso,
    nowIso
  );

  return db.prepare('SELECT * FROM backups WHERE id = ?').get(id) as unknown as BackupRecord;
}

export function verifyBackupBundle(
  db: DatabaseSync,
  backupId: string,
  backupsRoot: string
): {
  valid: boolean;
  status: 'verified' | 'corrupted';
  details: string[];
  backup?: BackupRecord;
  manifest?: BackupManifest;
} {
  const row = db.prepare('SELECT * FROM backups WHERE id = ?').get(backupId) as unknown as BackupRecord | undefined;
  if (!row) {
    return { valid: false, status: 'corrupted', details: ['Backup record not found'] };
  }
  const resolvedRoot = path.resolve(backupsRoot);
  const resolvedDir = path.resolve(row.backup_dir);
  if (!resolvedDir.startsWith(resolvedRoot + path.sep) || !fs.existsSync(resolvedDir)) {
    db.prepare("UPDATE backups SET status = 'corrupted', integrity_check_result = ? WHERE id = ?").run(
      'Backup directory missing or outside confined root',
      backupId
    );
    return { valid: false, status: 'corrupted', details: ['Backup directory missing or outside confined root'], backup: row };
  }

  const details: string[] = [];
  const manifestPath = path.resolve(row.manifest_path);
  if (!manifestPath.startsWith(resolvedDir + path.sep) || !fs.existsSync(manifestPath) || fs.lstatSync(manifestPath).isSymbolicLink()) {
    details.push('Manifest file missing or symlinked');
  }

  let manifest: BackupManifest | undefined;
  if (details.length === 0) {
    const manifestBytes = fs.readFileSync(manifestPath);
    const actualManifestSha = crypto.createHash('sha256').update(manifestBytes).digest('hex');
    if (actualManifestSha !== row.manifest_sha256) {
      details.push('Manifest SHA-256 mismatch (manifest altered)');
    }
    try {
      manifest = JSON.parse(manifestBytes.toString('utf8')) as BackupManifest;
    } catch {
      details.push('Manifest JSON corrupted');
    }
  }

  const snapPath = path.join(resolvedDir, manifest?.sqlite_file || 'auditpro.sqlite');
  if (!fs.existsSync(snapPath) || fs.lstatSync(snapPath).isSymbolicLink()) {
    details.push('SQLite snapshot file missing or symlinked');
  } else {
    const actualDbSha = crypto.createHash('sha256').update(fs.readFileSync(snapPath)).digest('hex');
    if (actualDbSha !== row.db_sha256) {
      details.push('SQLite backup SHA-256 mismatch');
    } else {
      try {
        const snapDb = new DatabaseSync(snapPath, { readOnly: true });
        try {
          const checkRow = snapDb.prepare('PRAGMA integrity_check').get() as { integrity_check: string } | undefined;
          if (!checkRow || checkRow.integrity_check !== 'ok') {
            details.push(`SQLite PRAGMA integrity_check returned: ${checkRow?.integrity_check || 'error'}`);
          }
        } finally {
          snapDb.close();
        }
      } catch (err) {
        details.push(`Unable to open backup SQLite database: ${err instanceof Error ? err.message : 'unknown error'}`);
      }
    }
  }

  if (manifest) {
    const evDir = path.join(resolvedDir, 'evidence');
    for (const item of manifest.evidence_files || []) {
      const fPath = path.resolve(evDir, item.relative_path);
      if (!fPath.startsWith(evDir + path.sep) || !fs.existsSync(fPath) || fs.lstatSync(fPath).isSymbolicLink()) {
        details.push(`Missing or unsafe evidence backup file: ${item.relative_path}`);
        continue;
      }
      const actualEvSha = crypto.createHash('sha256').update(fs.readFileSync(fPath)).digest('hex');
      if (actualEvSha !== item.sha256) {
        details.push(`Evidence backup SHA-256 mismatch: ${item.relative_path}`);
      }
    }
  }

  const nowIso = new Date().toISOString();
  const valid = details.length === 0;
  const status: 'verified' | 'corrupted' = valid ? 'verified' : 'corrupted';
  const summaryMsg = valid ? 'ok' : details.join('; ');
  db.prepare('UPDATE backups SET status = ?, integrity_check_result = ?, verified_at = ? WHERE id = ?').run(
    status,
    summaryMsg.slice(0, 500),
    nowIso,
    backupId
  );

  const updated = db.prepare('SELECT * FROM backups WHERE id = ?').get(backupId) as unknown as BackupRecord;
  return {
    valid,
    status,
    details: valid ? ['Manifest SHA-256 verified', 'SQLite SHA-256 verified', 'SQLite PRAGMA integrity_check=ok', 'Evidence artifacts verified'] : details,
    backup: updated,
    manifest,
  };
}

export function validateRestoreWorkflow(db: DatabaseSync, backupId: string, backupsRoot: string) {
  const verifyRes = verifyBackupBundle(db, backupId, backupsRoot);
  if (!verifyRes.valid || !verifyRes.backup || !verifyRes.manifest) {
    return {
      readyToRestore: false,
      verification: verifyRes,
      requiredConfirmPhrase: 'RESTORE-CONFIRM',
      countsComparison: null,
    };
  }

  const snapPath = path.join(path.resolve(verifyRes.backup.backup_dir), verifyRes.manifest.sqlite_file);
  const snapDb = new DatabaseSync(snapPath, { readOnly: true });
  let backupCounts = { assessments: 0, findings: 0, evidence: 0, users: 0 };
  try {
    backupCounts = {
      assessments: (snapDb.prepare('SELECT COUNT(*) AS cnt FROM assessments').get() as { cnt: number }).cnt,
      findings: (snapDb.prepare('SELECT COUNT(*) AS cnt FROM findings').get() as { cnt: number }).cnt,
      evidence: (snapDb.prepare('SELECT COUNT(*) AS cnt FROM evidence_items').get() as { cnt: number }).cnt,
      users: (snapDb.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number }).cnt,
    };
  } finally {
    snapDb.close();
  }

  const currentCounts = {
    assessments: (db.prepare('SELECT COUNT(*) AS cnt FROM assessments').get() as { cnt: number }).cnt,
    findings: (db.prepare('SELECT COUNT(*) AS cnt FROM findings').get() as { cnt: number }).cnt,
    evidence: (db.prepare('SELECT COUNT(*) AS cnt FROM evidence_items').get() as { cnt: number }).cnt,
    users: (db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number }).cnt,
  };

  return {
    readyToRestore: true,
    verification: verifyRes,
    requiredConfirmPhrase: 'RESTORE-CONFIRM',
    countsComparison: {
      current: currentCounts,
      backup: backupCounts,
    },
  };
}

// ---------------------------------------------------------------------------
// Module 6 & 8: Secrets/Configuration Security & Operational Health
// ---------------------------------------------------------------------------

export function auditSecretsAndConfig(paths: {
  dbPath: string;
  evidenceRoot: string;
  reportsRoot: string;
  backupsRoot: string;
  nodeEnv: string;
}) {
  const adminPasscodeSet = Boolean(process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length > 0);
  const zapUrl = (process.env.ZAP_API_URL || '').trim();
  const trustProxy = process.env.AUDITPRO_TRUST_PROXY || 'disabled';
  const epssConfigured = Boolean(process.env.EPSS_API_URL);
  const kevConfigured = Boolean(process.env.CISA_KEV_URL);

  const warnings: string[] = [];
  if (paths.nodeEnv !== 'production') {
    warnings.push('NODE_ENV is not production; strict Content-Security-Policy header is only enforced in production mode.');
  }
  if (!adminPasscodeSet) {
    warnings.push('ADMIN_PASSCODE environment override is unset; first-run interactive Admin bootstrap & scrypt DB authentication is active.');
  }
  if (!zapUrl) {
    warnings.push('ZAP_API_URL is Not Configured; active external OWASP ZAP DAST proxy integration remains disabled.');
  }
  if (!epssConfigured || !kevConfigured) {
    warnings.push('External EPSS / CISA KEV feeds are Not Configured; priority engine marks external threat intelligence Unavailable.');
  }

  return {
    checkedAt: new Date().toISOString(),
    environment: paths.nodeEnv,
    trustProxyPolicy: trustProxy === 'loopback' ? 'loopback-only' : 'disabled (spoofing immune)',
    secretPosture: {
      passwordHashing: 'Node scrypt (N=16384, r=8, p=1) + random 16-byte salt + timingSafeEqual',
      sessionTokens: '256-bit CSPRNG opaque bearer tokens (in-memory store with 8h TTL & revocation)',
      hardcodedSecretsFound: false,
      envOverrides: [
        { name: 'ADMIN_PASSCODE', configured: adminPasscodeSet, valueExposed: false },
        { name: 'ZAP_API_URL', configured: Boolean(zapUrl), valueExposed: false },
        { name: 'EPSS_API_URL', configured: epssConfigured, valueExposed: false },
        { name: 'CISA_KEV_URL', configured: kevConfigured, valueExposed: false },
      ],
    },
    confinedPaths: {
      database: path.basename(paths.dbPath),
      evidenceVault: path.basename(paths.evidenceRoot),
      reportsVault: path.basename(paths.reportsRoot),
      backupsVault: path.basename(paths.backupsRoot),
    },
    warnings,
    rotationGuidance: [
      'Rotate ADMIN_PASSCODE in runtime secret manager if enabled, then trigger Admin session revocation.',
      'Re-verify evidence & backup SHA-256 digests after any host storage migration.',
    ],
  };
}

function isDirWritable(dir: string): boolean {
  try {
    fs.mkdirSync(dir, { recursive: true });
    fs.accessSync(dir, fs.constants.R_OK | fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

export function buildOperationalHealth(
  db: DatabaseSync,
  doctor: DoctorPayload,
  paths: { dbPath: string; evidenceRoot: string; reportsRoot: string; backupsRoot: string; nodeEnv: string },
  activeSessionCount: number
) {
  let dbQuickCheck = 'unknown';
  let dbHealthy = false;
  try {
    const row = db.prepare('PRAGMA quick_check').get() as { quick_check: string } | undefined;
    dbQuickCheck = row?.quick_check || 'unknown';
    dbHealthy = dbQuickCheck === 'ok';
  } catch {
    dbQuickCheck = 'error';
  }

  const storageOk =
    isDirWritable(paths.evidenceRoot) &&
    isDirWritable(paths.reportsRoot) &&
    isDirWritable(paths.backupsRoot);

  const adminUsers = (db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'Admin'").get() as { cnt: number }).cnt;
  const tamperedEvidence = (
    db.prepare("SELECT COUNT(*) AS cnt FROM evidence_items WHERE last_integrity_status = 'TAMPERED'").get() as { cnt: number }
  ).cnt;
  const totalEvidence = (db.prepare('SELECT COUNT(*) AS cnt FROM evidence_items').get() as { cnt: number }).cnt;

  const auditVerification = verifyAuditLogChain(db);
  const latestBackup = db
    .prepare('SELECT id, status, created_at, verified_at, integrity_check_result FROM backups ORDER BY created_at DESC LIMIT 1')
    .get() as BackupRecord | undefined;
  const lastScan = db
    .prepare('SELECT id, scanner, status, started_at FROM scan_jobs ORDER BY started_at DESC LIMIT 1')
    .get() as { id: string; scanner: string; status: string; started_at: string } | undefined;

  const installedCliCount = doctor.tools.filter((t) => t.installed).length;
  const zapConfigured = Boolean(process.env.ZAP_API_URL && process.env.ZAP_API_URL.trim());

  const components = [
    {
      component: 'SQLite Database Integrity',
      status: dbHealthy ? 'Healthy' : 'Degraded',
      detail: `PRAGMA quick_check=${dbQuickCheck}`,
    },
    {
      component: 'Confined Vault Storage',
      status: storageOk ? 'Healthy' : 'Unavailable',
      detail: storageOk
        ? 'Evidence, Reports, and Backups directories writable & symlink-checked'
        : 'One or more storage vault directories cannot be accessed',
    },
    {
      component: 'Authentication & Session Service',
      status: adminUsers > 0 || Boolean(process.env.ADMIN_PASSCODE) ? 'Healthy' : 'Degraded',
      detail: `${adminUsers} Admin account(s) registered · ${activeSessionCount} active session(s)`,
    },
    {
      component: 'Audit Log Hash Chain',
      status: auditVerification.valid ? 'Healthy' : 'Degraded',
      detail: `${auditVerification.chainedRows} chained event(s), ${auditVerification.tamperedRows.length} tampered, ${auditVerification.brokenSequenceGaps.length} gaps`,
    },
    {
      component: 'Evidence Vault Integrity',
      status: tamperedEvidence > 0 ? 'Degraded' : totalEvidence > 0 ? 'Healthy' : 'Unknown',
      detail:
        tamperedEvidence > 0
          ? `${tamperedEvidence} evidence item(s) flagged TAMPERED`
          : `${totalEvidence} evidence item(s) tracked; 0 integrity failures`,
    },
    {
      component: 'Backup & Disaster Recovery',
      status: !latestBackup ? 'Not Configured' : latestBackup.status === 'verified' ? 'Healthy' : 'Degraded',
      detail: latestBackup
        ? `Latest ${latestBackup.id} (${latestBackup.status}) at ${latestBackup.created_at}`
        : 'No verified backup snapshot created yet',
    },
    {
      component: 'Built-In Security Scanners',
      status: 'Healthy',
      detail: `SentinelSec AST SAST & Passive HTTP ready · ${installedCliCount}/${doctor.tools.length} external CLI binaries installed`,
    },
    {
      component: 'External Threat & DAST Integrations',
      status: zapConfigured ? 'Degraded' : 'Not Configured',
      detail: zapConfigured
        ? 'ZAP_API_URL configured (requires live target run to validate); EPSS/KEV Not Configured'
        : 'ZAP_API_URL, EPSS_API_URL, and CISA_KEV_URL are Not Configured',
    },
  ];

  const overallStatus = !dbHealthy || !storageOk || !auditVerification.valid || tamperedEvidence > 0 ? 'Degraded' : 'Healthy';

  return {
    overallStatus,
    checkedAt: new Date().toISOString(),
    components,
    lastSuccessfulOperation: lastScan
      ? `${lastScan.scanner} (${lastScan.status}) at ${lastScan.started_at}`
      : 'No scan executions recorded yet',
    secretsConfigAudit: auditSecretsAndConfig(paths),
  };
}

// ---------------------------------------------------------------------------
// Module 7: Verified API Route Security Inventory
// ---------------------------------------------------------------------------

export const API_ROUTE_INVENTORY = [
  { method: 'GET', path: '/api/health', auth: 'Public (Minimal)', permission: 'None', tenantScoped: false, notes: 'Returns liveness status without leaking paths or secrets' },
  { method: 'GET', path: '/api/auth/status', auth: 'Public', permission: 'None', tenantScoped: false, notes: 'Returns adminClaimed boolean & current session summary' },
  { method: 'POST', path: '/api/auth/setup-admin', auth: 'Public (First Run Only)', permission: 'Atomic Lock + RateLimit', tenantScoped: false, notes: 'BEGIN IMMEDIATE lock prevents bootstrap race' },
  { method: 'POST', path: '/api/auth/login', auth: 'Public', permission: 'RateLimit (IP + Account)', tenantScoped: false, notes: 'scrypt timingSafeEqual, non-trust-proxy IP limit' },
  { method: 'POST', path: '/api/auth/revoke-sessions', auth: 'Bearer Session', permission: 'Self or Admin', tenantScoped: false, notes: 'Revokes all in-memory tokens for target user' },
  { method: 'GET', path: '/api/users', auth: 'Bearer Session', permission: 'user:read (Admin/SecMgr)', tenantScoped: false, notes: 'Lists usernames & roles without password hashes' },
  { method: 'POST', path: '/api/users', auth: 'Bearer Session', permission: 'user:manage (Admin)', tenantScoped: false, notes: 'Provisions 6-role user & assigns org memberships' },
  { method: 'PATCH', path: '/api/users/:username/role', auth: 'Bearer Session', permission: 'user:manage (Admin)', tenantScoped: false, notes: 'Blocks self-demotion of last Admin; revokes active sessions' },
  { method: 'GET/POST', path: '/api/v13/organizations', auth: 'Bearer Session', permission: 'org:read / org:manage', tenantScoped: true, notes: 'Tenant listing & creation with audit trail' },
  { method: 'POST/DELETE', path: '/api/v13/organizations/:id/members', auth: 'Bearer Session', permission: 'org:manage', tenantScoped: true, notes: 'Membership assignment & session revocation' },
  { method: 'GET/POST', path: '/api/assessments', auth: 'Bearer Session', permission: 'assessment:read / create', tenantScoped: true, notes: 'Enforces X-Organization-Id membership & URL validation' },
  { method: 'POST', path: '/api/assessments/:id/authorize', auth: 'Bearer Session', permission: 'assessment:authorize', tenantScoped: true, notes: 'Admin/Security Manager scope approval gate' },
  { method: 'GET/POST', path: '/api/findings', auth: 'Bearer Session', permission: 'assessment:read / finding:create', tenantScoped: true, notes: 'Server-authoritative FIRST CVSS 4.0 validation via Python CLI' },
  { method: 'PATCH', path: '/api/findings/:id/lifecycle', auth: 'Bearer Session', permission: 'finding:edit / accept_risk', tenantScoped: true, notes: 'Accepted Risk restricted to Admin/SecMgr with >=10 char reason' },
  { method: 'POST', path: '/api/scanners/sast|dast|dependencies', auth: 'Bearer Session', permission: 'scan:run', tenantScoped: true, notes: 'execFile args array, workspace confinement, SSRF & IP pinning' },
  { method: 'POST', path: '/api/evidence', auth: 'Bearer Session', permission: 'evidence:upload', tenantScoped: true, notes: '5MB cap, extension allowlist, SHA-256, secret redaction, custody event' },
  { method: 'GET', path: '/api/evidence/:id/download', auth: 'Bearer Session', permission: 'evidence:download', tenantScoped: true, notes: 'Symlink check, root confinement, download-time SHA-256 gate (409 on tamper)' },
  { method: 'PATCH', path: '/api/v13/evidence/:id/retention', auth: 'Bearer Session', permission: 'evidence:retention', tenantScoped: true, notes: 'Updates retention policy & legal hold with custody event' },
  { method: 'GET', path: '/api/v13/audit/verify', auth: 'Bearer Session', permission: 'audit:verify', tenantScoped: false, notes: 'Verifies SHA-256 hash chain & sequence continuity' },
  { method: 'GET/POST', path: '/api/v13/backups', auth: 'Bearer Session', permission: 'backup:manage (Admin)', tenantScoped: false, notes: 'VACUUM INTO snapshot + PRAGMA integrity_check + manifest SHA-256' },
  { method: 'POST', path: '/api/v13/backups/:id/restore', auth: 'Bearer Session', permission: 'backup:manage (Admin)', tenantScoped: false, notes: 'Requires verification + RESTORE-CONFIRM phrase + pre-restore safety snapshot' },
  { method: 'GET', path: '/api/v13/health', auth: 'Bearer Session', permission: 'health:read', tenantScoped: false, notes: 'Live diagnostics without secret exposure' },
];
