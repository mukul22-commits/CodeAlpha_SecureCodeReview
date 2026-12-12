import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';

async function getFreePort() {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

async function waitForServer(baseUrl, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${baseUrl}/api/auth/status`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('Timed out waiting for AuditPro server startup');
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'auditpro-node-sec-'));
const dbPath = path.join(tmpDir, 'auditpro.db');
const evDir = path.join(tmpDir, 'evidence');
const repDir = path.join(tmpDir, 'reports');
let port = 0;
let baseUrl = '';
let serverProc = null;
let adminToken = '';
let testerToken = '';
let viewerToken = '';

before(async () => {
  port = await getFreePort();
  baseUrl = `http://127.0.0.1:${port}`;
  const tsxCli = path.join(process.cwd(), 'node_modules', 'tsx', 'dist', 'cli.mjs');
  serverProc = spawn(process.execPath, [tsxCli, 'server.ts'], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      PORT: String(port),
      NODE_ENV: 'production',
      AUDITPRO_DB_PATH: dbPath,
      AUDITPRO_EVIDENCE_DIR: evDir,
      AUDITPRO_REPORTS_DIR: repDir,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  await waitForServer(baseUrl);
});

after(async () => {
  if (serverProc && !serverProc.killed) {
    serverProc.kill('SIGTERM');
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        try {
          serverProc.kill('SIGKILL');
        } catch {
          // ignore
        }
        resolve();
      }, 2000);
      serverProc.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('1. Unauthenticated access to protected routes returns 401 and security headers are present', async () => {
  for (const ep of ['/api/assessments', '/api/findings', '/api/evidence', '/api/audit-logs', '/api/users']) {
    const res = await fetch(`${baseUrl}${ep}`);
    assert.equal(res.status, 401, `Expected 401 on ${ep}`);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  }
});

test('2. Concurrent setup-admin bootstrap race allows strictly one 201 winner and rejects rivals with 409', async () => {
  const attempts = Array.from({ length: 5 }, (_, i) =>
    fetch(`${baseUrl}/api/auth/setup-admin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: `admin_race_${i}`, password: 'StrongPassword!123' }),
    })
  );
  const responses = await Promise.all(attempts);
  const statuses = responses.map((r) => r.status);
  assert.equal(statuses.filter((s) => s === 201).length, 1, `Statuses: ${statuses.join(',')}`);
  assert.equal(statuses.filter((s) => s === 409).length, 4, `Statuses: ${statuses.join(',')}`);

  const winnerIdx = statuses.indexOf(201);
  const winnerBody = await responses[winnerIdx].json();
  adminToken = winnerBody.token;
  assert.ok(adminToken);
});

test('3. RBAC matrix, Viewer IP masking, and session revocation on role change', async () => {
  // Admin provisions Tester and Viewer
  const createTester = await fetch(`${baseUrl}/api/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ username: 'tester_user', password: 'TesterPassword!123', role: 'Tester' }),
  });
  assert.equal(createTester.status, 201);

  const createViewer = await fetch(`${baseUrl}/api/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ username: 'viewer_user', password: 'ViewerPassword!123', role: 'Viewer' }),
  });
  assert.equal(createViewer.status, 201);

  // Login Tester & Viewer
  const tLogin = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'tester_user', password: 'TesterPassword!123' }),
  });
  assert.equal(tLogin.status, 200);
  testerToken = (await tLogin.json()).token;

  const vLogin = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'viewer_user', password: 'ViewerPassword!123' }),
  });
  assert.equal(vLogin.status, 200);
  viewerToken = (await vLogin.json()).token;

  // Viewer blocked from write actions (403)
  const viewerCreateFind = await fetch(`${baseUrl}/api/findings`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${viewerToken}` },
    body: JSON.stringify({ assessment_id: 'ASM-LAB-VULN' }),
  });
  assert.equal(viewerCreateFind.status, 403);

  // Viewer sees masked IP addresses in audit logs
  const viewerLogsRes = await fetch(`${baseUrl}/api/audit-logs`, {
    headers: { Authorization: `Bearer ${viewerToken}` },
  });
  assert.equal(viewerLogsRes.status, 200);
  const viewerLogs = await viewerLogsRes.json();
  assert.ok(viewerLogs.logs.length > 0);
  assert.equal(viewerLogs.logs[0].ip_address, '[MASKED]');

  // Tester blocked from Admin-only user creation & scope authorization
  const testerAuthAsm = await fetch(`${baseUrl}/api/assessments/ASM-LAB-VULN/authorize`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${testerToken}` },
  });
  assert.equal(testerAuthAsm.status, 403);

  // Admin changes Viewer role to Tester -> revokes active Viewer session immediately
  const roleRes = await fetch(`${baseUrl}/api/users/viewer_user/role`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ role: 'Tester' }),
  });
  assert.equal(roleRes.status, 200);

  const staleViewerReq = await fetch(`${baseUrl}/api/assessments`, {
    headers: { Authorization: `Bearer ${viewerToken}` },
  });
  assert.equal(staleViewerReq.status, 401);
});

test('4. Manual CVSS 4.0 finding creation, Bandit import, evidence vault, 404 checks, and malformed JSON handling', async () => {
  // Invalid CVSS vector rejected with 400
  const badFind = await fetch(`${baseUrl}/api/findings`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({
      assessment_id: 'ASM-LAB-VULN',
      title: 'Bad CVSS',
      category: 'XSS',
      cwe_id: 'CWE-79',
      affected_location: '/search',
      description: 'Test',
      evidence_summary: 'Test',
      impact: 'Test',
      remediation: 'Test',
      cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    }),
  });
  assert.equal(badFind.status, 400);

  // Valid CVSS 4.0 finding created (201) with exact FIRST score 9.3
  const goodFind = await fetch(`${baseUrl}/api/findings`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({
      assessment_id: 'ASM-LAB-VULN',
      title: 'Manual Remote SQL Injection',
      category: 'Injection',
      cwe_id: 'CWE-89',
      affected_location: '/lab/vulnerable?id=1',
      description: 'SQL query string concatenation',
      evidence_summary: 'sqlite3 syntax error on single quote',
      impact: 'Full DB read/write',
      remediation: 'Use parameterized queries',
      cvss_vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    }),
  });
  assert.equal(goodFind.status, 201);
  const findBody = await goodFind.json();
  assert.equal(findBody.cvss_score, 9.3);
  assert.equal(findBody.severity, 'Critical');

  // Parameterized Bandit import works without python3 -c
  const banditRes = await fetch(`${baseUrl}/api/findings/import-bandit-baseline`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({ assessment_id: 'ASM-LAB-VULN' }),
  });
  assert.equal(banditRes.status, 200);
  const banditBody = await banditRes.json();
  assert.equal(banditBody.imported, 13);

  // Missing assessment_id returns 404 instead of FK 500
  const missingAsm = await fetch(`${baseUrl}/api/evidence`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({
      assessment_id: 'ASM-DOES-NOT-EXIST',
      title: 'Trace',
      filename: 'trace.txt',
      content: 'hello',
    }),
  });
  assert.equal(missingAsm.status, 404);

  // Evidence upload -> verify -> download -> delete
  const upEv = await fetch(`${baseUrl}/api/evidence`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({
      assessment_id: 'ASM-LAB-VULN',
      title: 'Trace',
      filename: 'trace.txt',
      content: 'Authorization: Bearer secret123',
    }),
  });
  assert.equal(upEv.status, 201);
  const evId = (await upEv.json()).id;

  const verRes = await fetch(`${baseUrl}/api/evidence/${evId}/verify`, {
    headers: { Authorization: `Bearer ${testerToken}` },
  });
  assert.equal((await verRes.json()).valid, true);

  const dlRes = await fetch(`${baseUrl}/api/evidence/${evId}/download`, {
    headers: { Authorization: `Bearer ${testerToken}` },
  });
  assert.equal(dlRes.status, 200);

  const delRes = await fetch(`${baseUrl}/api/evidence/${evId}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${testerToken}` },
  });
  assert.equal(delRes.status, 200);

  // Malformed JSON returns 400 without stack trace
  const badJson = await fetch(`${baseUrl}/api/assessments`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: '{invalid json',
  });
  assert.equal(badJson.status, 400);
  const badJsonText = await badJson.text();
  assert.ok(!badJsonText.includes('SyntaxError:'));
  assert.ok(!badJsonText.includes('node_modules'));
});

test('5. X-Forwarded-For spoofing does not bypass login brute-force rate limiter', async () => {
  let got429 = false;
  for (let i = 0; i < 12; i++) {
    const res = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': `203.0.113.${i + 1}`,
      },
      body: JSON.stringify({ username: `nonexistent_${i}`, password: 'WrongPassword123' }),
    });
    if (res.status === 429) {
      got429 = true;
      break;
    }
    assert.equal(res.status, 401);
  }
  assert.equal(got429, true, 'Expected 429 rate limit regardless of spoofed X-Forwarded-For');
});
