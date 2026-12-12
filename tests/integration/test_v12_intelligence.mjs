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

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'auditpro-v12-intel-'));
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

  const setup = await fetch(`${baseUrl}/api/auth/setup-admin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin_v12', password: 'StrongPassword!123' }),
  });
  assert.equal(setup.status, 201);
  adminToken = (await setup.json()).token;

  for (const [username, role, password] of [
    ['tester_v12', 'Tester', 'TesterPassword!123'],
    ['viewer_v12', 'Viewer', 'ViewerPassword!123'],
  ]) {
    const r = await fetch(`${baseUrl}/api/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ username, password, role }),
    });
    assert.equal(r.status, 201);
  }

  testerToken = (
    await (
      await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'tester_v12', password: 'TesterPassword!123' }),
      })
    ).json()
  ).token;

  viewerToken = (
    await (
      await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'viewer_v12', password: 'ViewerPassword!123' }),
      })
    ).json()
  ).token;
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

test('1. Unauthenticated requests to all v1.2 intelligence & search routes return 401', async () => {
  const routes = [
    '/api/search?q=lab',
    '/api/v12/risk-intelligence',
    '/api/v12/compare?baseline_id=ASM-LAB-VULN&target_id=ASM-LAB-FIXED',
    '/api/v12/lifecycle',
    '/api/v12/scanners',
    '/api/v12/analytics?range=30d',
  ];
  for (const r of routes) {
    const res = await fetch(`${baseUrl}${r}`);
    assert.equal(res.status, 401, `Expected 401 on ${r}`);
  }
});

test('2. Stage A overview metrics consistency & global search', async () => {
  const ovRes = await fetch(`${baseUrl}/api/overview`, {
    headers: { Authorization: `Bearer ${viewerToken}` },
  });
  assert.equal(ovRes.status, 200);
  const ov = await ovRes.json();
  assert.equal(ov.metrics.totalAssessments, 2);
  assert.equal(ov.metrics.authorizedAssessments, 2);
  assert.equal(typeof ov.metrics.openFindings, 'number');
  assert.equal(typeof ov.metrics.meanOpenCvss, 'number');

  const searchRes = await fetch(`${baseUrl}/api/search?q=vulnerable`, {
    headers: { Authorization: `Bearer ${viewerToken}` },
  });
  assert.equal(searchRes.status, 200);
  const searchBody = await searchRes.json();
  assert.ok(searchBody.assessments.some((a) => a.id === 'ASM-LAB-VULN'));
});

test('3. Module 1 Risk Intelligence & assessment context RBAC without signal fabrication', async () => {
  // Viewer blocked from modifying context
  const vPatch = await fetch(`${baseUrl}/api/assessments/ASM-LAB-VULN/context`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${viewerToken}` },
    body: JSON.stringify({ asset_criticality: 'Critical', exposure_context: 'Internet-Facing' }),
  });
  assert.equal(vPatch.status, 403);

  // Create finding first to score
  const fRes = await fetch(`${baseUrl}/api/findings`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({
      assessment_id: 'ASM-LAB-VULN',
      title: 'Command Injection in Ping Utility',
      category: 'Injection',
      cwe_id: 'CWE-78',
      affected_location: '/lab/vulnerable/ping',
      affected_parameter: 'host',
      description: 'Unsanitized shell execution',
      evidence_summary: 'ping -c 1 127.0.0.1; id',
      impact: 'Remote code execution',
      remediation: 'Use argument arrays without shell=True',
      cvss_vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    }),
  });
  assert.equal(fRes.status, 201);
  const createdFinding = await fRes.json();

  // Baseline risk score before configuring asset criticality/exposure
  const rBefore = await (
    await fetch(`${baseUrl}/api/v12/risk-intelligence?assessment_id=ASM-LAB-VULN`, {
      headers: { Authorization: `Bearer ${viewerToken}` },
    })
  ).json();

  const itemBefore = rBefore.prioritizedFindings.find((x) => x.id === createdFinding.id);
  assert.ok(itemBefore);
  assert.equal(itemBefore.asset_criticality, 'Unavailable');
  assert.equal(itemBefore.exposure_context, 'Unavailable');

  // Verify EPSS and CISA KEV remain strictly Unavailable
  const epssSig = rBefore.signalAvailability.find((s) => s.name === 'EPSS Score');
  const kevSig = rBefore.signalAvailability.find((s) => s.name === 'CISA KEV Catalog');
  assert.equal(epssSig.available, false);
  assert.equal(kevSig.available, false);

  // Tester updates context -> priority score increases deterministically
  const tPatch = await fetch(`${baseUrl}/api/assessments/ASM-LAB-VULN/context`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({ asset_criticality: 'Critical', exposure_context: 'Internet-Facing' }),
  });
  assert.equal(tPatch.status, 200);

  const rAfter = await (
    await fetch(`${baseUrl}/api/v12/risk-intelligence?assessment_id=ASM-LAB-VULN`, {
      headers: { Authorization: `Bearer ${viewerToken}` },
    })
  ).json();
  const itemAfter = rAfter.prioritizedFindings.find((x) => x.id === createdFinding.id);
  assert.equal(itemAfter.asset_criticality, 'Critical');
  assert.equal(itemAfter.exposure_context, 'Internet-Facing');
  assert.ok(itemAfter.priority_score > itemBefore.priority_score);
});

test('4. Module 2 Assessment Comparison uses structural matching rather than title-only matching', async () => {
  // Create two assessments with same CWE+location+param+category but DIFFERENT titles -> must match as recurring
  const mkAsm = async (name) => {
    const r = await fetch(`${baseUrl}/api/assessments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({
        name,
        target_name: 'Order API',
        target_url: 'http://127.0.0.1:3000/lab/vulnerable',
        target_owner: 'SecEng',
      }),
    });
    assert.equal(r.status, 201);
    return (await r.json()).id;
  };
  const baseAsm = await mkAsm('Baseline Run Q3');
  const targAsm = await mkAsm('Target Run Q4');

  const mkFinding = async (assessment_id, title, cvss_vector) => {
    const r = await fetch(`${baseUrl}/api/findings`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
      body: JSON.stringify({
        assessment_id,
        title,
        category: 'Broken Access Control',
        cwe_id: 'CWE-639',
        affected_location: '/api/orders/100',
        affected_parameter: 'order_id',
        description: 'BOLA on order lookup',
        evidence_summary: 'HTTP 200 for foreign user',
        impact: 'Unauthorized order read',
        remediation: 'Enforce ownership check',
        cvss_vector,
      }),
    });
    assert.equal(r.status, 201);
  };

  await mkFinding(baseAsm, 'Order IDOR Vulnerability', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N');
  await mkFinding(targAsm, 'BOLA Access Flaw in Orders', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N');

  const cmpRes = await fetch(
    `${baseUrl}/api/v12/compare?baseline_id=${encodeURIComponent(baseAsm)}&target_id=${encodeURIComponent(targAsm)}`,
    { headers: { Authorization: `Bearer ${viewerToken}` } }
  );
  assert.equal(cmpRes.status, 200);
  const cmp = await cmpRes.json();
  assert.equal(cmp.recurringFindings.length, 1);
  assert.equal(cmp.newlyDiscovered.length, 0);
  assert.equal(cmp.recurringFindings[0].matchTier, 'Tier1_ExactLocation');
  assert.ok(cmp.recurringFindings[0].cvssDelta < 0);
});

test('5. Module 3 Vulnerability Lifecycle workflow, guardrails, SLA queues & Admin-only Accepted Risk', async () => {
  // Create a Critical finding
  const fRes = await fetch(`${baseUrl}/api/findings`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({
      assessment_id: 'ASM-LAB-VULN',
      title: 'Unauthenticated Admin Bypass',
      category: 'Authentication',
      cwe_id: 'CWE-287',
      affected_location: '/admin/export',
      description: 'Missing session validation',
      evidence_summary: 'GET /admin/export returned 200 without Authorization header',
      impact: 'Full admin data exposure',
      remediation: 'Require auth middleware',
      cvss_vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    }),
  });
  assert.equal(fRes.status, 201);
  const fid = (await fRes.json()).id;

  // Verify it appears in criticalWithoutOwner queue initially
  const lcInit = await (
    await fetch(`${baseUrl}/api/v12/lifecycle`, { headers: { Authorization: `Bearer ${viewerToken}` } })
  ).json();
  assert.ok(lcInit.queues.criticalWithoutOwner.some((f) => f.id === fid));

  // Viewer blocked from lifecycle mutation
  const vLc = await fetch(`${baseUrl}/api/findings/${fid}/lifecycle`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${viewerToken}` },
    body: JSON.stringify({ validation_status: 'Triaged' }),
  });
  assert.equal(vLc.status, 403);

  // Tester assigns owner + past due_date -> appears in overdueFindings queue
  const assignRes = await fetch(`${baseUrl}/api/findings/${fid}/lifecycle`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({
      validation_status: 'Assigned',
      assigned_to: 'tester_v12',
      due_date: '2025-01-01',
      remediation_notes: 'Assigned to backend team',
    }),
  });
  assert.equal(assignRes.status, 200);

  const lcAfterAssign = await (
    await fetch(`${baseUrl}/api/v12/lifecycle`, { headers: { Authorization: `Bearer ${viewerToken}` } })
  ).json();
  assert.ok(lcAfterAssign.queues.overdueFindings.some((f) => f.id === fid));
  assert.ok(!lcAfterAssign.queues.criticalWithoutOwner.some((f) => f.id === fid));

  // Tester cannot transition to Retested without retest_result
  const badRetest = await fetch(`${baseUrl}/api/findings/${fid}/lifecycle`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({ validation_status: 'Retested' }),
  });
  assert.equal(badRetest.status, 400);

  // Tester transitions with valid retest_result
  const goodRetest = await fetch(`${baseUrl}/api/findings/${fid}/lifecycle`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({ validation_status: 'Retested', retest_result: 'Passed' }),
  });
  assert.equal(goodRetest.status, 200);

  // Tester cannot mark Accepted Risk (Admin only -> 403)
  const testerAccept = await fetch(`${baseUrl}/api/findings/${fid}/lifecycle`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testerToken}` },
    body: JSON.stringify({ validation_status: 'Accepted Risk', risk_acceptance_reason: 'Business accepted risk temporarily' }),
  });
  assert.equal(testerAccept.status, 403);

  // Admin requires >= 10 char justification for Accepted Risk
  const shortAccept = await fetch(`${baseUrl}/api/findings/${fid}/lifecycle`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ validation_status: 'Accepted Risk', risk_acceptance_reason: 'short' }),
  });
  assert.equal(shortAccept.status, 400);

  const validAccept = await fetch(`${baseUrl}/api/findings/${fid}/lifecycle`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({
      validation_status: 'Accepted Risk',
      risk_acceptance_reason: 'Compensating WAF and mTLS controls verified by CISO',
    }),
  });
  assert.equal(validAccept.status, 200);
});

test('6. Module 4 Scanner Intelligence & Module 5 Executive Analytics return verified SQLite data', async () => {
  const scnRes = await fetch(`${baseUrl}/api/v12/scanners`, {
    headers: { Authorization: `Bearer ${viewerToken}` },
  });
  assert.equal(scnRes.status, 200);
  const scn = await scnRes.json();
  const astEngine = scn.engineCatalog.find((e) => e.scanner === 'AuditPro-AST-SAST');
  const semgrepEngine = scn.engineCatalog.find((e) => e.scanner === 'semgrep');
  assert.equal(astEngine.installed, true);
  assert.equal(semgrepEngine.installed, false);

  for (const qs of ['range=7d', 'range=30d', 'range=90d', 'range=custom&start=2025-01-01&end=2027-12-31']) {
    const anRes = await fetch(`${baseUrl}/api/v12/analytics?${qs}`, {
      headers: { Authorization: `Bearer ${viewerToken}` },
    });
    assert.equal(anRes.status, 200);
    const an = await anRes.json();
    assert.ok(Array.isArray(an.traceableBrief));
    assert.equal(an.traceableBrief.length, 4);
  }
});
