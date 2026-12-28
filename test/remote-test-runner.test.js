import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  EXEC_STATE,
  EVIDENCE_ROLE,
  REMOTE_TEST_ERROR,
  evaluateVerdict,
  validateEvent,
  validateEvidenceManifest,
  validateReport,
} from '../lib/remote-test-contract.js'
import {
  buildIsolatedEnv,
  createRemoteTestRunner,
  sanitizeRunLog,
} from '../lib/node/remote-test-runner.js'

const FAKE_PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d])

function sha256Of(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function makeTempDir(t, prefix = 'dsh-rtr-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

function makeTarball(dir, name = 'dsh-agent-teams-0.1.0.tgz', content = 'fake-tarball-payload-v1') {
  const filePath = path.join(dir, name)
  const buf = Buffer.from(content, 'utf8')
  fs.writeFileSync(filePath, buf)
  return { filePath, bytes: buf.length, sha256: sha256Of(buf) }
}

function makeW01Spec(pkg, overrides = {}) {
  return {
    schemaVersion: 1,
    taskId: 'job-w01',
    attempt: 1,
    deviceId: 'win-home',
    project: 'dsh-agent-teams',
    agent: 'dsh',
    target: 'windows-web',
    candidateSha: 'a1'.repeat(20),
    package: {
      ref: 'pkg-01',
      name: 'dsh-agent-teams',
      version: '0.1.0',
      bytes: pkg.bytes,
      sha256: pkg.sha256,
    },
    goal: 'Run W01 web panel acceptance workflow',
    template: 'W01@1',
    fixture: 'w01-default@1',
    criteria: ['W01-1', 'W01-2', 'W01-3', 'W01-4'],
    required: [
      'evidence/01-settings.png',
      'evidence/02-review.png',
      'evidence/03-running.png',
      'evidence/04-complete.png',
    ],
    timeoutSeconds: 1200,
    ...overrides,
  }
}

test('isolated workspace layout and buildIsolatedEnv strip host secrets while setting DSH_HOME and DSH_TEST_*', (t) => {
  const root = makeTempDir(t)
  const stateDir = path.join(root, 'state')
  const pkgDir = path.join(root, 'pkgs')
  fs.mkdirSync(pkgDir, { recursive: true })
  const pkg = makeTarball(pkgDir)

  const runner = createRemoteTestRunner({ stateDir })
  const spec = makeW01Spec(pkg, { taskId: 'job-env-42', attempt: 2 })
  const runPaths = runner.resolveRunPaths(spec.taskId, spec.attempt)

  assert.equal(runPaths.runDir, path.join(path.resolve(stateDir), 'test-runs', 'job-env-42', 'attempt-2'))
  assert.equal(runPaths.dshHome, path.join(runPaths.runDir, 'dsh-home'))
  assert.equal(runPaths.profileDir, path.join(runPaths.runDir, 'profile'))
  assert.equal(runPaths.workDir, path.join(runPaths.runDir, 'work'))
  assert.equal(runPaths.evidenceDir, path.join(runPaths.runDir, 'evidence'))
  assert.equal(runPaths.tmpDir, path.join(runPaths.runDir, 'tmp'))

  const baseEnv = {
    PATH: '/usr/bin:/bin',
    LANG: 'en_US.UTF-8',
    DSH_TEST_BIN: '/opt/dsh/bin/dsh',
    DSH_HOME: '/outer/dsh-home',
    OPENAI_API_KEY: 'sk-live-secret-123456',
    GITHUB_TOKEN: 'ghp_secretTokenValue1234',
    DB_PASSWORD: 'super-secret-password',
    SESSION_COOKIE: 'sid=abcdef123456',
    MY_CUSTOM_SECRET: 'top-secret-value',
    AUTH_HEADER: 'Bearer xyz123456',
    DSH_REMOTE_PAIR: 'dshra1://eyJ0b2tlbiI6ImFiYyJ9',
  }

  const env = buildIsolatedEnv({ runPaths, spec, tarballPath: pkg.filePath, baseEnv })

  assert.equal(env.DSH_HOME, runPaths.dshHome)
  assert.equal(env.DSH_TEST_TARBALL, path.resolve(pkg.filePath))
  assert.equal(env.DSH_TEST_WORK_DIR, runPaths.workDir)
  assert.equal(env.DSH_TEST_EVIDENCE_DIR, runPaths.evidenceDir)
  assert.equal(env.DSH_TEST_UI_SCREENSHOT, path.join(runPaths.evidenceDir, '01-settings.png'))
  assert.equal(env.DSH_TEST_REVIEW_SCREENSHOT, path.join(runPaths.evidenceDir, '02-review.png'))
  assert.equal(env.DSH_TEST_BOARD_SCREENSHOT, path.join(runPaths.evidenceDir, '03-running.png'))
  assert.equal(env.DSH_TEST_COMPLETE_SCREENSHOT, path.join(runPaths.evidenceDir, '04-complete.png'))
  assert.equal(env.DSH_TEST_TASK_ID, 'job-env-42')
  assert.equal(env.DSH_TEST_ATTEMPT, '2')
  assert.equal(env.TMP, runPaths.tmpDir)
  assert.equal(env.TEMP, runPaths.tmpDir)
  assert.equal(env.TMPDIR, runPaths.tmpDir)

  assert.equal(env.PATH, '/usr/bin:/bin')
  assert.equal(env.LANG, 'en_US.UTF-8')
  assert.equal(env.DSH_TEST_BIN, '/opt/dsh/bin/dsh')

  for (const secretKey of [
    'OPENAI_API_KEY',
    'GITHUB_TOKEN',
    'DB_PASSWORD',
    'SESSION_COOKIE',
    'MY_CUSTOM_SECRET',
    'AUTH_HEADER',
    'DSH_REMOTE_PAIR',
  ]) {
    assert.equal(Object.hasOwn(env, secretKey), false, `expected ${secretKey} to be stripped`)
  }
})

test('precheck rejects missing, relative, denied, and tampered tarballs with PACKAGE_MISMATCH', (t) => {
  const root = makeTempDir(t)
  const stateDir = path.join(root, 'state')
  const pkgDir = path.join(root, 'pkgs')
  const deniedDir = path.join(root, 'denied')
  fs.mkdirSync(pkgDir, { recursive: true })
  fs.mkdirSync(deniedDir, { recursive: true })

  const pkg = makeTarball(pkgDir, 'valid.tgz', 'exact-package-content')
  const deniedPkg = makeTarball(deniedDir, 'secret.tgz', 'exact-package-content')
  const spec = makeW01Spec(pkg)
  const runner = createRemoteTestRunner({ stateDir, denyPaths: [deniedDir] })

  assert.equal(runner.precheck({ spec, tarballPath: '' }).code, REMOTE_TEST_ERROR.PACKAGE_MISMATCH)
  assert.equal(runner.precheck({ spec, tarballPath: 'relative/valid.tgz' }).code, REMOTE_TEST_ERROR.PACKAGE_MISMATCH)
  assert.equal(runner.precheck({ spec, tarballPath: path.join(pkgDir, 'does-not-exist.tgz') }).code, REMOTE_TEST_ERROR.PACKAGE_MISMATCH)
  assert.equal(runner.precheck({ spec, tarballPath: pkgDir }).code, REMOTE_TEST_ERROR.PACKAGE_MISMATCH)
  assert.equal(runner.precheck({ spec, tarballPath: deniedPkg.filePath }).code, REMOTE_TEST_ERROR.PACKAGE_MISMATCH)

  const tamperedPath = path.join(pkgDir, 'tampered.tgz')
  fs.writeFileSync(tamperedPath, 'tampered-package-data', 'utf8')
  const tamperedRes = runner.precheck({ spec, tarballPath: tamperedPath })
  assert.equal(tamperedRes.ok, false)
  assert.equal(tamperedRes.code, REMOTE_TEST_ERROR.PACKAGE_MISMATCH)
  assert.equal(tamperedRes.actualPackageSha256, sha256Of(Buffer.from('tampered-package-data', 'utf8')))

  const okRes = runner.precheck({ spec, tarballPath: pkg.filePath })
  assert.equal(okRes.ok, true)
  assert.equal(okRes.actualPackageSha256, pkg.sha256)
  assert.equal(okRes.actualBytes, pkg.bytes)
})

test('precheck rejects windows-desktop with UNSUPPORTED_TARGET unless explicit desktop executor is injected', (t) => {
  const root = makeTempDir(t)
  const stateDir = path.join(root, 'state')
  const pkgDir = path.join(root, 'pkgs')
  fs.mkdirSync(pkgDir, { recursive: true })
  const pkg = makeTarball(pkgDir)
  const desktopSpec = makeW01Spec(pkg, { target: 'windows-desktop' })

  const runner = createRemoteTestRunner({ stateDir, defaultExecutor: async () => ({ ok: true }) })
  const rejected = runner.precheck({ spec: desktopSpec, tarballPath: pkg.filePath })
  assert.equal(rejected.ok, false)
  assert.equal(rejected.code, REMOTE_TEST_ERROR.UNSUPPORTED_TARGET)

  const desktopExec = Object.assign(async () => ({ ok: true }), { supportsDesktop: true })
  const allowedTagged = runner.precheck({ spec: desktopSpec, tarballPath: pkg.filePath, executor: desktopExec })
  assert.equal(allowedTagged.ok, true)

  const desktopRunner = createRemoteTestRunner({ stateDir, desktopExecutor: async () => ({ ok: true }) })
  const allowedInjected = desktopRunner.precheck({ spec: desktopSpec, tarballPath: pkg.filePath })
  assert.equal(allowedInjected.ok, true)
})

test('PACKAGE_MISMATCH on missing or tampered tarball skips executor and still seals report.json, run.txt, and valid manifest.json', async (t) => {
  const root = makeTempDir(t)
  const stateDir = path.join(root, 'state')
  const pkgDir = path.join(root, 'pkgs')
  fs.mkdirSync(pkgDir, { recursive: true })
  const pkg = makeTarball(pkgDir, 'expected.tgz', 'expected-tarball-v1')
  const tampered = makeTarball(pkgDir, 'tampered.tgz', 'tampered-tarball-v2')

  let executorCalls = 0
  const runner = createRemoteTestRunner({
    stateDir,
    defaultExecutor: async () => {
      executorCalls += 1
      return { ok: true }
    },
  })

  for (const [label, tarballPath, expectedActualSha] of [
    ['missing', path.join(pkgDir, 'absent.tgz'), ''],
    ['tampered', tampered.filePath, tampered.sha256],
  ]) {
    const spec = makeW01Spec(pkg, { taskId: `job-mismatch-${label}`, attempt: 1 })
    const observedEvents = []
    const res = await runner.runTest({
      spec,
      tarballPath,
      onEvent: (evt) => observedEvents.push(evt),
    })

    assert.equal(executorCalls, 0, 'executor must never run when precheck fails')
    assert.equal(res.ok, false)
    assert.equal(res.status, EXEC_STATE.FAILED)
    assert.equal(res.code, REMOTE_TEST_ERROR.PACKAGE_MISMATCH)
    assert.equal(res.report.reachedStage, EXEC_STATE.PREPARING)
    assert.equal(res.report.exitReason, REMOTE_TEST_ERROR.PACKAGE_MISMATCH)
    assert.equal(res.report.actualPackageSha256, expectedActualSha)
    assert.equal(validateReport(res.report).ok, true)
    assert.equal(validateEvidenceManifest(res.manifest).ok, true)
    assert.equal(res.manifest.files.some((f) => f.relPath === 'report.json'), true)
    assert.equal(res.manifest.files.some((f) => f.relPath === 'run.txt'), true)
    assert.equal(res.manifest.files.some((f) => f.relPath.toLowerCase() === 'manifest.json'), false)

    assert.ok(fs.existsSync(path.join(res.runDir, 'report.json')))
    assert.ok(fs.existsSync(path.join(res.runDir, 'run.txt')))
    assert.ok(fs.existsSync(path.join(res.runDir, 'manifest.json')))

    assert.deepEqual(observedEvents.map((e) => e.seq), [1, 2])
    assert.deepEqual(observedEvents.map((e) => e.stage), [EXEC_STATE.PREPARING, EXEC_STATE.FAILED])
    for (const evt of observedEvents) assert.equal(validateEvent(evt).ok, true)

    const verdict = evaluateVerdict({
      report: res.report,
      manifest: res.manifest,
      expectedPackageSha256: pkg.sha256,
      actualPackageSha256: res.report.actualPackageSha256,
      expectedVersion: spec.package.version,
      actualVersion: res.report.actualVersion,
      required: spec.required,
      collectedIds: res.manifest.files.map((f) => f.id),
    })
    assert.equal(verdict.verdict, 'NOT_RUN')
    assert.equal(verdict.reasons.includes('PACKAGE_MISMATCH'), true)
  }
})

test('successful W01 4-step run seals screenshots, diagnostic artifact, report.json, sanitized run.txt, and valid manifest.json', async (t) => {
  const root = makeTempDir(t)
  const stateDir = path.join(root, 'state')
  const pkgDir = path.join(root, 'pkgs')
  fs.mkdirSync(pkgDir, { recursive: true })
  const pkg = makeTarball(pkgDir, 'dsh-agent-teams-0.1.0.tgz', 'w01-tarball-bytes')
  const spec = makeW01Spec(pkg, { taskId: 'job-w01-pass', attempt: 1 })

  const runner = createRemoteTestRunner({ stateDir })
  const events = []

  const res = await runner.runTest({
    spec,
    tarballPath: pkg.filePath,
    onEvent: (evt) => events.push(evt),
    executor: async ({ runPaths, env, emitEvent, tarballPath: resolvedTarball }) => {
      assert.equal(env.DSH_HOME, runPaths.dshHome)
      assert.equal(env.DSH_TEST_TARBALL, resolvedTarball)
      assert.equal(fs.realpathSync.native(env.DSH_TEST_TARBALL), fs.realpathSync.native(pkg.filePath))
      assert.equal(fs.existsSync(runPaths.dshHome), true)
      assert.equal(fs.existsSync(runPaths.profileDir), true)
      assert.equal(fs.existsSync(runPaths.workDir), true)
      assert.equal(fs.existsSync(runPaths.evidenceDir), true)
      assert.equal(fs.existsSync(runPaths.tmpDir), true)

      fs.writeFileSync(env.DSH_TEST_UI_SCREENSHOT, Buffer.concat([FAKE_PNG, Buffer.from('step1')]))
      emitEvent({ stage: EXEC_STATE.RUNNING, reason: 'step 1 settings captured', nextAction: 'step 2' })
      fs.writeFileSync(env.DSH_TEST_REVIEW_SCREENSHOT, Buffer.concat([FAKE_PNG, Buffer.from('step2')]))
      fs.writeFileSync(env.DSH_TEST_BOARD_SCREENSHOT, Buffer.concat([FAKE_PNG, Buffer.from('step3')]))
      fs.writeFileSync(env.DSH_TEST_COMPLETE_SCREENSHOT, Buffer.concat([FAKE_PNG, Buffer.from('step4')]))
      fs.writeFileSync(path.join(runPaths.evidenceDir, 'diag-console.png'), Buffer.concat([FAKE_PNG, Buffer.from('diag')]))

      return {
        ok: true,
        actualVersion: '0.1.0',
        actualAgent: 'dsh',
        stdout: 'W01 completed 4/4 Authorization: Bearer secret-bearer-token-9999',
        evidence: [
          { relPath: 'evidence/diag-console.png', role: EVIDENCE_ROLE.DIAGNOSTIC },
        ],
        results: [
          { criterionId: 'W01-1', action: 'save settings', expected: 'saved', observed: 'saved', status: 'PASS', evidenceIds: ['01-settings'] },
          { criterionId: 'W01-2', action: 'open review', expected: 'staged plan', observed: 'staged plan', status: 'PASS', evidenceIds: ['02-review'] },
          { criterionId: 'W01-3', action: 'observe board', expected: 'running', observed: 'running', status: 'PASS', evidenceIds: ['03-running'] },
          { criterionId: 'W01-4', action: 'refresh page', expected: '4/4 complete', observed: '4/4 complete', status: 'PASS', evidenceIds: ['04-complete'] },
        ],
      }
    },
  })

  assert.equal(res.ok, true)
  assert.equal(res.status, EXEC_STATE.FINISHED)
  assert.equal(validateReport(res.report).ok, true)
  assert.equal(validateEvidenceManifest(res.manifest).ok, true)

  assert.deepEqual(events.map((e) => e.seq), [1, 2, 3, 4, 5])
  assert.deepEqual(events.map((e) => e.stage), [
    EXEC_STATE.PREPARING,
    EXEC_STATE.INSTALLING,
    EXEC_STATE.RUNNING,
    EXEC_STATE.RUNNING,
    EXEC_STATE.FINISHED,
  ])
  for (const evt of events) assert.equal(validateEvent(evt).ok, true)

  const byRel = new Map(res.manifest.files.map((f) => [f.relPath, f]))
  assert.equal(byRel.has('manifest.json'), false)
  assert.equal(byRel.get('report.json').mediaType, 'application/json')
  assert.equal(byRel.get('report.json').role, EVIDENCE_ROLE.FINAL)
  assert.equal(byRel.get('run.txt').mediaType, 'text/plain')
  assert.equal(byRel.get('run.txt').role, EVIDENCE_ROLE.FINAL)
  assert.equal(byRel.get('evidence/diag-console.png').role, EVIDENCE_ROLE.DIAGNOSTIC)

  for (const rel of spec.required) {
    const entry = byRel.get(rel)
    assert.ok(entry, `manifest should contain ${rel}`)
    assert.equal(entry.role, EVIDENCE_ROLE.FINAL)
    assert.equal(entry.mediaType, 'image/png')
    const diskBuf = fs.readFileSync(path.join(res.runDir, ...rel.split('/')))
    assert.equal(entry.bytes, diskBuf.length)
    assert.equal(entry.sha256, sha256Of(diskBuf))
  }

  const runLog = fs.readFileSync(path.join(res.runDir, 'run.txt'), 'utf8')
  assert.equal(runLog.includes('secret-bearer-token-9999'), false)
  assert.equal(runLog.includes('W01 completed 4/4'), true)

  const manifestRead = runner.readRunManifest({ taskId: spec.taskId, attempt: spec.attempt })
  assert.equal(manifestRead.ok, true)
  assert.deepEqual(manifestRead.manifest, res.manifest)

  const finalIds = res.manifest.files.filter((f) => f.role === EVIDENCE_ROLE.FINAL).map((f) => f.id)
  const verdict = evaluateVerdict({
    report: res.report,
    manifest: res.manifest,
    expectedPackageSha256: pkg.sha256,
    actualPackageSha256: res.report.actualPackageSha256,
    expectedVersion: spec.package.version,
    actualVersion: res.report.actualVersion,
    required: spec.required,
    collectedIds: finalIds,
  })
  assert.deepEqual(verdict, {
    verdict: 'PASS',
    reasons: [],
    missingRequired: [],
    criteriaSummary: { passed: 4, failed: 0, notRun: 0 },
  })
})

test('aborting mid-run transitions to cancelled and seals already captured partial evidence', async (t) => {
  const root = makeTempDir(t)
  const stateDir = path.join(root, 'state')
  const pkgDir = path.join(root, 'pkgs')
  fs.mkdirSync(pkgDir, { recursive: true })
  const pkg = makeTarball(pkgDir)
  const spec = makeW01Spec(pkg, { taskId: 'job-abort', attempt: 1 })
  const runner = createRemoteTestRunner({ stateDir })

  const controller = new AbortController()
  const events = []

  const res = await runner.runTest({
    spec,
    tarballPath: pkg.filePath,
    signal: controller.signal,
    onEvent: (evt) => events.push(evt),
    executor: async ({ env, signal }) => {
      fs.writeFileSync(env.DSH_TEST_UI_SCREENSHOT, Buffer.concat([FAKE_PNG, Buffer.from('partial-1')]))
      fs.writeFileSync(env.DSH_TEST_REVIEW_SCREENSHOT, Buffer.concat([FAKE_PNG, Buffer.from('partial-2')]))
      controller.abort()
      await new Promise((resolve) => {
        if (signal.aborted) resolve()
        else signal.addEventListener('abort', resolve, { once: true })
      })
      return {
        results: [
          { criterionId: 'W01-1', action: 'settings', expected: 'ok', observed: 'ok', status: 'PASS', evidenceIds: ['01-settings'] },
        ],
      }
    },
  })

  assert.equal(res.ok, false)
  assert.equal(res.status, EXEC_STATE.CANCELLED)
  assert.equal(events.at(-1).stage, EXEC_STATE.CANCELLED)
  assert.equal(validateReport(res.report).ok, true)
  assert.equal(validateEvidenceManifest(res.manifest).ok, true)

  const relPaths = res.manifest.files.map((f) => f.relPath)
  assert.equal(relPaths.includes('report.json'), true)
  assert.equal(relPaths.includes('run.txt'), true)
  assert.equal(relPaths.includes('evidence/01-settings.png'), true)
  assert.equal(relPaths.includes('evidence/02-review.png'), true)
  assert.equal(relPaths.includes('evidence/03-running.png'), false)
})

test('sanitizeRunLog redacts bearer tokens, nt_/invt_ tokens, dshra1:// codes, private keys, and env secrets', () => {
  const raw = [
    'Header: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.supersecret',
    'Node token nt_abcdef1234567890 connected',
    'Invite token invt_zyxwvu9876543210 redeemed',
    'Pair code dshra1://eyJodWIiOiJodHRwOi8vMTI3LjAuMC4xOjgwODAifQ== pasted',
    'OPENAI_API_KEY=sk-proj-verysecretvalue12345',
    'DB_PASSWORD=my-db-password-999',
    'https://alice:hunter2@git.example.com/repo.git',
    '-----BEGIN PRIVATE KEY-----',
    'MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC',
    '-----END PRIVATE KEY-----',
    'LeakedHostSecretValue12345 appeared in output',
    'Normal line: evidence/01-settings.png verified ok',
  ].join('\n')

  const sanitized = sanitizeRunLog(raw, { extraSecrets: ['LeakedHostSecretValue12345'] })

  for (const leaked of [
    'eyJhbGciOiJIUzI1NiJ9.supersecret',
    'nt_abcdef1234567890',
    'invt_zyxwvu9876543210',
    'eyJodWIiOiJodHRwOi8vMTI3LjAuMC4xOjgwODAifQ==',
    'sk-proj-verysecretvalue12345',
    'my-db-password-999',
    'alice:hunter2',
    'MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC',
    'LeakedHostSecretValue12345',
  ]) {
    assert.equal(sanitized.includes(leaked), false, `secret should be redacted: ${leaked}`)
  }

  assert.equal(sanitized.includes('Normal line: evidence/01-settings.png verified ok'), true)
})

test('getRunArtifact confines reads inside runDir and rejects traversal or absolute paths', async (t) => {
  const root = makeTempDir(t)
  const stateDir = path.join(root, 'state')
  const pkgDir = path.join(root, 'pkgs')
  fs.mkdirSync(pkgDir, { recursive: true })
  const pkg = makeTarball(pkgDir)
  const spec = makeW01Spec(pkg, { taskId: 'job-confined', attempt: 1 })
  const runner = createRemoteTestRunner({ stateDir })

  await runner.runTest({
    spec,
    tarballPath: pkg.filePath,
    executor: async ({ env }) => {
      fs.writeFileSync(env.DSH_TEST_UI_SCREENSHOT, FAKE_PNG)
      return { ok: true, actualVersion: '0.1.0' }
    },
  })

  const good = runner.getRunArtifact({ taskId: spec.taskId, attempt: 1, relPath: 'evidence/01-settings.png' })
  assert.equal(good.ok, true)
  assert.equal(good.mediaType, 'image/png')
  assert.equal(good.sha256, sha256Of(FAKE_PNG))
  assert.equal(good.content.equals(FAKE_PNG), true)

  for (const badPath of [
    '../attempt-1/report.json',
    '../../token',
    'evidence/../../secret.txt',
    '/etc/passwd',
    'C:\\Windows\\win.ini',
    'evidence/a\0b.png',
    '',
  ]) {
    const res = runner.getRunArtifact({ taskId: spec.taskId, attempt: 1, relPath: badPath })
    assert.equal(res.ok, false, `expected unsafe path to be rejected: ${badPath}`)
    assert.equal(res.code, REMOTE_TEST_ERROR.ISOLATION_FAILED)
  }

  const missing = runner.getRunArtifact({ taskId: spec.taskId, attempt: 1, relPath: 'evidence/nonexistent.png' })
  assert.equal(missing.ok, false)
  assert.equal(missing.code, REMOTE_TEST_ERROR.EVIDENCE_MISSING)
})

test('cleanupExpiredRuns removes only expired completed test runs and leaves outer stateDir untouched', async (t) => {
  const root = makeTempDir(t)
  const stateDir = path.join(root, 'state')
  const pkgDir = path.join(root, 'pkgs')
  fs.mkdirSync(path.join(stateDir, 'tasks'), { recursive: true })
  fs.mkdirSync(pkgDir, { recursive: true })
  const outerTokenFile = path.join(stateDir, 'token')
  const outerTaskFile = path.join(stateDir, 'tasks', 'outer-task.json')
  fs.writeFileSync(outerTokenFile, 'outer-worker-token', 'utf8')
  fs.writeFileSync(outerTaskFile, '{"id":"outer"}', 'utf8')

  const pkg = makeTarball(pkgDir)
  let clock = Date.parse('2026-12-27T00:00:00.000Z')
  const runner = createRemoteTestRunner({ stateDir, now: () => clock })

  const oldRun = await runner.runTest({
    spec: makeW01Spec(pkg, { taskId: 'job-old', attempt: 1 }),
    tarballPath: pkg.filePath,
    executor: async () => ({ ok: true, actualVersion: '0.1.0' }),
  })

  // Advance 25 hours and create a fresh run plus an incomplete (unsealed) run directory
  clock += 25 * 60 * 60 * 1000
  const freshRun = await runner.runTest({
    spec: makeW01Spec(pkg, { taskId: 'job-fresh', attempt: 1 }),
    tarballPath: pkg.filePath,
    executor: async () => ({ ok: true, actualVersion: '0.1.0' }),
  })
  const incompletePaths = runner.resolveRunPaths('job-incomplete', 1)
  fs.mkdirSync(incompletePaths.evidenceDir, { recursive: true })

  const cleanup = runner.cleanupExpiredRuns({ maxAgeMs: 24 * 60 * 60 * 1000 })

  assert.equal(cleanup.removedCount, 1)
  assert.equal(cleanup.removed[0].runDir, oldRun.runDir)
  assert.equal(fs.existsSync(oldRun.runDir), false)
  assert.equal(fs.existsSync(path.dirname(oldRun.runDir)), false, 'empty task parent dir should be removed')

  assert.equal(fs.existsSync(freshRun.runDir), true, 'non-expired run must be preserved')
  assert.equal(fs.existsSync(incompletePaths.runDir), true, 'incomplete run without manifest must be preserved')
  assert.equal(fs.readFileSync(outerTokenFile, 'utf8'), 'outer-worker-token', 'outer stateDir token must be untouched')
  assert.equal(fs.readFileSync(outerTaskFile, 'utf8'), '{"id":"outer"}', 'outer stateDir tasks must be untouched')
})

test('unsafe taskId is confined under test-runs and active runs are skipped by cleanupExpiredRuns', async (t) => {
  const root = makeTempDir(t)
  const stateDir = path.join(root, 'state')
  const pkgDir = path.join(root, 'pkgs')
  fs.mkdirSync(pkgDir, { recursive: true })
  const pkg = makeTarball(pkgDir)

  const runner = createRemoteTestRunner({ stateDir })
  const spec = makeW01Spec(pkg, { taskId: '../escape/../../evil', attempt: 1 })

  let releaseRun
  let onStarted
  const started = new Promise((resolve) => {
    onStarted = resolve
  })
  const runPromise = runner.runTest({
    spec,
    tarballPath: pkg.filePath,
    executor: async ({ runPaths }) => {
      const expectedRoot = path.join(path.resolve(stateDir), 'test-runs')
      assert.equal(runPaths.runDir.startsWith(expectedRoot), true)
      const gate = new Promise((done) => {
        releaseRun = done
      })
      onStarted(runPaths)
      await gate
      return { ok: true, actualVersion: '0.1.0' }
    },
  })

  const runPaths = await started
  // Even with maxAgeMs=0 while running, active run must not be removed
  const midCleanup = runner.cleanupExpiredRuns({ maxAgeMs: 0 })
  assert.equal(midCleanup.removedCount, 0)
  assert.equal(fs.existsSync(runPaths.runDir), true)

  releaseRun()
  const res = await runPromise
  assert.equal(res.ok, true)

  const postCleanup = runner.cleanupExpiredRuns({ maxAgeMs: 0 })
  assert.equal(postCleanup.removedCount, 1)
  assert.equal(fs.existsSync(runPaths.runDir), false)
})

test('runTest rejects windows-desktop with UNSUPPORTED_TARGET and seals report/manifest unless desktop executor is injected', async (t) => {
  const root = makeTempDir(t)
  const stateDir = path.join(root, 'state')
  const pkgDir = path.join(root, 'pkgs')
  fs.mkdirSync(pkgDir, { recursive: true })
  const pkg = makeTarball(pkgDir)
  const desktopSpec = makeW01Spec(pkg, { taskId: 'job-desktop', target: 'windows-desktop' })

  const webOnlyRunner = createRemoteTestRunner({ stateDir, defaultExecutor: async () => ({ ok: true }) })
  const blocked = await webOnlyRunner.runTest({ spec: desktopSpec, tarballPath: pkg.filePath })
  assert.equal(blocked.ok, false)
  assert.equal(blocked.code, REMOTE_TEST_ERROR.UNSUPPORTED_TARGET)
  assert.equal(blocked.report.reachedStage, EXEC_STATE.PREPARING)
  assert.equal(blocked.report.exitReason, REMOTE_TEST_ERROR.UNSUPPORTED_TARGET)
  assert.equal(validateReport(blocked.report).ok, true)
  assert.equal(validateEvidenceManifest(blocked.manifest).ok, true)

  const desktopExec = Object.assign(async () => ({ ok: true, actualVersion: '0.1.0' }), { supportsDesktop: true })
  const allowed = await webOnlyRunner.runTest({
    spec: makeW01Spec(pkg, { taskId: 'job-desktop-ok', target: 'windows-desktop' }),
    tarballPath: pkg.filePath,
    executor: desktopExec,
  })
  assert.equal(allowed.ok, true)
  assert.equal(allowed.status, EXEC_STATE.FINISHED)
})
