import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createRemoteTestManager, RemoteTestError } from '../lib/hub/remote-test-manager.js'
import {
  CONN_STATE,
  EVIDENCE_STATE,
  EXEC_STATE,
  REMOTE_TEST_ERROR,
  VERDICT_STATE,
} from '../lib/remote-test-contract.js'

const PKG_BYTES = Buffer.from('fake-tarball-content-for-remote-test-v1', 'utf8')
const PKG_SHA256 = createHash('sha256').update(PKG_BYTES).digest('hex')
const TS = '2026-12-27T12:00:00.000Z'

function makeTempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rtm-'))
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function makeSpec(overrides = {}) {
  return {
    schemaVersion: 1,
    deviceId: 'win-box-1',
    project: 'demo-app',
    target: 'windows-web',
    candidateSha: 'deadbeef1234',
    package: {
      ref: 'demo-app-1.0.0.tgz',
      name: 'demo-app',
      version: '1.0.0',
      bytes: PKG_BYTES.length,
      sha256: PKG_SHA256,
    },
    goal: 'verify home page renders',
    template: 'W01',
    fixture: 'clean',
    criteria: ['home renders', 'status badge visible'],
    required: ['evidence/home.png', 'evidence/status.png'],
    ...overrides,
  }
}

function makeAuditRecorder() {
  const events = []
  return {
    events,
    record(event, fields) {
      events.push({ event, fields })
    },
  }
}

function makeRegistry(nodes = {}) {
  return {
    getNode(id) {
      return nodes[id] ?? null
    },
  }
}

test('preview creates frozen 5-section summary, marks sourceUnbound, hashes local package, and never dispatches', (t) => {
  const stateDir = makeTempDir(t)
  const pkgFile = path.join(stateDir, 'demo-app-1.0.0.tgz')
  fs.writeFileSync(pkgFile, PKG_BYTES)

  let dispatchCalls = 0
  const registry = makeRegistry({
    'win-box-1': { nodeId: 'win-box-1', online: false, os: 'win32', caps: ['exec', 'artifact'] },
  })
  const manager = createRemoteTestManager({
    stateDir,
    registry,
    dispatcher: () => {
      dispatchCalls += 1
      return { remoteTaskId: 'should-not-run' }
    },
  })

  const preview = manager.preview({
    ...makeSpec({ candidateSha: '', package: { ref: 'demo-app-1.0.0.tgz', name: 'demo-app', version: '1.0.0' } }),
    packagePath: pkgFile,
  })

  assert.equal(dispatchCalls, 0)
  assert.match(preview.previewId, /^prev-/)
  assert.equal(preview.sourceUnbound, true)
  assert.equal(preview.approval.status, 'pending')
  assert.equal(preview.spec.package.bytes, PKG_BYTES.length)
  assert.equal(preview.spec.package.sha256, PKG_SHA256)
  assert.equal(preview.packagePath, undefined)
  for (const section of ['target', 'inputs', 'requirements', 'deliverables', 'impact']) {
    assert.ok(preview.summary[section], `missing section ${section}`)
  }
  assert.ok(preview.missing.includes('device_offline:win-box-1'))
  assert.match(preview.specDigest, /^[a-f0-9]{64}$/)

  const persistedPath = path.join(stateDir, 'remote-tests', 'previews', `${preview.previewId}.json`)
  assert.ok(fs.existsSync(persistedPath))
})

test('preview rejects local packagePath with mismatched expected sha256 and records missing desktop capability', (t) => {
  const stateDir = makeTempDir(t)
  const pkgFile = path.join(stateDir, 'pkg.tgz')
  fs.writeFileSync(pkgFile, PKG_BYTES)

  const registry = makeRegistry({
    'win-web-only': { nodeId: 'win-web-only', online: true, os: 'win32', caps: ['exec', 'artifact'] },
  })
  const manager = createRemoteTestManager({ stateDir, registry })

  assert.throws(
    () => manager.preview({
      ...makeSpec({
        package: {
          ref: 'pkg.tgz',
          name: 'demo-app',
          version: '1.0.0',
          bytes: PKG_BYTES.length,
          sha256: '0'.repeat(64),
        },
      }),
      packagePath: pkgFile,
    }),
    (err) => err instanceof RemoteTestError && err.code === REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
  )

  const desktopPreview = manager.preview(makeSpec({
    deviceId: 'win-web-only',
    target: 'windows-desktop',
  }))
  assert.ok(desktopPreview.missing.includes('missing_capability:desktop'))
  assert.equal(desktopPreview.summary.impact.desktop, true)
})

test('start rejects unapproved, spoofed, rejected, missing, and expired previews; succeeds after trusted approvePreview', async (t) => {
  const stateDir = makeTempDir(t)
  let currentNow = 1_700_000_000_000
  const audit = makeAuditRecorder()
  let dispatched = []
  const registry = makeRegistry({
    'win-box-1': { nodeId: 'win-box-1', online: true, os: 'win32', caps: ['exec', 'artifact'] },
  })
  const manager = createRemoteTestManager({
    stateDir,
    registry,
    audit,
    now: () => currentNow,
    previewTtlMs: 60_000,
    dispatcher: (payload) => {
      dispatched.push(payload)
      return { remoteTaskId: `remote-${payload.taskId}` }
    },
  })

  const preview = manager.preview(makeSpec())

  // Spoofed approval flags must be completely ignored and rejected
  await assert.rejects(
    () => manager.start({
      previewId: preview.previewId,
      requestId: 'req-spoof',
      approved: true,
      approval: { status: 'approved', approvedBy: 'model', source: 'tool' },
    }),
    (err) => err instanceof RemoteTestError && err.code === REMOTE_TEST_ERROR.APPROVAL_REQUIRED,
  )
  assert.equal(dispatched.length, 0)

  // Missing preview
  await assert.rejects(
    () => manager.start({ previewId: 'prev-does-not-exist', requestId: 'req-missing' }),
    (err) => err instanceof RemoteTestError && err.code === REMOTE_TEST_ERROR.PREVIEW_NOT_FOUND,
  )

  // Rejected preview cannot be started or approved
  const previewRejected = manager.preview(makeSpec())
  manager.rejectPreview(previewRejected.previewId, { by: 'reviewer', reason: 'wrong fixture' })
  assert.ok(audit.events.some((e) => e.event === 'remote_test.rejected'))
  await assert.rejects(
    () => manager.start({ previewId: previewRejected.previewId, requestId: 'req-rej' }),
    (err) => err instanceof RemoteTestError && err.code === REMOTE_TEST_ERROR.APPROVAL_REQUIRED,
  )

  // Expired preview cannot be approved or started
  const previewExpired = manager.preview(makeSpec())
  currentNow += 60_001
  assert.throws(
    () => manager.approvePreview(previewExpired.previewId, { by: 'alice' }),
    (err) => err instanceof RemoteTestError && err.code === REMOTE_TEST_ERROR.PREVIEW_EXPIRED,
  )
  await assert.rejects(
    () => manager.start({ previewId: previewExpired.previewId, requestId: 'req-exp' }),
    (err) => err instanceof RemoteTestError && err.code === REMOTE_TEST_ERROR.PREVIEW_EXPIRED,
  )

  // Fresh preview approved via trusted API succeeds
  const freshPreview = manager.preview(makeSpec())
  const approved = manager.approvePreview(freshPreview.previewId, { by: 'alice', source: 'ui' })
  assert.equal(approved.approval.status, 'approved')
  assert.equal(approved.approval.approvedBy, 'alice')
  assert.ok(audit.events.some((e) => e.event === 'remote_test.approved'))

  const started = await manager.start({ previewId: freshPreview.previewId, requestId: 'req-ok-1' })
  assert.equal(started.ok, true)
  assert.equal(started.deduplicated, false)
  assert.match(started.taskId, /^rt-/)
  assert.equal(started.attempt, 1)
  assert.equal(started.remoteTaskId, `remote-${started.taskId}`)
  assert.equal(started.status.exec, EXEC_STATE.QUEUED)
  assert.equal(started.status.conn, CONN_STATE.ONLINE)
  assert.equal(dispatched.length, 1)
  assert.ok(audit.events.some((e) => e.event === 'remote_test.started'))
})

test('requestId deduplicates double submit, reload from disk, and synchronous dispatch failure', async (t) => {
  const stateDir = makeTempDir(t)
  let dispatchCount = 0
  const dispatcher = (payload) => {
    dispatchCount += 1
    return { remoteTaskId: `worker-${payload.taskId}` }
  }

  const manager1 = createRemoteTestManager({ stateDir, dispatcher })
  const prev = manager1.preview(makeSpec())
  manager1.approvePreview(prev.previewId, { by: 'ui' })

  const first = await manager1.start({ previewId: prev.previewId, requestId: 'req-idem-1' })
  const second = await manager1.start({ previewId: prev.previewId, requestId: 'req-idem-1' })
  assert.equal(first.deduplicated, false)
  assert.equal(second.deduplicated, true)
  assert.equal(second.taskId, first.taskId)
  assert.equal(second.remoteTaskId, first.remoteTaskId)
  assert.equal(dispatchCount, 1)

  // Reload from disk and submit same requestId again
  let reloadDispatchCount = 0
  const manager2 = createRemoteTestManager({
    stateDir,
    dispatcher: () => {
      reloadDispatchCount += 1
      return { remoteTaskId: 'unexpected' }
    },
  })
  const third = await manager2.start({ previewId: prev.previewId, requestId: 'req-idem-1' })
  assert.equal(third.deduplicated, true)
  assert.equal(third.taskId, first.taskId)
  assert.equal(third.remoteTaskId, first.remoteTaskId)
  assert.equal(reloadDispatchCount, 0)

  // Synchronous dispatch failure persists failed state and requestId mapping so retry does not re-dispatch
  let failingDispatchCount = 0
  const managerFail = createRemoteTestManager({
    stateDir,
    dispatcher: () => {
      failingDispatchCount += 1
      throw new Error('transport boom')
    },
  })
  const prevFail = managerFail.preview(makeSpec())
  managerFail.approvePreview(prevFail.previewId, { by: 'ui' })

  await assert.rejects(
    () => managerFail.start({ previewId: prevFail.previewId, requestId: 'req-fail-1' }),
    /transport boom/,
  )
  assert.equal(failingDispatchCount, 1)

  const retryAfterFail = await managerFail.start({ previewId: prevFail.previewId, requestId: 'req-fail-1' })
  assert.equal(retryAfterFail.ok, true)
  assert.equal(retryAfterFail.deduplicated, true)
  assert.equal(retryAfterFail.status.exec, EXEC_STATE.FAILED)
  assert.equal(retryAfterFail.status.verdict, VERDICT_STATE.NOT_RUN)
  assert.equal(failingDispatchCount, 1)
})

test('event cursor pagination, duplicate seq dedupe, gap detection, offline tolerance, and terminal state lock', async (t) => {
  const stateDir = makeTempDir(t)
  const registry = makeRegistry({
    'win-box-1': { nodeId: 'win-box-1', online: true, os: 'win32', caps: ['exec', 'artifact'] },
  })
  const manager = createRemoteTestManager({
    stateDir,
    registry,
    dispatcher: ({ taskId }) => ({ remoteTaskId: `w-${taskId}` }),
  })

  const prev = manager.preview(makeSpec())
  manager.approvePreview(prev.previewId)
  const { taskId } = await manager.start({ previewId: prev.previewId, requestId: 'req-ev-1' })

  // Initial snapshot has seq: 1
  const snap0 = manager.get({ taskId, cursor: 0 })
  assert.equal(snap0.events.length, 1)
  assert.equal(snap0.events[0].seq, 1)
  assert.equal(snap0.nextCursor, 1)
  assert.deepEqual(snap0.gaps, [])

  // Ingest seq 3 (skipping seq 2) -> gap detected
  manager.ingestEvent(taskId, {
    taskId, attempt: 1, seq: 3, timestamp: TS, stage: EXEC_STATE.RUNNING, reason: 'started tests', nextAction: '',
  })
  // Duplicate seq 3 -> ignored
  const dup = manager.ingestEvent(taskId, {
    taskId, attempt: 1, seq: 3, timestamp: TS, stage: EXEC_STATE.FAILED, reason: 'spoofed dup', nextAction: '',
  })
  assert.equal(dup.accepted, false)

  const snap1 = manager.get({ taskId, cursor: 1 })
  assert.equal(snap1.events.length, 1)
  assert.equal(snap1.events[0].seq, 3)
  assert.equal(snap1.status.exec, EXEC_STATE.RUNNING)
  assert.equal(snap1.nextCursor, 3)
  assert.deepEqual(snap1.gaps, [{ from: 2, to: 2 }])

  // Disconnect & reconnect must not fail or cancel active task (PRD R17)
  manager.setConnectionState('win-box-1', CONN_STATE.OFFLINE)
  const snapOffline = manager.get({ taskId, cursor: 3 })
  assert.equal(snapOffline.status.conn, CONN_STATE.OFFLINE)
  assert.equal(snapOffline.status.exec, EXEC_STATE.RUNNING)
  assert.equal(snapOffline.events.length, 0)
  assert.equal(snapOffline.nextCursor, 3)

  manager.setConnectionState('win-box-1', CONN_STATE.ONLINE)
  assert.equal(manager.get({ taskId }).status.conn, CONN_STATE.ONLINE)

  // Backfill seq 2 (installing) must NOT regress exec from running -> installing
  manager.ingestEvent(taskId, {
    taskId, attempt: 1, seq: 2, timestamp: TS, stage: EXEC_STATE.INSTALLING, reason: 'installed', nextAction: '',
  })
  const snapAfterFill = manager.get({ taskId, cursor: 0 })
  assert.deepEqual(snapAfterFill.gaps, [])
  assert.equal(snapAfterFill.status.exec, EXEC_STATE.RUNNING)

  // Advance to terminal state at seq 5 (leaving gap at 4)
  manager.ingestEvent(taskId, {
    taskId, attempt: 1, seq: 5, timestamp: TS, stage: EXEC_STATE.FINISHED, reason: 'all done', nextAction: '',
  })
  assert.equal(manager.get({ taskId }).status.exec, EXEC_STATE.FINISHED)
  assert.equal(manager.get({ taskId }).status.evidence, EVIDENCE_STATE.PENDING_COLLECT)

  // Late event seq 6 after terminal is rejected; gap-filling seq 4 with conflicting stage never overwrites terminal state
  const lateAfter = manager.ingestEvent(taskId, {
    taskId, attempt: 1, seq: 6, timestamp: TS, stage: EXEC_STATE.FAILED, reason: 'late error', nextAction: '',
  })
  assert.equal(lateAfter.ignoredLateTerminal, 1)
  assert.equal(lateAfter.accepted, false)

  const lateGap = manager.ingestEvent(taskId, {
    taskId, attempt: 1, seq: 4, timestamp: TS, stage: EXEC_STATE.FAILED, reason: 'conflict in gap', nextAction: '',
  })
  assert.equal(lateGap.accepted, true)
  const finalSnap = manager.get({ taskId, cursor: 0 })
  assert.deepEqual(finalSnap.gaps, [])
  assert.equal(finalSnap.lastSeq, 5)
  assert.equal(finalSnap.status.exec, EXEC_STATE.FINISHED)
})

test('collect enforces final-only, verifies SHA-256 atomically, rejects HASH_MISMATCH, and supports targeted backfill', async (t) => {
  const stateDir = makeTempDir(t)
  const img1 = Buffer.from('PNG-HOME-CONTENT-1', 'utf8')
  const img2 = Buffer.from('PNG-STATUS-CONTENT-2', 'utf8')
  const diagLog = Buffer.from('DIAGNOSTIC-INTERNAL-TRACE', 'utf8')

  const fetchedIds = []
  let corruptShot2 = true

  const buildReport = (tid) => ({
    taskId: tid,
    attempt: 1,
    deviceId: 'win-box-1',
    actualVersion: '1.0.0',
    actualAgent: 'dsh',
    reachedStage: 'finished',
    exitReason: 'completed',
    counts: { executed: 2, skipped: 0, passed: 2, failed: 0, notRun: 0 },
    results: [
      { criterionId: 'c1', action: 'open', expected: 'home', observed: 'home', status: 'PASS', evidenceIds: ['shot1'] },
      { criterionId: 'c2', action: 'check', expected: 'badge', observed: 'badge', status: 'PASS', evidenceIds: ['shot2'] },
    ],
  })

  const evidenceFetcher = {
    fetchManifest({ taskId }) {
      const reportBuf = Buffer.from(JSON.stringify(buildReport(taskId)), 'utf8')
      return {
        taskId,
        attempt: 1,
        deviceId: 'win-box-1',
        packageSha256: PKG_SHA256,
        sealedAt: TS,
        files: [
          { id: 'rep', relPath: 'report.json', bytes: reportBuf.length, mediaType: 'application/json', sha256: sha256(reportBuf), role: 'final' },
          { id: 'shot1', relPath: 'evidence/home.png', bytes: img1.length, mediaType: 'image/png', sha256: sha256(img1), role: 'final' },
          { id: 'shot2', relPath: 'evidence/status.png', bytes: img2.length, mediaType: 'image/png', sha256: sha256(img2), role: 'final' },
          { id: 'diag1', relPath: 'tmp/trace.log', bytes: diagLog.length, mediaType: 'text/plain', sha256: sha256(diagLog), role: 'diagnostic' },
        ],
      }
    },
    fetchFile({ taskId, file }) {
      fetchedIds.push(file.id)
      if (file.id === 'rep') return Buffer.from(JSON.stringify(buildReport(taskId)), 'utf8')
      if (file.id === 'shot1') return img1
      if (file.id === 'shot2') return corruptShot2 ? Buffer.from('CORRUPTED-BYTES-!!', 'utf8') : img2
      if (file.id === 'diag1') return diagLog
      throw new Error(`unexpected file ${file.id}`)
    },
  }

  const manager = createRemoteTestManager({
    stateDir,
    dispatcher: ({ taskId }) => ({ remoteTaskId: `w-${taskId}` }),
    evidenceFetcher,
  })

  const prev = manager.preview(makeSpec())
  manager.approvePreview(prev.previewId)
  const { taskId } = await manager.start({ previewId: prev.previewId, requestId: 'req-col-1' })
  manager.ingestEvent(taskId, { taskId, attempt: 1, seq: 2, timestamp: TS, stage: EXEC_STATE.FINISHED, reason: '', nextAction: '' })

  // Pass 1: shot2 returns corrupted bytes -> HASH_MISMATCH, diag1 never fetched
  const res1 = await manager.collect({ taskId })
  assert.equal(res1.taskId, taskId)
  assert.equal(res1.verdict, VERDICT_STATE.NOT_RUN)
  assert.ok(res1.errors.some((e) => e.evidenceId === 'shot2' && e.code === REMOTE_TEST_ERROR.HASH_MISMATCH))
  assert.ok(!fetchedIds.includes('diag1'), 'diagnostic file must never be pulled')
  assert.equal(res1.missing.length, 1)
  assert.equal(res1.missing[0].id, 'shot2')

  // No leftover .part temp files in archiveDir and shot1 is verified on disk
  const archiveEntries = fs.readdirSync(res1.archiveDir)
  assert.ok(!archiveEntries.some((name) => name.endsWith('.part')))
  const verifiedShot1 = manager.getEvidenceFile(taskId, 'shot1')
  assert.ok(verifiedShot1)
  assert.deepEqual(fs.readFileSync(verifiedShot1.filePath), img1)
  assert.equal(manager.getEvidenceFile(taskId, 'shot2'), null)
  assert.equal(manager.getEvidenceFile(taskId, 'diag1'), null)

  // Attempting to explicitly collect diagnostic ID fails without fetching it
  const diagTry = await manager.collect({ taskId, evidenceIds: ['diag1'] })
  assert.ok(diagTry.errors.some((e) => e.evidenceId === 'diag1' && e.code === REMOTE_TEST_ERROR.INVALID_SPEC))
  assert.ok(!fetchedIds.includes('diag1'))

  // Pass 2: targeted backfill of shot2 under same taskId skips shot1 and rep, verifies shot2, promotes verdict to PASS
  corruptShot2 = false
  fetchedIds.length = 0
  const res2 = await manager.collect({ taskId, evidenceIds: ['shot2'] })
  assert.deepEqual(fetchedIds, ['shot2'])
  assert.equal(res2.taskId, taskId)
  assert.equal(res2.verdict, VERDICT_STATE.PASS)
  assert.deepEqual(res2.missing, [])
  assert.deepEqual(res2.errors, [])

  const snap = manager.get({ taskId })
  assert.equal(snap.status.evidence, EVIDENCE_STATE.VERIFIED)
  assert.equal(snap.status.verdict, VERDICT_STATE.PASS)
  assert.equal(snap.evidenceProgress.totalFinal, 3)
  assert.equal(snap.evidenceProgress.collectedCount, 3)
  assert.equal(snap.evidenceProgress.requiredCollectedCount, 2)
})

test('collect enforces FAIL > NOT_RUN > PASS precedence and forces NOT_RUN on package/version mismatch', async (t) => {
  const stateDir = makeTempDir(t)
  const img1 = Buffer.from('PNG-ONLY-ONE', 'utf8')

  // Case A: package version mismatch with all criteria PASS -> NOT_RUN (PACKAGE_MISMATCH)
  const managerMismatch = createRemoteTestManager({
    stateDir,
    dispatcher: ({ taskId }) => ({ remoteTaskId: `w-${taskId}` }),
    evidenceFetcher: {
      fetchManifest({ taskId }) {
        return {
          taskId,
          attempt: 1,
          deviceId: 'win-box-1',
          packageSha256: PKG_SHA256,
          sealedAt: TS,
          files: [
            { id: 'shot1', relPath: 'evidence/home.png', bytes: img1.length, mediaType: 'image/png', sha256: sha256(img1), role: 'final' },
          ],
        }
      },
      fetchFile() {
        return img1
      },
      fetchReport({ taskId }) {
        return {
          taskId,
          attempt: 1,
          deviceId: 'win-box-1',
          actualVersion: '2.0.0-wrong',
          actualAgent: 'dsh',
          reachedStage: 'finished',
          exitReason: 'completed',
          counts: { executed: 1, skipped: 0, passed: 1, failed: 0, notRun: 0 },
          results: [
            { criterionId: 'c1', action: 'open', expected: 'home', observed: 'home', status: 'PASS', evidenceIds: ['shot1'] },
          ],
        }
      },
    },
  })

  const prevA = managerMismatch.preview(makeSpec({ required: ['evidence/home.png'] }))
  managerMismatch.approvePreview(prevA.previewId)
  const { taskId: taskA } = await managerMismatch.start({ previewId: prevA.previewId, requestId: 'req-ver-mismatch' })
  const colA = await managerMismatch.collect({ taskId: taskA })
  assert.equal(colA.verdict, VERDICT_STATE.NOT_RUN)
  assert.ok(colA.verdictDetail.reasons.includes('PACKAGE_MISMATCH'))

  // Case B: criterion FAIL overrides missing evidence and package mismatch (FAIL > NOT_RUN > PASS)
  const managerFail = createRemoteTestManager({
    stateDir,
    dispatcher: ({ taskId }) => ({ remoteTaskId: `w-${taskId}` }),
    evidenceFetcher: {
      fetchManifest({ taskId }) {
        return {
          taskId,
          attempt: 1,
          deviceId: 'win-box-1',
          packageSha256: 'f'.repeat(64),
          sealedAt: TS,
          files: [],
        }
      },
      fetchFile() {
        throw new Error('none')
      },
      fetchReport({ taskId }) {
        return {
          taskId,
          attempt: 1,
          deviceId: 'win-box-1',
          actualVersion: '2.0.0-wrong',
          actualAgent: 'dsh',
          reachedStage: 'finished',
          exitReason: 'assertion_failed',
          counts: { executed: 2, skipped: 0, passed: 0, failed: 1, notRun: 1 },
          results: [
            { criterionId: 'c1', action: 'open', expected: 'home', observed: '500 error', status: 'FAIL', evidenceIds: ['shot1'] },
            { criterionId: 'c2', action: 'check', expected: 'badge', observed: 'skipped', status: 'NOT_RUN', evidenceIds: [] },
          ],
        }
      },
    },
  })

  const prevB = managerFail.preview(makeSpec({ required: ['evidence/home.png'] }))
  managerFail.approvePreview(prevB.previewId)
  const { taskId: taskB } = await managerFail.start({ previewId: prevB.previewId, requestId: 'req-fail-wins' })
  const colB = await managerFail.collect({ taskId: taskB })
  assert.equal(colB.verdict, VERDICT_STATE.FAIL)
  assert.ok(colB.verdictDetail.reasons.includes('CRITERION_FAILED'))
  assert.ok(colB.verdictDetail.reasons.includes('PACKAGE_MISMATCH'))
})

test('cancel is idempotent, preserves completed verdict, and retest allocates attempt + 1 without mutating old task', async (t) => {
  const stateDir = makeTempDir(t)
  const audit = makeAuditRecorder()
  const img1 = Buffer.from('PNG-HOME-ARCHIVE', 'utf8')
  const cancelCalls = []

  const dispatcher = Object.assign(
    ({ taskId }) => ({ remoteTaskId: `w-${taskId}` }),
    {
      cancel(payload) {
        cancelCalls.push(payload)
        return { confirmed: true }
      },
    },
  )

  const manager = createRemoteTestManager({
    stateDir,
    audit,
    dispatcher,
    evidenceFetcher: {
      fetchManifest({ taskId }) {
        return {
          taskId,
          attempt: 1,
          deviceId: 'win-box-1',
          packageSha256: PKG_SHA256,
          sealedAt: TS,
          files: [
            { id: 'shot1', relPath: 'evidence/home.png', bytes: img1.length, mediaType: 'image/png', sha256: sha256(img1), role: 'final' },
          ],
        }
      },
      fetchFile() {
        return img1
      },
      fetchReport({ taskId }) {
        return {
          taskId,
          attempt: 1,
          deviceId: 'win-box-1',
          actualVersion: '1.0.0',
          actualAgent: 'dsh',
          reachedStage: 'finished',
          exitReason: 'completed',
          counts: { executed: 1, skipped: 0, passed: 1, failed: 0, notRun: 0 },
          results: [
            { criterionId: 'c1', action: 'open', expected: 'home', observed: 'home', status: 'PASS', evidenceIds: ['shot1'] },
          ],
        }
      },
    },
  })

  // Running task: cancel once -> cancelled; cancel again -> idempotent no-op
  const pRun = manager.preview(makeSpec({ required: ['evidence/home.png'] }))
  manager.approvePreview(pRun.previewId)
  const { taskId: runningId } = await manager.start({ previewId: pRun.previewId, requestId: 'req-cancel-1' })

  const c1 = await manager.cancel({ taskId: runningId, reason: 'user aborted' })
  assert.equal(c1.alreadyTerminal, false)
  assert.equal(c1.status.exec, EXEC_STATE.CANCELLED)
  assert.equal(c1.status.verdict, VERDICT_STATE.NOT_RUN)
  assert.equal(cancelCalls.length, 1)
  assert.ok(audit.events.some((e) => e.event === 'remote_test.cancelled'))

  const c2 = await manager.cancel({ taskId: runningId, reason: 'duplicate cancel' })
  assert.equal(c2.alreadyTerminal, true)
  assert.equal(c2.status.exec, EXEC_STATE.CANCELLED)
  assert.equal(cancelCalls.length, 1)

  // Completed PASS task: cancel does NOT overwrite finished/PASS
  const pDone = manager.preview(makeSpec({ required: ['evidence/home.png'] }))
  manager.approvePreview(pDone.previewId)
  const { taskId: doneId } = await manager.start({ previewId: pDone.previewId, requestId: 'req-done-1' })
  manager.ingestEvent(doneId, { taskId: doneId, attempt: 1, seq: 2, timestamp: TS, stage: EXEC_STATE.FINISHED, reason: '', nextAction: '' })
  await manager.collect({ taskId: doneId })

  const cancelDone = await manager.cancel({ taskId: doneId, reason: 'too late' })
  assert.equal(cancelDone.alreadyTerminal, true)
  assert.equal(cancelDone.status.exec, EXEC_STATE.FINISHED)
  assert.equal(cancelDone.status.verdict, VERDICT_STATE.PASS)
  assert.equal(cancelCalls.length, 1)

  // Retest creates a brand-new pending preview with attempt = 2 and preserves old task & evidence archive
  const retestPreview = manager.retest({ taskId: doneId })
  assert.notEqual(retestPreview.previewId, pDone.previewId)
  assert.equal(retestPreview.attempt, 2)
  assert.equal(retestPreview.parentTaskId, doneId)
  assert.equal(retestPreview.approval.status, 'pending')

  manager.approvePreview(retestPreview.previewId, { by: 'ui' })
  const retryRun = await manager.start({ previewId: retestPreview.previewId, requestId: 'req-retest-2' })
  assert.notEqual(retryRun.taskId, doneId)
  assert.equal(retryRun.attempt, 2)

  // Old task and archive remain untouched
  const oldSnap = manager.get({ taskId: doneId })
  assert.equal(oldSnap.attempt, 1)
  assert.equal(oldSnap.status.verdict, VERDICT_STATE.PASS)
  assert.ok(manager.getEvidenceFile(doneId, 'shot1'))

  // Listing and safe retrieval
  assert.ok(manager.listPreviews().length >= 3)
  assert.ok(manager.listTasks().length >= 3)
  assert.equal(manager.getPreview(retestPreview.previewId)?.previewId, retestPreview.previewId)
  assert.equal(manager.getPreview('prev-missing'), null)

  // Path traversal and prototype pollution attempts return null
  for (const badId of ['../secret', '..\\secret', 'shot1/../../x', '__proto__', 'toString', 'constructor', 'missing-id']) {
    assert.equal(manager.getEvidenceFile(doneId, badId), null)
  }
})
