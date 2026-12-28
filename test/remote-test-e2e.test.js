/**
 * M1 Core loopback Hub + Worker E2E tests:
 *   1. One-time invite pairing via UI route -> worker connects -> replay rejected -> device revoke blocks reconnect.
 *   2. Full remote_test_* workflow: preview -> reject unapproved start (and spoofed approval) -> trusted UI approve ->
 *      start + requestId dedupe -> isolated worker run (4 W01 PNGs + report.json + run.txt + manifest.json) ->
 *      monotonic cursor get -> SHA-256 verified collect + PASS verdict -> /remote-tests/evidence serves verified PNG ->
 *      idempotent cancel preserves PASS verdict; also verifies sessionGate blocks remote_test_* tools.
 *   3. Tampered tarball triggers PACKAGE_MISMATCH on worker -> report.json still sealed -> Hub verdict is NOT_RUN.
 *
 * Teardown strictly follows worker -> hub -> server order so HTTP server closes immediately.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { applyHub } from '../lib/hub/index.js'
import { applyWorker } from '../lib/node/index.js'
import { decodePairCode } from '../lib/pairing.js'
import { REMOTE_TEST_ERROR, VERDICT_STATE, EXEC_STATE } from '../lib/remote-test-contract.js'

const TINY_PNG = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
  'hex',
)

function tmpRoot(t) {
  const dir = fs.realpathSync.native
    ? fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rt-e2e-')))
    : fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rt-e2e-'))
  t.after(() => {
    try {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 })
    } catch {
      /* ignore transient Windows locks */
    }
  })
  return dir
}

async function waitFor(fn, { timeoutMs = 15000, label = 'condition' } = {}) {
  const started = Date.now()
  for (;;) {
    const v = await fn()
    if (v) return v
    if (Date.now() - started > timeoutMs) throw new Error(`timeout waiting for ${label}`)
    await new Promise((r) => setTimeout(r, 25))
  }
}

function makeHubCtx({ server }) {
  const toolDefs = new Map()
  const ctx = {
    logger: { info: () => {}, warn: () => {}, error: () => {}, debug: () => {} },
    effect(fn) {
      return fn()
    },
    get() {
      return undefined
    },
    webServer: {
      registerUpgrade({ path: p, handler }) {
        const onUpgrade = (req, socket, head) => {
          const u = new URL(req.url ?? '/', 'http://localhost')
          if (u.pathname !== p) {
            socket.destroy()
            return
          }
          handler(req, socket, head)
        }
        server.on('upgrade', onUpgrade)
        return () => server.removeListener('upgrade', onUpgrade)
      },
      register({ path: p, handler }) {
        const table = server.__exact ?? (server.__exact = new Map())
        table.set(p, handler)
        return () => table.delete(p)
      },
    },
    tools: {
      register(def) {
        toolDefs.set(def.name, def)
        return () => toolDefs.delete(def.name)
      },
    },
    systemPrompt: {
      section() {
        return () => {}
      },
    },
  }
  return { ctx, toolDefs }
}

function makeWorkerCtx() {
  return {
    logger: { info: () => {}, warn: () => {}, error: () => {}, debug: () => {} },
    effect(fn) {
      return fn()
    },
    get() {
      return undefined
    },
  }
}

function startHttpServer() {
  const server = http.createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://localhost')
    const table = server.__exact ?? new Map()
    const handler = table.get(u.pathname)
    if (handler) {
      handler(req, res)
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'not-found' }))
  })
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }))
  })
}

function httpRequest(port, { method = 'GET', path: reqPath, body, headers = {} }) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), 'utf8')
    const reqHeaders = {
      connection: 'close',
      host: `127.0.0.1:${port}`,
      ...(payload ? { 'content-type': 'application/json', 'content-length': String(payload.length) } : {}),
      ...headers,
    }
    const req = http.request(
      { host: '127.0.0.1', port, method, path: reqPath, agent: false, headers: reqHeaders },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          const buf = Buffer.concat(chunks)
          const text = buf.toString('utf8')
          let json
          try {
            json = JSON.parse(text)
          } catch {
            json = undefined
          }
          resolve({ status: res.statusCode, headers: res.headers, buf, text, json })
        })
      },
    )
    req.on('error', reject)
    if (payload) req.write(payload)
    req.end()
  })
}

async function createLoopbackHub(t, { root, nodeToken = 'nt_static_hub', sessionGate = false } = {}) {
  const { server, port } = await startHttpServer()
  const { ctx, toolDefs } = makeHubCtx({ server })
  const hub = applyHub(ctx, {
    role: 'hub',
    nodeToken,
    sessionGate,
    systemPrompt: false,
    stateDir: path.join(root, 'hub-state'),
    listenPort: 0,
  })
  const workers = []

  t.after(async () => {
    for (const disposeWorker of workers.splice(0).reverse()) {
      try {
        disposeWorker()
      } catch {
        /* ignore */
      }
    }
    try {
      hub.disposeAll()
    } catch {
      /* ignore */
    }
    await new Promise((r) => {
      server.closeAllConnections?.()
      server.close(() => r())
      const timer = setTimeout(r, 3000)
      if (timer.unref) timer.unref()
    })
  })

  const startWorkerInstance = (cfg) => {
    const d = applyWorker(makeWorkerCtx(), {
      role: 'worker',
      resumeQueued: false,
      resourceIntervalMs: 0,
      reposIntervalMs: 0,
      ...cfg,
    })
    workers.push(d)
    return d
  }

  const callTool = (name) => {
    const def = toolDefs.get(name)
    assert.ok(def, `tool not registered: ${name}`)
    return (args, exec) => def.execute(args, exec ?? { signal: undefined })
  }

  return {
    hub,
    port,
    server,
    toolDefs,
    callTool,
    startWorkerInstance,
    get: (p, headers) => httpRequest(port, { method: 'GET', path: p, headers }),
    post: (p, body, headers) => httpRequest(port, { method: 'POST', path: p, body, headers }),
  }
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Test 1: One-time invite pairing -> single-use replay rejected -> device revoke blocks reconnect
 * ═══════════════════════════════════════════════════════════════════════════ */
test('e2e: one-time invite pairing, replay rejection, and device revocation blocking reconnect', async (t) => {
  const root = tmpRoot(t)
  const env = await createLoopbackHub(t, { root, nodeToken: 'nt_static_secret_1' })

  // 1. Create one-time invite via guarded UI route
  const created = await env.post('/api/remote-agent/ui/invites/create', { label: 'win-box' })
  assert.equal(created.status, 200)
  assert.equal(created.json.ok, true)
  assert.equal(created.json.status, 'active')
  assert.equal(created.json.ttlMs, 5 * 60 * 1000)
  assert.ok(created.json.inviteId.startsWith('inv_'))
  assert.ok(created.json.pairCode.startsWith('dshra1://'))

  const decoded = decodePairCode(created.json.pairCode)
  assert.equal(decoded.ok, true)
  assert.equal(decoded.payload.inviteId, created.json.inviteId)
  const rawInviteToken = decoded.payload.token
  assert.ok(rawInviteToken.startsWith('invt_'))

  // 2. List invites must NEVER expose raw invite token
  const listedBefore = await env.get('/api/remote-agent/ui/invites')
  assert.equal(listedBefore.status, 200)
  assert.equal(listedBefore.text.includes(rawInviteToken), false, 'raw invite token must never appear in list endpoint')
  assert.ok(listedBefore.json.invites.some((inv) => inv.inviteId === created.json.inviteId && inv.status === 'active'))

  // 3. First worker connects using generated pairCode
  const ws1 = path.join(root, 'ws1')
  fs.mkdirSync(ws1, { recursive: true })
  const w1Dispose = env.startWorkerInstance({
    nodeId: 'invite-worker-1',
    pair: created.json.pairCode,
    stateDir: path.join(root, 'worker1-state'),
    roots: [ws1],
  })

  await waitFor(() => env.hub.registry.getNode('invite-worker-1')?.online === true, {
    label: 'invite-worker-1 online',
  })

  const listedAfterRedeem = await env.get('/api/remote-agent/ui/invites')
  assert.equal(listedAfterRedeem.status, 200)
  assert.equal(listedAfterRedeem.text.includes(rawInviteToken), false)
  const invAfter = listedAfterRedeem.json.invites.find((i) => i.inviteId === created.json.inviteId)
  assert.equal(invAfter.status, 'redeemed')
  assert.equal(invAfter.redeemedByNodeId, 'invite-worker-1')
  const dev1 = listedAfterRedeem.json.devices.find((d) => d.nodeId === 'invite-worker-1')
  assert.equal(dev1.state, 'ready')

  // 4. Second distinct worker reusing the same one-time pairCode MUST be rejected
  const ws2 = path.join(root, 'ws2')
  fs.mkdirSync(ws2, { recursive: true })
  const w2Dispose = env.startWorkerInstance({
    nodeId: 'invite-worker-2',
    pair: created.json.pairCode,
    stateDir: path.join(root, 'worker2-state'),
    roots: [ws2],
  })
  await new Promise((r) => setTimeout(r, 600))
  assert.equal(env.hub.registry.getNode('invite-worker-2'), undefined, 'second worker reusing redeemed invite must never register online')
  w2Dispose()

  // 5. Revoking device disconnects online worker and blocks reconnect
  const revoked = await env.post('/api/remote-agent/ui/devices/revoke', { nodeId: 'invite-worker-1' })
  assert.equal(revoked.status, 200)
  assert.equal(revoked.json.ok, true)
  assert.ok(revoked.json.revokedCount >= 1)

  await waitFor(() => env.hub.registry.getNode('invite-worker-1')?.online === false, {
    label: 'invite-worker-1 disconnected after revoke',
  })
  w1Dispose()

  const listedRevoked = await env.get('/api/remote-agent/ui/invites')
  const devRevoked = listedRevoked.json.devices.find((d) => d.nodeId === 'invite-worker-1')
  assert.equal(devRevoked.state, 'revoked_or_changed')
  assert.equal(devRevoked.canDispatch, false)

  // 6. Fresh worker attempting reconnect with revoked credential must be blocked
  const w1Reconnect = env.startWorkerInstance({
    nodeId: 'invite-worker-1',
    pair: created.json.pairCode,
    stateDir: path.join(root, 'worker1-reconnect-state'),
    roots: [ws1],
  })
  await new Promise((r) => setTimeout(r, 600))
  assert.equal(env.hub.registry.getNode('invite-worker-1')?.online, false, 'revoked device must remain blocked on reconnect')
  w1Reconnect()
})

/* ═══════════════════════════════════════════════════════════════════════════
 * Test 2: Full remote_test_* workflow (preview -> reject unapproved -> approve ->
 *         dedupe start -> isolated W01 run -> cursor get -> SHA-256 collect PASS ->
 *         evidence route -> idempotent cancel preserves PASS) + sessionGate
 * ═══════════════════════════════════════════════════════════════════════════ */
test('e2e: full remote_test lifecycle with isolated W01 evidence, SHA-256 verification, PASS verdict, and idempotent cancel', async (t) => {
  const root = tmpRoot(t)
  const env = await createLoopbackHub(t, { root, nodeToken: 'nt_rt_full' })

  assert.equal(env.toolDefs.size, 29, 'Hub must register all 29 tools including 5 remote_test_* tools')
  const assertSingleTypeSchema = (node, schemaPath) => {
    assert.ok(node && typeof node === 'object' && !Array.isArray(node), `${schemaPath} must be an object`)
    if (Object.hasOwn(node, 'type')) {
      assert.equal(typeof node.type, 'string', `${schemaPath}.type must be a single string, not ${JSON.stringify(node.type)}`)
      assert.notEqual(node.type, 'null', `${schemaPath}.type must not be 'null'`)
    }
    if (node.properties && typeof node.properties === 'object') {
      for (const [k, sub] of Object.entries(node.properties)) {
        assertSingleTypeSchema(sub, `${schemaPath}.properties.${k}`)
      }
    }
    if (node.items && typeof node.items === 'object') {
      assertSingleTypeSchema(node.items, `${schemaPath}.items`)
    }
    if (Array.isArray(node.oneOf)) {
      node.oneOf.forEach((branch, idx) => assertSingleTypeSchema(branch, `${schemaPath}.oneOf[${idx}]`))
    }
  }
  for (const [name, def] of env.toolDefs) {
    assertSingleTypeSchema(def.parameters, `${name}.parameters`)
    assertSingleTypeSchema(def.output?.schema, `${name}.output.schema`)
  }

  const workerStateDir = path.join(root, 'worker-state')
  const workerRoot = path.join(root, 'worker-root')
  fs.mkdirSync(workerRoot, { recursive: true })

  let observedIsolation = null
  const pngByName = {
    '01-settings.png': Buffer.concat([TINY_PNG, Buffer.from('step-01-settings')]),
    '02-review.png': Buffer.concat([TINY_PNG, Buffer.from('step-02-review')]),
    '03-running.png': Buffer.concat([TINY_PNG, Buffer.from('step-03-running')]),
    '04-complete.png': Buffer.concat([TINY_PNG, Buffer.from('step-04-complete')]),
  }

  env.startWorkerInstance({
    nodeId: 'win-test-1',
    transportMode: 'direct',
    hubUrl: `ws://127.0.0.1:${env.port}/api/remote-agent/node`,
    token: 'nt_rt_full',
    stateDir: workerStateDir,
    roots: [workerRoot],
    remoteTestExecutor: async ({ spec, tarballPath, runPaths, env: isoEnv }) => {
      observedIsolation = {
        dshHome: isoEnv.DSH_HOME,
        workDir: isoEnv.DSH_TEST_WORK_DIR,
        tarball: isoEnv.DSH_TEST_TARBALL,
        tarballExists: fs.existsSync(tarballPath),
        runDir: runPaths.runDir,
      }
      fs.writeFileSync(isoEnv.DSH_TEST_UI_SCREENSHOT, pngByName['01-settings.png'])
      fs.writeFileSync(isoEnv.DSH_TEST_REVIEW_SCREENSHOT, pngByName['02-review.png'])
      fs.writeFileSync(isoEnv.DSH_TEST_BOARD_SCREENSHOT, pngByName['03-running.png'])
      fs.writeFileSync(isoEnv.DSH_TEST_COMPLETE_SCREENSHOT, pngByName['04-complete.png'])
      return {
        ok: true,
        actualVersion: spec.package.version,
        actualAgent: spec.agent,
        logs: 'W01 workflow complete; token=nt_should_be_redacted',
        results: [
          {
            criterionId: 'w01-ui',
            action: 'open web settings and run workflow',
            expected: 'all 4 screenshots sealed',
            observed: '4 screenshots captured',
            status: 'PASS',
            evidenceIds: ['01-settings', '02-review', '03-running', '04-complete'],
          },
        ],
      }
    },
  })

  await waitFor(() => env.hub.registry.getNode('win-test-1')?.online === true, {
    label: 'win-test-1 online',
  })

  // Create local tarball on Hub
  const localTarball = path.join(root, 'dsh-remote-agent-0.10.1.tgz')
  const tarballBytes = Buffer.from('fake-verified-tarball-payload-0.10.1')
  fs.writeFileSync(localTarball, tarballBytes)
  const expectedTarballSha = createHash('sha256').update(tarballBytes).digest('hex')

  // 1. remote_test_preview (never installs or dispatches)
  const preview = await env.callTool('remote_test_preview')({
    deviceId: 'win-test-1',
    project: 'dsh-remote',
    template: 'W01',
    target: 'windows-web',
    goal: 'Run W01 isolated web acceptance flow',
    fixture: 'loopback-w01',
    candidateSha: 'abcdef123456',
    package: { name: 'dsh-remote-agent', version: '0.10.1' },
    packagePath: localTarball,
    criteria: ['w01-ui'],
    required: [
      'report.json',
      'run.txt',
      'evidence/01-settings.png',
      'evidence/02-review.png',
      'evidence/03-running.png',
      'evidence/04-complete.png',
    ],
    timeoutSeconds: 120,
  })
  assert.ok(preview.previewId.startsWith('prev-'))
  assert.equal('parentTaskId' in preview, false, 'remote_test_preview must omit null parentTaskId')
  assert.equal(preview.approval.status, 'pending')
  assert.equal(preview.spec.package.sha256, expectedTarballSha)
  assert.equal(preview.spec.package.bytes, tarballBytes.length)
  assert.equal(observedIsolation, null, 'preview must never dispatch or run executor')

  // 2. Unapproved remote_test_start MUST be rejected (even with spoofed approved:true)
  await assert.rejects(
    () => env.callTool('remote_test_start')({ previewId: preview.previewId, requestId: 'req-unapproved', approved: true }),
    (err) => err?.code === REMOTE_TEST_ERROR.APPROVAL_REQUIRED,
  )

  // 3. Trusted UI approval via POST /api/remote-agent/ui/remote-tests/approve
  const approved = await env.post('/api/remote-agent/ui/remote-tests/approve', {
    previewId: preview.previewId,
    by: 'qa-reviewer',
  })
  assert.equal(approved.status, 200)
  assert.equal(approved.json.ok, true)
  assert.equal(approved.json.preview.approval.status, 'approved')

  // 4. Start + duplicate requestId idempotent deduplication
  const started1 = await env.callTool('remote_test_start')({
    previewId: preview.previewId,
    requestId: 'req-e2e-dedupe-1',
  })
  assert.equal(started1.ok, true)
  assert.equal(started1.deduplicated, false)
  assert.equal(started1.attempt, 1)
  assert.ok(started1.taskId.startsWith('rt-'))

  const started2 = await env.callTool('remote_test_start')({
    previewId: preview.previewId,
    requestId: 'req-e2e-dedupe-1',
  })
  assert.equal(started2.ok, true)
  assert.equal(started2.deduplicated, true)
  assert.equal(started2.taskId, started1.taskId)

  // 5. Poll remote_test_get until finished, verifying cursor pagination & isolation
  const finalSnap = await waitFor(async () => {
    const snap = await env.callTool('remote_test_get')({ taskId: started1.taskId, cursor: 0 })
    return snap.status.exec === EXEC_STATE.FINISHED ? snap : null
  }, { label: 'remote test finished' })

  assert.ok(finalSnap.events.length >= 2)
  assert.equal('parentTaskId' in finalSnap, false, 'remote_test_get must omit null parentTaskId')
  for (let i = 1; i < finalSnap.events.length; i += 1) {
    assert.ok(finalSnap.events[i].seq > finalSnap.events[i - 1].seq, 'event seq must be strictly monotonic')
  }
  const incremental = await env.callTool('remote_test_get')({
    taskId: started1.taskId,
    cursor: finalSnap.nextCursor,
  })
  assert.deepEqual(incremental.events, [], 'cursor at nextCursor must return empty delta')

  assert.ok(observedIsolation, 'worker executor must have executed')
  assert.notEqual(path.resolve(observedIsolation.dshHome), path.resolve(workerStateDir), 'DSH_HOME must be isolated from outer stateDir')
  assert.equal(observedIsolation.tarballExists, true)

  // 6. remote_test_collect verifies SHA-256 and yields PASS verdict
  const collected = await env.callTool('remote_test_collect')({ taskId: started1.taskId })
  assert.equal(collected.verdict, VERDICT_STATE.PASS)
  assert.deepEqual(collected.missing, [])
  assert.deepEqual(collected.errors, [])
  assert.equal(collected.collected.length, 6)

  // 7. GET /api/remote-agent/ui/remote-tests/evidence serves verified PNG with nosniff
  const evPng = await env.get(
    `/api/remote-agent/ui/remote-tests/evidence?taskId=${encodeURIComponent(started1.taskId)}&evidenceId=01-settings`,
  )
  assert.equal(evPng.status, 200)
  assert.equal(evPng.headers['content-type'], 'image/png')
  assert.equal(evPng.headers['x-content-type-options'], 'nosniff')
  assert.equal(Buffer.compare(evPng.buf, pngByName['01-settings.png']), 0)

  // Traversal / unknown evidenceId must be rejected
  const evEscape = await env.get(
    `/api/remote-agent/ui/remote-tests/evidence?taskId=${encodeURIComponent(started1.taskId)}&evidenceId=../escape`,
  )
  assert.equal(evEscape.status, 404)

  // 8. remote_test_cancel on completed task is idempotent and preserves PASS verdict
  const cancelled = await env.callTool('remote_test_cancel')({
    taskId: started1.taskId,
    reason: 'post-complete cancel check',
  })
  assert.equal(cancelled.alreadyTerminal, true)
  assert.equal(cancelled.status.exec, EXEC_STATE.FINISHED)
  assert.equal(cancelled.status.verdict, VERDICT_STATE.PASS)
})

/* ═══════════════════════════════════════════════════════════════════════════
 * Test 3: Tampered tarball -> PACKAGE_MISMATCH on worker -> report.json sealed -> NOT_RUN
 * ═══════════════════════════════════════════════════════════════════════════ */
test('e2e: tampered tarball triggers PACKAGE_MISMATCH on worker, seals report.json, and yields NOT_RUN verdict', async (t) => {
  const root = tmpRoot(t)
  const env = await createLoopbackHub(t, { root, nodeToken: 'nt_rt_tamper' })

  const workerStateDir = path.join(root, 'worker-state')
  const workerRoot = path.join(root, 'worker-root')
  fs.mkdirSync(workerRoot, { recursive: true })

  let executorCalled = false
  env.startWorkerInstance({
    nodeId: 'win-tamper-1',
    transportMode: 'direct',
    hubUrl: `ws://127.0.0.1:${env.port}/api/remote-agent/node`,
    token: 'nt_rt_tamper',
    stateDir: workerStateDir,
    roots: [workerRoot],
    remoteTestExecutor: async () => {
      executorCalled = true
      return { ok: true, actualVersion: '0.10.1', results: [] }
    },
  })

  await waitFor(() => env.hub.registry.getNode('win-tamper-1')?.online === true, {
    label: 'win-tamper-1 online',
  })

  // Freeze preview against original tarball
  const localTarball = path.join(root, 'candidate-0.10.1.tgz')
  fs.writeFileSync(localTarball, Buffer.from('original-clean-tarball-content'))

  const preview = await env.callTool('remote_test_preview')({
    deviceId: 'win-tamper-1',
    project: 'dsh-remote',
    template: 'W01',
    target: 'windows-web',
    goal: 'Detect tampered tarball without repacking',
    fixture: 'tamper-fixture',
    package: { name: 'dsh-remote-agent', version: '0.10.1' },
    packagePath: localTarball,
    criteria: ['c1'],
    required: ['report.json', 'run.txt'],
    timeoutSeconds: 60,
  })

  const approved = await env.post('/api/remote-agent/ui/remote-tests/approve', { previewId: preview.previewId })
  assert.equal(approved.status, 200)

  // Tamper with the tarball after preview approval and before start!
  fs.writeFileSync(localTarball, Buffer.from('TAMPERED-different-tarball-bytes-!'))

  const started = await env.callTool('remote_test_start')({
    previewId: preview.previewId,
    requestId: 'req-tamper-1',
  })
  assert.equal(started.ok, true)

  const failedSnap = await waitFor(async () => {
    const snap = await env.callTool('remote_test_get')({ taskId: started.taskId, cursor: 0 })
    return snap.status.exec === EXEC_STATE.FAILED ? snap : null
  }, { label: 'tampered run failed with PACKAGE_MISMATCH' })

  assert.equal(executorCalled, false, 'worker must stop immediately on PACKAGE_MISMATCH without invoking executor')
  assert.ok(
    failedSnap.events.some((e) => e.reason === REMOTE_TEST_ERROR.PACKAGE_MISMATCH),
    `expected PACKAGE_MISMATCH event, got ${JSON.stringify(failedSnap.events)}`,
  )

  const collected = await env.callTool('remote_test_collect')({ taskId: started.taskId })
  assert.equal(collected.verdict, VERDICT_STATE.NOT_RUN, 'PACKAGE_MISMATCH must yield NOT_RUN, never PASS')
  assert.ok(collected.verdictDetail.reasons.includes(REMOTE_TEST_ERROR.PACKAGE_MISMATCH))
  assert.ok(collected.collected.some((f) => f.relPath === 'report.json'), 'report.json must still be sealed and collected')
  assert.ok(collected.collected.some((f) => f.relPath === 'run.txt'), 'run.txt must still be sealed and collected')
})

/* ═══════════════════════════════════════════════════════════════════════════
 * Test 4: sessionGate blocks all 5 remote_test_* tools until session enabled
 * ═══════════════════════════════════════════════════════════════════════════ */
test('e2e: sessionGate blocks remote_test_* tools when required', async (t) => {
  const root = tmpRoot(t)
  const env = await createLoopbackHub(t, { root, nodeToken: 'nt_gate', sessionGate: true })

  for (const name of [
    'remote_test_preview',
    'remote_test_start',
    'remote_test_get',
    'remote_test_collect',
    'remote_test_cancel',
  ]) {
    await assert.rejects(
      () => env.callTool(name)({}, { agent: { id: 'sess-blocked' } }),
      /remote-agent on/,
      `${name} must honor sessionGate`,
    )
  }
})
