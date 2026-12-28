import test from 'node:test'
import assert from 'node:assert/strict'
import {
  REMOTE_TEST_SCHEMA_VERSION, REMOTE_TEST_TARGETS, REMOTE_TEST_ERROR, EXEC_STATE, TERMINAL_EXEC_STATES,
  CONN_STATE, DEVICE_STATE, EVIDENCE_ROLE, EVIDENCE_STATE, VERDICT_STATE, validateTestSpec, buildPreviewSummary,
  validateEvent, mergeEventStream, validateReport, validateEvidenceManifest, evaluateVerdict,
} from '../lib/remote-test-contract.js'

const sha256 = 'a1'.repeat(32)
const timestamp = '2026-12-27T10:00:00.123Z'
const identity = { taskId: 'task1', attempt: 1, deviceId: 'win' }
const spec = {
  schemaVersion: 1, deviceId: 'win', project: 'sample', target: 'windows-web',
  package: { ref: 'sample.tgz', name: 'sample', version: '1.0', bytes: 42, sha256 },
  goal: 'open home', template: 'W01', fixture: 'blank', criteria: ['home renders'], required: ['evidence/home.png'],
}
const event = seq => ({ taskId: 'task1', attempt: 1, seq, timestamp, stage: 'running', reason: '', nextAction: '' })
const file = { id: 'home', relPath: spec.required[0], bytes: 128, mediaType: 'image/png', sha256, role: 'final' }
const manifest = { ...identity, packageSha256: sha256, sealedAt: timestamp, files: [file] }
const row = { criterionId: 'c1', action: 'open', expected: 'home', observed: 'home', status: 'PASS', evidenceIds: ['home'] }
const report = {
  ...identity, actualVersion: '1.0', actualAgent: 'dsh', reachedStage: 'finished', exitReason: 'completed',
  counts: { executed: 1, skipped: 0, passed: 1, failed: 0, notRun: 0 }, results: [row],
}
const run = {
  report, manifest, expectedPackageSha256: sha256, actualPackageSha256: sha256,
  expectedVersion: '1.0', actualVersion: '1.0', required: spec.required, collectedIds: ['home'],
}

function rejected(result) {
  assert.equal(result.ok, false)
  assert.ok(Object.values(REMOTE_TEST_ERROR).includes(result.code))
  assert.ok(result.error)
}

test('v1 独立状态枚举，blocked 不是终态', () => {
  assert.equal(REMOTE_TEST_SCHEMA_VERSION, 1)
  for (const values of [REMOTE_TEST_TARGETS, REMOTE_TEST_ERROR, EXEC_STATE, CONN_STATE, EVIDENCE_STATE, VERDICT_STATE, EVIDENCE_ROLE, DEVICE_STATE]) {
    assert.ok(Object.isFrozen(values))
  }
  assert.deepEqual(TERMINAL_EXEC_STATES, new Set(['finished', 'cancelled', 'interrupted', 'failed']))
  assert.equal(EXEC_STATE.PENDING_APPROVAL, 'pending_approval')
  assert.equal(VERDICT_STATE.NOT_RUN, 'NOT_RUN')
  assert.equal(DEVICE_STATE.REVOKED_OR_CHANGED, 'revoked_or_changed')
})

test('非对象输入不会抛出，缺少事实不能通过', () => {
  for (const value of [undefined, null, false, 42, 'x', [], {}]) {
    for (const validate of [validateTestSpec, validateEvent, validateReport, validateEvidenceManifest, buildPreviewSummary]) rejected(validate(value))
    assert.equal(evaluateVerdict(value).verdict, 'NOT_RUN')
  }
  assert.deepEqual(mergeEventStream(null, false), { events: [], lastSeq: 0, gaps: [], ignoredLateTerminal: 0 })
})

test('默认值、来源绑定、可选 ID 和路径规范化不修改输入', () => {
  assert.deepEqual(validateTestSpec({ ...spec, approved: true }), { ok: true, value: {
    ...spec, agent: 'dsh', candidateSha: '', sourceUnbound: true, timeoutSeconds: 1200, attempt: 1,
  } })
  const { value } = validateTestSpec({ ...spec, ...identity, target: 'windows-desktop', requestId: 'r1',
    candidateSha: 'ABC1234', required: ['a\\b'], package: { ...spec.package, bytes: 0, sha256: sha256.toUpperCase() } })
  assert.equal(value.sourceUnbound, false)
  assert.equal(value.candidateSha, 'abc1234')
  assert.equal(value.package.sha256, sha256)
  assert.equal(value.taskId, 'task1')
  assert.equal(value.requestId, 'r1')
  assert.deepEqual(value.required, ['a/b'])
  assert.equal(spec.agent, undefined)
})

test('拒绝未知版本、目标、空白字段、非法包和非整数', () => {
  assert.equal(validateTestSpec({ ...spec, schemaVersion: 2 }).code, 'INCOMPATIBLE_VERSION')
  assert.equal(validateTestSpec({ ...spec, target: 'other' }).code, 'UNSUPPORTED_TARGET')
  for (const key of ['deviceId', 'project', 'agent', 'goal', 'template', 'fixture', 'taskId', 'requestId']) {
    rejected(validateTestSpec({ ...spec, [key]: ' ' }))
  }
  for (const patch of [{ attempt: 0 }, { timeoutSeconds: 1.2 }, { candidateSha: 'xyz' }, { criteria: [null] },
    { criteria: 'ok' }, { required: [1] }, { package: null }]) rejected(validateTestSpec({ ...spec, ...patch }))
  for (const patch of [{ ref: '' }, { name: null }, { version: 1 }, { bytes: -1 }, { bytes: Infinity }, { sha256: 'a'.repeat(63) }]) {
    rejected(validateTestSpec({ ...spec, package: { ...spec.package, ...patch } }))
  }
})

test('预览五段快照，摘要忽略键顺序和设备缺项但绑定输入', () => {
  const preview = buildPreviewSummary(spec, { missing: ['offline'] })
  for (const key of ['target', 'inputs', 'requirements', 'deliverables', 'impact']) assert.ok(preview[key])
  assert.deepEqual(preview.missing, ['offline'])
  assert.match(preview.specDigest, /^[a-f0-9]{64}$/)
  const reverse = obj => Object.fromEntries(Object.entries(obj).reverse())
  assert.equal(buildPreviewSummary({ ...reverse(spec), package: reverse(spec.package), attempt: 1 }).specDigest, preview.specDigest)
  assert.notEqual(buildPreviewSummary({ ...spec, goal: 'another' }).specDigest, preview.specDigest)
  preview.requirements.criteria.push('other')
  assert.equal(spec.criteria.length, 1)
})

test('事件只接受正整数和真实 UTC 时间', () => {
  assert.ok(validateEvent({ ...event(1), timestamp: '2026-01-01T00:00:00Z', detail: { progress: 1 } }).ok)
  for (const patch of [{ taskId: '' }, { attempt: 0 }, { seq: 0 }, { seq: 1.5 }, { seq: 2 ** 53 }, { timestamp: '2026-02-30T00:00:00Z' },
    { timestamp: '2026-01-01' }, { stage: '' }, { reason: 1 }, { nextAction: null }]) rejected(validateEvent({ ...event(1), ...patch }))
})

test('按尝试去重和排序，检测开头及中间缺口，终态允许回填但拒绝追加', () => {
  const end = { ...event(6), stage: 'finished' }
  const merged = mergeEventStream([end, event(2)], [event(6), event(3), event(3), null, { ...event(1), attempt: 2 }, { ...event(4), taskId: 'other' }])
  assert.deepEqual(merged.events, [event(2), event(3), end])
  assert.deepEqual(merged.gaps, [{ from: 1, to: 1 }, { from: 4, to: 5 }])
  const filled = mergeEventStream(merged.events, [event(7), event(5), event(1), event(4)], { terminalConfirmed: true })
  assert.deepEqual(filled.gaps, [])
  assert.equal(filled.lastSeq, 6)
  assert.equal(filled.ignoredLateTerminal, 1)
  assert.deepEqual(filled.events.at(-1), end)
})

test('报告要求身份、加载信息、计数与逐条结果；启动前允许空版本', () => {
  assert.ok(validateReport(report).ok)
  assert.ok(validateReport({ ...report, actualVersion: '', exitReason: 'PACKAGE_MISMATCH', results: [] }).ok)
  for (const key of Object.keys(report)) rejected(validateReport({ ...report, [key]: undefined }))
  for (const key of Object.keys(report.counts)) rejected(validateReport({ ...report, counts: { ...report.counts, [key]: -1 } }))
  for (const patch of [{ criterionId: '' }, { action: null }, { expected: 1 }, { observed: [] }, { status: 'pending' }, { evidenceIds: [false] }]) {
    rejected(validateReport({ ...report, results: [{ ...row, ...patch }] }))
  }
})

test('清单校验绑定、文件字段、重复 ID、路径别名和自引用', () => {
  assert.ok(validateEvidenceManifest(manifest).ok)
  for (const key of Object.keys(manifest)) rejected(validateEvidenceManifest({ ...manifest, [key]: undefined }))
  for (const patch of [{ id: '' }, { bytes: -1 }, { bytes: 0.2 }, { sha256: 'g'.repeat(64) }, { mediaType: '' }, { role: 'other' },
    { relPath: 'manifest.json' }, { relPath: 'MANIFEST.JSON' }]) rejected(validateEvidenceManifest({ ...manifest, files: [{ ...file, ...patch }] }))
  for (const patch of [{ relPath: 'other' }, { id: 'other', relPath: 'EVIDENCE\\home.png' }]) {
    rejected(validateEvidenceManifest({ ...manifest, files: [file, { ...file, ...patch }] }))
  }
})

test('清单与要求共用跨平台路径边界', () => {
  for (const path of ['..', '../x', 'a/../../x', 'a\\..\\x', '/x', '\\x', 'C:\\x', 'C:x', '\\\\host\\x', './x', 'a//x', 'x\0', 'x:ads', '.. /x']) {
    rejected(validateTestSpec({ ...spec, required: [path] }))
    rejected(validateEvidenceManifest({ ...manifest, files: [{ ...file, relPath: path }] }))
  }
})

test('所有事实与 final 证据匹配才 PASS；空结果须显式 ok', () => {
  assert.deepEqual(evaluateVerdict(run), { verdict: 'PASS', missingRequired: [], reasons: [], criteriaSummary: { passed: 1, failed: 0, notRun: 0 } })
  const empty = { ...report, results: [], counts: { ...report.counts, executed: 0, passed: 0 } }
  assert.equal(evaluateVerdict({ ...run, report: empty }).verdict, 'NOT_RUN')
  assert.equal(evaluateVerdict({ ...run, report: { ...empty, ok: true }, collectedIds: new Set(['home']) }).verdict, 'PASS')
})

test('包或加载版本不符，即使参数和报告矛盾也不能 PASS', () => {
  for (const patch of [{ actualPackageSha256: '0'.repeat(64) }, { actualVersion: '2' }, { expectedVersion: undefined },
    { manifest: { ...manifest, packageSha256: '1'.repeat(64) } }, { report: { ...report, actualVersion: '2' } }]) {
    const result = evaluateVerdict({ ...run, ...patch })
    assert.equal(result.verdict, 'NOT_RUN')
    assert.ok(result.reasons.includes('PACKAGE_MISMATCH'))
  }
})

test('缺少文件、未采集 ID、诊断文件、其他尝试均不能充当已验证证据', () => {
  for (const patch of [{ collectedIds: [] }, { manifest: { ...manifest, files: [] } }, { manifest: { ...manifest, attempt: 2 } },
    { manifest: { ...manifest, files: [{ ...file, role: 'diagnostic' }] } }]) {
    const result = evaluateVerdict({ ...run, ...patch })
    assert.equal(result.verdict, 'NOT_RUN')
    assert.deepEqual(result.missingRequired, spec.required)
    assert.ok(result.reasons.includes('EVIDENCE_MISSING'))
  }
  assert.equal(evaluateVerdict({ ...run, required: [], collectedIds: [] }).verdict, 'NOT_RUN')
})

test('FAIL 优先于 NOT_RUN、缺证与版本不符', () => {
  const results = [row, { ...row, criterionId: 'c2', status: 'NOT_RUN' }]
  assert.equal(evaluateVerdict({ ...run, report: { ...report, results } }).verdict, 'NOT_RUN')
  results.push({ ...row, criterionId: 'c3', status: 'FAIL' })
  const result = evaluateVerdict({ ...run, report: { ...report, results }, collectedIds: [], expectedVersion: '2' })
  assert.equal(result.verdict, 'FAIL')
  assert.deepEqual(result.criteriaSummary, { passed: 1, failed: 1, notRun: 1 })
})
