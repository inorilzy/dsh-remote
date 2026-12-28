/**
 * M1 设计约定：只处理 JSON，不读文件。预览摘要绑定规范化后的白名单字段，
 * 不绑定属性插入顺序或设备在线状态。事件按单次尝试合并，已存序号优先，
 * 终态后只补历史缺口。证据以 Hub 校验过的 ID 为准，不把清单声明当作已收集。
 */
import { createHash } from 'node:crypto'

export const REMOTE_TEST_SCHEMA_VERSION = 1
export const REMOTE_TEST_TARGETS = Object.freeze({ WINDOWS_WEB: 'windows-web', WINDOWS_DESKTOP: 'windows-desktop' })

function states(...values) {
  return Object.freeze(Object.fromEntries(values.map(value => [value.toUpperCase(), value])))
}

export const REMOTE_TEST_ERROR = states(
  'PACKAGE_MISMATCH', 'DESKTOP_LOCKED', 'EVIDENCE_MISSING', 'APPROVAL_REQUIRED',
  'PREVIEW_NOT_FOUND', 'PREVIEW_EXPIRED', 'TASK_NOT_FOUND', 'INCOMPATIBLE_VERSION',
  'INVALID_SPEC', 'ISOLATION_FAILED', 'UNSUPPORTED_TARGET', 'HASH_MISMATCH',
)
export const EXEC_STATE = states(
  'pending_approval', 'preparing', 'queued', 'installing', 'running', 'finished',
  'blocked', 'cancelling', 'cancelled', 'interrupted', 'failed',
)
export const TERMINAL_EXEC_STATES = new Set(['finished', 'cancelled', 'interrupted', 'failed'])
export const CONN_STATE = states('online', 'offline', 'unconfirmed')
export const EVIDENCE_STATE = states('none', 'sealing', 'pending_collect', 'transferring', 'verified', 'incomplete', 'expired')
export const VERDICT_STATE = states('pending', 'PASS', 'FAIL', 'NOT_RUN')
export const EVIDENCE_ROLE = states('final', 'diagnostic')
export const DEVICE_STATE = states('unconfirmed', 'offline', 'restricted', 'ready', 'busy', 'revoked_or_changed')

const invalid = (field, code = REMOTE_TEST_ERROR.INVALID_SPEC) => ({ ok: false, code, error: `Invalid ${field}` })
const record = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const text = v => typeof v === 'string' && v.trim().length > 0
const uint = v => Number.isSafeInteger(v) && v >= 0
const positive = v => uint(v) && v > 0
const hash = v => typeof v === 'string' && /^[a-f\d]{64}$/i.test(v)
const strings = v => Array.isArray(v) && [...v].every(text)
const binding = v => record(v) && text(v.taskId) && positive(v.attempt)
const supported = v => v.schemaVersion === undefined || v.schemaVersion === REMOTE_TEST_SCHEMA_VERSION

function utc(v) {
  if (typeof v !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(v)) return false
  const time = Date.parse(v)
  return Number.isFinite(time) && new Date(time).toISOString().slice(0, 19) === v.slice(0, 19)
}

// 统一使用 /，拒绝 Windows 盘符、数据流、UNC 和尾点/空格别名。
function relative(v) {
  return text(v) && !/[:\0]/.test(v) && v.split(/[\\/]/).every(part => part && !/[. ]$/.test(part))
}

export function validateTestSpec(input) {
  if (!record(input)) return invalid('spec')
  if (input.schemaVersion !== REMOTE_TEST_SCHEMA_VERSION) return invalid('schemaVersion', REMOTE_TEST_ERROR.INCOMPATIBLE_VERSION)
  const { schemaVersion, deviceId, project, agent = 'dsh', target, candidateSha = '', package: pkg,
    goal, template, fixture, criteria, required, timeoutSeconds = 1200, requestId, taskId, attempt = 1 } = input
  if (!Object.values(REMOTE_TEST_TARGETS).includes(target)) return invalid('target', REMOTE_TEST_ERROR.UNSUPPORTED_TARGET)
  for (const [key, value] of Object.entries({ deviceId, project, agent, goal, template, fixture })) {
    if (!text(value)) return invalid(key)
  }
  if (typeof candidateSha !== 'string' || !/^[a-f\d]*$/i.test(candidateSha)) return invalid('candidateSha')
  if (!record(pkg) || ![pkg.ref, pkg.name, pkg.version].every(text) || !uint(pkg.bytes) || !hash(pkg.sha256)) return invalid('package')
  if (!strings(criteria)) return invalid('criteria')
  if (!strings(required) || !required.every(relative)) return invalid('required')
  if (!positive(timeoutSeconds)) return invalid('timeoutSeconds')
  if (!positive(attempt)) return invalid('attempt')
  if (requestId !== undefined && !text(requestId)) return invalid('requestId')
  if (taskId !== undefined && !text(taskId)) return invalid('taskId')
  const { ref, name, version, bytes, sha256 } = pkg
  const value = {
    schemaVersion, deviceId, project, agent, target, candidateSha: candidateSha.toLowerCase(), sourceUnbound: !candidateSha,
    package: { ref, name, version, bytes, sha256: sha256.toLowerCase() }, goal, template, fixture,
    criteria: [...criteria], required: required.map(path => path.replaceAll('\\', '/')), timeoutSeconds, attempt,
  }
  if (requestId !== undefined) value.requestId = requestId
  if (taskId !== undefined) value.taskId = taskId
  return { ok: true, value }
}

export function buildPreviewSummary(spec, opts = {}) {
  const checked = validateTestSpec(spec)
  if (!checked.ok) return checked
  const { deviceId, project, agent, target, candidateSha, sourceUnbound, package: pkg,
    goal, template, fixture, criteria, required, timeoutSeconds } = checked.value
  const canonical = JSON.stringify(checked.value, (_key, value) => record(value)
    ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]])) : value)
  return {
    target: { deviceId, project, agent, target },
    inputs: { candidateSha, sourceUnbound, package: pkg, fixture },
    requirements: { goal, template, criteria },
    deliverables: { required },
    impact: { timeoutSeconds, isolated: true, desktop: target === REMOTE_TEST_TARGETS.WINDOWS_DESKTOP },
    missing: strings(opts?.missing) ? [...opts.missing] : [],
    specDigest: createHash('sha256').update(canonical).digest('hex'),
  }
}

export function validateEvent(evt) {
  if (!binding(evt) || !supported(evt) || !positive(evt.seq) || !utc(evt.timestamp) || !text(evt.stage)
    || typeof evt.reason !== 'string' || typeof evt.nextAction !== 'string') return invalid('event')
  return { ok: true, value: evt }
}

/** gaps 是闭区间 { from, to }，lastSeq 是最大已知序号而不是连续前缀。 */
export function mergeEventStream(existingEvents, incomingEvents, opts = {}) {
  const bySeq = new Map()
  let first
  let lastSeq = 0
  let ignoredLateTerminal = 0
  for (const [batch, locked] of [[existingEvents, false], [incomingEvents, opts?.terminalConfirmed === true]]) {
    if (!Array.isArray(batch)) continue
    for (const event of batch) {
      if (!validateEvent(event).ok || bySeq.has(event.seq)) continue
      if (first && (first.taskId !== event.taskId || first.attempt !== event.attempt)) continue
      if (locked && event.seq > lastSeq) {
        ignoredLateTerminal++
        continue
      }
      first ??= event
      bySeq.set(event.seq, event)
      lastSeq = Math.max(lastSeq, event.seq)
    }
  }
  const events = [...bySeq.values()].sort((a, b) => a.seq - b.seq)
  const gaps = []
  let from = 1
  for (const { seq } of events) {
    if (seq > from) gaps.push({ from, to: seq - 1 })
    from = seq + 1
  }
  return { events, lastSeq, gaps, ignoredLateTerminal }
}

export function validateReport(report) {
  if (!binding(report) || !supported(report) || !text(report.deviceId) || !text(report.reachedStage)
    || typeof report.actualVersion !== 'string' || typeof report.actualAgent !== 'string'
    || typeof report.exitReason !== 'string') return invalid('report')
  if (!record(report.counts) || !['executed', 'skipped', 'passed', 'failed', 'notRun'].every(k => uint(report.counts[k]))) return invalid('counts')
  if (!Array.isArray(report.results)) return invalid('results')
  for (const row of report.results) {
    if (!record(row) || !text(row.criterionId) || !['PASS', 'FAIL', 'NOT_RUN'].includes(row.status)
      || !['action', 'expected', 'observed'].every(k => typeof row[k] === 'string') || !strings(row.evidenceIds)) return invalid('result')
  }
  return { ok: true, value: report }
}

export function validateEvidenceManifest(manifest) {
  if (!binding(manifest) || !supported(manifest) || !text(manifest.deviceId) || !hash(manifest.packageSha256)
    || !utc(manifest.sealedAt) || !Array.isArray(manifest.files)) return invalid('manifest')
  const ids = new Set()
  const paths = new Set(['manifest.json'])
  const files = []
  for (const file of manifest.files) {
    if (!record(file) || !text(file.id) || ids.has(file.id) || !relative(file.relPath) || !uint(file.bytes)
      || !text(file.mediaType) || !hash(file.sha256) || !Object.values(EVIDENCE_ROLE).includes(file.role)) return invalid('manifest file')
    const relPath = file.relPath.replaceAll('\\', '/')
    if (paths.has(relPath.toLowerCase())) return invalid('relPath')
    paths.add(relPath.toLowerCase())
    ids.add(file.id)
    files.push({ ...file, relPath, sha256: file.sha256.toLowerCase() })
  }
  return { ok: true, value: { ...manifest, packageSha256: manifest.packageSha256.toLowerCase(), files } }
}

/** 不用进程退出码推导 PASS。空结果只接受显式 report.ok；失败项优先于缺证或包不符。 */
export function evaluateVerdict(input) {
  const { report, manifest, expectedPackageSha256, actualPackageSha256 = manifest?.packageSha256,
    expectedVersion, actualVersion = report?.actualVersion, required = [], collectedIds } = input ?? {}
  const reasons = []
  const criteriaSummary = { passed: 0, failed: 0, notRun: 0 }
  const validReport = validateReport(report).ok
  const checked = validateEvidenceManifest(manifest)
  const bound = checked.ok && validReport && ['taskId', 'attempt', 'deviceId'].every(k => report[k] === manifest[k])
  const files = new Map()
  const collected = new Set(Array.isArray(collectedIds) || collectedIds instanceof Set ? collectedIds : [])
  if (bound) {
    for (const file of checked.value.files) {
      if (file.role === EVIDENCE_ROLE.FINAL && collected.has(file.id)) files.set(file.relPath, file.id)
    }
  }
  const missingRequired = strings(required) ? required.filter(path => !files.has(path.replaceAll('\\', '/'))) : []
  if (!validReport || !strings(required) || !bound) reasons.push('INVALID_SPEC')
  if (!hash(expectedPackageSha256) || !hash(actualPackageSha256) || expectedPackageSha256.toLowerCase() !== actualPackageSha256.toLowerCase()
    || (checked.ok && checked.value.packageSha256 !== expectedPackageSha256.toLowerCase())
    || !text(expectedVersion) || actualVersion !== expectedVersion || report?.actualVersion !== expectedVersion
    || report?.exitReason === 'PACKAGE_MISMATCH') reasons.push('PACKAGE_MISMATCH')
  if (validReport) {
    const verified = new Set(files.values())
    let missingId = false
    for (const row of report.results) {
      if (row.status === 'FAIL') criteriaSummary.failed++
      else if (row.status === 'NOT_RUN') criteriaSummary.notRun++
      else criteriaSummary.passed++
      if (row.evidenceIds.some(id => !verified.has(id))) missingId = true
    }
    if (criteriaSummary.failed || report.counts.failed) reasons.push('CRITERION_FAILED')
    if (criteriaSummary.notRun || report.counts.notRun || report.counts.skipped || (!report.results.length && report.ok !== true)) reasons.push('NOT_RUN')
    if (missingId || missingRequired.length) reasons.push('EVIDENCE_MISSING')
  }
  const verdict = reasons.includes('CRITERION_FAILED') ? 'FAIL' : reasons.length ? 'NOT_RUN' : 'PASS'
  return { verdict, reasons, missingRequired, criteriaSummary }
}
