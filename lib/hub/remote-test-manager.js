/**
 * Hub 侧远程测试管理器（M1 Core，纯 Node ESM、零外部依赖）。
 *
 * 职责边界：
 *   - 冻结预览（R07 五段摘要 + 本地 .tgz SHA-256 + 设备只读自检），绝不安装或派单；
 *   - 受信任审批记录（仅通过独立 approvePreview/rejectPreview 写入，绝不信任 start 传入的批准声明，R22）；
 *   - requestId 跨重启幂等去重与 taskId <-> remoteTaskId 持久化映射（R17）；
 *   - 四维状态（exec / conn / evidence / verdict）与单调递增事件流（缺口检测 + 终态锁定）；
 *   - final-only 证据拉取、先算 SHA-256 后原子落盘、按 evidenceIds 靶向补拉与 FAIL > NOT_RUN > PASS 裁决；
 *   - 幂等取消（不改写终态结论）与 retest（生成 attempt + 1 的新预览，不动旧记录与旧归档）。
 */
import { createHash, randomBytes } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { isInside } from '../glob.js'
import { errText } from './hub-util.js'
import { safeDestName } from './pull-manager.js'
import {
  CONN_STATE,
  EVIDENCE_ROLE,
  EVIDENCE_STATE,
  EXEC_STATE,
  REMOTE_TEST_ERROR,
  REMOTE_TEST_SCHEMA_VERSION,
  REMOTE_TEST_TARGETS,
  TERMINAL_EXEC_STATES,
  VERDICT_STATE,
  buildPreviewSummary,
  evaluateVerdict,
  mergeEventStream,
  validateEvidenceManifest,
  validateEvent,
  validateReport,
  validateTestSpec,
} from '../remote-test-contract.js'

export const DEFAULT_PREVIEW_TTL_MS = 30 * 60 * 1000
export const REMOTE_TESTS_DIR_NAME = 'remote-tests'

const VALID_EXEC_STATES = new Set(Object.values(EXEC_STATE))
const VALID_CONN_STATES = new Set(Object.values(CONN_STATE))
const VALID_EVIDENCE_STATES = new Set(Object.values(EVIDENCE_STATE))
const ZERO_COUNTS = Object.freeze({ executed: 0, skipped: 0, passed: 0, failed: 0, notRun: 0 })

export class RemoteTestError extends Error {
  constructor(message, code = REMOTE_TEST_ERROR.INVALID_SPEC, details = null) {
    super(message)
    this.name = 'RemoteTestError'
    this.code = code
    if (details !== null && details !== undefined) this.details = details
  }
}

function defaultStateDir() {
  try {
    return path.join(os.homedir(), '.dsh-remote-agent')
  } catch {
    return path.join(os.tmpdir(), '.dsh-remote-agent')
  }
}

function cleanStr(v) {
  return typeof v === 'string' ? v.trim() : ''
}

function numOr(v, fallback = 0) {
  return typeof v === 'number' && Number.isFinite(v) ? v : fallback
}

function cloneJson(v) {
  if (v === null || v === undefined) return v
  return JSON.parse(JSON.stringify(v))
}

function toIso(ms) {
  return new Date(ms).toISOString()
}

function newPreviewId() {
  return `prev-${randomBytes(8).toString('hex')}`
}

function newTaskId() {
  return `rt-${randomBytes(8).toString('hex')}`
}

function newRequestId() {
  return `req-${randomBytes(8).toString('hex')}`
}

function sha256Buffer(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function sha256FileSync(filePath) {
  const hash = createHash('sha256')
  const fd = fs.openSync(filePath, 'r')
  try {
    const chunk = Buffer.allocUnsafe(64 * 1024)
    let bytesRead = 0
    while ((bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) {
      hash.update(chunk.subarray(0, bytesRead))
    }
  } finally {
    fs.closeSync(fd)
  }
  return hash.digest('hex')
}

function writeJsonAtomicSync(filePath, payload) {
  const dir = path.dirname(filePath)
  fs.mkdirSync(dir, { recursive: true })
  const tmp = `${filePath}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`
  const text = `${JSON.stringify(payload, null, 2)}\n`
  try {
    fs.writeFileSync(tmp, text, 'utf8')
    fs.renameSync(tmp, filePath)
  } catch (err) {
    try {
      fs.rmSync(tmp, { force: true })
    } catch {
      /* 清理临时文件失败不掩盖原始错误 */
    }
    throw err
  }
}

function normalizeBytes(raw) {
  if (Buffer.isBuffer(raw)) return raw
  if (raw instanceof Uint8Array) return Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength)
  if (typeof raw === 'string') return Buffer.from(raw, 'utf8')
  if (raw && typeof raw === 'object') {
    if (Buffer.isBuffer(raw.bytes)) return raw.bytes
    if (raw.bytes instanceof Uint8Array) {
      return Buffer.from(raw.bytes.buffer, raw.bytes.byteOffset, raw.bytes.byteLength)
    }
    if (typeof raw.bytes === 'string') return Buffer.from(raw.bytes, 'utf8')
  }
  return null
}

function parseJsonMaybe(raw) {
  if (raw === null || raw === undefined) return null
  if (Buffer.isBuffer(raw)) {
    try {
      return JSON.parse(raw.toString('utf8'))
    } catch {
      return null
    }
  }
  if (typeof raw === 'string') {
    try {
      return JSON.parse(raw)
    } catch {
      return null
    }
  }
  if (typeof raw === 'object' && !Array.isArray(raw)) return raw
  return null
}

function packageView(pkg) {
  if (!pkg || typeof pkg !== 'object') return null
  return {
    ref: typeof pkg.ref === 'string' ? pkg.ref : '',
    name: typeof pkg.name === 'string' ? pkg.name : '',
    version: typeof pkg.version === 'string' ? pkg.version : '',
    bytes: numOr(pkg.bytes, 0),
    sha256: typeof pkg.sha256 === 'string' ? pkg.sha256 : '',
  }
}

function specView(spec) {
  if (!spec || typeof spec !== 'object') return null
  return {
    schemaVersion: numOr(spec.schemaVersion, REMOTE_TEST_SCHEMA_VERSION),
    deviceId: typeof spec.deviceId === 'string' ? spec.deviceId : '',
    project: typeof spec.project === 'string' ? spec.project : '',
    agent: typeof spec.agent === 'string' ? spec.agent : 'dsh',
    target: typeof spec.target === 'string' ? spec.target : '',
    candidateSha: typeof spec.candidateSha === 'string' ? spec.candidateSha : '',
    sourceUnbound: spec.sourceUnbound === true,
    package: packageView(spec.package),
    goal: typeof spec.goal === 'string' ? spec.goal : '',
    template: typeof spec.template === 'string' ? spec.template : '',
    fixture: typeof spec.fixture === 'string' ? spec.fixture : '',
    criteria: Array.isArray(spec.criteria) ? spec.criteria.filter((c) => typeof c === 'string') : [],
    required: Array.isArray(spec.required) ? spec.required.filter((r) => typeof r === 'string') : [],
    timeoutSeconds: numOr(spec.timeoutSeconds, 1200),
    attempt: numOr(spec.attempt, 1),
  }
}

function approvalView(approval) {
  const a = approval && typeof approval === 'object' ? approval : {}
  const status = a.status === 'approved' || a.status === 'rejected' ? a.status : 'pending'
  return {
    status,
    approvedBy: typeof a.approvedBy === 'string' ? a.approvedBy : null,
    approvedAt: typeof a.approvedAt === 'number' && Number.isFinite(a.approvedAt) ? a.approvedAt : null,
    source: typeof a.source === 'string' ? a.source : null,
    reason: typeof a.reason === 'string' ? a.reason : '',
  }
}

function previewView(rec) {
  if (!rec || typeof rec !== 'object') return null
  const sum = rec.summary && typeof rec.summary === 'object' ? rec.summary : {}
  return {
    previewId: typeof rec.previewId === 'string' ? rec.previewId : '',
    attempt: numOr(rec.attempt, 1),
    parentTaskId: typeof rec.parentTaskId === 'string' && rec.parentTaskId !== '' ? rec.parentTaskId : null,
    spec: specView(rec.spec),
    specDigest: typeof rec.specDigest === 'string' ? rec.specDigest : '',
    summary: {
      target: cloneJson(sum.target ?? null),
      inputs: cloneJson(sum.inputs ?? null),
      requirements: cloneJson(sum.requirements ?? null),
      deliverables: cloneJson(sum.deliverables ?? null),
      impact: cloneJson(sum.impact ?? null),
    },
    missing: Array.isArray(rec.missing) ? rec.missing.filter((m) => typeof m === 'string') : [],
    sourceUnbound: rec.sourceUnbound === true,
    approval: approvalView(rec.approval),
    createdAt: numOr(rec.createdAt, 0),
    expiresAt: numOr(rec.expiresAt, 0),
  }
}

function eventView(evt) {
  if (!evt || typeof evt !== 'object') return null
  const out = {
    schemaVersion: numOr(evt.schemaVersion, REMOTE_TEST_SCHEMA_VERSION),
    taskId: typeof evt.taskId === 'string' ? evt.taskId : '',
    attempt: numOr(evt.attempt, 1),
    seq: numOr(evt.seq, 0),
    timestamp: typeof evt.timestamp === 'string' ? evt.timestamp : '',
    stage: typeof evt.stage === 'string' ? evt.stage : '',
    reason: typeof evt.reason === 'string' ? evt.reason.slice(0, 1000) : '',
    nextAction: typeof evt.nextAction === 'string' ? evt.nextAction.slice(0, 500) : '',
  }
  if (evt.detail && typeof evt.detail === 'object' && !Array.isArray(evt.detail)) {
    out.detail = cloneJson(evt.detail)
  }
  return out
}

function statusView(st) {
  const s = st && typeof st === 'object' ? st : {}
  return {
    exec: VALID_EXEC_STATES.has(s.exec) ? s.exec : EXEC_STATE.PREPARING,
    conn: VALID_CONN_STATES.has(s.conn) ? s.conn : CONN_STATE.UNCONFIRMED,
    evidence: VALID_EVIDENCE_STATES.has(s.evidence) ? s.evidence : EVIDENCE_STATE.NONE,
    verdict: Object.values(VERDICT_STATE).includes(s.verdict) ? s.verdict : VERDICT_STATE.PENDING,
  }
}

function countsView(report) {
  const c = report?.counts
  if (!c || typeof c !== 'object') return { ...ZERO_COUNTS }
  return {
    executed: numOr(c.executed, 0),
    skipped: numOr(c.skipped, 0),
    passed: numOr(c.passed, 0),
    failed: numOr(c.failed, 0),
    notRun: numOr(c.notRun, 0),
  }
}

function reportSummaryView(report) {
  if (!report || typeof report !== 'object') return null
  return {
    taskId: typeof report.taskId === 'string' ? report.taskId : '',
    attempt: numOr(report.attempt, 1),
    deviceId: typeof report.deviceId === 'string' ? report.deviceId : '',
    actualVersion: typeof report.actualVersion === 'string' ? report.actualVersion : '',
    actualAgent: typeof report.actualAgent === 'string' ? report.actualAgent : '',
    reachedStage: typeof report.reachedStage === 'string' ? report.reachedStage : '',
    exitReason: typeof report.exitReason === 'string' ? report.exitReason.slice(0, 500) : '',
    counts: countsView(report),
    results: Array.isArray(report.results)
      ? report.results.map((r) => ({
        criterionId: typeof r?.criterionId === 'string' ? r.criterionId : '',
        action: typeof r?.action === 'string' ? r.action.slice(0, 500) : '',
        expected: typeof r?.expected === 'string' ? r.expected.slice(0, 500) : '',
        observed: typeof r?.observed === 'string' ? r.observed.slice(0, 500) : '',
        status: typeof r?.status === 'string' ? r.status : 'NOT_RUN',
        evidenceIds: Array.isArray(r?.evidenceIds) ? r.evidenceIds.filter((id) => typeof id === 'string') : [],
      }))
      : [],
  }
}

function verdictDetailView(vd) {
  if (!vd || typeof vd !== 'object') return null
  return {
    verdict: Object.values(VERDICT_STATE).includes(vd.verdict) ? vd.verdict : VERDICT_STATE.NOT_RUN,
    reasons: Array.isArray(vd.reasons) ? vd.reasons.filter((r) => typeof r === 'string') : [],
    missingRequired: Array.isArray(vd.missingRequired) ? vd.missingRequired.filter((r) => typeof r === 'string') : [],
    criteriaSummary: {
      passed: numOr(vd.criteriaSummary?.passed, 0),
      failed: numOr(vd.criteriaSummary?.failed, 0),
      notRun: numOr(vd.criteriaSummary?.notRun, 0),
    },
  }
}

function collectedItemView(item) {
  if (!item || typeof item !== 'object') return null
  return {
    id: typeof item.id === 'string' ? item.id : '',
    relPath: typeof item.relPath === 'string' ? item.relPath : '',
    bytes: numOr(item.bytes, 0),
    mediaType: typeof item.mediaType === 'string' ? item.mediaType : 'application/octet-stream',
    sha256: typeof item.sha256 === 'string' ? item.sha256 : '',
    role: item.role === EVIDENCE_ROLE.FINAL ? EVIDENCE_ROLE.FINAL : EVIDENCE_ROLE.DIAGNOSTIC,
    verifiedAt: numOr(item.verifiedAt, 0),
  }
}

function evidenceProgressView(task) {
  const collectedMap = task.collected && typeof task.collected === 'object' ? task.collected : {}
  const collectedEntries = Object.values(collectedMap)
  const finalFiles = Array.isArray(task.manifest?.files)
    ? task.manifest.files.filter((f) => f && f.role === EVIDENCE_ROLE.FINAL)
    : []
  const totalFinal = finalFiles.length
  const collectedCount = totalFinal > 0
    ? finalFiles.filter((f) => Object.hasOwn(collectedMap, f.id)).length
    : collectedEntries.length
  const missingCount = Math.max(0, totalFinal - collectedCount)
  const required = Array.isArray(task.spec?.required) ? task.spec.required : []
  const collectedRelPaths = new Set(collectedEntries.map((c) => c?.relPath).filter((p) => typeof p === 'string'))
  const requiredCollectedCount = required.filter((p) => collectedRelPaths.has(p)).length
  return {
    totalFinal,
    collectedCount,
    missingCount,
    requiredCount: required.length,
    requiredCollectedCount,
  }
}

function taskSnapshotView(task, cursor = 0, { includeEvents = true } = {}) {
  const safeCursor = Number.isSafeInteger(cursor) && cursor >= 0 ? cursor : 0
  const allEvents = Array.isArray(task.events) ? task.events : []
  const filteredEvents = includeEvents
    ? allEvents.filter((e) => e && e.seq > safeCursor).map(eventView).filter(Boolean)
    : undefined
  const lastSeq = numOr(task.lastSeq, 0)
  const nextCursor = includeEvents
    ? (filteredEvents.length > 0 ? filteredEvents[filteredEvents.length - 1].seq : Math.max(safeCursor, lastSeq))
    : lastSeq
  const out = {
    taskId: task.taskId,
    previewId: task.previewId,
    parentTaskId: typeof task.parentTaskId === 'string' && task.parentTaskId !== '' ? task.parentTaskId : null,
    requestId: task.requestId,
    attempt: numOr(task.attempt, 1),
    remoteTaskId: typeof task.remoteTaskId === 'string' && task.remoteTaskId !== '' ? task.remoteTaskId : null,
    deviceId: task.spec.deviceId,
    project: task.spec.project,
    target: task.spec.target,
    candidateSha: task.spec.candidateSha,
    sourceUnbound: task.spec.sourceUnbound === true,
    package: packageView(task.spec.package),
    status: statusView(task.status),
    counts: countsView(task.report),
    evidenceProgress: evidenceProgressView(task),
    verdictDetail: verdictDetailView(task.verdictDetail),
    report: reportSummaryView(task.report),
    lastSeq,
    gaps: Array.isArray(task.gaps)
      ? task.gaps.map((g) => ({ from: numOr(g?.from, 0), to: numOr(g?.to, 0) }))
      : [],
    createdAt: numOr(task.createdAt, 0),
    updatedAt: numOr(task.updatedAt, 0),
    endedAt: numOr(task.endedAt, 0),
    cancelReason: typeof task.cancelReason === 'string' ? task.cancelReason : '',
  }
  if (includeEvents) {
    out.events = filteredEvents
    out.nextCursor = nextCursor
  }
  return out
}

function checkNodeReadiness(registry, spec) {
  const missing = []
  if (!registry || typeof registry.getNode !== 'function') return missing
  const node = registry.getNode(spec.deviceId)
  if (!node) {
    missing.push(`device_not_found:${spec.deviceId}`)
    return missing
  }
  if (node.online !== true) {
    missing.push(`device_offline:${spec.deviceId}`)
  }
  if (node.restricted === true || node.desktopLocked === true) {
    missing.push(`device_restricted:${spec.deviceId}`)
  }
  const nodeOs = typeof node.hello?.os === 'string'
    ? node.hello.os
    : typeof node.os === 'string'
      ? node.os
      : ''
  if (
    nodeOs !== ''
    && nodeOs !== 'unknown'
    && (spec.target === REMOTE_TEST_TARGETS.WINDOWS_WEB || spec.target === REMOTE_TEST_TARGETS.WINDOWS_DESKTOP)
    && !nodeOs.toLowerCase().includes('win')
  ) {
    missing.push(`os_mismatch:${nodeOs}`)
  }
  const caps = Array.isArray(node.hello?.caps)
    ? node.hello.caps
    : Array.isArray(node.caps)
      ? node.caps
      : []
  if (spec.target === REMOTE_TEST_TARGETS.WINDOWS_DESKTOP) {
    if (!caps.includes('desktop') && !caps.includes('windows-desktop')) {
      missing.push('missing_capability:desktop')
    }
  } else if (caps.length > 0) {
    const hasWebCap = caps.includes('artifact')
      || caps.includes('file-transfer')
      || caps.includes('remote-test')
      || caps.includes('windows-web')
      || caps.includes('web')
    if (!hasWebCap) missing.push('missing_capability:artifact')
  }
  return missing
}

function initialConnState(registry, deviceId) {
  if (!registry || typeof registry.getNode !== 'function') return CONN_STATE.UNCONFIRMED
  const node = registry.getNode(deviceId)
  if (!node) return CONN_STATE.UNCONFIRMED
  return node.online === true ? CONN_STATE.ONLINE : CONN_STATE.OFFLINE
}

function invokeDispatcher(dispatcher, payload) {
  if (typeof dispatcher === 'function') return dispatcher(payload)
  if (dispatcher && typeof dispatcher.dispatch === 'function') return dispatcher.dispatch(payload)
  if (dispatcher && typeof dispatcher.start === 'function') return dispatcher.start(payload)
  return null
}

/**
 * 创建 Hub 侧远程测试管理器。
 *
 * @param {object} [o]
 * @param {string} [o.stateDir] Hub 状态目录（数据落在 <stateDir>/remote-tests/）
 * @param {object} [o.registry] NodeRegistry 实例（只读查询节点在线与能力）
 * @param {object} [o.pulls] PullManager 实例（可选）
 * @param {object} [o.audit] AuditLog 实例（记录审批、启动、取消、采集）
 * @param {(level:string,msg:string,extra?:object)=>void} [o.log] 日志函数
 * @param {Function|object} [o.dispatcher] 任务派发与取消钩子
 * @param {object} [o.evidenceFetcher] 清单/报告/证据字节拉取钩子
 * @param {()=>number} [o.now] 时钟函数（默认 Date.now）
 * @param {number} [o.previewTtlMs] 预览过期时间（默认 30 分钟）
 */
export function createRemoteTestManager({
  stateDir,
  registry = null,
  pulls = null,
  audit = null,
  log = () => {},
  dispatcher = null,
  evidenceFetcher = null,
  now,
  previewTtlMs = DEFAULT_PREVIEW_TTL_MS,
} = {}) {
  const rootStateDir = cleanStr(stateDir) !== '' ? path.resolve(cleanStr(stateDir)) : defaultStateDir()
  const baseDir = path.join(rootStateDir, REMOTE_TESTS_DIR_NAME)
  const previewsDir = path.join(baseDir, 'previews')
  const tasksDir = path.join(baseDir, 'tasks')
  const archivesDir = path.join(baseDir, 'archives')
  const requestIndexFile = path.join(baseDir, 'request-index.json')

  const emitLog = typeof log === 'function' ? log : () => {}
  const clock = typeof now === 'function' ? now : () => Date.now()
  const effectivePreviewTtlMs = typeof previewTtlMs === 'number' && Number.isFinite(previewTtlMs) && previewTtlMs > 0
    ? Math.trunc(previewTtlMs)
    : DEFAULT_PREVIEW_TTL_MS

  /** @type {Map<string, object>} previewId -> preview record */
  const previews = new Map()
  /** @type {Map<string, object>} taskId -> task record */
  const tasks = new Map()
  /** @type {Map<string, string>} requestId -> taskId */
  const requestIndex = new Map()
  /** @type {Map<string, string>} remoteTaskId -> taskId */
  const remoteTaskIndex = new Map()

  function auditRecord(event, fields) {
    try {
      audit?.record?.(event, fields)
    } catch {
      /* 审计层的异常绝不影响主流程 */
    }
  }

  function previewFilePath(previewId) {
    return path.join(previewsDir, `${previewId}.json`)
  }

  function taskFilePath(taskId) {
    return path.join(tasksDir, `${taskId}.json`)
  }

  function persistPreview(rec) {
    writeJsonAtomicSync(previewFilePath(rec.previewId), rec)
  }

  function persistTask(task) {
    writeJsonAtomicSync(taskFilePath(task.taskId), task)
  }

  function persistRequestIndex() {
    writeJsonAtomicSync(requestIndexFile, Object.fromEntries(requestIndex.entries()))
  }

  function loadJsonDir(dirPath, onRecord) {
    if (!fs.existsSync(dirPath)) return
    let entries
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true })
    } catch (err) {
      emitLog('warn', 'failed reading remote-tests directory', { dir: dirPath, error: errText(err) })
      return
    }
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith('.json')) continue
      const fullPath = path.join(dirPath, entry.name)
      try {
        const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8'))
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          onRecord(parsed)
        }
      } catch (err) {
        emitLog('warn', 'skipping corrupt remote-test record', { file: fullPath, error: errText(err) })
      }
    }
  }

  function loadFromDisk() {
    if (fs.existsSync(requestIndexFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(requestIndexFile, 'utf8'))
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          for (const [reqId, tId] of Object.entries(parsed)) {
            if (cleanStr(reqId) !== '' && cleanStr(tId) !== '') {
              requestIndex.set(reqId, tId)
            }
          }
        }
      } catch (err) {
        emitLog('warn', 'failed reading request-index.json; rebuilding from tasks', { error: errText(err) })
      }
    }

    loadJsonDir(previewsDir, (rec) => {
      if (cleanStr(rec.previewId) !== '' && rec.spec && typeof rec.spec === 'object') {
        previews.set(rec.previewId, rec)
      }
    })

    loadJsonDir(tasksDir, (task) => {
      if (cleanStr(task.taskId) === '' || !task.spec || typeof task.spec !== 'object') return
      if (!task.collected || typeof task.collected !== 'object' || Array.isArray(task.collected)) {
        task.collected = {}
      }
      if (!Array.isArray(task.events)) task.events = []
      if (!Array.isArray(task.gaps)) task.gaps = []
      if (cleanStr(task.archiveDir) === '') {
        task.archiveDir = path.join(archivesDir, task.taskId)
      }
      tasks.set(task.taskId, task)
      if (cleanStr(task.remoteTaskId) !== '') {
        remoteTaskIndex.set(task.remoteTaskId, task.taskId)
      }
      if (cleanStr(task.requestId) !== '' && !requestIndex.has(task.requestId)) {
        requestIndex.set(task.requestId, task.taskId)
      }
    })
  }

  function resolveTask(taskId) {
    const id = cleanStr(taskId)
    if (id === '') return null
    return tasks.get(id) ?? null
  }

  function resolveVerifiedArchiveFile(task, evidenceId) {
    if (!task || !task.collected || typeof task.collected !== 'object') return null
    if (typeof evidenceId !== 'string' || evidenceId === '' || /[\\/\0]/.test(evidenceId)) return null
    if (!Object.hasOwn(task.collected, evidenceId)) return null
    const entry = task.collected[evidenceId]
    if (!entry || typeof entry.fileName !== 'string' || entry.fileName === '') return null

    const resolvedDir = path.resolve(task.archiveDir)
    const resolvedFile = path.resolve(resolvedDir, entry.fileName)
    if (!isInside(resolvedDir, resolvedFile)) return null

    let realDir
    let realFile
    try {
      realDir = fs.realpathSync(resolvedDir)
      realFile = fs.realpathSync(resolvedFile)
    } catch {
      return null
    }
    if (!isInside(realDir, realFile)) return null

    let st
    try {
      st = fs.statSync(realFile)
    } catch {
      return null
    }
    if (!st.isFile()) return null

    return {
      taskId: task.taskId,
      evidenceId: entry.id,
      relPath: entry.relPath,
      filePath: realFile,
      mediaType: entry.mediaType,
      bytes: entry.bytes,
      sha256: entry.sha256,
      role: entry.role,
      verifiedAt: entry.verifiedAt,
    }
  }

  function preview(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new RemoteTestError('Invalid spec', REMOTE_TEST_ERROR.INVALID_SPEC)
    }

    const candidate = {
      ...input,
      schemaVersion: input.schemaVersion === undefined ? REMOTE_TEST_SCHEMA_VERSION : input.schemaVersion,
    }

    let resolvedPkgPath = null
    if (typeof input.packagePath === 'string' && input.packagePath.trim() !== '') {
      resolvedPkgPath = path.resolve(input.packagePath.trim())
      let st
      try {
        st = fs.statSync(resolvedPkgPath)
      } catch {
        throw new RemoteTestError(
          `package file not found: ${resolvedPkgPath}`,
          REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
          { packagePath: resolvedPkgPath },
        )
      }
      if (!st.isFile()) {
        throw new RemoteTestError(
          `package path is not a regular file: ${resolvedPkgPath}`,
          REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
          { packagePath: resolvedPkgPath },
        )
      }
      const actualBytes = st.size
      const actualSha256 = sha256FileSync(resolvedPkgPath)
      const pkg = input.package && typeof input.package === 'object' && !Array.isArray(input.package)
        ? { ...input.package }
        : {}

      if (typeof pkg.sha256 === 'string' && pkg.sha256.trim() !== '') {
        const expectedSha = pkg.sha256.trim().toLowerCase()
        if (expectedSha !== actualSha256) {
          throw new RemoteTestError(
            `package sha256 mismatch: expected ${expectedSha}, actual ${actualSha256}`,
            REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
            { expectedSha256: expectedSha, actualSha256, expectedBytes: pkg.bytes, actualBytes },
          )
        }
      }
      if (typeof pkg.bytes === 'number' && Number.isSafeInteger(pkg.bytes) && pkg.bytes > 0 && pkg.bytes !== actualBytes) {
        throw new RemoteTestError(
          `package bytes mismatch: expected ${pkg.bytes}, actual ${actualBytes}`,
          REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
          { expectedBytes: pkg.bytes, actualBytes, actualSha256 },
        )
      }
      if (cleanStr(pkg.ref) === '') pkg.ref = path.basename(resolvedPkgPath)
      pkg.bytes = actualBytes
      pkg.sha256 = actualSha256
      candidate.package = pkg
    }

    const checked = validateTestSpec(candidate)
    if (!checked.ok) {
      throw new RemoteTestError(checked.error, checked.code)
    }

    const spec = checked.value
    const missing = checkNodeReadiness(registry, spec)
    const built = buildPreviewSummary(spec, { missing })
    if (built.ok === false) {
      throw new RemoteTestError(built.error, built.code)
    }

    const nowMs = clock()
    const previewId = newPreviewId()
    const rec = {
      previewId,
      attempt: spec.attempt,
      parentTaskId: cleanStr(input.parentTaskId) || null,
      spec,
      specDigest: built.specDigest,
      summary: {
        target: built.target,
        inputs: built.inputs,
        requirements: built.requirements,
        deliverables: built.deliverables,
        impact: built.impact,
      },
      missing: [...built.missing],
      sourceUnbound: spec.sourceUnbound,
      packagePath: resolvedPkgPath,
      approval: {
        status: 'pending',
        approvedBy: null,
        approvedAt: null,
        source: null,
        reason: '',
      },
      createdAt: nowMs,
      expiresAt: nowMs + effectivePreviewTtlMs,
    }

    previews.set(previewId, rec)
    persistPreview(rec)
    emitLog('info', 'remote test preview created', {
      previewId,
      deviceId: spec.deviceId,
      project: spec.project,
      target: spec.target,
      attempt: spec.attempt,
      sourceUnbound: spec.sourceUnbound,
      missingCount: rec.missing.length,
    })
    return previewView(rec)
  }

  function approvePreview(previewId, { by = 'ui', source = 'ui' } = {}) {
    const id = cleanStr(previewId)
    const rec = previews.get(id)
    if (!rec) {
      throw new RemoteTestError(`preview not found: ${id}`, REMOTE_TEST_ERROR.PREVIEW_NOT_FOUND)
    }
    const nowMs = clock()
    if (nowMs >= rec.expiresAt) {
      throw new RemoteTestError(`preview expired: ${id}`, REMOTE_TEST_ERROR.PREVIEW_EXPIRED)
    }
    if (rec.approval?.status === 'rejected') {
      throw new RemoteTestError(`preview already rejected: ${id}`, REMOTE_TEST_ERROR.APPROVAL_REQUIRED)
    }

    rec.approval = {
      status: 'approved',
      approvedBy: cleanStr(by) || 'ui',
      approvedAt: nowMs,
      source: cleanStr(source) || 'ui',
      reason: '',
    }
    persistPreview(rec)
    auditRecord('remote_test.approved', {
      previewId: id,
      deviceId: rec.spec.deviceId,
      project: rec.spec.project,
      approvedBy: rec.approval.approvedBy,
      source: rec.approval.source,
      specDigest: rec.specDigest,
    })
    return previewView(rec)
  }

  function rejectPreview(previewId, { by = 'ui', reason = '' } = {}) {
    const id = cleanStr(previewId)
    const rec = previews.get(id)
    if (!rec) {
      throw new RemoteTestError(`preview not found: ${id}`, REMOTE_TEST_ERROR.PREVIEW_NOT_FOUND)
    }
    const nowMs = clock()
    const cleanReason = typeof reason === 'string' ? reason.slice(0, 500) : ''
    rec.approval = {
      status: 'rejected',
      approvedBy: cleanStr(by) || 'ui',
      approvedAt: nowMs,
      source: 'ui',
      reason: cleanReason,
    }
    persistPreview(rec)
    auditRecord('remote_test.rejected', {
      previewId: id,
      deviceId: rec.spec.deviceId,
      project: rec.spec.project,
      by: rec.approval.approvedBy,
      reason: cleanReason,
    })
    return previewView(rec)
  }

  async function start(input = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new RemoteTestError('Invalid start input', REMOTE_TEST_ERROR.INVALID_SPEC)
    }

    const { previewId, requestId } = input
    if (requestId !== undefined && cleanStr(requestId) === '') {
      throw new RemoteTestError('Invalid requestId', REMOTE_TEST_ERROR.INVALID_SPEC)
    }
    const cleanReqId = requestId !== undefined ? cleanStr(requestId) : newRequestId()

    // 1. 幂等优先（PRD R17）：同一 requestId 永远返回已有任务，绝不重复派单
    if (requestIndex.has(cleanReqId)) {
      const existingTaskId = requestIndex.get(cleanReqId)
      const existing = tasks.get(existingTaskId)
      if (existing) {
        return {
          ok: true,
          deduplicated: true,
          taskId: existing.taskId,
          attempt: existing.attempt,
          remoteTaskId: existing.remoteTaskId,
          status: statusView(existing.status),
        }
      }
    }

    // 2. 受信任审批核验（PRD R22）：彻底忽略入参中的任何 approved/approval 声明，只读持久化记录
    const cleanPreviewId = cleanStr(previewId)
    const rec = previews.get(cleanPreviewId)
    if (!rec) {
      throw new RemoteTestError(`preview not found: ${cleanPreviewId}`, REMOTE_TEST_ERROR.PREVIEW_NOT_FOUND)
    }
    const nowMs = clock()
    if (nowMs >= rec.expiresAt) {
      throw new RemoteTestError(`preview expired: ${cleanPreviewId}`, REMOTE_TEST_ERROR.PREVIEW_EXPIRED)
    }
    if (rec.approval?.status !== 'approved') {
      if (Object.hasOwn(input, 'approved') || Object.hasOwn(input, 'approval')) {
        emitLog('warn', 'rejected spoofed approval claim in remote_test_start', {
          previewId: cleanPreviewId,
          requestId: cleanReqId,
        })
      }
      throw new RemoteTestError(
        `preview ${cleanPreviewId} requires trusted approval`,
        REMOTE_TEST_ERROR.APPROVAL_REQUIRED,
      )
    }

    // 3. 派单前先持久化任务记录与 requestId -> taskId 索引，防止崩溃/异常导致重复派发
    const taskId = newTaskId()
    const attempt = numOr(rec.attempt, 1)
    const boundSpec = {
      ...cloneJson(rec.spec),
      taskId,
      attempt,
      requestId: cleanReqId,
    }
    const task = {
      taskId,
      previewId: cleanPreviewId,
      parentTaskId: rec.parentTaskId ?? null,
      requestId: cleanReqId,
      attempt,
      remoteTaskId: null,
      spec: boundSpec,
      status: {
        exec: EXEC_STATE.PREPARING,
        conn: initialConnState(registry, boundSpec.deviceId),
        evidence: EVIDENCE_STATE.NONE,
        verdict: VERDICT_STATE.PENDING,
      },
      events: [],
      lastSeq: 0,
      gaps: [],
      manifest: null,
      collected: {},
      report: null,
      verdictDetail: null,
      archiveDir: path.join(archivesDir, taskId),
      createdAt: nowMs,
      updatedAt: nowMs,
      endedAt: 0,
      cancelReason: '',
    }

    tasks.set(taskId, task)
    requestIndex.set(cleanReqId, taskId)
    persistTask(task)
    persistRequestIndex()

    // 4. 调用派发钩子，持久化 taskId <-> remoteTaskId
    let dispatchResult
    try {
      dispatchResult = await invokeDispatcher(dispatcher, {
        taskId,
        attempt,
        spec: cloneJson(boundSpec),
        packagePath: rec.packagePath ?? null,
        preview: previewView(rec),
      })
    } catch (err) {
      const failAt = clock()
      const failEvent = {
        schemaVersion: REMOTE_TEST_SCHEMA_VERSION,
        taskId,
        attempt,
        seq: task.lastSeq + 1,
        timestamp: toIso(failAt),
        stage: EXEC_STATE.FAILED,
        reason: errText(err),
        nextAction: 'check target device and retry with a new requestId',
      }
      const merged = mergeEventStream(task.events, [failEvent], { terminalConfirmed: false })
      task.events = merged.events
      task.lastSeq = merged.lastSeq
      task.gaps = merged.gaps
      task.status.exec = EXEC_STATE.FAILED
      task.status.verdict = VERDICT_STATE.NOT_RUN
      task.endedAt = failAt
      task.updatedAt = failAt
      persistTask(task)
      auditRecord('remote_test.dispatch_failed', {
        taskId,
        previewId: cleanPreviewId,
        requestId: cleanReqId,
        deviceId: boundSpec.deviceId,
        error: errText(err),
      })
      throw err instanceof Error ? err : new RemoteTestError(errText(err), REMOTE_TEST_ERROR.INVALID_SPEC)
    }

    const remoteTaskId = cleanStr(dispatchResult?.remoteTaskId) || taskId
    task.remoteTaskId = remoteTaskId
    remoteTaskIndex.set(remoteTaskId, taskId)

    const acceptedAt = clock()
    if (task.events.length === 0) {
      const initEvent = {
        schemaVersion: REMOTE_TEST_SCHEMA_VERSION,
        taskId,
        attempt,
        seq: 1,
        timestamp: toIso(acceptedAt),
        stage: EXEC_STATE.QUEUED,
        reason: 'dispatched to remote worker',
        nextAction: 'waiting for worker progress',
      }
      const merged = mergeEventStream(task.events, [initEvent], { terminalConfirmed: false })
      task.events = merged.events
      task.lastSeq = merged.lastSeq
      task.gaps = merged.gaps
      if (!TERMINAL_EXEC_STATES.has(task.status.exec)) {
        task.status.exec = EXEC_STATE.QUEUED
      }
    }
    task.updatedAt = acceptedAt
    persistTask(task)

    auditRecord('remote_test.started', {
      taskId,
      remoteTaskId,
      previewId: cleanPreviewId,
      requestId: cleanReqId,
      attempt,
      deviceId: boundSpec.deviceId,
      project: boundSpec.project,
      target: boundSpec.target,
    })

    return {
      ok: true,
      deduplicated: false,
      taskId: task.taskId,
      attempt: task.attempt,
      remoteTaskId: task.remoteTaskId,
      status: statusView(task.status),
    }
  }

  function get({ taskId, cursor = 0 } = {}) {
    const task = resolveTask(taskId)
    if (!task) {
      throw new RemoteTestError(`task not found: ${cleanStr(taskId)}`, REMOTE_TEST_ERROR.TASK_NOT_FOUND)
    }
    return taskSnapshotView(task, cursor, { includeEvents: true })
  }

  function ingestEvent(taskIdOrRemoteId, evt) {
    const rawKey = cleanStr(taskIdOrRemoteId)
    const task = tasks.get(rawKey) ?? tasks.get(remoteTaskIndex.get(rawKey)) ?? null
    if (!task) {
      return { ok: false, code: REMOTE_TEST_ERROR.TASK_NOT_FOUND, error: `task not found: ${rawKey}` }
    }
    if (!evt || typeof evt !== 'object' || Array.isArray(evt)) {
      return { ok: false, code: REMOTE_TEST_ERROR.INVALID_SPEC, error: 'Invalid event' }
    }

    const normalized = {
      schemaVersion: evt.schemaVersion === undefined ? REMOTE_TEST_SCHEMA_VERSION : evt.schemaVersion,
      taskId: evt.taskId === undefined ? task.taskId : evt.taskId,
      attempt: evt.attempt === undefined ? task.attempt : evt.attempt,
      seq: evt.seq,
      timestamp: evt.timestamp === undefined ? toIso(clock()) : evt.timestamp,
      stage: evt.stage,
      reason: evt.reason === undefined ? '' : evt.reason,
      nextAction: evt.nextAction === undefined ? '' : evt.nextAction,
    }
    if (evt.detail && typeof evt.detail === 'object' && !Array.isArray(evt.detail)) {
      normalized.detail = cloneJson(evt.detail)
    }

    const checked = validateEvent(normalized)
    if (!checked.ok) {
      return { ok: false, code: checked.code, error: checked.error }
    }

    const wasTerminal = TERMINAL_EXEC_STATES.has(task.status.exec)
    const prevCount = task.events.length
    const merged = mergeEventStream(task.events, [normalized], { terminalConfirmed: wasTerminal })
    task.events = merged.events
    task.lastSeq = merged.lastSeq
    task.gaps = merged.gaps

    const inserted = merged.events.length > prevCount
    const nowMs = clock()

    // 终态锁定：已确认终态后，绝不让迟到事件（无论非终态还是冲突终态）覆盖已确认状态与结论
    if (inserted && !wasTerminal) {
      const latest = merged.events[merged.events.length - 1]
      if (latest && VALID_EXEC_STATES.has(latest.stage)) {
        task.status.exec = latest.stage
        if (TERMINAL_EXEC_STATES.has(latest.stage)) {
          task.endedAt = task.endedAt || nowMs
          if (latest.stage === EXEC_STATE.FINISHED) {
            if (task.status.evidence === EVIDENCE_STATE.NONE) {
              task.status.evidence = EVIDENCE_STATE.PENDING_COLLECT
            }
          } else if (task.status.verdict === VERDICT_STATE.PENDING) {
            task.status.verdict = VERDICT_STATE.NOT_RUN
          }
        }
      } else if (latest && latest.stage === EVIDENCE_STATE.SEALING && task.status.evidence === EVIDENCE_STATE.NONE) {
        task.status.evidence = EVIDENCE_STATE.SEALING
      }

      const evState = normalized.detail?.evidenceState
      if (
        typeof evState === 'string'
        && VALID_EVIDENCE_STATES.has(evState)
        && evState !== EVIDENCE_STATE.VERIFIED
        && task.status.evidence !== EVIDENCE_STATE.VERIFIED
      ) {
        task.status.evidence = evState
      }
    }

    if (inserted) {
      task.updatedAt = nowMs
      persistTask(task)
    }

    return {
      ok: true,
      taskId: task.taskId,
      accepted: inserted,
      lastSeq: task.lastSeq,
      gaps: cloneJson(task.gaps),
      ignoredLateTerminal: merged.ignoredLateTerminal,
      status: statusView(task.status),
    }
  }

  function setConnectionState(deviceId, connState) {
    const cleanDevice = cleanStr(deviceId)
    if (!VALID_CONN_STATES.has(connState)) {
      throw new RemoteTestError(`Invalid connection state: ${String(connState)}`, REMOTE_TEST_ERROR.INVALID_SPEC)
    }
    const nowMs = clock()
    const updatedTaskIds = []
    for (const task of tasks.values()) {
      if (task.spec.deviceId !== cleanDevice) continue
      // PRD R17：连接断开只更新活跃任务的 conn 维度，绝不中断或失败正在执行的任务
      if (TERMINAL_EXEC_STATES.has(task.status.exec)) continue
      if (task.status.conn !== connState) {
        task.status.conn = connState
        task.updatedAt = nowMs
        persistTask(task)
        updatedTaskIds.push(task.taskId)
      }
    }
    return { deviceId: cleanDevice, conn: connState, updatedTaskIds }
  }

  async function collect({ taskId, evidenceIds } = {}) {
    const task = resolveTask(taskId)
    if (!task) {
      throw new RemoteTestError(`task not found: ${cleanStr(taskId)}`, REMOTE_TEST_ERROR.TASK_NOT_FOUND)
    }

    const errors = []

    // 1. 加载或拉取 manifest 并校验
    if (!task.manifest) {
      let rawManifest = null
      if (typeof evidenceFetcher?.fetchManifest === 'function') {
        try {
          rawManifest = await evidenceFetcher.fetchManifest({
            taskId: task.taskId,
            remoteTaskId: task.remoteTaskId,
            deviceId: task.spec.deviceId,
            attempt: task.attempt,
          })
        } catch (err) {
          errors.push({
            evidenceId: null,
            relPath: 'manifest.json',
            code: err?.code || REMOTE_TEST_ERROR.EVIDENCE_MISSING,
            error: errText(err),
          })
        }
      } else {
        errors.push({
          evidenceId: null,
          relPath: 'manifest.json',
          code: REMOTE_TEST_ERROR.EVIDENCE_MISSING,
          error: 'evidenceFetcher.fetchManifest is not configured',
        })
      }

      const parsedManifest = parseJsonMaybe(rawManifest)
      if (parsedManifest !== null) {
        const checked = validateEvidenceManifest(parsedManifest)
        const taskBound = checked.ok
          && checked.value.attempt === task.attempt
          && checked.value.deviceId === task.spec.deviceId
          && (
            checked.value.taskId === task.taskId
            || (task.remoteTaskId !== null && checked.value.taskId === task.remoteTaskId)
          )
        if (!checked.ok || !taskBound) {
          errors.push({
            evidenceId: null,
            relPath: 'manifest.json',
            code: checked.ok ? REMOTE_TEST_ERROR.INVALID_SPEC : checked.code,
            error: checked.ok ? 'manifest identity does not match task' : checked.error,
          })
        } else {
          Object.assign(task, { manifest: checked.value })
        }
      } else if (errors.length === 0) {
        errors.push({
          evidenceId: null,
          relPath: 'manifest.json',
          code: REMOTE_TEST_ERROR.EVIDENCE_MISSING,
          error: 'manifest missing or invalid JSON',
        })
      }
    }

    const finalFiles = Array.isArray(task.manifest?.files)
      ? task.manifest.files.filter((f) => f.role === EVIDENCE_ROLE.FINAL)
      : []
    const finalById = new Map(finalFiles.map((f) => [f.id, f]))
    const nonFinalIds = new Set(
      (Array.isArray(task.manifest?.files) ? task.manifest.files : [])
        .filter((f) => f.role !== EVIDENCE_ROLE.FINAL)
        .map((f) => f.id),
    )

    // 2. 确定本次需要拉取的 final 文件（支持按 evidenceIds 靶向补拉，绝不拉取非 final 文件）
    const targets = []
    const queuedTargetIds = new Set()
    if (task.manifest) {
      if (Array.isArray(evidenceIds)) {
        for (const reqId of evidenceIds) {
          const cleanId = cleanStr(reqId)
          if (cleanId === '') continue
          if (nonFinalIds.has(cleanId)) {
            errors.push({
              evidenceId: cleanId,
              relPath: '',
              code: REMOTE_TEST_ERROR.INVALID_SPEC,
              error: `evidence ${cleanId} is not a final artifact`,
            })
            continue
          }
          const entry = finalById.get(cleanId)
          if (!entry) {
            errors.push({
              evidenceId: cleanId,
              relPath: '',
              code: REMOTE_TEST_ERROR.EVIDENCE_MISSING,
              error: `evidence ${cleanId} not found in manifest`,
            })
            continue
          }
          if (resolveVerifiedArchiveFile(task, cleanId) !== null) continue
          if (!queuedTargetIds.has(cleanId)) {
            queuedTargetIds.add(cleanId)
            targets.push(entry)
          }
        }
      } else {
        for (const entry of finalFiles) {
          if (resolveVerifiedArchiveFile(task, entry.id) !== null) continue
          if (!queuedTargetIds.has(entry.id)) {
            queuedTargetIds.add(entry.id)
            targets.push(entry)
          }
        }
      }
    }

    // 3. 逐文件拉取 -> 写临时文件 -> 校验 SHA-256 与字节数 -> 原子提交
    if (targets.length > 0) {
      task.status.evidence = EVIDENCE_STATE.TRANSFERRING
      fs.mkdirSync(task.archiveDir, { recursive: true })
    }

    for (const file of targets) {
      if (typeof evidenceFetcher?.fetchFile !== 'function') {
        errors.push({
          evidenceId: file.id,
          relPath: file.relPath,
          code: REMOTE_TEST_ERROR.EVIDENCE_MISSING,
          error: 'evidenceFetcher.fetchFile is not configured',
        })
        continue
      }

      let rawData
      try {
        rawData = await evidenceFetcher.fetchFile({
          taskId: task.taskId,
          remoteTaskId: task.remoteTaskId,
          deviceId: task.spec.deviceId,
          attempt: task.attempt,
          file: cloneJson(file),
        })
      } catch (err) {
        errors.push({
          evidenceId: file.id,
          relPath: file.relPath,
          code: err?.code || REMOTE_TEST_ERROR.EVIDENCE_MISSING,
          error: errText(err),
        })
        continue
      }

      const buf = normalizeBytes(rawData)
      if (!buf) {
        errors.push({
          evidenceId: file.id,
          relPath: file.relPath,
          code: REMOTE_TEST_ERROR.EVIDENCE_MISSING,
          error: `empty or unsupported payload for ${file.id}`,
        })
        continue
      }

      const fileName = `${safeDestName(file.id)}-${safeDestName(file.relPath)}`
      const finalPath = path.resolve(task.archiveDir, fileName)
      if (!isInside(path.resolve(task.archiveDir), finalPath)) {
        errors.push({
          evidenceId: file.id,
          relPath: file.relPath,
          code: REMOTE_TEST_ERROR.INVALID_SPEC,
          error: `unsafe destination path for ${file.id}`,
        })
        continue
      }

      const tmpPath = path.join(
        task.archiveDir,
        `.tmp-${process.pid}-${randomBytes(6).toString('hex')}.part`,
      )
      try {
        fs.writeFileSync(tmpPath, buf)
      } catch (err) {
        try {
          fs.rmSync(tmpPath, { force: true })
        } catch {
          /* ignore */
        }
        errors.push({
          evidenceId: file.id,
          relPath: file.relPath,
          code: REMOTE_TEST_ERROR.EVIDENCE_MISSING,
          error: errText(err),
        })
        continue
      }

      const actualSha256 = sha256Buffer(buf)
      if (actualSha256 !== file.sha256.toLowerCase() || buf.length !== file.bytes) {
        try {
          fs.rmSync(tmpPath, { force: true })
        } catch {
          /* ignore */
        }
        errors.push({
          evidenceId: file.id,
          relPath: file.relPath,
          code: REMOTE_TEST_ERROR.HASH_MISMATCH,
          error: `hash or size mismatch for ${file.id}: expected ${file.sha256} (${file.bytes}B), got ${actualSha256} (${buf.length}B)`,
          expectedSha256: file.sha256.toLowerCase(),
          actualSha256,
          expectedBytes: file.bytes,
          actualBytes: buf.length,
        })
        continue
      }

      try {
        fs.renameSync(tmpPath, finalPath)
      } catch (err) {
        try {
          fs.rmSync(tmpPath, { force: true })
        } catch {
          /* ignore */
        }
        errors.push({
          evidenceId: file.id,
          relPath: file.relPath,
          code: REMOTE_TEST_ERROR.EVIDENCE_MISSING,
          error: `atomic commit failed for ${file.id}: ${errText(err)}`,
        })
        continue
      }

      task.collected[file.id] = {
        id: file.id,
        relPath: file.relPath,
        fileName,
        bytes: buf.length,
        mediaType: file.mediaType,
        sha256: actualSha256,
        role: file.role,
        verifiedAt: clock(),
      }
    }

    // 4. 加载/校验 report.json（优先使用清单中已通过 SHA-256 校验落盘的 report.json）
    const reportManifestEntry = finalFiles.find((f) => f.relPath.toLowerCase() === 'report.json')
    if (reportManifestEntry) {
      const verifiedReportFile = resolveVerifiedArchiveFile(task, reportManifestEntry.id)
      if (verifiedReportFile) {
        try {
          const parsedReport = JSON.parse(fs.readFileSync(verifiedReportFile.filePath, 'utf8'))
          const reportCheck = validateReport(parsedReport)
          if (reportCheck.ok) {
            task.report = parsedReport
          } else {
            errors.push({
              evidenceId: reportManifestEntry.id,
              relPath: reportManifestEntry.relPath,
              code: reportCheck.code,
              error: `invalid report.json: ${reportCheck.error}`,
            })
          }
        } catch (err) {
          errors.push({
            evidenceId: reportManifestEntry.id,
            relPath: reportManifestEntry.relPath,
            code: REMOTE_TEST_ERROR.INVALID_SPEC,
            error: `invalid report.json: ${errText(err)}`,
          })
        }
      }
    } else if (!task.report && typeof evidenceFetcher?.fetchReport === 'function') {
      try {
        const rawReport = await evidenceFetcher.fetchReport({
          taskId: task.taskId,
          remoteTaskId: task.remoteTaskId,
          deviceId: task.spec.deviceId,
          attempt: task.attempt,
        })
        const parsedReport = parseJsonMaybe(rawReport)
        const reportCheck = validateReport(parsedReport)
        if (parsedReport && reportCheck.ok) {
          Object.assign(task, { report: parsedReport })
        } else {
          errors.push({
            evidenceId: null,
            relPath: 'report.json',
            code: reportCheck.code,
            error: `invalid report.json: ${reportCheck.error}`,
          })
        }
      } catch (err) {
        errors.push({
          evidenceId: null,
          relPath: 'report.json',
          code: err?.code || REMOTE_TEST_ERROR.EVIDENCE_MISSING,
          error: errText(err),
        })
      }
    }

    // 5. 仅基于已验证落盘的 evidence ID 集合运行 evaluateVerdict
    const verifiedIds = finalFiles
      .filter((f) => resolveVerifiedArchiveFile(task, f.id) !== null)
      .map((f) => f.id)

    const verdictDetail = evaluateVerdict({
      report: task.report,
      manifest: task.manifest,
      expectedPackageSha256: task.spec.package.sha256,
      actualPackageSha256: task.manifest?.packageSha256,
      expectedVersion: task.spec.package.version,
      actualVersion: task.report?.actualVersion,
      required: task.spec.required,
      collectedIds: verifiedIds,
    })

    const missing = finalFiles
      .filter((f) => !verifiedIds.includes(f.id))
      .map((f) => ({
        id: f.id,
        relPath: f.relPath,
        bytes: f.bytes,
        sha256: f.sha256,
      }))

    const collected = verifiedIds
      .map((id) => collectedItemView(task.collected[id]))
      .filter(Boolean)

    task.verdictDetail = verdictDetail
    task.status.evidence = (
      task.manifest !== null
      && missing.length === 0
      && errors.length === 0
      && verdictDetail.missingRequired.length === 0
    )
      ? EVIDENCE_STATE.VERIFIED
      : EVIDENCE_STATE.INCOMPLETE
    task.status.verdict = verdictDetail.verdict
    task.updatedAt = clock()
    persistTask(task)

    auditRecord('remote_test.collected', {
      taskId: task.taskId,
      attempt: task.attempt,
      verdict: verdictDetail.verdict,
      collectedCount: collected.length,
      missingCount: missing.length,
      errorCount: errors.length,
    })

    return {
      taskId: task.taskId,
      attempt: task.attempt,
      verdict: verdictDetail.verdict,
      verdictDetail: verdictDetailView(verdictDetail),
      collected,
      missing,
      errors,
      archiveDir: task.archiveDir,
    }
  }

  async function cancel({ taskId, reason = '' } = {}) {
    const task = resolveTask(taskId)
    if (!task) {
      throw new RemoteTestError(`task not found: ${cleanStr(taskId)}`, REMOTE_TEST_ERROR.TASK_NOT_FOUND)
    }

    // 幂等保护：终态任务绝不修改 exec / verdict / endedAt
    if (TERMINAL_EXEC_STATES.has(task.status.exec)) {
      return {
        ...taskSnapshotView(task, 0, { includeEvents: true }),
        alreadyTerminal: true,
      }
    }

    const cleanReason = typeof reason === 'string' ? reason.slice(0, 500) : ''
    const startAt = clock()
    task.status.exec = EXEC_STATE.CANCELLING
    task.cancelReason = cleanReason
    const cancellingEvt = {
      schemaVersion: REMOTE_TEST_SCHEMA_VERSION,
      taskId: task.taskId,
      attempt: task.attempt,
      seq: task.lastSeq + 1,
      timestamp: toIso(startAt),
      stage: EXEC_STATE.CANCELLING,
      reason: cleanReason || 'cancel requested',
      nextAction: 'waiting for worker cancellation',
    }
    const mergedStart = mergeEventStream(task.events, [cancellingEvt], { terminalConfirmed: false })
    task.events = mergedStart.events
    task.lastSeq = mergedStart.lastSeq
    task.gaps = mergedStart.gaps
    task.updatedAt = startAt
    persistTask(task)

    let confirmCancelled = true
    if (typeof dispatcher?.cancel === 'function') {
      try {
        const cancelRes = await dispatcher.cancel({
          taskId: task.taskId,
          remoteTaskId: task.remoteTaskId,
          deviceId: task.spec.deviceId,
          reason: cleanReason,
        })
        if (cancelRes?.confirmed === false || cancelRes?.status === EXEC_STATE.CANCELLING) {
          confirmCancelled = false
        }
      } catch (err) {
        confirmCancelled = false
        emitLog('warn', 'remote test cancel hook failed; keeping cancelling state', {
          taskId: task.taskId,
          error: errText(err),
        })
      }
    }

    if (confirmCancelled && !TERMINAL_EXEC_STATES.has(task.status.exec)) {
      const doneAt = clock()
      task.status.exec = EXEC_STATE.CANCELLED
      task.endedAt = task.endedAt || doneAt
      if (task.status.verdict === VERDICT_STATE.PENDING) {
        task.status.verdict = VERDICT_STATE.NOT_RUN
      }
      const cancelledEvt = {
        schemaVersion: REMOTE_TEST_SCHEMA_VERSION,
        taskId: task.taskId,
        attempt: task.attempt,
        seq: task.lastSeq + 1,
        timestamp: toIso(doneAt),
        stage: EXEC_STATE.CANCELLED,
        reason: cleanReason || 'cancelled',
        nextAction: '',
      }
      const mergedDone = mergeEventStream(task.events, [cancelledEvt], { terminalConfirmed: false })
      task.events = mergedDone.events
      task.lastSeq = mergedDone.lastSeq
      task.gaps = mergedDone.gaps
      task.updatedAt = doneAt
      persistTask(task)
    }

    auditRecord('remote_test.cancelled', {
      taskId: task.taskId,
      remoteTaskId: task.remoteTaskId,
      deviceId: task.spec.deviceId,
      reason: cleanReason,
      exec: task.status.exec,
    })

    return {
      ...taskSnapshotView(task, 0, { includeEvents: true }),
      alreadyTerminal: false,
    }
  }

  function retest({ taskId } = {}) {
    const prev = resolveTask(taskId)
    if (!prev) {
      throw new RemoteTestError(`task not found: ${cleanStr(taskId)}`, REMOTE_TEST_ERROR.TASK_NOT_FOUND)
    }
    const prevPreview = previews.get(prev.previewId)
    const nextSpec = {
      schemaVersion: prev.spec.schemaVersion,
      deviceId: prev.spec.deviceId,
      project: prev.spec.project,
      agent: prev.spec.agent,
      target: prev.spec.target,
      candidateSha: prev.spec.candidateSha,
      package: cloneJson(prev.spec.package),
      goal: prev.spec.goal,
      template: prev.spec.template,
      fixture: prev.spec.fixture,
      criteria: [...prev.spec.criteria],
      required: [...prev.spec.required],
      timeoutSeconds: prev.spec.timeoutSeconds,
      attempt: numOr(prev.attempt, 1) + 1,
      parentTaskId: prev.taskId,
    }
    if (prevPreview?.packagePath && fs.existsSync(prevPreview.packagePath)) {
      nextSpec.packagePath = prevPreview.packagePath
    }
    return preview(nextSpec)
  }

  function listPreviews() {
    return [...previews.values()]
      .sort((a, b) => (b.createdAt - a.createdAt) || (a.previewId < b.previewId ? -1 : 1))
      .map(previewView)
  }

  function listTasks() {
    return [...tasks.values()]
      .sort((a, b) => (b.createdAt - a.createdAt) || (a.taskId < b.taskId ? -1 : 1))
      .map((t) => taskSnapshotView(t, 0, { includeEvents: false }))
  }

  function getPreview(previewId) {
    const rec = previews.get(cleanStr(previewId))
    return rec ? previewView(rec) : null
  }

  function getEvidenceFile(taskId, evidenceId) {
    const task = resolveTask(taskId)
    if (!task) return null
    return resolveVerifiedArchiveFile(task, evidenceId)
  }

  loadFromDisk()

  return {
    baseDir,
    pulls,
    preview,
    approvePreview,
    rejectPreview,
    start,
    get,
    ingestEvent,
    setConnectionState,
    collect,
    cancel,
    retest,
    listPreviews,
    listTasks,
    getPreview,
    getEvidenceFile,
  }
}
