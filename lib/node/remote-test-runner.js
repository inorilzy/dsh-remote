/**
 * Worker-side isolated remote test runner and evidence sealer (M1).
 *
 * Responsibilities:
 *   1. Allocate per-run isolated workspace under <stateDir>/test-runs/<safeTaskId>/attempt-<attempt>/
 *      with separate dsh-home/, profile/, work/, evidence/, and tmp/ directories.
 *   2. Precheck spec, target support, and verified DSH_TEST_TARBALL SHA-256/bytes
 *      (stopping immediately with PACKAGE_MISMATCH, never repacking).
 *   3. Build sanitized isolated environment stripping sensitive host env vars.
 *   4. Emit monotonic seq events, support AbortSignal cancellation, sanitize run.txt,
 *      and seal report.json + run.txt + evidence/** into a validated manifest.json
 *      (excluding manifest.json itself), even on pre-launch failure or mid-run abort.
 *   5. Provide path-confined artifact/manifest readers and expired-run cleanup.
 */
import { createHash, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import {
  EXEC_STATE,
  EVIDENCE_ROLE,
  REMOTE_TEST_ERROR,
  REMOTE_TEST_SCHEMA_VERSION,
  REMOTE_TEST_TARGETS,
  TERMINAL_EXEC_STATES,
  validateEvidenceManifest,
  validateReport,
  validateTestSpec,
} from '../remote-test-contract.js'
import { isAbsolutePath, isInside, normalizePath } from '../glob.js'
import { isDenied } from './exec.js'

const DEFAULT_MAX_AGE_MS = 24 * 60 * 60 * 1000
const TEST_RUNS_DIRNAME = 'test-runs'
const HASH_CHUNK_BYTES = 1024 * 1024
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/
const WINDOWS_RESERVED_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i

const SENSITIVE_ENV_KEY_RE = /(?:token|secret|password|passwd|key|cookie|auth|credential|private|pair)/i
const OVERRIDDEN_ENV_KEYS = new Set([
  'DSH_HOME',
  'DSH_PROFILE',
  'DSH_PROFILE_DIR',
  'DSH_TEST_TARBALL',
  'DSH_TEST_WORK_DIR',
  'DSH_TEST_EVIDENCE_DIR',
  'DSH_TEST_UI_SCREENSHOT',
  'DSH_TEST_REVIEW_SCREENSHOT',
  'DSH_TEST_BOARD_SCREENSHOT',
  'DSH_TEST_COMPLETE_SCREENSHOT',
  'DSH_TEST_TASK_ID',
  'DSH_TEST_ATTEMPT',
  'TMP',
  'TEMP',
  'TMPDIR',
])
const SAFE_SYSTEM_ENV_KEYS = new Set([
  'PATH',
  'PATHEXT',
  'SYSTEMROOT',
  'WINDIR',
  'COMSPEC',
  'OS',
  'SYSTEMDRIVE',
  'PROGRAMFILES',
  'PROGRAMFILES(X86)',
  'PROGRAMDATA',
  'COMMONPROGRAMFILES',
  'COMMONPROGRAMFILES(X86)',
  'PROCESSOR_ARCHITECTURE',
  'NUMBER_OF_PROCESSORS',
  'HOME',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'APPDATA',
  'LOCALAPPDATA',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TZ',
  'TERM',
  'NO_COLOR',
  'FORCE_COLOR',
  'NODE_OPTIONS',
  'DSH_TEST_BIN',
  'DSH_TEST_CHROME',
  'DSH_TEST_PUPPETEER',
])

const MEDIA_TYPES = Object.freeze({
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.json': 'application/json',
  '.txt': 'text/plain',
  '.log': 'text/plain',
  '.md': 'text/markdown',
  '.html': 'text/html',
  '.htm': 'text/html',
  '.csv': 'text/csv',
  '.pdf': 'application/pdf',
})

const REDACT_PATTERNS = [
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED:PRIVATE_KEY]'],
  [/dshra1:\/\/[A-Za-z0-9._~+/=-]+/gi, '[REDACTED:PAIR_CODE]'],
  [/Bearer\s+[A-Za-z0-9._~+/=-]{6,}/gi, 'Bearer [REDACTED]'],
  [/\b(?:nt|invt)_[A-Za-z0-9_-]{6,}/g, '[REDACTED:TOKEN]'],
  [/\b(?:sk-[A-Za-z0-9_-]{8,}|(?:sk|ghp|gho|github_pat)_[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16})\b/g, '[REDACTED:TOKEN]'],
  [/:\/\/[^/\s:@]+:[^/\s@]+@/g, '://***:***@'],
  [
    /(\b[A-Za-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|apikey|private[_-]?key|cookie|credential|authorization)[A-Za-z0-9_.-]*\s*[=:]\s*)([^\r\n]+)/gi,
    '$1[REDACTED]',
  ],
]

function realpathNative(p) {
  return typeof fs.realpathSync.native === 'function' ? fs.realpathSync.native(p) : fs.realpathSync(p)
}

function hashFileSync(filePath) {
  const fd = fs.openSync(filePath, 'r')
  try {
    const hash = createHash('sha256')
    const buf = Buffer.allocUnsafe(HASH_CHUNK_BYTES)
    let offset = 0
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, offset)
      if (n === 0) break
      hash.update(buf.subarray(0, n))
      offset += n
    }
    return hash.digest('hex')
  } finally {
    fs.closeSync(fd)
  }
}

function detectMediaType(relPath) {
  const ext = path.posix.extname(relPath).toLowerCase()
  return MEDIA_TYPES[ext] ?? 'application/octet-stream'
}

function isSafeRelativePath(relPath) {
  if (typeof relPath !== 'string' || relPath.trim() === '') return false
  if (/[:\0]/.test(relPath)) return false
  if (relPath.startsWith('/') || relPath.startsWith('\\')) return false
  const parts = relPath.split(/[\\/]/)
  return parts.length > 0 && parts.every((part) => part !== '' && part !== '.' && part !== '..' && !/[. ]$/.test(part))
}

/**
 * Convert a taskId into a single cross-platform safe directory name.
 * Clean IDs (e.g. `job-41`) are preserved verbatim; unsafe or colliding IDs
 * are cleaned and suffixed with an 8-hex SHA-256 fingerprint.
 */
export function sanitizeTaskId(taskId) {
  const raw = typeof taskId === 'string' ? taskId.trim() : ''
  if (
    raw !== ''
    && raw.length <= 64
    && SAFE_SEGMENT_RE.test(raw)
    && raw !== '.'
    && raw !== '..'
    && !raw.includes('..')
    && !/[. ]$/.test(raw)
    && !WINDOWS_RESERVED_RE.test(raw)
  ) {
    return raw
  }
  const digest = createHash('sha256').update(raw || 'task', 'utf8').digest('hex').slice(0, 8)
  const cleaned = raw
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/\.{2,}/g, '-')
    .replace(/^[^A-Za-z0-9]+/, '')
    .replace(/[^A-Za-z0-9]+$/, '')
  const prefix = cleaned === '' || WINDOWS_RESERVED_RE.test(cleaned) ? 'task' : cleaned.slice(0, 48)
  return `${prefix}-${digest}`
}

/**
 * Redact bearer tokens, nt_/invt_ tokens, dshra1:// pairing codes, PEM private keys,
 * URL credentials, key=value secrets, and optional stripped host secret values.
 */
export function sanitizeRunLog(text, { extraSecrets = [] } = {}) {
  let out = typeof text === 'string' ? text : String(text ?? '')
  for (const [re, replacement] of REDACT_PATTERNS) {
    out = out.replace(re, replacement)
  }
  for (const secret of extraSecrets) {
    if (typeof secret !== 'string' || secret.length < 6) continue
    if (out.includes(secret)) out = out.split(secret).join('[REDACTED:ENV]')
  }
  return out
}

function buildIsolatedEnvInternal({ runPaths, spec, tarballPath, baseEnv = process.env }) {
  const env = {}
  const strippedSecretValues = []
  const source = baseEnv && typeof baseEnv === 'object' ? baseEnv : {}

  for (const [key, value] of Object.entries(source)) {
    if (value === undefined || value === null) continue
    const upper = key.toUpperCase()
    const strVal = String(value)
    if (OVERRIDDEN_ENV_KEYS.has(upper)) continue
    if (SENSITIVE_ENV_KEY_RE.test(key) && !SAFE_SYSTEM_ENV_KEYS.has(upper)) {
      if (strVal.length >= 6) strippedSecretValues.push(strVal)
      continue
    }
    env[key] = strVal
  }

  const resolvedTarball = typeof tarballPath === 'string' && tarballPath.trim() !== ''
    ? path.resolve(tarballPath)
    : ''

  env.DSH_HOME = runPaths.dshHome
  env.DSH_PROFILE_DIR = runPaths.profileDir
  env.TMP = runPaths.tmpDir
  env.TEMP = runPaths.tmpDir
  env.TMPDIR = runPaths.tmpDir
  env.DSH_TEST_TARBALL = resolvedTarball
  env.DSH_TEST_WORK_DIR = runPaths.workDir
  env.DSH_TEST_EVIDENCE_DIR = runPaths.evidenceDir
  env.DSH_TEST_UI_SCREENSHOT = path.join(runPaths.evidenceDir, '01-settings.png')
  env.DSH_TEST_REVIEW_SCREENSHOT = path.join(runPaths.evidenceDir, '02-review.png')
  env.DSH_TEST_BOARD_SCREENSHOT = path.join(runPaths.evidenceDir, '03-running.png')
  env.DSH_TEST_COMPLETE_SCREENSHOT = path.join(runPaths.evidenceDir, '04-complete.png')
  env.DSH_TEST_TASK_ID = String(spec?.taskId ?? '')
  env.DSH_TEST_ATTEMPT = String(spec?.attempt ?? 1)

  return { env, strippedSecretValues }
}

/**
 * Construct an isolated environment for a test run, stripping sensitive host
 * credentials while injecting per-run DSH_HOME and DSH_TEST_* variables.
 */
export function buildIsolatedEnv({ runPaths, spec, tarballPath, baseEnv = process.env } = {}) {
  return buildIsolatedEnvInternal({ runPaths, spec, tarballPath, baseEnv }).env
}

function isExecutorCallable(exec) {
  return typeof exec === 'function' || (Boolean(exec) && typeof exec.run === 'function')
}

function supportsDesktopExecutor(exec) {
  if (!exec) return false
  if (exec.supportsDesktop === true || exec.target === REMOTE_TEST_TARGETS.WINDOWS_DESKTOP) return true
  if (Array.isArray(exec.targets) && exec.targets.includes(REMOTE_TEST_TARGETS.WINDOWS_DESKTOP)) return true
  return false
}

function resolveActiveExecutor({ target, executor, desktopExecutor, defaultExecutor, defaultDesktopExecutor }) {
  if (target === REMOTE_TEST_TARGETS.WINDOWS_DESKTOP) {
    if (isExecutorCallable(desktopExecutor)) return desktopExecutor
    if (isExecutorCallable(defaultDesktopExecutor)) return defaultDesktopExecutor
    if (isExecutorCallable(executor) && supportsDesktopExecutor(executor)) return executor
    if (isExecutorCallable(defaultExecutor) && supportsDesktopExecutor(defaultExecutor)) return defaultExecutor
    return null
  }
  if (isExecutorCallable(executor)) return executor
  if (isExecutorCallable(defaultExecutor)) return defaultExecutor
  return null
}

function normalizeEvidenceMeta(execResult) {
  const byRelPath = new Map()
  const put = (rawPath, meta) => {
    if (typeof rawPath !== 'string' || rawPath.trim() === '') return
    const cleaned = rawPath.replaceAll('\\', '/').replace(/^\/+/, '')
    const rel = cleaned.startsWith('evidence/') ? cleaned : `evidence/${cleaned}`
    const prev = byRelPath.get(rel.toLowerCase()) ?? {}
    byRelPath.set(rel.toLowerCase(), { ...prev, ...meta })
  }

  if (Array.isArray(execResult?.evidence)) {
    for (const item of execResult.evidence) {
      if (!item || typeof item !== 'object') continue
      const p = item.relPath ?? item.path ?? item.file
      put(p, {
        ...(typeof item.id === 'string' && item.id.trim() !== '' ? { id: item.id.trim() } : {}),
        ...(item.role === EVIDENCE_ROLE.DIAGNOSTIC || item.role === EVIDENCE_ROLE.FINAL ? { role: item.role } : {}),
        ...(typeof item.mediaType === 'string' && item.mediaType.trim() !== '' ? { mediaType: item.mediaType.trim() } : {}),
      })
    }
  } else if (execResult?.evidence && typeof execResult.evidence === 'object') {
    for (const [k, v] of Object.entries(execResult.evidence)) {
      if (typeof v === 'string') {
        put(k, v === EVIDENCE_ROLE.DIAGNOSTIC || v === EVIDENCE_ROLE.FINAL ? { role: v } : {})
      } else if (v && typeof v === 'object') {
        put(k, {
          ...(typeof v.id === 'string' && v.id.trim() !== '' ? { id: v.id.trim() } : {}),
          ...(v.role === EVIDENCE_ROLE.DIAGNOSTIC || v.role === EVIDENCE_ROLE.FINAL ? { role: v.role } : {}),
          ...(typeof v.mediaType === 'string' && v.mediaType.trim() !== '' ? { mediaType: v.mediaType.trim() } : {}),
        })
      }
    }
  }

  if (execResult?.evidenceRoles && typeof execResult.evidenceRoles === 'object') {
    for (const [k, role] of Object.entries(execResult.evidenceRoles)) {
      if (role === EVIDENCE_ROLE.DIAGNOSTIC || role === EVIDENCE_ROLE.FINAL) {
        put(k, { role })
      }
    }
  }

  return byRelPath
}

function normalizeResults(rawResults) {
  if (!Array.isArray(rawResults)) return []
  const out = []
  for (let i = 0; i < rawResults.length; i += 1) {
    const row = rawResults[i]
    if (!row || typeof row !== 'object') continue
    const criterionId = typeof row.criterionId === 'string' && row.criterionId.trim() !== ''
      ? row.criterionId.trim()
      : `criterion-${i + 1}`
    const status = ['PASS', 'FAIL', 'NOT_RUN'].includes(row.status) ? row.status : 'NOT_RUN'
    const stringifyField = (v) => {
      if (typeof v === 'string') return v
      if (v === undefined || v === null) return ''
      try {
        return JSON.stringify(v)
      } catch {
        return String(v)
      }
    }
    const evidenceIds = Array.isArray(row.evidenceIds)
      ? row.evidenceIds.filter((id) => typeof id === 'string' && id.trim() !== '')
      : []
    out.push({
      criterionId,
      action: stringifyField(row.action),
      expected: stringifyField(row.expected),
      observed: stringifyField(row.observed),
      status,
      evidenceIds,
    })
  }
  return out
}

function deriveCounts(results, rawCounts, fallbackNotRun = 0) {
  const keys = ['executed', 'skipped', 'passed', 'failed', 'notRun']
  if (
    rawCounts
    && typeof rawCounts === 'object'
    && keys.every((k) => Number.isSafeInteger(rawCounts[k]) && rawCounts[k] >= 0)
  ) {
    return {
      executed: rawCounts.executed,
      skipped: rawCounts.skipped,
      passed: rawCounts.passed,
      failed: rawCounts.failed,
      notRun: rawCounts.notRun,
    }
  }
  let passed = 0
  let failed = 0
  let notRun = 0
  for (const row of results) {
    if (row.status === 'PASS') passed += 1
    else if (row.status === 'FAIL') failed += 1
    else notRun += 1
  }
  if (results.length === 0 && fallbackNotRun > 0) notRun = fallbackNotRun
  const skipped = Number.isSafeInteger(rawCounts?.skipped) && rawCounts.skipped >= 0 ? rawCounts.skipped : 0
  return {
    executed: passed + failed,
    skipped,
    passed,
    failed,
    notRun,
  }
}

function scanEvidenceFiles(evidenceDir, runDir) {
  if (!fs.existsSync(evidenceDir)) return []
  const found = []
  const stack = [evidenceDir]
  while (stack.length > 0) {
    const dir = stack.pop()
    let entries
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
    } catch {
      continue
    }
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const abs = path.join(dir, entry.name)
      if (entry.isDirectory()) {
        stack.push(abs)
        continue
      }
      if (!entry.isFile()) continue
      const rel = path.relative(runDir, abs).replaceAll('\\', '/')
      if (!isSafeRelativePath(rel) || rel.toLowerCase() === 'manifest.json') continue
      found.push({ abs, relPath: rel })
    }
  }
  found.sort((a, b) => a.relPath.localeCompare(b.relPath))
  return found
}

function writeAtomicJson(targetPath, data) {
  const dir = path.dirname(targetPath)
  const tmpPath = path.join(dir, `.${path.basename(targetPath)}.${randomUUID()}.tmp`)
  fs.writeFileSync(tmpPath, `${JSON.stringify(data, null, 2)}\n`, 'utf8')
  fs.renameSync(tmpPath, targetPath)
}

function makeUniqueFileId(relPath, preferredId, usedIds) {
  let candidate = preferredId
  if (!candidate) {
    if (relPath === 'report.json') candidate = 'report'
    else if (relPath === 'run.txt') candidate = 'run-log'
    else {
      const base = path.posix.basename(relPath)
      const stem = base.replace(/\.[^.]+$/, '')
      candidate = stem || relPath.replace(/[^A-Za-z0-9._-]+/g, '-')
      if (usedIds.has(candidate)) {
        const relStem = relPath.replace(/^evidence\//, '').replace(/\.[^.]+$/, '').replace(/[^A-Za-z0-9._-]+/g, '-')
        candidate = relStem || candidate
      }
    }
  }
  let id = candidate
  let suffix = 2
  while (usedIds.has(id)) {
    id = `${candidate}-${suffix}`
    suffix += 1
  }
  usedIds.add(id)
  return id
}

function createLogSink(logger) {
  return (level, msg, extra) => {
    try {
      if (typeof logger === 'function') {
        logger(level, msg, extra)
        return
      }
      if (logger && typeof logger[level] === 'function') {
        logger[level](msg, extra)
      }
    } catch {
      /* logging must never break test execution or sealing */
    }
  }
}

export function createRemoteTestRunner({
  stateDir,
  roots = [],
  denyPaths = [],
  caseInsensitive = process.platform === 'win32',
  logger,
  defaultExecutor,
  desktopExecutor: defaultDesktopExecutor,
  now,
} = {}) {
  if (typeof stateDir !== 'string' || stateDir.trim() === '') {
    throw new TypeError('stateDir must be a non-empty string')
  }
  const resolvedStateDir = path.resolve(stateDir)
  const testRunsRoot = path.join(resolvedStateDir, TEST_RUNS_DIRNAME)
  const effectiveRoots = Array.isArray(roots) ? roots.filter((r) => typeof r === 'string' && r.trim() !== '') : []
  const effectiveDenyPaths = Array.isArray(denyPaths) ? denyPaths.filter((p) => typeof p === 'string' && p.trim() !== '') : []
  const hasCustomNow = typeof now === 'function'
  const clockMs = () => {
    const value = hasCustomNow ? now() : Date.now()
    return value instanceof Date ? value.getTime() : Number(value)
  }
  const isoNow = () => new Date(clockMs()).toISOString()
  const log = createLogSink(logger)
  const activeRunDirs = new Set()

  function resolveRunPaths(taskId, attempt) {
    if (typeof taskId !== 'string' || taskId.trim() === '') {
      throw new TypeError('taskId must be a non-empty string')
    }
    if (!Number.isSafeInteger(attempt) || attempt <= 0) {
      throw new RangeError('attempt must be a positive safe integer')
    }
    const safeTaskId = sanitizeTaskId(taskId)
    const runDir = path.join(testRunsRoot, safeTaskId, `attempt-${attempt}`)
    if (!isInside(testRunsRoot, runDir, { caseInsensitive })) {
      throw new Error(`isolated run directory escaped test-runs root: ${runDir}`)
    }
    return {
      safeTaskId,
      runDir,
      dshHome: path.join(runDir, 'dsh-home'),
      profileDir: path.join(runDir, 'profile'),
      workDir: path.join(runDir, 'work'),
      evidenceDir: path.join(runDir, 'evidence'),
      tmpDir: path.join(runDir, 'tmp'),
      reportPath: path.join(runDir, 'report.json'),
      runLogPath: path.join(runDir, 'run.txt'),
      manifestPath: path.join(runDir, 'manifest.json'),
    }
  }

  function ensureRunDirs(runPaths) {
    for (const dir of [
      runPaths.runDir,
      runPaths.dshHome,
      runPaths.profileDir,
      runPaths.workDir,
      runPaths.evidenceDir,
      runPaths.tmpDir,
    ]) {
      fs.mkdirSync(dir, { recursive: true })
    }
  }

  function precheck({ spec, tarballPath, executor, desktopExecutor } = {}) {
    const checked = validateTestSpec(spec)
    if (!checked.ok) {
      return {
        ok: false,
        code: checked.code,
        error: checked.error,
        actualPackageSha256: '',
        actualBytes: null,
      }
    }
    const validSpec = checked.value

    if (validSpec.target === REMOTE_TEST_TARGETS.WINDOWS_DESKTOP) {
      const desktopExec = resolveActiveExecutor({
        target: validSpec.target,
        executor,
        desktopExecutor,
        defaultExecutor,
        defaultDesktopExecutor,
      })
      if (!desktopExec) {
        return {
          ok: false,
          code: REMOTE_TEST_ERROR.UNSUPPORTED_TARGET,
          error: 'windows-desktop target requires an explicit desktop executor in M1',
          spec: validSpec,
          actualPackageSha256: '',
          actualBytes: null,
        }
      }
    }

    if (typeof tarballPath !== 'string' || tarballPath.trim() === '') {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
        error: 'DSH_TEST_TARBALL path is missing (repacking is forbidden)',
        spec: validSpec,
        expectedPackageSha256: validSpec.package.sha256,
        actualPackageSha256: '',
        expectedBytes: validSpec.package.bytes,
        actualBytes: null,
      }
    }

    if (!isAbsolutePath(tarballPath) && !path.isAbsolute(tarballPath)) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
        error: `DSH_TEST_TARBALL must be an absolute path: ${tarballPath}`,
        spec: validSpec,
        expectedPackageSha256: validSpec.package.sha256,
        actualPackageSha256: '',
        expectedBytes: validSpec.package.bytes,
        actualBytes: null,
      }
    }

    if (isDenied(tarballPath, effectiveDenyPaths, { caseInsensitive })) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
        error: `DSH_TEST_TARBALL is inside denyPaths: ${tarballPath}`,
        spec: validSpec,
        expectedPackageSha256: validSpec.package.sha256,
        actualPackageSha256: '',
        expectedBytes: validSpec.package.bytes,
        actualBytes: null,
      }
    }

    let realTarballPath
    let stat
    try {
      realTarballPath = realpathNative(tarballPath)
      stat = fs.statSync(realTarballPath)
    } catch (err) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
        error: `DSH_TEST_TARBALL missing or unreadable: ${String(err?.message ?? err)}`,
        spec: validSpec,
        expectedPackageSha256: validSpec.package.sha256,
        actualPackageSha256: '',
        expectedBytes: validSpec.package.bytes,
        actualBytes: null,
      }
    }

    if (isDenied(realTarballPath, effectiveDenyPaths, { caseInsensitive })) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
        error: `DSH_TEST_TARBALL resolved inside denyPaths: ${realTarballPath}`,
        spec: validSpec,
        expectedPackageSha256: validSpec.package.sha256,
        actualPackageSha256: '',
        expectedBytes: validSpec.package.bytes,
        actualBytes: null,
      }
    }

    if (!stat.isFile()) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
        error: `DSH_TEST_TARBALL is not a regular file: ${realTarballPath}`,
        spec: validSpec,
        expectedPackageSha256: validSpec.package.sha256,
        actualPackageSha256: '',
        expectedBytes: validSpec.package.bytes,
        actualBytes: null,
      }
    }

    let actualPackageSha256
    try {
      actualPackageSha256 = hashFileSync(realTarballPath)
    } catch (err) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
        error: `failed to read DSH_TEST_TARBALL: ${String(err?.message ?? err)}`,
        spec: validSpec,
        expectedPackageSha256: validSpec.package.sha256,
        actualPackageSha256: '',
        expectedBytes: validSpec.package.bytes,
        actualBytes: stat.size,
      }
    }

    const expectedSha = validSpec.package.sha256.toLowerCase()
    const expectedBytes = validSpec.package.bytes
    if (actualPackageSha256.toLowerCase() !== expectedSha) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
        error: `DSH_TEST_TARBALL sha256 mismatch: expected ${expectedSha}, got ${actualPackageSha256}`,
        spec: validSpec,
        tarballPath: realTarballPath,
        expectedPackageSha256: expectedSha,
        actualPackageSha256,
        expectedBytes,
        actualBytes: stat.size,
      }
    }

    if (Number.isSafeInteger(expectedBytes) && stat.size !== expectedBytes) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.PACKAGE_MISMATCH,
        error: `DSH_TEST_TARBALL byte size mismatch: expected ${expectedBytes}, got ${stat.size}`,
        spec: validSpec,
        tarballPath: realTarballPath,
        expectedPackageSha256: expectedSha,
        actualPackageSha256,
        expectedBytes,
        actualBytes: stat.size,
      }
    }

    return {
      ok: true,
      spec: validSpec,
      tarballPath: realTarballPath,
      expectedPackageSha256: expectedSha,
      actualPackageSha256,
      expectedBytes,
      actualBytes: stat.size,
      roots: effectiveRoots.slice(),
    }
  }

  function sealRun({
    runPaths,
    spec,
    taskId,
    attempt,
    deviceId,
    report,
    rawLogs,
    extraSecrets,
    manifestPackageSha256,
    evidenceMeta,
  }) {
    let existingRunLog = ''
    try {
      if (fs.existsSync(runPaths.runLogPath) && !fs.lstatSync(runPaths.runLogPath).isSymbolicLink()) {
        existingRunLog = fs.readFileSync(runPaths.runLogPath, 'utf8')
      }
    } catch {
      /* ignore unreadable pre-existing run.txt */
    }

    const combinedLog = [existingRunLog, rawLogs].filter((s) => typeof s === 'string' && s.length > 0).join('\n')
    const sanitizedLog = sanitizeRunLog(combinedLog, { extraSecrets })
    fs.writeFileSync(runPaths.runLogPath, sanitizedLog.endsWith('\n') ? sanitizedLog : `${sanitizedLog}\n`, 'utf8')

    const reportCheck = validateReport(report)
    if (!reportCheck.ok) {
      throw new Error(`sealed report validation failed: ${reportCheck.error}`)
    }
    writeAtomicJson(runPaths.reportPath, report)

    const usedIds = new Set()
    const files = []

    const addFile = (absPath, relPath, { id, role = EVIDENCE_ROLE.FINAL, mediaType } = {}) => {
      const stat = fs.statSync(absPath)
      const sha256 = hashFileSync(absPath)
      files.push({
        id: makeUniqueFileId(relPath, id, usedIds),
        relPath,
        bytes: stat.size,
        mediaType: mediaType || detectMediaType(relPath),
        sha256,
        role,
      })
    }

    addFile(runPaths.reportPath, 'report.json', { id: 'report', role: EVIDENCE_ROLE.FINAL, mediaType: 'application/json' })
    addFile(runPaths.runLogPath, 'run.txt', { id: 'run-log', role: EVIDENCE_ROLE.FINAL, mediaType: 'text/plain' })

    const evidenceFiles = scanEvidenceFiles(runPaths.evidenceDir, runPaths.runDir)
    for (const item of evidenceFiles) {
      const meta = evidenceMeta?.get(item.relPath.toLowerCase()) ?? {}
      addFile(item.abs, item.relPath, {
        id: meta.id,
        role: meta.role ?? EVIDENCE_ROLE.FINAL,
        mediaType: meta.mediaType,
      })
    }

    const fallbackSentinel = spec.package.sha256.toLowerCase() === '0'.repeat(64) ? 'f'.repeat(64) : '0'.repeat(64)
    const boundPackageSha = typeof manifestPackageSha256 === 'string' && /^[a-f\d]{64}$/i.test(manifestPackageSha256)
      ? manifestPackageSha256.toLowerCase()
      : fallbackSentinel

    const manifest = {
      schemaVersion: REMOTE_TEST_SCHEMA_VERSION,
      taskId,
      attempt,
      deviceId,
      packageSha256: boundPackageSha,
      sealedAt: isoNow(),
      files,
    }

    const manifestCheck = validateEvidenceManifest(manifest)
    if (!manifestCheck.ok) {
      throw new Error(`sealed manifest validation failed: ${manifestCheck.error}`)
    }

    writeAtomicJson(runPaths.manifestPath, manifestCheck.value)
    return { report, manifest: manifestCheck.value }
  }

  async function runTest({ spec, tarballPath, executor, desktopExecutor, onEvent, signal, baseEnv } = {}) {
    const startedMs = clockMs()
    const checked = validateTestSpec(spec)
    if (!checked.ok) {
      return {
        ok: false,
        status: EXEC_STATE.FAILED,
        code: checked.code,
        error: checked.error,
        runDir: null,
        report: null,
        manifest: null,
        events: [],
      }
    }

    const validSpec = {
      ...checked.value,
      taskId: checked.value.taskId ?? `run-${randomUUID().slice(0, 8)}`,
    }
    const { taskId, attempt, deviceId } = validSpec

    const events = []
    let seq = 0
    let lastStage = EXEC_STATE.PREPARING

    const emitEvent = (stageOrObj, reason = '', nextAction = '') => {
      const input = stageOrObj && typeof stageOrObj === 'object'
        ? stageOrObj
        : { stage: stageOrObj, reason, nextAction }
      seq += 1
      const stage = typeof input.stage === 'string' && input.stage.trim() !== '' ? input.stage.trim() : lastStage
      if (!TERMINAL_EXEC_STATES.has(stage)) lastStage = stage
      const evt = {
        schemaVersion: REMOTE_TEST_SCHEMA_VERSION,
        taskId,
        attempt,
        seq,
        timestamp: isoNow(),
        stage,
        reason: typeof input.reason === 'string' ? input.reason : String(input.reason ?? ''),
        nextAction: typeof input.nextAction === 'string' ? input.nextAction : String(input.nextAction ?? ''),
      }
      if (input.detail !== undefined) evt.detail = input.detail
      events.push(evt)
      if (typeof onEvent === 'function') {
        try {
          onEvent(evt)
        } catch (err) {
          log('warn', 'onEvent listener threw', { taskId, attempt, error: String(err?.message ?? err) })
        }
      }
      return evt
    }

    let runPaths
    try {
      runPaths = resolveRunPaths(taskId, attempt)
      ensureRunDirs(runPaths)
    } catch (err) {
      const msg = String(err?.message ?? err)
      emitEvent({ stage: EXEC_STATE.FAILED, reason: REMOTE_TEST_ERROR.ISOLATION_FAILED, nextAction: 'check_state_dir' })
      return {
        ok: false,
        status: EXEC_STATE.FAILED,
        code: REMOTE_TEST_ERROR.ISOLATION_FAILED,
        error: msg,
        runDir: null,
        report: null,
        manifest: null,
        events,
      }
    }

    const activeKey = normalizePath(runPaths.runDir, { caseInsensitive })
    activeRunDirs.add(activeKey)
    const logLines = [
      `[start] ${isoNow()} taskId=${taskId} attempt=${attempt} deviceId=${deviceId} target=${validSpec.target}`,
    ]

    try {
      emitEvent({ stage: EXEC_STATE.PREPARING, reason: 'isolated workspace created', nextAction: 'precheck' })

      if (signal?.aborted) {
        logLines.push('[abort] cancelled before precheck')
        emitEvent({ stage: EXEC_STATE.CANCELLED, reason: 'cancelled', nextAction: 'collect_partial_evidence' })
        const report = {
          schemaVersion: REMOTE_TEST_SCHEMA_VERSION,
          taskId,
          attempt,
          deviceId,
          actualVersion: '',
          actualPackageSha256: '',
          actualAgent: validSpec.agent,
          reachedStage: EXEC_STATE.PREPARING,
          exitReason: 'cancelled',
          counts: { executed: 0, skipped: 0, passed: 0, failed: 0, notRun: validSpec.criteria.length },
          results: [],
        }
        const sealed = sealRun({
          runPaths,
          spec: validSpec,
          taskId,
          attempt,
          deviceId,
          report,
          rawLogs: logLines.join('\n'),
          extraSecrets: [],
          manifestPackageSha256: '',
          evidenceMeta: new Map(),
        })
        return {
          ok: false,
          status: EXEC_STATE.CANCELLED,
          runDir: runPaths.runDir,
          runPaths,
          report: sealed.report,
          manifest: sealed.manifest,
          events,
        }
      }

      const check = precheck({ spec: validSpec, tarballPath, executor, desktopExecutor })
      if (!check.ok) {
        logLines.push(`[precheck] failed code=${check.code} error=${check.error}`)
        logLines.push(`[end] ${isoNow()} status=${EXEC_STATE.FAILED} reachedStage=${EXEC_STATE.PREPARING} exitReason=${check.code} durationMs=${Math.max(0, clockMs() - startedMs)}`)
        emitEvent({
          stage: EXEC_STATE.FAILED,
          reason: check.code,
          nextAction: check.code === REMOTE_TEST_ERROR.PACKAGE_MISMATCH ? 'verify_tarball_and_retry' : 'fix_spec_or_target',
        })
        const report = {
          schemaVersion: REMOTE_TEST_SCHEMA_VERSION,
          taskId,
          attempt,
          deviceId,
          actualVersion: '',
          actualPackageSha256: check.actualPackageSha256 || '',
          actualAgent: validSpec.agent,
          reachedStage: EXEC_STATE.PREPARING,
          exitReason: check.code,
          counts: { executed: 0, skipped: 0, passed: 0, failed: 0, notRun: validSpec.criteria.length },
          results: [],
          error: sanitizeRunLog(check.error),
        }
        const sealed = sealRun({
          runPaths,
          spec: validSpec,
          taskId,
          attempt,
          deviceId,
          report,
          rawLogs: logLines.join('\n'),
          extraSecrets: [],
          manifestPackageSha256: check.actualPackageSha256 || '',
          evidenceMeta: new Map(),
        })
        return {
          ok: false,
          status: EXEC_STATE.FAILED,
          code: check.code,
          error: check.error,
          runDir: runPaths.runDir,
          runPaths,
          report: sealed.report,
          manifest: sealed.manifest,
          events,
        }
      }

      logLines.push(`[precheck] ok tarball=${check.tarballPath} sha256=${check.actualPackageSha256} bytes=${check.actualBytes}`)

      const { env, strippedSecretValues } = buildIsolatedEnvInternal({
        runPaths,
        spec: validSpec,
        tarballPath: check.tarballPath,
        baseEnv: baseEnv ?? process.env,
      })

      const activeExecutor = resolveActiveExecutor({
        target: validSpec.target,
        executor,
        desktopExecutor,
        defaultExecutor,
        defaultDesktopExecutor,
      })

      if (!activeExecutor) {
        const msg = `no executor configured for target ${validSpec.target}`
        logLines.push(`[error] ${msg}`)
        logLines.push(`[end] ${isoNow()} status=${EXEC_STATE.FAILED} reachedStage=${EXEC_STATE.PREPARING} exitReason=no_executor_configured durationMs=${Math.max(0, clockMs() - startedMs)}`)
        emitEvent({ stage: EXEC_STATE.FAILED, reason: 'no_executor_configured', nextAction: 'configure_executor' })
        const report = {
          schemaVersion: REMOTE_TEST_SCHEMA_VERSION,
          taskId,
          attempt,
          deviceId,
          actualVersion: '',
          actualPackageSha256: check.actualPackageSha256,
          actualAgent: validSpec.agent,
          reachedStage: EXEC_STATE.PREPARING,
          exitReason: 'no_executor_configured',
          counts: { executed: 0, skipped: 0, passed: 0, failed: 0, notRun: validSpec.criteria.length },
          results: [],
          error: msg,
        }
        const sealed = sealRun({
          runPaths,
          spec: validSpec,
          taskId,
          attempt,
          deviceId,
          report,
          rawLogs: logLines.join('\n'),
          extraSecrets: strippedSecretValues,
          manifestPackageSha256: check.actualPackageSha256,
          evidenceMeta: new Map(),
        })
        return {
          ok: false,
          status: EXEC_STATE.FAILED,
          code: REMOTE_TEST_ERROR.ISOLATION_FAILED,
          error: msg,
          runDir: runPaths.runDir,
          runPaths,
          report: sealed.report,
          manifest: sealed.manifest,
          events,
        }
      }

      emitEvent({ stage: EXEC_STATE.INSTALLING, reason: 'installing verified package in isolated env', nextAction: 'run_tests' })
      emitEvent({ stage: EXEC_STATE.RUNNING, reason: 'running test harness', nextAction: 'collect_evidence' })

      let execResult = null
      let execError = null
      try {
        const call = typeof activeExecutor === 'function'
          ? activeExecutor
          : activeExecutor.run.bind(activeExecutor)
        execResult = await call({
          spec: validSpec,
          tarballPath: check.tarballPath,
          runPaths,
          env,
          emitEvent,
          signal,
        })
      } catch (err) {
        execError = err
      }

      const appendLogChunk = (label, value) => {
        if (typeof value === 'string' && value.length > 0) {
          logLines.push(label ? `[${label}] ${value}` : value)
        } else if (Array.isArray(value)) {
          for (const line of value) {
            if (typeof line === 'string' && line.length > 0) logLines.push(line)
          }
        }
      }

      if (execResult && typeof execResult === 'object') {
        appendLogChunk('', execResult.logs)
        appendLogChunk('', execResult.log)
        appendLogChunk('stdout', execResult.stdout)
        appendLogChunk('stderr', execResult.stderr)
      }

      const aborted = Boolean(signal?.aborted || execResult?.cancelled === true || execError?.name === 'AbortError')
      let status
      let ok
      let exitReason

      if (aborted) {
        status = EXEC_STATE.CANCELLED
        ok = false
        exitReason = typeof execResult?.exitReason === 'string' && execResult.exitReason !== ''
          ? execResult.exitReason
          : 'cancelled'
        logLines.push(`[abort] test run cancelled (${exitReason})`)
      } else if (execError) {
        status = EXEC_STATE.FAILED
        ok = false
        exitReason = sanitizeRunLog(String(execError?.code || execError?.message || execError), {
          extraSecrets: strippedSecretValues,
        })
        logLines.push(`[error] ${String(execError?.message ?? execError)}`)
      } else if (execResult && execResult.ok === false) {
        status = typeof execResult.status === 'string' && TERMINAL_EXEC_STATES.has(execResult.status)
          ? execResult.status
          : EXEC_STATE.FAILED
        ok = false
        exitReason = typeof execResult.exitReason === 'string' && execResult.exitReason !== ''
          ? execResult.exitReason
          : sanitizeRunLog(String(execResult.error ?? 'failed'), { extraSecrets: strippedSecretValues })
      } else {
        status = EXEC_STATE.FINISHED
        ok = true
        exitReason = typeof execResult?.exitReason === 'string' && execResult.exitReason !== ''
          ? execResult.exitReason
          : 'completed'
      }

      const reachedStage = typeof execResult?.reachedStage === 'string' && execResult.reachedStage.trim() !== ''
        ? execResult.reachedStage.trim()
        : (status === EXEC_STATE.FINISHED ? EXEC_STATE.FINISHED : lastStage)

      const results = normalizeResults(execResult?.results)
      const counts = deriveCounts(results, execResult?.counts, ok ? 0 : validSpec.criteria.length)
      const actualVersion = typeof execResult?.actualVersion === 'string'
        ? execResult.actualVersion
        : (ok ? validSpec.package.version : '')
      const actualAgent = typeof execResult?.actualAgent === 'string'
        ? execResult.actualAgent
        : validSpec.agent

      logLines.push(`[end] ${isoNow()} status=${status} reachedStage=${reachedStage} exitReason=${exitReason} durationMs=${Math.max(0, clockMs() - startedMs)}`)

      emitEvent({
        stage: status,
        reason: exitReason,
        nextAction: status === EXEC_STATE.FINISHED ? 'collect_evidence' : 'inspect_partial_evidence',
      })

      const report = {
        schemaVersion: REMOTE_TEST_SCHEMA_VERSION,
        taskId,
        attempt,
        deviceId,
        actualVersion,
        actualPackageSha256: check.actualPackageSha256,
        actualAgent,
        reachedStage,
        exitReason: sanitizeRunLog(exitReason, { extraSecrets: strippedSecretValues }),
        counts,
        results,
      }
      if (typeof execResult?.ok === 'boolean') report.ok = execResult.ok

      const sealed = sealRun({
        runPaths,
        spec: validSpec,
        taskId,
        attempt,
        deviceId,
        report,
        rawLogs: logLines.join('\n'),
        extraSecrets: strippedSecretValues,
        manifestPackageSha256: check.actualPackageSha256,
        evidenceMeta: normalizeEvidenceMeta(execResult),
      })

      return {
        ok,
        status,
        runDir: runPaths.runDir,
        runPaths,
        report: sealed.report,
        manifest: sealed.manifest,
        events,
      }
    } finally {
      activeRunDirs.delete(activeKey)
    }
  }

  function readRunManifest({ taskId, attempt } = {}) {
    let runPaths
    try {
      runPaths = resolveRunPaths(taskId, attempt)
    } catch (err) {
      return { ok: false, code: REMOTE_TEST_ERROR.INVALID_SPEC, error: String(err?.message ?? err) }
    }

    if (!fs.existsSync(runPaths.runDir)) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.TASK_NOT_FOUND,
        error: `run directory not found for ${taskId} attempt ${attempt}`,
      }
    }

    let realRunDir
    let manifestLstat
    let realManifestPath
    try {
      realRunDir = realpathNative(runPaths.runDir)
      manifestLstat = fs.lstatSync(runPaths.manifestPath)
      if (manifestLstat.isSymbolicLink() || !manifestLstat.isFile()) {
        return { ok: false, code: REMOTE_TEST_ERROR.ISOLATION_FAILED, error: 'manifest.json must be a regular file' }
      }
      realManifestPath = realpathNative(runPaths.manifestPath)
    } catch (err) {
      if (err?.code === 'ENOENT') {
        return { ok: false, code: REMOTE_TEST_ERROR.EVIDENCE_MISSING, error: 'manifest.json not found' }
      }
      return { ok: false, code: REMOTE_TEST_ERROR.ISOLATION_FAILED, error: String(err?.message ?? err) }
    }

    if (!isInside(realRunDir, realManifestPath, { caseInsensitive })) {
      return { ok: false, code: REMOTE_TEST_ERROR.ISOLATION_FAILED, error: 'manifest.json escaped runDir' }
    }

    let parsed
    try {
      parsed = JSON.parse(fs.readFileSync(realManifestPath, 'utf8'))
    } catch (err) {
      return { ok: false, code: REMOTE_TEST_ERROR.INVALID_SPEC, error: `invalid manifest.json: ${String(err?.message ?? err)}` }
    }

    const checked = validateEvidenceManifest(parsed)
    if (!checked.ok) {
      return { ok: false, code: checked.code, error: checked.error }
    }

    return {
      ok: true,
      manifest: checked.value,
      runDir: realRunDir,
      path: realManifestPath,
    }
  }

  function getRunArtifact({ taskId, attempt, relPath } = {}) {
    let runPaths
    try {
      runPaths = resolveRunPaths(taskId, attempt)
    } catch (err) {
      return { ok: false, code: REMOTE_TEST_ERROR.INVALID_SPEC, error: String(err?.message ?? err) }
    }

    if (!isSafeRelativePath(relPath)) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.ISOLATION_FAILED,
        error: `unsafe artifact relPath: ${String(relPath)}`,
      }
    }

    if (!fs.existsSync(runPaths.runDir)) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.TASK_NOT_FOUND,
        error: `run directory not found for ${taskId} attempt ${attempt}`,
      }
    }

    const relNorm = relPath.replaceAll('\\', '/')
    const candidate = path.resolve(runPaths.runDir, ...relNorm.split('/'))
    if (
      !isInside(runPaths.runDir, candidate, { caseInsensitive })
      || normalizePath(candidate, { caseInsensitive }) === normalizePath(runPaths.runDir, { caseInsensitive })
    ) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.ISOLATION_FAILED,
        error: `artifact path escaped runDir: ${relPath}`,
      }
    }

    let realRunDir
    let targetLstat
    let realTarget
    try {
      realRunDir = realpathNative(runPaths.runDir)
      targetLstat = fs.lstatSync(candidate)
      if (targetLstat.isSymbolicLink()) {
        return {
          ok: false,
          code: REMOTE_TEST_ERROR.ISOLATION_FAILED,
          error: `symlink artifacts are forbidden: ${relNorm}`,
        }
      }
      if (!targetLstat.isFile()) {
        return {
          ok: false,
          code: REMOTE_TEST_ERROR.ISOLATION_FAILED,
          error: `artifact is not a regular file: ${relNorm}`,
        }
      }
      realTarget = realpathNative(candidate)
    } catch (err) {
      if (err?.code === 'ENOENT') {
        return {
          ok: false,
          code: REMOTE_TEST_ERROR.EVIDENCE_MISSING,
          error: `artifact not found: ${relNorm}`,
        }
      }
      return { ok: false, code: REMOTE_TEST_ERROR.ISOLATION_FAILED, error: String(err?.message ?? err) }
    }

    if (
      !isInside(realRunDir, realTarget, { caseInsensitive })
      || normalizePath(realTarget, { caseInsensitive }) === normalizePath(realRunDir, { caseInsensitive })
    ) {
      return {
        ok: false,
        code: REMOTE_TEST_ERROR.ISOLATION_FAILED,
        error: `artifact escaped runDir via symlink: ${relNorm}`,
      }
    }

    const content = fs.readFileSync(realTarget)
    const sha256 = createHash('sha256').update(content).digest('hex')
    return {
      ok: true,
      taskId,
      attempt,
      relPath: relNorm,
      path: realTarget,
      bytes: content.length,
      sha256,
      mediaType: detectMediaType(relNorm),
      content,
    }
  }

  function cleanupExpiredRuns({ maxAgeMs = DEFAULT_MAX_AGE_MS } = {}) {
    if (!Number.isFinite(maxAgeMs) || maxAgeMs < 0) {
      throw new RangeError('maxAgeMs must be a non-negative finite number')
    }
    const removed = []
    const skipped = []
    if (!fs.existsSync(testRunsRoot)) {
      return { removed, skipped, removedCount: 0 }
    }

    const nowMs = clockMs()
    const isExpired = (ageMs) => (maxAgeMs === 0 ? ageMs >= 0 : ageMs > maxAgeMs)
    let taskEntries
    try {
      taskEntries = fs.readdirSync(testRunsRoot, { withFileTypes: true })
    } catch {
      return { removed, skipped, removedCount: 0 }
    }

    for (const taskEntry of taskEntries) {
      if (taskEntry.isSymbolicLink() || !taskEntry.isDirectory()) continue
      const taskDir = path.join(testRunsRoot, taskEntry.name)
      if (!isInside(testRunsRoot, taskDir, { caseInsensitive })) continue

      let attemptEntries
      try {
        attemptEntries = fs.readdirSync(taskDir, { withFileTypes: true })
      } catch {
        continue
      }

      for (const attemptEntry of attemptEntries) {
        if (attemptEntry.isSymbolicLink() || !attemptEntry.isDirectory()) continue
        if (!/^attempt-\d+$/.test(attemptEntry.name)) continue

        const attemptDir = path.join(taskDir, attemptEntry.name)
        if (!isInside(testRunsRoot, attemptDir, { caseInsensitive })) continue

        const activeKey = normalizePath(attemptDir, { caseInsensitive })
        if (activeRunDirs.has(activeKey)) {
          skipped.push({ runDir: attemptDir, reason: 'active' })
          continue
        }

        const manifestPath = path.join(attemptDir, 'manifest.json')
        let manifestStat
        try {
          manifestStat = fs.lstatSync(manifestPath)
        } catch {
          skipped.push({ runDir: attemptDir, reason: 'incomplete' })
          continue
        }
        if (manifestStat.isSymbolicLink() || !manifestStat.isFile()) {
          skipped.push({ runDir: attemptDir, reason: 'invalid_manifest' })
          continue
        }

        let completedAtMs = manifestStat.mtimeMs
        try {
          const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
          const parsedSealedAt = typeof parsed?.sealedAt === 'string' ? Date.parse(parsed.sealedAt) : Number.NaN
          if (Number.isFinite(parsedSealedAt)) {
            completedAtMs = hasCustomNow ? parsedSealedAt : Math.min(parsedSealedAt, manifestStat.mtimeMs)
          }
        } catch {
          /* fall back to manifest mtime */
        }

        const ageMs = nowMs - completedAtMs
        if (!isExpired(ageMs)) {
          skipped.push({ runDir: attemptDir, reason: 'not_expired' })
          continue
        }

        fs.rmSync(attemptDir, { recursive: true, force: true })
        removed.push({
          taskDir: taskEntry.name,
          attemptDir: attemptEntry.name,
          runDir: attemptDir,
        })
      }

      try {
        if (fs.readdirSync(taskDir).length === 0) {
          fs.rmdirSync(taskDir)
        }
      } catch {
        /* ignore non-empty or concurrent changes */
      }
    }

    return { removed, skipped, removedCount: removed.length }
  }

  return {
    resolveRunPaths,
    precheck,
    buildIsolatedEnv,
    runTest,
    getRunArtifact,
    readRunManifest,
    cleanupExpiredRuns,
  }
}
