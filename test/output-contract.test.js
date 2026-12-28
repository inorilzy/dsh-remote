// 工具声明的 output 契约（2026-11-02 激活失败事故回归）
//
// ═══════════════════════════════════════════════════════════════════════════
// 事故
// ═══════════════════════════════════════════════════════════════════════════
//
// 0.10.0 装到主机 profile 后，DSH 报：
//
//   dsh: warning: 1 entry did not activate
//   remote-agent (dsh-remote-agent): TypeError: tool "remote_write" must declare
//   output { schema, render, presentationMeta? }
//
// `ctx.tools.register` 的校验（dsh-tools/lib/index.js:2977）是**注册期**硬校验：
//
//   if (output === void 0 || typeof output !== 'object'
//       || typeof output.render !== 'function' || ...) throw new TypeError(...)
//
// 所以**一个**工具声明不合法，整个插件条目不激活 —— 24 个工具全没、面板全空。
// 而单测之所以全绿，是因为测试里的 ctx.tools.register 是假实现，只存 map 不校验。
//
// 本测试把真实校验条件复刻一遍，对**两个注册入口的每一个工具**逐一检查，
// 让"少写 render"在单测阶段就炸，而不是等装到 profile 里才发现。
import test from 'node:test'
import assert from 'node:assert/strict'
import { registerRemoteTools, withOutputContract } from '../lib/hub/tools.js'
import { registerAdvancedTools } from '../lib/hub/advanced-tools.js'
import { registerRemoteTestTools } from '../lib/hub/remote-test-tools.js'

/** 复刻 dsh-tools 的 register() 前置校验；通过则返回 undefined，否则返回错误文本。 */
function contractError(name, output) {
  if (output === undefined) return `tool "${name}" must declare output { schema, render, presentationMeta? }`
  if (typeof output !== 'object' || output === null) return `tool "${name}" output must be an object`
  if (typeof output.render !== 'function') return `tool "${name}" must declare output.render as a function`
  if (output.presentationMeta !== undefined && typeof output.presentationMeta !== 'function') {
    return `tool "${name}" presentationMeta must be a function`
  }
  if (output.schema === undefined || typeof output.schema !== 'object' || output.schema === null) {
    return `tool "${name}" must declare output.schema as an object`
  }
  return undefined
}

function collect() {
  const defs = new Map()
  const ctx = {
    tools: {
      register(def) {
        // 真实 Host 在这里就会抛；测试里先存下来，由断言统一报，便于一次看全。
        defs.set(def.name, def)
        return () => defs.delete(def.name)
      },
    },
  }
  const registry = {
    list: () => [],
    onlineNodes: () => [],
    pickAutoNode: () => 'n1',
    pickNode: () => null,
    getNode: () => null,
    listTasks: () => [],
    taskView: () => null,
    getTask: () => null,
    async fsRequest() { throw new Error('not used') },
    limits: { ackTimeoutMs: 100 },
  }
  registerRemoteTools({ ctx, registry, pulls: {}, defaults: {} })
  registerAdvancedTools({ ctx, registry, stateDir: process.cwd() })
  registerRemoteTestTools({
    ctx,
    manager: {
      preview: () => ({}),
      start: async () => ({}),
      get: () => ({}),
      collect: async () => ({}),
      cancel: async () => ({}),
    },
  })
  return defs
}

const SUPPORTED_KEYWORDS = new Set([
  'type',
  'oneOf',
  'properties',
  'required',
  'additionalProperties',
  'items',
  'enum',
  'const',
  'description',
  'title',
  'default',
  'examples',
])

const ALLOWED_SINGLE_TYPES = new Set([
  'object',
  'array',
  'string',
  'number',
  'integer',
  'boolean',
])

/**
 * 复刻 DSH `assertSupportedJsonSchema`（@deepseek-ai/dsh-tools）并禁止 type 数组与 'null'。
 * 返回违规列表，空数组表示合法。
 */
function schemaViolations(node, path = 'schema', seen = new Set()) {
  const violations = []
  if (node === null || typeof node !== 'object' || Array.isArray(node)) {
    violations.push(`${path} must be a schema object`)
    return violations
  }
  if (seen.has(node)) {
    violations.push(`${path} is circular`)
    return violations
  }
  seen.add(node)
  try {
    for (const key of Object.keys(node)) {
      if (!SUPPORTED_KEYWORDS.has(key)) {
        violations.push(`${path}.${key} is not a supported JSON schema keyword`)
      }
    }
    if (Object.hasOwn(node, 'type') && Object.hasOwn(node, 'oneOf')) {
      violations.push(`${path} cannot declare both type and oneOf`)
    }
    if (Object.hasOwn(node, 'type')) {
      const t = node.type
      if (Array.isArray(t)) {
        violations.push(`${path}.type must be a single type string (type arrays are not supported)`)
        return violations
      }
      if (typeof t !== 'string' || !ALLOWED_SINGLE_TYPES.has(t)) {
        violations.push(`${path}.type must be one of object/array/string/number/integer/boolean (got ${JSON.stringify(t)})`)
        return violations
      }
      if (t === 'object') {
        if (Object.hasOwn(node, 'additionalProperties') && typeof node.additionalProperties !== 'boolean') {
          violations.push(`${path}.additionalProperties must be a boolean`)
        }
        const props = Object.hasOwn(node, 'properties') ? node.properties : undefined
        if (props !== undefined) {
          if (props === null || typeof props !== 'object' || Array.isArray(props)) {
            violations.push(`${path}.properties must be an object of schemas`)
          } else {
            for (const [k, sub] of Object.entries(props)) {
              violations.push(...schemaViolations(sub, `${path}.properties.${k}`, seen))
            }
          }
        }
        if (Object.hasOwn(node, 'required')) {
          if (!Array.isArray(node.required) || node.required.some((k) => typeof k !== 'string')) {
            violations.push(`${path}.required must be an array of strings`)
          } else {
            const declared = props && typeof props === 'object' && !Array.isArray(props) ? props : {}
            for (const reqKey of node.required) {
              if (!Object.hasOwn(declared, reqKey)) {
                violations.push(`${path}.required names "${reqKey}" which is not in properties`)
              }
            }
          }
        }
      } else if (t === 'array' && Object.hasOwn(node, 'items')) {
        violations.push(...schemaViolations(node.items, `${path}.items`, seen))
      }
    } else if (Object.hasOwn(node, 'oneOf')) {
      if (!Array.isArray(node.oneOf) || node.oneOf.length < 2) {
        violations.push(`${path}.oneOf must be an array of at least two schemas`)
      } else {
        node.oneOf.forEach((branch, idx) => {
          violations.push(...schemaViolations(branch, `${path}.oneOf[${idx}]`, seen))
        })
      }
    }
  } finally {
    seen.delete(node)
  }
  return violations
}

/** 轻量校验工具返回值是否满足自身单类型 output.schema（无 null 违约、无缺 required）。 */
function valueMatchesSchema(value, schema, path = 'value') {
  const errors = []
  if (!schema || typeof schema !== 'object') return errors
  const t = schema.type
  if (t === 'object') {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      errors.push(`${path} must be an object`)
      return errors
    }
    for (const req of schema.required ?? []) {
      if (!Object.hasOwn(value, req) || value[req] === undefined) {
        errors.push(`missing required property "${path}.${req}"`)
      }
    }
    for (const [k, sub] of Object.entries(schema.properties ?? {})) {
      if (!Object.hasOwn(value, k) || value[k] === undefined) continue
      errors.push(...valueMatchesSchema(value[k], sub, `${path}.${k}`))
    }
  } else if (t === 'array') {
    if (!Array.isArray(value)) {
      errors.push(`${path} must be an array`)
      return errors
    }
    if (schema.items) {
      value.forEach((item, idx) => {
        errors.push(...valueMatchesSchema(item, schema.items, `${path}[${idx}]`))
      })
    }
  } else if (t === 'string') {
    if (typeof value !== 'string') errors.push(`${path} must be a string`)
  } else if (t === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value)) errors.push(`${path} must be a number`)
  } else if (t === 'integer') {
    if (typeof value !== 'number' || !Number.isInteger(value)) errors.push(`${path} must be an integer`)
  } else if (t === 'boolean') {
    if (typeof value !== 'boolean') errors.push(`${path} must be a boolean`)
  }
  return errors
}

test('every registered tool declares output { schema, render }', () => {
  const defs = collect()
  assert.ok(defs.size >= 29, `应注册至少 29 个工具，实际 ${defs.size}`)
  const broken = []
  for (const [name, def] of defs) {
    const err = contractError(name, def.output)
    if (err) broken.push(err)
  }
  assert.deepEqual(broken, [], `以下工具会被 Host 拒绝并让整个插件条目不激活：\n${broken.join('\n')}`)
})

test('every registered tool parameter and output schema uses single non-null string types (no type arrays)', () => {
  const defs = collect()
  assert.equal(defs.size, 29, `应注册全部 29 个工具，实际 ${defs.size}`)
  const violations = []
  for (const [name, def] of defs) {
    violations.push(...schemaViolations(def.parameters, `${name}.parameters`))
    violations.push(...schemaViolations(def.output?.schema, `${name}.output.schema`))
  }
  assert.deepEqual(
    violations,
    [],
    `以下工具 schema 会被 DSH assertSupportedJsonSchema 拒绝导致插件无法激活：\n${violations.join('\n')}`,
  )
})

test('remote_test_* tools strip null optional fields cleanly and satisfy single-type output schemas', async () => {
  const defs = new Map()
  const ctx = {
    tools: {
      register(def) {
        defs.set(def.name, def)
        return () => defs.delete(def.name)
      },
    },
  }
  let previewParent = null
  let startRemote = null
  let getParent = null
  let getRemote = null

  registerRemoteTestTools({
    ctx,
    manager: {
      preview: () => ({
        previewId: 'prev-1',
        attempt: 1,
        parentTaskId: previewParent,
        spec: { deviceId: 'win-1' },
        specDigest: 'sha256-digest',
        summary: { target: {}, inputs: {}, requirements: {}, deliverables: {}, impact: {} },
        missing: [],
        sourceUnbound: false,
        approval: { status: 'pending', approvedBy: null, approvedAt: null, source: null, reason: '' },
        createdAt: 100,
        expiresAt: 200,
      }),
      start: async () => ({
        ok: true,
        deduplicated: false,
        taskId: 'rt-1',
        attempt: 1,
        remoteTaskId: startRemote,
        status: { exec: 'queued', conn: 'online', evidence: 'none', verdict: 'PENDING' },
      }),
      get: () => ({
        taskId: 'rt-1',
        previewId: 'prev-1',
        parentTaskId: getParent,
        requestId: 'req-1',
        attempt: 1,
        remoteTaskId: getRemote,
        deviceId: 'win-1',
        project: 'dsh-remote',
        target: 'windows-web',
        candidateSha: '',
        sourceUnbound: true,
        package: null,
        status: { exec: 'running', conn: 'online', evidence: 'none', verdict: 'PENDING' },
        counts: { executed: 0, skipped: 0, passed: 0, failed: 0, notRun: 0 },
        evidenceProgress: { totalFinal: 0, collectedCount: 0, missingCount: 0, requiredCount: 0, requiredCollectedCount: 0 },
        verdictDetail: null,
        report: null,
        lastSeq: 1,
        nextCursor: 1,
        gaps: [],
        events: [],
        createdAt: 100,
        updatedAt: 110,
        endedAt: null,
        cancelReason: null,
      }),
      collect: async () => ({
        taskId: 'rt-1',
        attempt: 1,
        verdict: 'NOT_RUN',
        verdictDetail: null,
        collected: [],
        missing: [],
        errors: [],
        archiveDir: null,
      }),
      cancel: async () => ({
        taskId: 'rt-1',
        attempt: 1,
        alreadyTerminal: false,
        status: { exec: 'cancelled', conn: 'online', evidence: 'none', verdict: 'NOT_RUN' },
        cancelReason: null,
        endedAt: null,
        lastSeq: 2,
        nextCursor: 2,
        events: [],
      }),
    },
  })

  // 1. Null optional fields are stripped so outputs satisfy single-type schemas
  const previewNull = await defs.get('remote_test_preview').execute({})
  assert.equal('parentTaskId' in previewNull, false, 'remote_test_preview 应剥掉 parentTaskId: null')
  assert.deepEqual(valueMatchesSchema(previewNull, defs.get('remote_test_preview').output.schema), [])

  const startNull = await defs.get('remote_test_start').execute({ previewId: 'prev-1' })
  assert.equal('remoteTaskId' in startNull, false, 'remote_test_start 应剥掉 remoteTaskId: null')
  assert.deepEqual(valueMatchesSchema(startNull, defs.get('remote_test_start').output.schema), [])

  const getNull = await defs.get('remote_test_get').execute({ taskId: 'rt-1' })
  for (const field of ['parentTaskId', 'remoteTaskId', 'package', 'verdictDetail', 'report', 'endedAt', 'cancelReason']) {
    assert.equal(field in getNull, false, `remote_test_get 应剥掉 ${field}: null`)
  }
  assert.deepEqual(valueMatchesSchema(getNull, defs.get('remote_test_get').output.schema), [])

  const collectNull = await defs.get('remote_test_collect').execute({ taskId: 'rt-1' })
  assert.equal('verdictDetail' in collectNull, false)
  assert.equal('archiveDir' in collectNull, false)
  assert.deepEqual(valueMatchesSchema(collectNull, defs.get('remote_test_collect').output.schema), [])

  const cancelNull = await defs.get('remote_test_cancel').execute({ taskId: 'rt-1' })
  assert.equal('cancelReason' in cancelNull, false)
  assert.equal('endedAt' in cancelNull, false)
  assert.deepEqual(valueMatchesSchema(cancelNull, defs.get('remote_test_cancel').output.schema), [])

  // 2. Non-null string fields are preserved intact
  previewParent = 'rt-parent-0'
  startRemote = 'worker-rt-1'
  getParent = 'rt-parent-0'
  getRemote = 'worker-rt-1'

  const previewSet = await defs.get('remote_test_preview').execute({})
  assert.equal(previewSet.parentTaskId, 'rt-parent-0')
  assert.deepEqual(valueMatchesSchema(previewSet, defs.get('remote_test_preview').output.schema), [])

  const startSet = await defs.get('remote_test_start').execute({ previewId: 'prev-1' })
  assert.equal(startSet.remoteTaskId, 'worker-rt-1')
  assert.deepEqual(valueMatchesSchema(startSet, defs.get('remote_test_start').output.schema), [])

  const getSet = await defs.get('remote_test_get').execute({ taskId: 'rt-1' })
  assert.equal(getSet.parentTaskId, 'rt-parent-0')
  assert.equal(getSet.remoteTaskId, 'worker-rt-1')
  assert.deepEqual(valueMatchesSchema(getSet, defs.get('remote_test_get').output.schema), [])
})

test('withOutputContract wraps a bare JSON Schema and keeps an existing render', () => {
  const bare = withOutputContract({ name: 'x', output: { type: 'object', properties: { a: { type: 'string' } } } })
  assert.equal(bare.output.schema.type, 'object')
  assert.equal(typeof bare.output.render, 'function')

  const wrapped = withOutputContract({ name: 'y', output: { schema: { type: 'object' } } })
  assert.equal(wrapped.output.schema.type, 'object')
  assert.equal(typeof wrapped.output.render, 'function')

  const custom = () => [{ type: 'text', text: 'hi' }]
  const kept = withOutputContract({ name: 'z', output: { schema: { type: 'object' }, render: custom } })
  assert.equal(kept.output.render, custom, '已有的 render 不能被覆盖')
})

test('withOutputContract never throws on a malformed declaration', () => {
  for (const output of [undefined, null, 42, 'text']) {
    const fixed = withOutputContract({ name: 'q', output })
    assert.equal(contractError('q', fixed.output), undefined, `output=${String(output)} 应被补齐`)
  }
})

test('the default render is a display-only fallback and never throws', () => {
  const def = withOutputContract({ name: 'r', output: { type: 'object' } })
  const circular = {}
  circular.self = circular
  for (const value of [undefined, null, 42, 'text', circular, { a: 1 }]) {
    const parts = def.output.render({}, value)
    assert.ok(Array.isArray(parts) && parts.length > 0, 'render 必须返回非空内容数组')
    assert.equal(parts[0].type, 'text')
    assert.equal(typeof parts[0].text, 'string')
  }
})
