/**
 * Hub-side restricted remote_test_* tool set (M1 Core, zero external deps).
 *
 * Registers 5 narrow-purpose tools with plain JSON Schema parameters,
 * DSH output contracts ({ schema, render }), sessionGate enforcement,
 * lossless JSON sanitization, and audit trail recording:
 *   - remote_test_preview  (frozen 5-section preview, never installs/dispatches)
 *   - remote_test_start    (requires trusted approval on previewId; requestId dedupe)
 *   - remote_test_get      (4D status snapshot + monotonic event cursor)
 *   - remote_test_collect  (final-only SHA-256 verified evidence + verdict)
 *   - remote_test_cancel   (idempotent cancel; preserves terminal verdicts)
 */
import { withOutputContract } from './tools.js'

const RENDER_LIMIT = 6000

function dropNullForSchema(value, schema) {
  if (value === null || typeof value !== 'object') return value
  if (!schema || typeof schema !== 'object') return value
  if (Array.isArray(value)) {
    const itemSchema = schema.items && typeof schema.items === 'object' ? schema.items : null
    if (!itemSchema) return value
    return value.map((v) => dropNullForSchema(v, itemSchema))
  }
  const props = schema.properties && typeof schema.properties === 'object' ? schema.properties : null
  if (!props) return value
  const required = Array.isArray(schema.required) ? schema.required : []
  const out = { ...value }
  for (const [key, sub] of Object.entries(props)) {
    if (out[key] === null) {
      if (required.includes(key)) continue
      const t = sub && typeof sub === 'object' ? sub.type : undefined
      const allowsNull = t === 'null' || (Array.isArray(t) && t.includes('null')) || (sub && sub.nullable === true)
      if (!allowsNull) delete out[key]
      continue
    }
    const subValue = out[key]
    if (subValue !== null && typeof subValue === 'object' && sub && typeof sub === 'object') {
      const next = dropNullForSchema(subValue, sub)
      if (next !== subValue) out[key] = next
    }
  }
  return out
}

function toPlainJson(v) {
  try {
    const norm = (x, seen) => {
      if (x === null) return null
      if (x === undefined) return undefined
      const t = typeof x
      if (t === 'number') return Number.isFinite(x) && !Object.is(x, -0) ? x : 0
      if (t === 'string' || t === 'boolean') return x
      if (t === 'bigint') return String(x)
      if (t === 'function' || t === 'symbol') return undefined
      if (t !== 'object') return undefined
      if (seen.has(x)) return undefined
      seen.add(x)
      try {
        if (Array.isArray(x)) return x.map((item) => norm(item, seen)).filter((item) => item !== undefined)
        const out = {}
        for (const k of Object.keys(x)) {
          const val = norm(x[k], seen)
          if (val !== undefined) out[k] = val
        }
        return out
      } finally {
        seen.delete(x)
      }
    }
    return norm(v, new Set())
  } catch {
    return {}
  }
}

function clampText(value) {
  let s
  if (typeof value === 'string') s = value
  else {
    try {
      s = JSON.stringify(value, null, 2)
    } catch {
      s = undefined
    }
  }
  if (typeof s !== 'string') return '(no value)'
  return s.length > RENDER_LIMIT ? `${s.slice(0, RENDER_LIMIT)}\n… (truncated)` : s
}

function renderText(fn) {
  return (args, value) => {
    try {
      const out = fn(args, value)
      return [{ type: 'text', text: typeof out === 'string' ? clampText(out) : clampText(out ?? value) }]
    } catch {
      return [{ type: 'text', text: clampText(value) }]
    }
  }
}

/**
 * Register the 5 restricted remote_test_* tools on the Hub.
 * @returns {Array<() => void>} disposers
 */
export function registerRemoteTestTools({ ctx, manager, sessionGate = null, audit = null }) {
  const disposers = []

  const reg = (definition) => {
    const original = definition?.execute
    const schema = definition?.output?.schema
    definition = withOutputContract(definition)
    if (typeof original === 'function') {
      definition = {
        ...definition,
        async execute(...args) {
          const rejection = sessionGate?.guard?.({ name: definition.name, agent: args[1]?.agent })
          if (rejection) throw new Error(rejection)
          const value = await original.apply(this, args)
          return toPlainJson(dropNullForSchema(value, schema))
        },
      }
    }
    disposers.push(ctx.tools.register(definition))
  }

  reg({
    name: 'remote_test_preview',
    description: '生成冻结的远程测试五段预览（目标设备、输入包、需求、交付证据、影响范围）与只读前置检查，绝不安装或派发任务。',
    parameters: {
      type: 'object',
      properties: {
        deviceId: { type: 'string', description: '目标副机 nodeId。' },
        project: { type: 'string', description: '被测项目名称。' },
        template: { type: 'string', description: '测试模板名（如 W01）。' },
        target: { type: 'string', enum: ['windows-web', 'windows-desktop'], description: '测试目标环境。' },
        goal: { type: 'string', description: '测试目标描述。' },
        fixture: { type: 'string', description: '测试夹具标识。' },
        candidateSha: { type: 'string', description: '候选提交 SHA（可选；为空时标记 sourceUnbound）。' },
        agent: { type: 'string', description: '被测 Agent 标识，默认 dsh。' },
        package: {
          type: 'object',
          description: '待测包元数据（含 name/version，以及可选 ref/bytes/sha256；提供 packagePath 时自动核算 bytes/sha256）。',
          properties: {
            ref: { type: 'string' },
            name: { type: 'string' },
            version: { type: 'string' },
            bytes: { type: 'number' },
            sha256: { type: 'string' },
          },
          additionalProperties: false,
        },
        packagePath: { type: 'string', description: '主机侧本地 .tgz 路径（可选；预览时仅计算校验和，不传输或安装）。' },
        criteria: { type: 'array', items: { type: 'string' }, description: '验收条目列表。' },
        required: { type: 'array', items: { type: 'string' }, description: '必须产出的证据相对路径列表。' },
        timeoutSeconds: { type: 'number', description: '测试超时秒数（正整数，默认 1200）。' },
      },
      required: ['deviceId', 'project', 'template', 'target', 'goal', 'fixture', 'criteria', 'required'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          previewId: { type: 'string' },
          attempt: { type: 'number' },
          parentTaskId: { type: ['string', 'null'] },
          spec: { type: 'object' },
          specDigest: { type: 'string' },
          summary: { type: 'object' },
          missing: { type: 'array', items: { type: 'string' } },
          sourceUnbound: { type: 'boolean' },
          approval: { type: 'object' },
          createdAt: { type: 'number' },
          expiresAt: { type: 'number' },
        },
        required: ['previewId', 'attempt', 'specDigest', 'summary', 'missing', 'approval'],
      },
      render: renderText((_args, value) => {
        if (!value) return 'remote_test_preview: 无返回'
        const lines = [
          `[远程测试预览] ${value.previewId} (attempt=${value.attempt ?? 1}, approval=${value.approval?.status ?? 'pending'})`,
          `目标：${value.spec?.deviceId ?? '?'} · ${value.spec?.project ?? '?'} · ${value.spec?.target ?? '?'}`,
          `测试包：${value.spec?.package?.name ?? '?'}@${value.spec?.package?.version ?? '?'} (${value.spec?.package?.bytes ?? 0}B, sha256=${String(value.spec?.package?.sha256 ?? '').slice(0, 12)}…)`,
          `规格摘要：${String(value.specDigest ?? '').slice(0, 16)}…${value.sourceUnbound ? '（sourceUnbound）' : ''}`,
        ]
        if (Array.isArray(value.missing) && value.missing.length > 0) {
          lines.push(`前置缺项：${value.missing.join(', ')}`)
        }
        lines.push('请经受信任 UI/API 审批该 previewId 后，再调用 remote_test_start 启动。')
        return lines.join('\n')
      }),
    },
    async execute(args) {
      const res = manager.preview(args)
      audit?.record?.('remote_test.tool_preview', {
        previewId: res.previewId,
        deviceId: res.spec?.deviceId,
        target: res.spec?.target,
        attempt: res.attempt,
      })
      return res
    },
  })

  reg({
    name: 'remote_test_start',
    description: '启动已获受信任审批的远程测试预览。严格核验 previewId 上的服务端持久化审批记录（绝不信任模型自报批准），并按 requestId 幂等去重。',
    parameters: {
      type: 'object',
      properties: {
        previewId: { type: 'string', description: 'remote_test_preview 返回的 previewId。' },
        requestId: { type: 'string', description: '调用方幂等去重键（可选；同一 requestId 重试返回同一 taskId）。' },
      },
      required: ['previewId'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          ok: { type: 'boolean' },
          deduplicated: { type: 'boolean' },
          taskId: { type: 'string' },
          attempt: { type: 'number' },
          remoteTaskId: { type: ['string', 'null'] },
          status: { type: 'object' },
        },
        required: ['ok', 'taskId', 'attempt', 'status'],
      },
      render: renderText((_args, value) => {
        if (!value) return 'remote_test_start: 无返回'
        return [
          `${value.deduplicated ? '[幂等复用] ' : ''}远程测试任务 ${value.taskId} (attempt=${value.attempt ?? 1}, remote=${value.remoteTaskId ?? '-'})`,
          `状态：exec=${value.status?.exec ?? '?'} conn=${value.status?.conn ?? '?'} evidence=${value.status?.evidence ?? '?'} verdict=${value.status?.verdict ?? '?'}`,
        ].join('\n')
      }),
    },
    async execute(args) {
      // Strictly forward only previewId and requestId; never trust any approval fields from caller.
      const res = await manager.start({
        previewId: args?.previewId,
        requestId: args?.requestId,
      })
      audit?.record?.('remote_test.tool_start', {
        taskId: res.taskId,
        previewId: args?.previewId,
        deduplicated: res.deduplicated === true,
      })
      return res
    },
  })

  reg({
    name: 'remote_test_get',
    description: '查询远程测试任务的四维状态（exec/conn/evidence/verdict）、进度计数与按 cursor 单调递增的事件增量。',
    parameters: {
      type: 'object',
      properties: {
        taskId: { type: 'string', description: 'remote_test_start 返回的 taskId。' },
        cursor: { type: 'number', description: '上次返回的 nextCursor（返回 seq > cursor 的增量事件），默认 0。' },
      },
      required: ['taskId'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          taskId: { type: 'string' },
          previewId: { type: 'string' },
          parentTaskId: { type: ['string', 'null'] },
          requestId: { type: 'string' },
          attempt: { type: 'number' },
          remoteTaskId: { type: ['string', 'null'] },
          deviceId: { type: 'string' },
          project: { type: 'string' },
          target: { type: 'string' },
          candidateSha: { type: 'string' },
          sourceUnbound: { type: 'boolean' },
          package: { type: 'object' },
          status: { type: 'object' },
          counts: { type: 'object' },
          evidenceProgress: { type: 'object' },
          verdictDetail: { type: 'object' },
          report: { type: 'object' },
          lastSeq: { type: 'number' },
          nextCursor: { type: 'number' },
          gaps: { type: 'array', items: { type: 'object' } },
          events: { type: 'array', items: { type: 'object' } },
          createdAt: { type: 'number' },
          updatedAt: { type: 'number' },
          endedAt: { type: 'number' },
          cancelReason: { type: 'string' },
        },
        required: ['taskId', 'attempt', 'status', 'lastSeq', 'nextCursor', 'events'],
      },
      render: renderText((_args, value) => {
        if (!value) return 'remote_test_get: 无返回'
        const st = value.status ?? {}
        const lines = [
          `任务 ${value.taskId} @ ${value.deviceId ?? '?'} (attempt=${value.attempt ?? 1})`,
          `四维状态：exec=${st.exec ?? '?'} · conn=${st.conn ?? '?'} · evidence=${st.evidence ?? '?'} · verdict=${st.verdict ?? '?'}`,
          `游标：lastSeq=${value.lastSeq ?? 0} nextCursor=${value.nextCursor ?? 0} 新增事件=${Array.isArray(value.events) ? value.events.length : 0}`,
        ]
        if (Array.isArray(value.gaps) && value.gaps.length > 0) {
          lines.push(`事件缺口：${value.gaps.map((g) => `${g.from}-${g.to}`).join(', ')}`)
        }
        return lines.join('\n')
      }),
    },
    async execute(args) {
      return manager.get({
        taskId: args?.taskId,
        cursor: args?.cursor,
      })
    },
  })

  reg({
    name: 'remote_test_collect',
    description: '拉取远程测试的 final 证据清单与文件，逐文件校验 SHA-256 后原子落盘，并按 FAIL > NOT_RUN > PASS 裁决结论；支持按 evidenceIds 靶向补拉。',
    parameters: {
      type: 'object',
      properties: {
        taskId: { type: 'string', description: '远程测试任务 taskId。' },
        evidenceIds: { type: 'array', items: { type: 'string' }, description: '可选：仅靶向补拉指定的 final 证据 ID。' },
      },
      required: ['taskId'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          taskId: { type: 'string' },
          attempt: { type: 'number' },
          verdict: { type: 'string' },
          verdictDetail: { type: 'object' },
          collected: { type: 'array', items: { type: 'object' } },
          missing: { type: 'array', items: { type: 'object' } },
          errors: { type: 'array', items: { type: 'object' } },
          archiveDir: { type: 'string' },
        },
        required: ['taskId', 'attempt', 'verdict', 'collected', 'missing', 'errors'],
      },
      render: renderText((_args, value) => {
        if (!value) return 'remote_test_collect: 无返回'
        const lines = [
          `证据采集 ${value.taskId} (attempt=${value.attempt ?? 1}) → verdict=${value.verdict ?? 'NOT_RUN'}`,
          `已校验落盘：${Array.isArray(value.collected) ? value.collected.length : 0}，缺失：${Array.isArray(value.missing) ? value.missing.length : 0}，错误：${Array.isArray(value.errors) ? value.errors.length : 0}`,
        ]
        const reasons = value.verdictDetail?.reasons
        if (Array.isArray(reasons) && reasons.length > 0) {
          lines.push(`裁决原因：${reasons.join(', ')}`)
        }
        return lines.join('\n')
      }),
    },
    async execute(args) {
      const res = await manager.collect({
        taskId: args?.taskId,
        evidenceIds: args?.evidenceIds,
      })
      audit?.record?.('remote_test.tool_collect', {
        taskId: res.taskId,
        attempt: res.attempt,
        verdict: res.verdict,
        collectedCount: Array.isArray(res.collected) ? res.collected.length : 0,
      })
      return res
    },
  })

  reg({
    name: 'remote_test_cancel',
    description: '幂等取消远程测试任务。若任务已处于终态则保持原状与既有裁决（绝不覆盖 PASS/FAIL）。',
    parameters: {
      type: 'object',
      properties: {
        taskId: { type: 'string', description: '远程测试任务 taskId。' },
        reason: { type: 'string', description: '取消原因（可选）。' },
      },
      required: ['taskId'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          taskId: { type: 'string' },
          attempt: { type: 'number' },
          alreadyTerminal: { type: 'boolean' },
          status: { type: 'object' },
          cancelReason: { type: 'string' },
          endedAt: { type: 'number' },
          lastSeq: { type: 'number' },
          nextCursor: { type: 'number' },
          events: { type: 'array', items: { type: 'object' } },
        },
        required: ['taskId', 'attempt', 'alreadyTerminal', 'status'],
      },
      render: renderText((_args, value) => {
        if (!value) return 'remote_test_cancel: 无返回'
        const st = value.status ?? {}
        return value.alreadyTerminal
          ? `任务 ${value.taskId} 已处于终态（exec=${st.exec ?? '?'} verdict=${st.verdict ?? '?'}），保持不变。`
          : `任务 ${value.taskId} 取消已受理（exec=${st.exec ?? '?'} verdict=${st.verdict ?? '?'}）。`
      }),
    },
    async execute(args) {
      const res = await manager.cancel({
        taskId: args?.taskId,
        reason: args?.reason,
      })
      audit?.record?.('remote_test.tool_cancel', {
        taskId: res.taskId,
        exec: res.status?.exec,
        alreadyTerminal: res.alreadyTerminal === true,
      })
      return res
    },
  })

  return disposers
}
