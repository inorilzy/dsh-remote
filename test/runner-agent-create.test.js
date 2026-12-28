/**
 * in-process 后端创建 agent 的契约。
 *
 * 回归：DSH v0.2.3-alpha.4 之后移除了 `agentLoop.createAgent()`，副机上的 agent 任务
 * 全部失败为 `agentLoop.createAgent is not a function`，而自检仍报 ready。
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { InProcessRunner } from '../lib/node/runner.js'

/** 新版 DSH 的最小替身：agentLoop 只剩 config，创建入口在 agents 上。 */
function makeCtx({ agentPresets } = {}) {
  const calls = { create: [], mount: [], disposed: 0 }
  const agentCtx = { name: 'agent-ctx' }
  const agents = {
    async create(options) {
      calls.create.push(options)
      await options.setup?.(agentCtx, {})
      const events = []
      const agent = {
        id: options.sessionId,
        session: { id: options.sessionId, ownEvents: () => events },
        followup(message) {
          events.push({ type: 'assistant/message', data: { message: { content: [{ type: 'text', text: `done: ${message.content[0].text}` }] } } })
        },
        whenIdle: async () => {},
        cancel() {},
      }
      return { agent, dispose: async () => { calls.disposed++ } }
    },
  }
  const presets = agentPresets && {
    ...agentPresets,
    async mount(ctx, id) { calls.mount.push({ ctx, id }) },
  }
  const services = { agentLoop: { config: {} }, agents, sessions: { get: () => undefined }, agentPresets: presets }
  return { ctx: { get: (name) => services[name], on: () => () => {} }, calls, agentCtx, services }
}

const task = { taskId: 't-1', goal: 'hello', cwd: '/work', timeoutMs: 5000 }

test('agent 任务经 agents.create 创建，不依赖已移除的 agentLoop.createAgent', async () => {
  const { ctx, calls } = makeCtx()
  const result = await new InProcessRunner({ ctx, nodeId: 'n' }).run(task)
  assert.equal(result.ok, true, result.stderr)
  assert.equal(result.final, 'done: hello')
  assert.equal(calls.create[0].sessionId, 'session-remote-t-1')
  assert.deepEqual(calls.create[0].meta, { cwd: '/work' })
  assert.ok(calls.create[0].signal instanceof AbortSignal)
  assert.equal(calls.disposed, 1)
})

test('有默认 preset 时在 setup 里挂载（否则 agent 没有工具）', async () => {
  const { ctx, calls, agentCtx } = makeCtx({ agentPresets: { defaultId: 'standard' } })
  const result = await new InProcessRunner({ ctx, nodeId: 'n' }).run(task)
  assert.equal(result.ok, true, result.stderr)
  assert.deepEqual(calls.mount, [{ ctx: agentCtx, id: 'standard' }])
})

test('preset 服务没有默认值时不挂载，任务照常执行', async () => {
  const { ctx, calls } = makeCtx({ agentPresets: { defaultId: undefined } })
  const result = await new InProcessRunner({ ctx, nodeId: 'n' }).run(task)
  assert.equal(result.ok, true, result.stderr)
  assert.equal(calls.mount.length, 0)
})

test('没有 agents.create 时 available 为 false（自检不得误报 ready）', () => {
  const { ctx, services } = makeCtx()
  services.agents = undefined
  assert.equal(new InProcessRunner({ ctx, nodeId: 'n' }).available, false)
})
