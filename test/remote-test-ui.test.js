import assert from 'node:assert/strict'
import fs from 'node:fs'
import test from 'node:test'
import vm from 'node:vm'
import { setImmediate } from 'node:timers/promises'
import { buildPreviewSummary } from '../lib/remote-test-contract.js'

const client = fs.readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8')
const API = '/api/remote-agent/ui'

// 运行真实 factory 和点击回调。每个有状态组件按名称和 key 保留 hooks，定时器由测试推进。
function panel(responses = {}) {
  const slots = new Map()
  const hooks = new Map()
  const timers = new Map()
  const requests = []
  const copied = []
  let current
  let nodes
  let now = Date.now()
  const React = {
    createElement(type, props, ...children) {
      if (typeof type !== 'function') return { type, props: props || {}, children: children.flat() }
      const parent = current
      const key = type.name + ':' + (props?.key || '')
      if (!hooks.has(key)) hooks.set(key, [])
      current = { values: hooks.get(key), index: 0 }
      const tree = type(props || {})
      current = parent
      return tree
    },
    useRef(value) {
      return current.values[current.index++] ??= { current: value }
    },
    useState(value) {
      const ref = React.useRef(value)
      ref.set ??= next => { ref.current = typeof next === 'function' ? next(ref.current) : next }
      return [ref.current, ref.set]
    },
    useEffect(effect, deps) {
      const ref = React.useRef(null)
      if (ref.current && deps.every((d, i) => d === ref.current[i])) return
      ref.cleanup?.()
      ref.current = deps
      ref.cleanup = effect()
    },
  }
  const window = {
    location: {}, confirm: () => true,
    __ModuleLoader__: { load({ id, factory }) {
      assert.equal(id, 'dsh-remote-agent')
      const plugin = factory(name => { assert.equal(name, 'react'); return React })
      plugin.apply({ slots: {
        inject: (name, register) => register(),
        register: (entry, component) => slots.set(entry.name, { entry, component }),
      } })
    } },
  }
  vm.runInNewContext(client, {
    window, navigator: { clipboard: { writeText: async text => { copied.push(text) } } },
    Date: class extends Date { static now() { return now } },
    setInterval(fn, ms) { timers.set(fn, ms); return fn },
    clearInterval(fn) { timers.delete(fn) },
    async fetch(url, opts) {
      assert.ok(url.startsWith(API + '/'))
      const path = url.slice(API.length)
      requests.push([opts.method || 'GET', path, opts.body && JSON.parse(opts.body)])
      const result = responses[path] || {}
      return { ok: !result.error, json: async () => structuredClone(result) }
    },
  })
  function render() {
    nodes = []
    function visit(node) {
      if (!node || typeof node !== 'object' || node.type === 'style') return
      nodes.push(node)
      node.children.forEach(visit)
    }
    visit(React.createElement(slots.get('main').component))
  }
  async function settle() {
    render()
    await setImmediate()
    render()
    await setImmediate()
    render()
  }
  return {
    slots, requests, copied, timers, settle,
    find: type => nodes.find(n => n.type === type),
    buttons: () => nodes.filter(n => n.type === 'button').map(n => n.children[0]),
    text: () => nodes.flatMap(n => n.children.filter(c => typeof c === 'string')).join(' '),
    async click(label) {
      const button = nodes.find(n => n.type === 'button' && n.children.includes(label))
      assert.ok(button && !button.props.disabled, '按钮不可用：' + label)
      await button.props.onClick()
      await settle()
    },
    async advance(ms) {
      now += ms
      for (const [fn, delay] of timers) if (ms >= delay) fn()
      await setImmediate()
      await settle()
    },
  }
}

test('远程面板保持插槽、4 秒刷新和原有副机接入入口', async () => {
  const ui = panel()
  assert.equal(ui.slots.get('sidebar.panellist').entry.id, 'dsh-remote-agent')
  assert.equal(ui.slots.get('main').entry.key, 'dsh-remote-agent')
  await ui.settle()
  assert.deepEqual([...ui.timers.values()], [4000])
  assert.match(ui.text(), /副机接入/)
  assert.match(client, /复制 pair 配置行/)
  assert.match(client, /loadPair/)
  assert.ok(!ui.requests.some(([, path]) => path === '/invites' || path === '/remote-tests'))
})

test('设备页只在创建时展示配对码，支持复制、到期隐藏和两种撤销', async () => {
  const expiresAt = Date.now() + 300000
  const invite = { inviteId: 'one', status: 'active', expiresAt, createdAt: Date.now() }
  const pairCode = 'dshra1://example'
  const data = {
    invites: [{ ...invite, token: 'never-display', pairCode }, ...['expired', 'redeemed', 'revoked'].map(status => ({ ...invite, status, inviteId: status }))],
    devices: [{ nodeId: 'win', state: 'ready', label: '可接单', credentialStatus: 'active' }],
    credentials: [{ nodeId: 'win', credId: 'device-1', status: 'active', token: 'never-display' }],
  }
  const ui = panel({ '/invites': data, '/invites/create': { ...invite, pairCode } })
  await ui.settle()
  await ui.click('远程设备')
  for (const label of ['有效', '已兑换', '已过期', '已撤销', '可接单', 'device-1']) assert.ok(ui.text().includes(label))
  assert.doesNotMatch(ui.text(), /never-display|dshra1/)
  await ui.click('创建 5 分钟邀请')
  assert.match(ui.text(), /dshra1:\/\/example/)
  await ui.click('复制配对码')
  assert.deepEqual(ui.copied, [pairCode])
  await ui.click('撤销邀请')
  assert.doesNotMatch(ui.text(), /dshra1/)
  await ui.click('撤销设备')
  await ui.click('创建 5 分钟邀请')
  await ui.advance(301000)
  assert.doesNotMatch(ui.text(), /dshra1/)
  assert.deepEqual(ui.requests.filter(([method, path]) => method === 'POST' && path !== '/diag'), [
    ['POST', '/invites/create', { ttlMs: 300000 }], ['POST', '/invites/revoke', { inviteId: 'one' }],
    ['POST', '/devices/revoke', { nodeId: 'win' }], ['POST', '/invites/create', { ttlMs: 300000 }],
  ])
})

const summary = buildPreviewSummary({
  schemaVersion: 1, target: 'windows-web', project: 'demo', deviceId: 'win', goal: '验证设置',
  package: { ref: 'demo.tgz', name: 'demo', version: '1', bytes: 8, sha256: 'a'.repeat(64) },
  template: 'W01', fixture: 'example', criteria: ['打开面板'], required: ['report.json'],
})

test('五段预览显示缺项和未绑定来源，批准与启动分开，已派发、已拒绝和过期预览不再提供操作', async () => {
  const p = { previewId: 'p1', attempt: 1, summary, sourceUnbound: true, missing: ['device_offline:win'],
    approval: { status: 'pending' }, expiresAt: Date.now() + 60000 }
  const data = { previews: [p, { ...p, previewId: 'old', expiresAt: 1 }, { ...p, previewId: 'no', approval: { status: 'rejected' } }], tasks: [] }
  const ui = panel({ '/remote-tests': data })
  await ui.settle()
  await ui.click('远程测试')
  for (const text of ['待处理预览 · 1', '目标', '输入', '要求', '交付', '影响', '来源未绑定', 'device_offline:win', 'demo.tgz', '打开面板']) {
    assert.ok(ui.text().includes(text), text)
  }
  assert.deepEqual(ui.buttons().slice(-2), ['批准执行', '拒绝'])
  assert.ok(!ui.buttons().includes('开始执行'))
  p.approval.status = 'approved'
  await ui.click('批准执行')
  assert.doesNotMatch(ui.text(), /批准执行/)
  await ui.click('开始执行')
  await ui.click('开始执行')
  data.tasks.push({ ...task, previewId: 'p1' })
  await ui.advance(4000)
  assert.doesNotMatch(ui.text(), /开始执行|批准执行/)
  data.previews.push({ ...p, previewId: 'p2', approval: { status: 'pending' } })
  await ui.advance(4000)
  await ui.click('拒绝')
  const posts = ui.requests.filter(([method, path]) => method === 'POST' && path.startsWith('/remote-tests/'))
  assert.deepEqual(posts, [
    ['POST', '/remote-tests/approve', { previewId: 'p1' }],
    ['POST', '/remote-tests/start', { previewId: 'p1', requestId: 'ui-p1' }],
    ['POST', '/remote-tests/start', { previewId: 'p1', requestId: 'ui-p1' }],
    ['POST', '/remote-tests/reject', { previewId: 'p2' }],
  ])
})

const task = {
  taskId: 't+1', attempt: 2, package: summary.inputs.package, candidateSha: 'abc123', deviceId: 'win', target: 'windows-web',
  status: { exec: 'running', conn: 'online', evidence: 'none', verdict: 'pending' },
  gaps: [], evidenceProgress: { collectedCount: 1, totalFinal: 3, missingCount: 2 },
}

test('任务支持停止、补取、重测，详情增量显示事件、验收行和 Hub 核验图片', async () => {
  const data = { tasks: [task] }
  const detail = '/remote-tests/detail?taskId=t%2B1&cursor='
  const ui = panel({
    '/remote-tests': data,
    [detail + '0']: { task: { events: [{ seq: 1, stage: 'running', reason: 'first' }], gaps: [], nextCursor: 1 } },
    [detail + '1']: { task: { events: [{ seq: 2, stage: 'failed', reason: 'second' }], gaps: [], nextCursor: 2 } },
    [detail + '2']: { task: { events: [], gaps: [], nextCursor: 2 } },
    '/remote-tests/collect': { collected: [{ id: 'shot&1', role: 'final', mediaType: 'image/png' },
      { id: 'trace', role: 'diagnostic', mediaType: 'image/png' }], errors: [] },
  })
  await ui.settle()
  await ui.click('远程测试')
  for (const text of ['执行', '运行中', '连接', '在线', '证据', '验收', '待核验', '第 2 次', '已收 1/3', 'abc123']) assert.ok(ui.text().includes(text), text)
  assert.doesNotMatch(ui.text(), /重新测试/)
  await ui.click('展开详情')
  assert.match(ui.text(), /first/)
  data.tasks = [{ ...task, status: { ...task.status, exec: 'failed', verdict: 'FAIL', evidence: 'incomplete' },
    report: { actualAgent: 'web-agent', exitReason: 'blocked-test', results: [
      { action: '点击', expected: '打开', observed: '空白', status: 'FAIL', evidenceIds: ['missing'] },
    ] } }]
  await ui.click('停止')
  assert.doesNotMatch(ui.text(), /停止/)
  for (const text of ['first', 'second', 'web-agent', 'blocked-test', '操作', '期望', '观察', '结论', '点击', '打开', '空白', 'FAIL']) assert.ok(ui.text().includes(text), text)
  assert.equal(ui.find('a').props.href, undefined)
  await ui.click('补取证据')
  const url = API + '/remote-tests/evidence?taskId=t%2B1&evidenceId=shot%261'
  assert.equal(ui.find('img').props.src, url)
  ui.find('img').props.onLoad()
  await ui.settle()
  assert.equal(ui.find('a').props.href, url)
  data.previews = [{ previewId: 'next', attempt: 3, summary, parentTaskId: task.taskId, missing: [],
    approval: { status: 'pending' }, expiresAt: Date.now() + 60000 }]
  await ui.click('重新测试')
  assert.match(ui.text(), /第 3 次预览已生成/)
  assert.ok(ui.buttons().includes('批准执行'))
  assert.ok(!ui.buttons().includes('重新测试'))
  assert.deepEqual(ui.requests.filter(([method, path]) => method === 'POST' && path.startsWith('/remote-tests/')),
    ['cancel', 'collect', 'retest'].map(name => ['POST', '/remote-tests/' + name, { taskId: task.taskId }]))
})
