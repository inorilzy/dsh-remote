/**
 * 短期一次性邀请与可撤销设备凭据存储回归（PRD §3 R05 & R06）：
 *
 *   - lib/pairing.js：带/不带 inviteId 往返、非法 inviteId 编码忽略与解码拒绝、零依赖不抛
 *   - invite TTL：默认 5 分钟过期、自定义短 TTL 自动过期、listInvites 实时计算 expired
 *   - 一次性兑换与认证：首连成功签发设备凭据、同节点重连放行、跨节点/二次 redeemInvite 拒绝、
 *     nodeId 绑定校验、撤销邀请拒绝、撤销设备立即阻断且不影响其他设备
 *   - 磁盘持久化与脱敏：重开 store 状态不丢、invites.json 与 listInvites()/listCredentials()
 *     及日志均绝不含明文 token
 *   - deriveDeviceState：完整覆盖 PRD §3 R06 六态与安全优先级
 */
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { PAIR_SCHEME, decodePairCode, encodePairCode, expandPairConfig } from '../lib/pairing.js'
import {
  CREDENTIAL_STATUS,
  DEFAULT_INVITE_TTL_MS,
  DEVICE_STATE,
  INVITE_STATUS,
  createInviteStore,
  deriveDeviceState,
} from '../lib/hub/invite-store.js'

function makeTempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-invite-store-'))
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

/* ══════════════════ lib/pairing.js：inviteId 支持与零依赖不变量 ══════════════════ */

test('pairing.js 保持零 import 且永不抛（null / 非对象安全降级）', () => {
  const src = fs.readFileSync(path.resolve('lib/pairing.js'), 'utf8')
  assert.equal(/^\s*import\s+/m.test(src), false, 'lib/pairing.js 不得包含任何 import')
  assert.equal(encodePairCode(null), '')
  assert.equal(encodePairCode({ hubUrl: 'ws://127.0.0.1:19387/api/remote-agent/node', inviteId: 12345 }) !== '', true)
  const dec = decodePairCode(null)
  assert.equal(dec.ok, false)
})

test('pairing.js 支持带与不带 inviteId 的 v:1 往返并保持向后兼容', () => {
  const legacyCode = encodePairCode({
    hubUrl: 'ws://192.168.1.20:19387/api/remote-agent/node',
    token: 'nt_legacy',
    nodeId: 'win-legacy',
  })
  const legacyDec = decodePairCode(legacyCode)
  assert.equal(legacyDec.ok, true)
  assert.equal(legacyDec.payload.v, 1)
  assert.equal(legacyDec.payload.inviteId, undefined)

  const inviteCode = encodePairCode({
    hubUrl: 'ws://192.168.1.20:19387/api/remote-agent/node',
    token: 'invt_secret_token_1234',
    nodeId: 'win-pc',
    inviteId: 'inv_0123456789abcdef',
  })
  const inviteDec = decodePairCode(inviteCode)
  assert.equal(inviteDec.ok, true)
  assert.equal(inviteDec.payload.v, 1)
  assert.equal(inviteDec.payload.inviteId, 'inv_0123456789abcdef')
  assert.equal(inviteDec.payload.token, 'invt_secret_token_1234')

  const expanded = expandPairConfig({ pair: inviteCode })
  assert.equal(expanded.error, '')
  assert.equal(expanded.config.inviteId, 'inv_0123456789abcdef')
  assert.equal(expanded.config.pair, undefined)
})

test('pairing.js 编码省略非法 inviteId，解码拒绝非法 inviteId 并返回中文错误', () => {
  const encoded = encodePairCode({
    hubUrl: 'ws://192.168.1.20:19387/api/remote-agent/node',
    token: 'invt_abc',
    inviteId: 'bad id with spaces!',
  })
  const decEncoded = decodePairCode(encoded)
  assert.equal(decEncoded.ok, true)
  assert.equal(decEncoded.payload.inviteId, undefined)

  const badInputs = [
    { v: 1, hubUrl: 'ws://h:1/x', inviteId: 'ab' }, // 太短（<4）
    { v: 1, hubUrl: 'ws://h:1/x', inviteId: 'a'.repeat(65) }, // 太长（>64）
    { v: 1, hubUrl: 'ws://h:1/x', inviteId: 'inv/../../etc' }, // 含非法字符
    { v: 1, hubUrl: 'ws://h:1/x', inviteId: 42 }, // 非字符串
  ]
  for (const payload of badInputs) {
    const raw = PAIR_SCHEME + Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')
    const dec = decodePairCode(raw)
    assert.equal(dec.ok, false)
    assert.match(dec.error, /inviteId 不合法/)
  }
})

/* ══════════════════ Invite TTL 过期行为 ══════════════════ */

test('createInvite 默认 5 分钟 TTL，并在到达 expiresAt 后自动过期', (t) => {
  const dir = makeTempDir(t)
  let nowMs = 1_700_000_000_000
  const store = createInviteStore({ stateDir: dir, now: () => nowMs })

  assert.equal(DEFAULT_INVITE_TTL_MS, 5 * 60 * 1000)
  const created = store.createInvite({ label: 'Home PC' })
  assert.match(created.inviteId, /^inv_[a-f0-9]{16}$/)
  assert.match(created.token, /^invt_[A-Za-z0-9_-]{32}$/)
  assert.equal(created.ttlMs, DEFAULT_INVITE_TTL_MS)
  assert.equal(created.expiresAt, nowMs + DEFAULT_INVITE_TTL_MS)
  assert.equal(created.status, INVITE_STATUS.ACTIVE)

  nowMs += DEFAULT_INVITE_TTL_MS - 1
  assert.equal(store.listInvites()[0].status, INVITE_STATUS.ACTIVE)
  assert.equal(store.listInvites()[0].remainingMs, 1)

  nowMs += 1
  assert.equal(store.listInvites()[0].status, INVITE_STATUS.EXPIRED)
  assert.equal(store.listInvites()[0].remainingMs, 0)

  const res = store.redeemInvite({ token: created.token, nodeId: 'home-pc' })
  assert.equal(res.ok, false)
  assert.equal(res.code, 'INVITE_EXPIRED')
})

test('自定义短 TTL 邀请过期后 authenticateNode 拒绝并标记 expired', (t) => {
  const dir = makeTempDir(t)
  let nowMs = 1_700_000_000_000
  const store = createInviteStore({ stateDir: dir, now: () => nowMs })

  const inv = store.createInvite({ ttlMs: 1500, label: 'Short Invite' })
  assert.equal(inv.ttlMs, 1500)
  nowMs += 1500

  const auth = store.authenticateNode({ token: inv.token, nodeId: 'win-short' })
  assert.equal(auth.ok, false)
  assert.equal(auth.code, 'INVITE_EXPIRED')
  assert.equal(store.listInvites()[0].status, INVITE_STATUS.EXPIRED)
})

/* ══════════════════ 一次性兑换、重连与撤销 ══════════════════ */

test('一次性兑换：首次认证签发设备凭据、同节点可重连、跨节点与二次 redeemInvite 拒绝', (t) => {
  const dir = makeTempDir(t)
  let nowMs = 1_700_000_000_000
  const store = createInviteStore({ stateDir: dir, now: () => nowMs })

  const inv = store.createInvite({ label: 'Home PC', scope: { modes: ['web'] } })

  // 首次连接通过 authenticateNode 自动兑换一次性邀请
  const first = store.authenticateNode({ token: inv.token, nodeId: 'home-pc' })
  assert.equal(first.ok, true)
  assert.equal(first.kind, 'invite_redeemed')
  assert.equal(first.nodeId, 'home-pc')
  assert.equal(first.inviteId, inv.inviteId)
  assert.match(first.credId, /^cred_[a-f0-9]{16}$/)

  // 再次调用 redeemInvite 必被拒绝
  const secondRedeem = store.redeemInvite({ token: inv.token, nodeId: 'home-pc' })
  assert.equal(secondRedeem.ok, false)
  assert.equal(secondRedeem.code, 'INVITE_ALREADY_USED')

  // 同一已配对节点重连应命中设备凭据（即使过了邀请 TTL 仍可用，直到被撤销）
  nowMs += DEFAULT_INVITE_TTL_MS + 60_000
  const reconnect = store.authenticateNode({ token: inv.token, nodeId: 'home-pc' })
  assert.equal(reconnect.ok, true)
  assert.equal(reconnect.kind, 'device_credential')
  assert.equal(reconnect.nodeId, 'home-pc')
  assert.equal(reconnect.credId, first.credId)

  // 另一台节点重放同一 token 必被拒绝
  const replay = store.authenticateNode({ token: inv.token, nodeId: 'evil-pc' })
  assert.equal(replay.ok, false)
  assert.equal(replay.code, 'INVITE_ALREADY_USED')
})

test('绑定 nodeId 的邀请拒绝不匹配节点，且不消耗原邀请', (t) => {
  const dir = makeTempDir(t)
  const store = createInviteStore({ stateDir: dir })

  const inv = store.createInvite({ nodeId: 'win-bound' })
  const wrong = store.redeemInvite({ token: inv.token, nodeId: 'win-other' })
  assert.equal(wrong.ok, false)
  assert.equal(wrong.code, 'NODE_ID_MISMATCH')
  assert.equal(store.listInvites()[0].status, INVITE_STATUS.ACTIVE)

  const right = store.redeemInvite({ token: inv.token, nodeId: 'win-bound' })
  assert.equal(right.ok, true)
  assert.equal(right.nodeId, 'win-bound')
})

test('revokeInvite 拒绝未兑换邀请；revokeDevice 立即阻断对应设备且不影响其他设备', (t) => {
  const dir = makeTempDir(t)
  const store = createInviteStore({ stateDir: dir })

  // 撤销未兑换邀请
  const invRevoked = store.createInvite({ label: 'Unused' })
  const revInvRes = store.revokeInvite(invRevoked.inviteId)
  assert.equal(revInvRes.ok, true)
  assert.equal(revInvRes.status, INVITE_STATUS.REVOKED)
  const useRevokedInv = store.authenticateNode({ token: invRevoked.token, nodeId: 'any-pc' })
  assert.equal(useRevokedInv.ok, false)
  assert.equal(useRevokedInv.code, 'INVITE_REVOKED')

  // 配对两台设备
  const homeInv = store.createInvite({ label: 'Home PC' })
  const companyInv = store.createInvite({ label: 'Company PC' })
  const homeAuth = store.authenticateNode({ token: homeInv.token, nodeId: 'home-pc' })
  const companyAuth = store.authenticateNode({ token: companyInv.token, nodeId: 'company-pc' })
  assert.equal(homeAuth.ok, true)
  assert.equal(companyAuth.ok, true)

  // 单独撤销 Home PC，不影响 Company PC
  const revDevRes = store.revokeDevice('home-pc')
  assert.equal(revDevRes.ok, true)
  assert.equal(revDevRes.revokedCount, 1)

  const homeAgain = store.authenticateNode({ token: homeInv.token, nodeId: 'home-pc' })
  assert.equal(homeAgain.ok, false)
  assert.equal(homeAgain.code, 'DEVICE_REVOKED')

  const homeFromOther = store.authenticateNode({ token: homeInv.token, nodeId: 'other-pc' })
  assert.equal(homeFromOther.ok, false)
  assert.equal(homeFromOther.code, 'DEVICE_REVOKED')

  const companyAgain = store.authenticateNode({ token: companyInv.token, nodeId: 'company-pc' })
  assert.equal(companyAgain.ok, true)
  assert.equal(companyAgain.kind, 'device_credential')

  // 也支持按 credId 撤销
  const revCompany = store.revokeDevice(companyAuth.credId)
  assert.equal(revCompany.ok, true)
  const companyBlocked = store.authenticateNode({ token: companyInv.token, nodeId: 'company-pc' })
  assert.equal(companyBlocked.ok, false)
  assert.equal(companyBlocked.code, 'DEVICE_REVOKED')
})

/* ══════════════════ 持久化与凭据脱敏 ══════════════════ */

test('磁盘持久化跨重载生效，且 invites.json、list 接口与日志均不含明文 token', (t) => {
  const dir = makeTempDir(t)
  const logs = []
  let nowMs = 1_700_000_000_000
  const file = path.join(dir, 'invites.json')

  const store1 = createInviteStore({
    file,
    now: () => nowMs,
    log: (level, msg, extra) => logs.push({ level, msg, extra }),
  })

  const invActive = store1.createInvite({ label: 'Pending PC' })
  const invPaired = store1.createInvite({ label: 'Paired PC' })
  const invRevoked = store1.createInvite({ label: 'Revoked PC' })

  const pairedAuth = store1.authenticateNode({ token: invPaired.token, nodeId: 'paired-pc' })
  assert.equal(pairedAuth.ok, true)
  const revAuth = store1.authenticateNode({ token: invRevoked.token, nodeId: 'revoked-pc' })
  assert.equal(revAuth.ok, true)
  assert.equal(store1.revokeDevice('revoked-pc').ok, true)

  // 检查磁盘文件绝不包含任何明文 token
  const rawDisk = fs.readFileSync(file, 'utf8')
  for (const rawToken of [invActive.token, invPaired.token, invRevoked.token]) {
    assert.equal(rawDisk.includes(rawToken), false, 'invites.json 不得包含明文 token')
  }

  // 检查 listInvites / listCredentials 不含 token 与 tokenHash
  const invitesView = store1.listInvites()
  const credsView = store1.listCredentials()
  assert.equal(invitesView.length, 3)
  assert.equal(credsView.length, 2)
  for (const item of [...invitesView, ...credsView]) {
    assert.equal('token' in item, false)
    assert.equal('tokenHash' in item, false)
  }
  const serializedViews = JSON.stringify({ invitesView, credsView, logs })
  for (const rawToken of [invActive.token, invPaired.token, invRevoked.token]) {
    assert.equal(serializedViews.includes(rawToken), false, '列表视图与日志均不得包含明文 token')
  }

  // 重载新实例：持久化状态全部保留
  const store2 = createInviteStore({ file, now: () => nowMs })
  assert.equal(store2.listInvites().length, 3)
  assert.equal(store2.listCredentials().length, 2)

  // 已配对设备仍可重连
  const reconn = store2.authenticateNode({ token: invPaired.token, nodeId: 'paired-pc' })
  assert.equal(reconn.ok, true)
  assert.equal(reconn.kind, 'device_credential')

  // 已撤销设备重启后仍立即返回 DEVICE_REVOKED
  const blocked = store2.authenticateNode({ token: invRevoked.token, nodeId: 'revoked-pc' })
  assert.equal(blocked.ok, false)
  assert.equal(blocked.code, 'DEVICE_REVOKED')

  // 尚未兑换的活跃邀请重启后仍可兑换一次
  const redeemedAfterRestart = store2.authenticateNode({ token: invActive.token, nodeId: 'pending-pc' })
  assert.equal(redeemedAfterRestart.ok, true)
  assert.equal(redeemedAfterRestart.kind, 'invite_redeemed')

  // 重启后创建新邀请并在时间推进后自动按过期处理
  const invLater = store2.createInvite({ label: 'Expire After Reload', ttlMs: 1000 })
  nowMs += 1000
  const store3 = createInviteStore({ file, now: () => nowMs })
  const expiredAfterReload = store3.authenticateNode({ token: invLater.token, nodeId: 'late-pc' })
  assert.equal(expiredAfterReload.ok, false)
  assert.equal(expiredAfterReload.code, 'INVITE_EXPIRED')
})

test('边界校验：未知邀请、已兑换邀请不可再撤销、损坏磁盘文件降级不崩', (t) => {
  const dir = makeTempDir(t)
  const file = path.join(dir, 'invites.json')
  const warnings = []

  fs.writeFileSync(file, '{not valid json', 'utf8')
  const store = createInviteStore({
    file,
    log: (level, msg) => {
      if (level === 'warn') warnings.push(msg)
    },
  })
  assert.equal(warnings.length, 1)
  assert.deepEqual(store.listInvites(), [])
  assert.deepEqual(store.listCredentials(), [])

  assert.equal(store.redeemInvite({ token: 'invt_unknown', nodeId: 'win-1' }).code, 'INVALID_INVITE')
  assert.equal(store.authenticateNode({ token: 'invt_unknown', nodeId: 'win-1' }).code, 'INVALID_INVITE')
  assert.equal(store.revokeInvite('inv_missing').code, 'INVITE_NOT_FOUND')
  assert.equal(store.revokeDevice('missing-node').code, 'CREDENTIAL_NOT_FOUND')

  const inv = store.createInvite({ label: 'Redeemed Once' })
  assert.equal(store.redeemInvite({ token: inv.token, nodeId: 'win-1' }).ok, true)
  assert.equal(store.revokeInvite(inv.inviteId).code, 'INVITE_ALREADY_USED')
})

/* ══════════════════ PRD §3 R06 设备状态推导 ══════════════════ */

test('deriveDeviceState 覆盖 R06 全部六种用户可见状态与优先级', () => {
  // 1. unconfirmed：待确认邀请或未配对
  const unconfirmedEmpty = deriveDeviceState({})
  assert.equal(unconfirmedEmpty.state, DEVICE_STATE.UNCONFIRMED)
  assert.ok(unconfirmedEmpty.label.length > 0)
  assert.ok(unconfirmedEmpty.actions.includes('approve'))

  const unconfirmedInvite = deriveDeviceState({
    pendingInvite: { status: INVITE_STATUS.ACTIVE, remainingMs: 120_000 },
  })
  assert.equal(unconfirmedInvite.state, DEVICE_STATE.UNCONFIRMED)
  assert.equal(unconfirmedInvite.remainingMs, 120_000)

  // 2. offline：已配对但未在线
  const offline = deriveDeviceState({
    node: { nodeId: 'win-1', online: false, lastSeen: 1_700_000_000_000 },
    credential: { status: CREDENTIAL_STATUS.ACTIVE },
  })
  assert.equal(offline.state, DEVICE_STATE.OFFLINE)
  assert.ok(offline.actions.includes('reconnect'))
  assert.equal(offline.canDispatch, false)

  // 3. restricted：在线但桌面锁定 / 受限 / 自检未通过
  const restricted = deriveDeviceState({
    node: { nodeId: 'win-1', online: true, desktopLocked: true, restrictedReason: '桌面已锁定' },
    credential: { status: CREDENTIAL_STATUS.ACTIVE },
  })
  assert.equal(restricted.state, DEVICE_STATE.RESTRICTED)
  assert.match(restricted.reason, /桌面已锁定/)
  assert.ok(restricted.actions.includes('selfcheck'))
  assert.equal(restricted.canDispatch, false)

  // 4. ready：在线、已确认、无受限、空闲
  const ready = deriveDeviceState({
    node: { nodeId: 'win-1', online: true, taskCount: 3, runningTasks: 0 },
    credential: { status: CREDENTIAL_STATUS.ACTIVE },
  })
  assert.equal(ready.state, DEVICE_STATE.READY)
  assert.ok(ready.actions.includes('dispatch'))
  assert.equal(ready.canDispatch, true)

  // 5. busy：在线且有运行中任务或桌面忙碌
  const busy = deriveDeviceState({
    node: { nodeId: 'win-1', online: true, runningTasks: 1 },
    credential: { status: CREDENTIAL_STATUS.ACTIVE },
  })
  assert.equal(busy.state, DEVICE_STATE.BUSY)
  assert.ok(busy.actions.includes('view_running'))

  // 6. revoked_or_changed：凭据已撤销或身份指纹变化（最高安全优先级，即使 online=true）
  const revoked = deriveDeviceState({
    node: { nodeId: 'win-1', online: true },
    credential: { status: CREDENTIAL_STATUS.REVOKED },
  })
  assert.equal(revoked.state, DEVICE_STATE.REVOKED_OR_CHANGED)
  assert.ok(revoked.actions.includes('reauthorize'))
  assert.equal(revoked.canDispatch, false)

  const changed = deriveDeviceState({
    node: { nodeId: 'win-1', online: true, identityChanged: true },
    credential: { status: CREDENTIAL_STATUS.ACTIVE },
  })
  assert.equal(changed.state, DEVICE_STATE.REVOKED_OR_CHANGED)
  assert.match(changed.reason, /指纹/)
  assert.equal(changed.canDispatch, false)
})
