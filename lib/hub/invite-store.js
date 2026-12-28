/**
 * 短期一次性邀请与可撤销设备凭据存储（PRD §3 R05 & R06），纯 Node ESM、零外部依赖。
 *
 * 安全不变量：
 *   - 磁盘与内存记录只保存 SHA-256 hex 摘要（tokenHash）与安全前缀，绝不落盘明文 token；
 *   - 原始一次性邀请 token 仅由 createInvite() 返回一次，listInvites() / listCredentials() / 日志永不回显；
 *   - 摘要比较全程使用 timingSafeEqual；
 *   - 落盘走临时文件 + rename 原子写（mode 0o600）；
 *   - 邀请默认 5 分钟过期，首次兑换原子标记 redeemed 并签发绑定到该 nodeId 的可撤销设备凭据；
 *   - 设备撤销立即持久化，后续 authenticateNode 必返回 DEVICE_REVOKED。
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const DEFAULT_INVITE_TTL_MS = 5 * 60 * 1000
export const INVITES_FILE_NAME = 'invites.json'
export const INVITE_STORE_VERSION = 1

export const INVITE_STATUS = Object.freeze({
  ACTIVE: 'active',
  REDEEMED: 'redeemed',
  EXPIRED: 'expired',
  REVOKED: 'revoked',
})

export const CREDENTIAL_STATUS = Object.freeze({
  ACTIVE: 'active',
  REVOKED: 'revoked',
})

export const DEVICE_STATE = Object.freeze({
  UNCONFIRMED: 'unconfirmed',
  OFFLINE: 'offline',
  RESTRICTED: 'restricted',
  READY: 'ready',
  BUSY: 'busy',
  REVOKED_OR_CHANGED: 'revoked_or_changed',
})

const VALID_INVITE_STATUSES = new Set(Object.values(INVITE_STATUS))
const VALID_CREDENTIAL_STATUSES = new Set(Object.values(CREDENTIAL_STATUS))
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i
const MAX_LABEL_LEN = 120

function defaultStateDir() {
  try {
    return path.join(os.homedir(), '.dsh-remote-agent')
  } catch {
    return path.join(os.tmpdir(), '.dsh-remote-agent')
  }
}

function resolveStoreFile({ file, stateDir } = {}) {
  if (typeof file === 'string' && file.trim() !== '') {
    return path.resolve(file.trim())
  }
  const dir = typeof stateDir === 'string' && stateDir.trim() !== ''
    ? path.resolve(stateDir.trim())
    : defaultStateDir()
  return path.join(dir, INVITES_FILE_NAME)
}

function cleanStr(v) {
  return typeof v === 'string' ? v.trim() : ''
}

function numOrNull(v) {
  return typeof v === 'number' && Number.isFinite(v) ? v : null
}

function cloneScope(scope) {
  if (!scope || typeof scope !== 'object' || Array.isArray(scope)) return null
  try {
    return JSON.parse(JSON.stringify(scope))
  } catch {
    return null
  }
}

function hashToken(token) {
  return createHash('sha256').update(String(token), 'utf8').digest('hex')
}

function safeHashEqual(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string') return false
  if (!SHA256_HEX_RE.test(aHex) || !SHA256_HEX_RE.test(bHex)) return false
  const ba = Buffer.from(aHex.toLowerCase(), 'hex')
  const bb = Buffer.from(bHex.toLowerCase(), 'hex')
  if (ba.length !== bb.length || ba.length === 0) return false
  return timingSafeEqual(ba, bb)
}

function newInviteId() {
  return `inv_${randomBytes(8).toString('hex')}`
}

function newInviteToken() {
  return `invt_${randomBytes(24).toString('base64url')}`
}

function newCredId() {
  return `cred_${randomBytes(8).toString('hex')}`
}

function safeTokenPrefix(token) {
  const s = cleanStr(token)
  if (s === '') return ''
  return `${s.slice(0, 9)}...`
}

function writeJsonAtomicSync(file, payload) {
  const dir = path.dirname(file)
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  const tmp = `${file}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`
  const text = `${JSON.stringify(payload, null, 2)}\n`
  try {
    fs.writeFileSync(tmp, text, { encoding: 'utf8', mode: 0o600 })
    try {
      fs.chmodSync(tmp, 0o600)
    } catch {
      /* 不支持 POSIX 权限位的文件系统忽略 */
    }
    fs.renameSync(tmp, file)
    try {
      fs.chmodSync(file, 0o600)
    } catch {
      /* 不支持 POSIX 权限位的文件系统忽略 */
    }
  } catch (err) {
    try {
      fs.rmSync(tmp, { force: true })
    } catch {
      /* 清理临时文件失败不掩盖原始错误 */
    }
    throw err
  }
}

function sanitizeStoredInvite(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const inviteId = cleanStr(raw.inviteId)
  const tokenHash = cleanStr(raw.tokenHash).toLowerCase()
  if (inviteId === '' || !SHA256_HEX_RE.test(tokenHash)) return null
  const status = VALID_INVITE_STATUSES.has(raw.status) ? raw.status : INVITE_STATUS.EXPIRED
  const createdAt = numOrNull(raw.createdAt) ?? 0
  const expiresAt = numOrNull(raw.expiresAt) ?? createdAt
  const ttlMs = numOrNull(raw.ttlMs) ?? Math.max(0, expiresAt - createdAt)
  return {
    inviteId,
    tokenHash,
    tokenPrefix: cleanStr(raw.tokenPrefix).slice(0, 16),
    nodeId: cleanStr(raw.nodeId) || null,
    label: cleanStr(raw.label).slice(0, MAX_LABEL_LEN),
    scope: cloneScope(raw.scope),
    status,
    createdAt,
    expiresAt,
    ttlMs,
    redeemedAt: numOrNull(raw.redeemedAt),
    redeemedByNodeId: cleanStr(raw.redeemedByNodeId) || null,
    credId: cleanStr(raw.credId) || null,
    revokedAt: numOrNull(raw.revokedAt),
  }
}

function sanitizeStoredCredential(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const credId = cleanStr(raw.credId)
  const nodeId = cleanStr(raw.nodeId)
  const tokenHash = cleanStr(raw.tokenHash).toLowerCase()
  if (credId === '' || nodeId === '' || !SHA256_HEX_RE.test(tokenHash)) return null
  const status = VALID_CREDENTIAL_STATUSES.has(raw.status) ? raw.status : CREDENTIAL_STATUS.REVOKED
  return {
    credId,
    nodeId,
    tokenHash,
    tokenPrefix: cleanStr(raw.tokenPrefix).slice(0, 16),
    inviteId: cleanStr(raw.inviteId) || null,
    label: cleanStr(raw.label).slice(0, MAX_LABEL_LEN),
    scope: cloneScope(raw.scope),
    status,
    createdAt: numOrNull(raw.createdAt) ?? 0,
    lastUsedAt: numOrNull(raw.lastUsedAt),
    revokedAt: numOrNull(raw.revokedAt),
  }
}

function effectiveInviteStatus(inv, nowMs) {
  if (inv.status === INVITE_STATUS.ACTIVE && nowMs >= inv.expiresAt) {
    return INVITE_STATUS.EXPIRED
  }
  return inv.status
}

function redactInvite(inv, nowMs) {
  const status = effectiveInviteStatus(inv, nowMs)
  const remainingMs = status === INVITE_STATUS.ACTIVE ? Math.max(0, inv.expiresAt - nowMs) : 0
  return {
    inviteId: inv.inviteId,
    tokenPrefix: inv.tokenPrefix,
    nodeId: inv.nodeId,
    label: inv.label,
    scope: cloneScope(inv.scope),
    status,
    createdAt: inv.createdAt,
    expiresAt: inv.expiresAt,
    ttlMs: inv.ttlMs,
    remainingMs,
    redeemedAt: inv.redeemedAt,
    redeemedByNodeId: inv.redeemedByNodeId,
    credId: inv.credId,
    revokedAt: inv.revokedAt,
  }
}

function redactCredential(cred) {
  return {
    credId: cred.credId,
    nodeId: cred.nodeId,
    tokenPrefix: cred.tokenPrefix,
    inviteId: cred.inviteId,
    label: cred.label,
    scope: cloneScope(cred.scope),
    status: cred.status,
    createdAt: cred.createdAt,
    lastUsedAt: cred.lastUsedAt,
    revokedAt: cred.revokedAt,
  }
}

/**
 * 创建 Hub 侧一次性邀请与可撤销设备凭据存储。
 *
 * @param {object} [o]
 * @param {string} [o.file] 持久化 JSON 文件路径（优先于 stateDir）
 * @param {string} [o.stateDir] Hub 状态目录（默认落 <stateDir>/invites.json）
 * @param {(level:string,msg:string,extra?:object)=>void} [o.log] 日志函数
 * @param {()=>number} [o.now] 时钟函数（默认 Date.now）
 */
export function createInviteStore({ file, stateDir, log, now } = {}) {
  const target = resolveStoreFile({ file, stateDir })
  const emitLog = typeof log === 'function' ? log : () => {}
  const clock = typeof now === 'function' ? now : () => Date.now()

  const state = {
    invites: [],
    credentials: [],
  }

  function loadFromDisk() {
    if (!fs.existsSync(target)) return
    let parsed
    try {
      parsed = JSON.parse(fs.readFileSync(target, 'utf8'))
    } catch (err) {
      emitLog('warn', 'invite store corrupt; starting empty', {
        file: target,
        error: String(err?.message ?? err),
      })
      return
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      emitLog('warn', 'invite store invalid shape; starting empty', { file: target })
      return
    }
    const rawInvites = Array.isArray(parsed.invites) ? parsed.invites : []
    const rawCreds = Array.isArray(parsed.credentials) ? parsed.credentials : []
    state.invites = rawInvites.map(sanitizeStoredInvite).filter(Boolean)
    state.credentials = rawCreds.map(sanitizeStoredCredential).filter(Boolean)
  }

  function persist() {
    writeJsonAtomicSync(target, {
      version: INVITE_STORE_VERSION,
      updatedAt: clock(),
      invites: state.invites,
      credentials: state.credentials,
    })
  }

  function findInviteByHash(candidateHash) {
    let found = null
    for (const inv of state.invites) {
      if (safeHashEqual(inv.tokenHash, candidateHash)) {
        found = inv
      }
    }
    return found
  }

  function findCredentialByHash(candidateHash) {
    let found = null
    for (const cred of state.credentials) {
      if (safeHashEqual(cred.tokenHash, candidateHash)) {
        found = cred
      }
    }
    return found
  }

  function redeemMatchedInvite(invite, cleanNodeId, nowMs) {
    if (invite.status === INVITE_STATUS.REVOKED) {
      return { ok: false, code: 'INVITE_REVOKED', reason: 'invite has been revoked' }
    }
    if (invite.status === INVITE_STATUS.REDEEMED) {
      return { ok: false, code: 'INVITE_ALREADY_USED', reason: 'invite has already been redeemed' }
    }
    if (invite.status === INVITE_STATUS.EXPIRED || nowMs >= invite.expiresAt) {
      if (invite.status !== INVITE_STATUS.EXPIRED) {
        invite.status = INVITE_STATUS.EXPIRED
        persist()
      }
      return { ok: false, code: 'INVITE_EXPIRED', reason: 'invite has expired' }
    }
    if (invite.nodeId !== null && invite.nodeId !== cleanNodeId) {
      return {
        ok: false,
        code: 'NODE_ID_MISMATCH',
        reason: `invite is bound to node ${invite.nodeId}`,
      }
    }

    const cred = {
      credId: newCredId(),
      nodeId: cleanNodeId,
      tokenHash: invite.tokenHash,
      tokenPrefix: invite.tokenPrefix,
      inviteId: invite.inviteId,
      label: invite.label,
      scope: cloneScope(invite.scope),
      status: CREDENTIAL_STATUS.ACTIVE,
      createdAt: nowMs,
      lastUsedAt: nowMs,
      revokedAt: null,
    }

    invite.status = INVITE_STATUS.REDEEMED
    invite.redeemedAt = nowMs
    invite.redeemedByNodeId = cleanNodeId
    invite.credId = cred.credId
    state.credentials.push(cred)
    persist()

    emitLog('info', 'invite redeemed and device credential issued', {
      inviteId: invite.inviteId,
      credId: cred.credId,
      nodeId: cleanNodeId,
    })

    return {
      ok: true,
      inviteId: invite.inviteId,
      credId: cred.credId,
      nodeId: cleanNodeId,
      credential: redactCredential(cred),
    }
  }

  loadFromDisk()

  return {
    file: target,

    createInvite({ nodeId, label = '', ttlMs = DEFAULT_INVITE_TTL_MS, scope = null } = {}) {
      const nowMs = clock()
      const effectiveTtl = typeof ttlMs === 'number' && Number.isFinite(ttlMs) && ttlMs > 0
        ? Math.trunc(ttlMs)
        : DEFAULT_INVITE_TTL_MS
      const boundNodeId = cleanStr(nodeId) || null
      const cleanLabel = cleanStr(label).slice(0, MAX_LABEL_LEN)
      const cleanScope = cloneScope(scope)

      const inviteId = newInviteId()
      const token = newInviteToken()
      const tokenHash = hashToken(token)
      const tokenPrefix = safeTokenPrefix(token)
      const expiresAt = nowMs + effectiveTtl

      const record = {
        inviteId,
        tokenHash,
        tokenPrefix,
        nodeId: boundNodeId,
        label: cleanLabel,
        scope: cleanScope,
        status: INVITE_STATUS.ACTIVE,
        createdAt: nowMs,
        expiresAt,
        ttlMs: effectiveTtl,
        redeemedAt: null,
        redeemedByNodeId: null,
        credId: null,
        revokedAt: null,
      }

      state.invites.push(record)
      persist()

      emitLog('info', 'one-time invite created', {
        inviteId,
        nodeId: boundNodeId,
        expiresAt,
        ttlMs: effectiveTtl,
      })

      return {
        inviteId,
        token,
        expiresAt,
        ttlMs: effectiveTtl,
        nodeId: boundNodeId,
        label: cleanLabel,
        scope: cloneScope(cleanScope),
        status: INVITE_STATUS.ACTIVE,
        createdAt: nowMs,
      }
    },

    redeemInvite({ token, nodeId } = {}) {
      const cleanToken = cleanStr(token)
      if (cleanToken === '') {
        return { ok: false, code: 'INVALID_INVITE', reason: 'invite token is required' }
      }
      const cleanNodeId = cleanStr(nodeId)
      if (cleanNodeId === '') {
        return { ok: false, code: 'INVALID_NODE_ID', reason: 'nodeId is required' }
      }
      const nowMs = clock()
      const candidateHash = hashToken(cleanToken)
      const invite = findInviteByHash(candidateHash)
      if (!invite) {
        return { ok: false, code: 'INVALID_INVITE', reason: 'unknown invite token' }
      }
      return redeemMatchedInvite(invite, cleanNodeId, nowMs)
    },

    authenticateNode({ token, nodeId } = {}) {
      const cleanToken = cleanStr(token)
      if (cleanToken === '') {
        return { ok: false, code: 'INVALID_INVITE', reason: 'token is required' }
      }
      const cleanNodeId = cleanStr(nodeId)
      const nowMs = clock()
      const candidateHash = hashToken(cleanToken)

      // 1. 优先查设备凭据：已撤销的凭据在任何情况下都必须返回 DEVICE_REVOKED
      const cred = findCredentialByHash(candidateHash)
      if (cred) {
        if (cred.status === CREDENTIAL_STATUS.REVOKED) {
          return { ok: false, code: 'DEVICE_REVOKED', reason: 'device credential has been revoked' }
        }
        if (cleanNodeId === '') {
          return { ok: false, code: 'INVALID_NODE_ID', reason: 'nodeId is required' }
        }
        if (cred.nodeId === cleanNodeId) {
          cred.lastUsedAt = nowMs
          persist()
          return {
            ok: true,
            kind: 'device_credential',
            nodeId: cred.nodeId,
            credId: cred.credId,
            ...(cred.inviteId ? { inviteId: cred.inviteId } : {}),
          }
        }
        return {
          ok: false,
          code: 'INVITE_ALREADY_USED',
          reason: 'invite or device credential is already bound to another node',
        }
      }

      if (cleanNodeId === '') {
        return { ok: false, code: 'INVALID_NODE_ID', reason: 'nodeId is required' }
      }

      // 2. 再查一次性邀请：首次有效兑换原子签发可撤销设备凭据
      const invite = findInviteByHash(candidateHash)
      if (!invite) {
        return { ok: false, code: 'INVALID_INVITE', reason: 'unknown invite or device credential' }
      }
      const redeemed = redeemMatchedInvite(invite, cleanNodeId, nowMs)
      if (!redeemed.ok) return redeemed
      return {
        ok: true,
        kind: 'invite_redeemed',
        nodeId: redeemed.nodeId,
        credId: redeemed.credId,
        inviteId: redeemed.inviteId,
      }
    },

    revokeInvite(inviteId) {
      const targetId = cleanStr(inviteId)
      if (targetId === '') {
        return { ok: false, code: 'INVALID_INVITE', reason: 'inviteId is required' }
      }
      const invite = state.invites.find((inv) => inv.inviteId === targetId)
      if (!invite) {
        return { ok: false, code: 'INVITE_NOT_FOUND', reason: 'invite not found' }
      }
      const nowMs = clock()
      if (invite.status === INVITE_STATUS.REDEEMED) {
        return {
          ok: false,
          code: 'INVITE_ALREADY_USED',
          reason: 'invite was already redeemed; revoke the device credential instead',
        }
      }
      const alreadyRevoked = invite.status === INVITE_STATUS.REVOKED
      if (!alreadyRevoked) {
        invite.status = INVITE_STATUS.REVOKED
        invite.revokedAt = nowMs
        persist()
        emitLog('info', 'invite revoked', { inviteId: targetId })
      }
      return {
        ok: true,
        inviteId: targetId,
        status: INVITE_STATUS.REVOKED,
        alreadyRevoked,
        invite: redactInvite(invite, nowMs),
      }
    },

    revokeDevice(nodeIdOrCredId) {
      const targetKey = cleanStr(nodeIdOrCredId)
      if (targetKey === '') {
        return { ok: false, code: 'INVALID_TARGET', reason: 'nodeId or credId is required' }
      }
      const matched = state.credentials.filter(
        (cred) => cred.credId === targetKey || cred.nodeId === targetKey,
      )
      if (matched.length === 0) {
        return {
          ok: false,
          code: 'CREDENTIAL_NOT_FOUND',
          reason: 'no matching device credential found',
          revokedCount: 0,
        }
      }
      const nowMs = clock()
      let revokedCount = 0
      for (const cred of matched) {
        if (cred.status !== CREDENTIAL_STATUS.REVOKED) {
          cred.status = CREDENTIAL_STATUS.REVOKED
          cred.revokedAt = nowMs
          revokedCount += 1
        }
      }
      persist()
      emitLog('info', 'device credential revoked', {
        target: targetKey,
        revokedCount,
        credIds: matched.map((c) => c.credId),
      })
      return {
        ok: true,
        target: targetKey,
        revokedCount,
        credIds: matched.map((c) => c.credId),
        credentials: matched.map(redactCredential),
      }
    },

    listInvites() {
      const nowMs = clock()
      return state.invites.map((inv) => redactInvite(inv, nowMs))
    },

    listCredentials() {
      return state.credentials.map(redactCredential)
    },
  }
}

/**
 * 推导 PRD §3 R06 的用户可见设备状态、中文标签与允许动作。
 *
 * 优先级（fail-closed）：
 *   revoked_or_changed > unconfirmed > offline > restricted > busy > ready
 *
 * @param {object} [o]
 * @param {object|null} [o.node] Hub 节点视图或运行状态
 * @param {object|null} [o.credential] 对应设备的凭据记录（或摘要）
 * @param {object|null} [o.pendingInvite] 尚未兑换的邀请记录（或摘要）
 */
export function deriveDeviceState({ node = null, credential = null, pendingInvite = null } = {}) {
  const n = node && typeof node === 'object' ? node : null
  const cred = credential && typeof credential === 'object' ? credential : null
  const inv = pendingInvite && typeof pendingInvite === 'object' ? pendingInvite : null

  const identityChanged = Boolean(
    n?.identityChanged === true
    || n?.fingerprintChanged === true
    || n?.identityStatus === 'changed'
    || n?.identityStatus === 'mismatch',
  )
  const revoked = cred?.status === CREDENTIAL_STATUS.REVOKED || n?.revoked === true

  if (revoked || identityChanged) {
    return {
      state: DEVICE_STATE.REVOKED_OR_CHANGED,
      label: '身份变化／已撤销',
      actions: ['reauthorize'],
      reason: identityChanged ? '对端身份指纹已变化，已拒绝继续下发与拉取' : '设备凭据已撤销，已拒绝继续下发与拉取',
      canDispatch: false,
    }
  }

  const hasActiveCred = cred?.status === CREDENTIAL_STATUS.ACTIVE
  const hasPendingInvite = Boolean(
    inv && (inv.status === INVITE_STATUS.ACTIVE || inv.status === undefined),
  )
  const explicitlyUnconfirmed = Boolean(
    n?.confirmed === false
    || n?.authorized === false
    || n?.identityPending === true
    || n?.identityStatus === 'pending',
  )

  if (
    explicitlyUnconfirmed
    || (hasPendingInvite && !hasActiveCred && n?.online !== true)
    || (!n && !hasActiveCred)
  ) {
    return {
      state: DEVICE_STATE.UNCONFIRMED,
      label: '未授权／待确认',
      actions: ['verify_identity', 'approve', 'reject', 'rotate_invite'],
      reason: hasPendingInvite ? '邀请已生成，等待对端核对身份并确认配对' : '设备尚未完成授权确认',
      canDispatch: false,
      ...(typeof inv?.remainingMs === 'number' ? { remainingMs: inv.remainingMs } : {}),
    }
  }

  if (!n || n.online !== true) {
    return {
      state: DEVICE_STATE.OFFLINE,
      label: '离线',
      actions: ['reconnect', 'edit_address', 'view_last_result'],
      reason: '地址不可达或连接已断开',
      canDispatch: false,
      lastSeen: numOrNull(n?.lastSeen),
    }
  }

  const restrictionList = Array.isArray(n.restrictions)
    ? n.restrictions.filter((r) => typeof r === 'string' && r.trim() !== '')
    : []
  const missingPermList = Array.isArray(n.missingPermissions)
    ? n.missingPermissions.filter((r) => typeof r === 'string' && r.trim() !== '')
    : []
  const restrictedReason = cleanStr(n.restrictedReason)
  const isRestricted = Boolean(
    n.restricted === true
    || restrictedReason !== ''
    || restrictionList.length > 0
    || n.desktopLocked === true
    || n.missingPermissions === true
    || missingPermList.length > 0
    || n.selfCheckOk === false,
  )

  if (isRestricted) {
    const detail = restrictedReason
      || (n.desktopLocked === true ? '桌面已锁定' : '')
      || restrictionList.join('、')
      || missingPermList.join('、')
      || '缺少所需授权或自检未通过'
    return {
      state: DEVICE_STATE.RESTRICTED,
      label: '在线但受限',
      actions: ['selfcheck', 'view_fix', 'keep_target'],
      reason: detail,
      canDispatch: false,
    }
  }

  const isBusy = Boolean(
    n.busy === true
    || n.desktopBusy === true
    || (typeof n.runningTasks === 'number' && n.runningTasks > 0)
    || (typeof n.activeTasks === 'number' && n.activeTasks > 0)
    || (typeof n.runningCount === 'number' && n.runningCount > 0)
    || (typeof n.activeTaskCount === 'number' && n.activeTaskCount > 0)
    || (typeof n.queueLength === 'number' && n.queueLength > 0),
  )

  if (isBusy) {
    return {
      state: DEVICE_STATE.BUSY,
      label: '忙碌',
      actions: ['queue', 'view_running'],
      reason: '设备正在执行任务，可排队或查看运行项',
      canDispatch: true,
    }
  }

  return {
    state: DEVICE_STATE.READY,
    label: '可接单',
    actions: ['dispatch', 'selfcheck'],
    reason: '设备在线且自检可用，可立即派工',
    canDispatch: true,
  }
}
