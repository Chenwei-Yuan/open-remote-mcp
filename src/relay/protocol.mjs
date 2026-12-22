// S3 请求签名协议（Ed25519）与规范化工具。
// 注意：本文件只做密码学与编码；不读取环境变量、不写日志、不输出密钥。

const enc = new TextEncoder()

export function bytesToHex(bytes) {
  let out = ''
  for (const b of new Uint8Array(bytes)) out += b.toString(16).padStart(2, '0')
  return out
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[a-f0-9]*$/.test(hex)) return null
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}

export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? enc.encode(input) : new Uint8Array(input)
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return bytesToHex(digest)
}

export async function importEd25519PublicKey(spkiHex) {
  const bytes = hexToBytes(spkiHex)
  if (!bytes) throw new Error('BAD_PUBLIC_KEY_HEX')
  return crypto.subtle.importKey('spki', bytes, { name: 'Ed25519' }, false, ['verify'])
}

export async function importEd25519PrivateKey(pkcs8Hex) {
  const bytes = hexToBytes(pkcs8Hex)
  if (!bytes) throw new Error('BAD_PRIVATE_KEY_HEX')
  return crypto.subtle.importKey('pkcs8', bytes, { name: 'Ed25519' }, false, ['sign'])
}

export async function signEd25519(privateKeyHex, message) {
  const key = await importEd25519PrivateKey(privateKeyHex)
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, key, enc.encode(message))
  return bytesToHex(sig)
}

export async function verifyEd25519(publicKeySpkiHex, message, signatureHex) {
  const sig = hexToBytes(signatureHex)
  if (!sig) return false
  try {
    const key = await importEd25519PublicKey(publicKeySpkiHex)
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, sig, enc.encode(message))
  } catch {
    return false
  }
}

// 规范请求串：字段顺序固定；body 只绑定 SHA-256，避免大对象重排歧义。
export function canonicalRequest({ role, keyId, method, path, timestamp, nonce, bodySha256 }) {
  return ['S3REQ1', role, keyId, method, path, String(timestamp), nonce, bodySha256].join('\n')
}

// 设备回执内层签名消息：将结果对象哈希绑定到任务/租约/设备/状态。
export function receiptMessage({ taskId, leaseId, deviceId, status, resultSha256, errorCode }) {
  if (status === 'failed' && errorCode !== undefined) return JSON.stringify(['S4-RCPT2', taskId, leaseId, deviceId, status, resultSha256, errorCode])
  return JSON.stringify(['S3-RCPT1', taskId, leaseId, deviceId, status, resultSha256])
}