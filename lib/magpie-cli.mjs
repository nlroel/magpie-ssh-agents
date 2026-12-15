// Small helpers around the installed `magpie` CLI for the gateway key page
// controls. The page never handles the secret itself; the host service calls
// Magpie's own gateway-key commands and stores the new key in this plugin's
// options through `magpie plugin options`.

import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import crypto from "node:crypto"

export const GATEWAY_KEY_NAME = "SSH Agents"

export function parseGatewayKeyList(stdout) {
  const rows = []
  for (const line of String(stdout || "").split(/\r?\n/)) {
    const t = line.trim()
    if (!t || /^ID\s+NAME\s+STATE/.test(t)) continue
    const cols = t.split(/\s{2,}/)
    if (cols.length < 4) continue
    const [id, name, state, masked, ...rest] = cols
    if (!/^[a-f0-9]{8,}$/i.test(id)) continue
    rows.push({
      id,
      name,
      state,
      masked,
      limit: rest[0] || "",
      models: rest[1] || "",
      accounts: rest[2] || "",
      access: rest[3] || "",
    })
  }
  return rows
}

export function parseNewSecret(stdout) {
  const lines = String(stdout || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
  const secret = lines[lines.length - 1] || ""
  if (secret.length < 8 || secret.length > 256 || /\s/.test(secret)) {
    throw new Error("Magpie 没有返回有效的网关密钥")
  }
  return secret
}

export function maskSecret(key) {
  const s = String(key || "")
  if (!s) return ""
  if (s.length <= 10) return `${s.slice(0, 1)}…${s.slice(-2)}`
  if (s.startsWith("sk-magpie-key-")) return `sk-magpie-key-…${s.slice(-6)}`
  return `${s.slice(0, 8)}…${s.slice(-6)}`
}

export function matchGatewayKeyRow(rows, key) {
  const secret = String(key || "").trim()
  if (secret.length >= 6) {
    const suffix = secret.slice(-6)
    const bySuffix = rows.find((r) => r.masked && r.masked.endsWith(suffix))
    if (bySuffix) return bySuffix
  }
  return null
}

export function findPluginSpec(pluginsFile, rootDir, pkgName) {
  let doc
  try {
    doc = JSON.parse(fs.readFileSync(pluginsFile, "utf8"))
  } catch (e) {
    throw new Error(`无法读取 ${pluginsFile}：${e?.message || e}`)
  }
  if (!doc || !Array.isArray(doc.plugins)) throw new Error("plugins.json 中没有 plugins 列表")
  const rootNorm = path.resolve(rootDir)
  const norm = (p) => {
    const s = path.normalize(path.resolve(p)).replace(/[\\/]+$/, "")
    return process.platform === "win32" ? s.toLowerCase() : s
  }
  const rootKey = norm(rootNorm)
  const name = String(pkgName || "").trim()
  const isName = (s) => name && (s === name || s.startsWith(`${name}@`))
  for (const entry of doc.plugins) {
    const spec = entry && entry.spec
    if (typeof spec !== "string" || !spec.trim()) continue
    if (isName(spec)) return spec
    if (/^(npm:|github:|git\+|https?:)/i.test(spec)) continue
    const raw = spec.startsWith("file:") ? spec.slice(5) : spec
    try {
      if (norm(raw) === rootKey) return spec
    } catch {}
  }
  throw new Error("无法在 Magpie 的 plugins.json 中找到 SSH Agents 插件条目")
}

function readStream(stream) {
  if (!stream) return Promise.resolve("")
  return (async () => {
    const chunks = []
    for await (const chunk of stream) {
      chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : Buffer.from(chunk))
    }
    return Buffer.concat(chunks).toString("utf8")
  })()
}

// Update this plugin's own options in plugins.json without invoking
// `magpie plugin options`, which restarts the plugin host (and drops the
// page's HTTP connection) when options change. Only the page-key option is
// written this way, once; the active gateway key lives in the plugin's data
// folder instead.
export function updatePluginOptions(pluginsFile, spec, patch) {
  let doc
  try {
    doc = JSON.parse(fs.readFileSync(pluginsFile, "utf8"))
  } catch (e) {
    throw new Error(`无法读取 ${pluginsFile}：${e?.message || e}`)
  }
  if (!doc || !Array.isArray(doc.plugins)) throw new Error("plugins.json 中没有 plugins 列表")
  const entry = doc.plugins.find((p) => p && p.spec === spec)
  if (!entry) throw new Error(`无法在 plugins.json 中找到插件条目 ${spec}`)
  const options = { ...(entry.options && typeof entry.options === "object" ? entry.options : {}) }
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) delete options[k]
    else options[k] = v
  }
  entry.options = options
  const tmp = `${pluginsFile}.${process.pid}.${crypto.randomBytes(3).toString("hex")}.tmp`
  fs.writeFileSync(tmp, JSON.stringify(doc, null, 2) + "\n", { encoding: "utf8", mode: 0o600 })
  fs.renameSync(tmp, pluginsFile)
}

export function resolveMagpieBin() {
  const explicit = String(process.env.MAGPIE_SSH_AGENTS_MAGPIE_BIN || "").trim()
  if (explicit) return explicit
  const names = process.platform === "win32" ? ["magpie.exe", "magpie"] : ["magpie"]
  for (const name of names) {
    try {
      const found = Bun.which ? Bun.which(name) : null
      if (found) return found
    } catch {}
  }
  const homeBin = path.join(os.homedir(), ".local", "bin", process.platform === "win32" ? "magpie.exe" : "magpie")
  if (fs.existsSync(homeBin)) return homeBin
  if (/^magpie(\.exe)?$/i.test(path.basename(process.execPath || ""))) return process.execPath
  return ""
}

export async function runMagpieCli(args, { bin, timeoutMs = 90000 } = {}) {
  const executable = bin || resolveMagpieBin()
  if (!executable) throw new Error("找不到 magpie 命令；可设置环境变量 MAGPIE_SSH_AGENTS_MAGPIE_BIN")
  let proc
  try {
    proc = Bun.spawn([executable, ...args], { stdin: "ignore", stdout: "pipe", stderr: "pipe" })
  } catch (e) {
    throw new Error(`无法运行 magpie：${e?.message || e}`)
  }
  let timer
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      try {
        proc.kill()
      } catch {}
      reject(new Error("magpie 命令超时"))
    }, timeoutMs)
  })
  try {
    const [stdout, stderr, code] = await Promise.race([
      Promise.all([readStream(proc.stdout), readStream(proc.stderr), proc.exited]),
      timeout,
    ])
    if (code !== 0) {
      const why = (stderr || stdout || `退出码 ${code}`).trim().slice(0, 300)
      throw new Error(`magpie ${args.slice(0, 2).join(" ")} 失败：${why}`)
    }
    return { code, stdout, stderr }
  } finally {
    clearTimeout(timer)
  }
}
