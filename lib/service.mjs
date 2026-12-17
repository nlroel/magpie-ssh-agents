// The plugin's local page service: serves the UI over 127.0.0.1 and the small
// JSON API behind it. Started from the plugin host (index.mjs); a second host
// (one `magpie` CLI command starting its own host) attaches to the running one.

import fs from "node:fs"
import path from "node:path"
import crypto from "node:crypto"
import { fileURLToPath } from "node:url"
import { Store } from "./store.mjs"
import { connectAgent, disconnectAgent, probeServer } from "./actions.mjs"
import { sshTransport } from "./remote.mjs"
import {
  candidateGatewayUrls,
  configDir,
  dataDir,
  listAgentModels,
  listModels,
  localGatewayBase,
  localGatewayPort,
  readDesktopSettings,
  requestAgentConfig,
} from "./gateway.mjs"
import { readSshConfigHosts } from "./sshconfig.mjs"
import {
  GATEWAY_KEY_NAME,
  findPluginSpec,
  maskSecret,
  matchGatewayKeyRow,
  parseGatewayKeyList,
  parseNewSecret,
  runMagpieCli,
  updatePluginOptions,
} from "./magpie-cli.mjs"
import {
  EXPOSE_KINDS,
  agentsRoot,
  assignAgentId,
  cleanupLegacy,
  ensureInstanceFiles,
  exposeKind,
  instancePaths,
  readExposedState,
  readInstanceMirror,
  registerExposedPlugins,
  removeInstanceDir,
  seedMirrorModel,
  writeExposedState,
} from "./expose.mjs"
import { codexSettingsFromMirror } from "./codex-settings.mjs"
import { requestLang, translateMessage } from "./i18n.mjs"

const APP_ID = "magpie-ssh-agents"
const PROTOCOL = 1
const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.dirname(HERE)
const TAG = "ssh-agents"

function version() {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).version || "0.1.0"
  } catch {
    return "0.1.0"
  }
}
const VERSION = version()
const PKG_NAME = (() => {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).name || ""
  } catch {
    return ""
  }
})()

// The page boot computes this from the pageKey/gatewayKey plugin option through
// Magpie's page bridge. Serving the UI (and with it the API token) then needs
// a capability only a Magpie page can derive, not an unauthenticated GET.
export function pageAuthToken(key) {
  return crypto.createHash("sha256").update(`ssh-agents-page:${String(key || "")}`).digest("hex")
}

function httpError(msg, status = 400) {
  const e = new Error(msg)
  e.status = status
  return e
}

function str(v) {
  return typeof v === "string" ? v.trim() : ""
}

// The page's token is kept across service restarts (plugin host restart,
// `magpie` CLI starting its own host, updates) so an already-open page keeps
// working instead of suddenly answering Unauthorized.
function loadToken(dir) {
  const file = path.join(dir, "token")
  const read = () => {
    try {
      const t = fs.readFileSync(file, "utf8").trim()
      if (/^[a-f0-9]{32,128}$/i.test(t)) return t
    } catch {}
    return ""
  }
  const existing = read()
  if (existing) return existing
  const fresh = crypto.randomBytes(24).toString("hex")
  try {
    fs.mkdirSync(dir, { recursive: true })
    fs.writeFileSync(file, fresh + "\n", { encoding: "utf8", mode: 0o600, flag: "wx" })
    return fresh
  } catch (e) {
    if (e?.code === "EEXIST") return read() || fresh
    return fresh
  }
}

export function createService(options = {}, deps = {}) {
  let currentOptions = { ...options }
  const store = new Store(deps.dataDir || dataDir())
  const uiDir = deps.uiDir || path.join(ROOT, "ui")
  const transportFactory = deps.transportFactory || ((server, cfg) => sshTransport(server, cfg))
  const requestAgentConfigFn = deps.requestAgentConfig || requestAgentConfig
  const listModelsFn = deps.listModels || listModels
  const listAgentModelsFn = deps.listAgentModels || listAgentModels
  const candidatesFn = deps.candidateUrls || ((opts, server, settings) => candidateGatewayUrls(opts, server, settings))
  const magpieRunner = deps.magpieRunner || ((args) => runMagpieCli(args))
  const token = deps.token || loadToken(store.dir)
  const logs = []
  const locks = new Map()
  const configDirPath = deps.configDir || configDir()
  const probeIntervalMinRaw = options?.probeIntervalMin
  const probeIntervalMin = probeIntervalMinRaw === undefined || probeIntervalMinRaw === null || probeIntervalMinRaw === "" ? 30 : Number(probeIntervalMinRaw)
  const probeStaleMs =
    Number.isFinite(probeIntervalMin) && probeIntervalMin > 0 ? probeIntervalMin * 60 * 1000 * 0.9 : 5 * 60 * 1000
  const keyStoreFile = path.join(store.dir, "gateway-key.json")

  function readKeyStore() {
    try {
      const doc = JSON.parse(fs.readFileSync(keyStoreFile, "utf8"))
      if (doc && typeof doc.key === "string" && doc.key.trim()) {
        return { key: doc.key.trim(), optionKey: typeof doc.optionKey === "string" ? doc.optionKey : "" }
      }
    } catch {}
    return null
  }

  function writeKeyStore(key, optionKey = String(currentOptions.gatewayKey || "").trim()) {
    fs.mkdirSync(store.dir, { recursive: true })
    const doc = {
      version: 1,
      key: String(key || "").trim(),
      optionKey: String(optionKey || "").trim(),
      updatedAt: new Date().toISOString(),
    }
    const tmp = `${keyStoreFile}.${process.pid}.${crypto.randomBytes(3).toString("hex")}.tmp`
    fs.writeFileSync(tmp, JSON.stringify(doc, null, 2) + "\n", { encoding: "utf8", mode: 0o600 })
    fs.renameSync(tmp, keyStoreFile)
  }

  // Active key written to remote configs: the internally managed key when the
  // gatewayKey option has not been changed by hand since it was stored,
  // otherwise the user's explicit option, otherwise none.
  function activeGatewayKey() {
    const option = String(currentOptions.gatewayKey || "").trim()
    const stored = readKeyStore()
    if (stored && (!option || stored.optionKey === option)) return { key: stored.key, source: "stored" }
    if (option) return { key: option, source: "options" }
    return { key: "", source: "none" }
  }

  // Stable capability used to serve the page HTML/token. It must not change
  // when the active gateway key is rotated, or an open page would lose its
  // capability while the host service stays up.
  function pageCapabilityKey() {
    return String(currentOptions.pageKey || currentOptions.gatewayKey || "").trim()
  }
  try {
    cleanupLegacy(store.dir)
  } catch {}
  let exposeRunning = ""
  let exposeTickBusy = false
  let probeAllBusy = false
  const agentCatalogs = new Map()

  // Per-agent visible model list and its hash. Magpie narrows lists per
  // agent id (including codex-ssh/claude-ssh/...), so each exposed agent's
  // catalog can differ; changing an agent's model list on the Agents page
  // changes this hash and triggers a remote config rewrite.
  async function readAgentCatalog(agentId, force = false) {
    const now = Date.now()
    const prev = agentCatalogs.get(agentId) || null
    if (!force && prev && now - prev.checkedAt < 10000) return prev
    const key = activeGatewayKey().key
    try {
      const res = await listAgentModelsFn(agentId, key, { force })
      if (!res || res.error) {
        if (prev) {
          prev.checkedAt = now
          return prev
        }
        return null
      }
      const models = Array.isArray(res.models) ? res.models : []
      const sorted = [...models].sort((a, b) => String(a?.id || "").localeCompare(String(b?.id || "")))
      const tag = crypto.createHash("sha256").update(JSON.stringify(sorted)).digest("hex").slice(0, 16)
      const entry = { checkedAt: now, tag, models }
      agentCatalogs.set(agentId, entry)
      return entry
    } catch {
      return prev
    }
  }

  function log(level, msg) {
    const line = `${TAG}: ${msg}`
    if (level === "error") console.error(line)
    else console.log(line)
    logs.push({ t: new Date().toISOString(), level, msg })
    if (logs.length > 120) logs.shift()
  }

  function withLock(key, fn) {
    const prev = locks.get(key) || Promise.resolve()
    const run = prev.catch(() => {}).then(fn)
    const tail = run.catch(() => {})
    locks.set(key, tail)
    tail.then(() => {
      if (locks.get(key) === tail) locks.delete(key)
    })
    return run
  }

  function buildCfg(server) {
    const settings = readDesktopSettings()
    const { key } = activeGatewayKey()
    const candidates = candidatesFn(currentOptions, server, settings)
    const cached = store.getProbe(server.id)
    return {
      server,
      gatewayKey: key,
      candidateUrls: candidates,
      preferredGatewayUrl: cached?.gateway?.preferred || "",
      hasCurl: cached?.remote && typeof cached.remote.hasCurl === "boolean" ? cached.remote.hasCurl : undefined,
      requestAgentConfig: requestAgentConfigFn,
    }
  }

  // ── expose: every agent found on an SSH server becomes an independent
  // Magpie agent plugin (e.g. "Codex · SSH <server>", id codex-ssh). Magpie
  // edits the agent's local mirror; this service syncs it to the server. ───

  const exposedRoot = agentsRoot(store.dir)

  function exposedInfo(lang = "zh") {
    const state = readExposedState(store.dir)
    const out = []
    for (const entry of Object.values(state.agents)) {
      const meta = exposeKind(entry.kind)
      let serverName = entry.serverName || ""
      if (entry.serverId) {
        try {
          serverName = store.getServer(entry.serverId).name
        } catch {}
      }
      const mirror = entry.mirror ? readInstanceMirror(entry.mirror) : { ok: false, desired: { connected: false, model: "" } }
      out.push({
        id: entry.id,
        kind: entry.kind,
        name: meta?.name || entry.kind,
        icon: meta?.icon || "generic",
        displayName: entry.displayName || `${meta?.name || entry.kind} · SSH ${serverName}`,
        serverId: entry.serverId,
        serverName,
        desired: mirror.desired,
        current: entry.current || null,
        error: entry.error ? translateMessage(entry.error, lang) : "",
        lastAttemptAt: entry.lastAttemptAt || "",
        syncing: exposeRunning === entry.id,
      })
    }
    out.sort((a, b) => a.kind.localeCompare(b.kind) || a.serverName.localeCompare(b.serverName))
    return out
  }

  function reconcileExposed() {
    const dataDirPath = store.dir
    const state = readExposedState(dataDirPath)
    const agents = state.agents
    const servers = store.listServers()
    const serverById = new Map(servers.map((s) => [s.id, s]))
    const probesOk = new Set(servers.filter((s) => store.getProbe(s.id)?.ok === true).map((s) => s.id))

    const found = []
    for (const server of servers) {
      const probe = store.getProbe(server.id)
      if (!probe || probe.ok !== true) continue
      for (const meta of EXPOSE_KINDS) {
        const a = (probe.agents || []).find((x) => x.id === meta.kind)
        if (a && a.detected) found.push({ server, meta, summary: a })
      }
    }
    const foundKeys = new Set(found.map((f) => `${f.server.id}|${f.meta.kind}`))
    let changed = false

    for (const [id, entry] of Object.entries(agents)) {
      const server = serverById.get(entry.serverId)
      const gone = !server || (probesOk.has(entry.serverId) && !foundKeys.has(`${entry.serverId}|${entry.kind}`))
      if (gone) {
        removeInstanceDir(dataDirPath, id)
        delete agents[id]
        changed = true
      }
    }

    for (const f of found) {
      let entry = Object.values(agents).find((e) => e.serverId === f.server.id && e.kind === f.meta.kind)
      if (!entry) {
        const id = assignAgentId(f.meta, f.server, agents)
        entry = {
          id,
          kind: f.meta.kind,
          serverId: f.server.id,
          createdAt: new Date().toISOString(),
          current: null,
          error: "",
          lastAttemptAt: "",
          lastSignature: "",
        }
        agents[id] = entry
        changed = true
      }
      const displayName = `${f.meta.name} · SSH ${f.server.name}`
      const paths = instancePaths(dataDirPath, entry.id)
      const seedModel = String(f.summary?.connection?.model || "").trim()
      if (ensureInstanceFiles({ dataDir: dataDirPath, entry, meta: f.meta, server: f.server, displayName, seedModel })) changed = true
      if (entry.displayName !== displayName || entry.serverName !== f.server.name || entry.dir !== paths.dir || entry.mirror !== paths.mirror) {
        entry.displayName = displayName
        entry.serverName = f.server.name
        entry.dir = paths.dir
        entry.mirror = paths.mirror
        changed = true
      }
      if (seedMirrorModel(paths.mirror, seedModel)) changed = true
    }

    if (changed) writeExposedState(dataDirPath, { version: 1, agents })
    registerExposedPlugins(
      configDirPath,
      exposedRoot,
      Object.values(agents).map((e) => e.dir || instancePaths(dataDirPath, e.id).dir)
    )
    return { agents }
  }

  async function exposeConnect(server, model, agentKind, agentSettings = null, allowedModels = null) {
    const settings = readDesktopSettings()
    const { key } = activeGatewayKey()
    if (!key) throw new Error("本机 Magpie 没有配置网关密钥：请在插件选项中设置 gatewayKey（可在 SSH Agents 页面创建或轮换）")
    const candidates = candidatesFn(currentOptions, server, settings)
    const cached = store.getProbe(server.id)
    const models = await listModelsFn()
    const modelInfo = (models.models || []).find((m) => m.id === model)
    if (!modelInfo) throw new Error(models.error || `模型 ${model} 不在本机 Magpie 模型列表里`)
    const cfg = {
      server,
      gatewayKey: key,
      remoteKey: key,
      candidateUrls: candidates,
      preferredGatewayUrl: cached?.gateway?.preferred || "",
      hasCurl: cached?.remote && typeof cached.remote.hasCurl === "boolean" ? cached.remote.hasCurl : undefined,
      modelInfo,
      requestAgentConfig: requestAgentConfigFn,
      probeAfter: false,
      allowedModels: Array.isArray(allowedModels)
        ? allowedModels.map((m) => (typeof m === "string" ? m : m?.id)).filter(Boolean)
        : null,
    }
    return withLock(`server:${server.id}`, async () => {
      const res = await connectAgent(transportFactory(server, cfg), cfg, {
        agentId: agentKind,
        modelId: model,
        effort: "",
        settings: agentSettings,
      })
      if (res.probe) store.setProbe(server.id, res.probe)
      return res
    })
  }

  async function exposeDisconnect(serverId, agentKind) {
    let server
    try {
      server = store.getServer(serverId)
    } catch {
      return null
    }
    const settings = readDesktopSettings()
    const { key } = activeGatewayKey()
    const cfg = { server, gatewayKey: key, remoteKey: key, candidateUrls: [], probeAfter: false }
    return withLock(`server:${serverId}`, async () => {
      const res = await disconnectAgent(transportFactory(server, cfg), cfg, { agentId: agentKind })
      if (res.probe) store.setProbe(serverId, res.probe)
      return res
    })
  }

  async function syncExposedEntry(id, { force = false } = {}) {
    const state = readExposedState(store.dir)
    const entry = state.agents[id]
    if (!entry) return
    const meta = exposeKind(entry.kind)
    if (!meta) return
    const mirror = readInstanceMirror(entry.mirror)
    if (!mirror.ok) return
    const desired = mirror.desired
    const agentSettings = entry.kind === "codex" ? codexSettingsFromMirror(mirror.raw) : {}
    const settingsKey = JSON.stringify(agentSettings)
    const currentKey = activeGatewayKey().key
    const keyTag = currentKey ? crypto.createHash("sha256").update(currentKey).digest("hex").slice(0, 16) : ""
    // Magpie's model catalog is part of every agent's generated config
    // (Codex's magpie-models.json, model pickers, ...). Refresh the remote
    // configs when this agent's visible catalog changes, not only when the
    // picked model does.
    const catalogNow = desired.connected ? await readAgentCatalog(entry.id, force) : null
    const catalogPart = desired.connected ? (catalogNow?.tag ?? entry.current?.catalogTag ?? "") : ""
    const signature = `${entry.serverId}|${desired.connected ? desired.model : ""}|${settingsKey}|${keyTag}|${catalogPart}`
    const now = Date.now()
    // Failed syncs back off (15s, 30s, 1m, … up to 15m) instead of retrying a
    // broken SSH server every tick. A different model/mirror signature is a
    // new intent and is tried at once.
    if (!force && entry.error && entry.lastSignature === signature && entry.nextAttemptAt) {
      const wait = new Date(entry.nextAttemptAt).getTime()
      if (Number.isFinite(wait) && wait > now) return
    }
    const commit = (patch) => {
      const fresh = readExposedState(store.dir)
      if (!fresh.agents[id]) return
      fresh.agents[id] = { ...fresh.agents[id], ...patch }
      writeExposedState(store.dir, fresh)
    }
    const stamp = () => ({ lastSignature: signature, lastAttemptAt: new Date(now).toISOString() })
    let server = null
    try {
      server = store.getServer(entry.serverId)
    } catch {}
    if (!server) {
      commit({ error: "服务器已不存在", ...stamp() })
      return
    }
    const current = entry.current || null
    if (desired.connected) {
      if (
        current?.connected &&
        current.serverId === entry.serverId &&
        current.model === desired.model &&
        (current.settings || "{}") === settingsKey &&
        (current.keyTag || "") === keyTag &&
        (current.catalogTag || "") === catalogPart
      ) {
        if (entry.error || entry.lastSignature !== signature) commit({ current, error: "", ...stamp() })
        return
      }
      const prevError = entry.error
      exposeRunning = id
      try {
        const res = await exposeConnect(server, desired.model, entry.kind, agentSettings, catalogNow?.models ?? null)
        exposeRunning = ""
        commit({
          current: { serverId: entry.serverId, connected: true, model: desired.model, settings: settingsKey, keyTag, catalogTag: catalogPart },
          error: "",
          failures: 0,
          nextAttemptAt: "",
          ...stamp(),
        })
        log("info", `${entry.id} -> ${server.name}: ${desired.model} (${res?.gatewayUrl || ""})`)
      } catch (e) {
        exposeRunning = ""
        const msg = e?.message || String(e)
        const failures = Math.min((Number(entry.failures) || 0) + 1, 20)
        const delay = Math.min(15000 * 2 ** Math.min(failures - 1, 6), 15 * 60 * 1000)
        commit({
          current,
          error: msg,
          failures,
          nextAttemptAt: new Date(now + delay).toISOString(),
          ...stamp(),
        })
        if (prevError !== msg) log("error", `${entry.id}: ${msg}`)
      }
      return
    }
    if (current?.connected && current.serverId === entry.serverId) {
      try {
        await exposeDisconnect(entry.serverId, entry.kind)
        commit({
          current: { serverId: entry.serverId, connected: false, model: "" },
          error: "",
          failures: 0,
          nextAttemptAt: "",
          ...stamp(),
        })
        log("info", `${entry.id}: disconnected ${server.name}`)
      } catch (e) {
        const msg = e?.message || String(e)
        if (/不由本插件管理/.test(msg)) {
          commit({
            current: { serverId: entry.serverId, connected: false, model: "" },
            error: "",
            failures: 0,
            nextAttemptAt: "",
            ...stamp(),
          })
        } else {
          commit({ current, error: msg, ...stamp() })
          if (entry.error !== msg) log("error", `${entry.id}: ${msg}`)
        }
      }
    } else if (entry.lastSignature !== signature) {
      commit({ ...stamp() })
    }
  }

  async function exposeTick({ force = false } = {}) {
    if (exposeTickBusy) return
    exposeTickBusy = true
    try {
      await withLock("expose", async () => {
        reconcileExposed()
        const state = readExposedState(store.dir)
        for (const id of Object.keys(state.agents)) await syncExposedEntry(id, { force })
      })
    } finally {
      exposeTickBusy = false
    }
  }

  async function probeOne(id) {
    return withLock(`server:${id}`, async () => {
      const server = store.getServer(id)
      const cfg = buildCfg(server)
      try {
        const probe = await probeServer(transportFactory(server, cfg), cfg)
        store.setProbe(id, probe)
        const found = probe.agents.filter((a) => a.detected).map((a) => a.id)
        log("info", `probe ${server.name}: ${found.length ? found.join(", ") : "no agents"}`)
        return { ok: true, serverId: id, probe }
      } catch (e) {
        const err = e?.message || String(e)
        log("error", `probe ${server.name}: ${err}`)
        const failed = { ok: false, error: err, probedAt: new Date().toISOString(), remote: null, gateway: null, agents: [] }
        store.setProbe(id, failed)
        return { ok: false, serverId: id, error: err, probe: failed }
      }
    })
  }

  async function autoProbeAll({ onlyStale = false } = {}) {
    if (probeAllBusy) return
    probeAllBusy = true
    try {
      for (const server of store.listServers()) {
        const cached = store.getProbe(server.id)
        if (onlyStale && cached?.probedAt) {
          const age = Date.now() - new Date(cached.probedAt).getTime()
          if (Number.isFinite(age) && age >= 0 && age < probeStaleMs) continue
        }
        await probeOne(server.id)
        try {
          reconcileExposed()
        } catch (e) {
          log("error", `expose reconcile: ${e?.message || e}`)
        }
      }
    } finally {
      probeAllBusy = false
    }
  }

  async function handleRescan(lang = "zh") {
    await autoProbeAll({ onlyStale: false })
    reconcileExposed()
    return {
      ok: true,
      exposed: exposedInfo(lang),
      servers: store.listServers().map((s) => ({ ...s, probe: store.getProbe(s.id) })),
    }
  }

  function tokenOk(req) {
    const raw = req.headers.get("x-magpie-ssh-token") || (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "")
    if (!raw) return false
    const a = Buffer.from(raw)
    const b = Buffer.from(token)
    return a.length === b.length && crypto.timingSafeEqual(a, b)
  }

  function json(data, status = 200, headers = {}) {
    return new Response(JSON.stringify(data), {
      status,
      headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
    })
  }

  async function readBody(req) {
    const len = Number(req.headers.get("content-length") || 0)
    if (len > 256 * 1024) throw httpError("请求体太大", 413)
    const text = await req.text()
    if (text.length > 256 * 1024) throw httpError("请求体太大", 413)
    if (!text) return {}
    try {
      const v = JSON.parse(text)
      if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error()
      return v
    } catch {
      throw httpError("请求体不是合法的 JSON")
    }
  }

  function serveUi(url) {
    if (url.pathname === "/" || url.pathname === "/index.html") {
      const key = pageCapabilityKey()
      if (!key) {
        return new Response("SSH Agents: set the gatewayKey plugin option to a revocable Magpie gateway key first.", {
          status: 401,
          headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
        })
      }
      const supplied = url.searchParams.get("t") || ""
      const expected = pageAuthToken(key)
      const a = Buffer.from(supplied)
      const b = Buffer.from(expected)
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return new Response("Unauthorized", {
          status: 401,
          headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer" },
        })
      }
      const themeRaw = url.searchParams.get("theme") || ""
      const theme = themeRaw === "dark" || themeRaw === "light" ? themeRaw : ""
      const lang = (url.searchParams.get("lang") || "").slice(0, 24)
      let html
      try {
        html = fs.readFileSync(path.join(uiDir, "index.html"), "utf8")
      } catch {
        return new Response("UI files are missing", { status: 500 })
      }
      const nonce = crypto.randomBytes(16).toString("base64")
      const p = service.port
      const loopbackOrigins = `http://127.0.0.1:${p} http://localhost:${p}`
      const cfg = { token, theme, lang, version: VERSION }
      const tag = `<script nonce="${nonce}">window.__SSH_AGENTS__ = ${JSON.stringify(cfg).replaceAll("<", "\\u003c")};</script>`
      html = html.replace("</head>", `${tag}\n</head>`)
      const csp = [
        `default-src 'self' ${loopbackOrigins}`,
        `connect-src 'self' ${loopbackOrigins}`,
        `script-src 'self' ${loopbackOrigins} 'nonce-${nonce}'`,
        `style-src 'self' ${loopbackOrigins} 'unsafe-inline'`,
        `img-src 'self' ${loopbackOrigins} data:`,
        "object-src 'none'",
        "frame-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'self' http://wails.localhost http://wails.localhost:* http://127.0.0.1:* http://localhost:*",
      ].join("; ")
      return new Response(html, {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          "referrer-policy": "no-referrer",
          "x-content-type-options": "nosniff",
          "content-security-policy": csp,
        },
      })
    }
    const files = {
      "/app.js": ["app.js", "text/javascript; charset=utf-8"],
      "/bridge.js": ["bridge.js", "text/javascript; charset=utf-8"],
      "/style.css": ["style.css", "text/css; charset=utf-8"],
      "/icon.svg": ["icon.svg", "image/svg+xml"],
    }
    const iconMatch = /^\/icons\/([a-z0-9_-]+)\.svg$/.exec(url.pathname)
    const hit = files[url.pathname] || (iconMatch ? [`icons/${iconMatch[1]}.svg`, "image/svg+xml"] : null)
    if (!hit) return new Response("Not found", { status: 404 })
    try {
      const body = fs.readFileSync(path.join(uiDir, hit[0]))
      return new Response(body, {
        headers: {
          "content-type": hit[1],
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        },
      })
    } catch {
      return new Response("Not found", { status: 404 })
    }
  }

  async function handleBootstrap(lang = "zh") {
    const settings = readDesktopSettings()
    const keyInfo = activeGatewayKey()
    const models = await listModelsFn()
    return {
      app: APP_ID,
      version: VERSION,
      gateway: {
        localBase: localGatewayBase(),
        port: localGatewayPort(),
        lan: !!settings.lan,
        allowIPs: Array.isArray(settings.allowIPs) ? settings.allowIPs : [],
        hasKey: !!keyInfo.key,
        keySource: keyInfo.source,
        keyOverride: !!currentOptions?.gatewayKey,
        urlOverride: currentOptions?.gatewayUrl || "",
        candidateUrls: candidatesFn(currentOptions, null, settings),
      },
      servers: store.listServers().map((s) => ({ ...s, probe: store.getProbe(s.id) })),
      sshHosts: readSshConfigHosts(),
      models: models.models || [],
      modelsError: models.error ? translateMessage(models.error, lang) : "",
      dataDir: store.dir,
      platform: process.platform,
      exposed: exposedInfo(lang),
      logs: logs.slice(-60).map((l) => ({ ...l, msg: translateMessage(l.msg, lang) })),
    }
  }

  async function handleProbe(body, lang = "zh") {
    const id = str(body.serverId)
    if (!id) throw httpError("缺少 serverId")
    const res = await probeOne(id)
    try {
      reconcileExposed()
    } catch (e) {
      log("error", `expose reconcile: ${e?.message || e}`)
    }
    service.exposeTick({ force: false }).catch(() => {})
    return {
      ...res,
      error: res.error ? translateMessage(res.error, lang) : res.error,
      exposed: exposedInfo(lang),
    }
  }

  async function handleConnect(body) {
    const id = str(body.serverId)
    const agentId = str(body.agent)
    const model = str(body.model)
    const effort = str(body.effort)
    if (!id || !agentId || !model) throw httpError("缺少 serverId、agent 或 model")
    return withLock(`server:${id}`, async () => {
      const server = store.getServer(id)
      const models = await listModelsFn()
      const modelInfo = (models.models || []).find((m) => m.id === model) || null
      if (!modelInfo) {
        if (models.error) throw httpError(models.error)
        throw httpError(`本机 Magpie 的模型列表里没有 ${model}`)
      }
      const cfg = buildCfg(server)
      cfg.modelInfo = modelInfo
      const result = await connectAgent(transportFactory(server, cfg), cfg, { agentId, modelId: model, effort })
      if (result.probe) store.setProbe(id, result.probe)
      if (result.probeError) log("error", `probe after connect ${server.name} ${agentId}: ${result.probeError}`)
      log("info", `connect ${server.name} ${agentId} -> ${model} @ ${result.gatewayUrl}`)
      return result
    })
  }

  async function handleDisconnect(body) {
    const id = str(body.serverId)
    const agentId = str(body.agent)
    if (!id || !agentId) throw httpError("缺少 serverId 或 agent")
    return withLock(`server:${id}`, async () => {
      const server = store.getServer(id)
      const cfg = buildCfg(server)
      const result = await disconnectAgent(transportFactory(server, cfg), cfg, { agentId })
      if (result.probe) store.setProbe(id, result.probe)
      log("info", `disconnect ${server.name} ${agentId}`)
      return result
    })
  }

  function resetExposedConnections() {
    const state = readExposedState(store.dir)
    let changed = false
    for (const entry of Object.values(state.agents)) {
      if (entry?.current?.connected) {
        entry.current = { ...entry.current, connected: false, model: "" }
        entry.lastSignature = ""
        entry.nextAttemptAt = ""
        entry.error = ""
        changed = true
      }
    }
    if (changed) writeExposedState(store.dir, state)
  }

  async function gatewayKeyInfo() {
    const active = activeGatewayKey()
    const key = active.key
    const info = {
      configured: !!key,
      keySource: active.source,
      masked: maskSecret(key),
      listed: false,
      id: "",
      name: "",
      state: "",
      cliError: "",
    }
    try {
      const res = await magpieRunner(["gateway-key", "list"])
      const rows = parseGatewayKeyList(res?.stdout || "")
      const row = matchGatewayKeyRow(rows, key) || (!key ? rows.find((r) => r.name === GATEWAY_KEY_NAME) : null)
      if (row) {
        return {
          ...info,
          listed: true,
          id: row.id,
          name: row.name,
          state: row.state,
          masked: row.masked || info.masked,
        }
      }
    } catch (e) {
      info.cliError = e?.message || String(e)
    }
    return info
  }

  async function rotateGatewayKey() {
    const listRes = await magpieRunner(["gateway-key", "list"])
    const rows = parseGatewayKeyList(listRes?.stdout || "")
    const key = activeGatewayKey().key
    const row = matchGatewayKeyRow(rows, key) || rows.find((r) => r.name === GATEWAY_KEY_NAME)
    const res = row
      ? await magpieRunner(["gateway-key", "rotate", row.id])
      : await magpieRunner(["gateway-key", "add", GATEWAY_KEY_NAME])
    const secret = parseNewSecret(res?.stdout || "")
    // Keep the active key in the plugin's own data folder. Do not rewrite
    // plugins.json/plugin options here: that restarts Magpie's plugin host and
    // drops this HTTP request (the old "Failed to fetch" after rotation). The
    // page capability key stays valid across rotations.
    writeKeyStore(secret)
    resetExposedConnections()
    service.exposeTick({ force: true }).catch(() => {})
    log("info", `${row ? "rotated" : "created"} gateway key ${row?.name || GATEWAY_KEY_NAME}`)
    const info = row
      ? {
          configured: true,
          keySource: "stored",
          masked: maskSecret(secret),
          listed: true,
          id: row.id,
          name: row.name,
          state: row.state,
          cliError: "",
        }
      : await gatewayKeyInfo()
    return { ok: true, created: !row, pageToken: pageAuthToken(pageCapabilityKey()), ...info }
  }

  // Seamless setup: when no active gateway key exists, create (or rotate) the
  // plugin's named key with Magpie's own CLI, keep it in the plugin's data
  // folder and start syncing connected agents with it. A stable pageKey option
  // is written once only when neither pageKey nor gatewayKey is present (new
  // installs); existing installs with gatewayKey use it as the page capability.
  async function ensureGatewayKey() {
    // Migrate older installs: keep the active key in the plugin's own key
    // file, replace gatewayKey with a random pageKey for the page capability,
    // and remove the gateway secret from plugins.json entirely.
    if (!currentOptions.pageKey && currentOptions.gatewayKey) {
      try {
        const pluginsFile = path.join(configDirPath, "plugins.json")
        const spec = findPluginSpec(pluginsFile, ROOT, PKG_NAME)
        const active = activeGatewayKey()
        const pageKey = crypto.randomBytes(24).toString("hex")
        updatePluginOptions(pluginsFile, spec, { pageKey, gatewayKey: undefined })
        if (active.key) writeKeyStore(active.key, "")
        const next = { ...currentOptions, pageKey }
        delete next.gatewayKey
        currentOptions = next
        log("info", "migrated gatewayKey option to pageKey")
      } catch (e) {
        log("error", `pageKey migration: ${e?.message || e}`)
      }
    }
    if (!pageCapabilityKey()) {
      const pageKey = crypto.randomBytes(24).toString("hex")
      try {
        const spec = findPluginSpec(path.join(configDirPath, "plugins.json"), ROOT, PKG_NAME)
        updatePluginOptions(path.join(configDirPath, "plugins.json"), spec, { pageKey })
        currentOptions = { ...currentOptions, pageKey }
        log("info", "created page capability option")
      } catch (e) {
        log("error", `page capability setup: ${e?.message || e}`)
      }
    }
    if (activeGatewayKey().key) return { configured: true, created: false }
    try {
      const listRes = await magpieRunner(["gateway-key", "list"])
      const rows = parseGatewayKeyList(listRes?.stdout || "")
      const row = rows.find((r) => r.name === GATEWAY_KEY_NAME)
      const res = row
        ? await magpieRunner(["gateway-key", "rotate", row.id])
        : await magpieRunner(["gateway-key", "add", GATEWAY_KEY_NAME])
      const secret = parseNewSecret(res?.stdout || "")
      writeKeyStore(secret)
      resetExposedConnections()
      service.exposeTick({ force: true }).catch(() => {})
      log("info", `${row ? "rotated" : "created"} gateway key ${GATEWAY_KEY_NAME} automatically`)
      return { configured: true, created: !row }
    } catch (e) {
      log("error", `gateway key auto setup: ${e?.message || e}`)
      return { configured: false, created: false, error: e?.message || String(e) }
    }
  }

  async function routeApi(req, url, lang = "zh") {
    const method = req.method.toUpperCase()
    if (method === "GET" && url.pathname === "/api/bootstrap") return json(await handleBootstrap(lang))
    if (method === "GET" && url.pathname === "/api/models") {
      const models = await listModelsFn({ force: url.searchParams.get("refresh") === "1" })
      return json({
        models: models.models || [],
        error: models.error ? translateMessage(models.error, lang) : "",
        at: models.at || 0,
      })
    }
    if (method === "GET" && url.pathname === "/api/ssh-hosts") return json({ hosts: readSshConfigHosts() })
    if (method === "GET" && url.pathname === "/api/logs") {
      return json({ logs: logs.slice(-120).map((l) => ({ ...l, msg: translateMessage(l.msg, lang) })) })
    }
    if (method === "POST" && url.pathname === "/api/servers") {
      const body = await readBody(req)
      const servers = store.replaceServers(body.servers)
      log("info", `saved ${servers.length} server(s)`)
      try {
        reconcileExposed()
      } catch (e) {
        log("error", `expose reconcile: ${e?.message || e}`)
      }
      service.exposeTick({ force: false }).catch(() => {})
      return json({
        ok: true,
        servers: servers.map((s) => ({ ...s, probe: store.getProbe(s.id) })),
        exposed: exposedInfo(lang),
      })
    }
    if (method === "POST" && url.pathname === "/api/probe") return json(await handleProbe(await readBody(req), lang))
    if (method === "POST" && url.pathname === "/api/connect") return json(await handleConnect(await readBody(req)))
    if (method === "POST" && url.pathname === "/api/disconnect") return json(await handleDisconnect(await readBody(req)))
    if (method === "GET" && url.pathname === "/api/exposed") return json({ ok: true, exposed: exposedInfo(lang) })
    if (method === "GET" && url.pathname === "/api/gateway-key") return json(await gatewayKeyInfo())
    if (method === "POST" && url.pathname === "/api/gateway-key/rotate") return json(await rotateGatewayKey())
    if (method === "GET" && url.pathname === "/api/overview") {
      return json({
        ok: true,
        servers: store.listServers().map((s) => ({ ...s, probe: store.getProbe(s.id) })),
        exposed: exposedInfo(lang),
      })
    }
    if (method === "POST" && url.pathname === "/api/rescan") return json(await handleRescan(lang))
    throw httpError("未找到接口", 404)
  }

  const service = {
    token,
    store,
    logs,
    exposeInfo: () => exposedInfo(),
    exposeTick: (opts) => exposeTick(opts),
    reconcileExposed: () => reconcileExposed(),
    autoProbeAll: (opts) => autoProbeAll(opts),
    ensureGatewayKey: () => ensureGatewayKey(),
    port: Number.isInteger(deps.port) ? deps.port : 3489,
    async handle(req) {
      let url
      try {
        url = new URL(req.url)
      } catch {
        return new Response("Bad request", { status: 400 })
      }
      const host = req.headers.get("host") || ""
      const p = service.port
      if (host !== `127.0.0.1:${p}` && host !== `localhost:${p}`) {
        return new Response("Invalid host", { status: 403 })
      }
      const origin = req.headers.get("origin")
      // Magpie's plugin page iframe is sandboxed to allow-scripts only, so the
      // UI keeps an opaque origin ("null") after boot redirects it to this
      // service. API calls still need the per-install token, which only the
      // capability-protected HTML receives.
      const allowedOrigin = origin === null || origin === "null" || origin === `http://127.0.0.1:${p}` || origin === `http://localhost:${p}`
      if (!allowedOrigin) {
        return new Response("Invalid origin", { status: 403 })
      }
      const cors = {
        ...(origin ? { "access-control-allow-origin": origin } : {}),
        "access-control-allow-headers": "Authorization, Content-Type, X-Magpie-SSH-Token, X-Magpie-Lang",
        "access-control-allow-methods": "GET, POST, OPTIONS",
        "access-control-allow-private-network": "true",
        vary: "Origin",
        "cache-control": "no-store",
      }
      if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors })
      if (url.pathname === "/api/health") {
        return json({ app: APP_ID, protocol: PROTOCOL, version: VERSION }, 200, cors)
      }
      if (!url.pathname.startsWith("/api/")) return serveUi(url)
      if (!tokenOk(req)) return json({ error: "Unauthorized" }, 401, cors)
      const lang = requestLang(req)
      try {
        const res = await routeApi(req, url, lang)
        for (const [k, v] of Object.entries(cors)) res.headers.set(k, v)
        return res
      } catch (e) {
        const status = Number.isInteger(e?.status) ? e.status : 400
        if (!Number.isInteger(e?.status)) log("error", `${url.pathname}: ${e?.stack || e}`)
        return json({ error: translateMessage(e?.message || String(e), lang) }, status, cors)
      }
    },
  }
  return service
}

export async function startService(options = {}, deps = {}) {
  const rawPort = options?.port ?? process.env.MAGPIE_SSH_AGENTS_PORT ?? 3489
  const port = Number(rawPort)
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`Invalid port: ${rawPort}`)

  if (port === 0) {
    const service = createService(options, { ...deps, port: 0 })
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, idleTimeout: 0, fetch: (req) => service.handle(req) })
    service.port = server.port
    service.close = () => server.stop(true)
    try {
      service.reconcileExposed()
    } catch (e) {
      console.error(`${TAG}: expose reconcile: ${e?.message || e}`)
    }
    await service.ensureGatewayKey()
    return service
  }

  const healthy = async () => {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/api/health`, { signal: AbortSignal.timeout(900) })
      if (!r.ok) return false
      const j = await r.json()
      return j?.app === APP_ID && j?.protocol === PROTOCOL
    } catch {
      return false
    }
  }
  if (await healthy()) return { attached: true, port, close() {} }

  const service = createService(options, { ...deps, port })
  const probeMinRaw = options?.probeIntervalMin
  const probeMin = probeMinRaw === undefined || probeMinRaw === null || probeMinRaw === "" ? 30 : Number(probeMinRaw)
  const rescanMs = Number.isFinite(probeMin) && probeMin > 0 ? Math.max(1, probeMin) * 60 * 1000 : 0
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      const server = Bun.serve({ hostname: "127.0.0.1", port, idleTimeout: 0, fetch: (req) => service.handle(req) })
      service.port = server.port
      const timer = setInterval(() => {
        service.exposeTick().catch((e) => console.error(`${TAG}: expose tick: ${e?.message || e}`))
      }, 1500)
      timer.unref?.()
      const rescan = rescanMs
        ? setInterval(() => {
            service
              .autoProbeAll({ onlyStale: true })
              .then(() => service.exposeTick())
              .catch(() => {})
          }, rescanMs)
        : null
      rescan?.unref?.()
      service.close = () => {
        clearInterval(timer)
        if (rescan) clearInterval(rescan)
        server.stop(true)
      }
      // Only after the listener exists: a failed bind must not have written
      // generated plugin entries into plugins.json.
      try {
        service.reconcileExposed()
      } catch (e) {
        console.error(`${TAG}: expose reconcile: ${e?.message || e}`)
      }
      await service.ensureGatewayKey()
      console.log(`${TAG}: serving on http://127.0.0.1:${port}`)
      const bootTimer = setTimeout(() => {
        service
          .autoProbeAll({ onlyStale: false })
          .then(() => service.exposeTick({ force: false }))
          .catch(() => {})
      }, 400)
      bootTimer.unref?.()
      return service
    } catch (e) {
      const busy = e?.code === "EADDRINUSE" || /in use|EADDRINUSE/i.test(String(e?.message || e))
      if (busy) {
        if (await healthy()) return { attached: true, port, close() {} }
        await Bun.sleep(250)
        continue
      }
      throw e
    }
  }
  throw new Error(`SSH Agents 服务无法监听 127.0.0.1:${port}（端口被占用）；可在插件选项里换一个 port`)
}
