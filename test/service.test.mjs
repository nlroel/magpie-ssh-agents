import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { createService, pageAuthToken, startService } from "../lib/service.mjs"

const pkg = JSON.parse(fs.readFileSync(path.resolve(import.meta.dir, "..", "package.json"), "utf8"))
const b64 = (s) => Buffer.from(String(s ?? ""), "utf8").toString("base64")

function wrapB64(text) {
  const b = Buffer.from(text, "utf8").toString("base64")
  const out = []
  for (let i = 0; i < b.length; i += 76) out.push(b.slice(i, i + 76))
  return out
}

function probeOutput() {
  const lines = [
    "PROTO 1",
    `KV user ${b64("alice")}`,
    `KV home ${b64("/home/alice")}`,
    `KV host ${b64("fake-box")}`,
    `KV os ${b64("Test OS")}`,
    `KV kernel ${b64("Linux 6")}`,
    `KV curl ${b64("1")}`,
  ]
  for (const bin of ["claude", "codex", "opencode", "grok", "dsh"]) {
    lines.push(`BIN ${bin} ${b64(bin === "codex" ? "/usr/local/bin/codex" : "")}`)
  }
  for (const rel of [
    ".claude",
    ".claude.json",
    ".claude/settings.json",
    ".codex",
    ".codex/config.toml",
    ".config/opencode",
    ".config/opencode/opencode.json",
    ".config/opencode/opencode.jsonc",
    ".grok",
    ".grok/config.toml",
    ".dsh",
    ".dsh/settings.yaml",
    ".dsh/profiles/web/cordis.patch.yml",
  ]) {
    lines.push(`EXISTS ${rel} ${rel === ".codex" || rel === ".codex/config.toml" ? 1 : 0}`)
  }
  lines.push("FILE .codex/config.toml 1", ...wrapB64('model = "old/codex-model"\nmodel_provider = "openai"\n'), "ENDFILE")
  lines.push("FILE .claude/settings.json 0", "ENDFILE")
  lines.push("GW_BEGIN", `GW ${b64("http://192.168.1.10:3425")} ${b64("200")}`, "GW_END")
  lines.push("END")
  return lines.join("\n") + "\n"
}

const MODELS = [
  {
    id: "prov/m1",
    label: "M1",
    name: "Model 1",
    provider: "prov",
    context: 1000,
    maxOutput: 100,
    reasoning: false,
    reasoningLevels: [],
    nativeEndpoints: [],
    type: "model",
  },
]

let tmp
let dataDir
let cfgDir
let xdgDir
let sshConfigFile
let service
let http
let baseUrl
let transportCalls = 0
let failTransport = false
let listModelsCalls = []
let agentConfigCalls = 0
let cliCalls = []
let gatewayKeySecret = "sk-opt"
let gatewayKeyId = "1234567890abcdef12345678"
const GATEWAY_KEY_NAME = "SSH Agents"
let gatewayKeyRows = []

function fakeMagpieRunner(args) {
  cliCalls.push(args)
  if (args[0] === "gateway-key" && args[1] === "list") {
    const masked = `sk-magpie-key-…${gatewayKeySecret.slice(-6)}`
    const row = { id: gatewayKeyId, name: GATEWAY_KEY_NAME, state: "enabled", masked, limit: "-", models: "all", accounts: "all", access: "full" }
    gatewayKeyRows = gatewayKeySecret ? [row] : []
    const line = (r) => `${r.id}  ${r.name}  ${r.state}  ${r.masked}  ${r.limit}  ${r.models}  ${r.accounts}  ${r.access}`
    return { code: 0, stdout: `ID  NAME  STATE  GATEWAY KEY  LIMIT  MODELS  ACCOUNTS  ACCESS\n${gatewayKeyRows.map(line).join("\n")}\n`, stderr: "" }
  }
  if (args[0] === "gateway-key" && (args[1] === "add" || args[1] === "rotate")) {
    gatewayKeySecret = `sk-magpie-key-new${gatewayKeySecret.slice(-6)}`
    return { code: 0, stdout: `${gatewayKeySecret}\n`, stderr: "" }
  }
  if (args[0] === "plugin" && args[1] === "options") {
    return { code: 0, stdout: "✓ options set\n", stderr: "" }
  }
  return { code: 1, stdout: "", stderr: `unexpected ${args.join(" ")}` }
}
const savedEnv = {}

const AUTH = () => ({ "x-magpie-ssh-token": service.token, "content-type": "application/json" })
async function api(pathname, body, headers = AUTH()) {
  const res = await fetch(`${baseUrl}${pathname}`, {
    method: body === undefined ? "GET" : "POST",
    headers,
    body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
  })
  const text = await res.text()
  let data = null
  try {
    data = JSON.parse(text)
  } catch {}
  return { status: res.status, data, text, headers: res.headers }
}

beforeAll(() => {
  for (const k of ["XDG_CONFIG_HOME", "MAGPIE_SSH_AGENTS_SSH_CONFIG", "MAGPIE_SSH_AGENTS_DATA", "MAGPIE_SSH_AGENTS_GATEWAY", "MAGPIE_ADDR"]) {
    savedEnv[k] = process.env[k]
  }
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ssh-agents-svc-"))
  dataDir = path.join(tmp, "data")
  cfgDir = path.join(tmp, "cfg")
  xdgDir = path.join(tmp, "xdg")
  sshConfigFile = path.join(tmp, "ssh_config")
  fs.mkdirSync(path.join(xdgDir, "magpie"), { recursive: true })
  fs.mkdirSync(cfgDir, { recursive: true })
  fs.writeFileSync(
    path.join(cfgDir, "plugins.json"),
    JSON.stringify({ plugins: [{ spec: pkg.name, options: { port: 0, gatewayKey: "sk-opt" } }] }, null, 2)
  )
  fs.writeFileSync(
    path.join(xdgDir, "magpie", "settings.json"),
    JSON.stringify({ lan: true, allowIPs: ["10.0.0.5"], lanKey: "lan-key" })
  )
  fs.writeFileSync(path.join(xdgDir, "magpie", "gateway.json"), JSON.stringify({ addr: "127.0.0.1:3456" }))
  fs.writeFileSync(sshConfigFile, "Host imported-box\n  HostName 10.0.0.5\n  User alice\n")
  process.env.XDG_CONFIG_HOME = xdgDir
  process.env.MAGPIE_SSH_AGENTS_SSH_CONFIG = sshConfigFile
  delete process.env.MAGPIE_SSH_AGENTS_DATA
  delete process.env.MAGPIE_SSH_AGENTS_GATEWAY
  delete process.env.MAGPIE_ADDR

  service = createService(
    { port: 0, gatewayKey: "sk-opt", gatewayUrl: "http://192.168.1.10:3425" },
    {
      dataDir,
      configDir: cfgDir,
      port: 0,
      magpieRunner: fakeMagpieRunner,
      transportFactory: () => ({
        async run(script) {
          transportCalls++
          if (failTransport) return { code: 255, stdout: "", stderr: "Permission denied (publickey).", timedOut: false }
          if (script.includes('echo "OK"')) return { code: 0, stdout: "OK\n", stderr: "", timedOut: false }
          return { code: 0, stdout: probeOutput(), stderr: "", timedOut: false }
        },
      }),
      listModels: async (opts = {}) => {
        listModelsCalls.push(opts)
        return { at: 123, models: MODELS, error: "" }
      },
      listAgentModels: async (agentId) => ({ at: 123, models: MODELS, error: "", agentId }),
      requestAgentConfig: async ({ agent, model, gateway, key }) => {
        agentConfigCalls++
        if (agent !== "codex") return { agent, model, files: [] }
        return {
          agent,
          model,
          files: [
            {
              path: ".codex/config.toml",
              content:
                `model_provider = "magpie"\nmodel_catalog_json = "magpie-models.json"\nmodel = "${model}"\n` +
                `openai_base_url = "${gateway}/backend-api/codex"\n[model_providers.magpie]\nname = "magpie"\n` +
                `base_url = "${gateway}/v1"\nwire_api = "responses"\nexperimental_bearer_token = "${key}"\n`,
              mode: "0644",
            },
            { path: ".codex/magpie-models.json", content: "{}", mode: "0644" },
          ],
        }
      },
    }
  )
  http = Bun.serve({ hostname: "127.0.0.1", port: 0, idleTimeout: 0, fetch: (req) => service.handle(req) })
  service.port = http.port
  baseUrl = `http://127.0.0.1:${http.port}`
})

afterAll(() => {
  try {
    http?.stop(true)
  } catch {}
  try {
    fs.rmSync(tmp, { recursive: true, force: true })
  } catch {}
  for (const [k, v] of Object.entries(savedEnv)) {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
})

describe("service HTTP surface", () => {
  test("health is public and bootstrap returns gateway, ssh hosts, models and exposed state", async () => {
    const health = await fetch(`${baseUrl}/api/health`)
    expect(health.status).toBe(200)
    const h = await health.json()
    expect(h).toMatchObject({ app: "magpie-ssh-agents", protocol: 1, version: pkg.version })
    expect(h.pid).toBeUndefined()

    const bootRes = await api("/api/bootstrap")
    expect(bootRes.status).toBe(200)
    const boot = bootRes.data
    expect(boot.app).toBe("magpie-ssh-agents")
    expect(boot.version).toBe(pkg.version)
    expect(boot.gateway).toMatchObject({
      port: 3456,
      localBase: "http://127.0.0.1:3456",
      lan: true,
      allowIPs: ["10.0.0.5"],
      hasKey: true,
      keySource: "options",
      keyOverride: true,
      urlOverride: "http://192.168.1.10:3425",
    })
    expect(boot.gateway.candidateUrls[0]).toBe("http://192.168.1.10:3425")
    expect(boot.sshHosts).toEqual([
      { alias: "imported-box", hostname: "10.0.0.5", user: "alice", port: "", identityFile: "", proxyJump: "" },
    ])
    expect(boot.models).toEqual(MODELS)
    expect(boot.modelsError).toBe("")
    expect(boot.dataDir).toBe(dataDir)
    expect(boot.servers).toEqual([])
    expect(boot.exposed).toEqual([])
    expect(Array.isArray(boot.logs)).toBe(true)
  })

  test("host, origin, token and CORS checks guard the API", async () => {
    // invalid host is rejected before routing
    const badHost = await service.handle({
      url: `${baseUrl}/api/health`,
      method: "GET",
      headers: new Headers({ host: "evil.example" }),
    })
    expect(badHost.status).toBe(403)
    const localhostHost = await service.handle({
      url: `http://localhost:${service.port}/api/health`,
      method: "GET",
      headers: new Headers({ host: `localhost:${service.port}` }),
    })
    expect(localhostHost.status).toBe(200)

    const evilOrigin = await api("/api/bootstrap", undefined, { ...AUTH(), origin: "https://evil.example" })
    expect(evilOrigin.status).toBe(403)
    const nullOrigin = await api("/api/bootstrap", undefined, { ...AUTH(), origin: "null" })
    expect(nullOrigin.status).toBe(200)
    expect(nullOrigin.headers.get("access-control-allow-origin")).toBe("null")
    const nullNoToken = await api("/api/bootstrap", undefined, { origin: "null" })
    expect(nullNoToken.status).toBe(401)
    const localhostOrigin = await api("/api/bootstrap", undefined, { ...AUTH(), origin: `http://localhost:${service.port}` })
    expect(localhostOrigin.status).toBe(200)
    expect(localhostOrigin.headers.get("access-control-allow-origin")).toBe(`http://localhost:${service.port}`)

    const preflight = await fetch(`${baseUrl}/api/bootstrap`, {
      method: "OPTIONS",
      headers: { origin: `http://127.0.0.1:${service.port}`, "access-control-request-method": "POST" },
    })
    expect(preflight.status).toBe(204)
    expect(preflight.headers.get("access-control-allow-methods")).toContain("POST")
    expect(preflight.headers.get("access-control-allow-headers")).toContain("X-Magpie-SSH-Token")

    expect((await fetch(`${baseUrl}/api/bootstrap`)).status).toBe(401)
    expect((await api("/api/bootstrap", undefined, { "x-magpie-ssh-token": "wrong" })).status).toBe(401)
    expect((await api("/api/bootstrap", undefined, { authorization: `Bearer ${service.token}` })).status).toBe(200)
  })

  test("serves the UI only with the page capability and safe CSP", async () => {
    const pageToken = pageAuthToken("sk-opt")
    expect((await fetch(`${baseUrl}/`)).status).toBe(401)
    expect((await fetch(`${baseUrl}/?t=wrong`)).status).toBe(401)
    const page = await fetch(`${baseUrl}/?t=${pageToken}&theme=dark&lang=zh-CN`)
    expect(page.status).toBe(200)
    const html = await page.text()
    expect(html).toContain("window.__SSH_AGENTS__")
    expect(html).toContain(service.token)
    expect(html).toContain('"theme":"dark"')
    expect(html).toContain('"lang":"zh-CN"')
    expect(html).toContain(`"version":"${pkg.version}"`)
    expect(html).not.toContain("uiOrigin")
    const csp = page.headers.get("content-security-policy")
    expect(csp).toContain("nonce-")
    expect(csp).toContain("object-src 'none'")
    expect(csp).toContain("frame-ancestors 'self' http://wails.localhost")
    expect(csp).not.toContain("evil.example")
    expect(page.headers.get("x-content-type-options")).toBe("nosniff")

    // uiOrigin no longer widens the CSP
    const widened = await fetch(`${baseUrl}/?t=${pageToken}&uiOrigin=${encodeURIComponent("http://evil.example:8080")}`)
    expect(widened.status).toBe(200)
    expect(widened.headers.get("content-security-policy")).not.toContain("evil.example")
    const langPage = await fetch(`${baseUrl}/?t=${pageToken}&theme=purple&lang=${encodeURIComponent("</script><img>")}`)
    const langHtml = await langPage.text()
    expect(langHtml).not.toContain('"theme":"purple"')
    expect(langHtml).toContain('\\u003c/script>')

    const assets = [
      ["/app.js", "javascript"],
      ["/bridge.js", "javascript"],
      ["/style.css", "text/css"],
      ["/icon.svg", "image/svg+xml"],
      ["/icons/codex.svg", "image/svg+xml"],
    ]
    for (const [pathname, type] of assets) {
      const r = await fetch(`${baseUrl}${pathname}`)
      expect(r.status).toBe(200)
      expect(r.headers.get("content-type")).toContain(type)
      expect(r.headers.get("cache-control")).toBe("no-store")
      expect(r.headers.get("access-control-allow-origin")).toBeNull()
    }
    expect((await fetch(`${baseUrl}/icons/unknown.svg`)).status).toBe(404)
    expect((await fetch(`${baseUrl}/missing.js`)).status).toBe(404)
    expect((await fetch(`${baseUrl}/../package.json`)).status).toBe(404)
  })

  test("gateway key rotation stores the key locally without rewriting plugin options or breaking the page capability", async () => {
    cliCalls = []
    const info = await api("/api/gateway-key")
    expect(info.status).toBe(200)
    expect(info.data).toMatchObject({
      configured: true,
      keySource: "options",
      listed: true,
      id: gatewayKeyId,
      name: "SSH Agents",
      state: "enabled",
    })
    expect(info.data.masked).toContain("…")
    expect(info.data.masked).not.toBe("sk-opt")

    const rotated = await api("/api/gateway-key/rotate", {})
    expect(rotated.status).toBe(200)
    // the page capability stays stable across rotation; plugins.json is untouched
    expect(rotated.data).toMatchObject({ ok: true, created: false, configured: true, pageToken: pageAuthToken("sk-opt") })
    expect(cliCalls.some((c) => c[0] === "gateway-key" && c[1] === "rotate" && c[2] === gatewayKeyId)).toBe(true)
    expect(cliCalls.some((c) => c[0] === "plugin" && c[1] === "options")).toBe(false)
    expect((await fetch(`${baseUrl}/?t=${rotated.data.pageToken}`)).status).toBe(200)
    expect((await fetch(`${baseUrl}/?t=${pageAuthToken("sk-opt")}`)).status).toBe(200)
    const stored = JSON.parse(fs.readFileSync(path.join(dataDir, "gateway-key.json"), "utf8"))
    expect(stored.key).toBe(gatewayKeySecret)
    expect(stored.optionKey).toBe("sk-opt")
    if (process.platform !== "win32") {
      expect(fs.statSync(path.join(dataDir, "gateway-key.json")).mode & 0o777).toBe(0o600)
    }
    expect((await api("/api/bootstrap")).data.gateway.hasKey).toBe(true)
    const after = await api("/api/gateway-key")
    expect(after.data).toMatchObject({ configured: true, keySource: "stored", listed: true })
  })

  test("API validation errors and unsupported routes return JSON errors", async () => {
    expect((await api("/api/servers", "{not json")).status).toBe(400)
    expect((await api("/api/servers", "[1,2]")).status).toBe(400)
    const huge = await api("/api/servers", JSON.stringify({ servers: [], pad: "x".repeat(300 * 1024) }))
    expect(huge.status).toBe(413)
    expect((await api("/api/nope")).status).toBe(404)
    expect((await api("/api/nope")).data.error).toBe("未找到接口")
    expect((await api("/api/probe", {})).status).toBe(400)
    expect((await api("/api/probe", {})).data.error).toBe("缺少 serverId")
    const en = await api("/api/probe", {}, { ...AUTH(), "x-magpie-lang": "en" })
    expect(en.status).toBe(400)
    expect(en.data.error).toBe("Missing serverId")
    const enBadHost = await api("/api/servers", { servers: [{ host: "-oProxyCommand=x" }] }, { ...AUTH(), "x-magpie-lang": "en" })
    expect(enBadHost.data.error).toContain("SSH host")
    expect((await api("/api/probe", { serverId: "missing" })).status).toBe(400)
    expect((await api("/api/connect", {})).status).toBe(400)
    expect((await api("/api/disconnect", { serverId: "x" })).status).toBe(400)
  })

  test("models, logs and overview endpoints", async () => {
    listModelsCalls = []
    const m1 = await api("/api/models")
    expect(m1.status).toBe(200)
    expect(m1.data).toEqual({ models: MODELS, error: "", at: 123 })
    expect(listModelsCalls.at(-1)).toEqual({ force: false })
    await api("/api/models?refresh=1")
    expect(listModelsCalls.at(-1)).toEqual({ force: true })

    const logs = await api("/api/logs")
    expect(logs.status).toBe(200)
    expect(Array.isArray(logs.data.logs)).toBe(true)
    const ov = await api("/api/overview")
    expect(ov.status).toBe(200)
    expect(ov.data).toMatchObject({ ok: true, servers: [], exposed: [] })
  })

  test("servers CRUD, probe, rescan, expose and failure states flow through the API", async () => {
    const bad = await api("/api/servers", { servers: [{ host: "-oProxyCommand=evil" }] })
    expect(bad.status).toBe(400)
    const added = await api("/api/servers", { servers: [{ name: "Fake box", host: "fake-box" }] })
    expect(added.status).toBe(200)
    expect(added.data.ok).toBe(true)
    const server = added.data.servers[0]
    expect(server.id).toMatch(/^[a-f0-9]{8}$/)
    expect(added.data.exposed).toEqual([])

    // editing preserves the id
    const renamed = await api("/api/servers", { servers: [{ ...server, name: "Fake box 2" }] })
    expect(renamed.data.servers[0].id).toBe(server.id)
    expect(renamed.data.servers[0].name).toBe("Fake box 2")
    expect(renamed.data.servers[0].createdAt).toBe(server.createdAt)

    // connect guards
    expect((await api("/api/connect", { serverId: server.id, agent: "codex", model: "prov/missing" })).status).toBe(400)
    expect(await agentConfigCalls).toBe(0)

    // successful probe discovers codex and exposes it
    transportCalls = 0
    const probed = await api("/api/probe", { serverId: server.id })
    expect(probed.status).toBe(200)
    expect(probed.data.ok).toBe(true)
    expect(transportCalls).toBe(1)
    const codex = probed.data.probe.agents.find((a) => a.id === "codex")
    expect(codex).toMatchObject({ detected: true, bin: "/usr/local/bin/codex", linked: false })
    expect(codex.connection).toMatchObject({ model: "old/codex-model", provider: "openai" })
    expect(probed.data.exposed.map((e) => e.id)).toEqual(["codex-ssh"])
    const agentDir = path.join(dataDir, "agents", "codex-ssh")
    expect(fs.existsSync(path.join(agentDir, "agent.js"))).toBe(true)
    expect(fs.existsSync(path.join(agentDir, "package.json"))).toBe(true)
    expect(JSON.parse(fs.readFileSync(path.join(agentDir, "mirror.json"), "utf8")).model).toBe("old/codex-model")
    const pluginsDoc = JSON.parse(fs.readFileSync(path.join(cfgDir, "plugins.json"), "utf8"))
    expect(pluginsDoc.plugins.some((p) => p.spec === agentDir)).toBe(true)

    const exposed = await api("/api/exposed")
    expect(exposed.data.exposed[0]).toMatchObject({
      id: "codex-ssh",
      kind: "codex",
      displayName: "Codex · SSH Fake box 2",
      serverId: server.id,
      error: "",
    })

    // failing probe records the failure but leaves the exposed entry in place
    failTransport = true
    const failed = await api("/api/probe", { serverId: server.id })
    expect(failed.status).toBe(200)
    expect(failed.data.ok).toBe(false)
    expect(failed.data.error).toContain("SSH 认证失败")
    const ovFailed = await api("/api/overview")
    expect(ovFailed.data.servers[0].probe.ok).toBe(false)
    expect(ovFailed.data.exposed).toHaveLength(1)
    failTransport = false

    // rescan probes again and returns servers + exposed
    transportCalls = 0
    const rescan = await api("/api/rescan", {})
    expect(rescan.status).toBe(200)
    expect(rescan.data.ok).toBe(true)
    expect(transportCalls).toBe(1)
    expect(rescan.data.servers[0].probe.ok).toBe(true)
    expect(rescan.data.exposed.map((e) => e.id)).toEqual(["codex-ssh"])

    // a connected mirror pointing at a missing model records the error; a valid one syncs and clears it
    const mirrorFile = path.join(agentDir, "mirror.json")
    fs.writeFileSync(mirrorFile, JSON.stringify({ selectedModel: "prov/missing", gatewayKey: "k", model: "prov/missing" }))
    await service.exposeTick({ force: true })
    let codexExposed = (await api("/api/exposed")).data.exposed.find((e) => e.id === "codex-ssh")
    expect(codexExposed.error).toContain("不在本机 Magpie 模型列表里")
    expect(codexExposed.current).toBeNull()
    fs.writeFileSync(mirrorFile, JSON.stringify({ selectedModel: "prov/m1", gatewayKey: "k", model: "prov/m1" }))
    transportCalls = 0
    await service.exposeTick({ force: true })
    codexExposed = (await api("/api/exposed")).data.exposed.find((e) => e.id === "codex-ssh")
    expect(codexExposed.error).toBe("")
    expect(codexExposed.current).toMatchObject({ serverId: server.id, connected: true, model: "prov/m1" })
    expect(agentConfigCalls).toBe(1)
    expect(transportCalls).toBe(2) // readRemote + writeRemote; no extra post-write probe
    // a changed Magpie model catalog rewrites connected agent configs too
    MODELS.push({
      id: "prov/new-model",
      label: "New Model",
      name: "New Model",
      provider: "prov",
      context: 0,
      maxOutput: 0,
      reasoning: false,
      reasoningLevels: [],
      nativeEndpoints: [],
      type: "model",
    })
    try {
      await service.exposeTick({ force: true })
      expect(agentConfigCalls).toBe(2)
    } finally {
      MODELS.pop()
      await service.exposeTick({ force: true })
    }
    // disconnecting restores the disconnected state (the stub remote has no manifest to restore)
    fs.writeFileSync(mirrorFile, JSON.stringify({ model: "old/codex-model" }))
    await service.exposeTick({ force: true })
    codexExposed = (await api("/api/exposed")).data.exposed.find((e) => e.id === "codex-ssh")
    expect(codexExposed.current).toMatchObject({ serverId: server.id, connected: false, model: "" })
    expect(codexExposed.error).toBe("")

    // disconnect without a plugin-managed backup reports a clean error
    const off = await api("/api/disconnect", { serverId: server.id, agent: "codex" })
    expect(off.status).toBe(400)
    expect(off.data.error).toContain("Codex")

    // deleting the server cleans up exposed packages and plugins.json
    const cleared = await api("/api/servers", { servers: [] })
    expect(cleared.status).toBe(200)
    expect(cleared.data.exposed).toEqual([])
    expect(fs.existsSync(agentDir)).toBe(false)
    expect(JSON.parse(fs.readFileSync(path.join(cfgDir, "plugins.json"), "utf8")).plugins).toEqual([
      { spec: pkg.name, options: { port: 0, gatewayKey: "sk-opt" } },
    ])
  })

  test("token persists across service instances and legacy files are cleaned up", () => {
    const tokenDir = path.join(tmp, "persist")
    fs.mkdirSync(path.join(tokenDir, "agents"), { recursive: true })
    for (const rel of ["agents/codex-ssh.json", "bridge.json", "bridge-state.json"]) {
      fs.writeFileSync(path.join(tokenDir, rel), "{}")
    }
    const mk = () =>
      createService(
        { port: 0 },
        {
          dataDir: tokenDir,
          configDir: cfgDir,
          port: 0,
          transportFactory: () => ({ run: async () => ({ code: 0, stdout: "END\n", stderr: "" }) }),
          listModels: async () => ({ models: [], error: "", at: 0 }),
          requestAgentConfig: async () => ({ files: [] }),
        }
      )
    const a = mk()
    expect(a.token).toMatch(/^[a-f0-9]{48}$/)
    for (const rel of ["agents/codex-ssh.json", "bridge.json", "bridge-state.json"]) {
      expect(fs.existsSync(path.join(tokenDir, rel))).toBe(false)
    }
    if (process.platform !== "win32") {
      expect(fs.statSync(path.join(tokenDir, "token")).mode & 0o777).toBe(0o600)
    }
    const b = mk()
    expect(b.token).toBe(a.token)
    expect(fs.readFileSync(path.join(tokenDir, "token"), "utf8").trim()).toBe(a.token)
  })
})

describe("startService lifecycle", () => {
  test("starts on port 0, auto-creates a gateway key, attaches to an existing healthy instance, validates ports and closes", async () => {
    const startTmp = fs.mkdtempSync(path.join(os.tmpdir(), "ssh-agents-start-"))
    const startCfg = path.join(startTmp, "cfg")
    fs.mkdirSync(startCfg, { recursive: true })
    fs.writeFileSync(path.join(startCfg, "plugins.json"), JSON.stringify({ plugins: [{ spec: pkg.name }] }))
    const prevData = process.env.MAGPIE_SSH_AGENTS_DATA
    const prevXdg = process.env.XDG_CONFIG_HOME
    process.env.MAGPIE_SSH_AGENTS_DATA = path.join(startTmp, "data")
    process.env.XDG_CONFIG_HOME = startTmp
    let first
    try {
      await expect(startService({ port: 70000 })).rejects.toThrow("Invalid port")
      await expect(startService({ port: "abc" })).rejects.toThrow("Invalid port")

      cliCalls = []
      first = await startService({ port: 0 }, { configDir: startCfg, magpieRunner: fakeMagpieRunner })
      expect(first.port).toBeGreaterThan(0)
      expect(typeof first.close).toBe("function")
      const health = await fetch(`http://127.0.0.1:${first.port}/api/health`)
      expect(health.status).toBe(200)
      expect((await health.json()).app).toBe("magpie-ssh-agents")
      expect(cliCalls.some((c) => c[0] === "gateway-key" && (c[1] === "add" || c[1] === "rotate"))).toBe(true)
      expect(cliCalls.some((c) => c[0] === "plugin" && c[1] === "options")).toBe(false)
      const pluginDoc = JSON.parse(fs.readFileSync(path.join(startCfg, "plugins.json"), "utf8"))
      const pageKey = pluginDoc.plugins.find((p) => p.spec === pkg.name)?.options?.pageKey
      expect(pageKey).toMatch(/^[a-f0-9]{48}$/)
      const keyRes = await fetch(`http://127.0.0.1:${first.port}/api/gateway-key`, {
        headers: { "x-magpie-ssh-token": first.token },
      })
      expect((await keyRes.json()).configured).toBe(true)
      expect((await fetch(`http://127.0.0.1:${first.port}/?t=${pageAuthToken(pageKey)}`)).status).toBe(200)

      const attached = await startService({ port: first.port })
      expect(attached.attached).toBe(true)
      expect(attached.port).toBe(first.port)
      attached.close()

      const firstPort = first.port
      first.close()
      first = null
      await expect(fetch(`http://127.0.0.1:${firstPort}/api/health`)).rejects.toThrow()
    } finally {
      try {
        first?.close()
      } catch {}
      if (prevData === undefined) delete process.env.MAGPIE_SSH_AGENTS_DATA
      else process.env.MAGPIE_SSH_AGENTS_DATA = prevData
      if (prevXdg === undefined) delete process.env.XDG_CONFIG_HOME
      else process.env.XDG_CONFIG_HOME = prevXdg
      fs.rmSync(startTmp, { recursive: true, force: true })
    }
  }, 30000)

  test("migrates an existing gatewayKey option to pageKey and the internal key file", async () => {
    const startTmp = fs.mkdtempSync(path.join(os.tmpdir(), "ssh-agents-migrate-"))
    const startCfg = path.join(startTmp, "cfg")
    fs.mkdirSync(startCfg, { recursive: true })
    const pluginsFile = path.join(startCfg, "plugins.json")
    fs.writeFileSync(
      pluginsFile,
      JSON.stringify({ plugins: [{ spec: pkg.name, options: { port: 0, gatewayKey: "sk-migrate-old" } }] })
    )
    const prevData = process.env.MAGPIE_SSH_AGENTS_DATA
    const prevXdg = process.env.XDG_CONFIG_HOME
    process.env.MAGPIE_SSH_AGENTS_DATA = path.join(startTmp, "data")
    process.env.XDG_CONFIG_HOME = startTmp
    let svc
    try {
      svc = await startService(
        { port: 0, gatewayKey: "sk-migrate-old" },
        {
          configDir: startCfg,
          magpieRunner: async () => {
            throw new Error("CLI should not be called for an existing key")
          },
        }
      )
      const doc = JSON.parse(fs.readFileSync(pluginsFile, "utf8"))
      const options = doc.plugins.find((p) => p.spec === pkg.name).options
      expect(options.port).toBe(0)
      expect(options.gatewayKey).toBeUndefined()
      expect(options.pageKey).toMatch(/^[a-f0-9]{48}$/)
      const stored = JSON.parse(fs.readFileSync(path.join(startTmp, "data", "gateway-key.json"), "utf8"))
      expect(stored).toMatchObject({ key: "sk-migrate-old", optionKey: "" })
      expect((await fetch(`http://127.0.0.1:${svc.port}/?t=${pageAuthToken(options.pageKey)}`)).status).toBe(200)
      expect((await fetch(`http://127.0.0.1:${svc.port}/?t=${pageAuthToken("sk-migrate-old")}`)).status).toBe(401)
      const info = await fetch(`http://127.0.0.1:${svc.port}/api/gateway-key`, {
        headers: { "x-magpie-ssh-token": svc.token },
      })
      expect((await info.json()).configured).toBe(true)
    } finally {
      try {
        svc?.close()
      } catch {}
      if (prevData === undefined) delete process.env.MAGPIE_SSH_AGENTS_DATA
      else process.env.MAGPIE_SSH_AGENTS_DATA = prevData
      if (prevXdg === undefined) delete process.env.XDG_CONFIG_HOME
      else process.env.XDG_CONFIG_HOME = prevXdg
      fs.rmSync(startTmp, { recursive: true, force: true })
    }
  }, 30000)
})
