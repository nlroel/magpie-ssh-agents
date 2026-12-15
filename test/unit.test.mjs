import { describe, expect, test } from "bun:test"
import { getTopLevelRaw, getTopLevelValue, getTableRaw, setKeyInTable, setTable, setTopLevelKey, tableEntries } from "../lib/toml.mjs"
import { parseJsonc } from "../lib/jsonc.mjs"
import { parseSshConfig } from "../lib/sshconfig.mjs"
import { mergeClaude, mergeCodex, mergeGrok, mergeOpencode, summarizeAgent, parseManifest } from "../lib/agents.mjs"
import { normalizeServer } from "../lib/store.mjs"
import { originOf, sameOrigin } from "../lib/gateway.mjs"
import { parseReport, shellQuote } from "../lib/remote.mjs"
import {
  EXPOSE_KINDS,
  assignAgentId,
  ensureInstanceFiles,
  exposeKind,
  iconDataUrl,
  instancePaths,
  readInstanceMirror,
  registerExposedPlugins,
  renderAgentJs,
  renderPackageJson,
  seedMirrorModel,
} from "../lib/expose.mjs"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

describe("toml editor", () => {
  const sample = `# my config
model = "old-model"
personality = "pragmatic"

[projects."/home/alice/code"]
trust_level = "trusted"

[model_providers.magpie]
name = "old"
base_url = "http://old/v1"

[mcp_servers.magpie]
url = "http://old/mcp"
`

  test("setTopLevelKey replaces in place and keeps tables", () => {
    let text = setTopLevelKey(sample, "model", '"new-model"')
    expect(getTopLevelValue(text, "model")).toBe("new-model")
    expect(text).toContain("# my config")
    expect(text).toContain('personality = "pragmatic"')
    expect(text).toContain('[projects."/home/alice/code"]')
    expect(text).toContain('url = "http://old/mcp"')
  })

  test("setTopLevelKey inserts a missing key before sections", () => {
    const text = setTopLevelKey(sample, "model_reasoning_effort", '"high"')
    expect(getTopLevelValue(text, "model_reasoning_effort")).toBe("high")
    expect(text.indexOf("model_reasoning_effort")).toBeLessThan(text.indexOf("[projects"))
    expect(text).toContain('model = "old-model"')
  })

  test("setTable replaces only the target table", () => {
    const text = setTable(sample, "[model_providers.magpie]", ["name = \"magpie\"", 'base_url = "http://new/v1"'])
    expect(tableEntries(text, "model_providers.magpie").base_url).toBe("http://new/v1")
    expect(text).toContain('[mcp_servers.magpie]\nurl = "http://old/mcp"')
    expect(text).not.toContain('name = "old"')
  })

  test("setTable appends a new table", () => {
    const text = setTable(sample, '[model."magpie/foo"]', ['model = "foo"', 'base_url = "http://new/v1"'])
    expect(tableEntries(text, 'model."magpie/foo"').model).toBe("foo")
    expect(getTopLevelValue(text, "model")).toBe("old-model")
  })

  test("setKeyInTable updates a multi-line array value in place", () => {
    const src = `[desktop]
enabled-reasoning-efforts = [
  "low",
  "high",
]
other = true

[other]
x = 1
`
    const text = setKeyInTable(src, "[desktop]", "desktop", "enabled-reasoning-efforts", '["a", "b"]')
    expect(text).toContain('enabled-reasoning-efforts = ["a", "b"]')
    expect(text).toContain("other = true")
    expect(text).toContain("[other]\nx = 1")
    expect(text).not.toContain('"low"')
  })

  test("setKeyInTable creates the table when missing", () => {
    const text = setKeyInTable(sample, "[desktop]", "desktop", "enabled-reasoning-efforts", '["low", "high"]')
    expect(getTableRaw(text, "desktop")).toEqual(["enabled-reasoning-efforts = [\"low\", \"high\"]"])
    expect(text).toContain('[model_providers.magpie]')
  })

  test("quoted table names normalize", () => {
    const src = `[model."magpie/prov/remote-model"]
model = "prov/remote-model"
base_url = "http://x/v1"
`
    expect(tableEntries(src, 'model."magpie/prov/remote-model"').base_url).toBe("http://x/v1")
    expect(tableEntries(src, "model.magpie/prov/remote-model").model).toBe("prov/remote-model")
  })

  test("top-level raw values and comments", () => {
    const src = `model = "x" # comment
enabled = true
`
    expect(getTopLevelRaw(src, "model")).toBe('"x" # comment')
    expect(getTopLevelValue(src, "enabled")).toBe("true")
  })
})

describe("jsonc", () => {
  test("parses comments and trailing commas without touching strings", () => {
    const src = `{
      // line comment
      "$schema": "https://opencode.ai/config.json",
      "url": "http://example.com/*not-a-comment*/",
      /* block
         comment */
      "model": "magpie/a/b",
      "list": [1, 2,],
    }`
    const doc = parseJsonc(src)
    expect(doc.model).toBe("magpie/a/b")
    expect(doc.url).toBe("http://example.com/*not-a-comment*/")
    expect(doc.list).toEqual([1, 2])
  })
})

describe("ssh config parser", () => {
  test("reads concrete hosts and skips wildcards", () => {
    const hosts = parseSshConfig(`
Host *
  ServerAliveInterval 30

Host gpu
  HostName 10.0.0.5
  User alice
  Port 2222
  IdentityFile ~/.ssh/id_gpu

Host a b
  HostName a.example.com
  User bob
  ProxyJump gpu
`)
    expect(hosts).toHaveLength(3)
    expect(hosts[0]).toMatchObject({ alias: "gpu", hostname: "10.0.0.5", user: "alice", port: "2222", identityFile: "~/.ssh/id_gpu" })
    expect(hosts[1]).toMatchObject({ alias: "a", hostname: "a.example.com", user: "bob" })
    expect(hosts[2]).toMatchObject({ alias: "b", hostname: "a.example.com", user: "bob" })
  })
})

describe("agent merges", () => {
  const genClaude = [
    { path: ".claude.json", content: '{"hasCompletedOnboarding":true}\n', mode: "0666" },
    {
      path: ".claude/settings.json",
      content: JSON.stringify({
        modelPicker: { options: [{ model: "prov/m1[1m]", label: "M1" }] },
        model: "prov/m1[1m]",
        env: { ANTHROPIC_AUTH_TOKEN: "sk-key", ANTHROPIC_BASE_URL: "http://gw:3425", CLAUDE_CODE_MAX_CONTEXT_TOKENS: "1000000" },
      }),
      mode: "0666",
    },
  ]

  test("claude merge keeps other settings and env keys", () => {
    const existing = {
      ".claude/settings.json": {
        exists: true,
        content: JSON.stringify({ permissions: { allow: ["Bash(git:*)"] }, env: { FOO: "1", ANTHROPIC_BASE_URL: "http://other" } }),
      },
    }
    const files = mergeClaude(existing, genClaude)
    const settings = JSON.parse(files.find((f) => f.path === ".claude/settings.json").content)
    expect(settings.permissions).toEqual({ allow: ["Bash(git:*)"] })
    expect(settings.env.FOO).toBe("1")
    expect(settings.env.ANTHROPIC_BASE_URL).toBe("http://gw:3425")
    expect(settings.env.ANTHROPIC_AUTH_TOKEN).toBe("sk-key")
    expect(settings.model).toBe("prov/m1[1m]")
    expect(settings.modelPicker).toEqual({ options: [{ model: "prov/m1[1m]", label: "M1" }] })
    expect(files.find((f) => f.path === ".claude.json").content).toContain("hasCompletedOnboarding")
  })

  test("claude merge keeps an existing .claude.json when onboarding is set", () => {
    const existing = { ".claude.json": { exists: true, content: '{"hasCompletedOnboarding":true,"theme":"dark"}' } }
    const files = mergeClaude(existing, genClaude)
    expect(files.find((f) => f.path === ".claude.json")).toBeUndefined()
  })

  test("claude merge adds onboarding to an existing .claude.json", () => {
    const existing = { ".claude.json": { exists: true, content: '{"theme":"dark"}' } }
    const files = mergeClaude(existing, genClaude)
    const doc = JSON.parse(files.find((f) => f.path === ".claude.json").content)
    expect(doc).toEqual({ theme: "dark", hasCompletedOnboarding: true })
  })

  test("claude merge refuses invalid JSON", () => {
    const existing = { ".claude/settings.json": { exists: true, content: "{not json" } }
    expect(() => mergeClaude(existing, genClaude)).toThrow()
  })

  test("codex merge preserves projects and mcp, updates magpie keys", () => {
    const gen = [
      {
        path: ".codex/config.toml",
        content: `# gen comment
model_provider = "magpie"
model_catalog_json = "magpie-models.json"
model = "prov/m1"
openai_base_url = "http://gw:3425/backend-api/codex"
[model_providers.magpie]
name = "magpie"
base_url = "http://gw:3425/v1"
wire_api = "responses"
experimental_bearer_token = "sk-key"
http_headers = { "x-openai-actor-authorization" = "magpie" }

[desktop]
enabled-reasoning-efforts = ["low", "high", "max"]
`,
      },
      { path: ".codex/magpie-models.json", content: '{"models":[{"slug":"prov/m1"}]}' },
    ]
    const existing = {
      ".codex/config.toml": {
        exists: true,
        content: `model = "old"
model_provider = "openai"
model_reasoning_effort = "medium"

[projects."/home/alice"]
trust_level = "trusted"

[mcp_servers.magpie]
url = "http://old/mcp"

[model_providers.magpie]
name = "old"
base_url = "http://old/v1"

[desktop]
enabled-reasoning-efforts = [
  "low",
]
`,
      },
    }
    const files = mergeCodex(existing, gen, { effort: "high" })
    const text = files.find((f) => f.path === ".codex/config.toml").content
    expect(getTopLevelValue(text, "model")).toBe("prov/m1")
    expect(getTopLevelValue(text, "model_provider")).toBe("magpie")
    expect(getTopLevelValue(text, "model_catalog_json")).toBe("magpie-models.json")
    expect(getTopLevelValue(text, "openai_base_url")).toBe("http://gw:3425/backend-api/codex")
    expect(getTopLevelValue(text, "model_reasoning_effort")).toBe("high")
    expect(tableEntries(text, "model_providers.magpie").experimental_bearer_token).toBe("sk-key")
    expect(tableEntries(text, "model_providers.magpie").base_url).toBe("http://gw:3425/v1")
    expect(text).not.toContain('name = "old"')
    expect(text).toContain('[projects."/home/alice"]\ntrust_level = "trusted"')
    expect(text).toContain('[mcp_servers.magpie]\nurl = "http://old/mcp"')
    expect(text).toContain('enabled-reasoning-efforts = ["low", "high", "max"]')
    expect(files.find((f) => f.path === ".codex/magpie-models.json").content).toContain("prov/m1")
  })

  test("codex merge without effort keeps the existing effort", () => {
    const gen = [{ path: ".codex/config.toml", content: 'model = "m"\n[model_providers.magpie]\nbase_url = "http://gw/v1"\n' }, { path: ".codex/magpie-models.json", content: "{}" }]
    const existing = { ".codex/config.toml": { exists: true, content: 'model = "old"\nmodel_reasoning_effort = "max"\n' } }
    const text = mergeCodex(existing, gen, {}).find((f) => f.path === ".codex/config.toml").content
    expect(getTopLevelValue(text, "model_reasoning_effort")).toBe("max")
  })

  test("opencode merge keeps other providers and updates both config files", () => {
    const gen = [
      {
        path: ".config/opencode/opencode.json",
        content: JSON.stringify({
          model: "magpie/prov/m1",
          provider: { magpie: { name: "magpie", options: { apiKey: "sk-key", baseURL: "http://gw:3425/v1" }, models: { "prov/m1": {} } } },
        }),
      },
    ]
    const existing = {
      ".config/opencode/opencode.jsonc": { exists: true, content: '{\n  // keep me\n  "$schema": "https://opencode.ai/config.json"\n}\n' },
      ".config/opencode/opencode.json": {
        exists: true,
        content: JSON.stringify({ $schema: "https://opencode.ai/config.json", provider: { acme: { options: { apiKey: "x" } } }, theme: "dark" }),
      },
    }
    const files = mergeOpencode(existing, gen)
    expect(files).toHaveLength(2)
    for (const f of files) {
      const doc = JSON.parse(f.content)
      expect(doc.model).toBe("magpie/prov/m1")
      expect(doc.provider.magpie.options.baseURL).toBe("http://gw:3425/v1")
    }
    const jsonDoc = JSON.parse(files.find((f) => f.path === ".config/opencode/opencode.json").content)
    expect(jsonDoc.provider.acme.options.apiKey).toBe("x")
    expect(jsonDoc.theme).toBe("dark")
  })

  test("opencode creates opencode.json when nothing exists", () => {
    const gen = [{ path: ".config/opencode/opencode.json", content: JSON.stringify({ model: "magpie/prov/m1", provider: { magpie: { options: {} } } }) }]
    const files = mergeOpencode({}, gen)
    expect(files).toHaveLength(1)
    expect(files[0].path).toBe(".config/opencode/opencode.json")
  })

  test("grok merge writes [models] and the model block, keeping other content", () => {
    const existing = {
      ".grok/config.toml": {
        exists: true,
        content: `[models]
default = "grok-4"
default_reasoning_effort = "low"
other = true

[model."grok-4"]
model = "grok-4"
base_url = "https://api.x.ai/v1"
`,
      },
    }
    const files = mergeGrok(existing, {
      modelId: "prov/m1",
      modelInfo: { label: "Model One · Prov", context: 1000000, reasoningLevels: ["low", "high"] },
      gatewayUrl: "http://gw:3425/",
      gatewayKey: "sk-key",
      effort: "high",
    })
    const text = files[0].content
    expect(tableEntries(text, "models").default).toBe("magpie/prov/m1")
    expect(tableEntries(text, "models").default_reasoning_effort).toBe("high")
    expect(tableEntries(text, "models").other).toBe("true")
    const entry = tableEntries(text, 'model."magpie/prov/m1"')
    expect(entry.model).toBe("prov/m1")
    expect(entry.base_url).toBe("http://gw:3425/v1")
    expect(entry.api_key).toBe("sk-key")
    expect(entry.api_backend).toBe("chat_completions")
    expect(entry.context_window).toBe("1000000")
    expect(entry.reasoning_efforts).toBe('["low", "high"]')
    expect(text).toContain('[model."grok-4"]')
  })

  test("grok picks responses backend for Responses-only models", () => {
    const files = mergeGrok({}, {
      modelId: "prov/gpt",
      modelInfo: { label: "GPT", context: 0, reasoningLevels: [], nativeEndpoints: ["/v1/responses"] },
      gatewayUrl: "http://gw:3425",
      gatewayKey: "k",
      effort: "",
    })
    expect(tableEntries(files[0].content, 'model."magpie/prov/gpt"').api_backend).toBe("responses")
  })

  test("grok merge creates a config from scratch", () => {
    const files = mergeGrok({}, {
      modelId: "prov/m1",
      modelInfo: { label: "M1", context: 0, reasoningLevels: [] },
      gatewayUrl: "http://gw:3425",
      gatewayKey: "k",
      effort: "",
    })
    const text = files[0].content
    expect(tableEntries(text, "models").default).toBe("magpie/prov/m1")
    expect(tableEntries(text, 'model."magpie/prov/m1"').base_url).toBe("http://gw:3425/v1")
    expect(text).not.toContain("default_reasoning_effort")
  })
})

describe("agent summaries", () => {
  test("claude settings", () => {
    const s = summarizeAgent("claude", {
      ".claude/settings.json": JSON.stringify({ model: "prov/m1[1m]", env: { ANTHROPIC_BASE_URL: "http://gw:3425" } }),
    })
    expect(s.model).toBe("prov/m1")
    expect(s.baseUrl).toBe("http://gw:3425")
    expect(s.connected).toBe(true)
  })

  test("codex config", () => {
    const s = summarizeAgent("codex", {
      ".codex/config.toml": 'model = "prov/m1"\nmodel_provider = "magpie"\nmodel_reasoning_effort = "max"\n[model_providers.magpie]\nbase_url = "http://gw:3425/v1"\n',
    })
    expect(s).toMatchObject({ model: "prov/m1", effort: "max", baseUrl: "http://gw:3425/v1", provider: "magpie" })
  })

  test("opencode prefers the file that carries magpie", () => {
    const s = summarizeAgent("opencode", {
      ".config/opencode/opencode.jsonc": '{ "$schema": "x" }',
      ".config/opencode/opencode.json": JSON.stringify({ model: "magpie/prov/m1", provider: { magpie: { options: { baseURL: "http://gw:3425/v1" } } } }),
    })
    expect(s.model).toBe("prov/m1")
    expect(s.baseUrl).toBe("http://gw:3425/v1")
  })

  test("grok config", () => {
    const s = summarizeAgent("grok", {
      ".grok/config.toml": '[models]\ndefault = "magpie/prov/m1"\ndefault_reasoning_effort = "high"\n\n[model."magpie/prov/m1"]\nbase_url = "http://gw:3425/v1"\n',
    })
    expect(s).toMatchObject({ model: "prov/m1", effort: "high", baseUrl: "http://gw:3425/v1" })
  })

  test("manifest parse tolerates junk", () => {
    expect(parseManifest("not json").agents).toEqual({})
    expect(parseManifest(null).agents).toEqual({})
    expect(parseManifest('{"agents":{"codex":{"model":"m"}}}').agents.codex.model).toBe("m")
  })
})

describe("server validation", () => {
  test("accepts aliases and IPs", () => {
    const s = normalizeServer({ host: "gpu-box", port: "2222", user: "alice", identityFile: "~/.ssh/id_ed25519", gatewayUrl: "http://192.168.1.10:3425/" })
    expect(s.id).toMatch(/^[a-f0-9]{8}$/)
    expect(s.port).toBe(2222)
    expect(s.gatewayUrl).toBe("http://192.168.1.10:3425")
    expect(s.name).toBe("gpu-box")
  })

  test("rejects option injection and bad ports", () => {
    expect(() => normalizeServer({ host: "-oProxyCommand=evil" })).toThrow()
    expect(() => normalizeServer({ host: "a b" })).toThrow()
    expect(() => normalizeServer({ host: "ok", port: 70000 })).toThrow()
    expect(() => normalizeServer({ host: "ok", gatewayUrl: "ftp://x" })).toThrow()
  })
})

describe("gateway helpers", () => {
  test("origins compare regardless of path or trailing slash", () => {
    expect(sameOrigin("http://192.168.1.10:3425/v1", "http://192.168.1.10:3425")).toBe(true)
    expect(sameOrigin("http://192.168.1.10:3425/", "HTTP://192.168.1.10:3425/x")).toBe(true)
    expect(originOf("http://example.com/v1")).toBe("http://example.com:80")
    expect(sameOrigin("http://192.168.1.10:3425", "http://192.168.1.10:3426")).toBe(false)
  })
})

describe("remote report parser", () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64")
  test("parses kv, exists, files, gateway", () => {
    const out = [
      "PROTO 1",
      `KV home ${b64("/home/alice")}`,
      `BIN codex ${b64("/home/alice/.local/bin/codex")}`,
      "EXISTS .codex 1",
      'FILE .codex/config.toml 1',
      ...b64('model = "m1"\n').match(/.{1,76}/g),
      "ENDFILE",
      "FILE .claude/settings.json 0",
      "ENDFILE",
      "GW_BEGIN",
      `GW ${b64("http://192.168.1.10:3425")} ${b64("200")}`,
      "GW_END",
      "END",
    ].join("\n")
    const r = parseReport(out)
    expect(r.complete).toBe(true)
    expect(r.kv.home).toBe("/home/alice")
    expect(r.bins.codex).toBe("/home/alice/.local/bin/codex")
    expect(r.exists[".codex"]).toBe(true)
    expect(r.files[".codex/config.toml"]).toBe('model = "m1"\n')
    expect(r.fileState[".claude/settings.json"]).toBe(0)
    expect(r.gateway).toEqual([{ url: "http://192.168.1.10:3425", code: "200" }])
  })

  test("reports incomplete output", () => {
    expect(parseReport("PROTO 1\nFILE a 1\nAAAA\n").complete).toBe(false)
  })

  test("shellQuote escapes single quotes", () => {
    expect(shellQuote("a'b")).toBe("'a'\\''b'")
  })

})


describe("expose helpers", () => {
  test("expose kinds cover the five classic agents with Magpie's own icons", () => {
    expect(EXPOSE_KINDS.map((k) => k.kind)).toEqual(["claude", "codex", "opencode", "grok", "dsh"])
    expect(EXPOSE_KINDS.map((k) => k.idBase)).toEqual(["claude-ssh", "codex-ssh", "opencode-ssh", "grok-ssh", "dsh-ssh"])
    for (const meta of EXPOSE_KINDS) {
      expect(iconDataUrl(meta.icon)).toMatch(/^data:image\/svg\+xml;base64,/)
    }
    expect(exposeKind("grok").name).toBe("Grok Build")
  })

  test("agent id: first server gets <kind>-ssh, later servers get a suffix", () => {
    const meta = exposeKind("codex")
    const a = assignAgentId(meta, { id: "aaaaaaaa" }, {})
    expect(a).toBe("codex-ssh")
    const b = assignAgentId(meta, { id: "bbbbbbbb" }, { "codex-ssh": { id: "codex-ssh" } })
    expect(b).toBe("codex-ssh-bbbbbbbb")
    const c = assignAgentId(meta, { id: "bbbbbbbb" }, { "codex-ssh": {}, "codex-ssh-bbbbbbbb": {} })
    expect(c).toBe("codex-ssh-bbbbbbbb-2")
  })

  test("generated agent.js and package.json", () => {
    const js = renderAgentJs({
      id: "codex-ssh",
      displayName: "Codex · SSH gpu-box",
      icon: iconDataUrl("codex"),
      mirror: "C:\\data\\agents\\codex-ssh\\mirror.json",
      serverName: "gpu-box",
      agentName: "Codex",
    })
    expect(js).toContain('id: "codex-ssh"')
    expect(js).toContain('name: "Codex · SSH gpu-box"')
    expect(js).toContain('icon: "data:image/svg+xml;base64,')
    expect(js).toContain('config: "C:/data/agents/codex-ssh/mirror.json"')
    expect(js).toContain("export function connect({ gateway, model })")
    const pkg = JSON.parse(renderPackageJson({ id: "codex-ssh", displayName: "Codex · SSH gpu-box", serverName: "gpu-box", agentName: "Codex" }))
    expect(pkg.magpie.agent).toBe("./agent.js")
    expect(pkg.magpie.name).toBe("Codex · SSH gpu-box")
    expect(pkg.name).toBe("magpie-ssh-agent-codex-ssh")
  })

  test("ensureInstanceFiles seeds the mirror with the remote model and keeps it", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "expose-unit-"))
    try {
      const meta = exposeKind("codex")
      const entry = { id: "codex-ssh" }
      const server = { id: "s1", name: "gpu-box" }
      ensureInstanceFiles({ dataDir: dir, entry, meta, server, displayName: "Codex · SSH gpu-box", seedModel: "prov/remote-model" })
      const paths = instancePaths(dir, "codex-ssh")
      expect(JSON.parse(fs.readFileSync(paths.mirror, "utf8")).model).toBe("prov/remote-model")
      expect(fs.existsSync(paths.agent)).toBe(true)
      expect(fs.existsSync(paths.pkg)).toBe(true)
      fs.writeFileSync(paths.mirror, JSON.stringify({ model: "chosen-by-magpie" }))
      ensureInstanceFiles({ dataDir: dir, entry, meta, server, displayName: "Codex · SSH gpu-box", seedModel: "seed" })
      expect(JSON.parse(fs.readFileSync(paths.mirror, "utf8")).model).toBe("chosen-by-magpie")
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  test("mirror parsing and seeding", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "expose-unit-"))
    try {
      const mirror = path.join(dir, "mirror.json")
      fs.writeFileSync(mirror, JSON.stringify({ model: "remote/model" }))
      expect(readInstanceMirror(mirror).desired).toEqual({ connected: false, model: "remote/model" })
      expect(seedMirrorModel(mirror, "remote/model-2")).toBe(true)
      expect(JSON.parse(fs.readFileSync(mirror, "utf8")).model).toBe("remote/model-2")
      fs.writeFileSync(mirror, JSON.stringify({ selectedModel: "prov/m1", gatewayKey: "magpie-codex-ssh", model: "prov/m1" }))
      expect(readInstanceMirror(mirror).desired).toEqual({ connected: true, model: "prov/m1" })
      expect(seedMirrorModel(mirror, "something-else")).toBe(false)
      fs.writeFileSync(mirror, JSON.stringify({ model: "magpie/prov/m2", selectedModel: "prov/m2", gatewayKey: "k" }))
      expect(readInstanceMirror(mirror).desired).toEqual({ connected: true, model: "prov/m2" })
      fs.writeFileSync(mirror, "{not json")
      expect(readInstanceMirror(mirror).ok).toBe(false)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  test("registerExposedPlugins adds our packages, drops stale ones, keeps the rest", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "expose-unit-"))
    try {
      const root = path.join(dir, "agents")
      const cfg = path.join(dir, "cfg")
      fs.mkdirSync(cfg, { recursive: true })
      const pluginFile = path.join(cfg, "plugins.json")
      fs.writeFileSync(
        pluginFile,
        JSON.stringify({
          plugins: [{ spec: "C:/other/plugin" }, { spec: path.join(root, "gone") }, { spec: path.join(root, "a") }],
        })
      )
      const changed = registerExposedPlugins(cfg, root, [path.join(root, "a"), path.join(root, "b")])
      expect(changed).toBe(true)
      const doc = JSON.parse(fs.readFileSync(pluginFile, "utf8"))
      expect(doc.plugins.map((p) => p.spec)).toEqual(["C:/other/plugin", path.join(root, "a"), path.join(root, "b")])
      expect(registerExposedPlugins(cfg, root, [path.join(root, "a"), path.join(root, "b")])).toBe(false)
      registerExposedPlugins(cfg, root, [])
      expect(JSON.parse(fs.readFileSync(pluginFile, "utf8")).plugins.map((p) => p.spec)).toEqual(["C:/other/plugin"])
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

