import { describe, expect, test } from "bun:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import {
  GATEWAY_KEY_NAME,
  findPluginSpec,
  maskSecret,
  matchGatewayKeyRow,
  parseGatewayKeyList,
  parseNewSecret,
  updatePluginOptions,
} from "../lib/magpie-cli.mjs"

describe("Magpie CLI helpers", () => {
  test("parses the gateway-key list table", () => {
    const out = [
      "ID                        NAME        STATE                  GATEWAY KEY            LIMIT  MODELS  ACCOUNTS  ACCESS",
      "b664d2a744ae804efc2e7a5e  Magpie      enabled                sk-magpie-key-…543f4e  -      all     all       full",
      "0123456789abcdef01234567  SSH Agents  until 12-31 10:00      sk-magpie-key-…abcdef  10m    prov/m  all       full",
    ].join("\n")
    const rows = parseGatewayKeyList(out)
    expect(rows).toHaveLength(2)
    expect(rows[0]).toMatchObject({ id: "b664d2a744ae804efc2e7a5e", name: "Magpie", state: "enabled", masked: "sk-magpie-key-…543f4e" })
    expect(rows[1]).toMatchObject({ name: GATEWAY_KEY_NAME, state: "until 12-31 10:00", access: "full" })
  })

  test("parses add/rotate secret output and matches rows by suffix", () => {
    const secret = parseNewSecret("noise\nsk-magpie-key-newsecret123456\n")
    expect(secret).toBe("sk-magpie-key-newsecret123456")
    expect(() => parseNewSecret("✓ options set")).toThrow()
    expect(() => parseNewSecret("")).toThrow()
    expect(maskSecret("sk-magpie-key-12345678")).toBe("sk-magpie-key-…345678")
    expect(maskSecret("")).toBe("")
    const rows = [{ id: "a", name: "x", masked: "sk-magpie-key-…345678" }]
    expect(matchGatewayKeyRow(rows, "sk-magpie-key-12345678")?.id).toBe("a")
    expect(matchGatewayKeyRow(rows, "sk-magpie-key-other999")).toBeNull()
  })

  test("finds the plugin entry in plugins.json by path or package name", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "magpie-cli-"))
    try {
      const root = path.join(dir, "ssh-agents")
      fs.mkdirSync(root)
      const file = path.join(dir, "plugins.json")
      fs.writeFileSync(path.join(dir, "a.json"), "")
      fs.writeFileSync(file, JSON.stringify({ plugins: [{ spec: "keep-me" }, { spec: root }] }))
      expect(findPluginSpec(file, root, "magpie-ssh-agents")).toBe(root)
      fs.writeFileSync(file, JSON.stringify({ plugins: [{ spec: "magpie-ssh-agents@latest" }] }))
      expect(findPluginSpec(file, root, "magpie-ssh-agents")).toBe("magpie-ssh-agents@latest")
      fs.writeFileSync(file, JSON.stringify({ plugins: [{ spec: "other" }] }))
      expect(() => findPluginSpec(file, root, "magpie-ssh-agents")).toThrow(/plugins\.json/)
      fs.writeFileSync(file, "{bad")
      expect(() => findPluginSpec(file, root, "magpie-ssh-agents")).toThrow(/无法读取/)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  test("updates only this plugin's options in plugins.json", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "magpie-cli-"))
    try {
      const file = path.join(dir, "plugins.json")
      fs.writeFileSync(
        file,
        JSON.stringify({
          plugins: [
            { spec: "other", options: { apiKey: "keep" } },
            { spec: "mine@latest", options: { port: 3489 } },
          ],
        })
      )
      updatePluginOptions(file, "mine@latest", { pageKey: "abc" })
      updatePluginOptions(file, "mine@latest", { port: undefined })
      const doc = JSON.parse(fs.readFileSync(file, "utf8"))
      expect(doc.plugins[0]).toEqual({ spec: "other", options: { apiKey: "keep" } })
      expect(doc.plugins[1]).toEqual({ spec: "mine@latest", options: { pageKey: "abc" } })
      if (process.platform !== "win32") {
        expect(fs.statSync(file).mode & 0o777).toBe(0o600)
      }
      expect(() => updatePluginOptions(file, "missing", {})).toThrow(/插件条目/)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
