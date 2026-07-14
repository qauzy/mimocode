#!/usr/bin/env bun
// Modified: 2026-07-14 - 从 packages/opencode 构建 Node 兼容的服务端 bundle
import path from "node:path"
import { fileURLToPath } from "node:url"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const dir = path.resolve(__dirname, "..")
const opencodeDir = path.resolve(dir, "../opencode")

process.chdir(opencodeDir)

// 复用核心包的 build-node.ts
await import(path.join(opencodeDir, "script/build-node.ts"))

// 将 dist/node 下的输出复制到本包的 dist
const { cp, mkdir } = await import("node:fs/promises")
const src = path.join(opencodeDir, "dist", "node")
const dest = path.join(dir, "dist")
await mkdir(dest, { recursive: true })
await cp(src, dest, { recursive: true, force: true })

console.log(`Server bundle copied to packages/server/dist/`)
