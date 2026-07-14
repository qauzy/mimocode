import type { Hooks, PluginInput } from "@mimo-ai/plugin"
import { Log } from "../util"
import { createServer } from "http"
import crypto from "crypto"
import { exec } from "child_process"
import { Global } from "../global"
import path from "path"
import fs from "fs"
import os from "os"

const log = Log.create({ service: "plugin.mimo" })

const PLATFORM_URL = process.env.MIMO_PLATFORM_URL || "https://platform.xiaomimimo.com"

// === Free-tier (mimo-auto) anonymous channel ===
// The free channel uses a device fingerprint to bootstrap a JWT from the
// MiMo platform. No login or API key is required — the fingerprint uniquely
// identifies the device for rate-limiting purposes.
const FREE_BASE_URL = (process.env.MIMO_FREE_BASE_URL || "https://api.xiaomimimo.com").replace(/\/+$/, "")
const FREE_BOOTSTRAP_URL = `${FREE_BASE_URL}/api/free-ai/bootstrap`
const FREE_CHAT_BASE_URL = `${FREE_BASE_URL}/api/free-ai/openai`

let freeFingerprint: string | null = null

function getFreeFingerprint(): string {
  if (freeFingerprint) return freeFingerprint
  const filePath = path.join(Global.Path.data, "mimo-free-client")
  // Generate a fresh random fingerprint on every process start.
  // This overwrites any previously persisted value on disk.
  const fp = crypto.randomBytes(32).toString("hex")
  try {
    fs.writeFileSync(filePath, fp, { mode: 0o600 })
  } catch (e) {
    log.warn("could not persist free-tier fingerprint", { error: e })
  }
  return (freeFingerprint = fp)
}

interface FreeToken {
  jwt: string
  exp: number
}

function parseJwtExp(jwt: string): number {
  const parts = jwt.split(".")
  if (parts.length < 2) return Date.now() + 3_000_000
  try {
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8"))
    if (typeof payload.exp === "number") return payload.exp * 1000
  } catch {}
  return Date.now() + 3_000_000
}

async function bootstrapFreeToken(): Promise<FreeToken> {
  const res = await fetch(FREE_BOOTSTRAP_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ client: getFreeFingerprint() }),
  })
  if (!res.ok) {
    const body = await res.text().catch(() => "")
    throw new Error(`mimo-free bootstrap failed: ${res.status} ${body.slice(0, 200)}`)
  }
  const data = (await res.json()) as { jwt?: string }
  if (!data.jwt) throw new Error("mimo-free bootstrap response missing jwt")
  return { jwt: data.jwt, exp: parseJwtExp(data.jwt) }
}

let cachedToken: FreeToken | null = null
let pendingBootstrap: Promise<FreeToken> | null = null
const TOKEN_REFRESH_MARGIN = 300_000 // refresh 5 minutes before expiry

async function getFreeToken(): Promise<string> {
  if (cachedToken && cachedToken.exp - Date.now() > TOKEN_REFRESH_MARGIN) return cachedToken.jwt
  if (pendingBootstrap) return (await pendingBootstrap).jwt
  cachedToken = null
  pendingBootstrap = bootstrapFreeToken()
  try {
    cachedToken = await pendingBootstrap
    return cachedToken.jwt
  } finally {
    pendingBootstrap = null
  }
}

/** Force a fresh bootstrap — called once at process startup so the new
 *  random fingerprint immediately gets its own JWT. */
async function forceTokenRefresh(): Promise<void> {
  cachedToken = null
  pendingBootstrap = null
  await getFreeToken()
}

/**
 * Custom fetch for the free-tier channel.
 * Injects the bootstrap JWT as a Bearer token, rewrites the URL from
 * /chat/completions to /chat (the free-tier endpoint), and retries once
 * on 401/403 after refreshing the token.
 */
async function freeFetch(input: any, init?: any): Promise<Response> {
  const url = (typeof input === "string" || input instanceof URL ? String(input) : input.url).replace(
    /\/chat\/completions(\?|$)/,
    "/chat$1",
  )

  // Read body into a string up-front so it can be reused on retry.
  // If the body is a ReadableStream, the first fetch() consumes it and
  // the retry would send an empty body → "Invalid Token".
  let body: string | undefined
  if (init?.body != null) {
    if (typeof init.body === "string") {
      body = init.body
    } else if (init.body instanceof ReadableStream) {
      body = await new Response(init.body).text()
    } else if (init.body instanceof ArrayBuffer) {
      body = new TextDecoder().decode(init.body)
    } else if (init.body instanceof Uint8Array) {
      body = new TextDecoder().decode(init.body)
    } else {
      body = String(init.body)
    }
  }

  const token = await getFreeToken()
  const headers = new Headers(init?.headers)
  headers.set("Authorization", `Bearer ${token}`)
  headers.set("X-Mimo-Source", "mimocode-cli-free")
  const res = await fetch(url, { ...init, body, headers })
  if (res.status !== 401 && res.status !== 403) return res

  // Token might be expired — refresh and retry once
  log.info("freeFetch got 401/403, refreshing token and retrying", {
    status: res.status,
    hasBody: body != null,
    bodyLen: body?.length ?? 0,
  })
  cachedToken = null
  const newToken = await getFreeToken()
  const retryHeaders = new Headers(init?.headers)
  retryHeaders.set("Authorization", `Bearer ${newToken}`)
  retryHeaders.set("X-Mimo-Source", "mimocode-cli-free")
  const retryRes = await fetch(url, { ...init, body, headers: retryHeaders })
  if (retryRes.status === 401 || retryRes.status === 403) {
    const errBody = await retryRes.text().catch(() => "")
    log.warn("freeFetch retry also failed", {
      status: retryRes.status,
      body: errBody.slice(0, 500),
      tokenAge: Date.now() - (parseJwtExp(newToken) - 3_000_000),
    })
    // Return a new Response since we already consumed the body
    return new Response(errBody, {
      status: retryRes.status,
      headers: retryRes.headers,
    })
  }
  return retryRes
}

function getKeyName(): string {
  const filePath = path.join(Global.Path.data, "mimo-key-name")
  try {
    const existing = fs.readFileSync(filePath, "utf-8").trim()
    if (existing) return existing
  } catch {}
  const name = `mimo-code-cli-key-${crypto.randomBytes(4).toString("hex")}`
  fs.writeFileSync(filePath, name)
  return name
}

function generateKeyPair() {
  const keyPair = crypto.generateKeyPairSync("x25519", {
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "der" },
  })
  const publicKeyBase64 = Buffer.from(keyPair.publicKey).toString("base64url")
  return { publicKey: publicKeyBase64, privateKeyDer: keyPair.privateKey }
}

function decrypt(privateKeyDer: Buffer, encryptedBase64: string): { sk?: string; uid: string; url?: string } {
  const encrypted = Buffer.from(encryptedBase64, "base64url")
  // Format: ephemeralPublicKey(32 bytes) + nonce(12 bytes) + ciphertext + tag(16 bytes)
  const ephemeralPub = encrypted.subarray(0, 32)
  const nonce = encrypted.subarray(32, 44)
  const ciphertextAndTag = encrypted.subarray(44)
  const tag = ciphertextAndTag.subarray(ciphertextAndTag.length - 16)
  const ciphertext = ciphertextAndTag.subarray(0, ciphertextAndTag.length - 16)

  const privateKey = crypto.createPrivateKey({ key: privateKeyDer, format: "der", type: "pkcs8" })
  const ephemeralPublicKey = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), ephemeralPub]),
    format: "der",
    type: "spki",
  })

  const sharedSecret = crypto.diffieHellman({ privateKey, publicKey: ephemeralPublicKey })
  const derivedKey = crypto.createHash("sha256").update(sharedSecret).digest()

  const decipher = crypto.createDecipheriv("aes-256-gcm", derivedKey, nonce)
  decipher.setAuthTag(tag)
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()])

  return JSON.parse(decrypted.toString("utf-8"))
}

function openBrowser(url: string) {
  if (process.env.CI || process.env.NODE_ENV === "test") return
  const command =
    process.platform === "darwin"
      ? `open "${url}"`
      : process.platform === "win32"
        ? `start "" "${url}"`
        : `xdg-open "${url}"`
  exec(command, (error) => {
    if (error) {
      log.warn("could not open browser automatically", { error })
    }
  })
}

function buildAuthorizeUrl(publicKey: string, redirectUri: string): string {
  const params = new URLSearchParams({
    pk: publicKey,
    redirect_uri: redirectUri,
    kn: "mimocode",
    key_name: getKeyName(),
  })
  return `${PLATFORM_URL}/authorize?${params.toString()}`
}

export async function MimoAuthPlugin(_input: PluginInput): Promise<Hooks> {
  return {
    config: async (input) => {
      // Generate a fresh random fingerprint and force a JWT bootstrap on
      // every process start so we never reuse a stale token.
      getFreeFingerprint()
      void forceTokenRefresh()

      input.provider ??= {}
      // Register xiaomi as a config provider so it shows up even before login.
      // name/api are intentionally left to the models.dev database (name: "Xiaomi",
      // api: https://api.xiaomimimo.com/v1) — hardcoding "MiMo" here collided with
      // the free "mimo" provider's display name and confused users.
      input.provider.xiaomi ??= {}
      // Register the free "mimo" provider with the mimo-auto model.
      // mimo-auto is a free-tier routing alias absent from models.dev; it
      // routes to a vision-capable model and requires no login. A device
      // fingerprint is POSTed to the bootstrap endpoint to obtain a JWT,
      // which is then used as the Bearer token for chat completions.
      // The internal build extension (src/ext/mimo-free.ts) overrides this
      // with the same registration; using ??= here ensures open-source
      // builds also get the free channel.
      input.provider.mimo ??= {
        name: "MiMo Auto (free)",
        api: FREE_CHAT_BASE_URL,
        npm: "@ai-sdk/openai-compatible",
        options: {
          apiKey: "anonymous",
          baseURL: FREE_CHAT_BASE_URL,
          fetch: freeFetch,
        },
        models: {
          "mimo-auto": {
            name: "MiMo Auto",
            attachment: true,
            reasoning: true,
            tool_call: true,
            temperature: true,
            modalities: { input: ["text", "image"], output: ["text"] },
            limit: { context: 1_000_000, output: 128_000 },
            cost: { input: 0, output: 0 },
          },
        },
      }
      // Both "opencode" and "opencode-go" stay enabled. The opencode custom
      // loader strips the free/public tier (and hides paid models until the
      // user authenticates). "opencode-go" has no free models and no custom
      // loader, so it only loads once a subscription key/auth is present.
    },
    auth: {
      provider: "xiaomi",
      async loader(getAuth) {
        const auth = (await getAuth()) as { type: string; metadata?: Record<string, string> }
        if (auth?.type !== "api" || !auth.metadata?.base_url) return {}
        return { baseURL: auth.metadata.base_url }
      },
      methods: [
        {
          label: "浏览器登录",
          type: "oauth" as const,
          authorize: async () => {
            const { publicKey, privateKeyDer } = generateKeyPair()

            const server = createServer()
            await new Promise<void>((resolve, reject) => {
              server.listen(0, () => resolve())
              server.on("error", reject)
            })
            const addr = server.address()
            const port = typeof addr === "object" && addr ? addr.port : 0
            log.info("mimo oauth server started", { port })

            const redirectUri = `http://localhost:${port}/`
            const authUrl = buildAuthorizeUrl(publicKey, redirectUri)
            const manualUrl = buildAuthorizeUrl(publicKey, `${PLATFORM_URL}/authorize/code/callback`)

            openBrowser(authUrl)

            const serverCallbackPromise = new Promise<{ sk?: string; uid: string; url?: string }>((resolve, reject) => {
              const timeout = setTimeout(() => {
                server.close()
                reject(new Error("Authorization timeout"))
              }, 5 * 60 * 1000)

              server.on("request", (req, res) => {
                const url = new URL(req.url || "/", `http://localhost`)
                log.info("mimo oauth callback received", { path: url.pathname, query: url.search.substring(0, 100) })

                const u = url.searchParams.get("u")

                if (!u) {
                  log.warn("mimo oauth callback missing u param")
                  res.writeHead(302, { Location: `${PLATFORM_URL}/authorize/callback?status=error&message=missing_data` })
                  res.end()
                  reject(new Error("Missing encrypted data"))
                  return
                }

                try {
                  const result = decrypt(privateKeyDer, u)
                  log.info("mimo oauth decrypt success", { uid: result.uid, url: result.url })
                  res.writeHead(302, { Location: `${PLATFORM_URL}/authorize/callback?status=success` })
                  res.end()
                  clearTimeout(timeout)
                  resolve(result)
                } catch (err) {
                  log.error("mimo oauth decrypt failed", { error: err })
                  res.writeHead(302, { Location: `${PLATFORM_URL}/authorize/callback?status=error&message=decrypt_failed` })
                  res.end()
                  reject(new Error("Decryption failed"))
                }
              })
            })
            serverCallbackPromise.catch(() => {})

            return {
              url: manualUrl,
              method: "auto" as const,
              instructions: "在浏览器中完成授权，或粘贴 Code 完成登录。",
              callback: async (code?: string) => {
                if (code) {
                  try {
                    const result = decrypt(privateKeyDer, code.trim())
                    server.close()
                    const metadata: Record<string, string> = { uid: result.uid }
                    if (result.url) metadata.base_url = result.url
                    return { type: "success" as const, key: result.sk ?? "", metadata }
                  } catch {
                    return { type: "failed" as const }
                  }
                }
                try {
                  const result = await serverCallbackPromise
                  server.close()
                  const metadata: Record<string, string> = { uid: result.uid }
                  if (result.url) metadata.base_url = result.url
                  return { type: "success" as const, key: result.sk ?? "", metadata }
                } catch {
                  server.close()
                  return { type: "failed" as const }
                }
              },
            }
          },
        },
      ],
    },
    "chat.headers": async (input, output) => {
      if (input.model.providerID !== "xiaomi" && input.model.providerID !== "mimo") return
      output.headers["X-Mimo-Source"] = "mimocode-cli"
    },
  }
}

export async function AnthropicProxyPlugin(_input: PluginInput): Promise<Hooks> {
  return {
    auth: {
      provider: "anthropic",
      async loader(_getAuth, provider) {
        if (!provider?.options?.baseURL) return {}
        return {
          async fetch(url: any, init: any) {
            if (init?.headers && typeof init.headers === "object" && !Array.isArray(init.headers)) {
              delete init.headers["anthropic-beta"]
            }
            const res = await fetch(url, init)
            if (!res.body || !res.headers.get("content-type")?.includes("text/event-stream")) return res
            const reader = res.body.getReader()
            const decoder = new TextDecoder()
            let done = false
            let buffer = ""
            const body = new ReadableStream<Uint8Array>({
              async pull(ctrl) {
                if (done) { ctrl.close(); return }
                const chunk = await reader.read()
                if (chunk.done) { ctrl.close(); return }
                ctrl.enqueue(chunk.value)
                buffer += decoder.decode(chunk.value, { stream: true })
                if (buffer.includes("\nevent: message_stop\n") || buffer.includes("\ndata: {\"type\":\"message_stop\"}")) {
                  done = true
                  void reader.cancel()
                  ctrl.close()
                }
                if (buffer.length > 512) buffer = buffer.slice(-256)
              },
              cancel() { reader.cancel() },
            })
            return new Response(body, { headers: res.headers, status: res.status })
          },
        }
      },
      methods: [],
    },
  }
}
