import { access, readFile, writeFile, stat } from "node:fs/promises"
import { basename } from "node:path"

if (typeof (globalThis as any).Bun === "undefined") {
  const polyfill = {
    file(path: string): BunFileLike {
      return {
        _path: path,
        get name() {
          return basename(path)
        },
        get size() {
          return stat(path).then(
            (s) => s.size,
            () => 0,
          )
        },
        get type() {
          return "application/octet-stream"
        },
        get lastModified() {
          return stat(path).then(
            (s) => s.mtimeMs,
            () => 0,
          )
        },
        async text() {
          return readFile(path, "utf-8")
        },
        async arrayBuffer() {
          const buf = await readFile(path)
          const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
          return ab as ArrayBuffer
        },
        async json() {
          return JSON.parse(await readFile(path, "utf-8"))
        },
        async exists() {
          try {
            await access(path)
            return true
          } catch {
            return false
          }
        },
        stream() {
          const { createReadStream } = require("node:fs")
          const nodeStream = createReadStream(path)
          return new ReadableStream({
            start(controller) {
              nodeStream.on("data", (chunk: Buffer) => {
                controller.enqueue(new Uint8Array(chunk))
              })
              nodeStream.on("end", () => {
                controller.close()
              })
              nodeStream.on("error", (err: Error) => {
                controller.error(err)
              })
            },
          })
        },
      }
    },

    async write(
      destination: string | BunFileLike,
      input: any,
    ): Promise<number> {
      const destPath = typeof destination === "string" ? destination : destination._path

      let data: Buffer
      if (typeof input === "string") {
        data = Buffer.from(input, "utf-8")
      } else if (input instanceof ArrayBuffer) {
        data = Buffer.from(input)
      } else if (input instanceof Uint8Array) {
        data = Buffer.from(input)
      } else if (input instanceof Blob) {
        data = Buffer.from(await input.arrayBuffer())
      } else if (input instanceof Response) {
        data = Buffer.from(await input.arrayBuffer())
      } else if (input instanceof ReadableStream) {
        const reader = input.getReader()
        const chunks: Uint8Array[] = []
        let totalLength = 0
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          chunks.push(value)
          totalLength += value.length
        }
        data = Buffer.concat(chunks, totalLength)
      } else if (input && typeof input._path === "string") {
        data = await readFile(input._path)
      } else {
        data = Buffer.from(String(input))
      }

      await writeFile(destPath, data)
      return data.length
    },

    $: undefined,
    version: process.versions.bun ?? "0.0.0-node-polyfill",
  }

  Object.defineProperty(globalThis, "Bun", {
    value: polyfill,
    writable: true,
    configurable: true,
    enumerable: false,
  })
}

interface BunFileLike {
  _path: string
  readonly name: string
  readonly size: Promise<number>
  readonly type: string
  readonly lastModified: Promise<number>
  text(): Promise<string>
  arrayBuffer(): Promise<ArrayBuffer>
  json(): Promise<unknown>
  exists(): Promise<boolean>
  stream(): ReadableStream
}
