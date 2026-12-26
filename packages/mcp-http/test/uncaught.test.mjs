// What the hosted reader says when an error nobody caught ends it.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const server = fileURLToPath(new URL('../server.mjs', import.meta.url))
const words = 'see you at eight, Maria'
// Loaded before the reader: a signal then stands for a bug in it.
const bugs = {
  exception: `process.on('SIGUSR2', () => { JSON.parse(${JSON.stringify(words)}) })`,
  rejection: `process.on('SIGUSR2', () => { void Promise.reject(new Error(${JSON.stringify(words)})) })`,
}

for (const [name, bug] of Object.entries(bugs)) {
  test(`an uncaught ${name} ends the reader with a fixed code and none of its text`, { timeout: 30_000 }, async t => {
    const dir = await mkdtemp(join(tmpdir(), 'wappie-mcp-'))
    t.after(() => rm(dir, { recursive: true, force: true }))
    const secret = join(dir, 'relay-secret')
    await writeFile(secret, randomBytes(32).toString('base64url'), { mode: 0o600 })
    const child = spawn(process.execPath, ['--import', `data:text/javascript,${encodeURIComponent(bug)}`, server], {
      env: { WAPPIE_MCP_LISTEN: '127.0.0.1:0', WAPPIE_MCP_CONSOLE_URL: 'http://localhost/console', WAPPIE_MCP_RELAY_SECRET_FILE: secret,
        WAPPIE_MCP_STATE_DIR: join(dir, 'state'), WAPPIE_MCP_ARCHIVE_URL: 'http://127.0.0.1:9' },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    t.after(() => child.kill('SIGKILL'))
    let out = '', err = '', bugged = false
    child.stderr.on('data', chunk => { err += chunk })
    child.stdout.on('data', chunk => {
      out += chunk
      if (!bugged && out.includes('"event":"listening"')) { bugged = true; child.kill('SIGUSR2') }
    })
    const code = await new Promise(resolve => child.once('close', resolve))
    assert.ok(bugged, `the reader never listened: ${err}`)
    assert.equal(code, 1)
    // The MCP SDK prints a warning of its own at the start.
    assert.ok(err.endsWith('Wappie MCP HTTP: uncaught.\n'), err)
    assert.doesNotMatch(out + err, /Maria|see you/)
  })
}
