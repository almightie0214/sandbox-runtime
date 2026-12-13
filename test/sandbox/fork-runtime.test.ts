import { expect, it } from 'bun:test'
import { EventEmitter } from 'node:events'
import { spawnSync } from 'node:child_process'
import { listenInRange } from '../../src/sandbox/listen-in-range.js'
import { wrapCommandWithSandboxLinux } from '../../src/sandbox/linux-sandbox-utils.js'
import { bwrapCanNamespace } from '../helpers/bwrap-namespace.js'
import { isLinux } from '../helpers/platform.js'
import { WindowsConfigSchema } from '../../src/sandbox/sandbox-config.js'

it('tries occupied and excluded ports and reports exhaustion without a wait', async () => {
  const server = new EventEmitter()
  const tried: number[] = []
  await listenInRange(
    server,
    p => {
      tried.push(p)
      if (p < 49116)
        server.emit(
          'error',
          Object.assign(new Error(), { code: p % 2 ? 'EADDRINUSE' : 'EACCES' }),
        )
      else server.emit('listening')
    },
    [48896, 49151],
    new Set([48897]),
  )
  expect(tried.at(-1)).toBe(49116)
  expect(tried).not.toContain(48897)
  expect(server.listenerCount('listening')).toBe(0)
  const exhausted = await listenInRange(
    server,
    () => {
      throw Object.assign(new Error(), { code: 'EACCES' })
    },
    [10, 12],
    new Set(),
  ).catch((e: Error) => e.message)
  expect(exhausted).toContain('EACCES: 3')
  expect(
    WindowsConfigSchema.safeParse({ proxyPortRange: [48896, 49151] }).success,
  ).toBe(true)
  expect(
    WindowsConfigSchema.safeParse({ proxyPortRange: [48896, 65536] }).success,
  ).toBe(false)
})
it.if(isLinux)(
  'passes only allowed Linux environment names and never the real masked value',
  async () => {
    const previous = { ...process.env }
    try {
      process.env.THEORA_TEST_TOKEN = 'fake-private'
      process.env.THEORA_PASS = 'expected'
      process.env.THEORA_MASK = 'original-secret'
      const base = {
        needsNetworkRestriction: false,
        allowAllUnixSockets: true,
        command:
          'printf "%s|%s|%s" "$THEORA_TEST_TOKEN" "$THEORA_PASS" "$THEORA_MASK"',
      }
      const cmd = await wrapCommandWithSandboxLinux({
        ...base,
        allowEnv: ['THEORA_PASS', 'THEORA_MASK'],
        setEnvVars: { THEORA_MASK: 'sentinel' },
      })
      expect(cmd).toContain('--clearenv')
      expect(cmd).not.toContain('original-secret')
      if (bwrapCanNamespace()) {
        const r = spawnSync('/bin/sh', ['-c', cmd], { encoding: 'utf8' })
        expect(r.status, r.stderr).toBe(0)
        expect(r.stdout).toBe('|expected|sentinel')
      }
      const net = await wrapCommandWithSandboxLinux({
        ...base,
        needsNetworkRestriction: true,
        httpSocketPath: '/dev/null',
        socksSocketPath: '/dev/null',
      })
      expect(net).toContain('--setenv NODE_USE_ENV_PROXY 1')
    } finally {
      for (const name of ['THEORA_TEST_TOKEN', 'THEORA_PASS', 'THEORA_MASK']) {
        if (previous[name] === undefined) delete process.env[name]
        else process.env[name] = previous[name]
      }
    }
  },
)
