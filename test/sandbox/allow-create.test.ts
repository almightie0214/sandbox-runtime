import { describe, expect, it } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  writeFileSync,
  rmSync,
  readFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { FilesystemConfigSchema } from '../../src/sandbox/sandbox-config.js'
import { wrapCommandWithSandboxLinux } from '../../src/sandbox/linux-sandbox-utils.js'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'
import { bwrapCanNamespace } from '../helpers/bwrap-namespace.js'
import { isLinux } from '../helpers/platform.js'

const fs = {
  allowWrite: [],
  denyRead: [],
  denyWrite: [],
  allowCreate: ['work'],
}
it('allowCreate accepts directory names and rejects duplicate write grants', () => {
  expect(FilesystemConfigSchema.parse(fs)).toEqual(fs)
  expect(
    FilesystemConfigSchema.safeParse({
      ...fs,
      allowWrite: [{ path: 'work', literal: true }],
    }).success,
  ).toBe(false)
  expect(
    FilesystemConfigSchema.safeParse({ ...fs, disabled: true }).success,
  ).toBe(false)
})
it('macOS refuses creation-only writes', () => {
  expect(() =>
    wrapCommandWithSandboxMacOS({
      command: 'true',
      needsNetworkRestriction: false,
      readConfig: { denyOnly: [] },
      writeConfig: {
        allowCreate: ['work'],
        allowOnly: [],
        denyWithinAllow: [],
      },
    }),
  ).toThrow('allowCreate')
})
describe.if(isLinux)('allowCreate under bubblewrap', () => {
  it('binds only immediate children read-only and allows a new subtree', async () => {
    const root = mkdtempSync(join(tmpdir(), 'create-'))
    try {
      const old = join(root, 'old')
      const leaf = join(root, 'leaf')
      mkdirSync(join(old, '.git', 'hooks'), { recursive: true })
      writeFileSync(leaf, 'before')
      const command = await wrapCommandWithSandboxLinux({
        command:
          'cd ' +
          root +
          ' && mkdir -p new/sub && echo ok > new/sub/file && ! touch old/child && ! touch old/.git/hooks/x && ! rm leaf && ! mv old gone && ! echo bad > leaf',
        needsNetworkRestriction: false,
        writeConfig: {
          allowCreate: [root],
          allowOnly: [],
          denyWithinAllow: [],
        },
      })
      expect(command).toContain('--bind ' + root + ' ' + root)
      for (const p of [leaf, old])
        expect(command).toContain('--ro-bind ' + p + ' ' + p)
      expect(command).not.toContain('--ro-bind ' + old + '/.git ')
      if (bwrapCanNamespace()) {
        const r = spawnSync('/bin/sh', ['-c', command], { encoding: 'utf8' })
        expect(r.status, r.stderr).toBe(0)
        expect(readFileSync(leaf, 'utf8')).toBe('before')
        expect(readFileSync(join(root, 'new/sub/file'), 'utf8').trim()).toBe(
          'ok',
        )
      }
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
