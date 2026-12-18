import { describe, expect, it } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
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
it('allowPrivateTemp requires separate, enforced literal roots', () => {
  const config = { ...fs, allowPrivateTemp: ['scratch'] }
  expect(FilesystemConfigSchema.parse(config)).toEqual(config)
  for (const invalid of [
    { disabled: true },
    { allowCreate: ['scratch'] },
    { allowWrite: [{ path: 'scratch', literal: true }] },
    { allowPrivateTemp: [''] },
  ]) {
    expect(
      FilesystemConfigSchema.safeParse({ ...config, ...invalid }).success,
    ).toBe(false)
  }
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
  for (const layout of ['child', 'group/child', 'reverse'] as const) {
    it.skipIf(!bwrapCanNamespace())(
      `preserves explicit writes and denies (${layout})`,
      async () => {
        const root = mkdtempSync(join(tmpdir(), 'create-overlap-'))
        try {
          const repo = join(root, layout === 'reverse' ? 'child' : layout)
          const create = layout === 'reverse' ? join(repo, 'output') : root
          const other = join(root, 'child-other')
          mkdirSync(join(repo, 'output', 'existing'), { recursive: true })
          mkdirSync(other)
          const init = spawnSync('git', ['init', '-q', repo], {
            encoding: 'utf8',
          })
          expect(init.status, init.stderr).toBe(0)
          const git = join(repo, '.git')
          const command = await wrapCommandWithSandboxLinux({
            command: [
              `echo new > "${create}/new.txt"`,
              `cd "${repo}"`,
              'echo scope > note.txt',
              'echo ok > output/existing/ok',
              `! touch "${other}/blocked"`,
              '! touch .git/index.lock',
              ...(layout === 'group/child' ? ['! touch ../blocked'] : []),
            ].join(' && '),
            needsNetworkRestriction: false,
            writeConfig: {
              allowCreate: [create],
              allowOnly: [repo],
              denyWithinAllow: [git],
            },
          })
          const result = spawnSync('/bin/sh', ['-c', command], {
            encoding: 'utf8',
          })
          expect(result.status, result.stderr).toBe(0)
          expect(readFileSync(join(create, 'new.txt'), 'utf8')).toBe('new\n')
          expect(readFileSync(join(repo, 'note.txt'), 'utf8')).toBe('scope\n')
          expect(readFileSync(join(repo, 'output/existing/ok'), 'utf8')).toBe(
            'ok\n',
          )
          expect(existsSync(join(other, 'blocked'))).toBe(false)
          expect(existsSync(join(git, 'index.lock'))).toBe(false)
          expect(existsSync(join(root, 'group/blocked'))).toBe(false)
        } finally {
          rmSync(root, { recursive: true, force: true })
        }
      },
    )
  }

  it.skipIf(!bwrapCanNamespace())(
    'reinstates branch protection after a read mask and keeps an explicit ancestor deny',
    async () => {
      const root = mkdtempSync(join(tmpdir(), 'create-restore-'))
      try {
        const branch = join(root, 'existing')
        const allowed = join(branch, 'allowed')
        const denied = join(branch, 'denied')
        mkdirSync(allowed, { recursive: true })
        mkdirSync(join(denied, 'repo'), { recursive: true })
        writeFileSync(join(allowed, 'secret'), 'hidden')
        const command = await wrapCommandWithSandboxLinux({
          command: `cd "${branch}" && echo ok > allowed/note && ! touch sibling && ! touch denied/repo/note && ! grep hidden allowed/secret`,
          needsNetworkRestriction: false,
          readConfig: {
            denyOnly: [root, join(allowed, 'secret')],
            allowWithinDeny: [],
          },
          writeConfig: {
            allowCreate: [root],
            allowOnly: [allowed, join(denied, 'repo')],
            denyWithinAllow: [denied, join(branch, 'absent')],
          },
        })
        const result = spawnSync('/bin/sh', ['-c', command], {
          encoding: 'utf8',
        })
        expect(result.status, result.stderr).toBe(0)
        expect(readFileSync(join(allowed, 'note'), 'utf8')).toBe('ok\n')
        expect(existsSync(join(branch, 'sibling'))).toBe(false)
        expect(existsSync(join(denied, 'repo/note'))).toBe(false)
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    },
  )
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
