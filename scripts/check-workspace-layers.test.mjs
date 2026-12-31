import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkLayers } from './check-workspace-layers.mjs';

test('rejects new outward dependencies and cycles even across an existing exception', () => {
  const problems = checkLayers([
    { name: '@askmi/shared-crypto', optionalDependencies: { '@askmi/wallet-core': '*' } },
    { name: '@askmi/wallet-core', dependencies: { '@askmi/shared-crypto': '*' } },
    { name: '@askmi/policy-engine', peerDependencies: { '@askmi/wallet-core': '*' } },
  ]);
  assert.ok(problems.some(message => message.startsWith('Dependency cycle:')));
  assert.ok(problems.includes('Disallowed workspace dependency: policy-engine -> wallet-core'));
  assert.ok(!problems.includes('Disallowed workspace dependency: wallet-core -> shared-crypto'));
});

test('resolves workspace and npm aliases to their target package', () => {
  const problems = checkLayers([
    { name: '@askmi/connect' },
    { name: '@askmi/policy-engine', dependencies: { 'connect-alias': 'workspace:@askmi/connect@*' } },
    { name: '@askmi/predicates', dependencies: { other: 'npm:@askmi/connect@^1.0.0' } },
  ]);
  assert.ok(problems.includes('Disallowed workspace dependency: policy-engine -> connect'));
  assert.ok(problems.includes('Disallowed workspace dependency: predicates -> connect'));
});

test('keeps the dependency key for version-only workspace specifications', () => {
  for (const spec of ['workspace:*', 'workspace:^', 'workspace:~', 'workspace:^1.0.0']) {
    const problems = checkLayers([
      { name: '@askmi/policy-engine', dependencies: { '@askmi/wallet-core': spec } },
      { name: '@askmi/wallet-core', dependencies: { '@askmi/policy-engine': spec } },
    ]);
    assert.deepEqual(problems, [
      'Disallowed workspace dependency: policy-engine -> wallet-core',
      'Dependency cycle: @askmi/policy-engine -> @askmi/wallet-core -> @askmi/policy-engine',
    ], spec);
  }
});

test('rejects path specifications, whose target the key does not prove', () => {
  for (const spec of ['workspace:../connect', 'link:../connect', 'file:../connect', '../connect', '~/connect']) {
    const problems = checkLayers([
      { name: '@askmi/connect' },
      { name: '@askmi/policy-engine', dependencies: { alias: spec } },
    ]);
    assert.deepEqual(problems, ['Path dependency cannot be checked: policy-engine -> alias (' + spec + ')']);
  }
});

test('a peer dependency does not hide an alias under the same key', () => {
  const problems = checkLayers([
    { name: '@askmi/connect' },
    { name: '@askmi/policy-engine', dependencies: { alias: 'workspace:@askmi/connect@*' },
      peerDependencies: { alias: '*' } },
  ]);
  assert.deepEqual(problems, ['Disallowed workspace dependency: policy-engine -> connect']);
});

test('the CLI passes on this repository and fails on an empty inventory', () => {
  const script = fileURLToPath(new URL('./check-workspace-layers.mjs', import.meta.url));
  const root = fileURLToPath(new URL('..', import.meta.url));
  const inventory = execFileSync('pnpm', ['-r', 'list', '--depth', '-1', '--json'], { cwd: root });
  const pass = spawnSync(process.execPath, [script], { input: inventory });
  assert.equal(pass.status, 0, String(pass.stderr));
  assert.match(String(pass.stdout), /Checked layer direction and cycles across \d+ workspace manifests/);

  const empty = spawnSync(process.execPath, [script], { input: '[]' });
  assert.notEqual(empty.status, 0);
});

test('the CLI exits non-zero on a disallowed edge', t => {
  const script = fileURLToPath(new URL('./check-workspace-layers.mjs', import.meta.url));
  const manifests = [
    { name: '@askmi/connect' },
    { name: '@askmi/policy-engine', dependencies: { '@askmi/connect': 'workspace:*' } },
  ];
  const inventory = manifests.map(manifest => {
    const path = mkdtempSync(join(tmpdir(), 'workspace-layers-'));
    t.after(() => rmSync(path, { recursive: true }));
    writeFileSync(join(path, 'package.json'), JSON.stringify(manifest));
    return { path };
  });
  const result = spawnSync(process.execPath, [script], { input: JSON.stringify(inventory) });
  assert.equal(result.status, 1);
  assert.match(String(result.stderr), /Disallowed workspace dependency: policy-engine -> connect/);
});
