import assert from 'node:assert/strict';
import test from 'node:test';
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
