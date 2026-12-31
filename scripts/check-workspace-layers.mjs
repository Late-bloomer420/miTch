import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// Manifest-level model of the layers in docs/03-architecture/ARCHITECTURE_DECOUPLING.md.
const members = {
  contracts: ['shared-types'],
  domain: ['discrete-core', 'layer-resolver', 'policy-engine', 'predicates'],
  application: ['wallet-core'],
  adapter: ['anchor-service', 'audit-log', 'connect', 'data-flow', 'eid-issuer-connector',
    'mdoc', 'mock-issuer', 'oid4vci', 'oid4vp', 'oid4vp-verifier', 'revocation-statuslist',
    'secure-memory', 'secure-storage', 'shared-crypto', 'verifier-sdk', 'webauthn-verifier'],
  entry: ['issuer-mock', 'verifier-demo-root', 'verifier-backend', 'verifier-frontend',
    'wallet-pwa', 'consent-ui', 'demo-liquor-store', 'mcp-server', 'live-api-worker'],
  tooling: ['askmi-monorepo', 'benchmarks', 'evidence', 'integration-tests',
    'phase0-security', 'poc-hardened', 'secure-ui-test'],
};
const allowed = {
  contracts: ['contracts'],
  domain: ['domain', 'contracts'],
  application: ['application', 'domain', 'contracts'],
  adapter: ['adapter', 'application', 'domain', 'contracts'],
  entry: ['application', 'adapter', 'domain', 'contracts'],
  tooling: Object.keys(members),
};

// Existing outward dependencies tracked by ARCH-03 and ARCH-09.
const exceptions = new Set([
  'policy-engine -> shared-crypto',
  'wallet-core -> audit-log',
  'wallet-core -> secure-storage',
  'wallet-core -> shared-crypto',
]);
const layerByName = new Map(Object.entries(members).flatMap(([layer, names]) =>
  names.map(name => [name, layer])));
const nameOf = name => name.replace(/^@askmi\//, '');

// An alias such as "x": "workspace:@askmi/connect@*" or "npm:@askmi/connect@^1" links the
// target package under another key; check the edge against the target, not the key.
// As in pnpm, "workspace:" names a target only when "<name>@" precedes the range. Version-only
// specs ("workspace:*", "workspace:^") keep the dependency key.
function workspaceTarget(key, spec) {
  const match = /^(?:workspace:([^._/][^@]*)@|npm:(@?[^@]+))/.exec(spec);
  return match?.[1] ?? match?.[2] ?? key;
}

// A path spec links a directory whatever the key says, so its target is unknown here.
const isPathSpec = spec => /^(?:(?:workspace:)?(?:\.|\/|~\/)|link:|file:)/.test(spec);

export function checkLayers(manifests) {
  const names = new Set(manifests.map(m => m.name));
  const graph = new Map();
  const problems = [];
  for (const manifest of manifests) {
    const name = nameOf(manifest.name);
    const layer = layerByName.get(name);
    if (!layer) problems.push('Unclassified workspace package: ' + manifest.name);
    // Keep the three maps apart: a peer entry must not hide an alias under the same key.
    const specs = [manifest.dependencies, manifest.optionalDependencies, manifest.peerDependencies]
      .flatMap(map => Object.entries(map ?? {}));
    for (const [key, spec] of specs) {
      if (isPathSpec(spec)) problems.push('Path dependency cannot be checked: ' + name + ' -> ' + key + ' (' + spec + ')');
    }
    const deps = [...new Set(specs
      .map(([key, spec]) => workspaceTarget(key, spec))
      .filter(dep => names.has(dep)))];
    graph.set(manifest.name, deps);
    for (const dep of deps) {
      const edge = name + ' -> ' + nameOf(dep);
      if (!allowed[layer]?.includes(layerByName.get(nameOf(dep))) && !exceptions.has(edge)) {
        problems.push('Disallowed workspace dependency: ' + edge);
      }
    }
  }

  const done = new Set();
  const visiting = [];
  function visit(name) {
    if (done.has(name)) return;
    if (visiting.includes(name)) {
      problems.push('Dependency cycle: ' + [...visiting.slice(visiting.indexOf(name)), name].join(' -> '));
      return;
    }
    visiting.push(name);
    for (const dep of graph.get(name)) visit(dep);
    visiting.pop();
    done.add(name);
  }
  for (const name of names) visit(name);
  return problems;
}

// import.meta.main needs Node >= 24.2; CI runs Node 22, where it is undefined and would
// silently skip the check. Compare the entry path instead.
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const workspace = JSON.parse(readFileSync(0, 'utf8'));
  if (!workspace.length) throw new Error('Empty workspace inventory');
  const manifests = workspace.map(({ path }) => JSON.parse(readFileSync(join(path, 'package.json'), 'utf8')));
  const problems = checkLayers(manifests);
  if (problems.length) {
    console.error(problems.join('\n'));
    process.exitCode = 1;
  } else {
    console.log('Checked layer direction and cycles across %d workspace manifests.', manifests.length);
  }
}
