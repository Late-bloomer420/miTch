import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkCatalog, definesSymbol, referencesCapability } from './check-capability-catalog.mjs';

const FILES = {
  'src/lib.ts':
    'export async function issue(a) {}\nexport class Store {}\nexport const resolver = 1;\n',
  'src/svc.ts': 'class Svc {\n  async present(x) {}\n}\n',
  'src/app.ts': "import { issue } from './lib';\nissue();\n",
  'src/other.ts': 'console.log(1);\n',
  'test/lib.test.ts': '',
};
const read = async (p) => (p in FILES ? FILES[p] : null);

function entry(overrides = {}) {
  return {
    id: 'issue',
    title: 'Issue',
    area: 'issuance',
    status: 'active',
    code: [{ path: 'src/lib.ts', symbol: 'issue' }],
    used_by: ['src/app.ts'],
    tests: ['test/lib.test.ts'],
    ...overrides,
  };
}
const catalog = (...entries) => ({ verified_at: 'abc1234', capabilities: entries });

test('definesSymbol finds functions, classes, consts and methods but not mere mentions', () => {
  assert.ok(definesSymbol(FILES['src/lib.ts'], 'issue'));
  assert.ok(definesSymbol(FILES['src/lib.ts'], 'Store'));
  assert.ok(definesSymbol(FILES['src/lib.ts'], 'resolver'));
  assert.ok(definesSymbol(FILES['src/svc.ts'], 'present'));
  assert.ok(!definesSymbol(FILES['src/app.ts'], 'issue'));
  assert.ok(!definesSymbol(FILES['src/lib.ts'], 'iss'));
});

test('referencesCapability matches symbols or the defining module name', () => {
  assert.ok(referencesCapability(FILES['src/app.ts'], ['issue'], ['src/lib.ts']));
  assert.ok(referencesCapability("import x from './lib'", [], ['src/lib.ts']));
  assert.ok(!referencesCapability(FILES['src/other.ts'], ['issue'], ['src/lib.ts']));
  // A substring of the file name is not a reference (Codex review on #365):
  assert.ok(!referencesCapability('verifyData(x);', ['verifyPredicateResult'], ['src/verify.ts']));
  assert.ok(referencesCapability("import { a } from './verify.js';", [], ['src/verify.ts']));
  assert.ok(referencesCapability("const m = await import('../lib');", [], ['src/lib.ts']));
  assert.ok(!referencesCapability("const label = 'lib';", [], ['src/lib.ts']));
});

test('a consistent catalog passes', async () => {
  assert.deepEqual(await checkCatalog(catalog(entry()), read), []);
});

test('missing file, undefined symbol and unrelated used_by fail', async () => {
  const errors = await checkCatalog(
    catalog(
      entry({
        code: [
          { path: 'src/gone.ts', symbol: 'x' },
          { path: 'src/lib.ts', symbol: 'renamed' },
        ],
        used_by: ['src/other.ts'],
        tests: ['test/gone.test.ts'],
      })
    ),
    read
  );
  assert.ok(errors.some((e) => e.includes('code file not found: src/gone.ts')));
  assert.ok(errors.some((e) => e.includes("symbol 'renamed' is not defined")));
  assert.ok(errors.some((e) => e.includes('used_by src/other.ts references none')));
  assert.ok(errors.some((e) => e.includes('tests file not found: test/gone.test.ts')));
});

test('schema rules: duplicate id, unknown status/area, dangling references, divergent without use_instead', async () => {
  const errors = await checkCatalog(
    catalog(
      entry(),
      entry({ status: 'shiny', area: 'nowhere' }),
      entry({ id: 'b', status: 'divergent', counterpart: 'missing' })
    ),
    read
  );
  assert.ok(errors.includes('issue: duplicate id'));
  assert.ok(errors.includes("issue: unknown status 'shiny'"));
  assert.ok(errors.includes("issue: unknown area 'nowhere'"));
  assert.ok(errors.includes("b: counterpart points to unknown id 'missing'"));
  assert.ok(errors.includes("b: status 'divergent' requires use_instead"));
});

test('empty or malformed catalogs fail closed', async () => {
  assert.deepEqual(await checkCatalog(null, read), ['catalog: not a YAML mapping']);
  const errors = await checkCatalog({ capabilities: [] }, read);
  assert.ok(errors.includes('catalog: missing verified_at'));
  assert.ok(errors.includes('catalog: capabilities must be a non-empty list'));
});
