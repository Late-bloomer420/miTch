import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

/**
 * Capability-catalog drift check (#363, step 2).
 *
 * Fails CI when docs/reference/capabilities.yaml no longer matches the code:
 * a listed file is gone, a listed symbol is no longer defined in its file, a
 * `used_by` file no longer references the capability, or an entry is malformed.
 * It checks facts about code locations only; it is not a security or coverage check.
 */

export const CATALOG_PATH = 'docs/reference/capabilities.yaml';
export const STATUSES = ['active', 'divergent', 'unused', 'prototype', 'test-helper'];
export const AREAS = [
  'issuance',
  'presentation',
  'verification',
  'keys-storage',
  'policy',
  'audit',
  'test-helpers',
];
const PATH_LISTS = ['used_by', 'tests', 'decisions', 'evidence'];

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** True when `source` defines `symbol` as a function, class, const/let or class method. */
export function definesSymbol(source, symbol) {
  const s = escapeRegExp(symbol);
  const declaration = new RegExp(
    `(?:^|\\s)(?:export\\s+)?(?:default\\s+)?(?:async\\s+)?(?:function\\*?|class|const|let)\\s+${s}\\b`,
    'm'
  );
  const method = new RegExp(
    `^\\s+(?:public\\s+|private\\s+|protected\\s+)?(?:static\\s+)?(?:async\\s+)?${s}\\s*[(<]`,
    'm'
  );
  return declaration.test(source) || method.test(source);
}

const MODULE_SPECIFIER =
  /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|^\s*import\s+)['"]([^'"]+)['"]/gm;

/** Module specifiers that `source` imports or requires (static, dynamic or side-effect imports). */
export function importedSpecifiers(source) {
  return [...source.matchAll(MODULE_SPECIFIER)].map((m) => m[1]);
}

/**
 * True when `source` mentions one of the symbols as a whole word, or imports one of the defining
 * modules by path (an import specifier whose last segment, without extension, is the file's name).
 * A substring of the file name elsewhere in the source does not count.
 */
export function referencesCapability(source, symbols, codePaths) {
  if (symbols.some((sym) => new RegExp(`\\b${escapeRegExp(sym)}\\b`).test(source))) return true;
  const bases = new Set(codePaths.map((p) => path.basename(p).replace(/\.[^.]+$/, '')));
  return importedSpecifiers(source).some((spec) =>
    bases.has(path.posix.basename(spec).replace(/\.[cm]?[jt]sx?$/, ''))
  );
}

/**
 * Validate a parsed catalog. `read(relPath)` returns the file content or null.
 * Returns a list of human-readable errors (empty when the catalog is consistent).
 */
export async function checkCatalog(catalog, read) {
  const errors = [];
  if (!catalog || typeof catalog !== 'object') return ['catalog: not a YAML mapping'];
  if (!catalog.verified_at) errors.push('catalog: missing verified_at');
  const entries = Array.isArray(catalog.capabilities) ? catalog.capabilities : null;
  if (!entries || entries.length === 0)
    return [...errors, 'catalog: capabilities must be a non-empty list'];

  const ids = new Set();
  for (const entry of entries) {
    const id = entry?.id;
    if (!id) {
      errors.push('entry without id');
      continue;
    }
    if (ids.has(id)) errors.push(`${id}: duplicate id`);
    ids.add(id);
  }

  for (const entry of entries) {
    const id = entry?.id;
    if (!id) continue;
    for (const field of ['title', 'area', 'status']) {
      if (!entry[field]) errors.push(`${id}: missing ${field}`);
    }
    if (entry.status && !STATUSES.includes(entry.status)) {
      errors.push(`${id}: unknown status '${entry.status}'`);
    }
    if (entry.area && !AREAS.includes(entry.area))
      errors.push(`${id}: unknown area '${entry.area}'`);
    for (const ref of ['use_instead', 'counterpart']) {
      if (entry[ref] && !ids.has(entry[ref]))
        errors.push(`${id}: ${ref} points to unknown id '${entry[ref]}'`);
    }
    if (entry.status === 'divergent' && !entry.use_instead) {
      errors.push(`${id}: status 'divergent' requires use_instead`);
    }

    const code = Array.isArray(entry.code) ? entry.code : [];
    if (code.length === 0) errors.push(`${id}: code must list at least one file`);
    const symbols = [];
    const codePaths = [];
    for (const item of code) {
      if (!item?.path) {
        errors.push(`${id}: code item without path`);
        continue;
      }
      codePaths.push(item.path);
      const source = await read(item.path);
      if (source === null) {
        errors.push(`${id}: code file not found: ${item.path}`);
        continue;
      }
      if (item.symbol) {
        symbols.push(item.symbol);
        if (!definesSymbol(source, item.symbol)) {
          errors.push(`${id}: symbol '${item.symbol}' is not defined in ${item.path}`);
        }
      }
    }

    for (const field of PATH_LISTS) {
      const list = entry[field] ?? [];
      if (!Array.isArray(list)) {
        errors.push(`${id}: ${field} must be a list`);
        continue;
      }
      for (const rel of list) {
        const source = await read(rel);
        if (source === null) {
          errors.push(`${id}: ${field} file not found: ${rel}`);
          continue;
        }
        if (
          field === 'used_by' &&
          codePaths.length > 0 &&
          !referencesCapability(source, symbols, codePaths)
        ) {
          errors.push(`${id}: used_by ${rel} references none of [${symbols.join(', ')}]`);
        }
      }
    }
  }
  return errors;
}

async function main() {
  const root = process.cwd();
  const read = async (rel) => {
    if (path.isAbsolute(rel) || rel.split(/[\\/]/).includes('..')) return null;
    return readFile(path.join(root, rel), 'utf8').catch(() => null);
  };
  const raw = await read(CATALOG_PATH);
  if (raw === null) {
    console.error(`❌ ${CATALOG_PATH} not found`);
    process.exit(1);
  }
  const catalog = yaml.load(raw, { schema: yaml.JSON_SCHEMA });
  const errors = await checkCatalog(catalog, read);
  const count = catalog?.capabilities?.length ?? 0;
  if (errors.length > 0) {
    console.error(`❌ Capability catalog drift (${errors.length}):`);
    for (const e of errors) console.error(`  - ${e}`);
    console.error(`Update ${CATALOG_PATH} in the same PR (see docs/reference/README.md).`);
    process.exit(1);
  }
  console.log(`✅ Capability catalog: ${count} entries match the code.`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  await main();
}
