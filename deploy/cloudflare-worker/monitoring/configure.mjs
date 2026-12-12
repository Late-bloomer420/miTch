import { createPublicKey } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const directory = process.argv[2] ?? 'local';
const config = JSON.parse(await readFile(join(directory, 'operator.json'), 'utf8'));
const origin = new URL(config.origin);
if (origin.protocol !== 'https:' || origin.href !== origin.origin + '/') {
  throw new Error('Supply an HTTPS origin without a path, credentials, query, or fragment.');
}
for (const label of [config.instance, config.expectedService]) {
  if (typeof label !== 'string' || !/^[a-zA-Z0-9._-]{1,64}$/.test(label)) {
    throw new Error('instance and expectedService must be short service names.');
  }
}
const { kid, x, y } = config.publicKey;
if (Object.keys(config.publicKey).some((field) => !['kid', 'x', 'y'].includes(field)) ||
    typeof kid !== 'string' || !/^[a-zA-Z0-9._-]{1,128}$/.test(kid) ||
    ![x, y].every((v) => typeof v === 'string' && /^[A-Za-z0-9_-]{43}$/.test(v))) {
  throw new Error('Supply only the approved public kid, x and y.');
}
createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256', x, y } });

function probe(expression) {
  return {
    prober: 'http',
    timeout: '8s',
    http: {
      valid_status_codes: [200],
      preferred_ip_protocol: 'ip4',
      follow_redirects: false,
      fail_if_not_ssl: true,
      body_size_limit: '64KB',
      fail_if_body_json_not_matches_cel: expression,
    },
  };
}

const modules = {
  health: probe(`body.status == "ok" && body.service == ${JSON.stringify(config.expectedService)}`),
  jwks: probe([
    'size(body.keys) == 1 && body.keys.all(k, !has(k.d) &&',
    'k.kty == "EC" && k.crv == "P-256" && k.alg == "ES256" && k.use == "sig" &&',
    `k.kid == "${kid}" && k.x == "${x}" && k.y == "${y}")`,
  ].join(' ')),
};
const targets = Object.entries({ health: '/health', jwks: '/.well-known/jwks.json' })
  .map(([check, path]) => ({ targets: [origin.origin + path], labels: { check, instance: config.instance } }));

const output = join(directory, 'generated');
await mkdir(output, { recursive: true });
for (const [file, value] of [['blackbox.yml', { modules }], ['targets.json', targets]]) {
  const dest = join(output, file);
  await writeFile(dest + '.tmp', JSON.stringify(value, null, 2) + '\n');
  await rename(dest + '.tmp', dest);
}
