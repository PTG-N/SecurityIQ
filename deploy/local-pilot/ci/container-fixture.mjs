// A container image store fixture for the local-pilot e2e (decision 15,
// lane vulnmgmt). The CI agent is built with -tags containersfixture and
// reads SECURITYIQ_CONTAINERS_FIXTURE instead of "/". The layout is the
// docker overlay2 image store exactly as the agent reads it on a host:
//
//   var/lib/docker/image/overlay2/repositories.json
//   var/lib/docker/image/overlay2/imagedb/content/sha256/<image id>   (config: rootfs.diff_ids)
//   var/lib/docker/image/overlay2/layerdb/sha256/<chain id>/cache-id
//   var/lib/docker/overlay2/<cache id>/diff/...
//
// Images: ci-debian:12 (Debian 12, siq-vuln-fixture <version>, matched by
// the CI bundle's synthetic advisory SIQ-TEST-2026-0001, fixed in 1.0-2),
// ci-alpine:3.19 (apk database) and ci-ubi:9 (rpm database: reported as
// not available). Synthetic data only.
//
// CLI: node container-fixture.mjs <dir> [siq-vuln-fixture version]
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const sha = (s) => createHash('sha256').update(s).digest('hex');

function put(path, data) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, data);
}

function image(root, tag, created, layers) {
  const base = join(root, 'var/lib/docker/image/overlay2');
  const diffs = [];
  let chain = '';
  layers.forEach((files, i) => {
    const diff = `sha256:${sha(`${tag}-layer-${i}`)}`;
    diffs.push(diff);
    chain = i === 0 ? diff : `sha256:${sha(`${chain} ${diff}`)}`;
    const cache = sha(`${tag}-cache-${i}`);
    put(join(base, 'layerdb/sha256', chain.slice(7), 'cache-id'), cache);
    for (const [rel, content] of Object.entries(files)) {
      const p = join(root, 'var/lib/docker/overlay2', cache, 'diff', rel);
      if (rel.endsWith('/')) mkdirSync(p, { recursive: true }); else put(p, content);
    }
  });
  const config = JSON.stringify({ created, rootfs: { type: 'layers', diff_ids: diffs } });
  const id = sha(config);
  put(join(base, 'imagedb/content/sha256', id), config);
  const repoFile = join(base, 'repositories.json');
  const repos = existsSync(repoFile) ? JSON.parse(readFileSync(repoFile, 'utf8')) : { Repositories: {} };
  const repo = tag.split(':')[0];
  repos.Repositories[repo] = { ...(repos.Repositories[repo] ?? {}), [tag]: `sha256:${id}` };
  put(repoFile, JSON.stringify(repos));
  return id;
}

const dpkg = (name, version) => `Package: ${name}\nStatus: install ok installed\nArchitecture: all\nVersion: ${version}\nDescription: CI fixture\n\n`;

/** Writes (or rewrites) the fixture; returns the image ids. */
export function writeContainerFixture(root, fixtureVersion = '1.0-1') {
  const debian = image(root, 'ci-debian:12', '2026-12-10T00:00:00Z', [
    { 'etc/os-release': 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n', 'var/lib/dpkg/status': dpkg('base-files', '12.4+deb12u8') },
    { 'var/lib/dpkg/status': dpkg('base-files', '12.4+deb12u8') + dpkg('siq-vuln-fixture', fixtureVersion) },
  ]);
  const alpine = image(root, 'ci-alpine:3.19', '2026-12-09T00:00:00Z', [
    { 'etc/os-release': 'ID=alpine\nVERSION_ID=3.19.4\nPRETTY_NAME="Alpine Linux v3.19"\n',
      'lib/apk/db/installed': 'P:busybox\nV:1.36.1-r20\nA:x86_64\no:busybox\n\nP:musl\nV:1.2.4_git20230717-r4\nA:x86_64\no:musl\n\n' },
  ]);
  const ubi = image(root, 'ci-ubi:9', '2026-12-08T00:00:00Z', [
    { 'etc/os-release': 'ID="rhel"\nVERSION_ID="9.4"\n', 'var/lib/rpm/': '' },
  ]);
  return { debian, alpine, ubi };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [dir, version] = process.argv.slice(2);
  if (!dir) { console.error('usage: container-fixture.mjs <dir> [version]'); process.exit(2); }
  console.log(JSON.stringify(writeContainerFixture(dir, version || '1.0-1')));
}
