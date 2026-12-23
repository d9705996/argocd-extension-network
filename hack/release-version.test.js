const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { assertTag, correctedFiles } = require('./release-version');

const files = [
  'README.md',
  'deploy/backend.yaml',
  'deploy/kustomization.yaml',
  'deploy/argocd-values.yaml',
  'ui/package.json',
  'ui/package-lock.json',
];
const readFiles = () => new Map(files.map(file => [file, fs.readFileSync(path.join(__dirname, '..', file), 'utf8')]));

test('prepares matching installer URLs, backend image and npm metadata', () => {
  const updated = correctedFiles(readFiles(), 'v2.3.4-rc.1');
  assert.match(updated.get('deploy/backend.yaml'), /backend:v2\.3\.4-rc\.1$/m);
  assert.match(updated.get('deploy/kustomization.yaml'), /newTag: v2\.3\.4-rc\.1$/m);
  assert.match(updated.get('README.md'), /target release `v2\.3\.4-rc\.1`/);
  const url = 'https://github.com/d9705996/argocd-extension-network/releases/download/v2.3.4-rc.1/';
  for (const asset of ['extension-calico.tar', 'checksums.txt']) {
    assert.ok(updated.get('deploy/argocd-values.yaml').includes(url + asset));
  }
  const lock = JSON.parse(updated.get('ui/package-lock.json'));
  assert.equal(JSON.parse(updated.get('ui/package.json')).version, '2.3.4-rc.1');
  assert.equal(lock.version, '2.3.4-rc.1');
  assert.equal(lock.packages[''].version, '2.3.4-rc.1');
  assert.deepEqual(correctedFiles(updated, 'v2.3.4-rc.1'), updated);
});

test('fails closed if a release URL is missing', () => {
  const input = readFiles();
  const file = 'deploy/argocd-values.yaml';
  input.set(file, input.get(file).replace(/^.*\/checksums\.txt\n/m, ''));
  assert.throws(() => correctedFiles(input, 'v2.3.4'), /expected 2 version reference\(s\), found 1/);
});

test('rejects tags that cannot be used as Docker-compatible SemVer', () => {
  for (const tag of [undefined, '1.2.3', 'v01.2.3', 'v1.2.3-01', 'v1.2.3+build', 'v1.2.3-', `v1.2.3-${'a'.repeat(122)}`]) {
    assert.throws(() => assertTag(tag), /Docker-compatible SemVer/);
  }
});
