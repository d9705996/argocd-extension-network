const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const packageFiles = ['ui/package.json', 'ui/package-lock.json'];
const refs = [
  ['README.md', /(?<=The deployment examples target release `)v[\w.-]+(?=`)/g, 1],
  ['deploy/backend.yaml', /(?<=image: ghcr\.io\/d9705996\/argocd-extension-network\/backend:)v[\w.-]+$/gm, 1],
  ['deploy/kustomization.yaml', /(?<=^    newTag: )v[\w.-]+$/gm, 1],
  ['deploy/argocd-values.yaml', /(?<=https:\/\/github\.com\/d9705996\/argocd-extension-network\/releases\/download\/)v[\w.-]+(?=\/(?:extension-calico\.tar|checksums\.txt)$)/gm, 2],
  ['ui/package.json', /(?<=^  "version": ")[^"]+(?=",$)/gm, 1],
  ['ui/package-lock.json', /(?<=^  "version": ")[^"]+(?=",$)/gm, 1],
  ['ui/package-lock.json', /(?<=^    "": \{\n      "name": "[^"]+",\n      "version": ")[^"]+(?=",$)/gm, 1],
];

function assertTag(tag) {
  const semver = /^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-([\da-zA-Z-]+(?:\.[\da-zA-Z-]+)*))?$/;
  const match = semver.exec(tag);
  if (!match || tag.length > 128 || match[1]?.split('.').some(part => /^0\d+$/.test(part))) {
    throw new Error('Expected a Docker-compatible SemVer tag, e.g. v1.2.3 or v1.2.3-rc.1');
  }
}

function correctedFiles(files, tag) {
  assertTag(tag);
  const updated = new Map(files);
  for (const [file, ref, expected] of refs) {
    const text = updated.get(file);
    const count = [...(text ?? '').matchAll(ref)].length;
    if (count !== expected) {
      throw new Error(`${file}: expected ${expected} version reference(s), found ${count}`);
    }
    updated.set(file, text.replace(ref, packageFiles.includes(file) ? tag.slice(1) : tag));
  }
  return updated;
}

function run(mode, tag) {
  if (!['check', 'update'].includes(mode)) {
    throw new Error('Usage: node hack/release-version.js <check|update> [vX.Y.Z]');
  }
  const files = new Map([...new Set(refs.map(([file]) => file))]
    .map(file => [file, fs.readFileSync(path.join(root, file), 'utf8')]));
  if (mode === 'check' && tag === undefined) {
    tag = `v${JSON.parse(files.get('ui/package.json')).version}`;
  }
  const updated = correctedFiles(files, tag);
  const changed = [...updated.keys()].filter(file => updated.get(file) !== files.get(file));
  if (mode === 'check' && changed.length) {
    throw new Error(`${tag} does not match the release references in: ${changed.join(', ')}`);
  }
  if (mode === 'update') {
    for (const file of changed) fs.writeFileSync(path.join(root, file), updated.get(file));
  }
  console.log(`${mode === 'check' ? 'Verified' : 'Prepared'} ${tag}`);
}

if (require.main === module) {
  try {
    run(process.argv[2], process.argv[3]);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { assertTag, correctedFiles };
