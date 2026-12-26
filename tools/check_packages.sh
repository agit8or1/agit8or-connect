#!/usr/bin/env bash
# Run from the checkout root with a fresh artifact directory.
set -euo pipefail
out=$(realpath -m "${1:?output directory}")
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/python" "$work/typescript"
cp -R python/{agit8or_connect,README.md,pyproject.toml,LICENSE} "$work/python/"
cp -R typescript/{src,build.mjs,package.json,README.md,LICENSE} "$work/typescript/"
if python -c 'import build' 2>/dev/null; then
  python -m build "$work/python" --outdir "$out"
else
  (cd "$work/python" && python -c 'import sys, setuptools.build_meta as b; out=sys.argv[1]; b.build_sdist(out); b.build_wheel(out)' "$out")
fi
(cd "$work/typescript" && npm pack --pack-destination "$out")
mkdir -p "$work/agit8or-connect-php"
cp -R php/src php/composer.json php/README.md LICENSE "$work/agit8or-connect-php/"
tar -czf "$out/agit8or-connect-php.tar.gz" -C "$work" agit8or-connect-php
mkdir "$work/consumer"
cd "$work/consumer"
# Exactly one freshly built wheel and npm tarball; refuse ambiguous/stale artifacts.
shopt -s nullglob
wheels=("$out"/*.whl)
tarballs=("$out"/agit8or-connect-[0-9]*.tgz)
if (( ${#wheels[@]} != 1 || ${#tarballs[@]} != 1 )); then
  echo 'Expected exactly one wheel and npm tarball' >&2
  exit 1
fi
wheel=${wheels[0]}
tarball=${tarballs[0]}
# Bind the isolated smoke-test installs to the exact local build bytes.
sha256sum "$wheel" "$tarball" > "$work/local-artifacts.sha256"
python - "$wheel" > "$work/local-wheel.txt" <<'PY'
import hashlib
import sys
from pathlib import Path
wheel = Path(sys.argv[1]).resolve()
digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
print(f'{wheel.as_uri()} --hash=sha256:{digest}')
PY
python -m pip install --require-hashes --no-deps --no-index --target . -r "$work/local-wheel.txt"
sha256sum -c "$work/local-artifacts.sha256"
python - <<'PY'
from pathlib import Path
from agit8or_connect import directory, keys, sync
assert Path(directory.__file__).resolve().is_relative_to(Path.cwd())
assert keys.public_jwk(keys.generate_private_key())['crv'] == 'Ed25519'
assert directory.directory({'customer-directory': 1}, ['customers:discover'], []) == {'customers': []}
PY
npm install --package-lock-only --offline --ignore-scripts --no-audit --no-fund "$tarball"
# Ensure the lock refers to the artifact produced above (not a registry or cache substitute).
node --input-type=module - "$tarball" <<'JS'
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
const tarball = process.argv[2];
const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
const pkg = lock.packages['node_modules/@agit8or/connect'];
assert.equal(pkg.integrity, 'sha512-' + createHash('sha512').update(readFileSync(tarball)).digest('base64'));
assert.equal(Object.keys(lock.packages).length, 2, 'Unexpected transitive dependencies');
JS
npm ci --offline --ignore-scripts --no-audit --no-fund
sha256sum -c "$work/local-artifacts.sha256"
node --input-type=module <<'JS'
import assert from 'node:assert/strict';
import { generatePrivateKey,publicJwk,customerDirectory,applySync } from '@agit8or/connect';
assert.equal(publicJwk(generatePrivateKey()).crv,'Ed25519');
assert.deepEqual(customerDirectory({'customer-directory':1},['customers:discover'],[]),{customers:[]});
assert.equal(typeof applySync,'function');
JS
tar -xzf "$out/agit8or-connect-php.tar.gz"
if command -v php >/dev/null; then
  php -r 'require "agit8or-connect-php/src/Directory.php";
    $d = Agit8or\Connect\Directory::directory(["customer-directory"=>1], ["customers:discover"], []);
    if ($d !== ["customers"=>[]]) exit(1);'
elif [[ "${CI:-}" == true ]]; then
  echo 'PHP required in CI' >&2
  exit 1
fi
