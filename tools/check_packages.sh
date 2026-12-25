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
python -m pip install --no-deps --no-index --target . "$out"/*.whl
python - <<'PY'
from pathlib import Path
from agit8or_connect import directory, keys, sync
assert Path(directory.__file__).resolve().is_relative_to(Path.cwd())
assert keys.public_jwk(keys.generate_private_key())['crv'] == 'Ed25519'
assert directory.directory({'customer-directory': 1}, ['customers:discover'], []) == {'customers': []}
PY
npm install --offline --ignore-scripts --no-audit --no-fund "$out"/agit8or-connect-[0-9]*.tgz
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
