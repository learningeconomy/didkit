#!/usr/bin/env node
// Asserts the rejection shape of the built WASM exports `decryptJwe` and `decryptDagJwe`.
//
// Usage: node lib/web/test/jwe-rejection.test.mjs [pkg-dir]
//   pkg-dir defaults to lib/web/pkg/nodejs (wasm-pack build --target nodejs).
//   A --target web package directory also works.

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(process.argv[2] ?? path.join(here, '../pkg/nodejs'));
const require = createRequire(import.meta.url);

async function load(dir) {
  const entry = path.join(dir, 'didkit_wasm.js');
  const meta = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
  if (meta.type !== 'module') return require(entry);
  const mod = await import(pathToFileURL(entry).href);
  await mod.default({ module_or_path: fs.readFileSync(path.join(dir, 'didkit_wasm_bg.wasm')) });
  return mod;
}

const didkit = await load(pkgDir);

let passed = 0;

async function rejectionOf(promise) {
  try {
    const value = await promise;
    assert.fail(`expected rejection, resolved with ${JSON.stringify(value)}`);
  } catch (e) {
    if (e instanceof assert.AssertionError) throw e;
    return e;
  }
}

// Contract: the promise rejects with an Error whose name is "JweDecryptError", whose "code" is
// one of the stable strings below, and whose "message" is a string.
function assertShape(err, code, label) {
  assert.equal(typeof err, 'object', `${label}: rejection is an object, got ${typeof err}`);
  assert.ok(err instanceof Error, `${label}: rejection instanceof Error`);
  assert.equal(Object.getPrototypeOf(err), Error.prototype, `${label}: prototype is Error.prototype`);
  assert.equal(err.name, 'JweDecryptError', `${label}: name`);
  assert.equal(typeof err.code, 'string', `${label}: code is a string`);
  assert.equal(err.code, code, `${label}: code`);
  assert.equal(typeof err.message, 'string', `${label}: message is a string`);
  passed += 1;
  console.log(
    `[    ok: ${label}] code=${err.code} name=${err.name} message=${JSON.stringify(err.message)}`,
  );
}

const flip = (s) => s.slice(0, -2) + (s.at(-2) === 'A' ? 'B' : 'A') + s.at(-1);

const alice = didkit.generateEd25519KeyFromBytes(new Uint8Array(32).fill(0x33));
const bob = didkit.generateEd25519KeyFromBytes(new Uint8Array(32).fill(0x44));
const { d: _d, ...aliceXWingPub } = JSON.parse(didkit.deriveXWingKeyFromJwk(alice));
const recipientKeys = JSON.stringify([{ jwk: aliceXWingPub }]);

// decryptJwe (string cleartext)
{
  const jweJson = await didkit.createJweForKeys('hello jwe', recipientKeys, [], true);
  assert.equal(await didkit.decryptJwe(jweJson, [alice]), 'hello jwe', 'decryptJwe round trip');
  const jwe = JSON.parse(jweJson);
  assert.equal(jwe.recipients[0].header.alg, 'LC-XWING-XC20PKW');

  assertShape(
    await rejectionOf(didkit.decryptJwe(jweJson, [bob])),
    'JWE_NO_MATCHING_RECIPIENT',
    'decryptJwe wrong key',
  );
  assertShape(
    await rejectionOf(didkit.decryptJwe(JSON.stringify({ ...jwe, tag: flip(jwe.tag) }), [alice])),
    'JWE_CONTENT_AUTH_FAILED',
    'decryptJwe tampered tag',
  );
  assertShape(
    await rejectionOf(
      didkit.decryptJwe(JSON.stringify({ ...jwe, iv: '!!!not-base64!!!' }), [alice]),
    ),
    'JWE_MALFORMED',
    'decryptJwe malformed iv',
  );
  assertShape(
    await rejectionOf(didkit.decryptJwe('not-json', [alice])),
    'JWE_MALFORMED',
    'decryptJwe non-JSON input',
  );
  assertShape(
    await rejectionOf(didkit.decryptJwe(jweJson, ['not-json'])),
    'JWE_MALFORMED',
    'decryptJwe non-JSON jwk',
  );
}

// decryptDagJwe (DAG-CBOR cleartext)
{
  const payload = { data: 'secret', n: 7 };
  const jweJson = await didkit.createDagJweForKeys(payload, recipientKeys, [], true);
  assert.deepEqual(await didkit.decryptDagJwe(jweJson, [alice]), payload, 'decryptDagJwe round trip');
  const jwe = JSON.parse(jweJson);
  assert.equal(jwe.recipients[0].header.alg, 'LC-XWING-XC20PKW');

  assertShape(
    await rejectionOf(didkit.decryptDagJwe(jweJson, [bob])),
    'JWE_NO_MATCHING_RECIPIENT',
    'decryptDagJwe wrong key',
  );
  assertShape(
    await rejectionOf(
      didkit.decryptDagJwe(JSON.stringify({ ...jwe, ciphertext: flip(jwe.ciphertext) }), [alice]),
    ),
    'JWE_CONTENT_AUTH_FAILED',
    'decryptDagJwe tampered ciphertext',
  );
  assertShape(
    await rejectionOf(
      didkit.decryptDagJwe(JSON.stringify({ ...jwe, iv: '!!!not-base64!!!' }), [alice]),
    ),
    'JWE_MALFORMED',
    'decryptDagJwe malformed iv',
  );
  assertShape(
    await rejectionOf(didkit.decryptDagJwe('not-json', [alice])),
    'JWE_MALFORMED',
    'decryptDagJwe non-JSON input',
  );
  assertShape(
    await rejectionOf(didkit.decryptDagJwe(jweJson, ['not-json'])),
    'JWE_MALFORMED',
    'decryptDagJwe non-JSON jwk',
  );
}

console.log(`${passed} rejection-shape assertions passed against ${pkgDir}`);
