const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const html = fs.readFileSync(path.join(__dirname, '../index.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const context = vm.createContext({});
vm.runInContext(script.split('/* ===== UI wiring ===== */')[0], context);

// Published NT-hash vectors; Unicode, spaces and multi-block values cross-checked
// with OpenSSL MD4 over UTF-16LE bytes, independently of this implementation.
for (const [password, expected] of [
  ['', '31d6cfe0d16ae931b73c59d7e0c089c0'],
  ['password', '8846f7eaee8fb117ad06bdd830b7586c'],
  ['Password', 'a4f49c406510bdcab6824ee7c30fd852'],
  ['пароль', '507e3ee80df7db7c1fdd8d50ae8db606'],
  ['🔐', '73b0de092278d86bd6aaf3fd92f577c3'],
  [' password ', 'dffb30ddba423b9ea4cb6d8159957c43'],
  ['a'.repeat(100), '47626139153ad114ef8b3a9902501f88'],
]) {
  test(`NT hash of ${JSON.stringify(password)}`, () => {
    assert.equal(context.bytesToHex(context.ntHash(password)), expected);
  });
}
