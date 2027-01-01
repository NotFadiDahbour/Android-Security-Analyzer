// Run with node tests/dynamic_credentials_hooks.cjs. No device required.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const hooks = [];
const password = 'fixture@Password$';
const context = vm.createContext({
  __testCredentials: {username: 'fixture_user', password},
  observe: (...args) => hooks.push(args),
  Java: {
    cast: x => x,
    use: () => ({$new: bytes => Buffer.from(bytes.map(x => x & 255)).toString('utf8')}),
    array: (_, bytes) => bytes
  }
});
for (const file of ['credential_helpers', 'logging', 'apache_network']) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../backend/dynamic_vuln_scanner/hooks', file + '.js'), 'utf8'), context);
}
const log = hooks.find(h => h[2] === 'i' && h[3].length === 2)[4];
assert.equal(log(['tag', 'ordinary message'], null, 5), null);
assert.equal(log(['tag', password], null, 0), null);
const logged = log(['tag', password], null, 10);
assert.equal(logged.password_matched, true);
assert.ok(!JSON.stringify(logged).includes(password));
const network = hooks.find(h => h[2] === 'doSendRequest')[4];
let reads = 0, closes = 0;
const bytes = Buffer.from('password=' + encodeURIComponent(password));
const entity = {
  isRepeatable: () => true, getContentLength: () => bytes.length,
  getClass: () => ({getName: () => 'org.apache.http.client.entity.UrlEncodedFormEntity'}),
  getContent: () => { let i = 0; return {
    read: () => { reads++; return i < bytes.length ? bytes[i++] : -1; },
    close: () => { closes++; }
  }; }
};
const request = {
  getRequestLine: () => ({getUri: () => '/login'}),
  getAllHeaders: () => [], getEntity: () => entity
};
assert.equal(network([request, {isSecure: () => true}], null, null), null);
assert.equal(reads, 0);
const sent = network([request, {isSecure: () => false}], null, null);
assert.equal(sent.password_matched, true);
assert.equal(sent.request_sent, true);
assert.equal(closes, 1);
assert.ok(!JSON.stringify(sent).includes(password));
reads = 0;
assert.equal(network([request, {isSecure: () => false}], null, {}).password_matched, false);
assert.equal(reads, 0); // Early rejection: don't claim body transmission.
entity.getContentLength = () => 65537;
assert.equal(network([request, {isSecure: () => false}], null, null).password_matched, false);
assert.equal(reads, 0);
context.__testCredentials.password = '';
assert.equal(log(['tag', password], null, 10), null);
console.log('Credential hook checks passed');
