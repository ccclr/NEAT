// Small legacy transaction adapter for the installed CLI, which has no CU-limit flag.
// Uses Node's Ed25519 implementation; outputs only signed public transaction bytes.
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function decode58(text) {
  let value = 0n;
  for (const ch of text) {
    const digit = alphabet.indexOf(ch);
    if (digit < 0) throw new Error('Invalid base58 public input');
    value = value * 58n + BigInt(digit);
  }
  const hex = value.toString(16);
  const body = value ? Buffer.from(hex.length % 2 ? '0' + hex : hex, 'hex') : Buffer.alloc(0);
  return Buffer.concat([Buffer.alloc(text.match(/^1*/)[0].length), body]);
}
export function encode58(bytes) {
  let value = BigInt('0x' + (Buffer.from(bytes).toString('hex') || '0'));
  let text = '';
  while (value) { text = alphabet[Number(value % 58n)] + text; value /= 58n; }
  let leading = 0;
  while (leading < bytes.length && bytes[leading] === 0) leading++;
  return '1'.repeat(leading) + text;
}
const shortvec = value => {
  const bytes = [];
  do { const low = value & 127; value >>>= 7; bytes.push(low | (value ? 128 : 0)); } while (value);
  return Buffer.from(bytes);
};
export function buildTransaction(secret, authority, blockhash, memo, units) {
  if (!Array.isArray(secret) || secret.length !== 64 || secret.some(v => !Number.isInteger(v) || v < 0 || v > 255))
    throw new Error('Expected existing 64-byte Solana keypair');
  if (!Number.isInteger(units) || units < 1 || units > 1400000) throw new Error('Invalid compute budget');
  if (!/^[0-9a-f]{576}$/.test(memo)) throw new Error('Expected 32-byte id and 256-byte payload encoded as hex');
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(secret.slice(0, 32))]), format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey);
  const publicBytes = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  if (!publicBytes.equals(Buffer.from(secret.slice(32))) || encode58(publicBytes) !== authority)
    throw new Error('Keypair does not match authorized public address');
  const keys = [publicBytes, decode58('11111111111111111111111111111111'), decode58('ComputeBudget111111111111111111111111111111'), decode58('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr')];
  const recent = decode58(blockhash);
  if (recent.length !== 32 || keys.some(key => key.length !== 32)) throw new Error('Invalid blockhash or account');
  const instruction = (program, accounts, data) => Buffer.concat([Buffer.from([program]), shortvec(accounts.length), Buffer.from(accounts), shortvec(data.length), data]);
  const budget = Buffer.alloc(5); budget[0] = 2; budget.writeUInt32LE(units, 1);
  const transfer = Buffer.alloc(12); transfer.writeUInt32LE(2, 0);
  const message = Buffer.concat([Buffer.from([1, 0, 3]), shortvec(keys.length), ...keys, recent, shortvec(3), instruction(2, [], budget), instruction(1, [0, 0], transfer), instruction(3, [0], Buffer.from(memo, 'ascii'))]);
  const signature = sign(null, message, privateKey);
  if (!verify(null, message, publicKey, signature)) throw new Error('Local signature verification failed');
  const transaction = Buffer.concat([shortvec(1), signature, message]);
  if (transaction.length > 1232) throw new Error('Transaction exceeds legacy packet limit');
  return { transaction: transaction.toString('base64'), signature: encode58(signature), compute_unit_limit: units };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [keypair, authority, blockhash, memo, units] = process.argv.slice(2);
    console.log(JSON.stringify(buildTransaction(JSON.parse(readFileSync(keypair, 'utf8')), authority, blockhash, memo, Number(units))));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
