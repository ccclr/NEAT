#!/usr/bin/env node
// Local development signer using the existing Solana CLI file wallet. Never prints key material.
import { createPrivateKey, createPublicKey, sign, timingSafeEqual } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58(bytes) {
    let number = BigInt(`0x${Buffer.from(bytes).toString('hex') || '0'}`);
    let result = '';
    while (number > 0n) {
        result = alphabet[Number(number % 58n)] + result;
        number /= 58n;
    }
    for (const byte of bytes) {
        if (byte !== 0) break;
        result = `1${result}`;
    }
    return result;
}

export function walletKey(values) {
    if (!Array.isArray(values) || values.length !== 64 ||
        !values.every(value => Number.isInteger(value) && value >= 0 && value <= 255)) {
        throw new Error('Expected an existing Solana CLI 64-byte file wallet.');
    }
    const raw = Buffer.from(values);
    const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), raw.subarray(0, 32)]);
    try {
        const key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
        const publicKey = createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32);
        if (!timingSafeEqual(publicKey, raw.subarray(32))) {
            throw new Error('Wallet public key does not match its signing key.');
        }
        return key;
    } finally {
        raw.fill(0);
        der.fill(0);
        values.fill(0);
    }
}

export function messageBytes(input) {
    const value = input.trim();
    const bytes = Buffer.from(value, 'base64');
    if (bytes.length === 0 || bytes.toString('base64') !== value) {
        throw new Error('Expected one canonical base64 raw transaction message on stdin.');
    }
    return bytes;
}

function solana(...args) {
    return execFileSync('solana', args, {
        encoding: 'utf8', env: { ...process.env, NO_DNA: '1' }, stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
}

function main() {
    const args = process.argv.slice(2);
    if (args.length === 1 && args[0] === '--public-key') {
        process.stdout.write(`${solana('address')}\n`);
        return;
    }
    if (args.length > 0) throw new Error('Usage: local-wallet-helper.mjs [--public-key]');
    // Parse the message before opening the wallet. No wallet file is created or modified.
    const message = messageBytes(readFileSync(0, 'utf8'));
    const path = solana('config', 'get').match(/^Keypair Path:\s*(.+)$/m)?.[1]?.trim();
    if (!path || path.startsWith('usb:') || path.startsWith('prompt:') || path === '-') {
        throw new Error('This local helper requires an existing Solana CLI file wallet.');
    }
    let values;
    try {
        values = JSON.parse(readFileSync(path.startsWith('~/') ? `${homedir()}/${path.slice(2)}` : path, 'utf8'));
    } catch {
        throw new Error('Cannot read the existing Solana CLI wallet; no wallet was created or changed.');
    }
    const key = walletKey(values);
    const publicKey = createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32);
    if (base58(publicKey) !== solana('address')) throw new Error('Solana CLI wallet identity changed.');
    process.stdout.write(`${base58(sign(null, message, key))}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
    try { main(); } catch (error) {
        process.stderr.write(`${error.message}\n`);
        process.exitCode = 1;
    }
}
