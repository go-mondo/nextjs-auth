import { createHash, randomBytes } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  randomUUID,
  readUint32BE,
  sha256,
  timingSafeEqualStrings,
  toBase64Url,
} from './hash';

function nodeSha256(input: string | Uint8Array): Buffer {
  return createHash('sha256').update(input).digest();
}

describe('sha256', () => {
  it('matches the FIPS 180-4 test vectors', () => {
    expect(Buffer.from(sha256('')).toString('hex')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(Buffer.from(sha256('abc')).toString('hex')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(
      Buffer.from(
        sha256('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
      ).toString('hex'),
    ).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
  });

  it('matches node:crypto across block boundaries and multibyte text', () => {
    for (let length = 0; length <= 200; length++) {
      const bytes = randomBytes(length);
      expect(Buffer.from(sha256(bytes))).toEqual(nodeSha256(bytes));
    }
    for (const text of ['héllo wörld', '🔐 secret', 'ключ', 'a'.repeat(1000)]) {
      expect(Buffer.from(sha256(text))).toEqual(nodeSha256(text));
    }
  });

  it('keeps derived values identical to the node:crypto implementation', () => {
    const value = JSON.stringify([
      'https://id.example',
      'client',
      'Login',
      'x',
    ]);
    expect(toBase64Url(sha256(value))).toBe(
      createHash('sha256').update(value).digest('base64url'),
    );
    expect(readUint32BE(sha256(value))).toBe(nodeSha256(value).readUInt32BE(0));
  });
});

describe('timingSafeEqualStrings', () => {
  it('compares strings by their UTF-8 bytes', () => {
    expect(timingSafeEqualStrings('state-abc', 'state-abc')).toBe(true);
    expect(timingSafeEqualStrings('state-abc', 'state-abd')).toBe(false);
    expect(timingSafeEqualStrings('state', 'state-longer')).toBe(false);
    expect(timingSafeEqualStrings('', '')).toBe(true);
  });
});

describe('randomUUID', () => {
  it('returns a version 4 UUID', () => {
    expect(randomUUID()).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
  });
});

describe('Edge runtime compatibility', () => {
  it('keeps node: imports out of shipped source files', () => {
    const root = join(import.meta.dirname, '..');
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(path);
        } else if (
          /\.tsx?$/.test(entry.name) &&
          !/\.test\.tsx?$/.test(entry.name) &&
          entry.name !== 'test-utils.ts' &&
          /from ['"]node:/.test(readFileSync(path, 'utf8'))
        ) {
          offenders.push(relative(root, path));
        }
      }
    };
    walk(root);
    expect(offenders).toEqual([]);
  });
});
