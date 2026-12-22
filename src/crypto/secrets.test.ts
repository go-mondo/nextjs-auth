import { describe, expect, it } from 'vitest';
import { createTestConfig } from '../test-utils';
import { deriveSecretId, getSecretKeyring, getSecrets } from './secrets';

const SECRET_1 = 'first-secret-with-at-least-thirty-two-chars';
const SECRET_2 = 'second-secret-with-at-least-thirty-two-chars';
const SECRET_3 = 'third-secret-with-at-least-thirty-two-chars';

describe('getSecretKeyring and getSecrets', () => {
  it('derives a stable positive integer identifier for a single secret', () => {
    const keyring = getSecretKeyring(createTestConfig({ secret: SECRET_1 }));
    const id1 = deriveSecretId(SECRET_1);

    expect(id1).toBeGreaterThanOrEqual(100_000);
    expect(keyring.activeId).toBe(id1);
    expect(keyring.active).toEqual({ [id1]: SECRET_1 });
    expect(keyring.all).toEqual({ [id1]: SECRET_1 });
    expect(getSecrets(createTestConfig({ secret: SECRET_1 }))).toEqual({
      [id1]: SECRET_1,
    });
  });

  it('keeps secret identifiers stable when rotating in a new secret and retiring an old one', () => {
    const id1 = deriveSecretId(SECRET_1);
    const id2 = deriveSecretId(SECRET_2);
    const id3 = deriveSecretId(SECRET_3);

    // Step 1: start with SECRET_1
    const step1 = getSecretKeyring(createTestConfig({ secret: [SECRET_1] }));
    expect(step1.activeId).toBe(id1);

    // Step 2: rotate in SECRET_2 while keeping SECRET_1 for unsealing
    const step2 = getSecretKeyring(
      createTestConfig({ secret: [SECRET_2, SECRET_1] }),
    );
    expect(step2.activeId).toBe(id2);
    expect(step2.active).toEqual({ [id2]: SECRET_2 });
    expect(step2.all).toEqual({ [id2]: SECRET_2, [id1]: SECRET_1 });

    // Step 3: retire SECRET_1 -> SECRET_2 keeps the exact same ID!
    const step3 = getSecretKeyring(createTestConfig({ secret: [SECRET_2] }));
    expect(step3.activeId).toBe(id2);
    expect(step3.all).toEqual({ [id2]: SECRET_2 });

    // Step 4: rotate in SECRET_3 -> SECRET_2 STILL keeps id2!
    const step4 = getSecretKeyring(
      createTestConfig({ secret: [SECRET_3, SECRET_2] }),
    );
    expect(step4.activeId).toBe(id3);
    expect(step4.all).toEqual({ [id3]: SECRET_3, [id2]: SECRET_2 });
  });

  it('supports explicit numeric keyed secret maps with stable IDs across retirement', () => {
    const rotated = getSecretKeyring(
      createTestConfig({ secret: { '2': SECRET_2, '1': SECRET_1 } }),
    );
    expect(rotated.activeId).toBe(2);
    expect(rotated.active).toEqual({ 2: SECRET_2 });
    expect(rotated.all).toEqual({ 1: SECRET_1, 2: SECRET_2 });

    const retired = getSecretKeyring(
      createTestConfig({ secret: { '2': SECRET_2 } }),
    );
    expect(retired.activeId).toBe(2);
    expect(retired.active).toEqual({ 2: SECRET_2 });
    expect(retired.all).toEqual({ 2: SECRET_2 });
  });

  it('rejects empty secret lists/maps and non-canonical secret map keys', () => {
    const base = createTestConfig({ secret: SECRET_1 });

    expect(() => getSecretKeyring({ ...base, secret: [] })).toThrow(
      /At least one secret/,
    );
    expect(() => getSecretKeyring({ ...base, secret: {} })).toThrow(
      /At least one secret/,
    );

    for (const badKey of ['0', '-1', '01', '+1', ' 1', '1.0', 'abc']) {
      expect(() =>
        getSecretKeyring({ ...base, secret: { [badKey]: SECRET_1 } }),
      ).toThrow(/Invalid secret identifier/);
    }
  });
});
