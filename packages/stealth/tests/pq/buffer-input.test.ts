import { describe, expect, it } from 'vitest';

import { toHex } from '../../src/pq/bytes.ts';
import { generateKeys } from '../../src/pq/keys.ts';
import { decodeMetaAddress } from '../../src/pq/meta.ts';
import { createScanner, scanAnnouncement } from '../../src/pq/scanner.ts';
import { generateStealthAddress } from '../../src/pq/sender.ts';
import { b, section2 } from './vectors.ts';

const SEED = b(section2.vectors['V3-01'].given.seeds['128']);
const keys = generateKeys(SEED);

/**
 * `Buffer.slice` is a view, not a copy, so a result built with it changes when the caller wipes or
 * reuses its Buffer. Each result here must stay as it was.
 */
describe('Node Buffer inputs are copied', () => {
  it('createScanner: the scanner still finds payments after the caller wipes its keys', () => {
    const trackingKey = Buffer.from(keys.trackingKey);
    const spendingPublicKey = Buffer.from(decodeMetaAddress(keys.metaAddress).spendingPublicKey);
    const scanner = createScanner(trackingKey, spendingPublicKey);
    const payment = generateStealthAddress(keys.metaAddress);

    trackingKey.fill(0);
    spendingPublicKey.fill(0);

    expect(toHex(scanner.viewingKey)).toBe(toHex(keys.trackingKey.slice(0, 32)));
    expect(scanAnnouncement(scanner, {
      stealthAddress: payment.stealthAddress,
      ephemeralPubKey: payment.ephemeralPubKey,
      metadata: Uint8Array.of(payment.viewTag),
    })?.stealthAddress).toBe(payment.stealthAddress);
  });

  it('generateKeys: the master key does not follow the seed Buffer', () => {
    const seed = Buffer.from(SEED);
    const fromBuffer = generateKeys(seed);

    seed.fill(0);

    expect(toHex(fromBuffer.masterKey)).toBe(toHex(keys.masterKey));
    expect(toHex(fromBuffer.trackingKey)).toBe(toHex(keys.trackingKey));
  });

  it('decodeMetaAddress: the decoded keys do not follow the meta-address Buffer', () => {
    const value = Buffer.from(keys.metaAddress);
    const meta = decodeMetaAddress(value);
    const expected = decodeMetaAddress(keys.metaAddress);

    value.fill(0);

    expect(toHex(meta.spendingPublicKey)).toBe(toHex(expected.spendingPublicKey));
    expect(toHex(meta.viewingPublicKey)).toBe(toHex(expected.viewingPublicKey));
    expect(toHex(meta.encapsulationKey)).toBe(toHex(expected.encapsulationKey));
  });
});
