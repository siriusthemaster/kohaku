import { describe, expect, it } from 'vitest';

import { bytes, encodeArguments } from '../../src/pq/abi.ts';
import { bigIntToBytes, concatBytes, toHex } from '../../src/pq/bytes.ts';
import { ANNOUNCEMENT_TOPIC, decodeAnnouncementLog, encodeAnnounce } from '../../src/pq/contracts.ts';
import { CURVE_ORDER, publicKeyOf, randomScalar } from '../../src/pq/curve.ts';
import { StealthError } from '../../src/pq/errors.ts';
import { deriveKeys } from '../../src/pq/derive.ts';
import { decodeMetaAddress } from '../../src/pq/meta.ts';
import { stealthKeyFor } from '../../src/pq/methods.ts';
import { offsetFromSecret } from '../../src/pq/offset.ts';
import { bindScanner, scanAnnouncement, type AnnouncementFields } from '../../src/pq/scanner.ts';
import { generateStealthAddress } from '../../src/pq/sender.ts';
import { deriveStealthAddress, deriveStealthKey } from '../../src/pq/stealth.ts';

const keys = deriveKeys(new Uint8Array(32).fill(7));
const scanner = bindScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress));
const payment = generateStealthAddress(keys.metaAddress);
const call = {
  stealthAddress: payment.stealthAddress,
  ephemeralPubKey: payment.ephemeralPubKey,
  metadata: Uint8Array.of(payment.viewTag),
};

function code(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof StealthError ? error.code : String(error);
  }

  return 'no error';
}

describe('encodeAnnounce refuses what no scanner can find', () => {
  it('an ephemeralPubKey that is not epk || ct, 1121 bytes', () => {
    const epkCt = payment.ephemeralPubKey;

    for (const ephemeralPubKey of [epkCt.slice(0, 33), epkCt.slice(0, 1120), concatBytes(epkCt, Uint8Array.of(0)), new Uint8Array(0)]) {
      expect(code(() => encodeAnnounce({ ...call, ephemeralPubKey })), `${ephemeralPubKey.length} bytes`).toBe('invalid-length');
      expect(scanAnnouncement(scanner, { ...call, ephemeralPubKey })).toBeNull();
    }
  });

  it('a truncated epk followed by the whole ct, and an epk that is not a compressed point', () => {
    const truncated = concatBytes(payment.ephemeralPubKey.slice(0, 32), payment.ephemeralPubKey.slice(33));
    const badTag = payment.ephemeralPubKey.slice();

    badTag[0] = 0x04;

    expect(code(() => encodeAnnounce({ ...call, ephemeralPubKey: truncated }))).toBe('invalid-length');
    // Padded back to 1121 bytes it has the right length, so the point check has to catch it.
    expect(code(() => encodeAnnounce({ ...call, ephemeralPubKey: concatBytes(Uint8Array.of(0), truncated) }))).toBe('invalid-point');
    expect(code(() => encodeAnnounce({ ...call, ephemeralPubKey: badTag }))).toBe('invalid-point');
  });

  it('empty metadata, which has no view tag', () => {
    expect(code(() => encodeAnnounce({ ...call, metadata: new Uint8Array(0) }))).toBe('invalid-length');
    expect(encodeAnnounce(call)).toBe(encodeAnnounce({ ...call, schemeId: 3 }));
  });
});

describe('schemeId is the same value for the log decoder and the scanner', () => {
  it('a decoded log goes straight into scanAnnouncement', () => {
    const log = decodeAnnouncementLog({
      topics: [ANNOUNCEMENT_TOPIC, toHex(bigIntToBytes(3n, 32)), `0x${'00'.repeat(12)}${payment.stealthAddress.slice(2)}`, `0x${'00'.repeat(32)}`],
      data: toHex(encodeArguments([bytes(call.ephemeralPubKey), bytes(call.metadata)])),
    })!;

    expect(log.schemeId).toBe(3n);
    expect(scanAnnouncement(scanner, log)?.stealthAddress).toBe(payment.stealthAddress);
  });

  it('3 and 3n match; any other value is a skip and never throws', () => {
    for (const schemeId of [3, 3n, undefined]) {
      expect(scanAnnouncement(scanner, { ...call, schemeId })?.stealthAddress, String(schemeId)).toBe(payment.stealthAddress);
    }

    for (const schemeId of [1, 1n, 0, 4n, -3, 3.5, NaN, Infinity, (1n << 64n) + 3n, '3', null]) {
      expect(scanAnnouncement(scanner, { ...call, schemeId } as AnnouncementFields), String(schemeId)).toBeNull();
    }
  });
});

describe('a zero stealth key', () => {
  it('deriveStealthKey gives null where deriveStealthAddress does, and stealthKeyFor throws', () => {
    const sharedSecret = new Uint8Array(32).fill(3);
    const spendingKey = bigIntToBytes(CURVE_ORDER - offsetFromSecret(sharedSecret)!, 32);

    expect(deriveStealthAddress(publicKeyOf(spendingKey), sharedSecret)).toBeNull();
    expect(deriveStealthKey(spendingKey, sharedSecret)).toBeNull();
    expect(code(() => stealthKeyFor(spendingKey, payment.stealthAddress, sharedSecret))).toBe('no-valid-offset');
  });
});

describe('esk is drawn as 32 random bytes until they form a valid scalar', () => {
  it('rejects 0, n and 2^256 - 1 and takes the next draw unchanged', () => {
    const good = bigIntToBytes(CURVE_ORDER - 1n, 32);
    const draws = [new Uint8Array(32), bigIntToBytes(CURVE_ORDER, 32), new Uint8Array(32).fill(0xff), good];

    expect(toHex(randomScalar(() => draws.shift()!))).toBe(toHex(good));
    expect(draws.length).toBe(0);
    expect(code(() => randomScalar(() => new Uint8Array(32)))).toBe('invalid-scalar');
  });
});
