import { describe, expect, it } from 'vitest';
import {
  computeBudgetUsedPercent,
  computeDriftBps,
  computeRemainingPaise,
  formatBpsPercent,
  formatMinorAmount,
  formatPaiseINR,
  parseINRToPaise,
  parseMajorToMinor,
} from '../utils/money';
import { buildPermitLifecycle } from '../utils/format';

describe('integer-exact INR money utilities', () => {
  it('parses valid INR amounts without floating-point drift', () => {
    expect(parseINRToPaise('5000')).toEqual({ ok: true, paise: 500000 });
    expect(parseINRToPaise('₹1,200.50')).toEqual({ ok: true, paise: 120050 });
    // Classic float trap: 19.99 * 100 === 1998.9999999999998 in IEEE-754
    expect(parseINRToPaise('19.99')).toEqual({ ok: true, paise: 1999 });
    expect(parseINRToPaise('100.1')).toEqual({ ok: true, paise: 10010 });
  });

  it('rejects zero, negative, malformed, or >2 decimal values', () => {
    expect(parseINRToPaise('')).toMatchObject({ ok: false });
    expect(parseINRToPaise('0')).toMatchObject({ ok: false });
    expect(parseINRToPaise('-500')).toMatchObject({ ok: false });
    expect(parseINRToPaise('12.345')).toMatchObject({ ok: false });
    expect(parseINRToPaise('abc')).toMatchObject({ ok: false });
  });

  it('formats INR amounts with Indian grouping and signed diffs', () => {
    expect(formatPaiseINR(500000)).toBe('₹5,000');
    expect(formatPaiseINR(120000)).toBe('₹1,200');
    expect(formatPaiseINR(123456)).toBe('₹1,234.56');
    expect(formatPaiseINR(45000, { signed: true })).toBe('+₹450');
    expect(formatPaiseINR(-45000)).toBe('-₹450');
    expect(formatPaiseINR(12500000)).toBe('₹1,25,000');
  });

  it('formats and parses USD/EUR AP2 minor-unit amounts without floats', () => {
    expect(formatMinorAmount(19900, 'USD')).toBe('$199.00');
    expect(formatMinorAmount(123456, 'USD')).toBe('$1,234.56');
    expect(formatMinorAmount(500, 'USD', { signed: true })).toBe('+$5.00');
    expect(formatMinorAmount(2599, 'EUR')).toBe('€25.99');
    expect(formatMinorAmount(120000, 'INR')).toBe('₹1,200');
    expect(parseMajorToMinor('$199.99', 'USD')).toEqual({ ok: true, paise: 19999 });
    expect(parseMajorToMinor('€19.99', 'EUR')).toEqual({ ok: true, paise: 1999 });
  });

  it('computes budget remaining, percent, bps, and drift accurately', () => {
    expect(computeRemainingPaise(500000, 120000, 0)).toBe(380000);
    expect(computeRemainingPaise(500000, 450000, 80000)).toBe(0);
    expect(computeBudgetUsedPercent(500000, 120000, 0)).toBe(24);
    expect(formatBpsPercent(300)).toBe('3%');
    expect(formatBpsPercent(350)).toBe('3.5%');
    expect(computeDriftBps(120000, 165000)).toBe(3750);
  });
});

describe('4-stage permit lifecycle mapping', () => {
  it('never marks unconfirmed stages completed when only AuthorizedAtProvider', () => {
    const stages = buildPermitLifecycle({
      decision: 'ALLOW',
      backendState: 'PROVIDER_AUTHORIZED',
      permitState: 'PROVIDER_AUTHORIZED',
    });
    expect(stages.map((s) => s.key)).toEqual([
      'Issued',
      'SentToProvider',
      'AuthorizedAtProvider',
      'Captured',
    ]);
    expect(stages.map((s) => s.status)).toEqual([
      'completed',
      'completed',
      'completed',
      'active',
    ]);
  });

  it('marks Issued blocked and later stages upcoming on hard block', () => {
    const stages = buildPermitLifecycle({
      decision: 'BLOCK',
      backendState: 'BLOCKED',
    });
    expect(stages.map((s) => s.status)).toEqual([
      'blocked',
      'upcoming',
      'upcoming',
      'upcoming',
    ]);
  });

  it('does not mark AuthorizedAtProvider or Captured complete on UNKNOWN timeout state', () => {
    const stages = buildPermitLifecycle({
      decision: 'ALLOW',
      backendState: 'UNKNOWN',
      permitState: 'SENT_TO_PROVIDER',
    });
    expect(stages.map((s) => s.status)).toEqual([
      'completed',
      'completed',
      'upcoming',
      'upcoming',
    ]);
  });
});
