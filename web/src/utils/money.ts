/**
 * Integer-exact minor-unit (paise) INR parsing and formatting utilities.
 * Never uses floating-point arithmetic for monetary parsing or calculations.
 */

const MAX_SAFE_PAISE = 999_999_999_99; // ₹99,99,99,999.99

export type ParseMoneyResult =
  | { ok: true; paise: number }
  | { ok: false; error: string };

export function parseINRToPaise(raw: string): ParseMoneyResult {
  const cleaned = raw.trim().replace(/₹/g, '').replace(/,/g, '').replace(/\s+/g, '');
  if (!cleaned) {
    return { ok: false, error: 'Enter an amount in INR.' };
  }
  if (cleaned.startsWith('-')) {
    return { ok: false, error: 'Amount must be greater than zero.' };
  }
  if (!/^\d+(\.\d{1,2})?$/.test(cleaned)) {
    return {
      ok: false,
      error: 'Enter a valid INR amount with at most two decimal places (e.g., 5000 or 1250.50).',
    };
  }
  const [wholeStr, fracStr = ''] = cleaned.split('.');
  const fracPadded = (fracStr + '00').slice(0, 2);

  // Use BigInt for intermediate parse so precision is never lost.
  const total = BigInt(wholeStr) * 100n + BigInt(fracPadded);
  if (total <= 0n) {
    return { ok: false, error: 'Amount must be greater than ₹0.' };
  }
  if (total > BigInt(MAX_SAFE_PAISE)) {
    return { ok: false, error: 'Amount exceeds the maximum supported limit.' };
  }
  return { ok: true, paise: Number(total) };
}

function formatIndianGrouping(intStr: string): string {
  if (intStr.length <= 3) return intStr;
  const last3 = intStr.slice(-3);
  const rest = intStr.slice(0, -3);
  const grouped = rest.replace(/\B(?=(\d{2})+(?!\d))/g, ',');
  return `${grouped},${last3}`;
}

export function formatPaiseINR(
  paise: number,
  options?: { showDecimals?: boolean; signed?: boolean },
): string {
  if (!Number.isFinite(paise)) return '₹0';
  const safe = Math.trunc(paise);
  const isNeg = safe < 0;
  const abs = Math.abs(safe);
  const whole = Math.floor(abs / 100);
  const rem = abs % 100;
  const sign = isNeg ? '-' : options?.signed && abs > 0 ? '+' : '';
  const wholeFormatted = formatIndianGrouping(String(whole));
  const shouldShowDecimals = options?.showDecimals ?? rem !== 0;
  if (shouldShowDecimals) {
    return `${sign}₹${wholeFormatted}.${String(rem).padStart(2, '0')}`;
  }
  return `${sign}₹${wholeFormatted}`;
}

export function computeRemainingPaise(
  maxTotalPaise: number,
  spentPaise: number,
  heldPaise: number,
): number {
  const remaining = Math.trunc(maxTotalPaise) - Math.trunc(spentPaise) - Math.trunc(heldPaise);
  return remaining > 0 ? remaining : 0;
}

export function computeBudgetUsedPercent(
  maxTotalPaise: number,
  spentPaise: number,
  heldPaise: number,
): number {
  if (maxTotalPaise <= 0) return 0;
  const used = Math.trunc(spentPaise) + Math.trunc(heldPaise);
  const pct = Math.floor((used * 100) / Math.trunc(maxTotalPaise));
  if (pct < 0) return 0;
  if (pct > 100) return 100;
  return pct;
}

/** Exact integer bps -> percentage label without floating-point rounding bugs (e.g., 300 -> "3%", 350 -> "3.5%"). */
export function formatBpsPercent(bps: number): string {
  const safe = Math.max(0, Math.trunc(bps));
  const whole = Math.floor(safe / 100);
  const frac = safe % 100;
  if (frac === 0) return `${whole}%`;
  const trimmed = String(frac).padStart(2, '0').replace(/0+$/, '');
  return `${whole}.${trimmed}%`;
}

/** Computes exact integer percentage change when positive drift occurs (basis points). */
export function computeDriftBps(quotedPaise: number, checkoutPaise: number): number | null {
  if (quotedPaise <= 0) return null;
  const diff = BigInt(Math.trunc(checkoutPaise)) - BigInt(Math.trunc(quotedPaise));
  const bps = (diff * 10000n) / BigInt(Math.trunc(quotedPaise));
  return Number(bps);
}

export function paiseToInputString(paise: number): string {
  const safe = Math.max(0, Math.trunc(paise));
  const whole = Math.floor(safe / 100);
  const rem = safe % 100;
  if (rem === 0) return String(whole);
  return `${whole}.${String(rem).padStart(2, '0')}`;
}

function formatStandardGrouping(intStr: string): string {
  return intStr.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

/**
 * Integer-exact minor-unit formatter supporting INR (paise), USD (cents), EUR (cents), and ISO codes.
 * Zero floating-point arithmetic.
 */
export function formatMinorAmount(
  minorUnits: number,
  currency?: string,
  options?: { showDecimals?: boolean; signed?: boolean },
): string {
  const code = (currency || 'INR').toUpperCase();
  if (code === 'INR') {
    return formatPaiseINR(minorUnits, options);
  }
  if (!Number.isFinite(minorUnits)) {
    return code === 'USD' ? '$0.00' : code === 'EUR' ? '€0.00' : `${code} 0.00`;
  }
  const safe = Math.trunc(minorUnits);
  const isNeg = safe < 0;
  const abs = Math.abs(safe);
  const whole = Math.floor(abs / 100);
  const rem = abs % 100;
  const sign = isNeg ? '-' : options?.signed && abs > 0 ? '+' : '';
  const wholeFormatted = formatStandardGrouping(String(whole));
  const shouldShowDecimals = options?.showDecimals ?? true;
  const symbol = code === 'USD' ? '$' : code === 'EUR' ? '€' : `${code} `;
  if (shouldShowDecimals) {
    return `${sign}${symbol}${wholeFormatted}.${String(rem).padStart(2, '0')}`;
  }
  return `${sign}${symbol}${wholeFormatted}`;
}

/**
 * Integer-exact parser for major-unit amounts (INR/USD/EUR) into integer minor units.
 */
export function parseMajorToMinor(raw: string, currency = 'INR'): ParseMoneyResult {
  const code = currency.toUpperCase();
  const cleaned = raw.trim().replace(/[₹$€]/g, '').replace(/,/g, '').replace(/\s+/g, '');
  if (!cleaned) {
    return { ok: false, error: `Enter an amount in ${code}.` };
  }
  if (cleaned.startsWith('-')) {
    return { ok: false, error: 'Amount must be greater than zero.' };
  }
  if (!/^\d+(\.\d{1,2})?$/.test(cleaned)) {
    return {
      ok: false,
      error: `Enter a valid ${code} amount with at most two decimal places.`,
    };
  }
  const [wholeStr, fracStr = ''] = cleaned.split('.');
  const fracPadded = (fracStr + '00').slice(0, 2);
  const total = BigInt(wholeStr) * 100n + BigInt(fracPadded);
  if (total <= 0n) {
    return { ok: false, error: `Amount must be greater than ${code} 0.` };
  }
  if (total > BigInt(MAX_SAFE_PAISE)) {
    return { ok: false, error: 'Amount exceeds the maximum supported limit.' };
  }
  return { ok: true, paise: Number(total) };
}
