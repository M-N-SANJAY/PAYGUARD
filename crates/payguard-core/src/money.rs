//! Exact integer minor-unit arithmetic for PAYGUARD.
//!
//! Zero floating-point operations are permitted anywhere in monetary paths.
//! For INR, 1 rupee = 100 paise.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::domain::LineItem;

/// Basis points denominator (100% = 10_000 bps, 1% = 100 bps, 3% = 300 bps).
pub const BPS_DENOMINATOR: u128 = 10_000;

/// Errors returned by currency parsing or checked integer arithmetic.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MoneyError {
    #[error("invalid ISO-4217 currency code '{0}': expected 3 uppercase ASCII letters")]
    InvalidCurrency(String),
    #[error("expected total must be greater than zero")]
    ZeroExpectedTotal,
    #[error("integer arithmetic overflow in monetary calculation")]
    Overflow,
    #[error("integer arithmetic underflow in monetary calculation")]
    Underflow,
}

/// Errors returned while validating a transaction price breakdown.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BreakdownError {
    #[error("transaction must contain at least one line item")]
    EmptyLineItems,
    #[error("line item '{0}' has invalid zero quantity")]
    ZeroQuantity(String),
    #[error("line item '{0}' has invalid zero unit price")]
    ZeroUnitPrice(String),
    #[error("integer overflow while computing totals")]
    Overflow,
    #[error("line items subtotal {computed} does not match declared subtotal {declared}")]
    SubtotalMismatch { computed: u64, declared: u64 },
    #[error("breakdown total {computed} does not match declared final payable {declared}")]
    FinalTotalMismatch { computed: u64, declared: u64 },
    #[error("discount {discount} exceeds gross payable {gross}")]
    ExcessiveDiscount { discount: u64, gross: u64 },
}

/// Validated ISO-4217 3-letter uppercase ASCII currency code.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Currency(String);

impl Currency {
    pub const INR: &'static str = "INR";
    pub const USD: &'static str = "USD";
    pub const EUR: &'static str = "EUR";

    pub fn try_new(code: &str) -> Result<Self, MoneyError> {
        if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(MoneyError::InvalidCurrency(code.to_string()));
        }
        Ok(Self(code.to_string()))
    }

    pub fn inr() -> Self {
        Self(Self::INR.to_string())
    }

    pub fn usd() -> Self {
        Self(Self::USD.to_string())
    }

    pub fn eur() -> Self {
        Self(Self::EUR.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Currency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Currency {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Currency {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Currency::try_new(&raw).map_err(serde::de::Error::custom)
    }
}

/// Checked addition for minor currency units (paise).
pub fn checked_add(a: u64, b: u64) -> Result<u64, MoneyError> {
    a.checked_add(b).ok_or(MoneyError::Overflow)
}

/// Checked subtraction for minor currency units (paise).
pub fn checked_sub(a: u64, b: u64) -> Result<u64, MoneyError> {
    a.checked_sub(b).ok_or(MoneyError::Underflow)
}

/// Checked multiplication of unit price by integer quantity.
pub fn checked_mul_qty(unit_price_paise: u64, quantity: u32) -> Result<u64, MoneyError> {
    unit_price_paise
        .checked_mul(u64::from(quantity))
        .ok_or(MoneyError::Overflow)
}

/// Explicit fee entry included in the final payable total.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeEntry {
    pub label: String,
    pub amount_paise: u64,
    pub disclosed_upfront: bool,
}

/// Explicit itemized price breakdown ensuring taxes, shipping, and fees cannot hide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriceBreakdown {
    pub items_subtotal_paise: u64,
    pub tax_paise: u64,
    pub shipping_paise: u64,
    pub fees: Vec<FeeEntry>,
    pub discount_paise: u64,
    pub final_payable_paise: u64,
}

impl PriceBreakdown {
    /// Construct a simple breakdown with no taxes, shipping, fees, or discounts.
    pub fn simple(subtotal_paise: u64) -> Self {
        Self {
            items_subtotal_paise: subtotal_paise,
            tax_paise: 0,
            shipping_paise: 0,
            fees: Vec::new(),
            discount_paise: 0,
            final_payable_paise: subtotal_paise,
        }
    }

    /// Return true if any positive-value fee was not disclosed upfront.
    pub fn has_undisclosed_fees(&self) -> bool {
        self.fees
            .iter()
            .any(|fee| !fee.disclosed_upfront && fee.amount_paise > 0)
    }

    /// Validate line items and breakdown math strictly using checked integer arithmetic.
    pub fn validate(&self, line_items: &[LineItem]) -> Result<(), BreakdownError> {
        if line_items.is_empty() {
            return Err(BreakdownError::EmptyLineItems);
        }

        let mut computed_subtotal: u64 = 0;
        for item in line_items {
            if item.quantity == 0 {
                return Err(BreakdownError::ZeroQuantity(item.item_id.clone()));
            }
            if item.unit_price_paise == 0 {
                return Err(BreakdownError::ZeroUnitPrice(item.item_id.clone()));
            }
            let line_total = checked_mul_qty(item.unit_price_paise, item.quantity)
                .map_err(|_| BreakdownError::Overflow)?;
            computed_subtotal =
                checked_add(computed_subtotal, line_total).map_err(|_| BreakdownError::Overflow)?;
        }

        if computed_subtotal != self.items_subtotal_paise {
            return Err(BreakdownError::SubtotalMismatch {
                computed: computed_subtotal,
                declared: self.items_subtotal_paise,
            });
        }

        let mut total_fees: u64 = 0;
        for fee in &self.fees {
            total_fees =
                checked_add(total_fees, fee.amount_paise).map_err(|_| BreakdownError::Overflow)?;
        }

        let mut gross = checked_add(self.items_subtotal_paise, self.tax_paise)
            .map_err(|_| BreakdownError::Overflow)?;
        gross = checked_add(gross, self.shipping_paise).map_err(|_| BreakdownError::Overflow)?;
        gross = checked_add(gross, total_fees).map_err(|_| BreakdownError::Overflow)?;

        let computed_final = checked_sub(gross, self.discount_paise).map_err(|_| {
            BreakdownError::ExcessiveDiscount {
                discount: self.discount_paise,
                gross,
            }
        })?;

        if computed_final != self.final_payable_paise {
            return Err(BreakdownError::FinalTotalMismatch {
                computed: computed_final,
                declared: self.final_payable_paise,
            });
        }

        Ok(())
    }
}

/// Result of integer-safe price drift evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftEvaluation {
    /// Positive if final > expected, negative if final < expected, zero if equal.
    pub delta_paise: i128,
    /// True strictly when `final > expected` and `(final - expected) / expected > max_drift_bps / 10_000`.
    pub exceeds_threshold: bool,
    /// Integer-truncated basis points magnitude (always non-negative).
    pub drift_bps_truncated: u128,
    /// True when the exact drift has a fractional basis-point remainder beyond `drift_bps_truncated`.
    pub has_fractional_bps_remainder: bool,
}

/// Exact integer-safe price drift evaluation using `u128` cross-multiplication.
///
/// Cross-multiplication guarantees zero rounding errors and exact boundary comparison:
/// `(final - expected) * 10_000 > expected * max_drift_bps`.
pub fn evaluate_price_drift(
    expected_paise: u64,
    final_paise: u64,
    max_drift_bps: u32,
) -> Result<DriftEvaluation, MoneyError> {
    if expected_paise == 0 {
        return Err(MoneyError::ZeroExpectedTotal);
    }

    let exp = u128::from(expected_paise);
    let fin = u128::from(final_paise);
    let threshold = u128::from(max_drift_bps);

    if final_paise <= expected_paise {
        let abs_delta = exp - fin;
        let scaled = abs_delta
            .checked_mul(BPS_DENOMINATOR)
            .ok_or(MoneyError::Overflow)?;
        let drift_bps_truncated = scaled / exp;
        let remainder = scaled % exp;
        return Ok(DriftEvaluation {
            delta_paise: -(abs_delta as i128),
            exceeds_threshold: false,
            drift_bps_truncated,
            has_fractional_bps_remainder: remainder != 0,
        });
    }

    let delta = fin - exp;
    let lhs = delta
        .checked_mul(BPS_DENOMINATOR)
        .ok_or(MoneyError::Overflow)?;
    let rhs = exp.checked_mul(threshold).ok_or(MoneyError::Overflow)?;
    let drift_bps_truncated = lhs / exp;
    let remainder = lhs % exp;

    Ok(DriftEvaluation {
        delta_paise: delta as i128,
        exceeds_threshold: lhs > rhs,
        drift_bps_truncated,
        has_fractional_bps_remainder: remainder != 0,
    })
}

/// Format minor units using exact integer division/remainder (zero floats).
pub fn format_minor_units(amount_minor: u64, currency: &Currency) -> String {
    let major = amount_minor / 100;
    let minor = amount_minor % 100;
    let major_str = format_with_commas(major);
    match currency.as_str() {
        Currency::INR => format!("₹{major_str}.{minor:02} ({amount_minor} paise)"),
        Currency::USD => format!("${major_str}.{minor:02} ({amount_minor} cents)"),
        Currency::EUR => format!("€{major_str}.{minor:02} ({amount_minor} cents)"),
        other => format!("{other} {major_str}.{minor:02} ({amount_minor} minor)"),
    }
}

fn format_with_commas(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}
