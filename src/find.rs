//! Patterns that spot secrets, and checks that throw out look-alikes.

use regex::Regex;
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Key,
    Password,
    Card,
    Iban,
    Email,
    Phone,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Key => "KEY",
            Kind::Password => "PASSWORD",
            Kind::Card => "CARD",
            Kind::Iban => "IBAN",
            Kind::Email => "EMAIL",
            Kind::Phone => "PHONE",
        }
    }

    /// Keys and passwords give access to something. The rest is personal data.
    pub fn is_secret(self) -> bool {
        matches!(self, Kind::Key | Kind::Password)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    pub what: &'static str,
    pub start: usize,
    pub end: usize,
}

struct Rule {
    kind: Kind,
    what: &'static str,
    pattern: Regex,
    check: fn(&str) -> bool,
}

/// If a pattern has a group, only the group is the secret. The rest is context.
static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let rule = |kind, what, pattern: &str, check| Rule {
        kind,
        what,
        pattern: Regex::new(pattern).expect("the built-in patterns are valid"),
        check,
    };
    let any = |_: &str| true;
    vec![
        rule(
            Kind::Key,
            "private key",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
            any,
        ),
        rule(Kind::Key, "AWS access key", r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b", any),
        rule(Kind::Key, "GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b", any),
        rule(Kind::Key, "API key", r"\bsk-[A-Za-z0-9_-]{20,}", varied),
        rule(Kind::Key, "Google API key", r"\bAIza[A-Za-z0-9_-]{35}", any),
        rule(Kind::Key, "Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}", any),
        rule(Kind::Key, "Stripe key", r"\b[sr]k_live_[A-Za-z0-9]{16,}\b", any),
        rule(Kind::Key, "web token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", any),
        rule(Kind::Password, "password in a web address", r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s/@]{3,})@", real),
        rule(
            Kind::Password,
            "password",
            r#"(?i)\b[\w-]*(?:password|passwd|secret|api_?key|access_?key|auth_?token)["']?\s*[:=]\s*["']?([^\s"',;]{6,})"#,
            real,
        ),
        rule(Kind::Card, "card number", r"\b\d(?:[ -]?\d){12,18}\b", card),
        rule(Kind::Iban, "bank account", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", iban),
        rule(
            Kind::Email,
            "email address",
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b",
            any,
        ),
        rule(Kind::Phone, "phone number", r"\+\d{1,3}[ ()/-]{0,2}\d(?:[ ()/-]{0,2}\d){6,11}\b", any),
    ]
});

/// Find everything, in order and without overlaps. Where two rules match, the earlier rule wins.
pub fn find(text: &str) -> Vec<Finding> {
    let mut found: Vec<Finding> = Vec::new();
    for rule in RULES.iter() {
        for groups in rule.pattern.captures_iter(text) {
            let Some(hit) = groups.get(1).or_else(|| groups.get(0)) else { continue };
            let free = found.iter().all(|f| hit.end() <= f.start || hit.start() >= f.end);
            if free && (rule.check)(hit.as_str()) {
                found.push(Finding { kind: rule.kind, what: rule.what, start: hit.start(), end: hit.end() });
            }
        }
    }
    found.sort_by_key(|f| f.start);
    found
}

/// Real keys look random. "sk-this-is-an-example-value" does not.
fn varied(text: &str) -> bool {
    let mut counts = [0u32; 256];
    text.bytes().for_each(|b| counts[b as usize] += 1);
    let n = text.len() as f64;
    let entropy: f64 = counts.iter().filter(|c| **c > 0).map(|&c| f64::from(c) / n).map(|p| -p * p.log2()).sum();
    entropy > 3.5 && text.bytes().any(|b| b.is_ascii_digit())
}

/// Skip values that only point to a secret, such as ${DB_PASSWORD}, and obvious stand-ins.
fn real(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let points_elsewhere = ["$", "<", "{", "%", "os.", "env.", "process.", "getenv", "config."];
    let stand_ins =
        ["example", "changeme", "change-me", "placeholder", "your_", "your-", "xxxx", "****", "...", "redacted"];
    !points_elsewhere.iter().any(|p| low.starts_with(p))
        && !stand_ins.iter().any(|p| low.contains(p))
        && !matches!(
            low.trim_end_matches([')', ';']),
            "string" | "secret" | "password" | "required" | "undefined" | "boolean"
        )
}

/// Payment cards: the first digits and the length must belong together, and the Luhn checksum must be right.
fn card(text: &str) -> bool {
    let digits: Vec<u32> = text.chars().filter_map(|c| c.to_digit(10)).collect();
    let sum: u32 =
        digits.iter().rev().enumerate().map(|(i, &d)| if i % 2 == 0 { d } else { d * 2 / 10 + d * 2 % 10 }).sum();
    let known = match (digits[0], digits[1], digits.len()) {
        (3, 4 | 7, 15) => true,                  // American Express
        (3, 0 | 5 | 6 | 8 | 9, 14..=19) => true, // Diners Club, JCB
        (2 | 5, _, 16) => true,                  // Mastercard
        (4, _, 13 | 16 | 19) => true,            // Visa
        (6, _, 16..=19) => true,                 // Discover, Maestro, UnionPay
        _ => false,
    };
    known && sum % 10 == 0
}

/// The mod 97 checksum that every IBAN passes.
fn iban(text: &str) -> bool {
    let plain: Vec<u8> = text.bytes().filter(|b| *b != b' ').collect();
    if !(15..=34).contains(&plain.len()) {
        return false;
    }
    let rest = plain[4..].iter().chain(&plain[..4]).fold(0u32, |rest, &b| match b {
        b'0'..=b'9' => (rest * 10 + u32::from(b - b'0')) % 97,
        _ => (rest * 100 + u32::from(b - b'A') + 10) % 97,
    });
    rest == 1
}
