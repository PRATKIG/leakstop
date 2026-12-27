//! Swap secrets for placeholders, and swap them back in the answer.

use crate::find::{find, Kind};
use std::collections::HashMap;

/// Remembers what every placeholder stands for. It lives in memory only.
#[derive(Default)]
pub struct Vault {
    by_value: HashMap<String, String>,
    by_name: HashMap<String, (Kind, String)>,
    counts: HashMap<Kind, usize>,
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace everything that was found. The same value always gets the same placeholder, so the model can
    /// still tell two people apart.
    pub fn hide(&mut self, text: &str) -> String {
        let (mut out, mut at) = (String::with_capacity(text.len()), 0);
        for f in find(text) {
            out.push_str(&text[at..f.start]);
            let name = self.name(f.kind, &text[f.start..f.end], text);
            out.push_str(&name);
            at = f.end;
        }
        out.push_str(&text[at..]);
        out
    }

    fn name(&mut self, kind: Kind, value: &str, text: &str) -> String {
        if let Some(name) = self.by_value.get(value) {
            return name.clone();
        }
        let count = self.counts.entry(kind).or_default();
        let name = loop {
            *count += 1;
            let name = format!("<{}_{}>", kind.label(), count);
            if !text.contains(&name) {
                break name; // the text could already contain something that looks like a placeholder
            }
        };
        self.by_value.insert(value.to_owned(), name.clone());
        self.by_name.insert(name.clone(), (kind, value.to_owned()));
        name
    }

    /// Put personal data back into an answer. Keys and passwords stay hidden: a model has no reason to repeat them.
    pub fn restore(&self, text: &str) -> String {
        let (mut out, mut rest) = (String::with_capacity(text.len()), text);
        while let Some(open) = rest.find('<') {
            out.push_str(&rest[..open]);
            rest = &rest[open..];
            let end = rest.find('>').map_or(rest.len(), |i| i + 1);
            match self.by_name.get(&rest[..end]) {
                Some((kind, value)) if !kind.is_secret() => {
                    out.push_str(value);
                    rest = &rest[end..];
                }
                _ => {
                    out.push('<');
                    rest = &rest[1..];
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// The length of the longest placeholder, which a streaming reader has to wait for.
    pub(crate) fn longest(&self) -> usize {
        self.by_name.keys().map(String::len).max().unwrap_or(0)
    }

    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}
