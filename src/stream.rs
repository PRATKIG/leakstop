//! The same for text that arrives in small pieces. A secret may be cut in half between two of them.

use crate::vault::Vault;

/// Hides secrets in a stream. Text is held back until the end of its line, because a line break ends every
/// pattern except a private key, which is held back until its last line.
pub struct Hider<'a> {
    vault: &'a mut Vault,
    held: String,
}

impl<'a> Hider<'a> {
    pub fn new(vault: &'a mut Vault) -> Self {
        Self { vault, held: String::new() }
    }

    /// Add a piece and get back what is safe to pass on.
    pub fn push(&mut self, piece: &str) -> String {
        self.held.push_str(piece);
        let mut end = self.held.rfind('\n').map_or(0, |i| i + 1);
        if let Some(start) = self.held.rfind("-----BEGIN ") {
            if !self.held[start..end.max(start)].contains("-----END ") {
                end = end.min(self.held[..start].rfind('\n').map_or(0, |i| i + 1));
            }
        }
        let ready: String = self.held.drain(..end).collect();
        self.vault.hide(&ready)
    }

    /// Get the rest once the stream is over.
    pub fn finish(self) -> String {
        self.vault.hide(&self.held)
    }
}

/// Puts personal data back into a streamed answer. It only waits while a placeholder may be half there.
pub struct Restorer<'a> {
    vault: &'a Vault,
    held: String,
}

impl<'a> Restorer<'a> {
    pub fn new(vault: &'a Vault) -> Self {
        Self { vault, held: String::new() }
    }

    pub fn push(&mut self, piece: &str) -> String {
        self.held.push_str(piece);
        let open = self.held.rfind('<').filter(|&i| {
            let tail = &self.held[i..];
            !tail.contains('>') && tail.len() < self.vault.longest()
        });
        let ready: String = self.held.drain(..open.unwrap_or(self.held.len())).collect();
        self.vault.restore(&ready)
    }

    pub fn finish(self) -> String {
        self.vault.restore(&self.held)
    }
}
