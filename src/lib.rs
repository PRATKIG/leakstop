//! Finds API keys and personal data in text, and hides them before a language model sees them.
//!
//! ```
//! use leakstop::Vault;
//!
//! let mut vault = Vault::new();
//! let safe = vault.hide("Write to ann@shop.example");
//! assert_eq!(safe, "Write to <EMAIL_1>");
//! assert_eq!(vault.restore("Done, I wrote to <EMAIL_1>."), "Done, I wrote to ann@shop.example.");
//! ```

mod find;
mod stream;
mod vault;

pub use find::{find, Finding, Kind};
pub use stream::{Hider, Restorer};
pub use vault::Vault;
