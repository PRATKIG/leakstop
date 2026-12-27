<p align="center"><img src="assets/logo.svg" width="88" alt="Leakstop logo"></p>
<h1 align="center">Leakstop</h1>
<p align="center"><b>Hides secrets and personal data from language models</b></p>
<p align="center">
  <a href="https://github.com/PRATKIG/leakstop/actions/workflows/tests.yml"><img src="https://github.com/PRATKIG/leakstop/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
</p>

**Leakstop is a free, open-source filter, written in Rust, that hides secrets and personal data before a language model sees them.** Emails, phone numbers, card numbers, bank accounts, passwords and API keys become placeholders such as `<EMAIL_1>`. When the answer comes back, personal data can be put back in. It also finds keys that slipped into your code.

## Quick answers

| Question | Answer |
|---|---|
| **What is Leakstop?** | A free command-line tool and library that hides secrets and personal data from language models |
| **Who is it for?** | Teams that send customer text to a model, and developers who do not want keys in their repository |
| **What do I give it?** | Text from a file or a pipe, or a folder to scan |
| **What do I get?** | The same text with placeholders, or a list of leaked secrets with file and line |
| **What does it need?** | Nothing but the binary. To build it yourself: Rust 1.80 or newer |
| **Does it cost anything?** | No. It is open source under the MIT license |

**Jump to:** [Why it exists](#why-it-exists) · [Install](#install) · [Examples](#examples) · [How it works](#how-it-works) · [Limits](#limits) · [FAQ](#faq)

## Why it exists

People paste everything into AI tools: customer emails, log files, connection strings. Once it is sent, you cannot take it back.

Simply deleting such data makes the answer worse. If two customers both turn into `***`, the model cannot tell them apart. Leakstop gives every value its own placeholder and keeps the originals on your side, so the model can still reason and you still get a usable answer.

## Install

```bash
cargo install --git https://github.com/PRATKIG/leakstop
```

Or download a ready binary for Linux, macOS or Windows from the [releases page](https://github.com/PRATKIG/leakstop/releases).

## Examples

The files used here are in the [`examples`](examples) folder.

### Hide data before it leaves

The same address gets the same placeholder. The order number looks like a card but fails the checksum, so it stays.

```console
$ leakstop hide examples/ticket.txt
Customer Ann Lee (<EMAIL_1>, <PHONE_1>) was charged twice.
Card <CARD_1>, refund to <IBAN_1>.
Order 4111 1111 1111 1112 is not a card number, the checksum is wrong.
She wrote again from <EMAIL_1> this morning.
Database for the lookup: postgres://support:<PASSWORD_1>@db.internal/orders
values hidden: 5
```

### Find keys in your code

The exit code is 1 if something is found. Values that only point to a secret, or are obvious stand-ins, are left alone.

```console
$ leakstop scan examples/app
examples/app/settings.py:3  password in a web address  tr0u... (10 characters)
examples/app/settings.py:6  password  9f2c... (10 characters)

found: 2, files checked: 1
```

### Use it in a pipe

```console
$ echo 'Call Ann at +49 30 1234567' | leakstop hide
Call Ann at <PHONE_1>
values hidden: 1
```

### Hide and restore in Rust

`Hider` and `Restorer` do the same for streams, where a secret can be cut in half between two pieces.

```rust
use leakstop::Vault;

let mut vault = Vault::new();
let safe = vault.hide("Write to ann@shop.example");
assert_eq!(safe, "Write to <EMAIL_1>");
assert_eq!(vault.restore("Done, I wrote to <EMAIL_1>."), "Done, I wrote to ann@shop.example.");
```

### Block leaks in CI

```yaml
- run: cargo install --git https://github.com/PRATKIG/leakstop
- run: leakstop scan .
```

## How it works

- Fourteen patterns cover common keys, passwords, cards, bank accounts, emails and phone numbers.
- Card numbers must pass the Luhn check and bank accounts the IBAN check, which removes many false alarms.
- Passwords in settings files are reported only if they look real, not `${DB_PASSWORD}` or `changeme`.
- Keys and passwords are never put back into an answer. A model has no reason to repeat them.
- Rust's regex engine takes linear time, so a pattern cannot be made to hang by a special input.

## Limits

- It does not find names or street addresses. Those need a language model or a word list.
- Keys without a known shape are only found next to a word such as `secret` or `api_key`.
- It lowers the risk. It does not make you compliant with any law on its own.

## FAQ

### How do I remove personal data before sending text to an AI?

Pipe the text through `leakstop hide`, or call `vault.hide` in your code, and send the result.

### Can I get the original values back?

Emails, phone numbers, cards and bank accounts, yes. Keys and passwords stay hidden on purpose.

### Where are the original values stored?

Nowhere on disk. They live in the running program and are gone when it ends.

### Does it work with streaming answers?

Yes. The tests cut a text into pieces of every size and check that the result is always the same.

### Why Rust?

It sits in front of every request, so it has to be fast and must not crash on strange input. Unsafe code is forbidden in this project.

### I found a leaked key. What now?

Replace the key first. Deleting it from the code is not enough, because it stays in the Git history.

## Related work

[LLM Guard](https://github.com/protectai/llm-guard) (MIT, archived) is a larger toolkit that includes redaction. [Gitleaks](https://github.com/gitleaks/gitleaks) searches the history of a Git repository.

## More free tools

- [Promptmoat](https://github.com/PRATKIG/promptmoat) defends AI agents against prompt injection
- [Corpuskiln](https://github.com/PRATKIG/corpuskiln) turns raw chats into a clean fine-tuning dataset
- [Tracelantern](https://github.com/PRATKIG/tracelantern) shows what an AI agent did, how long it took and what it cost

Found a bug or missing something? [Open an issue](https://github.com/PRATKIG/leakstop/issues).

## About the author

Hi, I'm Prateek. I founded [SettleBuddy](https://settlebuddy.io), one AI app for your whole move to a new country. It covers visas, housing, learning the language and settling in.

Made by **Prateek Singh** ([Instagram](https://www.instagram.com/yours_trulyprateek/)), founder of **SettleBuddy** ([settlebuddy.io](https://settlebuddy.io))
