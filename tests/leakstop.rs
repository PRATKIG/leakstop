use leakstop::{find, Hider, Restorer, Vault};

// Written in two halves so that no scanner, this one included, mistakes the test data for real keys.
fn keys() -> Vec<(String, &'static str)> {
    let body = "a8Kd03mZpQ7sT1vXw5Yb9CeF2gHj4LnR6uVx";
    vec![
        (format!("AKIA{}", "Z7Q2MNB4XKCD5TRE"), "AWS access key"),
        (format!("gh{}_{body}", "p"), "GitHub token"),
        (format!("s{}-proj-{body}", "k"), "API key"),
        (format!("AI{}{}", "za", &body[..35]), "Google API key"),
        (format!("xo{}-123456789012-{body}", "xb"), "Slack token"),
        (format!("sk{}{body}", "_live_"), "Stripe key"),
        (format!("ey{0}{body}.ey{0}{body}.{body}", "J"), "web token"),
        (format!("-----BEGIN {0}-----\n{body}\n-----END {0}-----", "RSA PRIVATE KEY"), "private key"),
    ]
}

fn kinds(text: &str) -> Vec<&'static str> {
    find(text).iter().map(|f| f.what).collect()
}

#[test]
fn finds_every_kind_of_key() {
    for (key, what) in keys() {
        let text = format!("before {key} after");
        let found = find(&text);
        assert_eq!(found.len(), 1, "{text}");
        assert_eq!((found[0].what, &text[found[0].start..found[0].end]), (what, key.as_str()));
    }
}

#[test]
fn finds_personal_data() {
    for (text, what) in [
        ("mail ann.lee+tea@mail.shop.example now", "email address"),
        ("card 4111 1111 1111 1111 ok", "card number"),
        ("card 3782-822463-10005", "card number"),
        ("pay to DE89 3704 0044 0532 0130 00.", "bank account"),
        ("GB82WEST12345698765432", "bank account"),
        ("call +49 (30) 123-4567", "phone number"),
        ("postgres://app:hunter22x@db/prod", "password in a web address"),
        ("DB_PASSWORD='tr0ub4dor&3'", "password"),
        ("\"api_key\": \"k9f8d7s6a5\"", "password"),
    ] {
        assert_eq!(kinds(text), [what], "{text}");
    }
}

#[test]
fn leaves_look_alikes_alone() {
    for text in [
        "order 4111 1111 1111 1112",
        "0000 0000 0000 0000",
        "DE89 3704 0044 0532 0130 01",
        "password = os.environ['DB_PASSWORD']",
        "password: ${DB_PASSWORD}",
        "api_key=your_key_here",
        "password: string",
        "sk-this-is-only-an-example-value",
        "commit 3f786850e387550fdab836ed7e6dc881de23001b",
        "version 1.2.3, 2026-12-27 10:20:30",
        "the secret of good tea is time",
        "https://example.com/a:b",
        "user@localhost",
    ] {
        assert_eq!(kinds(text), Vec::<&str>::new(), "{text}");
    }
}

#[test]
fn only_the_password_is_hidden_not_the_line() {
    let mut vault = Vault::new();
    assert_eq!(vault.hide("db: postgres://app:hunter22x@db/prod"), "db: postgres://app:<PASSWORD_1>@db/prod");
}

#[test]
fn same_value_same_placeholder() {
    let mut vault = Vault::new();
    assert_eq!(vault.hide("a@x.org b@x.org a@x.org"), "<EMAIL_1> <EMAIL_2> <EMAIL_1>");
    assert_eq!(vault.hide("again b@x.org"), "again <EMAIL_2>");
    assert_eq!(vault.restore("<EMAIL_2>, <EMAIL_9> < <EMAIL_1>"), "b@x.org, <EMAIL_9> < a@x.org");
}

#[test]
fn placeholders_already_in_the_text_are_not_reused() {
    let mut vault = Vault::new();
    let safe = vault.hide("<EMAIL_1> is a placeholder, a@x.org is not");
    assert_eq!(safe, "<EMAIL_1> is a placeholder, <EMAIL_2> is not");
}

#[test]
fn keys_never_come_back() {
    let mut vault = Vault::new();
    let key = &keys()[1].0;
    let safe = vault.hide(&format!("use {key}"));
    assert_eq!(safe, "use <KEY_1>");
    assert_eq!(vault.restore(&safe), "use <KEY_1>");
}

#[test]
fn streams_give_the_same_result_however_they_are_cut() {
    let (rsa, _) = keys().pop().unwrap();
    let text = format!("Hi Ünal,\nwrite to ann@shop.example or call +49 30 1234567.\n{rsa}\nBye 🍵 <b> a@x.org");
    let whole = Vault::new().hide(&text);
    assert!(!whole.contains("ann@") && !whole.contains("PRIVATE"));
    let chars: Vec<char> = text.chars().collect();
    for size in 1..chars.len() {
        let mut vault = Vault::new();
        let mut hider = Hider::new(&mut vault);
        let mut out = String::new();
        for piece in chars.chunks(size) {
            out += &hider.push(&piece.iter().collect::<String>());
        }
        out += &hider.finish();
        assert_eq!(out, whole, "pieces of {size}");

        let mut restorer = Restorer::new(&vault);
        let mut back = String::new();
        for piece in whole.chars().collect::<Vec<_>>().chunks(size) {
            back += &restorer.push(&piece.iter().collect::<String>());
        }
        back += &restorer.finish();
        assert_eq!(back, vault.restore(&whole), "pieces of {size}");
    }
}

#[test]
fn restoring_does_not_hold_text_back_for_long() {
    let mut vault = Vault::new();
    vault.hide("a@x.org");
    let mut restorer = Restorer::new(&vault);
    assert_eq!(restorer.push("so 1 <"), "so 1 ");
    assert_eq!(restorer.push(" 2 a"), "");
    assert_eq!(restorer.push("nd 3"), "< 2 and 3"); // too long for a placeholder, so let it go
    assert_eq!(restorer.push(" < 4"), " ");
    assert_eq!(restorer.finish(), "< 4");
}
