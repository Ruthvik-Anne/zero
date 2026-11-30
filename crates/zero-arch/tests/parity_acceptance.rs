//! T-PUB-18 enforcement: every deferred or out-of-scope Part 1/2/8 item must
//! be accepted in `docs/parity-acceptance.md` with the owner and the date, and
//! the ledger may not name an unknown item. Partial rows are deliberately NOT
//! accepted; they stay open and carry named follow-up tasks in `tasks.md`.
//!
//! One command: `cargo test -p zero-arch --test parity_acceptance`.

use std::collections::BTreeSet;
use std::path::Path;

use zero_arch::parity::{load_parity, ParityData, State};

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn data() -> ParityData {
    let text = std::fs::read_to_string(root().join("crates/zero-arch/data/parity.json"))
        .expect("read crates/zero-arch/data/parity.json");
    load_parity(&text).expect("parse parity.json")
}

fn ledger() -> String {
    std::fs::read_to_string(root().join("docs/parity-acceptance.md"))
        .expect("read docs/parity-acceptance.md")
}

const OWNER: &str = "Ruthvik-Anne";
const DATE: &str = "2026-11-30";

#[test]
fn every_deferred_and_out_of_scope_item_is_accepted_with_an_owner_and_date() {
    let data = data();
    let ledger = ledger();
    let mut missing = Vec::new();
    let mut undated = Vec::new();
    for item in &data.items {
        if !matches!(item.state, State::Deferred | State::OutOfScope) {
            continue;
        }
        let row = format!("| `{}` |", item.id);
        let Some(line) = ledger
            .lines()
            .find(|line| line.starts_with(&row))
            .or_else(|| {
                ledger
                    .lines()
                    .find(|line| line.contains(&format!("`{}`", item.id)) && line.starts_with('|'))
            })
        else {
            missing.push(item.id.clone());
            continue;
        };
        if !line.contains(DATE) || !line.contains(OWNER) {
            undated.push(item.id.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "deferred/out-of-scope items missing from docs/parity-acceptance.md: {missing:?} — \
         accept the row with the owner and date, or move the item back to Partial in parity.json"
    );
    assert!(
        undated.is_empty(),
        "ledger rows without the acceptance owner `{OWNER}` and date `{DATE}`: {undated:?}"
    );
}

#[test]
fn the_ledger_names_no_unknown_item() {
    let data = data();
    let known: BTreeSet<&str> = data
        .items
        .iter()
        .filter(|item| matches!(item.state, State::Deferred | State::OutOfScope))
        .map(|item| item.id.as_str())
        .collect();
    let mut unknown = Vec::new();
    for line in ledger().lines() {
        if !line.starts_with('|') || line.starts_with("| ID") || line.starts_with("|---") {
            continue;
        }
        let Some((id, rest)) = line
            .strip_prefix("| `")
            .and_then(|rest| rest.split_once("``"))
        else {
            continue;
        };
        if !known.contains(id) {
            unknown.push(id.to_string());
            continue;
        }
        // A ledger row may only accept a deferred/out-of-scope item; a
        // partial or implemented item appearing here would silently widen the
        // acceptance policy.
        if rest.trim_start().starts_with("Partial") || rest.trim_start().starts_with("Implemented")
        {
            unknown.push(format!("{id} (not a deferred/out-of-scope row)"));
        }
    }
    assert!(
        unknown.is_empty(),
        "docs/parity-acceptance.md names items that are not accepted rows: {unknown:?}"
    );
}

#[test]
fn partial_items_are_not_blanket_accepted() {
    // The 2026-11-30 decision accepts only deferred/out-of-scope rows; the
    // partial ones stay open with named follow-ups. This test fails if a
    // partial row is quietly accepted instead of being tracked in tasks.md.
    let data = data();
    let ledger = ledger();
    for item in &data.items {
        if item.state != State::Partial {
            continue;
        }
        let accepted = ledger
            .lines()
            .any(|line| line.starts_with("| `") && line.contains(&format!("`{}`", item.id)));
        assert!(
            !accepted,
            "partial item `{}` appears in the acceptance ledger; partial rows stay open (tasks.md M12)",
            item.id
        );
    }
}
