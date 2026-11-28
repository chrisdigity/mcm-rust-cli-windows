// Copyright (c) 2026 Adequate Systems HK Limited
// Licensed under the Mochimo Cryptocurrency Engine License Agreement 1.0; see LICENSE.md.

//! `rename`: give an account a display name, or remove it.
//!
//! # Outside `Wallet`
//!
//! Like `add` and `restore`, this command holds a mutable store and so never
//! names a `Wallet` (invariants.rs's CLI containment scan checks this): it
//! writes the meta section through the keystore's typed accessors and asks
//! no node, so it works offline and air-gapped. The meta section never
//! overlaps a record's bytes, so a rename rewrites no record; the commit is
//! an ordinary one, with the generation advanced and the nonce derived from
//! it.
//!
//! # What it refuses
//!
//! A tag the store does not hold (`Error::NoSuchAccount`), and a name the
//! key registry's rules refuse: not UTF-8, a NUL, a control byte, empty, or
//! over 128 bytes (`Error::InvalidDisplayName`, or `Error::Range` for the
//! length, which the registry declares). Removal is `--clear`, never an
//! empty name: an account with no name is identified by its tag alone.

use crate::addr::Tag;
use crate::keystore::{Keystore, Medium};
use crate::Result;

/// The display names one listing shows, keyed by tag.
///
/// A newtype over the map, so a decision can carry the names without
/// carrying `String` (`the_decision_layer_carries_no_prose` forbids the type
/// name in `cli/outcome.rs`): the names are operator data, the way an
/// address is, and not rendered prose.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Names {
    by_tag: std::collections::BTreeMap<Tag, String>,
}

impl Names {
    /// The names read from a store's meta section, keyed by tag.
    pub fn from_map(by_tag: std::collections::BTreeMap<Tag, String>) -> Names {
        Names { by_tag }
    }

    /// The name stored for `tag`, if it has one.
    pub fn get(&self, tag: &Tag) -> Option<&str> {
        self.by_tag.get(tag).map(String::as_str)
    }
}

/// What `rename` did. Holds no key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renamed {
    /// The account's tag, as every later command addresses it.
    pub tag: Tag,
    /// The name now stored, `None` when the command cleared it.
    pub name: Option<String>,
}

/// Set or clear the display name of the account under `tag`, durably.
///
/// `None` clears: the account then returns to being identified by its tag
/// alone. Clearing an account that has no name commits the removal anyway,
/// because a metadata edit is an ordinary commit and the resulting state is
/// the same.
///
/// # Errors
///
/// `crate::Error::NoSuchAccount` for a tag the store does not hold; the
/// display-name refusals for a name the registry's rules refuse; the
/// store's other refusals for a store that cannot be written.
pub fn rename<M: Medium>(store: &mut Keystore<M>, tag: &Tag, name: Option<&str>) -> Result<Renamed> {
    match name {
        Some(name) => {
            let _durable = store.set_display_name(tag, name.as_bytes())?;
            Ok(Renamed {
                tag: *tag,
                name: Some(name.to_owned()),
            })
        }
        None => {
            let _durable = store.clear_display_name(tag)?;
            Ok(Renamed { tag: *tag, name: None })
        }
    }
}

/// Why a name argument was refused before the store was opened: it broke the
/// registry's rules. The typed accessor refuses the same cases; this early
/// copy exists so a command refuses before it asks for a password or shows a
/// phrase, the way `create` refuses an occupied directory before either.
///
/// # Errors
///
/// The display-name refusals, exactly as [`Keystore::set_display_name`]
/// reports them.
pub fn check_name(name: &str) -> Result<()> {
    let _ = crate::keystore::validate_display_name(name.as_bytes())?;
    Ok(())
}
