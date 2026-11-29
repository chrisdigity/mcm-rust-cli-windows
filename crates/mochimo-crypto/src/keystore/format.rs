// Copyright (c) 2026 Adequate Systems HK Limited
// Licensed under the Mochimo Cryptocurrency Engine License Agreement 1.0; see LICENSE.md.

//! The keystore snapshot format: one whole-state image, little-endian,
//! fixed-width, canonical and encrypted at rest.
//!
//! # Layout (all integers little-endian)
//!
//! ```text
//! PLAINTEXT HEADER, 51 bytes, all of it the AEAD's associated data (AAD):
//!   magic[8] = "MCMKSTOR" | version u16 = 5 | kdf_id u8 = 1 (Argon2id v1.3)
//!   | m_cost_kib u32 | t_cost u32 | p_cost u32 | salt[16] | nonce[12]
//!
//! CIPHERTEXT, 45 + 195*count bytes plus the meta section (ChaCha20 is a
//! stream cipher, so the ciphertext is as long as the plaintext):
//!   generation u64 | count u32 | master_present u8 | master[32]
//!     (zero when master_present == 0)
//!   records[count], sorted by tag ascending, no duplicates, 195 bytes each
//!   (178 in version 3, which is also read):
//!     tag[20] | kind u8 (0 derived / 1 imported / 2 SDK)
//!     | body[32]  (derived: account_index u32 then 28 zero bytes;
//!                  imported, SDK: the root)
//!     | first[64] (imported: the first key's public seed and hash-address
//!                  image; derived, SDK: zero)
//!     | stream[20] (hash of the rotation-0 public key: the key stream's
//!                   public identity)
//!     | wots_index u32
//!     | flags u8        bit 0 reservation open, bit 1 settled block
//!                      retained, bit 2 archived (version 3 and 4 read the
//!                      byte as a state: 0 none / 1 reserved / 2 settled,
//!                      retained; 2 is refused in version 3)
//!     | spent_index u32 | digest[32]
//!     | figures u8      0 not recorded / 1 recorded
//!     | reserved_balance u64 | blk_to_live u64
//!       (every field after wots_index is zero when bits 0 and 1 are both
//!        clear; the two u64 are zero when figures == 0; spent_index + 1 ==
//!        wots_index when a block is occupied. Normal values are 0b000,
//!        0b001, 0b010, 0b100, 0b101 and 0b110; 0b011 and 0b111 claim both
//!        blocks, and any bit above bit 2 is undefined -- each locks its
//!        account alone. Byte values 0, 1 and 2 mean what
//!        they meant in version 4, so older records upgrade
//!        byte-identically)
//!   meta section, version 5 only, omitted when empty: a metadata-free
//!   version-5 body is 45 + 195*count bytes, exactly a version-4 body.
//!     meta_count u16
//!     repeated meta_count times, sorted by tag ascending:
//!       tag[20] | entry_count u16
//!       repeated entry_count times, every standard id ascending, then
//!       every custom name byte-ascending:
//!         standard: key u16 (0x0001..=0xFEFF)
//!                 | value_len u16 | value[value_len]
//!         custom:   key u16 = 0xFF00 + name length
//!                 | name[name length] (printable ASCII 0x21..=0x7E)
//!                 | value_len u16 | value[value_len]
//!     Every entry self-delimits from its key bytes, so an unknown anything
//!     is preserved verbatim on every rewrite. A tag here with no record
//!     above it is orphaned metadata; it is preserved the same way.
//!
//! AEAD TAG, 16 bytes: Poly1305 over the ciphertext with the header as AAD.
//! (Not a record's `tag[20]`, which is an account identifier.)
//! ```
//!
//! `HEADER_LEN`, `BODY_HEADER_LEN`, `RECORD_LEN` and `TRAILER_LEN` are the
//! four sizes above and `image_len` is the closed formula;
//! `known_answer_image_for_two_accounts` asserts the decomposition.
//! `MIN_IMAGE_LEN` and `MAX_IMAGE_LEN` bound the lengths `read_header`
//! admits.
//!
//! # Plaintext, ciphertext and the tag
//!
//! `generation`, `count` and the master seed are encrypted, so a stolen file
//! does not reveal how many accounts a wallet holds or how often it has been
//! written. The header holds only what a reader needs before it can decrypt:
//! the KDF's identity and parameters, the salt and the nonce. As AAD they are
//! authenticated, so rewriting `m_cost` down to make guessing cheap derives a
//! different key and the tag fails. `read_header` bounds `m_cost`, `t_cost`
//! and `p_cost` before anything allocates or derives, because the tag can be
//! checked only after the derivation those fields describe.
//!
//! The tag detects changes by anyone without the key. It is not rollback
//! protection: an older valid snapshot copied back verifies under the same
//! password, because the salt does not change across rewrites.
//!
//! A flipped bit, a truncated file, a forged header field and a wrong
//! password all produce one `WrongPassword`, before any record byte is read.
//! Distinguishing damage from a wrong password would be a decryption oracle.
//!
//! # Versions
//!
//! * **Version 5** is written and read. It reinterprets the record's state
//!   byte as a flags byte -- bits 0 and 1 keep the reservation meanings,
//!   bit 2 is archived -- and adds the meta section, encrypted like the
//!   records. Byte values 0, 1 and 2 mean what they meant in version 4, so
//!   a version-4 record upgrades byte-identically. Version 5 also reads
//!   under the refusal taxonomy: a meaning failure locks its account, and
//!   decoration without meaning is normalized on the next rewrite.
//! * **Version 4** is read, as written before version 5, with its shipped
//!   whole-file strictness and no meta section; its body is exactly
//!   `45 + 195*count` bytes. `open` never rewrites the file; the next
//!   `commit` seals version 5 under the next generation, so the nonce is
//!   fresh, and `Keystore::upgraded_from` reports the upgrade. Older
//!   builds then refuse the file as a newer version.
//! * **Version 3** is read, with 178-byte records and reservation figures
//!   declared absent (`figures: None`); nothing else is reinterpreted. Its
//!   next commit crosses both versions at once, 3 -> 5, reported the same
//!   way.
//! * **Versions 1 and 2** are refused with `UnsupportedVersion`, not
//!   upgraded. A v1 file lacks the first-key components and stream identity
//!   an upgrade would need; a v2 file lacks the master seed, which only the
//!   recovery phrase can supply. Migration is `create --from-phrase` into a
//!   fresh directory.
//!
//! An unknown KDF id is also `UnsupportedVersion`, not a decryption
//! refusal.
//!
//! # The meta key registry
//!
//! A meta entry's key is either a standard id, `0x0001..=0xFEFF`, governed
//! by the registry below, or a custom string key: `0xFF00` plus the name's
//! length, with the name inline as printable ASCII (`0x21..=0x7E`), 1..=255
//! bytes, case-sensitive. The custom space needs no coordination with this
//! repository, no documentation PR and no version bump, ever; its values are
//! opaque bytes bounded by the section cap, its validation is the owner's
//! problem, and collisions inside it are the users' coordination problem.
//! The registry is documented in `docs/specification.md` and mirrored here;
//! an id is claimed by a PR that updates both, and review is the collision
//! guard. Founding rule: behavior-gating state lives in the record,
//! presentation state lives in meta. Keys never bump the format version;
//! entry frame shapes, record geometry and header changes do.
//!
//! | key | assigned to | value |
//! | --- | --- | --- |
//! | 1 | display name | strict UTF-8, no NUL, no C0/C1 control byte, no
//!   trimming, 1..=128 bytes, empty refused; the cap is this registry's |
//!
//! A key this build does not know is preserved verbatim on every rewrite
//! and readable by any caller; standard keys are written only through their
//! typed accessors, so their validation cannot be bypassed. The whole meta
//! section is capped at [`MAX_META_SECTION_LEN`] (64 KiB), checked during
//! parse and encode as `Range`.
//!
//! A reservation's signed transaction is not stored: WOTS+ signing is
//! deterministic, so it can be rebuilt from the store, the key and the wire
//! inputs.
//!
//! # Canonical encoding
//!
//! Fixed widths make the image length a closed formula of `count`, so the
//! parser bounds every read before it happens and never indexes. Zero
//! padding, zero absent fields and tag order are enforced, so one state has
//! exactly one image. Entropy (the salt and the nonce seed) enters only as
//! parameters, so the image is deterministic for fixed entropy and tests can
//! pin its bytes.
//!
//! # Order of checks
//!
//! The version is read and dispatched before the KDF runs or the tag is
//! checked, so an unsupported file reports `UnsupportedVersion` rather than
//! `WrongPassword`, without paying for Argon2
//! (`an_older_format_reports_unsupported_version_before_anything_else`).
//! `count` is bounded before any allocation. Checks after `crypt::open` run
//! on authenticated bytes and catch writer bugs, keeping the format
//! canonical. The refusals then follow one taxonomy: a failed tag check is
//! the one answer `WrongPassword` gives, and it refuses the whole wallet;
//! authenticated bytes that cannot be parsed structurally are `Malformed`,
//! which carries an offset and never a byte (I6) and refuses the whole
//! file; bounds and caps are `Range`; and a per-account meaning failure --
//! an unknown kind, an undefined flags state, a violated spent-index
//! relation, a figures byte outside 0 and 1 -- is `UnexpectedState`, which
//! locks that account alone: no record-changing operation, read-only paths
//! and metadata writes still work, the record's bytes ride every rewrite
//! verbatim, and the rollback walk repairs it. Decoration without meaning
//! (nonzero absent fields, a figures block with no open reservation,
//! records out of tag order) is tolerated on open, reported, and zeroed or
//! rebuilt by the next rewrite. Code outside `#[cfg(test)]` contains no
//! panicking construct.
//!
//! The sealed path uses the pure-Rust `argon2` and `chacha20poly1305`
//! crates, so a plaintext image never passes through C; see `super::crypt`.

use core::fmt;
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::account::{Account, AccountKind, AccountRecord, KeyMaterial, StreamId, WotsIndex, FIRST_KEY_LEN};
use crate::addr::Tag;
use super::crypt::{self, Kdf};
use crate::consts::{ADDR_TAG_LEN, SEED_LEN};
use crate::error::{Error, Result};
use crate::secret::Secret;

pub(crate) const MAGIC: [u8; 8] = *b"MCMKSTOR";
/// The version this build writes, and the newest it reads. It also reads
/// [`V3_VERSION`] and [`V4_VERSION`].
pub(crate) const VERSION: u16 = 5;
/// The version this build reads but no longer writes: the record geometry
/// of [`VERSION`] without the meta section. The store's next commit, never
/// `open`, re-seals it as [`VERSION`].
pub(crate) const V4_VERSION: u16 = 4;
/// The oldest version this build reads. A version-3 image uses the same
/// key derivation, AEAD and header offsets, with 178-byte records and no
/// reservation figures. The store's next commit, never `open`, re-seals it
/// as [`VERSION`].
pub(crate) const V3_VERSION: u16 = 3;
/// The plaintext header, all of it also the AEAD's additional authenticated
/// data: `magic[8] | version u16 | kdf_id u8 | m_cost u32 | t_cost u32 |
/// p_cost u32 | salt[16] | nonce[12]`.
///
/// It is plaintext because a reader needs every field to derive the key. It
/// is authenticated so that rewriting a field, for example lowering `m_cost`,
/// derives a different key and the tag fails.
pub(crate) const HEADER_LEN: usize =
    8 + 2 + 1 + 4 + 4 + 4 + crypt::SALT_LEN + crypt::NONCE_LEN;
/// `generation u64 | count u32 | master_present u8 | master[32]`, inside the
/// ciphertext. When `master_present` is 0 the 32 bytes must be zero.
pub(crate) const BODY_HEADER_LEN: usize = 8 + 4 + 1 + SEED_LEN;
/// The version-4 record: version 3's 178 bytes in v3's order, then
/// `figures u8 | reserved_balance u64 | blk_to_live u64`.
///
/// The v3 prefix is kept on one line and not written through
/// [`V3_RECORD_LEN`]:
/// `tests/invariants.rs::duplicate_key_streams_are_refused_within_one_keystore_not_across_stores`
/// matches that exact text to check that the record still carries the
/// key-stream identity.
pub(crate) const RECORD_LEN: usize =
    ADDR_TAG_LEN + 1 + 32 + FIRST_KEY_LEN + ADDR_TAG_LEN + 4 + 1 + 4 + 32 + 1 + 8 + 8;
/// A version-3 record's width, a literal so the old geometry never follows
/// the live [`RECORD_LEN`].
pub(crate) const V3_RECORD_LEN: usize = 178;
/// The AEAD tag's length (16 bytes), which ends the image.
pub(crate) const TRAILER_LEN: usize = crypt::TAG_LEN;
/// The most accounts one snapshot holds. The cap exists so `count` from an
/// untrusted file bounds the allocation.
pub(crate) const MAX_ACCOUNTS: usize = 1 << 16;
/// The longest image `read_header` admits: the records at the account cap
/// with the meta section at its own cap, written out as its own sum so the
/// two can be checked against each other
/// (`max_image_len_is_the_cap_image_and_one_record_more_is_refused`).
pub(crate) const MAX_IMAGE_LEN: usize = HEADER_LEN
    + BODY_HEADER_LEN
    + MAX_ACCOUNTS * RECORD_LEN
    + MAX_META_SECTION_LEN
    + TRAILER_LEN;
/// The shortest image either read version produces: `image_len(0)`, an empty
/// store. `read_header` reports it as the `min` of its length `Range`.
pub(crate) const MIN_IMAGE_LEN: usize = HEADER_LEN + BODY_HEADER_LEN + TRAILER_LEN;

const KIND_DERIVED: u8 = 0;
const KIND_IMPORTED: u8 = 1;
/// A Mochimo SDK account (`KeyMaterial::Sdk`): the body is the SDK account
/// seed and the first-key field must be zero, because the SDK's first key is
/// a function of the seed alone. A build that predates this kind refuses the
/// record as `kind`.
const KIND_SDK: u8 = 2;

/// The registry id of the display name: the only standard key so far. See
/// "The meta key registry" in this module's doc comment.
pub(crate) const META_KEY_DISPLAY_NAME: u16 = 1;
/// The display name's cap, declared by the registry. The typed accessor
/// enforces it; the parser never reads a value's meaning.
pub(crate) const DISPLAY_NAME_MAX_BYTES: usize = 128;
/// The first key of the custom space, and its invalid form: the low byte is
/// the name's length, so `0xFF00` would name zero bytes.
pub(crate) const META_KEY_CUSTOM_BASE: u16 = 0xFF00;
/// The meta section's cap, in bytes, checked during parse and encode. The
/// maximum image length grows by exactly this.
pub(crate) const MAX_META_SECTION_LEN: usize = 1 << 16;

/// A meta entry's key: a standard id from the registry, or a custom
/// string-named key from the space that needs no coordination.
///
/// The order is the section's canonical order: every standard entry (ids
/// ascending) precedes every custom entry (names byte-ascending), which the
/// derived [`Ord`] gives through the variant order. Names are printable
/// ASCII, so byte order and character order agree.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MetaKey {
    /// A registry id, `0x0001..=0xFEFF`. Written only through its typed
    /// accessor; the generic writer refuses it.
    Standard(u16),
    /// A custom key's name: printable ASCII (`0x21..=0x7E`), 1..=255 bytes,
    /// case-sensitive. Any application may use it, with no registry, no
    /// documentation PR and no version bump.
    Custom(String),
}

/// A custom key's name, checked against the frame's own rule: printable
/// ASCII (`0x21..=0x7E`), 1..=255 bytes. Case-sensitive: the check compares
/// nothing, it only admits.
pub(crate) fn validate_custom_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(Error::Range {
            what: "custom meta key name length",
            min: 1,
            max: 255,
            got: bytes.len() as u64,
        });
    }
    if !bytes.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(Error::InvalidMetaKeyName {
            why: "it holds a byte outside printable ASCII 0x21..=0x7E (a space is outside; a \
                  name is not a sentence)",
        });
    }
    Ok(())
}

/// The meta state, keyed by tag: per account, the entries keyed by
/// [`MetaKey`], in the map's own canonical order. Includes tags with no
/// record (orphaned metadata), which are preserved verbatim on every
/// rewrite. [`MetaKey::Standard`] ids are written only through their typed
/// accessors; every key is preserved as parsed. An account with no entries
/// holds no map entry, so an account with no metadata is omitted from the
/// encoded section.
pub(crate) type Meta = BTreeMap<Tag, BTreeMap<MetaKey, Vec<u8>>>;

/// A locked record, written back verbatim: the account's bytes have no safe
/// meaning this build honors, so the rewrite copies them unchanged.
pub(crate) struct LockedRecord<'a> {
    pub(crate) tag: Tag,
    pub(crate) raw: &'a [u8; RECORD_LEN],
}

/// The two figures of a reserved spend stored beside its digest (version 4
/// and later). Not secret. Both are the plan's inputs to `SpendPlan::new`:
/// the balance is `LedgerEntry::balance` at plan time, which the node
/// requires to equal `send + change + fee` exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Figures {
    /// The ledger balance the plan was built against, in nanoMochimo.
    pub reserved_balance: u64,
    /// The plan's block-to-live; zero never expires.
    pub blk_to_live: u64,
}

/// A key reserved for a spend that has not been settled or, in a [`Slot`]'s
/// `settled` field, the last settled reservation, retained until the index
/// moves.
///
/// A reservation is written in the same commit that advances `wots_index`
/// to `spent_index + 1`; settling moves the block without advancing
/// anything. The parser refuses any other relation. Not secret: the digest
/// is the message being signed and the index is public state. `figures` is
/// `None` only for a reservation read from a version-3 record, which stored
/// no figures; settling carries that `None` forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    pub spent_index: WotsIndex,
    pub digest: [u8; 32],
    pub figures: Option<Figures>,
}

/// One account's slot in the live state. No `Debug`: it holds an `Account`,
/// which may hold key material.
///
/// `pending` and `settled` are separate fields so a retained settled block
/// is never mistaken for an open reservation: `persist_advance` refuses on
/// `pending` alone. Both `Some` is illegal; the file cannot express it and
/// [`encode`] refuses it. `archived` is the record's bit 2 (version 5): a
/// set-aside account that stays watched, refused for sending, and reversible
/// at any time.
///
/// A locked slot (see [`Lock`]) holds the record's bytes verbatim instead of
/// a rebuilt meaning: `pending` and `settled` are empty, `archived` is the
/// record's own bit 2 read without interpreting the rest, and the rewrite
/// writes `lock`'s bytes back unchanged.
pub(crate) struct Slot {
    /// `None` only for a locked record whose kind byte is unknown, where no
    /// account can be built.
    pub(crate) account: Option<Account>,
    pub(crate) pending: Option<Pending>,
    pub(crate) settled: Option<Pending>,
    pub(crate) archived: bool,
    pub(crate) lock: Option<Lock>,
}

/// A locked record: the account's bytes have no safe meaning this build can
/// honor (an unknown kind, an undefined flags state, a violated spent-index
/// relation, a figures byte outside 0 and 1), so the account alone is locked.
/// The record's 195 bytes are kept verbatim and written back unchanged on
/// every rewrite, so a build that does understand them finds them intact.
pub(crate) struct Lock {
    /// What the record says that cannot be honored. Never carries record
    /// bytes: the raw record rides beside it.
    pub(crate) reason: &'static str,
    pub(crate) raw: Box<[u8; RECORD_LEN]>,
}

/// What the encoder reads per record: the account by reference plus the
/// values the caller may override for the record being committed. No
/// `Debug`, for the same reason as [`Slot`].
pub(crate) struct RecordRef<'a> {
    pub(crate) tag: Tag,
    pub(crate) account: &'a Account,
    pub(crate) wots_index: WotsIndex,
    pub(crate) pending: Option<Pending>,
    pub(crate) settled: Option<Pending>,
    /// The record's bit 2. Written only in version 5; version 3 and 4
    /// records have no archive state.
    pub(crate) archived: bool,
}

/// The parsed state: generation, the sorted slots and the meta section.
pub(crate) struct Parsed {
    pub(crate) generation: u64,
    pub(crate) slots: BTreeMap<Tag, Slot>,
    /// The master seed, when the store holds one.
    pub(crate) master: Option<Secret<SEED_LEN>>,
    /// Every meta entry the image carried, orphaned tags included. Empty for
    /// version 3 and 4 images, which have no meta section.
    pub(crate) meta: Meta,
    /// Decoration the version-5 read arm tolerated on open: per tag, what it
    /// was. All of it is zeroed or rebuilt by the next rewrite, so the
    /// notice clears on the first commit. Empty for version 3 and 4 images,
    /// which tolerate nothing.
    pub(crate) tolerated: Vec<(Tag, &'static str)>,
}

/// The exact image length for `count` records, or `None` on overflow.
pub(crate) fn image_len(count: usize) -> Option<usize> {
    body_len(count)?
        .checked_add(HEADER_LEN)?
        .checked_add(TRAILER_LEN)
}

/// The encoded length of the meta section: zero when empty, because the
/// section is omitted rather than written with a zero count, else the count
/// plus each account's frame.
pub(crate) fn meta_len(meta: &Meta) -> usize {
    if meta.is_empty() {
        return 0;
    }
    let mut len = 2; // meta_count u16
    for entries in meta.values() {
        len += ADDR_TAG_LEN + 2; // tag + entry_count u16
        for (key, value) in entries {
            // key u16 + value_len u16 + value, plus a custom key's inline
            // name, which the frame carries between the key and the length.
            len += 2 + 2 + value.len();
            if let MetaKey::Custom(name) = key {
                len += name.len();
            }
        }
    }
    len
}

/// The plaintext (and so ciphertext) body length for `count` records at
/// [`VERSION`]. The parser uses [`body_len_at`] with the version it read.
pub(crate) fn body_len(count: usize) -> Option<usize> {
    body_len_at(VERSION, count)
}

/// The record width for a read version: 178 for version 3, [`RECORD_LEN`]
/// otherwise.
pub(crate) fn record_len_at(version: u16) -> usize {
    if version == V3_VERSION {
        V3_RECORD_LEN
    } else {
        RECORD_LEN
    }
}

/// [`body_len`] for a given read version.
pub(crate) fn body_len_at(version: u16, count: usize) -> Option<usize> {
    count.checked_mul(record_len_at(version))?.checked_add(BODY_HEADER_LEN)
}

/// Encode a sorted, duplicate-free record list and the meta section into a
/// canonical image.
///
/// The image lives in a `Zeroizing` buffer allocated at exact capacity, so
/// it never reallocates and leaves no unzeroed copy behind. The caller
/// builds both from `BTreeMap`s, so order and uniqueness hold; they are
/// checked anyway, because a wrong image is a corrupt store.
///
/// # Errors
///
/// `Range` when there are more than [`MAX_ACCOUNTS`] records, the meta
/// section is past its cap, or a meta value does not fit its `u16` length;
/// `Malformed` when records are out of order, a record holds both an open
/// and a settled reservation, a reservation's `spent_index + 1 != wots_index`,
/// or a meta key is 0 (an invalid frame is structural; the caps are the
/// range cases); and any error from the KDF parameter check or the AEAD.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode(
    records: &[RecordRef<'_>],
    locked: &[LockedRecord<'_>],
    meta: &Meta,
    generation: u64,
    master: Option<&Secret<SEED_LEN>>,
    kdf: Kdf,
    salt: &[u8; crypt::SALT_LEN],
    key: &[u8; crypt::KEY_LEN],
    nonce: &[u8; crypt::NONCE_LEN],
) -> Result<Zeroizing<Vec<u8>>> {
    if records.len() + locked.len() > MAX_ACCOUNTS {
        return Err(Error::Range {
            what: "keystore account count",
            min: 0,
            max: MAX_ACCOUNTS as u64,
            got: (records.len() + locked.len()) as u64,
        });
    }
    let count = u32::try_from(records.len() + locked.len()).map_err(|_| Error::Range {
        what: "keystore account count",
        min: 0,
        max: u64::from(u32::MAX),
        got: (records.len() + locked.len()) as u64,
    })?;
    let meta_len = meta_len(meta);
    if meta_len > MAX_META_SECTION_LEN {
        return Err(Error::Range {
            what: "meta section length",
            min: 0,
            max: MAX_META_SECTION_LEN as u64,
            got: meta_len as u64,
        });
    }
    if meta.len() > u16::MAX as usize {
        return Err(Error::Range {
            what: "meta section account count",
            min: 0,
            max: u16::MAX as u64,
            got: meta.len() as u64,
        });
    }
    let len = image_len(count as usize)
        .ok_or(Error::Malformed {
            what: "image length overflow",
            offset: 0,
        })?
        .checked_add(meta_len)
        .ok_or(Error::Malformed {
            what: "image length overflow",
            offset: 0,
        })?;
    let kdf = kdf.checked()?;
    // The plaintext header, which is also the AAD.
    let mut image: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(len));
    image.extend_from_slice(&MAGIC);
    image.extend_from_slice(&VERSION.to_le_bytes());
    image.push(crypt::KDF_ARGON2ID_V13);
    image.extend_from_slice(&kdf.m_cost_kib.to_le_bytes());
    image.extend_from_slice(&kdf.t_cost.to_le_bytes());
    image.extend_from_slice(&kdf.p_cost.to_le_bytes());
    image.extend_from_slice(salt);
    image.extend_from_slice(nonce);
    debug_len_matches(image.len(), HEADER_LEN)?;

    // The body: everything from here to the tag is encrypted.
    image.extend_from_slice(&generation.to_le_bytes());
    image.extend_from_slice(&count.to_le_bytes());
    match master {
        None => {
            image.push(0);
            image.extend_from_slice(&[0u8; SEED_LEN]);
        }
        Some(m) => {
            image.push(1);
            image.extend_from_slice(m.expose());
        }
    }

    let mut prev: Option<Tag> = None;
    // Live records and locked records merged in tag order; both lists
    // arrive sorted, and a shared tag is a writer bug.
    let mut li = 0usize;
    for r in records {
        let record_offset = image.len();
        while li < locked.len() && locked[li].tag < r.tag {
            if let Some(p) = prev {
                if locked[li].tag <= p {
                    return Err(Error::Malformed {
                        what: "records not strictly ascending by tag",
                        offset: record_offset,
                    });
                }
            }
            prev = Some(locked[li].tag);
            image.extend_from_slice(locked[li].raw.as_slice());
            li += 1;
        }
        if li < locked.len() && locked[li].tag == r.tag {
            return Err(Error::Malformed {
                what: "records not strictly ascending by tag",
                offset: record_offset,
            });
        }
        if let Some(p) = prev {
            if r.tag <= p {
                return Err(Error::Malformed {
                    what: "records not strictly ascending by tag",
                    offset: record_offset,
                });
            }
        }
        prev = Some(r.tag);
        // Both an open and a settled block has no encoding (one `pending u8`
        // with three values), so it is refused here. Choosing either would
        // lose data: `settled` would seal an open reservation and strand its
        // balance; `pending` would drop the block the reverted-settle report
        // reads.
        if r.pending.is_some() && r.settled.is_some() {
            return Err(Error::Malformed {
                what: "both an open and a settled reservation in one record",
                offset: record_offset,
            });
        }
        let (state, block) = match (r.pending, r.settled) {
            (Some(p), None) => (1u8, Some(p)),
            (None, Some(s)) => (2u8, Some(s)),
            _ => (0u8, None),
        };
        // Bit 2 is the archive flag, orthogonally: it composes with both
        // block bits, and 0b011 stays unreachable because the pair above is
        // refused.
        let flags = state | ((r.archived as u8) << 2);
        // The parser's relation, `spent_index + 1 == wots_index` for any
        // occupied block, checked before sealing so a writer bug is not
        // sealed as authenticated garbage. `RecordRef` carries the two
        // fields independently; every other canonicality rule is built here
        // from a sum type and cannot be violated. Same `what` as the parser.
        if let Some(p) = block {
            if p.spent_index.get().checked_add(1) != Some(r.wots_index.get()) {
                return Err(Error::Malformed {
                    what: "pending index does not precede wots_index by one",
                    offset: record_offset,
                });
            }
        }
        image.extend_from_slice(&r.tag);
        let stream = match r.account.key_material() {
            KeyMaterial::Derived {
                account_index,
                stream,
            } => {
                image.push(KIND_DERIVED);
                image.extend_from_slice(&account_index.to_le_bytes());
                image.extend_from_slice(&[0u8; 28]);
                // A derived account's first key comes from the master seed,
                // so the field is zero.
                image.extend_from_slice(&[0u8; FIRST_KEY_LEN]);
                stream
            }
            KeyMaterial::Imported {
                root,
                first,
                stream,
            } => {
                image.push(KIND_IMPORTED);
                image.extend_from_slice(root.secret().expose());
                image.extend_from_slice(&first.to_bytes());
                stream
            }
            KeyMaterial::Sdk { root, stream } => {
                image.push(KIND_SDK);
                image.extend_from_slice(root.secret().expose());
                image.extend_from_slice(&[0u8; FIRST_KEY_LEN]);
                stream
            }
        };
        image.extend_from_slice(stream.as_bytes());
        image.extend_from_slice(&r.wots_index.get().to_le_bytes());
        match block {
            None => {
                image.push(flags);
                image.extend_from_slice(&[0u8; 4]);
                image.extend_from_slice(&[0u8; 32]);
                // Figures flag and both values are zero when no block is
                // occupied.
                image.push(0);
                image.extend_from_slice(&[0u8; 8]);
                image.extend_from_slice(&[0u8; 8]);
            }
            Some(p) => {
                image.push(flags);
                image.extend_from_slice(&p.spent_index.get().to_le_bytes());
                image.extend_from_slice(&p.digest);
                match p.figures {
                    // A block read from a version-3 image has no figures;
                    // it is written as "not recorded".
                    None => {
                        image.push(0);
                        image.extend_from_slice(&[0u8; 8]);
                        image.extend_from_slice(&[0u8; 8]);
                    }
                    Some(f) => {
                        image.push(1);
                        image.extend_from_slice(&f.reserved_balance.to_le_bytes());
                        image.extend_from_slice(&f.blk_to_live.to_le_bytes());
                    }
                }
            }
        }
    }
    // Locked records after the last live one.
    while li < locked.len() {
        if let Some(p) = prev {
            if locked[li].tag <= p {
                return Err(Error::Malformed {
                    what: "records not strictly ascending by tag",
                    offset: image.len(),
                });
            }
        }
        prev = Some(locked[li].tag);
        image.extend_from_slice(locked[li].raw.as_slice());
        li += 1;
    }
    // The meta section, after the records and inside the ciphertext, so
    // names and custom data are encrypted and authenticated exactly like
    // records. Omitted when empty, so a metadata-free body is a version-4
    // body.
    if !meta.is_empty() {
        image.extend_from_slice(&(meta.len() as u16).to_le_bytes());
        for (tag, entries) in meta {
            let meta_offset = image.len();
            if entries.len() > u16::MAX as usize {
                return Err(Error::Range {
                    what: "meta entry count",
                    min: 0,
                    max: u16::MAX as u64,
                    got: entries.len() as u64,
                });
            }
            image.extend_from_slice(tag);
            image.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            for (key, value) in entries {
                // Key 0 is invalid by the registry's own definition; the map
                // is built by parse or by typed accessors, so a zero here is
                // a writer bug, not hostile input.
                let key_id = match key {
                    MetaKey::Standard(id) => {
                        if *id == 0 {
                            return Err(Error::Malformed {
                                what: "meta key is 0",
                                offset: meta_offset,
                            });
                        }
                        *id
                    }
                    MetaKey::Custom(name) => {
                        // The frame's own rule, checked here as well as in
                        // the accessor, so a hand-built map cannot seal a
                        // name the parser would refuse.
                        validate_custom_name(name)?;
                        META_KEY_CUSTOM_BASE + name.len() as u16
                    }
                };
                let len = u16::try_from(value.len()).map_err(|_| Error::Range {
                    what: "meta value length",
                    min: 0,
                    max: u16::MAX as u64,
                    got: value.len() as u64,
                })?;
                image.extend_from_slice(&key_id.to_le_bytes());
                if let MetaKey::Custom(name) = key {
                    image.extend_from_slice(name.as_bytes());
                }
                image.extend_from_slice(&len.to_le_bytes());
                image.extend_from_slice(value);
            }
        }
    }
    // Seal the body in place, with the header as AAD, and append the tag.
    let (header, body) = image.split_at_mut(HEADER_LEN);
    let aad: Vec<u8> = header.to_vec();
    let tag = crypt::seal(key, nonce, &aad, body)?;
    image.extend_from_slice(&tag);
    debug_len_matches(image.len(), len)?;
    Ok(image)
}

/// The closed formula and the bytes written must agree; a disagreement is a
/// bug in this file, reported as `Malformed` rather than trusted.
fn debug_len_matches(written: usize, expected: usize) -> Result<()> {
    if written == expected {
        Ok(())
    } else {
        Err(Error::Malformed {
            what: "encoded length disagrees with the closed formula",
            offset: written,
        })
    }
}

/// A bounded cursor: every read goes through `take`, which fails closed with
/// the offset it stopped at. There is no indexing anywhere in the parser.
struct Cursor<'a> {
    rest: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn take<const N: usize>(&mut self, what: &'static str) -> Result<&'a [u8; N]> {
        match self.rest.split_first_chunk::<N>() {
            Some((head, tail)) => {
                self.rest = tail;
                self.offset += N;
                Ok(head)
            }
            None => Err(Error::Malformed {
                what,
                offset: self.offset,
            }),
        }
    }

    /// A run of `len` bytes, `len` bounded by the caller's own field. Fails
    /// closed like [`Cursor::take`] when the body cannot supply it.
    fn take_slice(&mut self, len: usize, what: &'static str) -> Result<&'a [u8]> {
        if self.rest.len() < len {
            return Err(Error::Malformed {
                what,
                offset: self.offset,
            });
        }
        let (head, tail) = self.rest.split_at(len);
        self.rest = tail;
        self.offset += len;
        Ok(head)
    }
}

/// An image split into its regions, with the header already parsed and
/// bounded.
pub(crate) struct Framed<'a> {
    /// The file's version word: [`VERSION`] or [`V3_VERSION`]. The body
    /// parser takes its record width from it.
    pub(crate) version: u16,
    pub(crate) header: Header,
    /// The plaintext header bytes, verbatim, which are also the AAD.
    pub(crate) aad: &'a [u8],
    pub(crate) ciphertext: &'a [u8],
    pub(crate) tag: &'a [u8; TRAILER_LEN],
}

/// The first record's tag and kind from a version-1 or version-2 image, read
/// only when the image length matches that version's closed formula exactly.
///
/// Both unencrypted layouts have a 22-byte plaintext header
/// (`magic[8] | version u16 | generation u64 | count u32`), a 32-byte sha3
/// trailer, and records beginning `tag[20] | kind u8`; record widths are 94
/// and 178. The exact length check stops an encrypted image under a forged
/// version word, whose bytes at 22..42 are KDF parameters, salt and nonce,
/// from being reported as an account. The widths are literals so the old
/// geometry never follows the live constants. A short read is `None`, never
/// `Malformed`: the version is already the answer.
///
/// Exercised against `testdata/keystore_v1_snapshot.bin` and
/// `testdata/keystore_v2_snapshot.bin`.
fn older_first_account(version: u16, image: &[u8]) -> Option<(Tag, AccountKind)> {
    const OLD_HEADER_LEN: usize = 8 + 2 + 8 + 4;
    const OLD_TRAILER_LEN: usize = 32;
    const V1_RECORD_LEN: usize = 94;
    const V2_RECORD_LEN: usize = 178;
    let record_len = match version {
        1 => V1_RECORD_LEN,
        2 => V2_RECORD_LEN,
        _ => return None,
    };
    let mut c = Cursor { rest: image, offset: 0 };
    c.take::<8>("magic").ok()?;
    c.take::<2>("version").ok()?;
    c.take::<8>("generation").ok()?;
    let count = usize::try_from(u32::from_le_bytes(*c.take::<4>("count").ok()?)).ok()?;
    let expected = count
        .checked_mul(record_len)?
        .checked_add(OLD_HEADER_LEN)?
        .checked_add(OLD_TRAILER_LEN)?;
    if count == 0 || image.len() != expected {
        return None;
    }
    let tag: Tag = *c.take::<ADDR_TAG_LEN>("first tag").ok()?;
    let kind = match c.take::<1>("first kind").ok()?[0] {
        0 => AccountKind::Derived,
        1 => AccountKind::Imported,
        _ => return None,
    };
    Some((tag, kind))
}

/// The plaintext header, as read off disk.
pub(crate) struct Header {
    pub(crate) kdf: Kdf,
    pub(crate) salt: [u8; crypt::SALT_LEN],
    pub(crate) nonce: [u8; crypt::NONCE_LEN],
}

/// Reads and dispatches the plaintext header. Needs no key, and bounds every
/// value before trusting it.
///
/// Checks the length, then the magic, then the version, then the rest.
/// [`VERSION`], [`V4_VERSION`] and [`V3_VERSION`] are accepted; their
/// headers share one layout.
///
/// # Errors
///
/// `Range` for an image longer than [`MAX_IMAGE_LEN`]; `Malformed` for a bad
/// magic or a short image; `UnsupportedVersion` for any other version
/// (older or newer) or an unknown KDF id; and the KDF parameter check's
/// error for out-of-range costs.
pub(crate) fn read_header(image: &[u8]) -> Result<Framed<'_>> {
    if image.len() > MAX_IMAGE_LEN {
        return Err(Error::Range {
            what: "keystore image length",
            min: MIN_IMAGE_LEN as u64,
            max: MAX_IMAGE_LEN as u64,
            got: image.len() as u64,
        });
    }
    let Some((body_and_header, tag)) = image.split_last_chunk::<TRAILER_LEN>() else {
        return Err(Error::Malformed {
            what: "tag",
            offset: image.len(),
        });
    };
    let mut c = Cursor {
        rest: body_and_header,
        offset: 0,
    };
    let magic = c.take::<8>("magic")?;
    if *magic != MAGIC {
        return Err(Error::Malformed {
            what: "magic",
            offset: 0,
        });
    }
    let version = u16::from_le_bytes(*c.take::<2>("version")?);
    if version != VERSION && version != V4_VERSION && version != V3_VERSION {
        return Err(Error::UnsupportedVersion {
            got: version,
            supported: VERSION,
            first_account: older_first_account(version, image),
        });
    }
    let kdf_id = c.take::<1>("kdf id")?[0];
    if kdf_id != crypt::KDF_ARGON2ID_V13 {
        // An unknown KDF needs an upgrade, not repair. No account is named:
        // `got` is a KDF id here, and bytes 22..42 are the salt.
        return Err(Error::UnsupportedVersion {
            got: u16::from(kdf_id),
            supported: u16::from(crypt::KDF_ARGON2ID_V13),
            first_account: None,
        });
    }
    let kdf = Kdf {
        m_cost_kib: u32::from_le_bytes(*c.take::<4>("kdf m_cost")?),
        t_cost: u32::from_le_bytes(*c.take::<4>("kdf t_cost")?),
        p_cost: u32::from_le_bytes(*c.take::<4>("kdf p_cost")?),
    }
    // Bounded before anything allocates: `m_cost` is a KiB count read from
    // an untrusted file.
    .checked()?;
    let salt = *c.take::<{ crypt::SALT_LEN }>("kdf salt")?;
    let nonce = *c.take::<{ crypt::NONCE_LEN }>("nonce")?;
    debug_len_matches(c.offset, HEADER_LEN)?;
    let (header, ciphertext) = body_and_header.split_at(HEADER_LEN);
    if ciphertext.len() < BODY_HEADER_LEN {
        return Err(Error::Malformed {
            what: "ciphertext shorter than a body header",
            offset: HEADER_LEN,
        });
    }
    Ok(Framed {
        version,
        header: Header { kdf, salt, nonce },
        aad: header,
        ciphertext,
        tag,
    })
}

/// Parses an image read from disk, with the key already derived.
///
/// Fails closed at every step: version first, bounds before allocation, and
/// decryption before any record byte is trusted.
///
/// # Errors
///
/// Any [`read_header`] error; `WrongPassword` (from `crypt::open`) when the
/// tag does not verify; `Range` when `count` exceeds [`MAX_ACCOUNTS`]; and
/// `Malformed`, with an offset, for any non-canonical field or a record that
/// does not reproduce its stored identity.
pub(crate) fn parse_with_key(image: &[u8], key: &[u8; crypt::KEY_LEN]) -> Result<Parsed> {
    let f = read_header(image)?;
    let aad: Vec<u8> = f.aad.to_vec();
    let mut plaintext: Zeroizing<Vec<u8>> = Zeroizing::new(f.ciphertext.to_vec());
    // One error for a wrong password, a flipped bit and a tampered header;
    // see `crypt::open`.
    crypt::open(key, &f.header.nonce, &aad, &mut plaintext, f.tag)?;

    // The bytes are authenticated from here on. The checks below catch
    // writer bugs and keep one image per state.
    let mut c = Cursor {
        rest: &plaintext,
        offset: 0,
    };
    let generation = u64::from_le_bytes(*c.take::<8>("generation")?);
    let count = u32::from_le_bytes(*c.take::<4>("count")?);
    let count = usize::try_from(count).map_err(|_| Error::Malformed {
        what: "count",
        offset: c.offset,
    })?;
    let master_present = c.take::<1>("master present")?[0];
    let master_bytes = c.take::<{ SEED_LEN }>("master seed")?;
    let master = match master_present {
        0 => {
            if master_bytes.iter().any(|&b| b != 0) {
                return Err(Error::Malformed {
                    what: "master seed present flag is 0 with non-zero bytes",
                    offset: c.offset,
                });
            }
            None
        }
        1 => Some(Secret::new(*master_bytes)),
        _ => {
            return Err(Error::Malformed {
                what: "master seed present flag is not 0 or 1",
                offset: c.offset,
            })
        }
    };
    if count > MAX_ACCOUNTS {
        return Err(Error::Range {
            what: "keystore account count",
            min: 0,
            max: MAX_ACCOUNTS as u64,
            got: count as u64,
        });
    }
    // A version-3 body is `45 + 178 * count`, a version-4 body
    // `45 + 195 * count`, and a version-5 body that plus the meta section,
    // whose exact consumption is pinned after the records are read. The
    // older two keep their exact check; version 5 checks only the records
    // part here, because the meta section's length is known only once it is
    // parsed.
    let expected = body_len_at(f.version, count).ok_or(Error::Malformed {
        what: "image length overflow",
        offset: c.offset,
    })?;
    if f.version == VERSION {
        if plaintext.len() < expected {
            return Err(Error::Malformed {
                what: "image length disagrees with count",
                offset: c.offset,
            });
        }
    } else if plaintext.len() != expected {
        return Err(Error::Malformed {
            what: "image length disagrees with count",
            offset: c.offset,
        });
    }

    let mut slots: BTreeMap<Tag, Slot> = BTreeMap::new();
    let mut tolerated: Vec<(Tag, &'static str)> = Vec::new();
    let mut prev: Option<Tag> = None;
    for _ in 0..count {
        let record_offset = c.offset;
        let record_len = record_len_at(f.version);
        let tag: Tag = *c.take::<ADDR_TAG_LEN>("tag")?;
        if let Some(p) = prev {
            if tag == p {
                // One tag names one account; a repeated tag is structure no
                // read can honor, in any version.
                return Err(Error::Malformed {
                    what: "records not strictly ascending by tag",
                    offset: record_offset,
                });
            }
            if tag < p {
                if f.version == VERSION {
                    tolerated.push((tag, "records were not in tag order (rebuilt on the next write)"));
                } else {
                    return Err(Error::Malformed {
                        what: "records not strictly ascending by tag",
                        offset: record_offset,
                    });
                }
            }
        }
        prev = Some(tag);
        let kind = c.take::<1>("kind")?[0];
        // For an imported or SDK record these 32 bytes are the root, so the
        // stack copy is zeroized after `Secret::new` copies it (I6).
        let body: Zeroizing<[u8; 32]> = Zeroizing::new(*c.take::<32>("body")?);
        let first = *c.take::<FIRST_KEY_LEN>("first key components")?;
        let stream_id = StreamId::from_bytes(*c.take::<ADDR_TAG_LEN>("stream identity")?);
        let wots_index = WotsIndex::from_raw(u32::from_le_bytes(*c.take::<4>("wots_index")?));
        let pending_flag = c.take::<1>("pending flag")?[0];
        let spent_index = u32::from_le_bytes(*c.take::<4>("spent_index")?);
        let digest = *c.take::<32>("digest")?;
        // Figures exist only in a version-4 record. A version-3 record ends
        // at the digest; its figures are absent (`None`), not zero.
        let figures_bytes = if f.version == V3_VERSION {
            None
        } else {
            let flag = c.take::<1>("figures flag")?[0];
            let reserved_balance = u64::from_le_bytes(*c.take::<8>("reserved_balance")?);
            let blk_to_live = u64::from_le_bytes(*c.take::<8>("blk_to_live")?);
            Some((flag, reserved_balance, blk_to_live))
        };

        // The refusal taxonomy, per version. Version 5: a per-account
        // meaning failure (an unknown kind, flags claiming both blocks
        // (0b011, 0b111) or a bit above bit 2, a violated spent-index
        // relation, a figures byte outside
        // 0 and 1) locks that account alone; its bytes are kept verbatim in
        // the slot and written back unchanged on every rewrite. Decoration
        // without meaning (nonzero absent fields, a figures block present
        // with no open reservation, records out of tag order) is tolerated
        // on open and zeroed or rebuilt by the next rewrite, with a notice.
        // Version 3 and 4 keep their shipped whole-file strictness: the
        // same failures refuse the file, now as `Malformed`.
        //
        // The kind and the account come first, so a lock on the flags, the
        // relation or the figures still carries the account the record
        // parsed to: the rollback walk repairs such a lock through it. Only
        // the version-5 arm locks, so only it copies the record's bytes.
        let lock_slot = |reason: &'static str, account: Option<Account>| -> Slot {
            let mut raw = Box::new([0u8; RECORD_LEN]);
            let bytes = &plaintext[record_offset..record_offset + record_len];
            raw[..bytes.len()].copy_from_slice(bytes);
            Slot {
                account,
                pending: None,
                settled: None,
                // The archive bit is format-level: it sits at a fixed offset
                // and means the same thing for every kind, so a locked slot
                // keeps the record's own answer instead of a default.
                archived: pending_flag & 0b100 != 0,
                lock: Some(Lock { reason, raw }),
            }
        };
        let live_slot = |account: Account, pending, settled, archived| Slot {
            account: Some(account),
            pending,
            settled,
            archived,
            lock: None,
        };

        // The record's kind and its verifying constructor. A kind this
        // build does not read locks the account in version 5; a derived
        // record's nonzero absent fields are decoration, tolerated there
        // and zeroed on the next write.
        let record = match kind {
            KIND_DERIVED => {
                let (idx, pad) = body.split_first_chunk::<4>().ok_or(Error::Malformed {
                    what: "body",
                    offset: record_offset,
                })?;
                let decorated = pad.iter().any(|b| *b != 0) || first.iter().any(|b| *b != 0);
                if decorated {
                    if f.version == VERSION {
                        tolerated.push((tag, "a derived record's absent fields are set (zeroed on the next write)"));
                    } else {
                        return Err(Error::Malformed {
                            what: "derived absent fields not zero",
                            offset: record_offset,
                        });
                    }
                }
                AccountRecord::Derived {
                    tag,
                    account_index: u32::from_le_bytes(*idx),
                    stream_id,
                    wots_index,
                }
            }
            KIND_IMPORTED => AccountRecord::Imported {
                tag,
                root: Secret::<SEED_LEN>::new(*body),
                first_key: first,
                stream_id,
                wots_index,
            },
            KIND_SDK => {
                if first.iter().any(|b| *b != 0) {
                    if f.version == VERSION {
                        tolerated.push((tag, "an SDK record's absent first-key field is set (zeroed on the next write)"));
                    } else {
                        return Err(Error::Malformed {
                            what: "sdk first-key field not zero",
                            offset: record_offset,
                        });
                    }
                }
                AccountRecord::Sdk {
                    tag,
                    root: Secret::<SEED_LEN>::new(*body),
                    stream_id,
                    wots_index,
                }
            }
            _ => {
                if f.version == VERSION {
                    let slot = lock_slot("the record's kind byte is not one this build reads", None);
                    slots.insert(tag, slot);
                    continue;
                }
                return Err(Error::Malformed {
                    what: "kind",
                    offset: record_offset,
                });
            }
        };
        // The verifying constructor: a record whose stored components or
        // identity disagree with its root locks the account in version 5
        // (the components are that account's own meaning) and refuses the
        // file, as shipped, in version 3 and 4.
        let account = match Account::restore_from_record(record) {
            Ok(account) => account,
            Err(Error::FirstAddressNotReproduced) if f.version == VERSION => {
                let slot = lock_slot("the root does not reproduce the stored tag", None);
                slots.insert(tag, slot);
                continue;
            }
            Err(Error::StreamIdNotReproduced) if f.version == VERSION => {
                let slot = lock_slot("the root does not reproduce the stored key-stream identity", None);
                slots.insert(tag, slot);
                continue;
            }
            Err(Error::FirstAddressNotReproduced) => {
                return Err(Error::Malformed {
                    what: "imported record: the root does not reproduce the stored tag",
                    offset: record_offset,
                })
            }
            Err(Error::StreamIdNotReproduced) => {
                return Err(Error::Malformed {
                    what: "imported record: the root does not reproduce the stored key-stream identity",
                    offset: record_offset,
                })
            }
            Err(other) => return Err(other),
        };

        let figures = match figures_bytes {
            None => None,
            Some((0, 0, 0)) => None,
            Some((0, _, _)) => {
                if f.version == VERSION {
                    tolerated.push((tag, "the figures' values are set while the figures byte says 0 (zeroed on the next write)"));
                    None
                } else {
                    return Err(Error::Malformed {
                        what: "figures not zero while figures == 0",
                        offset: record_offset,
                    });
                }
            }
            Some((1, reserved_balance, blk_to_live)) => Some(Figures {
                reserved_balance,
                blk_to_live,
            }),
            Some(_) => {
                if f.version == VERSION {
                    let slot = lock_slot("the figures byte is neither 0 nor 1", Some(account));
                    slots.insert(tag, slot);
                    continue;
                }
                return Err(Error::Malformed {
                    what: "figures flag",
                    offset: record_offset,
                });
            }
        };
        let (pending, settled, archived) = if f.version == VERSION {
            if pending_flag & !0b111 != 0 {
                let slot = lock_slot("the flags byte carries a bit this build does not define", Some(account));
                slots.insert(tag, slot);
                continue;
            }
            if pending_flag & 0b011 == 0b011 {
                let slot = lock_slot("the record claims both an open and a settled block", Some(account));
                slots.insert(tag, slot);
                continue;
            }
            let archived = pending_flag & 0b100 != 0;
            let (pending, settled) = if pending_flag & 0b011 == 0 {
                if spent_index != 0
                    || digest != [0u8; 32]
                    || figures_bytes.is_some_and(|(fl, _, _)| fl != 0)
                {
                    tolerated.push((tag, "fields are set while no block is occupied (zeroed on the next write)"));
                }
                (None, None)
            } else if spent_index.checked_add(1) != Some(wots_index.get()) {
                let slot = lock_slot(
                    "spent_index + 1 is not wots_index while a block is occupied",
                    Some(account),
                );
                slots.insert(tag, slot);
                continue;
            } else {
                let block = Pending {
                    spent_index: WotsIndex::from_raw(spent_index),
                    digest,
                    figures,
                };
                if pending_flag & 0b011 == 0b001 {
                    (Some(block), None)
                } else {
                    (None, Some(block))
                }
            };
            (pending, settled, archived)
        } else {
            let (pending, settled) = match pending_flag {
                0 => {
                    if spent_index != 0
                        || digest != [0u8; 32]
                        || figures_bytes.is_some_and(|(fl, _, _)| fl != 0)
                    {
                        return Err(Error::Malformed {
                            what: "pending fields not zero while pending == 0",
                            offset: record_offset,
                        });
                    }
                    (None, None)
                }
                1 | 2 if pending_flag == 1 || f.version != V3_VERSION => {
                    if spent_index.checked_add(1) != Some(wots_index.get()) {
                        return Err(Error::Malformed {
                            what: "pending index does not precede wots_index by one",
                            offset: record_offset,
                        });
                    }
                    let block = Pending {
                        spent_index: WotsIndex::from_raw(spent_index),
                        digest,
                        figures,
                    };
                    if pending_flag == 1 {
                        (Some(block), None)
                    } else {
                        (None, Some(block))
                    }
                }
                _ => {
                    return Err(Error::Malformed {
                        what: "pending flag",
                        offset: record_offset,
                    })
                }
            };
            (pending, settled, false)
        };
        slots.insert(tag, live_slot(account, pending, settled, archived));
    }
    // Version 5: the meta section follows the records and must consume the
    // body exactly. A version-3 or version-4 body ends at the last record.
    let meta = if f.version == VERSION {
        let meta = parse_meta(&mut c)?;
        if !c.rest.is_empty() {
            return Err(Error::Malformed {
                what: "meta section does not consume the body exactly",
                offset: c.offset,
            });
        }
        meta
    } else {
        Meta::new()
    };
    if !c.rest.is_empty() {
        // Unreachable given the length checks above; kept as a backstop.
        return Err(Error::Malformed {
            what: "trailing bytes",
            offset: c.offset,
        });
    }
    Ok(Parsed {
        generation,
        slots,
        master,
        meta,
        tolerated,
    })
}

/// Parses the meta section from the cursor: a count of accounts with
/// metadata, then per account the tag, an entry count, and entries. A
/// standard entry is `key u16 | value_len u16 | value[value_len]`; a custom
/// entry's key is `0xFF00 + name length`, the name bytes follow the key, and
/// then the same value frame. The section is absent when the body ends at
/// the last record. An empty rest therefore means an empty map, not a
/// refusal.
///
/// The whole section is bounded by [`MAX_META_SECTION_LEN`] before anything
/// in it is parsed: the bound is what an untrusted file's worst case costs.
/// Runs on authenticated bytes after that, so every other refusal names a
/// writer bug. Duplicate keys within one account's entries resolve
/// last-wins, and the map rebuilds canonical order on the next rewrite,
/// whatever order the section came in; a tag named twice is the same
/// structural ambiguity as a repeated record tag and refuses the whole
/// file. Key 0 and the zero-length custom key are refused: the registry
/// defines both invalid.
fn parse_meta(c: &mut Cursor<'_>) -> Result<Meta> {
    let mut meta = Meta::new();
    if c.rest.is_empty() {
        return Ok(meta);
    }
    let section_len = c.rest.len();
    if section_len > MAX_META_SECTION_LEN {
        return Err(Error::Range {
            what: "meta section length",
            min: 0,
            max: MAX_META_SECTION_LEN as u64,
            got: section_len as u64,
        });
    }
    let count = u16::from_le_bytes(*c.take::<2>("meta section account count")?);
    for _ in 0..count {
        let tag: Tag = *c.take::<ADDR_TAG_LEN>("meta section tag")?;
        if meta.contains_key(&tag) {
            // One tag carries one account's metadata; a repeated tag is
            // structure no read can honor, in any version.
            return Err(Error::Malformed {
                what: "duplicate meta section tag",
                offset: c.offset,
            });
        }
        let entry_count = u16::from_le_bytes(*c.take::<2>("meta section entry count")?);
        let entries = meta.entry(tag).or_default();
        for _ in 0..entry_count {
            let key_id = u16::from_le_bytes(*c.take::<2>("meta section key")?);
            let key = match key_id {
                0 => {
                    return Err(Error::Malformed {
                        what: "meta key is 0",
                        offset: c.offset,
                    })
                }
                META_KEY_CUSTOM_BASE..=u16::MAX => {
                    let name_len = (key_id - META_KEY_CUSTOM_BASE) as usize;
                    if name_len == 0 {
                        return Err(Error::Malformed {
                            what: "custom meta key name length is 0",
                            offset: c.offset,
                        });
                    }
                    let name = c.take_slice(name_len, "custom meta key name")?;
                    let name = core::str::from_utf8(name).map_err(|_| Error::Malformed {
                        what: "custom meta key name is not UTF-8",
                        offset: c.offset,
                    })?;
                    validate_custom_name(name).map_err(|e| match e {
                        Error::InvalidMetaKeyName { .. } => Error::Malformed {
                            what: "custom meta key name holds a byte outside printable ASCII",
                            offset: c.offset,
                        },
                        other => other,
                    })?;
                    MetaKey::Custom(name.to_owned())
                }
                id => MetaKey::Standard(id),
            };
            let len = u16::from_le_bytes(*c.take::<2>("meta section value length")?);
            let value = c.take_slice(len as usize, "meta section value")?;
            entries.insert(key, value.to_vec());
        }
    }
    Ok(meta)
}

impl fmt::Debug for Parsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parsed")
            .field("generation", &self.generation)
            .field("accounts", &self.slots.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    //! The format known-answer tests: a hand-assembled image equals `encode`'s
    //! output and parses back. Runs under Miri, which can reach implicit panic
    //! paths in the parser.
    //!
    //! # Where the expected values come from
    //!
    //! The encoder computes every tag and stream identity from the account.
    //! The hand-assembled side uses group F's fixture literals, so the two are
    //! independent:
    //!
    //! | value | this side | fixture |
    //! | --- | --- | --- |
    //! | imported tag | `05ff…800f` | `F-address-widths.account_tag` |
    //! | imported stream | `2587…ea8c` | `F-address-widths.wots_address[20..40]` at `wots_index: 0` |
    //! | imported components | `include_bytes!` tail | `F-widths_account_address.bin[2144..2208]` |
    //! | derived tag | `4d9b…fbe9` | `F-derive-account-1.tag` |
    //! | derived stream | computed from `F-derive-account-1.seed` | not recorded — see below |
    //!
    //! Group F records no stream identity for `F-derive-account-1`, so this
    //! side computes it by a different route: `derive_wots_key` on the
    //! fixture's account `seed`, where the encoder goes through
    //! `Account::derive` from the master. `tests/derive.rs` pins
    //! `derive_wots_key` itself against the fixture.
    use super::*;
    use crate::consts::WOTS_ADDR_LEN;
    // Not under Miri: its only readers are gated out under Miri.
    #[cfg(not(miri))]
    use crate::consts::PK_LEN;

    /// `F-derive-account-1`'s master seed (`group_f_derivation.json`),
    /// account position 1. The hand-assembled side uses the fixture's tag
    /// literal, independent of `Account::derive`.
    const DERIVED_MASTER: [u8; SEED_LEN] = [
        0x40, 0x8b, 0x28, 0x5c, 0x12, 0x38, 0x36, 0x00, 0x4f, 0x4b, 0x88, 0x42, 0xc8, 0x93,
        0x24, 0xc1, 0xf0, 0x13, 0x82, 0x45, 0x0c, 0x0d, 0x43, 0x9a, 0xf3, 0x45, 0xba, 0x7f,
        0xc4, 0x9a, 0xcf, 0x70,
    ];
    // Not under Miri: read only by `expected_body`, whose caller is gated
    // out under Miri.
    #[cfg(not(miri))]
    const DERIVED_TAG: [u8; ADDR_TAG_LEN] = [
        0x4d, 0x9b, 0x31, 0xe4, 0x78, 0x74, 0x66, 0x8e, 0x45, 0x89, 0x5a, 0x1b, 0x93, 0x38,
        0x8e, 0x5a, 0xa9, 0xb6, 0xfb, 0xe9,
    ];
    /// `F-derive-account-1`'s account seed, for the independent route to its
    /// stream identity.
    // Not under Miri: read only by `expected_body`.
    #[cfg(not(miri))]
    const DERIVED_SEED: [u8; SEED_LEN] = [
        0xdc, 0x91, 0x7b, 0x56, 0x7b, 0x86, 0x0a, 0xfb, 0xb3, 0x6d, 0x0c, 0xcd, 0x87, 0xd0,
        0x4c, 0xac, 0x46, 0x63, 0x52, 0x24, 0x50, 0xee, 0xc8, 0x13, 0x7f, 0xe2, 0xdd, 0x04,
        0xd0, 0xff, 0x93, 0xb1,
    ];

    /// `F-address-widths`: the account seed, the 2208-byte first address, its
    /// account tag and its rotation-0 address hash. The address is embedded
    /// from the fixture file rather than transcribed.
    const IMPORTED_ROOT: [u8; SEED_LEN] = [
        0x66, 0x4e, 0xdd, 0x3d, 0x3b, 0xf1, 0xa0, 0xe2, 0x9c, 0x93, 0x98, 0xdd, 0xc1, 0x61,
        0x14, 0xab, 0xc6, 0xd6, 0xb4, 0x32, 0xb1, 0xe5, 0xe4, 0xde, 0x26, 0x7c, 0x7e, 0x2a,
        0xe5, 0x3f, 0x58, 0x0b,
    ];
    const IMPORTED_ADDRESS: &[u8; WOTS_ADDR_LEN] =
        include_bytes!("../../../../fixtures/F-widths_account_address.bin");
    const IMPORTED_TAG: [u8; ADDR_TAG_LEN] = [
        0x05, 0xff, 0x0f, 0x69, 0xd4, 0xc1, 0xcd, 0x68, 0x2e, 0xd3, 0x34, 0x1c, 0x0b, 0x77,
        0x73, 0x05, 0x4b, 0x58, 0x80, 0x0f,
    ];
    // Not under Miri: read only by `expected_body`.
    #[cfg(not(miri))]
    const IMPORTED_STREAM: [u8; ADDR_TAG_LEN] = [
        0x25, 0x87, 0x87, 0x8a, 0xd3, 0x4d, 0x29, 0xcf, 0x2e, 0x4b, 0xe4, 0x83, 0x86, 0xae,
        0xc3, 0xa0, 0xc2, 0xa7, 0xea, 0x8c,
    ];

    fn two_accounts() -> Vec<(Tag, Account, Option<Pending>)> {
        let imported = Account::import(Secret::new(IMPORTED_ROOT), IMPORTED_ADDRESS)
            .expect("F-address-widths' root and first address are a pair");
        let derived = Account::derive(&Secret::new(DERIVED_MASTER), 1);
        let derived_tag = derived.tag();
        vec![
            (imported.tag(), imported, None),
            (derived_tag, derived, None),
        ]
    }

    fn refs(accts: &[(Tag, Account, Option<Pending>)]) -> Vec<RecordRef<'_>> {
        accts
            .iter()
            .map(|(tag, a, p)| RecordRef {
                tag: *tag,
                account: a,
                wots_index: a.wots_index(),
                pending: *p,
                settled: None,
                archived: false,
            })
            .collect()
    }

    /// The plaintext header, assembled by hand, independent of the encoder.
    // Not under Miri: used only by the gated
    // `known_answer_image_for_two_accounts`.
    #[cfg(not(miri))]
    fn expected_header(nonce: &[u8; crypt::NONCE_LEN]) -> Vec<u8> {
        let mut h: Vec<u8> = Vec::new();
        h.extend_from_slice(b"MCMKSTOR");
        h.extend_from_slice(&5u16.to_le_bytes());
        h.push(1); // kdf id: Argon2id v0x13
        h.extend_from_slice(&65536u32.to_le_bytes());
        h.extend_from_slice(&3u32.to_le_bytes());
        h.extend_from_slice(&1u32.to_le_bytes());
        h.extend_from_slice(&TEST_SALT);
        h.extend_from_slice(nonce);
        h
    }

    /// The plaintext body, assembled by hand, independent of the encoder.
    ///
    /// The ciphertext cannot be hand-assembled, so the test compares this
    /// canonical plaintext with the encoder's output after decryption. The
    /// cipher and KDF themselves are checked against published vectors:
    /// `chacha20poly1305_matches_rfc8439` (RFC 8439 §2.8.2) and
    /// `argon2id_v13_matches_the_rfc9106_vector` (RFC 9106 §5.3, which pins
    /// the algorithm, version and parameter mapping but not the parameter
    /// point `test_key` uses).
    // Not under Miri: used only by the gated
    // `known_answer_image_for_two_accounts`.
    #[cfg(not(miri))]
    fn expected_body(generation: u64) -> Vec<u8> {
        let mut expected: Vec<u8> = Vec::new();
        expected.extend_from_slice(&generation.to_le_bytes());
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.push(0);
        expected.extend_from_slice(&[0u8; SEED_LEN]);
        // record 1: imported (tag 05ff.. sorts first), root, the faddress
        // tail as components, the recorded stream, index 0, no pending
        expected.extend_from_slice(&IMPORTED_TAG);
        expected.push(1);
        expected.extend_from_slice(&IMPORTED_ROOT);
        expected.extend_from_slice(&IMPORTED_ADDRESS[PK_LEN..]);
        expected.extend_from_slice(&IMPORTED_STREAM);
        expected.extend_from_slice(&0u32.to_le_bytes());
        expected.push(0);
        expected.extend_from_slice(&[0u8; 4]);
        expected.extend_from_slice(&[0u8; 32]);
        // Version 4's tail: figures flag, reserved_balance and blk_to_live,
        // all zero with no block.
        expected.push(0);
        expected.extend_from_slice(&[0u8; 8]);
        expected.extend_from_slice(&[0u8; 8]);
        // record 2: derived, the fixture tag, account_index 1 + 28 zeros, a
        // zero first-key field, and the stream reached from the fixture seed
        expected.extend_from_slice(&DERIVED_TAG);
        expected.push(0);
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&[0u8; 28]);
        expected.extend_from_slice(&[0u8; FIRST_KEY_LEN]);
        // Written as `derive_wots_key(seed, 0).tag()`, not `stream_id(seed)`,
        // so the expected value does not share the encoder's wrapper and the
        // rotation (0) is stated explicitly.
        expected.extend_from_slice(&crate::derive::derive_wots_key(&Secret::new(DERIVED_SEED), 0).tag());
        expected.extend_from_slice(&0u32.to_le_bytes());
        expected.push(0);
        expected.extend_from_slice(&[0u8; 4]);
        expected.extend_from_slice(&[0u8; 32]);
        // Version 4's tail: figures flag, reserved_balance and blk_to_live,
        // all zero with no block.
        expected.push(0);
        expected.extend_from_slice(&[0u8; 8]);
        expected.extend_from_slice(&[0u8; 8]);
        expected
    }

    pub(super) const TEST_SALT: [u8; crypt::SALT_LEN] = [0x5A; crypt::SALT_LEN];
    // There is no test nonce seed: the KAT uses the literal `KAT_NONCE`, so
    // the expected header does not depend on `crypt::nonce_for`.

    /// The key these tests encrypt under, derived once and cached.
    ///
    /// Derived at `CHEAP_FOR_TESTS` because Miri takes hours per derivation
    /// at `Kdf::RECOMMENDED`. Every assertion reaches the image through
    /// `parse_with_key`, which takes the key directly and never re-derives it
    /// from the header.
    ///
    /// `seal_at` still writes `Kdf::RECOMMENDED` into the header, so the
    /// header's parameters do not match this key. That is safe only while no
    /// test here derives a key from a header it read.
    fn test_key() -> &'static Zeroizing<[u8; crypt::KEY_LEN]> {
        use std::sync::OnceLock;
        static KEY: OnceLock<Zeroizing<[u8; crypt::KEY_LEN]>> = OnceLock::new();
        KEY.get_or_init(|| {
            crypt::derive_key(b"format-module-test-password", &TEST_SALT, Kdf::CHEAP_FOR_TESTS)
                .expect("derive")
        })
    }

    /// The KAT's nonce, a literal rather than `nonce_for(seed, generation)`,
    /// so the expected header is independent of the encoder. `nonce_for` is
    /// checked by `the_nonce_does_not_repeat_across_a_forked_store`.
    const KAT_NONCE: [u8; crypt::NONCE_LEN] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
    ];

    /// Seals `records` under the test key and `KAT_NONCE`.
    ///
    /// The header field must stay `Kdf::RECOMMENDED`, not `CHEAP_FOR_TESTS`:
    /// `encode` takes the parameters and the key separately, so this costs
    /// nothing. The `cheapened` row in
    /// `parser_refuses_each_malformation_with_the_right_variant` writes
    /// `m_cost = 8` and expects `WrongPassword`; with `CHEAP_FOR_TESTS`
    /// (`m_cost_kib` 8) that write would change nothing.
    fn seal_at(records: &[RecordRef<'_>], generation: u64) -> Zeroizing<Vec<u8>> {
        seal_at_with(records, &Meta::new(), generation)
    }

    /// [`seal_at`] with a meta section.
    fn seal_at_with(
        records: &[RecordRef<'_>],
        meta: &Meta,
        generation: u64,
    ) -> Zeroizing<Vec<u8>> {
        let nonce = KAT_NONCE;
        encode(
            records,
            &[],
            meta,
            generation,
            None,
            Kdf::RECOMMENDED,
            &TEST_SALT,
            test_key(),
            &nonce,
        )
        .expect("encode")
    }

    /// The nonce does not repeat across a forked store.
    ///
    /// Two copies of a store (for example a restored backup) share a salt and
    /// therefore a key, and both can advance from generation *N* with
    /// different contents. A bare generation counter would then reuse a
    /// nonce under one key, which leaks the XOR of the two bodies and the
    /// Poly1305 key.
    #[test]
    fn the_nonce_does_not_repeat_across_a_forked_store() {
        let fork_a = [0x01u8; crypt::NONCE_SEED_LEN];
        let fork_b = [0x02u8; crypt::NONCE_SEED_LEN];
        // The fork: same generation, different opens.
        assert_ne!(
            crypt::nonce_for(&fork_a, 7),
            crypt::nonce_for(&fork_b, 7),
            "two opens of a forked store produced the SAME nonce at one generation. Under a \
             shared key that is keystream reuse -- the one way to break this AEAD with correct \
             code everywhere else. A bare generation counter does exactly this."
        );
        // Within one open the generation is what moves it.
        assert_ne!(
            crypt::nonce_for(&fork_a, 7),
            crypt::nonce_for(&fork_a, 8),
            "the nonce does not change with the generation"
        );
        // And it is deterministic.
        assert_eq!(crypt::nonce_for(&fork_a, 7), crypt::nonce_for(&fork_a, 7));
    }

    // ---- Published test vectors ------------------------------------------
    //
    // `published_vector_literals_match_the_vendored_rfc_text` compares every
    // byte below with the vendored standard's text, and each vendored file
    // with its recorded SHA-256. Whether the vendored copy matches the
    // publisher's is checked by hand (`docs/standards/README.md`).

    /// RFC 9106 §5.3, "Argon2id version number 19": the inputs.
    const RFC9106_PASSWORD: [u8; 32] = [0x01; 32];
    const RFC9106_SALT: [u8; 16] = [0x02; 16];
    const RFC9106_SECRET: [u8; 8] = [0x03; 8];
    const RFC9106_ASSOCIATED_DATA: [u8; 12] = [0x04; 12];
    /// "Memory: 32 KiB, Passes: 3, Parallelism: 4 lanes", in the header
    /// struct's roles, so the vector runs through the same mapping a store
    /// does.
    const RFC9106_KDF: Kdf = Kdf {
        m_cost_kib: 32,
        t_cost: 3,
        p_cost: 4,
    };
    /// RFC 9106 §5.3's 32-byte tag.
    const RFC9106_TAG: [u8; 32] = [
        0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53, 0xc9,
        0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01, 0xe6, 0x59,
    ];
    /// RFC 8439 §2.8.2's AEAD test vector. The nonce is the RFC's "32-bit
    /// fixed-common part" followed by its "IV".
    const RFC8439_KEY: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    ];
    const RFC8439_NONCE: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    const RFC8439_AAD: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    const RFC8439_PLAINTEXT: &[u8; 114] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const RFC8439_CIPHERTEXT: [u8; 114] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
        0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
        0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
        0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
        0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
        0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
        0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
        0x61, 0x16,
    ];
    const RFC8439_TAG: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
    ];

    /// The vendored standards, byte for byte (`docs/standards/README.md`
    /// gives each one's URL and hash). `include_bytes!` so the hash covers
    /// the raw file, including RFC 9106's UTF-8 byte-order mark; compile-time
    /// inclusion also works under Miri, which forbids filesystem access.
    const RFC9106_BYTES: &[u8] =
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/standards/rfc9106.txt"));
    const RFC8439_BYTES: &[u8] =
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/standards/rfc8439.txt"));
    const STANDARDS_README: &str =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/standards/README.md"));
    /// SHA-256 of each vendored file. The README states the same values, and
    /// the provenance test checks that they agree.
    const RFC9106_SHA256: [u8; 32] = [
        0x85, 0x5c, 0x06, 0xf0, 0x60, 0x37, 0x9e, 0x34, 0x28, 0x5e, 0x83, 0xa2, 0x17, 0xe9, 0x06, 0x9b,
        0x5c, 0x72, 0xe1, 0x61, 0xa1, 0xe5, 0x4d, 0xf9, 0xaf, 0x5c, 0xd8, 0x8d, 0xbb, 0x23, 0x1f, 0x31,
    ];
    const RFC8439_SHA256: [u8; 32] = [
        0x25, 0xbe, 0xf7, 0x0f, 0xbf, 0x7a, 0x07, 0xff, 0x45, 0xc2, 0xfe, 0x4c, 0xb7, 0xc6, 0xce, 0x95,
        0x4e, 0xac, 0x68, 0x74, 0x13, 0xd8, 0x61, 0x06, 0x03, 0x26, 0x8b, 0x4e, 0x44, 0x15, 0x32, 0x4c,
    ];

    fn lower_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The body of one numbered section of an RFC text, from its heading to
    /// the named next heading, both matched at column zero (the table of
    /// contents repeats them indented).
    ///
    /// # Panics
    ///
    /// If either heading does not occur exactly once at column zero.
    fn rfc_section<'a>(text: &'a str, heading: &str, next_heading: &str) -> &'a str {
        let start = format!("\n{heading}\n");
        let end = format!("\n{next_heading}\n");
        assert_eq!(
            text.matches(&start).count(),
            1,
            "heading {heading:?} does not occur exactly once at column zero; the section \
             extractor would read the wrong span"
        );
        assert_eq!(
            text.matches(&end).count(),
            1,
            "heading {next_heading:?} does not occur exactly once at column zero; the section \
             extractor would read the wrong span"
        );
        let i = text.find(&start).expect("counted above");
        let j = text[i..].find(&end).expect("counted above") + i;
        &text[i..j]
    }

    /// Collapses all whitespace, including RFC 8439's form feeds, to single
    /// spaces. Page headers remain; every needle is anchored on a label.
    fn normalize_whitespace(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The bytes between two labels in normalized RFC text.
    ///
    /// # Panics
    ///
    /// If either label is not unique in the section, or any token between
    /// them is not exactly two hex digits.
    fn hex_run_between(ws: &str, label: &str, next_label: &str) -> Vec<u8> {
        assert_eq!(ws.matches(label).count(), 1, "label {label:?} is not unique in the section");
        assert_eq!(
            ws.matches(next_label).count(),
            1,
            "label {next_label:?} is not unique in the section"
        );
        let i = ws.find(label).expect("counted") + label.len();
        let j = ws[i..].find(next_label).expect("counted") + i;
        hex_tokens(&ws[i..j], label)
    }

    /// As [`hex_run_between`], to the end of the section.
    fn hex_run_to_end(ws: &str, label: &str) -> Vec<u8> {
        assert_eq!(ws.matches(label).count(), 1, "label {label:?} is not unique in the section");
        let i = ws.find(label).expect("counted") + label.len();
        hex_tokens(&ws[i..], label)
    }

    fn hex_tokens(run: &str, label: &str) -> Vec<u8> {
        let bytes: Vec<u8> = run
            .split_whitespace()
            .map(|tok| {
                assert!(
                    tok.len() == 2 && tok.chars().all(|c| c.is_ascii_hexdigit()),
                    "after {label:?}: token {tok:?} is not two hex digits -- the run is not a \
                     bare hex dump, so the section or the label is wrong"
                );
                u8::from_str_radix(tok, 16).expect("two hex digits, checked")
            })
            .collect();
        assert!(!bytes.is_empty(), "after {label:?}: no hex at all");
        bytes
    }

    /// The RFC 8439 hexdump rows (`NNN` offset, up to sixteen bytes) that
    /// `bytes` would produce, the first prefixed with the table's label. The
    /// ASCII gutter after the bytes is not reproduced.
    fn hexdump_rows(label: &str, bytes: &[u8]) -> Vec<String> {
        bytes
            .chunks(16)
            .enumerate()
            .map(|(i, row)| {
                let hex: Vec<String> = row.iter().map(|b| format!("{b:02x}")).collect();
                let hex = hex.join(" ");
                if i == 0 {
                    format!("{label} 000 {hex}")
                } else {
                    format!("{:03} {hex}", i * 16)
                }
            })
            .collect()
    }

    /// The KDF reproduces RFC 9106 §5.3's Argon2id tag through
    /// `crypt::argon2id_v13`, the same parameter mapping `derive_key` uses.
    ///
    /// A wrong parameter role, version or algorithm, a dropped secret or
    /// associated data, or an `argon2` crate that disagrees with the RFC
    /// each give a different tag. It does not pin `Kdf::RECOMMENDED`'s
    /// values; `expected_header` does.
    ///
    /// If this fails, do not edit `RFC9106_TAG` to match: the literal is
    /// checked against the vendored RFC text separately.
    #[test]
    fn argon2id_v13_matches_the_rfc9106_vector() {
        let mut out = [0u8; 32];
        crypt::argon2id_v13(
            RFC9106_KDF,
            &RFC9106_SECRET,
            &RFC9106_ASSOCIATED_DATA,
            &RFC9106_PASSWORD,
            &RFC9106_SALT,
            &mut out,
        )
        .expect("argon2id at RFC 9106's parameters");
        assert_eq!(
            out,
            RFC9106_TAG,
            "Argon2id disagrees with RFC 9106 §5.3's recorded tag at m=32 KiB, t=3, p=4, an \
             8-byte secret and 12 bytes of associated data. Three things can cause this and only \
             one is fixed by editing code: the literal was transcribed wrong (then \
             published_vector_literals_match_the_vendored_rfc_text is red too -- start there); \
             crypt::argon2id_v13's mapping from Kdf to Argon2's parameters, its algorithm or its \
             version is wrong (this red alone); or argon2 0.5.3 disagrees with the standard \
             (report it upstream). Do NOT edit RFC9106_TAG to match this build: an expectation \
             derived from the observed value certifies the observation, which this anchor exists \
             to prevent."
        );
        println!(
            "  KDF: RFC 9106 §5.3 Argon2id tag reproduced through crypt::argon2id_v13 (32 KiB, 3 \
             passes, 4 lanes, v0x13, secret and associated data driven)"
        );
    }

    /// `derive_key` agrees with `crypt::argon2id_v13` at one cheap parameter
    /// point, with an empty secret and no associated data.
    ///
    /// This checks only that `derive_key` still goes through the function
    /// the RFC 9106 test covers. Whether the mapping is right is
    /// `argon2id_v13_matches_the_rfc9106_vector`'s check; that there is only
    /// one route to Argon2 is checked in `tests/invariants.rs`.
    #[test]
    fn derive_key_agrees_with_the_anchored_argon2id_at_cheap_parameters() {
        let password = b"a password long enough to pass the floor";
        let mut direct = [0u8; crypt::KEY_LEN];
        crypt::argon2id_v13(Kdf::CHEAP_FOR_TESTS, &[], &[], password, &TEST_SALT, &mut direct)
            .expect("argon2id");
        let via = crypt::derive_key(password, &TEST_SALT, Kdf::CHEAP_FOR_TESTS).expect("derive");
        assert_eq!(
            *via,
            direct,
            "derive_key no longer routes through crypt::argon2id_v13, so the RFC 9106 anchor no \
             longer says anything about the wallet's entry point. This check owns ONLY that call \
             structure -- it compares derive_key to argon2id_v13 at the same parameters and stays \
             green if the mapping inside argon2id_v13 is wrong; \
             argon2id_v13_matches_the_rfc9106_vector owns whether that mapping is right."
        );
    }

    /// The vector literals above match the vendored RFC texts, and each
    /// vendored file matches its recorded SHA-256.
    ///
    /// Every replayed byte is parsed back out of its RFC section with needles
    /// built from the literals. The hash shows only that the vendored copy
    /// has not changed, not that it matches the publisher's copy.
    ///
    /// RFC 9106 §5's three vectors share every input and differ only in the
    /// variant line and the tag, so the section is pinned to §5.3 first.
    #[test]
    fn published_vector_literals_match_the_vendored_rfc_text() {
        // 1. The vendored files match their recorded hashes, and the README
        //    states the same values.
        assert_eq!(
            crate::backend::native::sha256(RFC9106_BYTES),
            RFC9106_SHA256,
            "docs/standards/rfc9106.txt no longer hashes to the value recorded when it was \
             fetched (see docs/standards/README.md). That says the vendored copy moved, \
             NOT that it is or is not what rfc-editor.org serves -- this literal was typed from \
             the same fetch, so a wrong fetch is wrong on both sides and green here. Re-verify \
             by hand: curl -s https://www.rfc-editor.org/rfc/rfc9106.txt | shasum -a 256. Do \
             not update this literal to the file's new hash."
        );
        assert_eq!(
            crate::backend::native::sha256(RFC8439_BYTES),
            RFC8439_SHA256,
            "docs/standards/rfc8439.txt no longer hashes to the value recorded when it was \
             fetched (see docs/standards/README.md). The vendored copy moved; re-verify \
             against the publisher by hand and do not update this literal to the file's new \
             hash."
        );
        for (name, hash) in [("rfc9106", RFC9106_SHA256), ("rfc8439", RFC8439_SHA256)] {
            assert!(
                STANDARDS_README.contains(&lower_hex(&hash)),
                "docs/standards/README.md does not carry the {name} hash this test asserts; the \
                 copy a reader follows has drifted from the asserted one"
            );
        }
        let rfc9106 = core::str::from_utf8(RFC9106_BYTES).expect("vendored rfc9106.txt is UTF-8");
        let rfc8439 = core::str::from_utf8(RFC8439_BYTES).expect("vendored rfc8439.txt is UTF-8");

        // 2. RFC 9106 §5.3: the version, the parameters in their roles, the
        //    four inputs and the tag.
        let ws = normalize_whitespace(rfc_section(
            rfc9106,
            "5.3.  Argon2id Test Vectors",
            "6.  IANA Considerations",
        ));
        let version = format!("Argon2id version number {}", u32::from(argon2::Version::V0x13));
        assert!(
            ws.contains(&version),
            "the extracted RFC 9106 section does not say {version:?}: either the section \
             extractor read the wrong span or the vector is not for the version this wallet \
             drives"
        );
        assert_eq!(
            ws.matches("version number").count(),
            1,
            "the extracted RFC 9106 section carries more than one vector; the span is wider than \
             §5.3 and the input comparisons below could pass on a neighbouring variant's bytes"
        );
        assert_eq!(
            ws.matches("Tag:").count(),
            1,
            "the extracted RFC 9106 section carries more than one tag; the span is wider than §5.3"
        );
        let params = format!(
            "Memory: {} KiB, Passes: {}, Parallelism: {} lanes, Tag length: {} bytes",
            RFC9106_KDF.m_cost_kib,
            RFC9106_KDF.t_cost,
            RFC9106_KDF.p_cost,
            RFC9106_TAG.len()
        );
        assert!(
            ws.contains(&params),
            "RFC 9106 §5.3 does not state the parameters as {params:?}; a field of RFC9106_KDF is \
             in the wrong role or has the wrong value"
        );
        assert_eq!(
            hex_run_between(&ws, "Password[32]:", "Salt[16]:"),
            RFC9106_PASSWORD,
            "RFC9106_PASSWORD is not the password RFC 9106 §5.3 records (transcription)"
        );
        assert_eq!(
            hex_run_between(&ws, "Salt[16]:", "Secret[8]:"),
            RFC9106_SALT,
            "RFC9106_SALT is not the salt RFC 9106 §5.3 records (transcription)"
        );
        assert_eq!(
            hex_run_between(&ws, "Secret[8]:", "Associated data[12]:"),
            RFC9106_SECRET,
            "RFC9106_SECRET is not the secret RFC 9106 §5.3 records (transcription)"
        );
        assert_eq!(
            hex_run_between(&ws, "Associated data[12]:", "Pre-hashing digest:"),
            RFC9106_ASSOCIATED_DATA,
            "RFC9106_ASSOCIATED_DATA is not the associated data RFC 9106 §5.3 records \
             (transcription)"
        );
        assert_eq!(
            hex_run_to_end(&ws, "Tag:"),
            RFC9106_TAG,
            "RFC9106_TAG is not the tag RFC 9106 §5.3 records -- a transcription error in the \
             literal, not a defect in the KDF; argon2id_v13_matches_the_rfc9106_vector will be \
             red for the same reason"
        );

        // 3. RFC 8439 §2.8.2: every value as the RFC's hexdump rows, the tag
        //    as its colon-separated line, and the nonce as its two labelled
        //    parts.
        let ws = normalize_whitespace(rfc_section(
            rfc8439,
            "2.8.2.  Example and Test Vector for AEAD_CHACHA20_POLY1305",
            "3.  Implementation Advice",
        ));
        for (label, bytes) in [
            ("Plaintext:", &RFC8439_PLAINTEXT[..]),
            ("AAD:", &RFC8439_AAD[..]),
            ("Key:", &RFC8439_KEY[..]),
            ("Ciphertext:", &RFC8439_CIPHERTEXT[..]),
            ("32-bit fixed-common part:", &RFC8439_NONCE[..4]),
            ("IV:", &RFC8439_NONCE[4..]),
        ] {
            for row in hexdump_rows(label, bytes) {
                assert!(
                    ws.contains(&row),
                    "RFC 8439 §2.8.2's {label} table does not carry the row {row:?}; the RFC8439_* \
                     literal for it is not the RFC's (transcription), or the nonce is not \
                     fixed-common-part followed by IV"
                );
            }
        }
        assert_eq!(ws.matches("Tag:").count(), 1, "RFC 8439 §2.8.2 does not carry exactly one Tag:");
        let tag_line = ws[ws.find("Tag:").expect("counted") + "Tag:".len()..]
            .split_whitespace()
            .next()
            .expect("a token after Tag:");
        let tag: Vec<u8> = tag_line
            .split(':')
            .map(|tok| {
                assert!(
                    tok.len() == 2 && tok.chars().all(|c| c.is_ascii_hexdigit()),
                    "RFC 8439's tag line token {tok:?} is not two hex digits"
                );
                u8::from_str_radix(tok, 16).expect("two hex digits, checked")
            })
            .collect();
        assert_eq!(
            tag,
            RFC8439_TAG,
            "RFC8439_TAG is not the tag RFC 8439 §2.8.2 records -- a transcription error in the \
             literal, not a defect in the AEAD"
        );
        println!(
            "  provenance: both vendored RFC texts hash as recorded at fetch; RFC 9106 §5.3 and \
             RFC 8439 §2.8.2 each parsed back byte for byte against the literals replayed"
        );
    }

    /// The AEAD reproduces RFC 8439 §2.8.2's test vector.
    ///
    /// The format round trip cannot detect a primitive that is consistently
    /// wrong; a published vector can.
    #[test]
    fn chacha20poly1305_matches_rfc8439() {
        let mut buf = RFC8439_PLAINTEXT.to_vec();
        let tag = crypt::seal(&RFC8439_KEY, &RFC8439_NONCE, &RFC8439_AAD, &mut buf).expect("seal");
        // The RFC's 114-byte ciphertext and its tag.
        assert_eq!(
            buf.as_slice(),
            &RFC8439_CIPHERTEXT[..],
            "ChaCha20-Poly1305 disagrees with RFC 8439's recorded ciphertext"
        );
        assert_eq!(tag, RFC8439_TAG, "ChaCha20-Poly1305 disagrees with RFC 8439's recorded tag");
        // It opens again, and a flipped AAD byte is rejected.
        crypt::open(&RFC8439_KEY, &RFC8439_NONCE, &RFC8439_AAD, &mut buf, &tag).expect("open");
        let mut bad_aad = RFC8439_AAD;
        bad_aad[0] ^= 0x01;
        let mut sealed = RFC8439_PLAINTEXT.to_vec();
        let t2 = crypt::seal(&RFC8439_KEY, &RFC8439_NONCE, &RFC8439_AAD, &mut sealed).expect("seal");
        assert!(
            crypt::open(&RFC8439_KEY, &RFC8439_NONCE, &bad_aad, &mut sealed, &t2).is_err(),
            "a flipped AAD byte was accepted; the header is not authenticated"
        );
        println!("  AEAD: RFC 8439 §2.8.2 ciphertext and tag reproduced, AAD tamper refused");
    }

    /// The password, the salt and the parameters each change the derived
    /// key, and the same inputs give the same key. Which function the KDF is
    /// is checked by `argon2id_v13_matches_the_rfc9106_vector`.
    ///
    /// Each arm catches a defect a round trip would miss: ignoring the
    /// password (every store shares a key), the salt (stores under one
    /// password share a key) or the parameters (raising `m_cost` buys
    /// nothing).
    #[test]
    fn the_kdf_is_a_function_of_its_password_salt_and_parameters() {
        let p1 = b"password one, long enough to pass";
        let p2 = b"password two, long enough to pass";
        let s1 = [0x11u8; crypt::SALT_LEN];
        let s2 = [0x22u8; crypt::SALT_LEN];
        // Cheap parameters: only which inputs matter is tested here.
        let cheap = Kdf {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let cheaper = Kdf {
            m_cost_kib: 16,
            t_cost: 1,
            p_cost: 1,
        };
        let k = |pw: &[u8], salt: &[u8; crypt::SALT_LEN], kdf: Kdf| {
            *crypt::derive_key(pw, salt, kdf).expect("derive")
        };
        assert_eq!(k(p1, &s1, cheap), k(p1, &s1, cheap), "the KDF is not a function");
        assert_ne!(k(p1, &s1, cheap), k(p2, &s1, cheap), "the KDF ignores the password");
        assert_ne!(k(p1, &s1, cheap), k(p1, &s2, cheap), "the KDF ignores the salt");
        assert_ne!(
            k(p1, &s1, cheap),
            k(p1, &s1, cheaper),
            "the KDF ignores its parameters, so raising m_cost would buy nothing"
        );
        // An `m_cost` above the cap is refused before allocating.
        assert!(
            Kdf {
                m_cost_kib: crypt::MAX_M_COST_KIB + 1,
                t_cost: 1,
                p_cost: 1,
            }
            .checked()
            .is_err(),
            "an m_cost above the cap was accepted; a hostile file could name 64 GiB"
        );
        println!(
            "  KDF: password, salt and parameters each change the key; the function's identity \
             is argon2id_v13_matches_the_rfc9106_vector's claim, at 32 KiB/t=3/p=4 with a secret \
             and AD -- not at the shipped point"
        );
    }

    /// The encoder's image for two accounts matches the hand-assembled header
    /// and body, and parses back to the same accounts.
    ///
    /// Not under Miri: eight WOTS+ key generations are too slow under the
    /// interpreter. The same `seal_at` call is still interpreted through
    /// `good_image()`.
    #[cfg(not(miri))]
    #[test]
    fn known_answer_image_for_two_accounts() {
        let accts = two_accounts();
        let image = seal_at(&refs(&accts), 7);
        let nonce = KAT_NONCE;

        // 1. The plaintext header, byte for byte.
        let expected_header = expected_header(&nonce);
        assert_eq!(expected_header.len(), HEADER_LEN);
        assert_eq!(&image[..HEADER_LEN], &expected_header[..], "the plaintext header");

        // 2. The length, a closed formula of the record count.
        assert_eq!(image.len(), HEADER_LEN + BODY_HEADER_LEN + 2 * RECORD_LEN + TRAILER_LEN);
        assert_eq!(image.len(), 502, "51 header + (45 + 2*195) body + 16 tag");

        // 3. The decrypted body against the hand-assembled body, byte for
        //    byte.
        let f = read_header(&image).expect("header");
        let mut plain: Zeroizing<Vec<u8>> = Zeroizing::new(f.ciphertext.to_vec());
        crypt::open(test_key(), &f.header.nonce, f.aad, &mut plain, f.tag).expect("decrypt");
        assert_eq!(&plain[..], &expected_body(7)[..], "the canonical plaintext body");

        // 4. The ciphertext is not the plaintext, so the body was encrypted.
        assert_ne!(&image[HEADER_LEN..HEADER_LEN + plain.len()], &plain[..]);

        let parsed = parse_with_key(&image, test_key()).expect("parse");
        assert_eq!(parsed.generation, 7);
        assert_eq!(parsed.slots.len(), 2);
        let mut roots = 0;
        let mut sdk_records = 0;
        for (tag, slot) in parsed.slots {
            let account = slot.account.expect("both accounts parsed");
            match account.to_record() {
                AccountRecord::Imported {
                    root,
                    first_key,
                    stream_id,
                    ..
                } => {
                    assert_eq!(tag, IMPORTED_TAG);
                    assert_eq!(root.expose(), &IMPORTED_ROOT);
                    assert_eq!(&first_key[..], &IMPORTED_ADDRESS[PK_LEN..]);
                    assert_eq!(stream_id.as_bytes(), &IMPORTED_STREAM);
                    roots += 1;
                }
                AccountRecord::Derived {
                    account_index,
                    stream_id,
                    ..
                } => {
                    assert_eq!(tag, DERIVED_TAG);
                    assert_eq!(account_index, 1);
                    assert_eq!(
                        stream_id.as_bytes(),
                        &crate::derive::derive_wots_key(&Secret::new(DERIVED_SEED), 0).tag()
                    );
                }
                AccountRecord::Sdk { .. } => sdk_records += 1,
            }
        }
        assert_eq!(sdk_records, 0, "the image holds no SDK account");
        assert_eq!(roots, 1);
    }

    /// A real version-1 `accounts.mks` written by a version-1 encoder
    /// (`testdata/README.md`): an imported root `0xB7 * 32` under the
    /// unverified tag `0x1A * 20`, and `F-derive-account-1`. 242 bytes:
    /// `22 + 2*94 + 32`. Shared with `tests/keystore.rs`.
    const V1_SNAPSHOT: &[u8; 242] =
        include_bytes!("../../testdata/keystore_v1_snapshot.bin");

    /// A real version-2 `accounts.mks` written by a version-2 encoder with the
    /// two group F accounts (`testdata/README.md`). 410 bytes:
    /// `22 + 2*178 + 32`. The imported account sorts first, so bytes 22..42
    /// are `IMPORTED_TAG` and byte 42 is `1`. Shared with
    /// `tests/keystore.rs`.
    const V2_SNAPSHOT: &[u8; 410] =
        include_bytes!("../../testdata/keystore_v2_snapshot.bin");

    /// A pinned version-3 image, 290 bytes at `Kdf::RECOMMENDED`. Only its
    /// header is read here, because decrypting it takes hours under Miri;
    /// `tests/keystore.rs` opens it end to end.
    const V3_SNAPSHOT: &[u8; 290] = include_bytes!("../../testdata/keystore_v3_snapshot.bin");

    /// The version-4 byte-reproduction pin (`testdata/README.md`): one
    /// derived record with no block, at the production parameters. The
    /// version-4 read arm's whole-file refusal rows re-seal it under its own
    /// key, `v4_pin_key`.
    const V4_SNAPSHOT: &[u8; 307] = include_bytes!("../../testdata/keystore_v4_snapshot.bin");

    /// A version-3 `accounts.mks` with a reservation open, written by a
    /// version-3 encoder at `Kdf::CHEAP_FOR_TESTS` (`testdata/README.md`):
    /// `Keystore::create`, `adopt_master` (`F-address-widths`' master,
    /// `00..1f`), `add(Account::derive(master, 0))` and
    /// `persist_advance(&tag, &[0xD1; 32])`. 290 bytes:
    /// `51 + (45 + 178) + 16`, generation 3, index 1, a reservation at 0.
    /// Also read by `tests/keystore.rs`, `tests/recon.rs` and `tests/cli.rs`.
    const V3_RESERVED_SNAPSHOT: &[u8; 290] =
        include_bytes!("../../testdata/keystore_v3_reserved_snapshot.bin");

    /// A version-5 slot image with no meta section, written by this crate's
    /// own API at `Kdf::CHEAP_FOR_TESTS` under the harness's fixed entropy
    /// (`testdata/README.md`): `Keystore::create`, `adopt_master`
    /// (`F-address-widths`' master, `00..1f`),
    /// `add(Account::derive(master, 0))`. 307 bytes:
    /// `51 + (45 + 195) + 16`, a version-4 body's exact length, generation 2.
    const V5_SNAPSHOT: &[u8; 307] = include_bytes!("../../testdata/keystore_v5_snapshot.bin");

    /// [`V5_SNAPSHOT`] one commit later, with the display name "café" set
    /// through the typed accessor. 340 bytes: the bare store plus its
    /// 33-byte meta section, generation 3.
    const V5_NAMED_SNAPSHOT: &[u8; 340] =
        include_bytes!("../../testdata/keystore_v5_named_snapshot.bin");

    /// [`V5_NAMED_SNAPSHOT`] with three custom keys added through
    /// `set_meta`, one commit each: "A-priority" -> "high", "app-data" ->
    /// bytes `01 02 03 FF` (opaque, non-UTF-8 on purpose), "z-label" ->
    /// "last". 391 bytes = the bare store plus its 84-byte meta section:
    /// the count, one account frame, the name entry, then the three custom
    /// entries, which sort after it by name byte-ascending, each with the
    /// name inline (`0xFF00` + name length). Generation 6.
    const V5_CUSTOM_KEYS_SNAPSHOT: &[u8; 391] =
        include_bytes!("../../testdata/keystore_v5_custom_keys_snapshot.bin");

    /// [`V5_CUSTOM_KEYS_SNAPSHOT`] with the account archived through
    /// `set_archived` after it was named "savings". 342 bytes = the bare
    /// store plus its 35-byte meta section; generation 4; the record's
    /// flags byte is `0b100`.
    const V5_ARCHIVED_SNAPSHOT: &[u8; 342] =
        include_bytes!("../../testdata/keystore_v5_archived_snapshot.bin");

    /// [`V5_SNAPSHOT`] with an open reservation (`persist_advance`, the
    /// v3-reservation capture's digest and figures) and the account then
    /// archived: the record's flags byte is `0b101`, no meta section.
    /// 307 bytes, generation 4.
    const V5_ARCHIVED_RESERVED_SNAPSHOT: &[u8; 307] =
        include_bytes!("../../testdata/keystore_v5_archived_reserved_snapshot.bin");

    /// A version-5 slot image whose one record has no safe meaning: its
    /// flags byte is `0b011`, claiming both an open and a settled block. The
    /// account is at index 1 (advanced), so the rollback walk has a target
    /// behind it to repair to. 307 bytes, generation 2, sealed under the
    /// harness's password, salt and cheap parameters (the capture recipe is
    /// in `testdata/README.md`).
    const V5_LOCKED_SNAPSHOT: &[u8; 307] =
        include_bytes!("../../testdata/keystore_v5_locked_snapshot.bin");

    /// [`V5_LOCKED_SNAPSHOT`]'s recipe with the archive bit beside the
    /// both-blocks claim: the record's flags byte is `0b111`, so the account
    /// is locked for the same reason and the slot keeps the record's own bit
    /// 2. 307 bytes, generation 2, sealed under the same fixed inputs (the
    /// capture recipe is in `testdata/README.md`).
    const V5_LOCKED_ARCHIVED_SNAPSHOT: &[u8; 307] =
        include_bytes!("../../testdata/keystore_v5_locked_archived_snapshot.bin");

    /// [`V5_LOCKED_SNAPSHOT`]'s store with the decoration the version-5 arm
    /// tolerates instead: a spent_index of 7 while no block is occupied.
    /// 307 bytes, generation 2.
    const V5_DECORATION_SNAPSHOT: &[u8; 307] =
        include_bytes!("../../testdata/keystore_v5_decoration_snapshot.bin");

    /// The bare v5 store with one orphaned meta frame: the meta section
    /// carries a name entry for a tag with no record, as a build that could
    /// remove accounts would leave behind. 344 bytes, generation 2.
    const V5_ORPHAN_SNAPSHOT: &[u8; 344] =
        include_bytes!("../../testdata/keystore_v5_orphan_snapshot.bin");

    /// The key the captured v3 reservation was sealed under: the test
    /// harness's password and salt at `CHEAP_FOR_TESTS`. Derived once and
    /// cached. The version-5 captures are sealed under it too.
    fn captured_key() -> &'static Zeroizing<[u8; crypt::KEY_LEN]> {
        use std::sync::OnceLock;
        static KEY: OnceLock<Zeroizing<[u8; crypt::KEY_LEN]>> = OnceLock::new();
        KEY.get_or_init(|| {
            crypt::derive_key(b"harness-password-not-for-real-use", &TEST_SALT, Kdf::CHEAP_FOR_TESTS)
                .expect("derive the captured file's key")
        })
    }

    /// The key [`V4_SNAPSHOT`] was sealed under: the pin's own password and
    /// salt at `Kdf::RECOMMENDED`, the inputs
    /// `tests/keystore.rs::a_store_sealed_by_an_earlier_build_opens_and_is_reproduced_byte_for_byte`
    /// records. Derived once.
    fn v4_pin_key() -> &'static Zeroizing<[u8; crypt::KEY_LEN]> {
        use std::sync::OnceLock;
        static KEY: OnceLock<Zeroizing<[u8; crypt::KEY_LEN]>> = OnceLock::new();
        KEY.get_or_init(|| {
            crypt::derive_key(
                b"pinned-store-password-not-for-real-use",
                &[0x3C; crypt::SALT_LEN],
                Kdf::RECOMMENDED,
            )
            .expect("derive the version-4 pin's key")
        })
    }

    /// The decrypted body of a captured image, for asserting plaintext bytes
    /// the ciphertext does not show. `Zeroizing` end to end: the body holds
    /// key material.
    fn decrypted_body(image: &[u8], key: &[u8; crypt::KEY_LEN]) -> Zeroizing<Vec<u8>> {
        let f = read_header(image).expect("header");
        let aad = f.aad.to_vec();
        let mut plain: Zeroizing<Vec<u8>> = Zeroizing::new(f.ciphertext.to_vec());
        crypt::open(key, &f.header.nonce, &aad, &mut plain, f.tag).expect("decrypt a capture");
        plain
    }

    /// A version this build does not read is reported as
    /// `UnsupportedVersion` (upgrade), not as damage, and before the KDF or
    /// the tag check runs.
    ///
    /// Versions 1 and 2 are refused rather than migrated: a v2 file holds no
    /// master seed and an upgrade cannot compute one, so a migrated store
    /// would refuse every command that needs the seed. Migration is
    /// `create --from-phrase` into a fresh directory.
    #[test]
    fn an_older_format_reports_unsupported_version_before_anything_else() {
        // v1's own constants, independent of the current ones.
        const V1_HEADER_LEN: usize = 22; // magic 8 | version 2 | generation 8 | count 4
        const V1_RECORD_LEN: usize = 94;
        const V1_TRAILER_LEN: usize = 32; // sha3_256
        assert_eq!(&V1_SNAPSHOT[..8], b"MCMKSTOR");
        assert_eq!(u16::from_le_bytes([V1_SNAPSHOT[8], V1_SNAPSHOT[9]]), 1);
        assert_eq!(
            V1_SNAPSHOT.len(),
            V1_HEADER_LEN + 2 * V1_RECORD_LEN + V1_TRAILER_LEN
        );

        // The error names the first record: the imported account under tag
        // `0x1a * 20`, kind byte `1` at offset 42.
        let v1_first = Some(([0x1a; ADDR_TAG_LEN], AccountKind::Imported));
        assert_eq!(
            parse_with_key(V1_SNAPSHOT, test_key()).err(),
            Some(Error::UnsupportedVersion {
                got: 1,
                supported: VERSION,
                first_account: v1_first,
            }),
            "a v1 file must report its version, not corruption"
        );

        // The same file with its last byte destroyed still reports the
        // version, so the version is dispatched before the KDF and the AEAD.
        let mut broken = *V1_SNAPSHOT;
        let last = broken.len() - 1;
        broken[last] ^= 0xff;
        assert_eq!(
            parse_with_key(&broken, test_key()).err(),
            Some(Error::UnsupportedVersion {
                got: 1,
                supported: VERSION,
                first_account: v1_first,
            }),
            "version must be dispatched BEFORE the body is authenticated"
        );

        // A genuine version-2 file names its first account. A v1 body under
        // a forged v2 word (242 bytes, where a v2 image is 22 + n*178 + 32)
        // fails the length check and names none.
        assert_eq!(
            parse_with_key(V2_SNAPSHOT, test_key()).err(),
            Some(Error::UnsupportedVersion {
                got: 2,
                supported: VERSION,
                first_account: Some((IMPORTED_TAG, AccountKind::Imported)),
            }),
            "a version-2 store must be told to upgrade, not that it is damaged, and must name \
             its first account. It is refused rather than migrated because a v2 file holds no \
             master seed and an upgrade cannot compute one -- see this test's note."
        );
        let mut v2 = *V1_SNAPSHOT;
        v2[8..10].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            parse_with_key(&v2, test_key()).err(),
            Some(Error::UnsupportedVersion {
                got: 2,
                supported: VERSION,
                first_account: None,
            }),
            "a v1 body under a v2 version word fits no v2 layout and must name no account"
        );

        // Controls: with the version word forged to a version this build
        // reads, the same bytes are refused for another reason, never as
        // `UnsupportedVersion` naming that version. Both reach the KDF-id
        // refusal: byte 10 of the v1 capture is 2, not a known KDF id.
        let mut forged = broken;
        forged[8..10].copy_from_slice(&VERSION.to_le_bytes());
        let err = parse_with_key(&forged, test_key()).err();
        assert!(
            !matches!(err, Some(Error::UnsupportedVersion { got, .. }) if got == VERSION) && err.is_some(),
            "a v1 body under the current version word was refused as UnsupportedVersion naming \
             {VERSION}: the parser calls the version it writes unsupported: {err:?}"
        );
        let mut forged3 = broken;
        forged3[8..10].copy_from_slice(&V3_VERSION.to_le_bytes());
        let err3 = parse_with_key(&forged3, test_key()).err();
        assert!(
            !matches!(err3, Some(Error::UnsupportedVersion { got, .. }) if got == V3_VERSION) && err3.is_some(),
            "a v1 body under a version-3 word was refused as UnsupportedVersion naming 3: the \
             version-3 read arm is gone: {err3:?}"
        );

        // A version-4 image under a forged version-3 word fails the tag: the
        // version word is part of the AAD.
        let mut downgraded = good_image().to_vec();
        downgraded[8..10].copy_from_slice(&V3_VERSION.to_le_bytes());
        assert_eq!(
            parse_with_key(&downgraded, test_key()).err(),
            Some(Error::WrongPassword),
            "a version-4 image under a forged version-3 word was not refused by the tag; the \
             version word is part of the AAD and a downgrade must fail there"
        );

        // The version-3 pin's header is accepted; nothing is decrypted.
        let framed = read_header(V3_SNAPSHOT).expect("the version-3 pin's header is read");
        assert_eq!(framed.version, V3_VERSION, "the pinned image is not version 3");
        assert_eq!(framed.header.kdf, Kdf::RECOMMENDED, "the pin advertises the shipped parameter point");

        // The captured version-3 reservation reads with `figures: None` and
        // no settled block.
        let parsed = parse_with_key(V3_RESERVED_SNAPSHOT, captured_key())
            .expect("the captured version-3 reservation no longer parses: the v3 read arm moved");
        assert_eq!(parsed.generation, 3, "create, adopt, add, reserve: three commits after the empty image");
        assert_eq!(parsed.slots.len(), 1);
        let slot = parsed
            .slots
            .get(&IMPORTED_TAG)
            .expect("the capture's one account is F-address-widths' master at index 0, tag 05ff..");
        let account = slot.account.as_ref().expect("the capture's account parsed");
        assert_eq!(account.kind(), AccountKind::Derived);
        assert_eq!(account.wots_index().get(), 1, "the reservation advanced the index to 1");
        assert_eq!(
            slot.pending,
            Some(Pending {
                spent_index: WotsIndex::from_raw(0),
                digest: [0xD1; 32],
                figures: None,
            }),
            "a version-3 reservation must read back with figures: None -- declared absent, not zero"
        );
        assert_eq!(slot.settled, None, "a version-3 record has no settled block to read");
        println!(
            "  version dispatch: v1 and v2 report upgrade before the KDF runs; forged words {VERSION} and \
             {V3_VERSION} over a v1 body are refused as {err:?} / {err3:?}; a v4 image under a v3 word \
             fails the tag; the v3 pin's header and the v3 reservation capture (figures: None) both read"
        );
    }

    /// The canonical image at generation 1, built once because
    /// `two_accounts()` runs four WOTS+ key generations, which are slow under
    /// Miri. The malformation rows mutate copies.
    fn good_image() -> &'static [u8] {
        static IMAGE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        IMAGE.get_or_init(|| {
            let accts = two_accounts();
            seal_at(&refs(&accts), 1).to_vec()
        })
    }

    /// The parser refuses each malformation with the right error.
    ///
    /// * A change nobody authenticated (a flipped bit, a truncated file, a
    ///   forged header field, a wrong password) is refused by the tag before
    ///   any record byte is read, always as [`Error::WrongPassword`], so the
    ///   error is not a decryption oracle (see `crypt::open`).
    /// * A change a key holder could have made (the plaintext edited and
    ///   re-sealed) reaches the canonicality checks and gets the `Malformed`
    ///   variant naming the field.
    #[test]
    fn parser_refuses_each_malformation_with_the_right_variant() {
        let good = good_image();

        // --- Group A: refused by the AEAD, all with one answer -------------
        type Edit = Box<dyn Fn(&mut Vec<u8>)>;
        let unauthenticated: [(&str, Edit); 4] = [
            ("a flipped byte inside a record", Box::new(|v: &mut Vec<u8>| v[HEADER_LEN + 5] ^= 1) as Edit),
            ("a flipped byte in the tag", Box::new(|v: &mut Vec<u8>| { let n = v.len() - 1; v[n] ^= 1 })),
            // Salt at 8+2+1+4+4+4 = 23, nonce at 39, both inside the AAD.
            ("a forged salt in the header", Box::new(|v: &mut Vec<u8>| v[23] ^= 0xff)),
            ("a forged nonce in the header", Box::new(|v: &mut Vec<u8>| v[HEADER_LEN - 1] ^= 0xff)),
        ];
        for (what, edit) in unauthenticated {
            let mut bad = good.to_vec();
            edit(&mut bad);
            assert_eq!(
                parse_with_key(&bad, test_key()).err(),
                Some(Error::WrongPassword),
                "{what}: an unauthenticated change must be refused by the tag, as one answer"
            );
        }
        // A forged KDF parameter out of range is refused by `Kdf::checked`
        // before anything allocates, as `Range` naming the field. Only an
        // in-bounds forgery reaches the tag.
        let mut absurd = good.to_vec();
        absurd[11..15].copy_from_slice(&(crypt::MAX_M_COST_KIB + 1).to_le_bytes());
        assert!(
            matches!(parse_with_key(&absurd, test_key()), Err(Error::Range { what: "keystore kdf m_cost", .. })),
            "an m_cost above the cap must be refused before anything allocates, by name"
        );
        let mut cheapened = good.to_vec();
        cheapened[11..15].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(
            parse_with_key(&cheapened, test_key()).err(),
            Some(Error::WrongPassword),
            "an in-bounds forged m_cost must reach the tag and fail there"
        );

        // The right file under the wrong key gives the same answer. The
        // parameters must match `test_key`'s so only the password differs.
        let other = crypt::derive_key(
            b"a different password entirely",
            &TEST_SALT,
            Kdf::CHEAP_FOR_TESTS,
        )
        .expect("derive");
        assert_eq!(
            parse_with_key(good, &other).err(),
            Some(Error::WrongPassword),
            "the wrong key must give the same answer as a damaged file"
        );

        // --- Group B: refused by canonicality, reached by re-sealing -------
        //
        // The version-5 read arm locks a meaning-broken account instead of
        // refusing the file; those rows moved to
        // `meaning_broken_records_lock_their_account_and_preserve_the_bytes`.
        // What still refuses the whole file is structure no read can honor,
        // now named `Malformed`: the taxonomy's whole-file structural
        // answer.

        // duplicate tag: copy record 1's tag over record 2's
        let dup = reseal(good, |p| {
            p.copy_within(BODY_HEADER_LEN..BODY_HEADER_LEN + ADDR_TAG_LEN, BODY_HEADER_LEN + RECORD_LEN)
        });
        assert!(matches!(
            parse_with_key(&dup, test_key()),
            Err(Error::Malformed { what: "records not strictly ascending by tag", .. })
        ));

        // The master-seed flag is 0 but the bytes are not, and a flag
        // outside 0..=1.
        let dirty_master = reseal(good, |p| p[8 + 4 + 1] = 0xff);
        assert!(matches!(
            parse_with_key(&dirty_master, test_key()),
            Err(Error::Malformed { what: "master seed present flag is 0 with non-zero bytes", .. })
        ));
        let bad_flag = reseal(good, |p| p[8 + 4] = 2);
        assert!(matches!(
            parse_with_key(&bad_flag, test_key()),
            Err(Error::Malformed { what: "master seed present flag is not 0 or 1", .. })
        ));

        // A version-3 record never has state 2, so the v3 read arm refuses
        // the file, as shipped, now as `Malformed`. Reached by re-sealing
        // the captured v3 file under its own key.
        let v3_state_2 = reseal_with(captured_key(), V3_RESERVED_SNAPSHOT, |p| {
            p[BODY_HEADER_LEN + PENDING_FLAG_OFF] = 2
        });
        assert!(
            matches!(parse_with_key(&v3_state_2, captured_key()), Err(Error::Malformed { what: "pending flag", .. })),
            "a version-3 image never carries pending state 2, and the v3 read arm accepted one"
        );

        // The version-4 arm keeps its shipped whole-file strictness: an
        // undefined state byte and a violated spent-index relation refuse
        // the file, they do not lock an account. Reached by re-sealing the
        // version-4 pin under its own key; its record sits at index 0 with
        // no block, so the relation row breaks the relation alone.
        let v4_bad_state = reseal_with(v4_pin_key(), V4_SNAPSHOT, |p| {
            p[BODY_HEADER_LEN + PENDING_FLAG_OFF] = 3
        });
        assert!(
            matches!(parse_with_key(&v4_bad_state, v4_pin_key()), Err(Error::Malformed { what: "pending flag", .. })),
            "a version-4 image with an undefined state byte did not refuse the file"
        );
        let v4_bad_relation = reseal_with(v4_pin_key(), V4_SNAPSHOT, |p| {
            p[BODY_HEADER_LEN + PENDING_FLAG_OFF] = 1
        });
        assert!(
            matches!(
                parse_with_key(&v4_bad_relation, v4_pin_key()),
                Err(Error::Malformed { what: "pending index does not precede wots_index by one", .. })
            ),
            "a version-4 image with a violated spent-index relation did not refuse the file"
        );

        // --- Group C: every prefix, and one byte too many ------------------
        //
        // None of these may panic.
        for n in 0..good.len() {
            assert!(parse_with_key(&good[..n], test_key()).is_err(), "prefix {n} parsed");
        }
        let mut longer = good.to_vec();
        longer.push(0);
        assert!(parse_with_key(&longer, test_key()).is_err());

        // Control: the untouched image still parses.
        assert!(parse_with_key(good, test_key()).is_ok(), "the good image stopped parsing");
        println!(
            "  malformations: 5 refused by the tag as one answer, 4 whole-file structural \
             refusals (the rest moved to the lock and tolerance ledgers), {} prefixes",
            good.len()
        );
    }

    /// The version-5 read arm's two ledgers, at the byte seam.
    ///
    /// * A meaning failure locks exactly its account: flags claiming both
    ///   blocks (0b011, 0b111), a bit above bit 2, a violated spent-index
    ///   relation and a figures byte outside 0 and 1 each leave the other
    ///   account live, the account's
    ///   record in the slot verbatim, and a reason in the lock. A parse
    ///   followed by a re-encode under the same fixed salt and nonce is
    ///   byte-identical: the locked record rides through the rewrite
    ///   unchanged.
    /// * Decoration without meaning (fields set while no block is occupied,
    ///   a figures value under figures == 0, a derived record's nonzero
    ///   absent fields) is tolerated on open with a `tolerated` entry, and
    ///   the re-encode writes the clean image: the next rewrite normalizes
    ///   it.
    ///
    /// Not under Miri: the WOTS+ key generations are too slow under the
    /// interpreter.
    #[cfg(not(miri))]
    #[test]
    fn meaning_broken_records_lock_their_account_and_preserve_the_bytes() {
        let accts = two_accounts();
        let base = seal_at(&refs(&accts), 7);
        let at = |record: usize, off: usize| BODY_HEADER_LEN + record * RECORD_LEN + off;

        // The lock rows, each against record 0 (the imported account, which
        // sorts first; the derived record at 1 stays live). The relation row
        // must put wots_index past the block's spent_index first, so only
        // the relation is broken.
        type Edit<'a> = &'a dyn Fn(&mut Vec<u8>);
        let lock_rows: [(&str, Edit); 4] = [
            (
                "the record claims both an open and a settled block",
                &|p: &mut Vec<u8>| p[at(0, PENDING_FLAG_OFF)] = 0b011,
            ),
            (
                "the flags byte carries a bit this build does not define",
                &|p: &mut Vec<u8>| p[at(0, PENDING_FLAG_OFF)] = 0b1000,
            ),
            (
                "spent_index + 1 is not wots_index while a block is occupied",
                &|p: &mut Vec<u8>| {
                    p[at(0, WOTS_INDEX_OFF)] = 2;
                    p[at(0, PENDING_FLAG_OFF)] = 1;
                },
            ),
            (
                "the figures byte is neither 0 nor 1",
                &|p: &mut Vec<u8>| {
                    p[at(0, PENDING_FLAG_OFF)] = 1;
                    p[at(0, FIGURES_FLAG_OFF)] = 2;
                },
            ),
        ];
        for (reason, edit) in lock_rows {
            let image = reseal(&base, edit);
            let parsed = parse_with_key(&image, test_key())
                .unwrap_or_else(|e| panic!("a meaning-broken record refused the file: {e}"));
            assert!(parsed.tolerated.is_empty(), "a lock row reported tolerance: {:?}", parsed.tolerated);
            let locked = parsed.slots.get(&IMPORTED_TAG).expect("the locked slot");
            let lock = locked.lock.as_ref().expect("the meaning failure did not lock its account");
            assert_eq!(lock.reason, reason, "the lock's reason names what cannot be honored");
            assert_eq!(
                locked.account.as_ref().expect("the kind parsed, so the account is present").tag(),
                IMPORTED_TAG,
                "the locked slot lost its account"
            );
            assert_eq!(locked.pending, None, "a locked slot carries no block meaning");
            // The other account is untouched and live.
            let live = parsed.slots.get(&DERIVED_TAG).expect("the other account");
            assert!(live.lock.is_none(), "a lock spread to another account");
            // Verbatim round trip: re-encode what the parser holds under the
            // same fixed salt and nonce.
            let rerefs: Vec<RecordRef<'_>> = parsed
                .slots
                .iter()
                .filter_map(|(t, s)| {
                    if s.lock.is_some() {
                        return None;
                    }
                    let account = s.account.as_ref()?;
                    Some(RecordRef {
                        tag: *t,
                        account,
                        wots_index: account.wots_index(),
                        pending: s.pending,
                        settled: s.settled,
                        archived: s.archived,
                    })
                })
                .collect();
            let locked_records: Vec<LockedRecord<'_>> = parsed
                .slots
                .iter()
                .filter_map(|(t, s)| {
                    s.lock.as_ref().map(|lock| LockedRecord {
                        tag: *t,
                        raw: &lock.raw,
                    })
                })
                .collect();
            let resealed = encode(
                &rerefs,
                &locked_records,
                &parsed.meta,
                parsed.generation,
                None,
                Kdf::RECOMMENDED,
                &TEST_SALT,
                test_key(),
                &KAT_NONCE,
            )
            .expect("re-encode the locked state");
            assert_eq!(
                resealed.as_slice(),
                image.as_slice(),
                "the locked record's bytes did not ride through the rewrite verbatim"
            );
        }

        // The tolerance rows: decoration without meaning parses to clean
        // meaning, is reported, and the next rewrite writes the clean image.
        let tolerance_rows: [Edit; 4] = [
            // Fields set while no block is occupied.
            &|p: &mut Vec<u8>| p[at(0, SPENT_OFF)] = 7,
            // A figures value under figures == 0.
            &|p: &mut Vec<u8>| p[at(0, RESERVED_BALANCE_OFF)] = 7,
            // A figures block recorded with no block occupied.
            &|p: &mut Vec<u8>| p[at(0, FIGURES_FLAG_OFF)] = 1,
            // A derived record's nonzero absent field (record 1 is derived).
            &|p: &mut Vec<u8>| p[at(1, FIRST_OFF)] = 1,
        ];
        for edit in tolerance_rows {
            let image = reseal(&base, edit);
            let parsed = parse_with_key(&image, test_key())
                .unwrap_or_else(|e| panic!("tolerated decoration refused the file: {e}"));
            assert_eq!(parsed.tolerated.len(), 1, "the decoration was not reported: {:?}", parsed.tolerated);
            assert!(
                parsed.tolerated.iter().all(|(_, what)| what.contains("zeroed on the next write")),
                "the tolerance notice does not say what the rewrite does: {:?}",
                parsed.tolerated
            );
            for (tag, slot) in &parsed.slots {
                assert!(slot.lock.is_none(), "decoration locked {tag:?}");
            }
            // The clean rewrite: same generation, records and meta, no
            // decoration.
            let rerefs: Vec<RecordRef<'_>> = parsed
                .slots
                .iter()
                .filter_map(|(t, s)| {
                    s.account.as_ref().map(|account| RecordRef {
                        tag: *t,
                        account,
                        wots_index: account.wots_index(),
                        pending: s.pending,
                        settled: s.settled,
                        archived: s.archived,
                    })
                })
                .collect();
            let resealed = encode(
                &rerefs,
                &[],
                &parsed.meta,
                parsed.generation,
                None,
                Kdf::RECOMMENDED,
                &TEST_SALT,
                test_key(),
                &KAT_NONCE,
            )
            .expect("re-encode the tolerated state");
            assert_eq!(
                resealed.as_slice(),
                base.as_slice(),
                "the rewrite did not write the clean image over tolerated decoration"
            );
        }
        // An unknown kind: the record's bytes build no account this build
        // reads, so the lock carries the reason and the verbatim bytes and
        // no account. The other account stays live, and the record rides
        // the rewrite verbatim.
        let unknown = reseal(&base, |p| p[BODY_HEADER_LEN + ADDR_TAG_LEN] = 3);
        let parsed = parse_with_key(&unknown, test_key())
            .unwrap_or_else(|e| panic!("an unknown kind refused the file: {e}"));
        assert!(parsed.tolerated.is_empty(), "an unknown kind reported tolerance: {:?}", parsed.tolerated);
        let locked = parsed.slots.get(&IMPORTED_TAG).expect("the unknown kind's slot");
        let lock = locked.lock.as_ref().expect("an unknown kind did not lock its account");
        assert_eq!(lock.reason, "the record's kind byte is not one this build reads");
        assert!(locked.account.is_none(), "an unknown kind built an account");
        assert!(parsed.slots.get(&DERIVED_TAG).expect("the other account").lock.is_none(), "the lock spread");
        let rerefs: Vec<RecordRef<'_>> = parsed
            .slots
            .iter()
            .filter_map(|(t, s)| {
                let account = s.account.as_ref()?;
                Some(RecordRef {
                    tag: *t,
                    account,
                    wots_index: account.wots_index(),
                    pending: s.pending,
                    settled: s.settled,
                    archived: s.archived,
                })
            })
            .collect();
        let resealed = encode(
            &rerefs,
            &[LockedRecord {
                tag: IMPORTED_TAG,
                raw: &lock.raw,
            }],
            &parsed.meta,
            parsed.generation,
            None,
            Kdf::RECOMMENDED,
            &TEST_SALT,
            test_key(),
            &KAT_NONCE,
        )
        .expect("re-encode the unknown-kind lock");
        assert_eq!(
            resealed.as_slice(),
            unknown.as_slice(),
            "the unknown-kind record's bytes did not ride through the rewrite verbatim"
        );

        // Records out of tag order: the same two records, swapped. The read
        // tolerates the order and reports it, and the rewrite rebuilds the
        // canonical order, so the re-encode is the original image again.
        let swapped = reseal(&base, |p| {
            let (a, b) = (BODY_HEADER_LEN, BODY_HEADER_LEN + RECORD_LEN);
            for i in 0..RECORD_LEN {
                p.swap(a + i, b + i);
            }
        });
        let parsed = parse_with_key(&swapped, test_key())
            .unwrap_or_else(|e| panic!("out-of-order records refused the file: {e}"));
        assert_eq!(
            parsed.tolerated,
            vec![(IMPORTED_TAG, "records were not in tag order (rebuilt on the next write)")],
            "the out-of-order records were not reported, or reported for the wrong record"
        );
        for (tag, slot) in &parsed.slots {
            assert!(slot.lock.is_none(), "out-of-order records locked {tag:?}");
        }
        let rerefs: Vec<RecordRef<'_>> = parsed
            .slots
            .iter()
            .filter_map(|(t, s)| {
                let account = s.account.as_ref()?;
                Some(RecordRef {
                    tag: *t,
                    account,
                    wots_index: account.wots_index(),
                    pending: s.pending,
                    settled: s.settled,
                    archived: s.archived,
                })
            })
            .collect();
        let resealed = encode(
            &rerefs,
            &[],
            &parsed.meta,
            parsed.generation,
            None,
            Kdf::RECOMMENDED,
            &TEST_SALT,
            test_key(),
            &KAT_NONCE,
        )
        .expect("re-encode the out-of-order state");
        assert_eq!(
            resealed.as_slice(),
            base.as_slice(),
            "the rewrite did not rebuild the records into tag order"
        );

        println!(
            "  locks and tolerance: four meaning failures lock exactly their account and ride \
             through a rewrite verbatim, an unknown kind locks without an account, four \
             decorations and out-of-order records are tolerated, reported and normalized by \
             the next rewrite"
        );
    }

    /// Field offsets inside one record, derived from the layout.
    /// `BTL_OFF + 8` is the record length.
    const FIRST_OFF: usize = ADDR_TAG_LEN + 1 + 32;
    const STREAM_OFF: usize = FIRST_OFF + FIRST_KEY_LEN;
    const WOTS_INDEX_OFF: usize = STREAM_OFF + ADDR_TAG_LEN;
    const PENDING_FLAG_OFF: usize = WOTS_INDEX_OFF + 4;
    const SPENT_OFF: usize = PENDING_FLAG_OFF + 1;
    const DIGEST_OFF: usize = SPENT_OFF + 4;
    const FIGURES_FLAG_OFF: usize = DIGEST_OFF + 32;
    const RESERVED_BALANCE_OFF: usize = FIGURES_FLAG_OFF + 1;

    /// Decrypts an image, passes its plaintext to `edit`, and re-seals it, so
    /// a test can reach the canonicality checks behind the AEAD.
    fn reseal(image: &[u8], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        reseal_with(test_key(), image, edit)
    }

    /// [`reseal`] under a given key.
    fn reseal_with(key: &[u8; crypt::KEY_LEN], image: &[u8], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let f = read_header(image).expect("header");
        let aad = f.aad.to_vec();
        let mut plain: Zeroizing<Vec<u8>> = Zeroizing::new(f.ciphertext.to_vec());
        crypt::open(key, &f.header.nonce, &aad, &mut plain, f.tag).expect("decrypt");
        // A copy of decrypted plaintext, so it is `Zeroizing` too.
        let mut edited: Zeroizing<Vec<u8>> = Zeroizing::new(plain.to_vec());
        edit(&mut edited);
        let new_tag = crypt::seal(key, &f.header.nonce, &aad, &mut edited).expect("seal");
        let mut out = aad;
        out.extend_from_slice(&edited);
        out.extend_from_slice(&new_tag);
        out
    }

    /// `MAX_IMAGE_LEN` is the records at the account cap plus the meta
    /// section at its cap, and one record more is refused. Checked on the
    /// length functions and the gate rather than by building a full-size
    /// image.
    ///
    /// * `image_len(MAX_ACCOUNTS) + MAX_META_SECTION_LEN == MAX_IMAGE_LEN`:
    ///   the hand-written sum and the formula agree, including
    ///   `BODY_HEADER_LEN` and the meta cap.
    /// * `image_len(MAX_ACCOUNTS + 1) + MAX_META_SECTION_LEN > MAX_IMAGE_LEN`:
    ///   one record more than the cap, with the meta section full, is over
    ///   the length gate.
    /// * `read_header` lets a zeroed buffer of exactly `MAX_IMAGE_LEN` bytes
    ///   past its length gate (it then fails at the magic) and refuses one
    ///   byte more as `Range` naming both bounds.
    /// * `image_len(0) == MIN_IMAGE_LEN`.
    ///
    /// Not covered: the `count > MAX_ACCOUNTS` refusals in `encode` and
    /// `parse_with_key`.
    #[test]
    fn max_image_len_is_the_cap_image_and_one_record_more_is_refused() {
        assert_eq!(
            image_len(MAX_ACCOUNTS).map(|len| len + MAX_META_SECTION_LEN),
            Some(MAX_IMAGE_LEN),
            "MAX_IMAGE_LEN is not the records at the account cap plus the meta section at its \
             cap: a store at both caps encodes and is then refused on read by the length gate, \
             or a legal image is refused as over-long. The cap's image and the hand-written sum \
             must agree"
        );
        let one_more = image_len(MAX_ACCOUNTS + 1)
            .expect("one record past the cap does not overflow usize")
            + MAX_META_SECTION_LEN;
        assert!(
            one_more > MAX_IMAGE_LEN,
            "one record more than the cap with the meta section full ({one_more} bytes) is \
             admitted by MAX_IMAGE_LEN ({MAX_IMAGE_LEN}); the cap no longer refuses one record \
             more"
        );
        assert!(
            image_len(MAX_ACCOUNTS + 1).expect("no overflow") <= MAX_IMAGE_LEN,
            "one bare record more exceeds MAX_IMAGE_LEN: the gate would refuse a legal image \
             that fills only the records"
        );
        assert_eq!(
            image_len(0),
            Some(MIN_IMAGE_LEN),
            "MIN_IMAGE_LEN is not image_len(0): the Range read_header reports names a minimum \
             no version-3 writer produces"
        );
        // The gate itself, on zeroed buffers.
        let at_cap = vec![0u8; MAX_IMAGE_LEN];
        let verdict = read_header(&at_cap).err();
        assert!(
            matches!(verdict, Some(Error::Malformed { what: "magic", offset: 0 })),
            "a buffer of exactly MAX_IMAGE_LEN bytes did not get past read_header's length gate \
             to the magic check: {verdict:?}. The gate refuses the cap's own image"
        );
        let over = vec![0u8; MAX_IMAGE_LEN + 1];
        let verdict = read_header(&over).err();
        assert!(
            matches!(
                verdict,
                Some(Error::Range { what: "keystore image length", min, max, got })
                    if got == (MAX_IMAGE_LEN + 1) as u64
                        && min == MIN_IMAGE_LEN as u64
                        && max == MAX_IMAGE_LEN as u64
            ),
            "a buffer one byte over MAX_IMAGE_LEN was not refused by the length gate as Range \
             naming both bounds: {verdict:?}"
        );
        println!(
            "  image cap: image_len({MAX_ACCOUNTS}) + MAX_META_SECTION_LEN == MAX_IMAGE_LEN == \
             {MAX_IMAGE_LEN}; one record more with the meta section full is {one_more} and \
             refused; the gate admits exactly the cap; image_len(0) == MIN_IMAGE_LEN == \
             {MIN_IMAGE_LEN}"
        );
    }

    /// `encode` refuses the same pending relation `parse_with_key` refuses, in
    /// both occupied states, and round-trips consistent blocks.
    ///
    /// * An open reservation with figures, built as `persist_advance` builds
    ///   one, round-trips intact.
    /// * `figures: None` round-trips as `None`, not as recorded zeros.
    /// * A settled block round-trips as settled, with no open reservation.
    /// * Four inconsistent relations, including one whose `+ 1` overflows,
    ///   are refused in each state before sealing, as `Malformed` with the
    ///   parser's `what`.
    ///
    /// Not under Miri: the WOTS+ key generations and parses are too slow
    /// under the interpreter.
    #[cfg(not(miri))]
    #[test]
    fn encode_refuses_the_pending_relation_the_parser_refuses() {
        let accts = two_accounts();
        let (tag, account, _) = &accts[0];
        let digest = [0xD1u8; 32];
        let figures = Figures {
            reserved_balance: 5_000_000,
            blk_to_live: 4_242,
        };
        let at_zero = |figures: Option<Figures>| Pending {
            spent_index: WotsIndex::from_raw(0),
            digest,
            figures,
        };

        // 1. An open reservation with its figures, as persist_advance builds one.
        let consistent = [RecordRef {
            tag: *tag,
            account,
            wots_index: WotsIndex::from_raw(1),
            pending: Some(at_zero(Some(figures))),
            settled: None,
            archived: false,
        }];
        let image = seal_at(&consistent, 3);
        let parsed = parse_with_key(&image, test_key()).expect(
            "encode or parse refused a reservation built as persist_advance builds one \
             (spent_index 0 under wots_index 1, figures recorded)",
        );
        let slot = parsed
            .slots
            .get(tag)
            .expect("the record is in the parsed state");
        let account = slot.account.as_ref().expect("the account parsed");
        assert_eq!(
            account.wots_index().get(),
            1,
            "wots_index did not round-trip beside a reservation"
        );
        assert_eq!(
            slot.pending,
            Some(at_zero(Some(figures))),
            "the reservation, figures included, did not round-trip through encode and parse"
        );
        assert_eq!(slot.settled, None, "an open reservation came back with a settled block beside it");

        // 2. The migrated shape: figures absent stays absent.
        let migrated = [RecordRef {
            tag: *tag,
            account,
            wots_index: WotsIndex::from_raw(1),
            pending: Some(at_zero(None)),
            settled: None,
            archived: false,
        }];
        let parsed = parse_with_key(&seal_at(&migrated, 4), test_key()).expect("the migrated shape seals and parses");
        assert_eq!(
            parsed.slots.get(tag).expect("in the parsed state").pending,
            Some(at_zero(None)),
            "figures: None did not round-trip as None. An encoder that writes the flag as 1 over \
             zeros fabricates a recorded zero balance for a migrated reservation, which the \
             declared-absent state exists to avoid"
        );

        // 3. The settled block, retained with its figures.
        let settled = [RecordRef {
            tag: *tag,
            account,
            wots_index: WotsIndex::from_raw(1),
            pending: None,
            settled: Some(at_zero(Some(figures))),
            archived: false,
        }];
        let parsed = parse_with_key(&seal_at(&settled, 5), test_key()).expect("a settled block seals and parses");
        let slot = parsed.slots.get(tag).expect("in the parsed state");
        assert_eq!(
            slot.settled,
            Some(at_zero(Some(figures))),
            "the retained settled block did not round-trip with its figures"
        );
        assert_eq!(slot.pending, None, "a settled block came back as an open reservation");

        // 4. The relation, refused in both occupied states.
        let mut refused = 0usize;
        for (spent, wots, why) in [
            (1u32, 1u32, "spent_index equal to wots_index"),
            (0, 2, "spent_index two behind wots_index"),
            (1, 0, "spent_index ahead of wots_index"),
            (u32::MAX, 0, "spent_index at u32::MAX, where the + 1 overflows"),
        ] {
            let block = Pending {
                spent_index: WotsIndex::from_raw(spent),
                digest,
                figures: Some(figures),
            };
            for (state, pending, settled) in [("open", Some(block), None), ("settled", None, Some(block))] {
                let bad = [RecordRef {
                    tag: *tag,
                    account,
                    wots_index: WotsIndex::from_raw(wots),
                    pending,
                    settled,
                    archived: false,
                }];
                let err = encode(&bad, &[], &Meta::new(), 3, None, Kdf::RECOMMENDED, &TEST_SALT, test_key(), &KAT_NONCE).err();
                assert!(
                    matches!(
                        err,
                        Some(Error::Malformed {
                            what: "pending index does not precede wots_index by one",
                            ..
                        })
                    ),
                    "encode sealed a {state} block with {why} ({spent} under {wots}), or refused it \
                     under another name: {err:?}. The parser refuses exactly this relation, so an \
                     image encode emits here is authenticated garbage -- refused after the tag \
                     verifies, indistinguishable to an operator from a damaged file"
                );
                refused += 1;
            }
        }
        assert_eq!(refused, 8);
        println!(
            "  encode: a reservation with figures, the migrated shape and a settled block each \
             round-trip; {refused} inconsistent blocks refused before sealing, under the parser's own \
             name"
        );
    }

    /// One derived account, built once and cached, for tests that need any
    /// record.
    // Not under Miri: its only caller is gated out under Miri.
    #[cfg(not(miri))]
    fn one_account() -> &'static (Tag, Account) {
        static ACCOUNT: std::sync::OnceLock<(Tag, Account)> = std::sync::OnceLock::new();
        ACCOUNT.get_or_init(|| {
            let a = Account::derive(&Secret::new(DERIVED_MASTER), 1);
            (a.tag(), a)
        })
    }

    /// `encode` refuses a record with both an open and a settled block, a
    /// state the file cannot express. Controls: each half alone seals and
    /// reads back.
    ///
    /// Not under Miri: the WOTS+ key generations are too slow under the
    /// interpreter.
    #[cfg(not(miri))]
    #[test]
    fn encode_refuses_both_an_open_and_a_settled_block_in_one_record() {
        let (tag, account) = one_account();
        let block = Pending {
            spent_index: WotsIndex::from_raw(1),
            digest: [0xD2; 32],
            figures: Some(Figures {
                reserved_balance: 1,
                blk_to_live: 0,
            }),
        };
        let record = |pending: Option<Pending>, settled: Option<Pending>| {
            [RecordRef {
                tag: *tag,
                account,
                wots_index: WotsIndex::from_raw(2),
                pending,
                settled,
                archived: false,
            }]
        };
        let err = encode(&record(Some(block), Some(block)), &[], &Meta::new(), 3, None, Kdf::RECOMMENDED, &TEST_SALT, test_key(), &KAT_NONCE).err();
        assert!(
            matches!(
                err,
                Some(Error::Malformed {
                    what: "both an open and a settled reservation in one record",
                    ..
                })
            ),
            "encode sealed a record carrying both an open and a settled block, or refused it under \
             another name: {err:?}. The record's one pending byte cannot express both, so whichever \
             the encoder picked would be a silent default over the other"
        );
        // Controls: either half alone seals and reads back.
        for (what, pending, settled) in [("open", Some(block), None), ("settled", None, Some(block))] {
            let image = encode(&record(pending, settled), &[], &Meta::new(), 3, None, Kdf::RECOMMENDED, &TEST_SALT, test_key(), &KAT_NONCE)
                .unwrap_or_else(|e| panic!("the {what} half alone did not seal: {e}"));
            let parsed = parse_with_key(&image, test_key()).unwrap_or_else(|e| panic!("the {what} half alone did not parse: {e}"));
            let slot = parsed.slots.get(tag).expect("in the parsed state");
            assert_eq!((slot.pending, slot.settled), (pending, settled), "the {what} half did not round-trip");
        }
        println!("  encode: both blocks in one record refused before sealing; each half alone round-trips");
    }

    /// The record's flags byte at the byte seam: bit 2 is the archive flag,
    /// it composes with the two block bits, and the odd states lock their
    /// account alone.
    ///
    /// * An archived record encodes as 0b100 with no block, 0b101 with an
    ///   open reservation, 0b110 with a retained settled block, and parses
    ///   back to the same blocks and the same archive state.
    /// * Values 0, 1 and 2 decode exactly as version 4 decoded them, which
    ///   is why a v4 record upgrades byte-identically; the crossing's own
    ///   proof lives in `tests/keystore.rs`.
    /// * 0b011 and 0b111 claim both blocks, and any bit above bit 2 is a
    ///   state this build does not define: each locks its account alone as
    ///   `UnexpectedState` -- the file opens, the record's bytes are
    ///   preserved verbatim, and the lock's reason names the flags byte.
    /// * Setting the archive bit changes exactly one byte of the image: the
    ///   record's other fields carry no opinion about it.
    ///
    /// Not under Miri: the WOTS+ key generations are too slow under the
    /// interpreter.
    #[cfg(not(miri))]
    #[test]
    fn the_flags_byte_carries_the_archive_bit_and_refuses_the_odd_states() {
        let (tag, account) = one_account();
        let block = Pending {
            spent_index: WotsIndex::from_raw(1),
            digest: [0xD2; 32],
            figures: Some(Figures {
                reserved_balance: 1,
                blk_to_live: 0,
            }),
        };
        let record = |archived: bool, pending: Option<Pending>, settled: Option<Pending>| {
            [RecordRef {
                tag: *tag,
                account,
                wots_index: WotsIndex::from_raw(2),
                pending,
                settled,
                archived,
            }]
        };

        // The three composed states encode and parse back, blocks intact.
        for (flags, pending, settled) in [
            (0b100u8, None, None),
            (0b101, Some(block), None),
            (0b110, None, Some(block)),
        ] {
            let image = seal_at_with(&record(true, pending, settled), &Meta::new(), 3);
            let at = BODY_HEADER_LEN + PENDING_FLAG_OFF;
            let plain = decrypted_body(&image, test_key());
            assert_eq!(
                plain[at], flags,
                "the archived record with {pending:?}/{settled:?} did not encode as flags {flags:#05b}"
            );
            let parsed = parse_with_key(&image, test_key())
                .unwrap_or_else(|e| panic!("flags {flags:#05b} did not parse: {e}"));
            let slot = parsed.slots.get(tag).expect("the parsed slot");
            assert!(slot.archived, "flags {flags:#05b} parsed as not archived");
            assert_eq!((slot.pending, slot.settled), (pending, settled), "flags {flags:#05b} did not keep its blocks");
        }

        // Values 0, 1 and 2 decode as version 4 decoded them: bit 2 clear.
        let image = seal_at_with(&record(false, Some(block), None), &Meta::new(), 3);
        let plain = decrypted_body(&image, test_key());
        assert_eq!(plain[BODY_HEADER_LEN + PENDING_FLAG_OFF], 0b001, "an unarchived reservation did not encode as 1");
        let parsed = parse_with_key(&image, test_key()).expect("0b001 did not parse");
        let slot = parsed.slots.get(tag).expect("the parsed slot");
        assert!(!slot.archived, "0b001 parsed as archived");
        assert_eq!((slot.pending, slot.settled), (Some(block), None), "0b001 did not decode as version 4 does");

        // The odd states are locks now (the taxonomy: a meaning failure
        // locks its account, ticket 04): 0b011 and 0b111 claim both blocks,
        // and any bit above bit 2 is a state this build does not define.
        // Each opens with the account locked, its bytes verbatim.
        let good = seal_at_with(&record(false, None, None), &Meta::new(), 3);
        let at = BODY_HEADER_LEN + PENDING_FLAG_OFF;
        for flags in [0b011u8, 0b111, 0b1000, 0b1001, 0b1111] {
            let odd = reseal(&good, |p| p[at] = flags);
            let parsed = parse_with_key(&odd, test_key())
                .unwrap_or_else(|e| panic!("flags {flags:#05b} refused the file: {e}"));
            let slot = parsed.slots.get(tag).expect("the locked slot");
            let lock = slot.lock.as_ref().expect("flags {flags:#05b} did not lock the account");
            assert!(
                lock.reason.contains("flags byte") || lock.reason.contains("both an open"),
                "flags {flags:#05b} locked the account for the wrong reason: {}",
                lock.reason
            );
            assert_eq!(
                slot.archived,
                flags & 0b100 != 0,
                "the locked slot did not keep the record's own archive bit for flags {flags:#05b}"
            );
        }

        // Setting bit 2 alone changes exactly one byte: flags 0b000 ->
        // 0b100 with every other record byte identical.
        let archived = seal_at_with(&record(true, None, None), &Meta::new(), 3);
        let plain_good = decrypted_body(&good, test_key());
        let plain_archived = decrypted_body(&archived, test_key());
        assert_eq!(plain_good.len(), plain_archived.len(), "the archive bit changed the record's length");
        let diffs: Vec<usize> = (0..plain_good.len()).filter(|&i| plain_good[i] != plain_archived[i]).collect();
        assert_eq!(diffs, vec![at], "the archive bit changed bytes other than the flags byte: {diffs:?}");
        println!(
            "  flags byte: 0b100, 0b101 and 0b110 carry the archive bit beside both block bits; \
             0b011 and 0b111 and bits above bit 2 lock the account; setting bit 2 changes one byte"
        );
    }

    /// The meta section rides inside the ciphertext, after the records, and
    /// is omitted when empty; an orphan tag is preserved verbatim.
    ///
    /// * A metadata-free image is 502 bytes, the two-account version-4
    ///   length, and parses with an empty meta map.
    /// * An image with a display name on one record and two entries on a tag
    ///   that matches no record is exactly that much longer, and every entry
    ///   comes back: the name, the ghost name, and the unassigned id, whose
    ///   bytes a newer build could have written and this one has no opinion
    ///   on.
    ///
    /// Not under Miri: the WOTS+ key generations are too slow under the
    /// interpreter.
    #[cfg(not(miri))]
    #[test]
    fn a_meta_section_round_trips_and_an_orphan_tag_is_preserved() {
        let accts = two_accounts();
        let orphan_tag = [0xEEu8; ADDR_TAG_LEN];
        let mut meta: Meta = Meta::new();
        meta.insert(IMPORTED_TAG, [(MetaKey::Standard(META_KEY_DISPLAY_NAME), b"alpha".to_vec())].into());
        meta.insert(
            orphan_tag,
            [
                (MetaKey::Standard(META_KEY_DISPLAY_NAME), b"ghost".to_vec()),
                // An id this registry has not assigned: preserved, never
                // validated, never dropped.
                (MetaKey::Standard(0x00FF), vec![7u8, 8, 9]),
            ]
            .into(),
        );
        let image = seal_at_with(&refs(&accts), &meta, 7);
        assert_eq!(
            image.len(),
            HEADER_LEN + BODY_HEADER_LEN + 2 * RECORD_LEN + TRAILER_LEN + 2 + 2 * (ADDR_TAG_LEN + 2) + 2 + 2 + 5 + 2 + 2 + 5 + 2 + 2 + 3,
            "51 header + (45 + 2*195) records + 16 tag + the meta section: count, two account \
             frames, the name entry (key, length, 5 bytes) twice and the orphan's third entry"
        );
        let parsed = parse_with_key(&image, test_key()).expect("parse");
        assert_eq!(parsed.generation, 7);
        assert_eq!(parsed.slots.len(), 2, "records and meta are separate; the records are unchanged");
        let named = parsed.meta.get(&IMPORTED_TAG).expect("the named account's entries");
        assert_eq!(
            named.get(&MetaKey::Standard(META_KEY_DISPLAY_NAME)).map(Vec::as_slice),
            Some(b"alpha".as_slice()),
            "the display name did not round-trip byte for byte"
        );
        assert_eq!(parsed.meta.get(&DERIVED_TAG), None, "an account with no entries holds none");
        let orphan = parsed.meta.get(&orphan_tag).expect("the orphaned tag's entries");
        assert_eq!(
            orphan.get(&MetaKey::Standard(META_KEY_DISPLAY_NAME)).map(Vec::as_slice),
            Some(b"ghost".as_slice()),
            "an orphaned tag's name did not survive the parse"
        );
        assert_eq!(
            orphan.get(&MetaKey::Standard(0x00FF)).map(Vec::as_slice),
            Some([7u8, 8, 9].as_slice()),
            "an unassigned standard id's value did not survive the parse verbatim"
        );

        // The metadata-free control: version 4's exact length, no entries.
        let bare = seal_at(&refs(&accts), 7);
        assert_eq!(
            bare.len(),
            HEADER_LEN + BODY_HEADER_LEN + 2 * RECORD_LEN + TRAILER_LEN,
            "a metadata-free version-5 body must be a version-4 body"
        );
        let parsed = parse_with_key(&bare, test_key()).expect("parse the metadata-free control");
        assert!(
            parsed.meta.is_empty(),
            "a metadata-free image parsed with meta entries"
        );
        println!(
            "  meta section: 502 bytes for two accounts with none, plus {} with one name, an \
             orphaned tag and an unassigned id, all preserved through the parse",
            image.len() - 502
        );
    }

    /// The meta section is parsed exactly: it consumes the body, every
    /// declared entry is complete, key 0 is refused, and a tag named twice
    /// refuses the file. Reached by editing the plaintext behind the AEAD,
    /// as a key holder would.
    ///
    /// Not under Miri: the WOTS+ key generations are too slow under the
    /// interpreter.
    #[cfg(not(miri))]
    #[test]
    fn the_meta_section_is_parsed_exactly_and_refuses_garbage() {
        let accts = two_accounts();
        let orphan_tag = [0xEEu8; ADDR_TAG_LEN];
        let mut meta: Meta = Meta::new();
        meta.insert(IMPORTED_TAG, [(MetaKey::Standard(META_KEY_DISPLAY_NAME), b"alpha".to_vec())].into());
        meta.insert(orphan_tag, [(MetaKey::Standard(META_KEY_DISPLAY_NAME), b"ghost".to_vec())].into());
        let image = seal_at_with(&refs(&accts), &meta, 7);
        let meta_at = BODY_HEADER_LEN + 2 * RECORD_LEN;

        // One byte appended past the declared entries: the section no longer
        // consumes the body.
        let long = reseal(&image, |p| p.push(0));
        assert!(
            matches!(
                parse_with_key(&long, test_key()),
                Err(Error::Malformed { what: "meta section does not consume the body exactly", .. })
            ),
            "a meta section one byte short of the body was not refused"
        );

        // A value cut in half: the declared length runs past the body.
        let short = reseal(&image, |p| {
            // Keep the first frame whole and the second frame up to two
            // bytes into its value: the declared length no longer fits.
            p.truncate(meta_at + 2 + (ADDR_TAG_LEN + 2) + 2 + 2 + 5 + ADDR_TAG_LEN + 2 + 2 + 2 + 2)
        });
        assert!(
            matches!(
                parse_with_key(&short, test_key()),
                Err(Error::Malformed { what: "meta section value", .. })
            ),
            "a meta value longer than the body was not refused"
        );

        // The account count declares two accounts but names none.
        let empty = reseal(&image, |p| p.truncate(meta_at + 2));
        assert!(
            matches!(
                parse_with_key(&empty, test_key()),
                Err(Error::Malformed { what: "meta section tag", .. })
            ),
            "a meta account count with no frames behind it was not refused"
        );

        // Key 0: invalid by the registry's own definition.
        let zero = reseal(&image, |p| {
            let at = meta_at + 2 + ADDR_TAG_LEN + 2;
            p[at..at + 2].copy_from_slice(&0u16.to_le_bytes());
        });
        assert!(
            matches!(
                parse_with_key(&zero, test_key()),
                Err(Error::Malformed { what: "meta key is 0", .. })
            ),
            "a meta key of 0 was not refused"
        );

        // A value length that overruns the body by two bytes.
        let over = reseal(&image, |p| {
            let at = meta_at + 2 + ADDR_TAG_LEN + 2 + 2;
            p[at..at + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
        });
        assert!(
            matches!(
                parse_with_key(&over, test_key()),
                Err(Error::Malformed { what: "meta section value", .. })
            ),
            "a value length of 65535 with a 5-byte value behind it was not refused"
        );

        // Control: the untouched image still parses.
        assert!(parse_with_key(&image, test_key()).is_ok(), "the good image stopped parsing");

        // A tag named twice: a third frame repeating the first tag, with
        // the account count bumped to match. One tag carries one account's
        // metadata; the repeat is the same structural ambiguity as a
        // repeated record tag and refuses the file, though the section is
        // otherwise well formed.
        let dup = reseal(&image, |p| {
            p[meta_at] = 3;
            p.extend_from_slice(&IMPORTED_TAG);
            p.extend_from_slice(&0u16.to_le_bytes());
        });
        let err = parse_with_key(&dup, test_key()).err();
        assert!(
            matches!(&err, Some(Error::Malformed { what, .. }) if *what == "duplicate meta section tag"),
            "a repeated meta tag did not refuse as Malformed naming the duplicate: {err:?}"
        );
        println!("  meta refusals: over-long body, cut value, bare count, key 0, over-long value length, duplicate tag");
    }

    /// Custom entries: the frame's two halves, the canonical order, and the
    /// preservation proof.
    ///
    /// * A custom entry encodes as `key u16 = 0xFF00 + name length`, the
    ///   name bytes, the value length and the value, and parses back to the
    ///   same name and value.
    /// * A section written out of order (custom entries first, names
    ///   descending, the unassigned id between the standard ones) parses
    ///   into the same map a canonical section produces, and a re-encode
    ///   under the same fixed salt and nonce is byte-identical to the
    ///   canonical image: entries sort by key on every rewrite, standard
    ///   ids ascending then custom names byte-ascending, and unknown
    ///   anything rides through the rewrite unchanged.
    ///
    /// Not under Miri: the WOTS+ key generations are too slow under the
    /// interpreter.
    #[cfg(not(miri))]
    #[test]
    fn custom_entries_round_trip_sort_on_rewrite_and_preserve_unknown_keys() {
        let accts = two_accounts();
        let mut meta: Meta = Meta::new();
        meta.insert(
            IMPORTED_TAG,
            [
                (MetaKey::Standard(META_KEY_DISPLAY_NAME), b"std".to_vec()),
                // The top of the standard range: a standard id this registry
                // has not assigned. A newer build's key looks like this.
                (MetaKey::Standard(0xFEFF), vec![0xAB; 3]),
                (MetaKey::Custom("app-data".to_owned()), vec![1, 2, 3, 0xFF]),
                (MetaKey::Custom("A-priority".to_owned()), b"high".to_vec()),
                (MetaKey::Custom("z-label".to_owned()), b"last".to_vec()),
            ]
            .into(),
        );
        let image = seal_at_with(&refs(&accts), &meta, 7);
        let meta_at = BODY_HEADER_LEN + 2 * RECORD_LEN;
        // count u16 + one frame (tag + entry count) + the five entries.
        let entry_len = |name: &str, value: usize| 2 + name.len() + 2 + value;
        let section = 2
            + ADDR_TAG_LEN
            + 2
            + (2 + 2 + 3)
            + (2 + 2 + 3)
            + entry_len("A-priority", 4)
            + entry_len("app-data", 4)
            + entry_len("z-label", 4);
        assert_eq!(
            image.len(),
            HEADER_LEN + BODY_HEADER_LEN + 2 * RECORD_LEN + TRAILER_LEN + section,
            "the custom entries did not encode into the section the frame sizes sum to"
        );

        // The custom frame's plaintext bytes: the key word carries the name
        // length, the name follows inline, then the ordinary value frame.
        let plain = decrypted_body(&image, test_key());
        let expected = {
            let mut s = Vec::new();
            s.extend_from_slice(&1u16.to_le_bytes());
            s.extend_from_slice(&IMPORTED_TAG);
            s.extend_from_slice(&5u16.to_le_bytes());
            let entry = |key: u16, name: &[u8], value: &[u8], s: &mut Vec<u8>| {
                s.extend_from_slice(&key.to_le_bytes());
                s.extend_from_slice(name);
                s.extend_from_slice(&(value.len() as u16).to_le_bytes());
                s.extend_from_slice(value);
            };
            entry(META_KEY_DISPLAY_NAME, &[], b"std", &mut s);
            entry(0xFEFF, &[], &[0xAB, 0xAB, 0xAB], &mut s);
            entry(META_KEY_CUSTOM_BASE + 10, b"A-priority", b"high", &mut s);
            entry(META_KEY_CUSTOM_BASE + 8, b"app-data", &[1, 2, 3, 0xFF], &mut s);
            entry(META_KEY_CUSTOM_BASE + 7, b"z-label", b"last", &mut s);
            s
        };
        assert_eq!(
            &plain[meta_at..],
            expected.as_slice(),
            "the section is not the five entries in canonical order (standard ids ascending, \
             then the custom names byte-ascending), with the custom frame's inline names"
        );

        let parsed = parse_with_key(&image, test_key()).expect("parse");
        let entries = parsed.meta.get(&IMPORTED_TAG).expect("the named account's entries");
        assert_eq!(
            entries.get(&MetaKey::Custom("app-data".to_owned())).map(Vec::as_slice),
            Some(&[1u8, 2, 3, 0xFF][..]),
            "a custom entry's value did not round-trip byte for byte"
        );
        assert_eq!(
            entries.get(&MetaKey::Standard(0xFEFF)).map(Vec::as_slice),
            Some(&[0xABu8, 0xAB, 0xAB][..]),
            "an unassigned standard id's value did not survive the parse verbatim"
        );

        // The same entries, written out of order: customs first with the
        // names descending, the unassigned id between the standard ones.
        // Same bytes, different order, same section length.
        let scrambled = {
            let mut s = Vec::new();
            s.extend_from_slice(&1u16.to_le_bytes());
            s.extend_from_slice(&IMPORTED_TAG);
            s.extend_from_slice(&5u16.to_le_bytes());
            let entry = |key: u16, name: &[u8], value: &[u8], s: &mut Vec<u8>| {
                s.extend_from_slice(&key.to_le_bytes());
                s.extend_from_slice(name);
                s.extend_from_slice(&(value.len() as u16).to_le_bytes());
                s.extend_from_slice(value);
            };
            entry(META_KEY_CUSTOM_BASE + 7, b"z-label", b"last", &mut s);
            entry(META_KEY_CUSTOM_BASE + 8, b"app-data", &[1, 2, 3, 0xFF], &mut s);
            entry(META_KEY_CUSTOM_BASE + 10, b"A-priority", b"high", &mut s);
            entry(0xFEFF, &[], &[0xAB, 0xAB, 0xAB], &mut s);
            entry(META_KEY_DISPLAY_NAME, &[], b"std", &mut s);
            s
        };
        assert_eq!(scrambled.len(), section, "the scrambled section is not the same bytes reordered");
        let rewritten = reseal(&image, |p| p[meta_at..].copy_from_slice(&scrambled));
        let parsed = parse_with_key(&rewritten, test_key())
            .expect("a section written out of order still parses: entry order is not enforced on read");
        let canonical = parse_with_key(&image, test_key()).expect("re-parse the canonical image");
        assert_eq!(
            parsed.meta, canonical.meta,
            "the written order changed what the parser holds: out-of-order entries must parse \
             into the same map and be reordered only on rewrite"
        );

        // Re-encode what the parser holds, under the same fixed salt and
        // nonce: byte-identical to the canonical image. Unknown standard
        // ids and unknown custom names ride through the rewrite verbatim.
        let rerefs: Vec<RecordRef<'_>> = canonical
            .slots
            .iter()
            .filter_map(|(tag, slot)| {
                let account = slot.account.as_ref()?;
                Some(RecordRef {
                    tag: *tag,
                    account,
                    wots_index: account.wots_index(),
                    pending: slot.pending,
                    settled: slot.settled,
                    archived: slot.archived,
                })
            })
            .collect();
        let resealed = encode(
            &rerefs,
            &[],
            &canonical.meta,
            canonical.generation,
            None,
            Kdf::RECOMMENDED,
            &TEST_SALT,
            test_key(),
            &KAT_NONCE,
        )
        .expect("re-encode the parsed state");
        assert_eq!(
            resealed.as_slice(),
            image.as_slice(),
            "a parse followed by a re-seal under the same salt and nonce is not byte-identical: \
             unknown keys were not preserved verbatim through the rewrite"
        );
        println!(
            "  custom entries: {section} section bytes with one unassigned id and three custom \
             names; written out of order they parse to the same map and re-encode byte-identically"
        );
    }

    /// The meta section's 64 KiB cap refuses on encode and on parse, and a
    /// section exactly at the cap is legal on both sides.
    ///
    /// Not under Miri: the WOTS+ key generations are too slow under the
    /// interpreter.
    #[cfg(not(miri))]
    #[test]
    fn the_meta_section_cap_refuses_on_encode_and_on_parse() {
        let accts = two_accounts();

        // Exactly at the cap: one standard entry whose value fills the
        // section to MAX_META_SECTION_LEN bytes. Legal: the encoder writes
        // it and the parser reads it back.
        let fill = MAX_META_SECTION_LEN - 2 - (ADDR_TAG_LEN + 2) - 2 - 2;
        let mut at_cap: Meta = Meta::new();
        at_cap.insert(IMPORTED_TAG, [(MetaKey::Standard(1), vec![7u8; fill])].into());
        assert_eq!(
            meta_len(&at_cap),
            MAX_META_SECTION_LEN,
            "the test's section arithmetic does not agree with meta_len"
        );
        let image = seal_at_with(&refs(&accts), &at_cap, 7);
        assert_eq!(
            image.len(),
            HEADER_LEN + BODY_HEADER_LEN + 2 * RECORD_LEN + TRAILER_LEN + MAX_META_SECTION_LEN,
            "a section exactly at the cap did not encode at exactly the cap's image length"
        );
        let parsed = parse_with_key(&image, test_key()).expect("a section exactly at the cap parses");
        assert_eq!(
            parsed
                .meta
                .get(&IMPORTED_TAG)
                .expect("the filled account's entries")
                .get(&MetaKey::Standard(1))
                .map(Vec::len),
            Some(fill),
            "the value at the cap did not read back whole"
        );

        // One value byte more: the section is over the cap, and encode
        // refuses it as Range before any sealing.
        let mut over: Meta = Meta::new();
        over.insert(IMPORTED_TAG, [(MetaKey::Standard(1), vec![7u8; fill + 1])].into());
        assert_eq!(meta_len(&over), MAX_META_SECTION_LEN + 1, "the over-cap map is not one byte over");
        let encoded = encode(
            &refs(&accts),
            &[],
            &over,
            7,
            None,
            Kdf::RECOMMENDED,
            &TEST_SALT,
            test_key(),
            &KAT_NONCE,
        );
        assert!(
            matches!(
                encoded,
                Err(Error::Range { what: "meta section length", max, .. })
                    if max == MAX_META_SECTION_LEN as u64
            ),
            "an over-cap meta section was refused as {encoded:?}, not as Range naming the cap"
        );

        // And parse refuses it too: one byte appended past the section, as a
        // key holder's rewrite would leave behind, is Range before anything
        // in the section is read.
        let bloated = reseal(&image, |p| p.push(0));
        let parsed = parse_with_key(&bloated, test_key());
        assert!(
            matches!(parsed, Err(Error::Range { what: "meta section length", .. })),
            "a meta section over the cap was refused as {parsed:?}, not as Range"
        );
        println!(
            "  meta cap: {} bytes at the cap parse and encode; one byte more is Range on both \
             sides",
            MAX_META_SECTION_LEN
        );
    }

    /// A captured version-5 store with no meta section and its named
    /// sibling, written by this crate's own API through the harness's fixed
    /// entropy (`testdata/README.md` has both capture recipes).
    ///
    /// * `keystore_v5_snapshot.bin`: 307 bytes, a version-4 body's exact
    ///   length; generation 2, one derived record at index 0, no meta
    ///   section.
    /// * `keystore_v5_named_snapshot.bin`: the same store one commit later
    ///   with the display name "cafe over e" (`café`, 5 UTF-8 bytes);
    ///   generation 3, and the meta section is exactly 33 bytes: the count,
    ///   one account frame, and the name entry.
    /// * `keystore_v5_custom_keys_snapshot.bin`: the same store with three
    ///   custom keys added through `set_meta`, three commits later;
    ///   generation 6, and the meta section is exactly 84 bytes: the count,
    ///   one account frame, the name entry, and the three custom entries in
    ///   canonical order.
    /// * `keystore_v5_archived_snapshot.bin`: the same store with the name
    ///   "savings" and the account archived; generation 4, a 35-byte meta
    ///   section, and the record's flags byte 0b100.
    /// * `keystore_v5_archived_reserved_snapshot.bin`: the same store with
    ///   an open reservation and the account archived; generation 4, no
    ///   meta section, and the record's flags byte 0b101.
    /// * `keystore_v5_locked_snapshot.bin`: the same store recipe with the
    ///   account advanced to index 1 and its record's flags byte edited to
    ///   0b011 behind the AEAD; generation 2. The account is locked for
    ///   that meaning failure and its bytes ride verbatim.
    /// * `keystore_v5_decoration_snapshot.bin`: the same store recipe with
    ///   a spent_index of 7 while no block is occupied, edited behind the
    ///   AEAD; generation 2. The arm tolerates and reports it.
    /// * `keystore_v5_orphan_snapshot.bin`: the bare store plus a meta
    ///   section whose one frame names a tag with no record, generation 2.
    ///   The orphaned name entry rides every rewrite verbatim.
    ///
    /// Each is parsed with the captured key, the harness's password and
    /// salt at `CHEAP_FOR_TESTS` -- the same derivation `captured_key` does
    /// for the version-3 reservation capture.
    #[test]
    fn the_captured_v5_stores_hold_what_their_table_rows_say() {
        assert_eq!(&V5_SNAPSHOT[..8], b"MCMKSTOR");
        assert_eq!(u16::from_le_bytes([V5_SNAPSHOT[8], V5_SNAPSHOT[9]]), VERSION, "the bare capture is not version 5");
        assert_eq!(
            V5_SNAPSHOT.len(),
            HEADER_LEN + BODY_HEADER_LEN + RECORD_LEN + TRAILER_LEN,
            "51 header + (45 + 195) body + 16 tag, and no meta section to lengthen it"
        );
        let parsed = parse_with_key(V5_SNAPSHOT, captured_key()).expect("the bare v5 capture parses");
        assert_eq!(parsed.generation, 2, "create, adopt, add: two commits after the empty image");
        assert_eq!(parsed.slots.len(), 1);
        let slot = parsed.slots.get(&IMPORTED_TAG).expect("the capture's one account is F-address-widths' master at index 0");
        let account = slot.account.as_ref().expect("the capture's account parsed");
        assert_eq!(account.kind(), AccountKind::Derived);
        assert_eq!(account.wots_index().get(), 0, "the account sits at position 0");
        assert_eq!((slot.pending, slot.settled), (None, None), "the bare capture carries no reservation");
        assert!(parsed.meta.is_empty(), "the bare capture carries a meta section");

        assert_eq!(u16::from_le_bytes([V5_NAMED_SNAPSHOT[8], V5_NAMED_SNAPSHOT[9]]), VERSION, "the named capture is not version 5");
        // 51 header + (45 + 195) body + 16 tag + the 33-byte meta section.
        assert_eq!(V5_NAMED_SNAPSHOT.len(), 307 + 33, "the named capture is the bare store plus its meta section");
        // The meta section is inside the ciphertext, so the plaintext is
        // decrypted and its bytes asserted there.
        let plain = decrypted_body(V5_NAMED_SNAPSHOT, captured_key());
        let meta_at = BODY_HEADER_LEN + RECORD_LEN;
        assert_eq!(plain.len(), meta_at + 33, "the named body is not the records plus 33 meta bytes");
        assert_eq!(plain[meta_at..meta_at + 2], 1u16.to_le_bytes(), "the meta section's account count is not 1");
        assert_eq!(&plain[meta_at + 2..meta_at + 22], IMPORTED_TAG, "the meta frame's tag is not the account's");
        assert_eq!(&plain[meta_at + 22..meta_at + 24], 1u16.to_le_bytes(), "the frame's entry count is not 1");
        assert_eq!(
            &plain[meta_at + 24..meta_at + 33],
            &[1u8, 0, 5, 0, b'c', b'a', b'f', 0xC3, 0xA9],
            "the name entry is not key 1, length 5, the UTF-8 bytes of café"
        );
        let parsed = parse_with_key(V5_NAMED_SNAPSHOT, captured_key()).expect("the named v5 capture parses");
        assert_eq!(parsed.generation, 3, "the name's commit is the third after the empty image");
        assert_eq!(parsed.slots.len(), 1, "the meta section must not add a record");
        let named = parsed.meta.get(&IMPORTED_TAG).expect("the named capture's meta frame");
        assert_eq!(
            named.get(&MetaKey::Standard(META_KEY_DISPLAY_NAME)).map(Vec::as_slice),
            Some("café".as_bytes()),
            "the captured name did not read back as the UTF-8 bytes that were written"
        );

        assert_eq!(u16::from_le_bytes([V5_CUSTOM_KEYS_SNAPSHOT[8], V5_CUSTOM_KEYS_SNAPSHOT[9]]), VERSION, "the custom-keys capture is not version 5");
        // 51 header + (45 + 195) body + 16 tag + the 84-byte meta section.
        assert_eq!(V5_CUSTOM_KEYS_SNAPSHOT.len(), 307 + 84, "the custom-keys capture is not the bare store plus its 84-byte meta section");
        let plain = decrypted_body(V5_CUSTOM_KEYS_SNAPSHOT, captured_key());
        let meta_at = BODY_HEADER_LEN + RECORD_LEN;
        assert_eq!(plain.len(), meta_at + 84, "the custom-keys body is not the record plus 84 meta bytes");
        // The four entries in canonical order, the customs byte-ascending
        // ("A-priority" < "app-data" < "z-label"), each custom entry with
        // its name inline between the key word and the value length.
        let expected = {
            let mut s = Vec::new();
            s.extend_from_slice(&1u16.to_le_bytes());
            s.extend_from_slice(&IMPORTED_TAG);
            s.extend_from_slice(&4u16.to_le_bytes());
            let entry = |key: u16, name: &[u8], value: &[u8], s: &mut Vec<u8>| {
                s.extend_from_slice(&key.to_le_bytes());
                s.extend_from_slice(name);
                s.extend_from_slice(&(value.len() as u16).to_le_bytes());
                s.extend_from_slice(value);
            };
            entry(META_KEY_DISPLAY_NAME, &[], b"custody", &mut s);
            entry(META_KEY_CUSTOM_BASE + 10, b"A-priority", b"high", &mut s);
            entry(META_KEY_CUSTOM_BASE + 8, b"app-data", &[1, 2, 3, 0xFF], &mut s);
            entry(META_KEY_CUSTOM_BASE + 7, b"z-label", b"last", &mut s);
            s
        };
        assert_eq!(
            &plain[meta_at..],
            expected.as_slice(),
            "the custom-keys section is not the four entries in canonical order with the custom \
             frame's inline names"
        );
        let parsed = parse_with_key(V5_CUSTOM_KEYS_SNAPSHOT, captured_key()).expect("the custom-keys capture parses");
        assert_eq!(parsed.generation, 6, "create, adopt, add, the name, three customs: the sixth commit after the empty image");
        assert_eq!(parsed.slots.len(), 1, "the meta section must not add a record");
        let entries = parsed.meta.get(&IMPORTED_TAG).expect("the custom-keys capture's meta frame");
        assert_eq!(
            entries.keys().collect::<Vec<_>>(),
            vec![
                &MetaKey::Standard(META_KEY_DISPLAY_NAME),
                &MetaKey::Custom("A-priority".to_owned()),
                &MetaKey::Custom("app-data".to_owned()),
                &MetaKey::Custom("z-label".to_owned()),
            ],
            "the capture's entries do not iterate in canonical order"
        );
        assert_eq!(
            entries.get(&MetaKey::Custom("app-data".to_owned())).map(Vec::as_slice),
            Some(&[1u8, 2, 3, 0xFF][..]),
            "the captured custom value did not read back as the opaque bytes that were written"
        );

        // The archived capture: the record's flags byte is 0b100 under a
        // name, and the archive state reads back.
        assert_eq!(u16::from_le_bytes([V5_ARCHIVED_SNAPSHOT[8], V5_ARCHIVED_SNAPSHOT[9]]), VERSION, "the archived capture is not version 5");
        assert_eq!(V5_ARCHIVED_SNAPSHOT.len(), 307 + 35, "the archived capture is not the bare store plus its 35-byte meta section");
        let plain = decrypted_body(V5_ARCHIVED_SNAPSHOT, captured_key());
        assert_eq!(plain.len(), meta_at + 35, "the archived body is not the record plus 35 meta bytes");
        assert_eq!(plain[BODY_HEADER_LEN + PENDING_FLAG_OFF], 0b100, "the archived capture's flags byte is not 0b100");
        assert_eq!(&plain[meta_at + 24..meta_at + 33], &[1u8, 0, 7, 0, b's', b'a', b'v', b'i', b'n'], "the archived capture's name entry is not key 1, length 7, the start of savings");
        assert_eq!(&plain[meta_at + 33..meta_at + 35], b"gs", "the archived capture's name entry does not end in gs");
        let parsed = parse_with_key(V5_ARCHIVED_SNAPSHOT, captured_key()).expect("the archived capture parses");
        assert_eq!(parsed.generation, 4, "create, adopt, add, the name, the archive: the fourth commit after the empty image");
        let slot = parsed.slots.get(&IMPORTED_TAG).expect("the archived capture's slot");
        assert!(slot.archived, "the captured archive state did not read back");
        assert_eq!((slot.pending, slot.settled), (None, None), "the archived capture carries a block");

        // The archived-with-reservation capture: flags 0b101, no meta
        // section, the reservation whole beside the archive bit.
        assert_eq!(u16::from_le_bytes([V5_ARCHIVED_RESERVED_SNAPSHOT[8], V5_ARCHIVED_RESERVED_SNAPSHOT[9]]), VERSION, "the archived-reserved capture is not version 5");
        assert_eq!(V5_ARCHIVED_RESERVED_SNAPSHOT.len(), 307, "the archived-reserved capture grew a meta section");
        let plain = decrypted_body(V5_ARCHIVED_RESERVED_SNAPSHOT, captured_key());
        assert_eq!(plain[BODY_HEADER_LEN + PENDING_FLAG_OFF], 0b101, "the archived-reserved capture's flags byte is not 0b101");
        let parsed = parse_with_key(V5_ARCHIVED_RESERVED_SNAPSHOT, captured_key()).expect("the archived-reserved capture parses");
        assert_eq!(parsed.generation, 4, "create, adopt, add, the reservation, the archive: the fourth commit after the empty image");
        let slot = parsed.slots.get(&IMPORTED_TAG).expect("the archived-reserved capture's slot");
        assert!(slot.archived, "the captured archive state did not read back");
        let pending = slot.pending.expect("the captured reservation is gone");
        assert_eq!(pending.spent_index.get(), 0, "the captured reservation is not at index 0");
        assert_eq!(pending.digest, [0xD1; 32], "the captured reservation's digest is not the capture recipe's");
        assert_eq!(pending.figures.map(|f| f.reserved_balance), Some(5_000_000), "the captured reservation's figures are not the capture recipe's");

        // The locked capture: the record claims both blocks, so the account
        // is locked with that reason and its bytes ride in the lock.
        assert_eq!(u16::from_le_bytes([V5_LOCKED_SNAPSHOT[8], V5_LOCKED_SNAPSHOT[9]]), VERSION, "the locked capture is not version 5");
        assert_eq!(V5_LOCKED_SNAPSHOT.len(), 307, "the locked capture is not a one-record image");
        let parsed = parse_with_key(V5_LOCKED_SNAPSHOT, captured_key()).expect("the locked capture did not open");
        assert_eq!(parsed.generation, 2, "create, adopt, add: two commits after the empty image");
        assert!(parsed.tolerated.is_empty(), "the locked capture reported tolerance");
        let slot = parsed.slots.get(&IMPORTED_TAG).expect("the locked capture's slot");
        let lock = slot.lock.as_ref().expect("the locked capture's account is not locked");
        assert_eq!(lock.reason, "the record claims both an open and a settled block");
        let account = slot.account.as_ref().expect("the kind parsed, so the account is present");
        assert_eq!(account.wots_index().get(), 1, "the locked capture's account is not at index 1");

        // The locked-and-archived capture: the record claims both blocks
        // beside the archive bit (flags 0b111), so the account is locked for
        // the same reason and the slot keeps the record's own bit 2.
        assert_eq!(u16::from_le_bytes([V5_LOCKED_ARCHIVED_SNAPSHOT[8], V5_LOCKED_ARCHIVED_SNAPSHOT[9]]), VERSION, "the locked-archived capture is not version 5");
        assert_eq!(V5_LOCKED_ARCHIVED_SNAPSHOT.len(), 307, "the locked-archived capture is not a one-record image");
        let plain = decrypted_body(V5_LOCKED_ARCHIVED_SNAPSHOT, captured_key());
        assert_eq!(plain[BODY_HEADER_LEN + PENDING_FLAG_OFF], 0b111, "the locked-archived capture's flags byte is not 0b111");
        let parsed = parse_with_key(V5_LOCKED_ARCHIVED_SNAPSHOT, captured_key()).expect("the locked-archived capture did not open");
        assert_eq!(parsed.generation, 2, "the locked-archived capture is not the two-commit image");
        assert!(parsed.tolerated.is_empty(), "the locked-archived capture reported tolerance");
        let slot = parsed.slots.get(&IMPORTED_TAG).expect("the locked-archived capture's slot");
        let lock = slot.lock.as_ref().expect("the locked-archived capture's account is not locked");
        assert_eq!(lock.reason, "the record claims both an open and a settled block");
        assert!(slot.archived, "the locked slot did not keep the record's own archive bit");
        let account = slot.account.as_ref().expect("the kind parsed, so the account is present");
        assert_eq!(account.wots_index().get(), 1, "the locked-archived capture's account is not at index 1");

        // The decoration capture: the spent_index is set while no block is
        // occupied; the arm tolerates it, reports it, and keeps the record's
        // clean meaning.
        assert_eq!(u16::from_le_bytes([V5_DECORATION_SNAPSHOT[8], V5_DECORATION_SNAPSHOT[9]]), VERSION, "the decoration capture is not version 5");
        let parsed = parse_with_key(V5_DECORATION_SNAPSHOT, captured_key()).expect("the decoration capture did not open");
        assert_eq!(parsed.tolerated.len(), 1, "the decoration was not reported");
        assert!(parsed.tolerated.iter().all(|(tag, _)| *tag == IMPORTED_TAG), "the decoration notice names the wrong tag");
        let slot = parsed.slots.get(&IMPORTED_TAG).expect("the decoration capture's slot");
        assert!(slot.lock.is_none(), "decoration locked the account");
        assert_eq!(slot.pending, None, "decoration became a block");
        assert_eq!(parsed.slots.get(&IMPORTED_TAG).map(|s| s.account.as_ref().expect("live").wots_index().get()), Some(1), "the decoration capture's index changed");

        // The orphan capture: metadata rides on a tag with no record. The
        // store's one record is the bare capture's account, untouched, and
        // the meta section carries one frame for the orphaned tag with the
        // name entry its earlier build left.
        const ORPHAN_TAG: Tag = [0xEE; ADDR_TAG_LEN];
        assert_eq!(u16::from_le_bytes([V5_ORPHAN_SNAPSHOT[8], V5_ORPHAN_SNAPSHOT[9]]), VERSION, "the orphan capture is not version 5");
        assert_eq!(
            V5_ORPHAN_SNAPSHOT.len(),
            HEADER_LEN + BODY_HEADER_LEN + RECORD_LEN + TRAILER_LEN + 37,
            "51 header + (45 + 195 + 37) body + 16 tag: the 37 bytes are the meta section, \
             one frame for the orphaned tag"
        );
        let parsed = parse_with_key(V5_ORPHAN_SNAPSHOT, captured_key()).expect("the orphan capture did not open");
        assert_eq!(parsed.generation, 2, "create, adopt, add: two commits after the empty image");
        assert_eq!(parsed.slots.len(), 1, "the orphaned metadata must not add a record");
        let slot = parsed.slots.get(&IMPORTED_TAG).expect("the orphan capture's one record");
        assert!(slot.lock.is_none(), "orphan metadata locked the record's account");
        assert_eq!(slot.account.as_ref().expect("live").wots_index().get(), 0, "the orphan changed the record");
        assert!(!parsed.meta.contains_key(&IMPORTED_TAG), "the record's account grew a meta frame");
        let entries = parsed.meta.get(&ORPHAN_TAG).expect("the orphan capture's meta frame");
        assert_eq!(entries.len(), 1, "the orphan frame is not the one name entry");
        assert_eq!(
            entries.get(&MetaKey::Standard(META_KEY_DISPLAY_NAME)).map(Vec::as_slice),
            Some(&b"left here"[..]),
            "the orphaned name entry did not read back as the bytes its build left"
        );

        println!(
            "  v5 captures: {} bytes with no meta section, {} with one name, {} with one name and \
             three custom keys, {} archived under a name (flags 0b100), {} archived with an open \
             reservation (flags 0b101), {} locked (0b011), {} locked with the archive bit (0b111), \
             {} decorated, {} with one orphaned \
             meta frame, each parsed under the captured key with the table row's generation, \
             record and entries",
            V5_SNAPSHOT.len(),
            V5_NAMED_SNAPSHOT.len(),
            V5_CUSTOM_KEYS_SNAPSHOT.len(),
            V5_ARCHIVED_SNAPSHOT.len(),
            V5_ARCHIVED_RESERVED_SNAPSHOT.len(),
            V5_LOCKED_SNAPSHOT.len(),
            V5_LOCKED_ARCHIVED_SNAPSHOT.len(),
            V5_DECORATION_SNAPSHOT.len(),
            V5_ORPHAN_SNAPSHOT.len()
        );
    }
}
