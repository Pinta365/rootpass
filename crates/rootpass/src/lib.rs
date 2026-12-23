//! rootpass core: formats, cryptography and sync logic of the rootpass password manager.
//!
//! The normative definition is `spec/SPEC.md`. This crate does no I/O, reads no clock and draws no randomness
//! itself ([CLI-1]): randomness comes through [`Random`], time as a parameter.

#![forbid(unsafe_code)]

pub mod account;
pub mod breach;
pub mod device;
pub mod enroll;
pub mod error;
pub mod export;
pub mod head;
pub mod import;
pub mod item;
pub mod keys;
pub mod kit;
pub mod pad;
pub mod peer;
pub mod plain;
pub mod plain_export;
mod random;
mod schema;
pub mod seed;
pub mod server;
pub mod site;
pub mod store;
pub mod totp;

pub use error::{Error, Result};
pub use random::Random;

/// Domain-separation labels of format version 1 with their purpose ([DS-2]). Must match the table in SPEC §2.
pub const LABELS: &[(&str, &str)] = &[
    ("rootpass/device/box/v1", "Device box key from R ‖ D"),
    ("rootpass/device/auth/v1", "Device auth key from R ‖ D"),
    ("rootpass/device/cache/v1", "Key that caches R on a device under D"),
    ("rootpass/device/prf/v1", "WebAuthn PRF input"),
    ("rootpass/seed/pin/v1", "A device's pin of R"),
    (
        "rootpass/seed/password/v1",
        "R of a password identity from its master password",
    ),
    ("rootpass/kit/check/v1", "Checksum of the written kit code"),
    ("rootpass/kit/box/v1", "Kit box key from K ‖ R"),
    ("rootpass/kit/auth/v1", "Kit auth key of a password identity from K ‖ R"),
    ("rootpass/wrap/v1", "Wrapping VK to a device or the kit"),
    ("rootpass/head/v1", "Hash of a head, and the signature on it"),
    ("rootpass/head/key/v1", "Head signing key from VK"),
    ("rootpass/rotate/v1", "The old head key's signature on a new epoch"),
    ("rootpass/body/key/v1", "Body key from VK"),
    ("rootpass/body/v1", "Authenticated data of the head body"),
    ("rootpass/item/key/v1", "Item key from VK"),
    ("rootpass/item/v1", "Authenticated data of an item"),
    ("rootpass/enroll/key/v1", "Key from an enrollment code"),
    ("rootpass/enroll/v1", "Authenticated data of an enrollment request"),
    ("rootpass/enroll/mailbox/v1", "Mailbox name from an enrollment code"),
    (
        "rootpass/server/login/v1",
        "A device's answer to a server login challenge",
    ),
    (
        "rootpass/server/delete/v1",
        "A signed request to delete a store at the server",
    ),
    (
        "rootpass/server/register/v1",
        "A signed registration of a password identity's device",
    ),
    (
        "rootpass/server/forget/v1",
        "A signed request to delete a password identity's data at the server",
    ),
    (
        "rootpass/server/remove/v1",
        "A signed request to remove a device at the server",
    ),
    (
        "rootpass/export/v1",
        "Reserved and unused: there is no password-protected export (§17 question 6)",
    ),
    ("rootpass/peer/signal/v1", "A device's signal for direct sync"),
    // Sharing between identities (SPEC §18, a draft): reserved until it is implemented.
    ("rootpass/share/box/v1", "Share box key from share_secret (draft)"),
    ("rootpass/share/sign/v1", "Share sign key from share_secret (draft)"),
    (
        "rootpass/share/fingerprint/v1",
        "Fingerprint of a share key set (draft)",
    ),
    (
        "rootpass/share/commit/v1",
        "Commitment to a box key in a shared body (draft)",
    ),
    ("rootpass/share/wrap/v1", "Wrapping VK to a member (draft)"),
    (
        "rootpass/share/roster/v1",
        "The owner's signature on a shared store's roster (draft)",
    ),
    (
        "rootpass/server/member/v1",
        "A signed change of a shared store's member list at the server (draft)",
    ),
];

#[cfg(test)]
mod tests {
    use super::LABELS;
    use std::collections::BTreeSet;

    /// SPEC §15 lists exactly rootpass's own codes.
    #[test]
    fn error_codes_match_spec() {
        let spec = include_str!("../../../spec/SPEC.md");
        let section = &spec[spec.find("## 15. Error codes").unwrap_or(0)..spec.find("## 16.").unwrap_or(0)];
        let in_spec: BTreeSet<&str> = section
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|rest| rest.split('`').next())
            .collect();
        let in_code: BTreeSet<&str> = crate::Error::OWN.iter().map(|e| e.code()).collect();
        assert_eq!(in_code, in_spec);
    }

    /// [DS-1], [DS-2]: every label is `rootpass/<purpose>/v<n>`, unique, and the set equals SPEC §2's table.
    #[test]
    fn labels_match_spec() {
        let spec = include_str!("../../../spec/SPEC.md");
        let in_spec: BTreeSet<&str> = spec
            .lines()
            .filter_map(|l| l.trim().strip_prefix("| `"))
            .filter_map(|rest| rest.split('`').next())
            .filter(|label| label.starts_with("rootpass/"))
            .collect();
        let in_code: BTreeSet<&str> = LABELS.iter().map(|(l, _)| *l).collect();
        assert_eq!(in_code.len(), LABELS.len(), "duplicate label");
        assert_eq!(in_code, in_spec);
        for label in in_code {
            let purpose = label.strip_prefix("rootpass/").unwrap_or_default();
            let (words, version) = purpose.rsplit_once('/').unwrap_or_default();
            assert!(
                !words.is_empty()
                    && words
                        .split('/')
                        .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase())),
                "{label}"
            );
            assert!(
                version
                    .strip_prefix('v')
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
                "{label}"
            );
            assert!(!label.contains('\0'));
        }
    }
}
