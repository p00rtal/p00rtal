// SPDX-License-Identifier: MIT OR Apache-2.0
//! Scanning: a wallet that holds only its keys and a birthday trial-decrypts every pool output
//! since the birthday, keeps its notes, and marks them spent when their nullifiers appear.

use crate::enc::{try_decrypt, OutputRef};
use crate::keys::{fr_bytes, FullViewingKey, IncomingViewingKey, KeyError, ScanKey, SpendingKey};
use ark_bn254::Fr;
use p00r_pool_circuit::note::Note;
use std::collections::{BTreeMap, HashSet};

/// The pool events a wallet needs (decoded by [`crate::abi::decode`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolEvent {
    Deposited {
        block: u64,
        asset: u32,
        amount: u128,
        cm: Fr,
        leaf: u64,
        ciphertext: Vec<u8>,
    },
    Transacted {
        block: u64,
        nf: [Fr; 2],
        cm: [Fr; 2],
        first_leaf: u64,
        ciphertext: [Vec<u8>; 2],
    },
    RootFolded {
        block: u64,
        root: Fr,
        size: u64,
    },
}

impl PoolEvent {
    pub fn block(&self) -> u64 {
        match self {
            PoolEvent::Deposited { block, .. }
            | PoolEvent::Transacted { block, .. }
            | PoolEvent::RootFolded { block, .. } => *block,
        }
    }
}

/// A note the wallet found.
#[derive(Clone, Debug)]
pub struct OwnedNote {
    pub note: Note,
    pub leaf: u64,
    pub block: u64,
    pub nullifier: Fr,
    pub memo: Option<Vec<u8>>,
}

/// A wallet's pool state, rebuilt from the chain. It holds no secret beyond the viewing key.
pub struct PoolWallet {
    pub fvk: FullViewingKey,
    pub ivk: IncomingViewingKey,
    /// The ivk with its ML-KEM key pair expanded once (note encryption v2).
    pub scan_key: ScanKey,
    pub birthday: u64,
    pub notes: Vec<OwnedNote>,
    /// Every nullifier seen since the birthday (a note's spend always comes after it).
    pub spent: HashSet<[u8; 32]>,
    /// Outputs trial-decrypted so far.
    pub outputs_scanned: u64,
    /// The leaves covered by the latest fold (a note is spendable once `size > leaf`).
    pub folded_size: u64,
}

impl PoolWallet {
    pub fn new(fvk: FullViewingKey, birthday: u64) -> Self {
        PoolWallet {
            ivk: fvk.ivk(),
            scan_key: fvk.ivk().scan_key(),
            fvk,
            birthday,
            notes: vec![],
            spent: HashSet::new(),
            outputs_scanned: 0,
            folded_size: 0,
        }
    }

    /// Restores from the 24 words (and the passphrase, "" if none), the account and the birthday.
    pub fn restore(
        phrase: &str,
        passphrase: &str,
        account: u32,
        birthday: u64,
    ) -> Result<Self, KeyError> {
        Ok(Self::new(
            SpendingKey::from_phrase(phrase, passphrase, account)?.fvk(),
            birthday,
        ))
    }

    fn output(&mut self, block: u64, cm: Fr, rho: Fr, leaf: u64, ciphertext: &[u8]) {
        self.outputs_scanned += 1;
        let out = OutputRef {
            cm,
            rho,
            ciphertext,
        };
        if let Some(d) = try_decrypt(&self.scan_key, &out) {
            self.notes.push(OwnedNote {
                nullifier: self.fvk.nullifier(cm),
                note: d.note,
                leaf,
                block,
                memo: d.memo,
            });
        }
    }

    /// Scans events in chain order; events before the birthday are skipped.
    pub fn scan<'a>(&mut self, events: impl IntoIterator<Item = &'a PoolEvent>) {
        for ev in events {
            if ev.block() < self.birthday {
                continue;
            }
            match ev {
                PoolEvent::Deposited {
                    block,
                    cm,
                    leaf,
                    ciphertext,
                    ..
                } => self.output(*block, *cm, Fr::from(*leaf), *leaf, ciphertext),
                PoolEvent::Transacted {
                    block,
                    nf,
                    cm,
                    first_leaf,
                    ciphertext,
                } => {
                    for n in nf {
                        self.spent.insert(fr_bytes(n));
                    }
                    for j in 0..2 {
                        self.output(*block, cm[j], nf[j], first_leaf + j as u64, &ciphertext[j]);
                    }
                }
                PoolEvent::RootFolded { size, .. } => self.folded_size = *size,
            }
        }
    }

    pub fn is_spent(&self, n: &OwnedNote) -> bool {
        self.spent.contains(&fr_bytes(&n.nullifier))
    }

    pub fn unspent(&self) -> impl Iterator<Item = &OwnedNote> {
        self.notes.iter().filter(|n| !self.is_spent(n))
    }

    /// Unspent value per asset (zero-value notes counted as notes, not value).
    pub fn balance(&self) -> BTreeMap<u32, u128> {
        let mut b = BTreeMap::new();
        for n in self.unspent() {
            if n.note.value != 0 {
                *b.entry(n.note.asset).or_insert(0) += n.note.value;
            }
        }
        b
    }

    /// Unspent notes a fold already covers (a proof can use them now).
    pub fn spendable(&self) -> impl Iterator<Item = &OwnedNote> {
        self.unspent().filter(|n| n.leaf < self.folded_size)
    }

    /// One line a person (or the e2e script) can compare: balances, notes, unspent, spendable,
    /// outputs scanned, and a digest of every (leaf, commitment, spent) found.
    pub fn summary(&self, name: &str) -> String {
        let bal: Vec<String> = self
            .balance()
            .iter()
            .map(|(a, v)| format!("asset{a}={v}"))
            .collect();
        let mut d = Vec::new();
        for n in &self.notes {
            d.extend_from_slice(&n.leaf.to_be_bytes());
            d.extend_from_slice(&fr_bytes(&n.note.cm()));
            d.push(self.is_spent(n) as u8);
        }
        let digest: String = p00r_pool_circuit::note::keccak(&d)[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!(
            "{name} {} notes={} unspent={} spendable={} outputs_scanned={} notes_digest={digest}",
            bal.join(" "),
            self.notes.len(),
            self.unspent().count(),
            self.spendable().count(),
            self.outputs_scanned
        )
    }
}
