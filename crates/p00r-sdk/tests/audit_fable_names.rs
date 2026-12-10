//! audit-fable, area NAMES (2026-12-09): the resolver kit's void rule ("a name that changed owner
//! pays nobody until its new owner sets records") against a small model of `P00rNameRegistry`,
//! in its live build (a transfer keeps the record's values) and its next build (a transfer clears
//! them and emits an empty `RecordSet` at its nonce).
//!
//! Tests named `holds_*` pass because the invariant holds. Tests named `finding_*` pass because
//! they assert the behaviour the finding describes (an internal record): each
//! one ends with the payment target a payer is offered, which is the previous owner's. The
//! findings fixed since are regression tests here, named for the behaviour they hold
//! (docs/records/audit-fable/FIXES.md).
//!
//! `cargo test -j2 --locked --test audit_fable_names`

use alloy_sol_types::SolValue;
use p00r_sdk::resolve::{self, Log, NamesRpc, OwnerCheck, Record, Resolver, Target, DEFAULT_PRIORITY};
use p00r_sdk::{names, Address, B256};
use std::cell::Cell;

const REG: Address = Address::repeat_byte(0x4e);
const ALICE: Address = Address::repeat_byte(0xa1);
const BOB: Address = Address::repeat_byte(0xb0);
const CHARLIE: Address = Address::repeat_byte(0xc4);
const P_ALICE: B256 = B256::repeat_byte(0xaa);
const P_BOB: B256 = B256::repeat_byte(0xbb);
const Z_ALICE: &[u8] = b"utest1alice";
const Z_BOB: &[u8] = b"utest1bob";

/// A model of the registry for one label: storage, and the logs by block.
struct Reg {
    /// The next deploy's `transfer` (clears, emits an empty RecordSet at its nonce).
    clears_on_transfer: bool,
    lh: B256,
    rec: Record,
    block: u64,
    /// (block, log) in emission order.
    logs: Vec<(u64, Log)>,
}

impl Reg {
    fn new(clears_on_transfer: bool) -> Self {
        let rec = Record { owner: Address::ZERO, expires: 0, nonce: 0, p00lAddrHash: B256::ZERO, evmOptIn: Address::ZERO, updatedBlock: 0, generation: 0, extHash: B256::ZERO };
        Self { clears_on_transfer, lh: names::labelhash("alice").unwrap(), rec, block: 100, logs: vec![] }
    }

    fn mine(&mut self, n: u64) -> &mut Self {
        self.block += n;
        self
    }

    fn emit_set(&mut self, p: B256, evm: Address, z: &[u8]) {
        use alloy_primitives::Bytes;
        let data = (self.rec.nonce, p, evm, Bytes::copy_from_slice(z), Bytes::new()).abi_encode_params();
        self.logs.push((self.block, Log { topics: vec![resolve::record_set_topic(), self.lh], data }));
    }

    fn set(&mut self, p: B256, evm: Address, z: &[u8]) {
        self.rec.p00lAddrHash = p;
        self.rec.evmOptIn = evm;
        self.rec.extHash = names::ext_hash(z, b"");
        self.rec.updatedBlock = self.block;
        self.emit_set(p, evm, z);
    }

    fn claim(&mut self, owner: Address, p: B256, z: &[u8]) -> &mut Self {
        assert!(self.rec.owner == Address::ZERO);
        self.rec.owner = owner;
        self.rec.nonce += 1;
        self.rec.generation += 1;
        self.rec.expires = 2_000_000_000;
        self.set(p, Address::ZERO, z);
        self
    }

    fn update(&mut self, p: B256, evm: Address, z: &[u8]) -> &mut Self {
        self.rec.nonce += 1;
        self.set(p, evm, z);
        self
    }

    fn renew(&mut self) -> &mut Self {
        self.rec.nonce += 1;
        let data = (self.rec.expires, self.rec.nonce).abi_encode_params();
        self.logs.push((self.block, Log { topics: vec![resolve::renewed_topic(), self.lh], data }));
        self
    }

    fn transfer(&mut self, to: Address) -> &mut Self {
        self.rec.nonce += 1;
        self.rec.owner = to;
        self.logs.push((self.block, Log { topics: vec![resolve::transferred_topic(), self.lh, to.into_word()], data: self.rec.nonce.abi_encode() }));
        if self.clears_on_transfer {
            self.set(B256::ZERO, Address::ZERO, b"");
        }
        self
    }

    fn release(&mut self) -> &mut Self {
        let (n, g) = (self.rec.nonce + 1, self.rec.generation);
        self.rec = Record { owner: Address::ZERO, expires: 0, nonce: n, p00lAddrHash: B256::ZERO, evmOptIn: Address::ZERO, updatedBlock: 0, generation: g, extHash: B256::ZERO };
        self
    }
}

/// How the transport answers.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// `eth_getLogs` is served by a backend that has not indexed blocks above this one yet: it
    /// answers what it has (an empty list for the rest), with no error. `eth_call` is at the head.
    LogsLagAt(u64),
    /// The one-block RecordSet read answers an empty list.
    NoRecordSet,
    /// The logs of a block come back in reverse order.
    Reversed,
}

struct Rpc<'a> {
    reg: &'a Reg,
    fault: Fault,
    range_reads: Cell<u32>,
}

impl NamesRpc for Rpc<'_> {
    fn block_number(&self) -> Result<u64, String> {
        Ok(self.reg.block)
    }

    fn eth_call(&self, to: Address, data: &[u8], block: u64) -> Result<Vec<u8>, String> {
        assert_eq!((to, block), (REG, self.reg.block), "the calls at the pinned block");
        Ok(if data[..4] == resolve::record_of_call(B256::ZERO)[..4] { self.reg.rec.abi_encode() } else { self.reg.rec.owner.into_word().to_vec() })
    }

    fn get_logs(&self, address: Address, topics: &[B256], from: u64, to: u64) -> Result<Vec<Log>, String> {
        assert_eq!(address, REG, "the filter names the registry");
        if from != to || topics[0] != resolve::record_set_topic() {
            assert_eq!(to, self.reg.block, "the range read ends at the pinned block");
            self.range_reads.set(self.range_reads.get() + 1);
            return Ok(self.pick(topics, from, to));
        }
        if self.fault == Fault::NoRecordSet {
            return Ok(vec![]);
        }
        let mut out = self.pick(topics, from, to);
        if self.fault == Fault::Reversed {
            out.reverse();
        }
        Ok(out)
    }
}

impl Rpc<'_> {
    fn pick(&self, topics: &[B256], from: u64, to: u64) -> Vec<Log> {
        let seen = match self.fault {
            Fault::LogsLagAt(b) => b,
            _ => u64::MAX,
        };
        self.reg.logs.iter().filter(|(b, l)| *b >= from && *b <= to && *b <= seen && l.topics[0] == topics[0] && l.topics[1] == topics[1]).map(|(_, l)| l.clone()).collect()
    }
}

fn resolve_with(reg: &Reg, fault: Fault) -> Result<resolve::Resolution, resolve::ResolveError> {
    Resolver::new(REG, vec!["p00r".into()]).resolve(&Rpc { reg, fault, range_reads: Cell::new(0) }, "alice.p00r")
}

fn paid(reg: &Reg, fault: Fault) -> Option<(Target, String)> {
    resolve_with(reg, fault).ok().and_then(|r| r.pay_to(&DEFAULT_PRIORITY, &[])).map(|c| (c.target, c.value))
}

/// Everything a resolution could hand a payer.
fn offers_anything(r: &resolve::Resolution) -> bool {
    !r.targets().is_empty() || r.pay_to(&DEFAULT_PRIORITY, &[]).is_some() || r.addr(resolve::COIN_ZEC).is_some() || r.addr(resolve::COIN_EVM).is_some()
}

// ------------------------------------------------------------------ the invariant holds

/// N1, honest chain, both builds: after any transfer nothing is offered until the new owner sets
/// records, whatever follows (renewals, a second transfer, a transfer back) and wherever the
/// events sit in their blocks.
#[test]
fn holds_a_transfer_voids_until_the_new_owner_sets_on_both_builds() {
    for build in [false, true] {
        // Claim, some blocks, transfer.
        let mut g = Reg::new(build);
        g.claim(ALICE, P_ALICE, Z_ALICE).mine(10).transfer(BOB);
        let r = resolve_with(&g, Fault::None).unwrap();
        assert!(!offers_anything(&r), "build {build}: after the transfer");
        assert_eq!(r.owner_changed(), !build, "the live build reads as changed; the next one as clean and empty");
        // The new owner renews (twice): still nothing.
        g.mine(5).renew().mine(5).renew();
        assert!(!offers_anything(&resolve_with(&g, Fault::None).unwrap()), "build {build}: renewed by the new owner");
        // Transferred on (bob to charlie), then back to alice: alice's old values stay void
        // (wrongly void for alice on the live build, which is the safe side).
        g.mine(3).transfer(CHARLIE).mine(3).transfer(ALICE);
        assert!(!offers_anything(&resolve_with(&g, Fault::None).unwrap()), "build {build}: back at alice");
        // The owner sets records: payable, and theirs.
        g.mine(2).update(P_ALICE, Address::ZERO, Z_ALICE);
        assert_eq!(paid(&g, Fault::None), Some((Target::P00l, P_ALICE.to_string())));

        // The same block: set by alice, transferred, then (case 2) set by bob.
        let mut g = Reg::new(build);
        g.claim(ALICE, P_ALICE, Z_ALICE).transfer(BOB);
        assert!(!offers_anything(&resolve_with(&g, Fault::None).unwrap()), "build {build}: claim and transfer in one block");
        g.update(P_BOB, Address::ZERO, Z_BOB);
        assert_eq!(paid(&g, Fault::None), Some((Target::P00l, P_BOB.to_string())), "build {build}: three intents in one block");
        // ... and with that block's logs reversed by the transport: never alice's values.
        let got = paid(&g, Fault::Reversed);
        assert!(got.is_none() || got == Some((Target::P00l, P_BOB.to_string())), "build {build}: reversed logs gave {got:?}");

        // A p00l-only record whose RecordSet read comes back empty: any transfer voids.
        let mut g = Reg::new(build);
        g.claim(ALICE, P_ALICE, b"").mine(4).transfer(BOB);
        assert!(!offers_anything(&resolve_with(&g, Fault::NoRecordSet).unwrap()), "build {build}: no RecordSet answered");

        // Released, claimed again by charlie: charlie's record, clean.
        let mut g = Reg::new(build);
        g.claim(ALICE, P_ALICE, Z_ALICE).mine(2).release().mine(2).claim(CHARLIE, P_BOB, Z_BOB);
        let r = resolve_with(&g, Fault::None).unwrap();
        assert_eq!((r.owner_check, r.generation, r.p00l), (OwnerCheck::Clean, 2, Some(P_BOB)));
    }
}

/// N1: logs that are not this label's, or not `Transferred`, or malformed, never make a void
/// record clean; a `RecordSet` whose fields are not the record's is never taken for its set.
#[test]
fn holds_foreign_and_malformed_logs_do_not_unvoid() {
    let mut g = Reg::new(false);
    g.claim(ALICE, P_ALICE, b"").mine(3).transfer(BOB);
    let q = resolve::parse_name("alice.p00r", &["p00r"]).unwrap();
    // A RecordSet at the record's nonce (2) with other fields (a forged or foreign one): not a hit.
    let forged = {
        use alloy_primitives::Bytes;
        Log { topics: vec![resolve::record_set_topic(), g.lh], data: (2u32, P_BOB, Address::ZERO, Bytes::new(), Bytes::new()).abi_encode_params() }
    };
    let r = resolve::finish(&q, &g.rec, g.rec.owner, &[forged]).unwrap();
    assert_eq!((r.owner_check, r.set_nonce), (OwnerCheck::Pending, None));
    // A RecordSet above the record's nonce is not taken either.
    let future = {
        use alloy_primitives::Bytes;
        Log { topics: vec![resolve::record_set_topic(), g.lh], data: (9u32, P_ALICE, Address::ZERO, Bytes::new(), Bytes::new()).abi_encode_params() }
    };
    let mut r = resolve::finish(&q, &g.rec, g.rec.owner, &[future]).unwrap();
    assert_eq!(r.set_nonce, None);
    // A nonce wider than 32 bits in a Transferred (only a forged log has one): the kit does not
    // refuse it, it reads the low 32 bits (observed: 2^32 + 1 reads as 1; noted in the area
    // summary, no finding: the registry's nonce is a uint32). Since F-NAMES-02 a Transferred is
    // no evidence either way, and a Renewed is decoded strictly: a wide one is no renewal.
    let wide = Log { topics: vec![resolve::transferred_topic(), g.lh, BOB.into_word()], data: (1u64 << 32 | 1).abi_encode() };
    assert_eq!(resolve::decode_transferred(&wide).map(|t| t.2), Ok(1));
    let wide_renewal = Log { topics: vec![resolve::renewed_topic(), g.lh], data: (2_000_000_000u64, 1u64 << 32 | 2).abi_encode_params() };
    assert!(resolve::decode_renewed(&wide_renewal).is_err());
    r.apply_renewals(&[wide, wide_renewal]);
    assert!(r.owner_changed() && !offers_anything(&r));
}

// ------------------------------------------------------------------ findings

/// Regression for F-NAMES-02 (fixed 2026-12-09): the rule needs positive evidence. Every intent
/// after the set must be found as a `Renewed`; a transport whose `eth_getLogs` is answered by a
/// backend behind the one that answered `eth_call` (a load-balanced public RPC), or that
/// silently returns an empty list, leaves an intent unexplained and voids the values: it fails
/// closed. Renewals that are found keep a renewed name payable.
#[test]
fn a_missing_or_late_log_answer_voids_the_values() {
    let mut g = Reg::new(false);
    g.claim(ALICE, P_ALICE, Z_ALICE).mine(50).transfer(BOB);
    let transfer_block = g.block;
    // Honest logs: void.
    assert_eq!(paid(&g, Fault::None), None);
    // The log backend is one block behind the head the record was read at.
    let r = resolve_with(&g, Fault::LogsLagAt(transfer_block - 1)).unwrap();
    assert_eq!(r.owner, BOB, "the record read is the new owner's");
    assert_eq!((r.nonce, r.set_nonce), (2, Some(1)), "the kit knows one intent followed the set");
    assert_eq!(r.owner_check, OwnerCheck::Changed, "and no renewal explains it: void");
    assert_eq!(paid(&g, Fault::LogsLagAt(transfer_block - 1)), None, "bob's name pays nobody");
    assert_eq!(r.addr(resolve::COIN_ZEC), None);

    // Nothing read at all for a p00l-only record: no RecordSet, no Renewed.
    let mut g = Reg::new(false);
    g.claim(ALICE, P_ALICE, b"").mine(50).transfer(BOB);
    let r = resolve_with(&g, Fault::LogsLagAt(0)).unwrap();
    assert_eq!((r.set_nonce, r.owner_check), (None, OwnerCheck::Changed), "two empty answers: void");
    assert_eq!(paid(&g, Fault::LogsLagAt(0)), None);

    // A renewal alone (no transfer), answered: payable; the same renewal's block not yet indexed
    // by the log backend: void until it is (the safe side).
    let mut g = Reg::new(false);
    g.claim(ALICE, P_ALICE, Z_ALICE).mine(50).renew();
    let renew_block = g.block;
    assert_eq!(paid(&g, Fault::None), Some((Target::P00l, P_ALICE.to_string())));
    assert_eq!(paid(&g, Fault::LogsLagAt(renew_block - 1)), None);
}

/// Regression for F-NAMES-01 (fixed 2026-12-09), the reader's half: a reader cannot tell values
/// the new owner signed again from his own (set at the latest nonce: clean), so the writers must
/// never sign them. `p00r name set` and the app's update start a void record from empty fields
/// (crates/p00r-cli/tests/audit_fable_names.rs `name_set_on_a_void_name_starts_from_empty_fields`):
/// the update bob signs then carries only what he set, and no reader is offered alice's values.
#[test]
fn an_update_after_a_transfer_offers_only_the_new_owners_values() {
    let mut g = Reg::new(false);
    g.claim(ALICE, P_ALICE, Z_ALICE).mine(10).transfer(BOB);
    assert_eq!(paid(&g, Fault::None), None, "void after the transfer");
    // bob: `p00r name set alice.p00r evm 0x…`, built from empty fields (the fix).
    g.mine(10).update(B256::ZERO, BOB, b"");
    let r = resolve_with(&g, Fault::None).unwrap();
    assert_eq!(r.owner_check, OwnerCheck::Clean);
    assert_eq!((r.p00l, r.zcash_shielded.as_deref()), (None, None), "nothing of alice's");
    assert_eq!(paid(&g, Fault::None), Some((Target::Evm, BOB.to_checksum(None))), "only what bob set");
    // bob: `p00r name set alice.p00r p00l mine` instead: his p00l address, an empty Zcash field.
    let mut g = Reg::new(false);
    g.claim(ALICE, P_ALICE, Z_ALICE).mine(10).transfer(BOB).mine(10).update(P_BOB, Address::ZERO, b"");
    let r = resolve_with(&g, Fault::None).unwrap();
    assert_eq!((r.p00l, r.addr(resolve::COIN_ZEC)), (Some(P_BOB), None));
}

/// F-NAMES-03: between `finish` and `apply_renewals` (named `apply_transfers` when this was
/// found; the sans-I/O path a wallet or the WASM binding drives), the resolution's own fields
/// hold the record's values while its `owner_check` is `Pending`. `pay_to`, `targets` and `addr`
/// refuse; the fields do not. An integrator written before 2026-12-09 (two calls, one log read,
/// then `resolution.p00l` or `zcash_shielded`) never sends the range query and reads the previous
/// owner's values.
#[test]
fn finding_03_a_pending_resolution_carries_the_previous_owners_values() {
    let mut g = Reg::new(false);
    g.claim(ALICE, P_ALICE, Z_ALICE).mine(10).transfer(BOB);
    let q = resolve::parse_name("alice.p00r", &["p00r"]).unwrap();
    let f = resolve::set_filter(q.labelhash, &g.rec).unwrap();
    let logs: Vec<Log> = g.logs.iter().filter(|(b, l)| *b == f.block && l.topics[0] == f.topics[0]).map(|(_, l)| l.clone()).collect();
    // The steps of the kit as documented before the change: recordOf, ownerOf, one eth_getLogs, finish.
    let r = resolve::finish(&q, &g.rec, g.rec.owner, &logs).unwrap();
    assert_eq!((r.owner, r.owner_check), (BOB, OwnerCheck::Pending));
    assert!(!offers_anything(&r), "the kit's own choosers refuse (holds)");
    assert_eq!(r.p00l, Some(P_ALICE), "the field is alice's p00l address");
    assert_eq!(r.zcash_shielded.as_deref(), Some("utest1alice"), "and alice's Zcash address");
    assert!(r.warnings.is_empty(), "with no warning");
}
