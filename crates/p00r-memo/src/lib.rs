//! p00rtal **memo rule** (spike, unaudited): a shielded (Lane P / Lane Z) payment commits to its
//! fill through the Zcash memo of the paying output, and a dispute checks it.
//!
//! # Why
//!
//! The Lane P Halo2 proof (`p00r-payment-circuit`) shows that the note `cmx` pays leaf k of
//! `recvRoot` with value `amount`, and it takes `fillBinding` as a public input. The note does
//! not commit to that binding. The locker is the receiver, so it can decrypt the LP's note, put
//! the LP's leaf at index k of a **fresh** receiver tree for a sybil order, and prove the same
//! note for its sybil fill (fresh-root receiver replay). The memo is fixed once the transaction
//! is mined, and the LP writes the binding of the fill it pays into it. So the dispute-path
//! statement of a shielded payment also requires:
//!
//! > the memo of the Ironwood output whose note commitment is `cmx` is
//! > `fill_memo(fillBinding)`, for the statement's own `fillBinding`.
//!
//! A replay names another fill, so its statement is false and can't be answered in a dispute.
//! The fast Halo2 proof is unchanged (phone proving cost is the same); the memo is checked only
//! in disputes (the SP1 payment guest; before it exists, the trusted pre-beta verifier).
//!
//! # Memo format (512 bytes, ZIP 302)
//!
//! | bytes | value |
//! |---|---|
//! | `[0]` | `0xFF`: ZIP 302 "arbitrary data" (not text) |
//! | `[1..4]` | magic `"p0f"` (p00rtal fill; the LP board uses `"p0b"`) |
//! | `[4]` | version `0x01` |
//! | `[5..37]` | `fillBinding`, the 32 bytes of the escrow's `fillBinding(fillId)` |
//! | `[37..512]` | zero |
//!
//! The check is **exact equality** with this encoding, so one binding has exactly one memo.
//! The binding alone is enough: `fillBinding = keccak256(abi.encode("p00rtal-fill", chainid,
//! escrow, fillId, filler, beneficiary))` already names the chain, the deployment, the fill
//! and both parties that get value, and the checker recomputes it from the statement. Amount,
//! leaf and receiver are fixed by `fillId` on chain and checked by the rest of the statement.
//!
//! # The opening (revealed only in a dispute response)
//!
//! A checker must decrypt exactly the one output and verify memo and note against `cmx`. The
//! responder reveals the 64-byte **sender opening** `pk_d ‖ esk` ([`Opening`]): the Orchard
//! `outPlaintext` layout (protocol spec §5.5), i.e. what `out_ciphertext` encrypts under the
//! sender's `ock`. With it, `try_output_recovery_with_pkd_esk` derives the AEAD key
//! `KDF([esk]·pk_d, epk)`, decrypts `enc_ciphertext`, and checks (ZIP 212) that
//! `esk = ToScalar(PRF^expand_rseed([4] ‖ ρ))`, `epk = [esk]·g_d` and `cmx = Extract(NoteCommit(…))`
//! of the decrypted note. The AEAD key is therefore a function of the note, so the memo the
//! checker sees is the one the receiver sees; a wrong key fails the tag or the commitment check.
//!
//! **Privacy cost.** The opening reveals exactly the plaintext of that one output: the receiver
//! address `(d, pk_d)`, `v`, `rseed` and the memo. `esk` itself is no extra secret: anyone who
//! learns `rseed` derives it. It reveals no viewing or spending key of either party, no other
//! output (the LP's change, other fills), and not the nullifier (that needs the receiver's
//! `nk`). The address is the locker's fresh per-fill diversified address (unlinkable to its
//! other addresses without its viewing key), `v` is the public fill amount and the memo is the
//! public binding. What is new is that one fresh receiver address becomes known to whoever sees
//! the opening, and so does the link between this Zcash output and its EVM fill: `rseed` gives
//! `ψ`, and `ψ` with `cmx` gives the [`payment_tag`]. Outsiders can't compute that tag (see
//! [the tag](#the-payment-tag)). In the SP1 guest the opening is a private witness, so it never
//! leaves the prover; with the trusted verifier it is sent only to that verifier. Never put it
//! in an ordinary claim.
//!
//! Alternatives considered: the 32-byte `ock` (decrypts `out_ciphertext` into the same
//! `pk_d ‖ esk`, so it reveals the same, but needs an honest `out_ciphertext` and `cv_net`);
//! the AEAD key `K_enc` plus `pk_d` (same information once `rseed` is decrypted, and `K_enc`
//! can't be checked against the note, unlike `esk`); `K_enc` alone (hides `pk_d`, but then
//! `cmx` can't be recomputed). The LP can always produce `pk_d ‖ esk`: it built the output
//! (the builder's/PCZT `recipient` and `rseed` give the note, [`Opening::for_note`]), and a
//! wallet that set its `ovk` can recover it later from the chain ([`Opening::recover_with_ovk`]).
//!
//! # Ironwood (v6) specifics
//!
//! - Since NU6.3 the Orchard pool is self-transfer only (cross-address outputs are rejected), so
//!   a payment to a locker's receiver is in the transaction's **Ironwood** bundle
//!   (`ironwood_bundle()`, `BundleVersion::ironwood_v3`), never its Orchard bundle.
//! - Ironwood notes are `NoteVersion::V3` (ZIP 2005: lead byte `0x03`, `rcm_v3`). The checker
//!   uses `orchard::note_encryption::IronwoodDomain`, which accepts only V3 plaintexts, so a V2
//!   (Orchard) note fails. The Lane P circuit also commits with `rcm_v3`.
//! - The domain needs `ρ`, which is the nullifier `nf` of the **same action**: the checker takes
//!   `(nf, cmx, epk, enc_ciphertext)` of one action ([`ActionFields`]).
//! - `out_ciphertext` and `cv_net` are not needed.
//!
//! # For the SP1 payment guest
//!
//! Private inputs: the raw transaction (to find the action and its mined block), the action
//! index inside its Ironwood bundle, and the opening. Checks, on top of the circuit relation:
//! [`check_memo_binding`] with the statement's `fillBinding`, then `payment_tag(note) =
//! paymentTag` ([`payment_tag`]) and `value(note) = amount` for the note it returns.
//!
//! # The payment tag
//!
//! `paymentTag = Poseidon(TAG_DOMAIN, ψ, cmx)` (P128Pow5T3, `ConstantLength<3>`), where `ψ` is
//! the note's `psi = ToBase(PRF^expand_rseed([9] ‖ ρ))`. It used to be `Poseidon(cmx)`. `cmx`
//! is public on the Zcash chain, so anyone could hash every `cmx` and link each EVM fill to the
//! Zcash transaction that paid it, with its time and amount.
//!
//! - **Secret.** `ψ` comes from `rseed`, which only the sender (it built the note), the receiver
//!   (it decrypts the note) and anyone given the opening know. Public data (`cmx`, `nf`, `epk`,
//!   the ciphertexts) does not give it. `cmx` is a hiding commitment, so it reveals nothing about
//!   `ψ`. So the tag is not a function of `cmx` alone, and an outsider can't link a claim to its
//!   output.
//! - **One note, one tag.** `ψ` and `cmx` are functions of the note, so a note always gives the
//!   same tag. The Lane P circuit uses the very `ψ` cell that `NoteCommit` commits to (which
//!   range-checks it as canonical). Another `ψ` for the same `cmx` would break the commitment's
//!   binding. So a replay of one note carries the same tag, and the duplicate-tag rule still
//!   catches it. Two different notes have different `cmx`, so their tags differ unless Poseidon
//!   collides.
//! - **Recomputable in a dispute.** The opening recovers the note ([`open_output`]), and the
//!   checker recomputes the tag from it ([`opened_payment_tag`]).
//! - **A reused seed.** Suppose an LP reuses `rseed` for two notes (a broken RNG). `ρ` is the
//!   action's nullifier, unique per output, so the two `ψ` still differ, and so do the two
//!   `cmx` and the two tags. What the LP loses is its own privacy. Whoever learns one note's
//!   `rseed` (its receiver, or a dispute verifier) can compute the other note's `ψ` from its
//!   public `ρ`, and so link that output to its fill. The reuse already breaks that note's
//!   Zcash privacy, since `esk` comes from `rseed` too. The circuit does not check how `ψ` was
//!   derived (`rseed` is not a witness), so a prover could pick the same `ψ` for two notes on
//!   purpose. That still gives two tags, because `cmx` differs. Without `cmx` in the hash
//!   (`Poseidon(DOMAIN, ψ)`), those two claims would share a tag. That would also hurt only that
//!   LP: the duplicate-tag rule would challenge both claims, and only one could settle.
//! - **No framing.** To aim a claim at someone else's tag, you need that note's `ψ`. To make a
//!   valid proof for that tag, you need the note's whole opening, so only the note's sender or
//!   receiver can. The receiver could do so before as well; the memo rule handles it. Before,
//!   the tag was public as soon as the payment was mined, so anyone could front-run the payer
//!   with a junk claim citing it. Now the tag is public only once the payer claims.
//! - **Why `ψ`.** It is the cheapest secret the circuit already has: a canonical base-field
//!   cell that goes into `NoteCommit`. `rcm` is a scalar-field element held as fixed-base
//!   windows, so hashing it would need a base-field copy and a consistency proof. `rseed` is not
//!   witnessed at all (deriving `ψ` from it would take BLAKE2b in-circuit). `ρ` is public: it is
//!   the action's nullifier.
//! - **Domain.** [`TAG_DOMAIN`] is the ASCII constant `"p00rtal/ptag/v1"`, a fixed in-circuit
//!   constant. `ConstantLength<3>` also separates the tag from the circuit's other Poseidon
//!   hashes (receiver leaf L = 5, node L = 2) and from Orchard's `PRF_nk` (L = 2). The cost is one
//!   more permutation than `Poseidon(cmx)`, which adds rows but not K, so the proof size is the
//!   same.
//! - **Lane T** keeps `keccak256(abi.encode("p00rtal-laneT-tag", txid, vout))`. A transparent
//!   payment is public anyway.

use ff::PrimeField;
use halo2_poseidon::{ConstantLength, Hash as Poseidon, P128Pow5T3};
use orchard::{
    keys::OutgoingViewingKey,
    note::{ExtractedNoteCommitment, Nullifier},
    note_encryption::{CompactAction, IronwoodDomain, NoteBytesData, ENC_CIPHERTEXT_SIZE},
    Note,
};
use pasta_curves::pallas;
use zcash_note_encryption::{
    try_output_recovery_with_ovk, try_output_recovery_with_pkd_esk, Domain, EphemeralKeyBytes,
    OutPlaintextBytes, ShieldedOutput, OUT_PLAINTEXT_SIZE,
};

/// A Zcash memo field.
pub const MEMO_SIZE: usize = 512;
/// ZIP 302: the first byte `0xFF` marks arbitrary (non-text) data.
pub const ARBITRARY_DATA: u8 = 0xFF;
/// "p00rtal fill". The LP board's memos use `"p0b"`.
pub const MAGIC: [u8; 3] = *b"p0f";
/// The memo format version this checker accepts.
pub const VERSION: u8 = 0x01;
/// Offset of the 32-byte `fillBinding`.
pub const BINDING_OFFSET: usize = 5;
/// Bytes `[BINDING_END..512]` must be zero.
pub const BINDING_END: usize = BINDING_OFFSET + 32;
/// Size of an [`Opening`]: `pk_d ‖ esk`.
pub const OPENING_SIZE: usize = OUT_PLAINTEXT_SIZE;

/// Why a memo, an opening or an action does not satisfy the memo rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoError {
    /// `nf`, `cmx` or `epk` is not a canonical encoding.
    BadEncoding,
    /// The opening does not open this output: wrong key, tampered ciphertext, a note that does
    /// not commit to `cmx`, an `esk` that does not match the note (ZIP 212), or a non-Ironwood
    /// (V2) note.
    NotOpened,
    /// The first byte is not `0xFF`.
    NotArbitraryData,
    /// Not `"p0f"`.
    BadMagic,
    /// A memo version this checker does not know.
    BadVersion,
    /// The padding after the binding is not all zero.
    NonZeroPadding,
    /// A well-formed fill memo, but for another fill.
    WrongBinding,
}

impl core::fmt::Display for MemoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            MemoError::BadEncoding => "non-canonical nf, cmx or epk",
            MemoError::NotOpened => "the opening does not open this output",
            MemoError::NotArbitraryData => "memo is not ZIP 302 arbitrary data (0xFF)",
            MemoError::BadMagic => "memo magic is not \"p0f\"",
            MemoError::BadVersion => "unknown fill memo version",
            MemoError::NonZeroPadding => "fill memo padding is not zero",
            MemoError::WrongBinding => "memo binds another fill",
        };
        f.write_str(s)
    }
}

impl std::error::Error for MemoError {}

/// The memo an LP writes into the output that pays a fill.
pub fn fill_memo(fill_binding: &[u8; 32]) -> [u8; MEMO_SIZE] {
    let mut m = [0u8; MEMO_SIZE];
    m[0] = ARBITRARY_DATA;
    m[1..4].copy_from_slice(&MAGIC);
    m[4] = VERSION;
    m[BINDING_OFFSET..BINDING_END].copy_from_slice(fill_binding);
    m
}

/// The binding of a well-formed fill memo (strict: exact layout, zero padding).
pub fn parse_fill_memo(memo: &[u8; MEMO_SIZE]) -> Result<[u8; 32], MemoError> {
    if memo[0] != ARBITRARY_DATA {
        return Err(MemoError::NotArbitraryData);
    }
    if memo[1..4] != MAGIC {
        return Err(MemoError::BadMagic);
    }
    if memo[4] != VERSION {
        return Err(MemoError::BadVersion);
    }
    if memo[BINDING_END..].iter().any(|b| *b != 0) {
        return Err(MemoError::NonZeroPadding);
    }
    Ok(memo[BINDING_OFFSET..BINDING_END].try_into().unwrap())
}

/// The sender opening of one output: `pk_d ‖ esk` (the Orchard `outPlaintext` encoding).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Opening(pub [u8; OPENING_SIZE]);

impl core::fmt::Debug for Opening {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Opening(..)") // key material of one output: keep it out of logs
    }
}

impl Opening {
    /// The opening of the output that carries `note` (the payer knows the note: it built it).
    pub fn for_note(note: &Note) -> Self {
        let esk = IronwoodDomain::derive_esk(note).expect("ZIP 212 notes always derive esk");
        Opening(IronwoodDomain::outgoing_plaintext_bytes(note, &esk).0)
    }

    /// Recovers the opening of an Ironwood action from the payer's outgoing viewing key, e.g.
    /// after a restart that lost the local copy. `None` if `ovk` did not send this output.
    pub fn recover_with_ovk<T>(
        ovk: &OutgoingViewingKey,
        action: &orchard::Action<T>,
    ) -> Option<Self> {
        let domain = IronwoodDomain::for_action(action);
        let (note, _, _) = try_output_recovery_with_ovk(
            &domain,
            ovk,
            action,
            action.cv_net(),
            &action.encrypted_note().out_ciphertext,
        )?;
        Some(Self::for_note(&note))
    }
}

/// The fields of one Ironwood action that the memo check reads, as serialized in a v6
/// transaction: `nf` (gives ρ), `cmx`, `epk` (`ephemeralKey`) and `encCiphertext`.
#[derive(Clone, PartialEq, Eq)]
pub struct ActionFields {
    pub nf: [u8; 32],
    pub cmx: [u8; 32],
    pub epk: [u8; 32],
    pub enc_ciphertext: [u8; ENC_CIPHERTEXT_SIZE],
}

impl core::fmt::Debug for ActionFields {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ActionFields")
            .field("cmx", &self.cmx)
            .finish_non_exhaustive()
    }
}

impl<T> From<&orchard::Action<T>> for ActionFields {
    fn from(a: &orchard::Action<T>) -> Self {
        ActionFields {
            nf: a.nullifier().to_bytes(),
            cmx: a.cmx().to_bytes(),
            epk: a.encrypted_note().epk_bytes,
            enc_ciphertext: a.encrypted_note().enc_ciphertext.0,
        }
    }
}

impl From<&orchard::pczt::Action> for ActionFields {
    fn from(a: &orchard::pczt::Action) -> Self {
        ActionFields {
            nf: a.spend().nullifier().to_bytes(),
            cmx: a.output().cmx().to_bytes(),
            epk: a.output().encrypted_note().epk_bytes,
            enc_ciphertext: a.output().encrypted_note().enc_ciphertext.0,
        }
    }
}

/// A parsed action, as `zcash_note_encryption` wants it.
struct Output {
    cmx: ExtractedNoteCommitment,
    epk: [u8; 32],
    enc: NoteBytesData<ENC_CIPHERTEXT_SIZE>,
}

impl ShieldedOutput<IronwoodDomain> for Output {
    fn ephemeral_key(&self) -> EphemeralKeyBytes {
        EphemeralKeyBytes(self.epk)
    }
    fn cmstar(&self) -> &ExtractedNoteCommitment {
        &self.cmx
    }
    fn enc_ciphertext(&self) -> Option<&NoteBytesData<ENC_CIPHERTEXT_SIZE>> {
        Some(&self.enc)
    }
    fn enc_ciphertext_compact(&self) -> NoteBytesData<52> {
        NoteBytesData(self.enc.0[..52].try_into().unwrap())
    }
}

/// Decrypts one Ironwood output with its opening and validates it (ZIP 212 `esk`, `epk`, and
/// the note commitment against `cmx`). Returns the note and its memo.
pub fn open_output(
    action: &ActionFields,
    opening: &Opening,
) -> Result<(Note, [u8; MEMO_SIZE]), MemoError> {
    let nf = Option::<Nullifier>::from(Nullifier::from_bytes(&action.nf))
        .ok_or(MemoError::BadEncoding)?;
    let cmx =
        Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&action.cmx))
            .ok_or(MemoError::BadEncoding)?;
    let compact = CompactAction::from_parts(
        nf,
        cmx,
        EphemeralKeyBytes(action.epk),
        action.enc_ciphertext[..52].try_into().unwrap(),
    );
    // Ironwood: accepts only V3 note plaintexts; ρ = this action's nf.
    let domain = IronwoodDomain::for_compact_action(&compact);
    let out = OutPlaintextBytes(opening.0);
    let pk_d = IronwoodDomain::extract_pk_d(&out).ok_or(MemoError::NotOpened)?;
    let esk = IronwoodDomain::extract_esk(&out).ok_or(MemoError::NotOpened)?;
    let output = Output {
        cmx,
        epk: action.epk,
        enc: NoteBytesData(action.enc_ciphertext),
    };
    let (note, _, memo) = try_output_recovery_with_pkd_esk(&domain, pk_d, esk, &output)
        .ok_or(MemoError::NotOpened)?;
    Ok((note, memo))
}

/// **The memo rule.** `Ok(note)` iff `opening` opens the Ironwood output `action` (so its note
/// commits to `action.cmx`) and that output's memo is exactly `fill_memo(fill_binding)`. The
/// caller still checks the rest of the statement (tag, value, receiver, block range).
pub fn check_memo_binding(
    action: &ActionFields,
    opening: &Opening,
    fill_binding: &[u8; 32],
) -> Result<Note, MemoError> {
    let (note, memo) = open_output(action, opening)?;
    if parse_fill_memo(&memo)? != *fill_binding {
        return Err(MemoError::WrongBinding);
    }
    Ok(note)
}

/// Domain separator of the payment tag: the ASCII bytes `"p00rtal/ptag/v1\0"`, read as a
/// big-endian `u128` (so it is below 2^128 < p). See [the tag](#the-payment-tag).
pub const TAG_DOMAIN: u128 = u128::from_be_bytes(*b"p00rtal/ptag/v1\0");

/// The payment tag as a field element: `Poseidon(TAG_DOMAIN, ψ, cmx)` (P128Pow5T3,
/// `ConstantLength<3>`). The Lane P circuit computes the same hash over its witnessed `ψ` and the
/// `cmx` it computes.
pub fn payment_tag_field(psi: pallas::Base, cmx: pallas::Base) -> pallas::Base {
    Poseidon::<_, P128Pow5T3, ConstantLength<3>, 3, 2>::init().hash([
        pallas::Base::from_u128(TAG_DOMAIN),
        psi,
        cmx,
    ])
}

/// `paymentTag` of a shielded payment with this note (see [the tag](#the-payment-tag)), as the
/// escrow's big-endian `bytes32`. Its sender and its receiver can compute it; an outsider, who
/// sees only `cmx`, can't.
pub fn payment_tag(note: &Note) -> [u8; 32] {
    let psi = note.rseed().psi(&note.rho());
    let cmx = ExtractedNoteCommitment::from(note.commitment()).inner();
    let mut be = payment_tag_field(psi, cmx).to_repr();
    be.reverse();
    be
}

/// The dispute checker's tag: opens `action` with `opening` (so the note commits to its `cmx`)
/// and returns that note's [`payment_tag`].
pub fn opened_payment_tag(action: &ActionFields, opening: &Opening) -> Result<[u8; 32], MemoError> {
    open_output(action, opening).map(|(note, _)| payment_tag(&note))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff::Field;
    use orchard::{
        builder::{Builder, BundleType},
        bundle::BundleVersion,
        keys::{FullViewingKey, Scope, SpendingKey},
        note::{NoteVersion, RandomSeed, Rho},
        note_encryption::{IronwoodNoteEncryption, OrchardNoteEncryption},
        tree::Anchor,
        value::NoteValue,
    };
    use rand::{rngs::StdRng, Rng, SeedableRng};

    const B: [u8; 32] = [0xab; 32];

    fn sk(rng: &mut StdRng) -> SpendingKey {
        loop {
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut b);
            if let Some(sk) = Option::from(SpendingKey::from_bytes(b)) {
                return sk;
            }
        }
    }

    fn rho(rng: &mut StdRng) -> Rho {
        loop {
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut b);
            b[31] &= 0x3f; // below p
            if let Some(r) = Option::from(Rho::from_bytes(&b)) {
                return r;
            }
        }
    }

    fn note(rng: &mut StdRng, version: NoteVersion, value: u64) -> (Note, OutgoingViewingKey) {
        let fvk = FullViewingKey::from(&sk(rng));
        let recipient = fvk.address_at(7u32, Scope::External); // the locker's fresh receiver
        let rho = rho(rng);
        let rseed = loop {
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut b);
            if let Some(r) = Option::from(RandomSeed::from_bytes(b, &rho)) {
                break r;
            }
        };
        let n = Option::from(Note::from_parts(
            recipient,
            NoteValue::from_raw(value),
            rho,
            rseed,
            version,
        ))
        .unwrap();
        // The payer's own ovk (any wallet key of the LP).
        (n, FullViewingKey::from(&sk(rng)).to_ovk(Scope::External))
    }

    /// Low-level round trip: encrypt an Ironwood (V3) note with the fill memo exactly as the
    /// builder does, then open it.
    fn encrypted(
        rng: &mut StdRng,
        version: NoteVersion,
        memo: [u8; MEMO_SIZE],
    ) -> (ActionFields, Note) {
        let (n, ovk) = note(rng, version, 5_000_000);
        let (epk, enc) = match version {
            NoteVersion::V3 => {
                let e = IronwoodNoteEncryption::new(Some(ovk), n, memo);
                (
                    IronwoodDomain::epk_bytes(e.epk()).0,
                    e.encrypt_note_plaintext().0,
                )
            }
            _ => {
                let e = OrchardNoteEncryption::new(Some(ovk), n, memo);
                (
                    orchard::note_encryption::OrchardDomain::epk_bytes(e.epk()).0,
                    e.encrypt_note_plaintext().0,
                )
            }
        };
        let fields = ActionFields {
            nf: n.rho().to_bytes(), // ρ = the action's nf
            cmx: ExtractedNoteCommitment::from(n.commitment()).to_bytes(),
            epk,
            enc_ciphertext: enc,
        };
        (fields, n)
    }

    #[test]
    fn memo_layout() {
        let m = fill_memo(&B);
        assert_eq!(&m[..5], &[0xFF, b'p', b'0', b'f', 0x01]);
        assert_eq!(&m[5..37], &B);
        assert!(m[37..].iter().all(|b| *b == 0));
        assert_eq!(parse_fill_memo(&m), Ok(B));
        let mut bad = m;
        bad[0] = 0xF6; // ZIP 302 "no memo"
        assert_eq!(parse_fill_memo(&bad), Err(MemoError::NotArbitraryData));
        let mut bad = m;
        bad[3] = b'b'; // the LP board's "p0b"
        assert_eq!(parse_fill_memo(&bad), Err(MemoError::BadMagic));
        let mut bad = m;
        bad[4] = 2;
        assert_eq!(parse_fill_memo(&bad), Err(MemoError::BadVersion));
        let mut bad = m;
        bad[511] = 1;
        assert_eq!(parse_fill_memo(&bad), Err(MemoError::NonZeroPadding));
        let mut text = [0u8; MEMO_SIZE];
        text[..5].copy_from_slice(b"hello");
        assert_eq!(parse_fill_memo(&text), Err(MemoError::NotArbitraryData));
    }

    #[test]
    fn right_binding_passes() {
        let rng = &mut StdRng::seed_from_u64(1);
        let (a, n) = encrypted(rng, NoteVersion::V3, fill_memo(&B));
        let got = check_memo_binding(&a, &Opening::for_note(&n), &B).unwrap();
        assert_eq!(
            ExtractedNoteCommitment::from(got.commitment()),
            ExtractedNoteCommitment::from(n.commitment())
        );
        assert_eq!(got.value().inner(), 5_000_000);
        assert_eq!(got.recipient(), n.recipient());
    }

    #[test]
    fn wrong_binding_fails() {
        let rng = &mut StdRng::seed_from_u64(2);
        let (a, n) = encrypted(rng, NoteVersion::V3, fill_memo(&B));
        let mut other = B;
        other[31] ^= 1; // the sybil fill's binding
        assert_eq!(
            check_memo_binding(&a, &Opening::for_note(&n), &other).unwrap_err(),
            MemoError::WrongBinding
        );
        // A payment without the fill memo binds nothing.
        let (a, n) = encrypted(rng, NoteVersion::V3, [0u8; MEMO_SIZE]);
        assert_eq!(
            check_memo_binding(&a, &Opening::for_note(&n), &B).unwrap_err(),
            MemoError::NotArbitraryData
        );
    }

    #[test]
    fn wrong_cmx_fails() {
        let rng = &mut StdRng::seed_from_u64(3);
        let (a, n) = encrypted(rng, NoteVersion::V3, fill_memo(&B));
        let (b, _) = encrypted(rng, NoteVersion::V3, fill_memo(&B));
        let mut x = a.clone();
        x.cmx = b.cmx; // another note's commitment, same ciphertext
        assert_eq!(
            check_memo_binding(&x, &Opening::for_note(&n), &B).unwrap_err(),
            MemoError::NotOpened
        );
        let mut x = a.clone();
        x.nf = b.nf; // another ρ: the note no longer commits to cmx
        assert_eq!(
            check_memo_binding(&x, &Opening::for_note(&n), &B).unwrap_err(),
            MemoError::NotOpened
        );
        let mut x = a;
        x.cmx = [0xff; 32]; // not canonical
        assert_eq!(
            check_memo_binding(&x, &Opening::for_note(&n), &B).unwrap_err(),
            MemoError::BadEncoding
        );
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let rng = &mut StdRng::seed_from_u64(4);
        let (a, n) = encrypted(rng, NoteVersion::V3, fill_memo(&B));
        let o = Opening::for_note(&n);
        // In the binding bytes of the memo, in the compact part, and in the AEAD tag.
        for i in [52 + BINDING_OFFSET, 30, ENC_CIPHERTEXT_SIZE - 1] {
            let mut x = a.clone();
            x.enc_ciphertext[i] ^= 1;
            assert_eq!(
                check_memo_binding(&x, &o, &B).unwrap_err(),
                MemoError::NotOpened,
                "byte {i}"
            );
        }
        let mut x = a;
        x.epk[0] ^= 1;
        assert!(check_memo_binding(&x, &o, &B).is_err());
    }

    #[test]
    fn wrong_opening_fails() {
        let rng = &mut StdRng::seed_from_u64(5);
        let (a, n) = encrypted(rng, NoteVersion::V3, fill_memo(&B));
        let (_, other) = encrypted(rng, NoteVersion::V3, fill_memo(&B));
        assert_eq!(
            check_memo_binding(&a, &Opening::for_note(&other), &B).unwrap_err(),
            MemoError::NotOpened
        );
        // The right pk_d with another note's esk (ZIP 212: esk must derive from rseed).
        let mut o = Opening::for_note(&n);
        o.0[32..].copy_from_slice(&Opening::for_note(&other).0[32..]);
        assert_eq!(
            check_memo_binding(&a, &o, &B).unwrap_err(),
            MemoError::NotOpened
        );
        assert_eq!(
            check_memo_binding(&a, &Opening([0u8; 64]), &B).unwrap_err(),
            MemoError::NotOpened
        );
    }

    /// Lane P pays in the Ironwood pool: an Orchard (V2) output never satisfies the rule.
    #[test]
    fn orchard_v2_note_fails_in_the_ironwood_domain() {
        let rng = &mut StdRng::seed_from_u64(6);
        let (a, n) = encrypted(rng, NoteVersion::V2, fill_memo(&B));
        assert_eq!(
            check_memo_binding(&a, &Opening::for_note(&n), &B).unwrap_err(),
            MemoError::NotOpened
        );
    }

    /// End to end through orchard's own Ironwood builder: an output-only bundle (a t→z payment,
    /// padded with a dummy action), the opening from the builder's note data and from the
    /// payer's ovk, and the dummy action rejected.
    #[test]
    fn builder_made_ironwood_output() {
        let rng = &mut StdRng::seed_from_u64(7);
        let locker = FullViewingKey::from(&sk(rng));
        let recipient = locker.address_at(42u32, Scope::External);
        let lp_ovk = FullViewingKey::from(&sk(rng)).to_ovk(Scope::External);
        let version = BundleVersion::ironwood_v3();
        let mut b = Builder::new(
            BundleType::DEFAULT,
            version,
            version.default_flags(),
            Anchor::empty_tree(),
        )
        .unwrap();
        b.add_output(
            Some(lp_ovk.clone()),
            recipient,
            NoteValue::from_raw(2_500_000),
            fill_memo(&B),
        )
        .unwrap();
        let (bundle, meta) = b.build_for_pczt(&mut *rng).unwrap();
        assert_eq!(bundle.actions().len(), 2, "padded to two actions");
        let k = meta.output_action_index(0).unwrap();
        let act = &bundle.actions()[k];
        assert_eq!(
            *act.output().note_version(),
            NoteVersion::V3,
            "Ironwood notes are V3"
        );
        let fields = ActionFields::from(act);

        // The LP built it: recipient + rseed (+ ρ = nf) give the note, and so the opening.
        let rho = Rho::from_bytes(&fields.nf).unwrap();
        let note = Note::from_parts(
            act.output().recipient().unwrap(),
            act.output().value().unwrap(),
            rho,
            act.output().rseed().unwrap(),
            NoteVersion::V3,
        )
        .unwrap();
        let opening = Opening::for_note(&note);
        let got = check_memo_binding(&fields, &opening, &B).unwrap();
        assert_eq!(got.value().inner(), 2_500_000);
        assert_eq!(
            ExtractedNoteCommitment::from(got.commitment()).to_bytes(),
            fields.cmx
        );

        // Or later, from the chain, with the LP's ovk (via out_ciphertext).
        let domain = IronwoodDomain::for_pczt_action(act);
        let (n2, _, memo) = try_output_recovery_with_ovk(
            &domain,
            &lp_ovk,
            act,
            act.cv_net(),
            &act.output().encrypted_note().out_ciphertext,
        )
        .unwrap();
        assert_eq!(memo, fill_memo(&B));
        assert_eq!(Opening::for_note(&n2), opening);

        // The dummy action holds no fill memo for anyone to open.
        let dummy = ActionFields::from(&bundle.actions()[1 - k]);
        assert!(check_memo_binding(&dummy, &opening, &B).is_err());
        let mut other = B;
        other[0] ^= 0x80;
        assert_eq!(
            check_memo_binding(&fields, &opening, &other).unwrap_err(),
            MemoError::WrongBinding
        );
    }

    fn be(x: pallas::Base) -> [u8; 32] {
        let mut b = x.to_repr();
        b.reverse();
        b
    }

    /// The tag a pre-fix escrow used, `Poseidon(cmx)`: anyone could compute it from the chain.
    fn legacy_tag(cmx: &[u8; 32]) -> [u8; 32] {
        let x = pallas::Base::from_repr(*cmx).unwrap();
        be(Poseidon::<_, P128Pow5T3, ConstantLength<1>, 3, 2>::init().hash([x]))
    }

    #[test]
    fn payment_tag_is_deterministic_and_unique_per_note() {
        let rng = &mut StdRng::seed_from_u64(8);
        let (a, na) = encrypted(rng, NoteVersion::V3, fill_memo(&B));
        let (b, nb) = encrypted(rng, NoteVersion::V3, fill_memo(&B));
        let (ta, tb) = (payment_tag(&na), payment_tag(&nb));
        // Same note, same tag: also for the note rebuilt from its parts, and for the note the
        // dispute checker recovers from the opening.
        let rebuilt = Note::from_parts(
            na.recipient(),
            na.value(),
            na.rho(),
            *na.rseed(),
            NoteVersion::V3,
        )
        .unwrap();
        assert_eq!(payment_tag(&rebuilt), ta);
        assert_eq!(opened_payment_tag(&a, &Opening::for_note(&na)), Ok(ta));
        assert_eq!(opened_payment_tag(&b, &Opening::for_note(&nb)), Ok(tb));
        // Different notes, different tags.
        assert_ne!(ta, tb);
        assert!(
            ta[0] < 0x40 && tb[0] < 0x40,
            "big-endian Pallas element, < p"
        );
        // The checker can't recompute a tag without the right opening.
        assert_eq!(
            opened_payment_tag(&a, &Opening::for_note(&nb)),
            Err(MemoError::NotOpened)
        );
        let mut x = a;
        x.cmx = [0xff; 32];
        assert_eq!(
            opened_payment_tag(&x, &Opening::for_note(&na)),
            Err(MemoError::BadEncoding)
        );
    }

    /// The tag is not a function of `cmx` alone. It is not the old public `Poseidon(cmx)`, and it
    /// changes with `ψ` when `cmx` is held fixed. Yet a real note can't keep its `cmx` and change
    /// its seed: `cmx` commits to `ψ` and `rcm`, which both come from `rseed`. So one `cmx`
    /// still has exactly one tag.
    #[test]
    fn payment_tag_needs_the_note_secret() {
        let rng = &mut StdRng::seed_from_u64(9);
        let (a, n) = encrypted(rng, NoteVersion::V3, fill_memo(&B));
        let t = payment_tag(&n);
        assert_ne!(t, legacy_tag(&a.cmx), "not the public Poseidon(cmx)");
        let cmx = pallas::Base::from_repr(a.cmx).unwrap();
        let psi = n.rseed().psi(&n.rho());
        assert_eq!(be(payment_tag_field(psi, cmx)), t);
        assert_ne!(
            payment_tag_field(psi + pallas::Base::ONE, cmx),
            payment_tag_field(psi, cmx),
            "same cmx, another ψ: another tag"
        );
        assert_ne!(
            payment_tag_field(psi, cmx + pallas::Base::ONE),
            payment_tag_field(psi, cmx),
            "same ψ, another cmx: another tag"
        );
        assert_ne!(
            payment_tag_field(cmx, psi),
            payment_tag_field(psi, cmx),
            "ordered inputs"
        );
        // Every other seed for the same receiver, value and ρ commits to another cmx.
        for _ in 0..8 {
            let rseed = loop {
                let mut s = [0u8; 32];
                rng.fill_bytes(&mut s);
                if let Some(r) = Option::from(RandomSeed::from_bytes(s, &n.rho())) {
                    break r;
                }
            };
            let m = Note::from_parts(n.recipient(), n.value(), n.rho(), rseed, NoteVersion::V3)
                .unwrap();
            assert_ne!(
                ExtractedNoteCommitment::from(m.commitment()).to_bytes(),
                a.cmx
            );
            assert_ne!(payment_tag(&m), t);
        }
    }

    /// An LP that reuses one seed for two notes (two actions, so two ρ) still gets two tags,
    /// so its claims don't collide. But the first note's receiver, which knows the seed, can
    /// compute the second note's tag from its public ρ (the action's nullifier) and `cmx`. Only
    /// that LP's own payments become linkable.
    #[test]
    fn reused_seed_hurts_only_its_lp() {
        let rng = &mut StdRng::seed_from_u64(10);
        let (n1, _) = note(rng, NoteVersion::V3, 1_000);
        let rho2 = loop {
            let r = rho(rng);
            if Option::<RandomSeed>::from(RandomSeed::from_bytes(*n1.rseed().as_bytes(), &r))
                .is_some()
            {
                break r;
            }
        };
        let seed2 = RandomSeed::from_bytes(*n1.rseed().as_bytes(), &rho2).unwrap();
        let fvk = FullViewingKey::from(&sk(rng));
        let n2 = Note::from_parts(
            fvk.address_at(9u32, Scope::External),
            NoteValue::from_raw(2_000),
            rho2,
            seed2,
            NoteVersion::V3,
        )
        .unwrap();
        assert_ne!(payment_tag(&n1), payment_tag(&n2), "two notes, two tags");
        // The first receiver's knowledge (rseed) plus public data (ρ2 = nf, cmx2) gives tag 2.
        let cmx2 = ExtractedNoteCommitment::from(n2.commitment()).inner();
        let psi2 = n1.rseed().psi(&rho2);
        assert_eq!(be(payment_tag_field(psi2, cmx2)), payment_tag(&n2));
    }
}
