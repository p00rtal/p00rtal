// SPDX-License-Identifier: MIT OR Apache-2.0
//! p00rtal private pool, note encryption v2 (**local testing only, unaudited, nothing here holds
//! value**). v1's design and numbers: `an internal record`; v2 (PQ1, the
//! hybrid with ML-KEM-768): `an internal record`.
//!
//! A wallet restored from its 24 words alone finds its pool notes:
//!
//! 1. [`keys`]: the BIP39 seed gives, through a ZIP 32 *registered* path, the pool spending key
//!    `sk`, the full viewing key `(pk, nk)`, the incoming viewing key `(pk, ivk)` and the address
//!    `(pk, kpk, ek)`, where `kpk = X25519(ivk, 9)` and `ek` is the ML-KEM-768 key derived from
//!    `ivk`.
//! 2. [`enc`]: every pool output carries `epk ‖ ct_m ‖ ChaCha20-Poly1305(note plaintext)` (1,185
//!    bytes, or 1,697 with a 512-byte memo), in the calldata and in the pool's event; the key
//!    needs both the X25519 and the ML-KEM shared secret. As in Zcash's ZIP 212, the sender draws
//!    a 32-byte `rseed`, and the note's blinding, the ephemeral secret and ML-KEM's encapsulation
//!    randomness all come from it, so the recipient can check that `epk`, `ct_m` and the
//!    commitment were made from the plaintext.
//! 3. [`scan`]: the wallet trial-decrypts every output since its birthday, keeps the notes whose
//!    commitment matches, and marks them spent when their nullifier appears.
//!
//! The circuit does not prove that a ciphertext encrypts its note (Zcash's does not either). The
//! proof binds the ciphertext *bytes* through `extHash`, so no relayer can swap them; only the
//! sender can make a bad one, and that hurts only the sender's own recipient.

pub mod abi;
pub mod demo;
pub mod enc;
pub mod keys;
pub mod scan;
pub mod sim;
pub mod vectors;

pub use enc::{CT_LEN, CT_LEN_MEMO, MEMO_LEN};
pub use keys::{FullViewingKey, IncomingViewingKey, PoolAddress, ScanKey, SpendingKey};
pub use scan::{PoolEvent, PoolWallet};
