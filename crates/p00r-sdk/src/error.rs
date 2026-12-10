//! One error type. Every message is fixed text: an error never quotes the input, so a key, a
//! referral code or a claim address cannot reach a log through it.

use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input is not in the expected form (`field` names the part, `why` the rule).
    Malformed { field: &'static str, why: &'static str },
    /// The input is longer than the limit for `field` (`max` bytes).
    TooLong { field: &'static str, max: usize },
    /// A well-formed value breaks a rule the contract would also refuse.
    Invalid { field: &'static str, why: &'static str },
    /// Not a secp256k1 secret key (zero, or not below the group order).
    BadKey,
    /// Not a signature the contracts accept: wrong length, `v` not 27 or 28, `r` or `s` out of
    /// range, a high `s`, or no key recovers from it.
    BadSignature,
    /// The signature is valid but by another address than the intent names.
    WrongSigner,
    /// The envelope is for another chain id or another escrow than the caller expects.
    WrongDeployment,
    /// The deadline has passed at the caller's `now`.
    Expired,
    /// A claim's data does not hash to its `dataHash`.
    DataHashMismatch,
    /// An envelope version this crate does not read.
    UnsupportedVersion,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed { field, why } => write!(f, "{field}: {why}"),
            Error::TooLong { field, max } => write!(f, "{field}: longer than {max} bytes"),
            Error::Invalid { field, why } => write!(f, "{field}: {why}"),
            Error::BadKey => f.write_str("not a secp256k1 secret key"),
            Error::BadSignature => f.write_str("not a valid low-s 65-byte signature"),
            Error::WrongSigner => f.write_str("the signature is not by the intent's signer"),
            Error::WrongDeployment => f.write_str("the envelope is for another chain or escrow"),
            Error::Expired => f.write_str("the deadline has passed"),
            Error::DataHashMismatch => f.write_str("the claim data does not match its dataHash"),
            Error::UnsupportedVersion => f.write_str("unknown envelope version"),
        }
    }
}

impl core::error::Error for Error {}

pub(crate) fn malformed<T>(field: &'static str, why: &'static str) -> Result<T> {
    Err(Error::Malformed { field, why })
}

pub(crate) fn invalid<T>(field: &'static str, why: &'static str) -> Result<T> {
    Err(Error::Invalid { field, why })
}
