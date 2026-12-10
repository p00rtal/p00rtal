//! The state directory (gitignored, mode 0700, the only writable path in the container):
//!
//! | File | What |
//! |---|---|
//! | `pepper` | 32 random bytes: HMAC key for invite hashes and daily cap tags |
//! | `evm.key` | the EVM hot key of the float (hex, 0600) |
//! | `zec.key` | the transparent float key (hex, 0600) |
//! | `ledger.json` | today's cap counters (amounts and per-key-day tags; no addresses) |
//!
//! Keys are created by `p00r-faucet init`, which prints only the addresses.

use anyhow::{Result, ensure};
use std::path::{Path, PathBuf};

pub struct StateDir {
    pub dir: PathBuf,
}

impl StateDir {
    /// Opens (creating if needed) the state directory and refuses one others can read.
    pub fn open(dir: &Path) -> Result<Self> {
        if !dir.exists() {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir)?.permissions().mode();
            ensure!(mode & 0o077 == 0, "state dir {} is accessible by group or others; chmod 700 it", dir.display());
        }
        Ok(Self { dir: dir.to_path_buf() })
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// The HMAC pepper, created on first use.
    pub fn pepper(&self) -> Result<[u8; 32]> {
        let p = self.path("pepper");
        if !p.exists() {
            let mut b = [0u8; 32];
            getrandom::getrandom(&mut b).map_err(|e| anyhow::anyhow!("os rng: {e}"))?;
            let mut text = crate::hex::encode(&b).into_bytes();
            text.push(b'\n');
            crate::sig::write_new_private(&p, &text)?;
            text.fill(0);
        }
        crate::sig::read_secret_hex(&p)
    }
}
