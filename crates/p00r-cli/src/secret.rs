//! The words in memory, and where they may come from: a file only its owner can read, or stdin
//! (echo off on a terminal). Never from the command line (it lands in the shell's history and in
//! `ps`), never written anywhere by this program.

use std::io::{BufRead, IsTerminal, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use zeroize::Zeroize;

/// A secret string, wiped on drop; its `Debug` says nothing.
pub struct Secret(String);

impl Secret {
    pub fn new(s: String) -> Self {
        Secret(s)
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

/// A words file is a few hundred bytes; anything much longer is not one.
const MAX_FILE: u64 = 4096;

/// The words from `path`: a regular file owned by this user that nobody else can read or write
/// (mode 0600 or 0400). Refused otherwise, before it is read.
pub fn read_words_file(path: &Path) -> Result<Secret, String> {
    let shown = path.display();
    // symlink_metadata: a link is not followed to a file with other permissions.
    let m = std::fs::symlink_metadata(path).map_err(|e| format!("{shown}: {e}"))?;
    if !m.file_type().is_file() {
        return Err(format!("{shown}: not a regular file (a link or a device is refused)"));
    }
    check_mode(m.mode(), m.uid(), &shown.to_string())?;
    if m.len() > MAX_FILE {
        return Err(format!("{shown}: {} bytes is too long for 24 words", m.len()));
    }
    let mut buf = Vec::with_capacity(MAX_FILE as usize);
    let r = std::fs::File::open(path).and_then(|f| f.take(MAX_FILE).read_to_end(&mut buf));
    if let Err(e) = r {
        buf.zeroize();
        return Err(format!("{shown}: {e}"));
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(Secret::new(s)),
        Err(e) => {
            e.into_bytes().zeroize();
            Err(format!("{shown}: not text"))
        }
    }
}

/// The rule: owned by this user, no permission for the group or others.
pub fn check_mode(mode: u32, uid: u32, shown: &str) -> Result<(), String> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if uid != me {
        return Err(format!("{shown}: owned by another user; the words file must be yours"));
    }
    if mode & 0o077 != 0 {
        return Err(format!("{shown}: mode {:04o} lets others read it; run `chmod 600 {shown}` first", mode & 0o7777));
    }
    Ok(())
}

/// The words from stdin: one line. On a terminal the echo is off while they are typed.
pub fn read_words_stdin(prompt: &str) -> Result<Secret, String> {
    let stdin = std::io::stdin();
    let tty = stdin.is_terminal();
    let _echo = if tty {
        eprint!("{prompt}");
        EchoOff::new()
    } else {
        None
    };
    let mut line = String::new();
    let r = stdin.lock().take(MAX_FILE).read_line(&mut line);
    if tty {
        eprintln!();
    }
    match r {
        Ok(_) => Ok(Secret::new(line)),
        Err(e) => {
            line.zeroize();
            Err(format!("stdin: {e}"))
        }
    }
}

/// The terminal's echo off for as long as this lives.
struct EchoOff(libc::termios);

impl EchoOff {
    fn new() -> Option<EchoOff> {
        // SAFETY: tcgetattr/tcsetattr on fd 0 with a zeroed termios they fill in; failures are
        // checked and leave the terminal untouched.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return None;
            }
            let old = t;
            t.c_lflag &= !libc::ECHO;
            t.c_lflag |= libc::ECHONL;
            if libc::tcsetattr(0, libc::TCSANOW, &t) != 0 {
                return None;
            }
            Some(EchoOff(old))
        }
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: restores the attributes read in `new`.
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn me() -> u32 {
        unsafe { libc::geteuid() }
    }

    #[test]
    fn the_mode_rule() {
        assert!(check_mode(0o100600, me(), "f").is_ok());
        assert!(check_mode(0o100400, me(), "f").is_ok());
        assert!(check_mode(0o100640, me(), "f").unwrap_err().contains("chmod 600"));
        assert!(check_mode(0o100604, me(), "f").is_err());
        assert!(check_mode(0o100600, me().wrapping_add(1), "f").unwrap_err().contains("another user"));
    }

    #[test]
    fn a_file_others_can_read_is_refused_before_it_is_read() {
        let dir = std::env::temp_dir().join(format!("p00r-cli-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("words");
        std::fs::write(&f, "abandon art\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_words_file(&f).unwrap_err().contains("mode 0644"));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_words_file(&f).unwrap().expose(), "abandon art\n");
        let link = dir.join("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(read_words_file(&link).unwrap_err().contains("not a regular file"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn debug_hides_the_secret() {
        assert_eq!(format!("{:?}", Secret::new("abandon".into())), "Secret(…)");
    }
}
