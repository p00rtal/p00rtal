//! A faucet code from whatever was pasted, the tolerant way the tab reads it (app.js `codeIn`,
//! after the founder's first phone test on 2026-12-07): invisible characters dropped, spaces only if needed,
//! capitals allowed, `poor-` with letters o read as `p00r-`, the code found anywhere in the text
//! (a chat message, a link with `#r=`). The SDK's strict parser is the fallback, as in the tab.
//!
//! One difference: the tab first applies Unicode NFKC. Without the Unicode tables here, only the
//! part of NFKC that matters for a code is done: fullwidth ASCII (U+FF01..U+FF5E, what a phone's
//! CJK keyboard types) becomes ASCII. Any other compatibility character is left as it is.

/// The code (`p00r-` and 32 lowercase hex characters), or `None`.
pub fn code_in(text: &str) -> Option<String> {
    let t = nfkc_part(text);
    // With its spaces first, so the next word cannot add a 33rd hex character; then without them,
    // for a code a phone broke with spaces.
    let squeezed: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    find(&t).or_else(|| find(&squeezed)).or_else(|| p00r_sdk_wasm::faucet::faucet_code(&squeezed))
}

/// The invite code the pool relayer and the swap desk take, read as pools.js `inviteCode` reads
/// the pools' field: a `p00r-` code found in the text (as [`code_in`]), else the faucet code of a
/// pasted invitation link (`#r=`), else the text itself; then 4 to 64 characters of A-Z a-z 0-9
/// `-` `_`, as the relayer and the desk check it. The error never repeats the text.
pub fn invite_code(text: &str) -> Result<String, String> {
    let raw = text.trim();
    let t = nfkc_part(raw);
    let squeezed: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    let code = find(&t).or_else(|| find(&squeezed)).or_else(|| if raw.contains("#r=") { p00r_sdk_wasm::faucet::faucet_code(raw) } else { None }).unwrap_or_else(|| raw.to_string());
    if code.is_empty() {
        return Err("the pool relayer and the swap desk need your invite code: the one from your invitation (p00r-…), with --code or P00R_CODE".into());
    }
    if code.len() < 4 || code.len() > 64 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(format!("that is not an invite code ({} characters there): the code from your invitation is p00r- and 32 characters 0-9 and a-f; not your p00l address or your EVM address", code.chars().count()));
    }
    Ok(code)
}

/// The part of NFKC that matters for a code (fullwidth ASCII, the ideographic space), and the
/// invisible characters dropped.
fn nfkc_part(text: &str) -> String {
    text.chars()
        .map(|c| match c as u32 {
            0xFF01..=0xFF5E => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
            0x3000 => ' ',
            _ => c,
        })
        .filter(|c| !matches!(*c as u32, 0x200B..=0x200D | 0x2060 | 0xFEFF))
        .collect()
}

/// The first `p[0o]{2}r-` followed by exactly 32 hex characters (and no 33rd), case-insensitive,
/// as the tab's `/p[0o]{2}r-([0-9a-f]{32})(?![0-9a-f])/i`.
fn find(t: &str) -> Option<String> {
    let b = t.as_bytes();
    let hex = |c: u8| c.is_ascii_hexdigit();
    let o = |c: u8| matches!(c, b'0' | b'o' | b'O');
    (0..b.len().saturating_sub(4)).find_map(|i| {
        let head = matches!(b[i], b'p' | b'P') && o(b[i + 1]) && o(b[i + 2]) && matches!(b[i + 3], b'r' | b'R') && b.get(i + 4) == Some(&b'-');
        let body = b.get(i + 5..i + 37)?;
        let after = b.get(i + 37).copied();
        (head && body.iter().all(|c| hex(*c)) && !after.is_some_and(hex)).then(|| format!("p00r-{}", String::from_utf8_lossy(body).to_ascii_lowercase()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const C: &str = "p00r-546c00000000000000000000000000ab";

    #[test]
    fn as_the_tab_reads_them() {
        assert_eq!(code_in(C).as_deref(), Some(C));
        assert_eq!(code_in(&format!("  {C}\n")).as_deref(), Some(C));
        assert_eq!(code_in(&C.to_uppercase()).as_deref(), Some(C), "capitals");
        assert_eq!(code_in("POOR-546C00000000000000000000000000AB").as_deref(), Some(C), "poor- with letters o");
        assert_eq!(code_in(&format!("http://x.onion/app/#r={C}")).as_deref(), Some(C), "a link");
        assert_eq!(code_in(&format!("here is your code: {C} thanks")).as_deref(), Some(C), "chat text");
        assert_eq!(code_in(&format!("here is your code: {C} enjoy")).as_deref(), Some(C), "a next word that starts with a-f");
        assert_eq!(code_in("p00r-546c\u{200B}00000000000000000000000000ab").as_deref(), Some(C), "a zero-width space");
        assert_eq!(code_in("p00r-546c 0000 0000 0000 0000 0000 0000 00ab").as_deref(), Some(C), "spaces inside");
        assert_eq!(code_in("\u{FF50}00r-546c00000000000000000000000000ab").as_deref(), Some(C), "a fullwidth p");
        assert_eq!(code_in(&format!("{C}0")), None, "33 hex characters");
        assert_eq!(code_in("p00r-546c"), None);
        assert_eq!(code_in("http://x.onion/app/#r=zec-2026"), None, "a custom referral code is no faucet code");
        assert_eq!(code_in(""), None);
    }

    /// pools.js `inviteCode`: a p00r- code anywhere, an invitation link's code, else the text.
    #[test]
    fn invite_codes_as_the_pools_field() {
        assert_eq!(invite_code(&format!(" {} ", C.to_uppercase())).unwrap(), C);
        assert_eq!(invite_code(&format!("http://x.onion/app/#r={C}")).unwrap(), C);
        assert_eq!(invite_code("demo-code-1").unwrap(), "demo-code-1", "a code the relayer's list holds as it is");
        assert!(invite_code("").unwrap_err().contains("--code or P00R_CODE"));
        let e = invite_code("0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb0000000000000000000000000000").unwrap_err();
        assert!(e.contains("not an invite code (70 characters there)") && !e.contains("F278"), "{e}");
        assert!(invite_code("abc").is_err() && invite_code("a b c d").is_err());
    }
}
