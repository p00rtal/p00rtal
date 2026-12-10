//! The command line derives what the tab derives, byte for byte: the golden file was made by the
//! web app's own WASM modules (tests/wasm-derive.mjs, run on the deployed web/app/pkg; their
//! SHA-256 pins are in the file), and the native derivation must equal it.

use p00r_cli::words;
use serde_json::Value;

#[test]
fn the_cli_derives_what_the_tab_derives() {
    let v: Value = serde_json::from_str(include_str!("vectors/derive.json")).unwrap();
    let keys = v["keys"].as_array().unwrap();
    assert!(keys.len() >= 2);
    for k in keys {
        let label = k["label"].as_str().unwrap();
        // The tab's seedWords of 32 bytes of `entropyFill`, here; then restored as typed with
        // capitals and extra spaces, normalized as the tab does.
        let fill = k["entropyFill"].as_u64().unwrap() as u8;
        let made = p00r_sdk_wasm::seed::words_from_entropy(&[fill; 32]).unwrap();
        let typed = format!("  {}  ", made.to_uppercase().replace(' ', "   "));
        let w = words::check(&words::normalize(&typed)).unwrap();
        assert_eq!(w.expose(), made, "{label}: words");
        let d = words::derive(&w).unwrap();
        let want = |f: &str| k[f].as_str().unwrap().to_string();
        assert_eq!(d.evm, want("evm"), "{label}: EVM address");
        assert_eq!(d.zec, want("zec"), "{label}: shielded address");
        assert_eq!(d.ufvk, want("ufvk"), "{label}: full viewing key");
        assert_eq!(d.uivk, want("uivk"), "{label}: incoming viewing key");
        assert_eq!(d.p00l, want("p00l"), "{label}: full p00l address");
        assert_eq!(d.p00l_short, want("p00lShort"), "{label}: short p00l address");
        assert_eq!(d.p00l_link, want("p00lLink"), "{label}: payment link");
    }
}

#[test]
fn bad_words_are_refused() {
    let w = words::normalize(&format!("{}abandon", "abandon ".repeat(23)));
    assert!(words::check(&w).is_err(), "checksum");
    assert!(words::check(&words::normalize("test test test test test test test test test test test junk")).is_err(), "24 words only");
}
