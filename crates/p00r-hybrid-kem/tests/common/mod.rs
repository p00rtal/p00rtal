// SPDX-License-Identifier: MIT OR Apache-2.0
//! A small JSON reader for the test vectors (objects, arrays, strings, numbers, booleans, null),
//! so the tests need no third-party crate: the crate's lockfile stays the PQ1 set.
#![allow(dead_code)]

use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn get(&self, k: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.get(k),
            _ => None,
        }
    }
    pub fn at(&self, k: &str) -> &Json {
        self.get(k).unwrap_or_else(|| panic!("missing field {k}"))
    }
    pub fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }
    pub fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("not an array: {other:?}"),
        }
    }
    pub fn num(&self) -> f64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("not a number: {other:?}"),
        }
    }
    /// A hex field as bytes.
    pub fn hex(&self, k: &str) -> Vec<u8> {
        unhex(self.at(k).str())
    }
    /// A list of strings (a vector's flags); empty if absent.
    pub fn strs(&self, k: &str) -> Vec<String> {
        self.get(k).map(|a| a.arr().iter().map(|s| s.str().to_string()).collect()).unwrap_or_default()
    }
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn parse(s: &str) -> Json {
    let mut p = Parser { b: s.as_bytes(), i: 0 };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, p.b.len(), "trailing bytes after JSON");
    v
}

pub fn load(name: &str) -> Json {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    parse(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")))
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(self.b.get(self.i), Some(&c), "expected {:?} at {}", c as char, self.i);
        self.i += 1;
    }
    fn lit(&mut self, s: &str, v: Json) -> Json {
        assert!(self.b[self.i..].starts_with(s.as_bytes()), "bad literal at {}", self.i);
        self.i += s.len();
        v
    }
    fn value(&mut self) -> Json {
        self.ws();
        match self.b[self.i] {
            b'{' => {
                self.i += 1;
                let mut m = BTreeMap::new();
                self.ws();
                if self.b[self.i] == b'}' {
                    self.i += 1;
                    return Json::Obj(m);
                }
                loop {
                    self.ws();
                    let k = self.string();
                    self.eat(b':');
                    let v = self.value();
                    m.insert(k, v);
                    self.ws();
                    match self.b[self.i] {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Json::Obj(m);
                        }
                        c => panic!("unexpected {:?} at {}", c as char, self.i),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b[self.i] == b']' {
                    self.i += 1;
                    return Json::Arr(a);
                }
                loop {
                    a.push(self.value());
                    self.ws();
                    match self.b[self.i] {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Json::Arr(a);
                        }
                        c => panic!("unexpected {:?} at {}", c as char, self.i),
                    }
                }
            }
            b'"' => Json::Str(self.string()),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'n' => self.lit("null", Json::Null),
            _ => {
                let st = self.i;
                while self.i < self.b.len() && matches!(self.b[self.i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                    self.i += 1;
                }
                Json::Num(std::str::from_utf8(&self.b[st..self.i]).unwrap().parse().expect("number"))
            }
        }
    }
    fn string(&mut self) -> String {
        assert_eq!(self.b[self.i], b'"', "expected a string at {}", self.i);
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self.b[self.i];
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).expect("utf-8"),
                b'\\' => {
                    let e = self.b[self.i];
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut cp = self.u4();
                            if (0xd800..0xdc00).contains(&cp) {
                                assert_eq!(&self.b[self.i..self.i + 2], b"\\u", "lone surrogate");
                                self.i += 2;
                                let lo = self.u4();
                                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                            }
                            char::from_u32(cp).expect("code point")
                        }
                        _ => panic!("bad escape at {}", self.i),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                _ => out.push(c),
            }
        }
    }
    fn u4(&mut self) -> u32 {
        let v = u32::from_str_radix(std::str::from_utf8(&self.b[self.i..self.i + 4]).unwrap(), 16).expect("\\u");
        self.i += 4;
        v
    }
}

/// Per-file tally: passed, failed (with what our code did), skipped (with why).
#[derive(Default)]
pub struct Tally {
    pub file: &'static str,
    pub passed: usize,
    pub failed: Vec<String>,
    pub skipped: Vec<String>,
}

impl Tally {
    pub fn new(file: &'static str) -> Self {
        Self { file, ..Default::default() }
    }
    pub fn check(&mut self, ok: bool, t: &Json, what: impl FnOnce() -> String) {
        if ok {
            self.passed += 1;
        } else {
            self.failed.push(format!("tcId {} ({}; {:?}): {}", t.at("tcId").num(), comment(t), t.strs("flags"), what()));
        }
    }
    /// Prints the counts and fails the test if any vector failed or the total is not the file's.
    pub fn finish(self, number_of_tests: usize) {
        let total = self.passed + self.failed.len() + self.skipped.len();
        println!("WYCHEPROOF {}: {} tests, passed {}, failed {}, skipped {}", self.file, total, self.passed, self.failed.len(), self.skipped.len());
        for s in &self.skipped {
            println!("  skipped {s}");
        }
        for f in &self.failed {
            println!("  FAILED {f}");
        }
        assert_eq!(total, number_of_tests, "{}: every vector is counted", self.file);
        assert!(self.failed.is_empty(), "{}: {} vectors failed:\n{}", self.file, self.failed.len(), self.failed.join("\n"));
    }
}

pub fn comment(t: &Json) -> &str {
    t.get("comment").map(|c| c.str()).unwrap_or("")
}

/// Every test of a Wycheproof file with its group.
pub fn tests(d: &Json) -> Vec<(&Json, &Json)> {
    d.at("testGroups").arr().iter().flat_map(|g| g.at("tests").arr().iter().map(move |t| (g, t))).collect()
}
