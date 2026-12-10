//! lightwalletd `CompactTxStreamer` calls (lightwallet-protocol `service.proto` /
//! `compact_formats.proto`, as in librustzcash dc6e6a1), with a hand-written protobuf codec for
//! the few messages we use.
//!
//! Field numbers used: `BlockID{height=1, hash=2}`, `BlockRange{start=1, end=2}`,
//! `CompactBlock{height=2, hash=3, prevHash=4, time=5, vtx=7}`,
//! `CompactTx{index=1, txid=2, actions=6, ironwoodActions=9}`,
//! `CompactOrchardAction{nullifier=1, cmx=2, ephemeralKey=3, ciphertext=4}`,
//! `TxFilter{hash=3}`, `RawTransaction{data=1, height=2}`,
//! `TreeState{height=2, ironwoodTree=7}`, `LightdInfo{chainName=4, blockHeight=7}`,
//! `GetAddressUtxosArg{addresses=1}`, `GetAddressUtxosReply{txid=1, index=2, script=3,
//! valueZat=4, height=5}`, `SendResponse{errorCode=1, errorMessage=2}`.

use crate::h2::{Endpoint, call};
use anyhow::{Context, Result, bail, ensure};
use std::time::Duration;

const T: Duration = Duration::from_secs(60);

// ---- protobuf ----

#[derive(Default)]
pub struct W(pub Vec<u8>);

impl W {
    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push(v as u8 | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }
    pub fn uint(&mut self, field: u32, v: u64) -> &mut Self {
        self.varint((field as u64) << 3);
        self.varint(v);
        self
    }
    pub fn bytes(&mut self, field: u32, b: &[u8]) -> &mut Self {
        self.varint(((field as u64) << 3) | 2);
        self.varint(b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }
}

pub enum V<'a> {
    Int(u64),
    Bytes(&'a [u8]),
}

pub struct R<'a> {
    b: &'a [u8],
}

impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b }
    }
    fn varint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let (&x, rest) = self.b.split_first().context("truncated varint")?;
            self.b = rest;
            v |= ((x & 0x7f) as u64) << (7 * i);
            if x & 0x80 == 0 {
                return Ok(v);
            }
        }
        bail!("varint too long")
    }
    pub fn field(&mut self) -> Result<Option<(u32, V<'a>)>> {
        if self.b.is_empty() {
            return Ok(None);
        }
        let k = self.varint()?;
        let field = (k >> 3) as u32;
        let v = match k & 7 {
            0 => V::Int(self.varint()?),
            2 => {
                let n = self.varint()? as usize;
                ensure!(n <= self.b.len(), "truncated field");
                let (x, rest) = self.b.split_at(n);
                self.b = rest;
                V::Bytes(x)
            }
            1 => {
                ensure!(self.b.len() >= 8, "truncated field");
                self.b = &self.b[8..];
                V::Int(0)
            }
            5 => {
                ensure!(self.b.len() >= 4, "truncated field");
                self.b = &self.b[4..];
                V::Int(0)
            }
            w => bail!("unsupported wire type {w}"),
        };
        Ok(Some((field, v)))
    }
}

// ---- messages ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CAction {
    pub nf: [u8; 32],
    pub cmx: [u8; 32],
    pub epk: [u8; 32],
    pub ct: [u8; 52],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CTx {
    pub index: u64,
    /// Internal byte order (as in the transaction hash), the order `TxFilter.hash` takes.
    pub txid: [u8; 32],
    pub orchard: Vec<CAction>,
    pub ironwood: Vec<CAction>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CBlock {
    pub height: u64,
    pub hash: Vec<u8>,
    pub prev_hash: Vec<u8>,
    pub time: u32,
    pub vtx: Vec<CTx>,
}

fn fixed<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N]> {
    b.try_into().ok().with_context(|| format!("{what}: expected {N} bytes"))
}

fn action(b: &[u8]) -> Result<CAction> {
    let mut r = R::new(b);
    let (mut nf, mut cmx, mut epk, mut ct) = (None, None, None, None);
    while let Some((f, v)) = r.field()? {
        if let V::Bytes(x) = v {
            match f {
                1 => nf = Some(fixed(x, "nullifier")?),
                2 => cmx = Some(fixed(x, "cmx")?),
                3 => epk = Some(fixed(x, "ephemeralKey")?),
                4 => ct = Some(fixed(x, "ciphertext")?),
                _ => {}
            }
        }
    }
    Ok(CAction { nf: nf.context("action nullifier")?, cmx: cmx.context("action cmx")?, epk: epk.context("action epk")?, ct: ct.context("action ciphertext")? })
}

fn ctx(b: &[u8]) -> Result<CTx> {
    let mut r = R::new(b);
    let mut t = CTx { index: 0, txid: [0; 32], orchard: vec![], ironwood: vec![] };
    while let Some((f, v)) = r.field()? {
        match (f, v) {
            (1, V::Int(i)) => t.index = i,
            (2, V::Bytes(x)) => t.txid = fixed(x, "txid")?,
            (6, V::Bytes(x)) => t.orchard.push(action(x)?),
            (9, V::Bytes(x)) => t.ironwood.push(action(x)?),
            _ => {}
        }
    }
    Ok(t)
}

pub fn parse_block(b: &[u8]) -> Result<CBlock> {
    let mut r = R::new(b);
    let mut blk = CBlock { height: 0, hash: vec![], prev_hash: vec![], time: 0, vtx: vec![] };
    while let Some((f, v)) = r.field()? {
        match (f, v) {
            (2, V::Int(h)) => blk.height = h,
            (3, V::Bytes(x)) => blk.hash = x.to_vec(),
            (4, V::Bytes(x)) => blk.prev_hash = x.to_vec(),
            (5, V::Int(t)) => blk.time = t as u32,
            (7, V::Bytes(x)) => blk.vtx.push(ctx(x)?),
            _ => {}
        }
    }
    ensure!(blk.hash.len() == 32, "compact block without a hash");
    Ok(blk)
}

fn block_id(h: u64) -> Vec<u8> {
    let mut w = W::default();
    w.uint(1, h);
    w.0
}

fn one(mut msgs: Vec<Vec<u8>>, what: &str) -> Result<Vec<u8>> {
    ensure!(msgs.len() == 1, "{what}: expected one reply message, got {}", msgs.len());
    Ok(msgs.pop().unwrap())
}

pub struct Info {
    pub chain: String,
    pub height: u64,
}

pub fn info(ep: &Endpoint) -> Result<Info> {
    let m = one(call(ep, "GetLightdInfo", &[], T, 1 << 16)?, "GetLightdInfo")?;
    let mut r = R::new(&m);
    let mut i = Info { chain: String::new(), height: 0 };
    while let Some((f, v)) = r.field()? {
        match (f, v) {
            (4, V::Bytes(x)) => i.chain = String::from_utf8_lossy(x).into_owned(),
            (7, V::Int(h)) => i.height = h,
            _ => {}
        }
    }
    Ok(i)
}

/// `(height, hash)` of the server's tip.
pub fn latest(ep: &Endpoint) -> Result<(u64, Vec<u8>)> {
    let m = one(call(ep, "GetLatestBlock", &[], T, 1 << 12)?, "GetLatestBlock")?;
    let mut r = R::new(&m);
    let (mut h, mut hash) = (0, vec![]);
    while let Some((f, v)) = r.field()? {
        match (f, v) {
            (1, V::Int(x)) => h = x,
            (2, V::Bytes(x)) => hash = x.to_vec(),
            _ => {}
        }
    }
    ensure!(h > 0, "GetLatestBlock: no height");
    Ok((h, hash))
}

/// Compact blocks `start..=end`, checked to be exactly those heights, in order.
pub fn blocks(ep: &Endpoint, start: u64, end: u64) -> Result<Vec<CBlock>> {
    ensure!(start <= end, "empty range");
    let mut w = W::default();
    w.bytes(1, &block_id(start)).bytes(2, &block_id(end));
    let msgs = call(ep, "GetBlockRange", &w.0, Duration::from_secs(180), 256 << 20)?;
    let bs = msgs.iter().map(|m| parse_block(m)).collect::<Result<Vec<_>>>()?;
    ensure!(bs.len() as u64 == end - start + 1, "GetBlockRange returned {} of {} blocks", bs.len(), end - start + 1);
    for (i, b) in bs.iter().enumerate() {
        ensure!(b.height == start + i as u64, "GetBlockRange: blocks out of order");
        if i > 0 {
            ensure!(b.prev_hash == bs[i - 1].hash, "GetBlockRange: blocks do not chain");
        }
    }
    Ok(bs)
}

/// The raw transaction and its mined height. `txid` in internal byte order.
pub fn transaction(ep: &Endpoint, txid: &[u8; 32]) -> Result<(Vec<u8>, u64)> {
    let mut w = W::default();
    w.bytes(3, txid);
    let m = one(call(ep, "GetTransaction", &w.0, T, 4 << 20)?, "GetTransaction")?;
    let mut r = R::new(&m);
    let (mut data, mut h) = (vec![], 0);
    while let Some((f, v)) = r.field()? {
        match (f, v) {
            (1, V::Bytes(x)) => data = x.to_vec(),
            (2, V::Int(x)) => h = x,
            _ => {}
        }
    }
    ensure!(!data.is_empty(), "GetTransaction: empty");
    Ok((data, h))
}

/// The serialized legacy Ironwood `CommitmentTree` as of `height` (hex string, as served).
pub fn ironwood_tree(ep: &Endpoint, height: u64) -> Result<String> {
    let m = one(call(ep, "GetTreeState", &block_id(height), T, 1 << 20)?, "GetTreeState")?;
    let mut r = R::new(&m);
    let (mut tree, mut h) = (None, 0);
    while let Some((f, v)) = r.field()? {
        match (f, v) {
            (2, V::Int(x)) => h = x,
            (7, V::Bytes(x)) => tree = Some(String::from_utf8_lossy(x).into_owned()),
            _ => {}
        }
    }
    ensure!(h == height, "GetTreeState: wrong height");
    tree.context("GetTreeState: the server has no Ironwood tree (too old for NU6.3)")
}

#[derive(Clone, Debug)]
pub struct Utxo {
    /// Internal byte order.
    pub txid: [u8; 32],
    pub index: u32,
    pub value: u64,
    pub height: u64,
}

pub fn utxos(ep: &Endpoint, taddr: &str) -> Result<Vec<Utxo>> {
    let mut w = W::default();
    w.bytes(1, taddr.as_bytes());
    let m = one(call(ep, "GetAddressUtxos", &w.0, T, 8 << 20)?, "GetAddressUtxos")?;
    let mut r = R::new(&m);
    let mut out = vec![];
    while let Some((f, v)) = r.field()? {
        if let (1, V::Bytes(x)) = (f, v) {
            let mut u = R::new(x);
            let mut c = Utxo { txid: [0; 32], index: 0, value: 0, height: 0 };
            while let Some((f, v)) = u.field()? {
                match (f, v) {
                    (1, V::Bytes(t)) => c.txid = fixed(t, "utxo txid")?,
                    (2, V::Int(i)) => c.index = i as u32,
                    (4, V::Int(z)) => c.value = z,
                    (5, V::Int(h)) => c.height = h,
                    _ => {}
                }
            }
            out.push(c);
        }
    }
    Ok(out)
}

/// Broadcasts a raw transaction. `Ok` iff the server reports error code 0.
pub fn send(ep: &Endpoint, raw: &[u8]) -> Result<()> {
    let mut w = W::default();
    w.bytes(1, raw);
    let m = one(call(ep, "SendTransaction", &w.0, T, 1 << 16)?, "SendTransaction")?;
    let mut r = R::new(&m);
    let (mut code, mut msg) = (0i64, String::new());
    while let Some((f, v)) = r.field()? {
        match (f, v) {
            (1, V::Int(c)) => code = c as i32 as i64,
            (2, V::Bytes(x)) => msg = String::from_utf8_lossy(x).chars().take(160).collect(),
            _ => {}
        }
    }
    ensure!(code == 0, "SendTransaction refused ({code}): {}", p00r_faucet::server::payout::redact(&msg));
    Ok(())
}

/// A digest of everything the scanner reads from a compact block (hash, txids, every action
/// field), to cross-check two servers: a server that hides or alters a transaction disagrees.
pub fn block_digest(b: &CBlock) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b.height.to_le_bytes());
    h.update(&b.hash);
    for t in &b.vtx {
        h.update(t.index.to_le_bytes());
        h.update(t.txid);
        for (tag, acts) in [(b"o", &t.orchard), (b"i", &t.ironwood)] {
            h.update(tag);
            h.update((acts.len() as u64).to_le_bytes());
            for a in acts {
                h.update(a.nf);
                h.update(a.cmx);
                h.update(a.epk);
                h.update(a.ct);
            }
        }
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_roundtrip() {
        let mut a = W::default();
        a.bytes(1, &[1; 32]).bytes(2, &[2; 32]).bytes(3, &[3; 32]).bytes(4, &[4; 52]);
        let mut t = W::default();
        t.uint(1, 5).bytes(2, &[9; 32]).bytes(9, &a.0).bytes(6, &a.0);
        let mut b = W::default();
        b.uint(1, 1).uint(2, 300).bytes(3, &[8; 32]).bytes(4, &[7; 32]).uint(5, 1_800_000_000).bytes(7, &t.0);
        let blk = parse_block(&b.0).unwrap();
        assert_eq!(blk.height, 300);
        assert_eq!(blk.vtx[0].index, 5);
        assert_eq!(blk.vtx[0].ironwood.len(), 1);
        assert_eq!(blk.vtx[0].orchard.len(), 1);
        assert_eq!(blk.vtx[0].ironwood[0].ct, [4; 52]);
        let d = block_digest(&blk);
        let mut blk2 = blk.clone();
        blk2.vtx[0].ironwood.clear();
        assert_ne!(block_digest(&blk2), d);
    }

    /// Live, read-only: `P00R_LWD=https://testnet.zec.rocks:443 cargo test -- --ignored live_light_server`.
    #[test]
    #[ignore = "network: set P00R_LWD (and optionally P00R_SOCKS)"]
    fn live_light_server() {
        let ep = Endpoint::parse(&std::env::var("P00R_LWD").unwrap(), std::env::var("P00R_SOCKS").ok().as_deref()).unwrap();
        let i = info(&ep).unwrap();
        println!("chain {} height {}", i.chain, i.height);
        let (tip, _) = latest(&ep).unwrap();
        let bs = blocks(&ep, tip - 20, tip - 1).unwrap();
        let n_iw: usize = bs.iter().flat_map(|b| &b.vtx).map(|t| t.ironwood.len()).sum();
        let n_or: usize = bs.iter().flat_map(|b| &b.vtx).map(|t| t.orchard.len()).sum();
        println!("20 blocks below {tip}: {} txs, {n_iw} ironwood actions, {n_or} orchard actions", bs.iter().map(|b| b.vtx.len()).sum::<usize>());
        if let Some(t) = bs.iter().flat_map(|b| &b.vtx).find(|t| !t.ironwood.is_empty() || !t.orchard.is_empty()) {
            let (raw, h) = transaction(&ep, &t.txid).unwrap();
            println!("fetched a shielded tx: {} bytes at height {h}", raw.len());
            let tx = crate::chain::parse_tx(&crate::chain::Net::Test, &raw, h, Some(&t.txid)).expect("parses as testnet and matches its txid");
            println!("parsed: version {:?}, ironwood actions {}", tx.version(), tx.ironwood_bundle().map(|b| b.actions().len()).unwrap_or(0));
        }
        let tree = ironwood_tree(&ep, tip - 1).unwrap();
        println!("ironwood tree state: {} hex chars, anchor {:?}", tree.len(), crate::chain::anchor_from_tree(&tree).map(|a| p00r_faucet::hex::encode(&a.to_bytes())));
    }
}
