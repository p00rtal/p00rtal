//! Following successor light clients (founder decision 2026-11-30; an internal record
//! §7.2, rules G1–G7).
//!
//! A retired light client is replaced by a successor that the **root** spawns
//! (`ZcashLightClient.spawnSuccessor`). The root is the address in the deployment file; it is
//! generation 0, and successor `k` is generation `k`.
//!
//! - **Where the address comes from.** The root's storage: `successorCount()` and
//!   `successor(k)`, read through the same source quorum as every other view
//!   ([`Evm::call_agreed`]: `EVM_MIN_AGREE` equal answers at one block, and no two different
//!   ones). Never from the `SuccessorSpawned` event: logs are a union over the sources (Q7), so
//!   one lying source can inject one.
//! - **Disagreement is an alarm, not a switch.** If the sources split, too few answer, the
//!   address is zero, or the candidate does not name our root as its `root()`, the follower
//!   keeps the generations it has and says why.
//! - **Never back.** The list only grows. A later, lower `successorCount()` changes nothing.
//!   Work that must happen on one client (posting) happens on the latest generation; a retired
//!   one is never returned to.
//! - **Ids.** Generation `k`'s checkpoint `id` is the global id `(k << 56) | id`, the form the
//!   root's `finalCheckpoint`, `anchorBlocks` and `isAnchorUsable` forward and the escrow's
//!   `claim` takes. Verdict caches and challenge salts are keyed by the global id, so two
//!   generations' checkpoints with the same local id never share a verdict or a salt.

use crate::ILightClient;
use crate::rpc::Evm;
use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;
use anyhow::{Result, ensure};

/// Bits of a checkpoint id below the generation (`ZcashLightClient._LOCAL_ID`).
pub const GEN_SHIFT: u32 = 56;
/// `ZcashLightClient.MAX_SUCCESSORS`.
pub const MAX_SUCCESSORS: u64 = 255;

/// The id the root and the escrow know generation `k`'s checkpoint `id` by.
pub fn global_id(k: u64, id: u64) -> u64 {
    (k << GEN_SHIFT) | id
}

/// The anchor for a claim that needs a final checkpoint at `need` or higher: the first of
/// `anchors` (global id, height; oldest generation first) that reaches it. So a payment the
/// retired client's last good checkpoint covers is claimed there, and a later one at the
/// successor's, under the successor's global id.
#[cfg_attr(not(feature = "zwallet"), allow(dead_code))]
pub fn pick_anchor(anchors: &[(u64, u32)], need: u32) -> Option<u64> {
    anchors.iter().find(|(_, h)| *h >= need).map(|(id, _)| *id)
}

/// What one look at the root found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing new.
    Same,
    /// New generations, agreed by the sources: now followed.
    Switched(Vec<(u64, Address)>),
    /// Something that must not be acted on; the generations are as they were.
    Alarm(String),
}

/// The generations of one root, in order. Generation 0 is the root.
pub struct Follower {
    gens: Vec<Address>,
}

impl Follower {
    pub fn new(root: Address) -> Self {
        Self { gens: vec![root] }
    }

    pub fn root(&self) -> Address {
        self.gens[0]
    }

    /// Every generation followed so far, as (k, address).
    pub fn generations(&self) -> impl Iterator<Item = (u64, Address)> + '_ {
        self.gens.iter().enumerate().map(|(k, a)| (k as u64, *a))
    }

    /// The newest generation: the one a poster posts on.
    pub fn latest(&self) -> (u64, Address) {
        (self.gens.len() as u64 - 1, *self.gens.last().expect("generation 0 always exists"))
    }

    fn view<C: SolCall>(evm: &Evm, to: Address, c: C) -> Result<C::Return> {
        Ok(C::abi_decode_returns(&evm.call_agreed(to, c.abi_encode())?)?)
    }

    /// Reads the root once and follows what the sources agree on. Call it every round.
    pub fn round(&mut self, evm: &Evm) -> Step {
        match self.look(evm) {
            Ok(new) if new.is_empty() => Step::Same,
            Ok(new) => Step::Switched(new),
            Err(e) => {
                let why = format!("{e:#}");
                crate::rpc::alarm("successor not followed", &why);
                Step::Alarm(why)
            }
        }
    }

    fn look(&mut self, evm: &Evm) -> Result<Vec<(u64, Address)>> {
        let root = self.root();
        let count: U256 = Self::view(evm, root, ILightClient::successorCountCall {})?;
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        ensure!(count <= MAX_SUCCESSORS, "the root reports {count} successors (at most {MAX_SUCCESSORS} exist)");
        let have = self.gens.len() as u64 - 1;
        ensure!(count >= have, "the root now reports {count} successors, fewer than the {have} already followed: staying on generation {have}");
        let mut new = vec![];
        for k in have + 1..=count {
            let s = Self::view(evm, root, ILightClient::successorCall { k: U256::from(k) })?;
            ensure!(s.lc != Address::ZERO, "successor {k} has no address");
            ensure!(!self.gens.contains(&s.lc), "successor {k} is {}, a generation already followed", s.lc);
            // The candidate itself must name our root.
            let names = Self::view(evm, s.lc, ILightClient::rootCall {})?;
            ensure!(names == root, "successor {k} at {} names {names} as its root, not ours", s.lc);
            self.gens.push(s.lc);
            new.push((k, s.lc));
        }
        Ok(new)
    }
}

#[cfg(test)]
pub mod mock {
    //! A JSON-RPC EVM node for tests: one light-client root whose storage each source reports
    //! as it likes.
    use super::*;
    use alloy_primitives::Bytes;
    use alloy_sol_types::SolValue;
    use serde_json::{Value, json};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::{Arc, Mutex};

    /// What one source says.
    #[derive(Default)]
    pub struct Node {
        pub head: u64,
        pub root: Address,
        /// The successors this source reports in the root's storage.
        pub successors: Vec<Address>,
        /// What each successor answers to `root()` (default: the root).
        pub names: std::collections::BTreeMap<Address, Address>,
        /// Logs this source serves for any `eth_getLogs`.
        pub logs: Vec<Value>,
        /// Methods asked, in order.
        pub asked: Vec<String>,
        /// Answer nothing (connection closed).
        pub down: bool,
        /// Close the connection on this many more requests, then answer (a Tor exit that
        /// refuses or a provider that blocks it, until a fresh circuit).
        pub drop: usize,
    }

    fn answer(n: &mut Node, req: &Value) -> Value {
        let method = req["method"].as_str().unwrap_or("");
        n.asked.push(method.to_string());
        let ok = |v: Value| json!({"jsonrpc": "2.0", "id": req["id"], "result": v});
        match method {
            "eth_blockNumber" => ok(json!(format!("{:#x}", n.head))),
            "eth_chainId" => ok(json!("0x7a69")),
            "eth_getLogs" => ok(Value::Array(n.logs.clone())),
            "eth_call" => {
                let p = &req["params"][0];
                let to: Address = p["to"].as_str().unwrap().parse().unwrap();
                let data: Bytes = p["data"].as_str().unwrap().parse().unwrap();
                let out: Vec<u8> = if to == n.root && data[..4] == ILightClient::successorCountCall::SELECTOR {
                    U256::from(n.successors.len()).abi_encode()
                } else if to == n.root && data[..4] == ILightClient::successorCall::SELECTOR {
                    let k = ILightClient::successorCall::abi_decode(&data).unwrap().k.to::<usize>();
                    match n.successors.get(k.wrapping_sub(1)) {
                        Some(a) => (*a, 400u32 + k as u32).abi_encode_params(),
                        None => return json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": 3, "message": "execution reverted"}}),
                    }
                } else if data[..4] == ILightClient::rootCall::SELECTOR {
                    n.names.get(&to).copied().unwrap_or(if to == n.root { Address::ZERO } else { n.root }).abi_encode()
                } else {
                    return json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": 3, "message": "execution reverted"}});
                };
                ok(json!(Bytes::from(out)))
            }
            _ => json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32601, "message": "no such method"}}),
        }
    }

    /// Starts a source; returns its URL and its state.
    pub fn serve(node: Node) -> (String, Arc<Mutex<Node>>) {
        let state = Arc::new(Mutex::new(node));
        let st = state.clone();
        let url = serve_fn(move |req| {
            let mut n = st.lock().unwrap();
            if n.drop > 0 {
                n.drop -= 1;
                return None;
            }
            if n.down { None } else { Some(answer(&mut n, req)) }
        });
        (url, state)
    }

    /// A JSON-RPC server over HTTP on loopback: `f` answers each request with the whole reply
    /// object, or `None` to drop the connection.
    pub fn serve_fn(f: impl Fn(&Value) -> Option<Value> + Send + Sync + 'static) -> String {
        let f = Arc::new(f);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(s) = s else { continue };
                let f = f.clone();
                std::thread::spawn(move || {
                    let mut r = BufReader::new(&s);
                    loop {
                        let mut len = 0usize;
                        loop {
                            let mut h = String::new();
                            if r.read_line(&mut h).unwrap_or(0) == 0 {
                                return;
                            }
                            let h = h.trim().to_ascii_lowercase();
                            if h.is_empty() {
                                break;
                            }
                            if let Some(v) = h.strip_prefix("content-length:") {
                                len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0u8; len];
                        if r.read_exact(&mut body).is_err() {
                            return;
                        }
                        let Ok(req) = serde_json::from_slice::<Value>(&body) else { return };
                        let Some(out) = f(&req).map(|v| v.to_string()) else { return };
                        let mut w = &s;
                        if w.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{out}", out.len()).as_bytes()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        url
    }

    /// An `Evm` over `urls` (the first is the primary), needing `min_agree` equal answers.
    pub fn evm(urls: &[String], min_agree: usize) -> Evm {
        let mut e = Evm::new(urls[0].clone(), crate::rpc::Signer::ReadOnly(Address::ZERO)).unwrap();
        if urls.len() > 1 {
            e.set_sources(urls[1..].to_vec(), min_agree);
        }
        e
    }
}

#[cfg(test)]
mod tests {
    use super::mock::{Node, evm, serve};
    use super::*;
    use serde_json::json;

    const ROOT: Address = Address::repeat_byte(0xA0);
    const S1: Address = Address::repeat_byte(0xA1);
    const S2: Address = Address::repeat_byte(0xA2);
    const EVIL: Address = Address::repeat_byte(0xEE);

    fn node(successors: &[Address]) -> Node {
        Node { head: 100, root: ROOT, successors: successors.to_vec(), ..Default::default() }
    }

    #[test]
    fn global_ids_keep_generations_apart() {
        assert_eq!(global_id(0, 7), 7);
        assert_eq!(global_id(1, 7), (1u64 << 56) | 7);
        assert_ne!(global_id(1, 7), global_id(2, 7));
        // The salt of the same local id differs by generation (src/challenge.rs).
        let seed = [9u8; 32];
        let salt = |k| crate::challenge::salt(&seed, crate::challenge::Scope::Checkpoint, U256::from(global_id(k, 7)));
        assert_ne!(salt(0), salt(1));
        assert_ne!(salt(1), salt(2));
    }

    /// What a claim does after a retirement: the escrow still reads the root, so the anchor is
    /// the retired client's last good checkpoint while that covers the payment, and after that
    /// the successor's, named `(k << 56) | id`.
    #[test]
    fn a_claim_after_retirement_anchors_where_the_escrow_can_read_it() {
        // Root retired with lastGood #12 at height 100; successor 1's tip is its #3 at 150.
        let anchors = [(global_id(0, 12), 100), (global_id(1, 3), 150)];
        assert_eq!(pick_anchor(&anchors, 90), Some(12), "covered by the retired client's last good checkpoint");
        assert_eq!(pick_anchor(&anchors, 100), Some(12));
        assert_eq!(pick_anchor(&anchors, 120), Some((1 << 56) | 3), "only the successor covers it: its global id");
        assert_eq!(pick_anchor(&anchors, 200), None, "nothing covers it yet: wait");
        // Before any retirement there is one anchor, the root's tip, as always.
        assert_eq!(pick_anchor(&[(7, 80)], 80), Some(7));
        assert_eq!(pick_anchor(&[], 1), None);
    }

    /// A successor announced in the root's storage, and agreed by the sources, is followed;
    /// then the next one; and the list never shrinks.
    #[test]
    fn an_announced_successor_is_followed_and_never_left() {
        let (u1, n1) = serve(node(&[]));
        let (u2, n2) = serve(node(&[]));
        let e = evm(&[u1, u2], 2);
        let mut f = Follower::new(ROOT);
        assert_eq!(f.round(&e), Step::Same);
        assert_eq!(f.latest(), (0, ROOT));
        for n in [&n1, &n2] {
            n.lock().unwrap().successors = vec![S1];
        }
        assert_eq!(f.round(&e), Step::Switched(vec![(1, S1)]));
        assert_eq!(f.latest(), (1, S1));
        assert_eq!(f.round(&e), Step::Same);
        for n in [&n1, &n2] {
            n.lock().unwrap().successors = vec![S1, S2];
        }
        assert_eq!(f.round(&e), Step::Switched(vec![(2, S2)]));
        assert_eq!(f.generations().collect::<Vec<_>>(), vec![(0, ROOT), (1, S1), (2, S2)]);
        // Both sources now deny every successor (a reorg, or a lie): an alarm, and no way back
        // to the retired client.
        for n in [&n1, &n2] {
            n.lock().unwrap().successors = vec![];
        }
        assert!(matches!(f.round(&e), Step::Alarm(w) if w.contains("fewer than")));
        assert_eq!(f.latest(), (2, S2));
    }

    /// The sources disagree on the successor: an alarm, and no switch, whichever source lies.
    #[test]
    fn a_successor_the_sources_disagree_on_is_not_followed() {
        let (u1, n1) = serve(node(&[EVIL]));
        let (u2, n2) = serve(node(&[S1]));
        let e = evm(&[u1.clone(), u2.clone()], 2);
        let mut f = Follower::new(ROOT);
        // Same count, different address (the primary lies).
        let s = f.round(&e);
        assert!(matches!(&s, Step::Alarm(w) if w.contains("sources disagree")), "{s:?}");
        assert_eq!(f.latest(), (0, ROOT));
        // One source says there is a successor, the other says none.
        n1.lock().unwrap().successors = vec![];
        assert!(matches!(f.round(&e), Step::Alarm(_)));
        assert_eq!(f.latest(), (0, ROOT));
        // One source is down: too few answers, no switch on the other's word alone.
        n1.lock().unwrap().down = true;
        let s = f.round(&e);
        assert!(matches!(&s, Step::Alarm(w) if w.contains("unavailable")), "{s:?}");
        assert_eq!(f.latest(), (0, ROOT));
        // They agree at last: followed.
        {
            let mut n = n1.lock().unwrap();
            n.down = false;
            n.successors = vec![S1];
        }
        assert_eq!(f.round(&e), Step::Switched(vec![(1, S1)]));
        // A candidate that names another root is refused even when every source reports it.
        for n in [&n1, &n2] {
            let mut n = n.lock().unwrap();
            n.successors = vec![S1, EVIL];
            n.names.insert(EVIL, EVIL);
        }
        let s = f.round(&e);
        assert!(matches!(&s, Step::Alarm(w) if w.contains("not ours")), "{s:?}");
        assert_eq!(f.latest(), (1, S1));
    }

    /// The event log lies: a source serves a `SuccessorSpawned` log naming another contract,
    /// while the root's storage has no successor. Nothing is followed, and the follower never
    /// asks for logs at all.
    #[test]
    fn a_successor_named_only_by_an_event_log_is_not_followed() {
        // event SuccessorSpawned(uint256 indexed generation, address successor, uint32 fromHeight)
        let topic0 = alloy_primitives::keccak256("SuccessorSpawned(uint256,address,uint32)");
        let lie = json!({
            "address": ROOT, "blockNumber": "0x60", "transactionHash": alloy_primitives::B256::repeat_byte(1), "logIndex": "0x0",
            "topics": [topic0, alloy_primitives::B256::from(U256::from(1))],
            "data": alloy_primitives::Bytes::from(alloy_sol_types::SolValue::abi_encode_params(&(EVIL, 500u32))),
        });
        let mut liar = node(&[]);
        liar.logs = vec![lie];
        let (u1, n1) = serve(liar);
        let (u2, n2) = serve(node(&[]));
        let e = evm(&[u1, u2], 2);
        let mut f = Follower::new(ROOT);
        assert_eq!(f.round(&e), Step::Same);
        assert_eq!(f.generations().collect::<Vec<_>>(), vec![(0, ROOT)]);
        for n in [&n1, &n2] {
            assert!(!n.lock().unwrap().asked.iter().any(|m| m == "eth_getLogs"), "the follower reads storage, never logs");
        }
        // The union of the sources' logs does carry the lie (Q7), and the watcher's book reads
        // it without learning a generation from it.
        e.pin().unwrap();
        let logs = e.logs(ROOT, 0, 100).unwrap();
        assert_eq!(logs.len(), 1, "the lying log reaches the watcher");
        let mut book = crate::Book::default();
        book.ingest(&logs);
        assert!(book.checkpoints.is_empty());
        assert_eq!(f.round(&e), Step::Same);
        assert_eq!(f.latest(), (0, ROOT));
    }

    /// Box C's poster: three sources, two must agree, one is down and another's exit is
    /// blocked for a while. Each read asks the failed sources again (fresh circuits) until two
    /// answer, instead of "1 of 2 sources answered" every round; a source that stays blocked
    /// is still an alarm, never a switch on one source's word.
    #[test]
    fn a_blocked_source_is_asked_again_until_enough_agree() {
        let (u1, n1) = serve(node(&[S1]));
        let (u2, n2) = serve(node(&[S1]));
        let (u3, n3) = serve(node(&[S1]));
        n3.lock().unwrap().down = true;
        let e = evm(&[u1, u2, u3], 2);
        // Still blocked after every pass: unavailable, with each source's reason, never its URL.
        n2.lock().unwrap().drop = 1000;
        let mut f = Follower::new(ROOT);
        let s = f.round(&e);
        assert!(matches!(&s, Step::Alarm(w) if w.contains("evm heads: 1 of 2 sources answered")), "{s:?}");
        assert!(!format!("{s:?}").contains("127.0.0.1"));
        assert_eq!(f.latest(), (0, ROOT));
        // Blocked for one request (its head read): asked again on the next pass, it answers;
        // two agree at one block, the successor is followed.
        n2.lock().unwrap().drop = 1;
        assert_eq!(f.round(&e), Step::Switched(vec![(1, S1)]));
        // A pinned round (the watcher's): its first eth_call is dropped, and the down source's
        // head is unknown; both are asked again, and the two that answer agree.
        let mut f = Follower::new(ROOT);
        e.pin().unwrap();
        n2.lock().unwrap().drop = 1;
        assert_eq!(f.round(&e), Step::Switched(vec![(1, S1)]));
        assert_eq!(n2.lock().unwrap().drop, 0);
        assert!(n1.lock().unwrap().asked.iter().filter(|m| *m == "eth_call").count() >= 2);
    }

    /// With one source there is nothing to cross-check: its storage is followed (the sim).
    #[test]
    fn one_source_is_followed_on_its_own_word() {
        let (u, _n) = serve(node(&[S1]));
        let e = evm(&[u], 1);
        let mut f = Follower::new(ROOT);
        assert_eq!(f.round(&e), Step::Switched(vec![(1, S1)]));
    }
}
