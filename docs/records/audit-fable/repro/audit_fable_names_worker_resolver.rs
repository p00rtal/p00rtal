    // audit-fable, area NAMES, finding F-NAMES-04 (an internal record).
    // `nameresolver` is private to the worker's binary, so this test runs in a private copy of
    // crates/p00r-worker: paste it at the end of `mod tests` in src/nameresolver.rs (before the
    // module's closing brace) and run
    //   cargo test -j2 --locked --bin p00r-worker audit_fable_names
    // It passes on the current code: each assert states what the resolver does now.
    #[test]
    fn audit_fable_names_one_time_receivers_outlive_the_record() {
        let dir = std::env::temp_dir().join(format!("p00r-resolver-audit-fable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let alice = crate::evmkey::HotKey::generate().unwrap();
        let bob = crate::evmkey::HotKey::generate().unwrap();
        let old_hash = B256::repeat_byte(0xa5); // FakeTemplates: the hash of the delegated address
        let chain = OneName {
            rec: RefCell::new(IP00rNameRegistry::Record { owner: alice.address, expires: 1_900_000_000, nonce: 1, p00lAddrHash: old_hash, evmOptIn: Address::ZERO, updatedBlock: 7, generation: 1, extHash: p00r_sdk::names::ext_hash(b"u1z", b"") }),
            zcash: Bytes::from_static(b"u1z"),
            set_nonce: RefCell::new(None),
            moves: RefCell::new(vec![]),
        };
        let mut t = FakeTemplates;
        let mut r = Resolver::new(cfg(&dir));
        let now = 1_800_000_000u64;
        let ask = |r: &mut Resolver, t: &mut FakeTemplates, op: &str| r.handle(&chain, t, json!({"v": 1, "op": op, "name": "alice.p00r"}).to_string().as_bytes(), now);
        // alice delegates one-time receivers for her p00l address (the record's, hash a5…).
        let (seed, xpub, deadline, to) = ([0x77u8; 32], xpub_of(&[0x21; 32], &[0x37; 32]), now + 600, "p00rpool1alice-old");
        let d = delegate_digest(31337, Address::repeat_byte(0x4e), keccak256(b"alice"), to, &seed, &xpub, 25, deadline);
        let sig = crate::ticket::sign(&alice, d).unwrap();
        let body = json!({"v": 1, "op": "delegate", "name": "alice.p00r", "address": to, "seed": alloy_primitives::hex::encode(seed), "xpub": alloy_primitives::hex::encode(xpub), "feeBps": 25, "deadline": deadline, "sig": alloy_primitives::hex::encode(sig)}).to_string();
        r.handle(&chain, &mut t, body.as_bytes(), now).unwrap();
        // The note a receiver of index `i` pays: made for the delegation's address.
        let pays_old = |h: &Handed| h.receiver.p == FakeTemplates.template(to, &rseed_of(&seed, h.index)).unwrap().0;

        // 1. alice points the name at another p00l address (an update at nonce 2: say her old
        //    p00l key leaked). `pay` answers the new hash, and a one-time 0x that pays the old one.
        let new_hash = B256::repeat_byte(0x5b);
        {
            let mut rec = chain.rec.borrow_mut();
            rec.nonce = 2;
            rec.p00lAddrHash = new_hash;
        }
        let a = ask(&mut r, &mut t, "pay").unwrap();
        assert_eq!(a["p00lAddrHash"], json!(new_hash.to_string()), "the record's address moved");
        let h = Handed::from_json(&a["oneTime"]).expect("a one-time receiver is still handed out");
        assert!(pays_old(&h), "and it pays the address the record no longer names");
        let h = Handed::from_json(&ask(&mut r, &mut t, "receive").unwrap()["oneTime"]).unwrap();
        assert!(pays_old(&h));

        // 2. The name goes to bob (nonce 3) and comes back to alice (nonce 4), the live build:
        //    the record's values are void. `pay` says so; `receive` hands out a receiver.
        {
            let mut rec = chain.rec.borrow_mut();
            rec.owner = bob.address;
            rec.nonce = 3;
        }
        *chain.set_nonce.borrow_mut() = Some(2);
        *chain.moves.borrow_mut() = vec![3];
        assert_eq!(ask(&mut r, &mut t, "pay"), Err("owner_changed"));
        assert_eq!(ask(&mut r, &mut t, "receive"), Err("not_delegated"), "bob holds it: alice's delegation does not count (holds)");
        {
            let mut rec = chain.rec.borrow_mut();
            rec.owner = alice.address;
            rec.nonce = 4;
        }
        *chain.moves.borrow_mut() = vec![3, 4];
        assert_eq!(ask(&mut r, &mut t, "pay"), Err("owner_changed"), "pay: no payment address yet");
        let again = Resolver::new(cfg(&dir)); // the day's limit is per process; a fresh count
        let mut r2 = again;
        r2.delegations = r.delegations.clone();
        let b = r2.handle(&chain, &mut t, json!({"v": 1, "op": "receive", "name": "alice.p00r"}).to_string().as_bytes(), now).unwrap();
        assert!(pays_old(&Handed::from_json(&b["oneTime"]).unwrap()), "receive: a payment address, from the delegation made before the transfers");
        let _ = std::fs::remove_dir_all(&dir);
    }
