    // audit-fable, area NAMES, invariant N2 (docs/records/audit-fable/area-NAMES.md). The intent
    // endpoint's tests are private to the worker's binary, so this runs in a private copy of
    // crates/p00r-worker: paste it at the end of `mod tests` in src/intentapi.rs (before the
    // module's closing brace) and run
    //   cargo test -j2 --locked --bin p00r-worker audit_fable_names
    // It passes on the current code: N2 holds at the intake for everything tried here; the last
    // block records one liveness defect (an EOA that names itself as `signer` is refused).
    #[test]
    fn audit_fable_names_clear_sig_is_the_owners_empty_update_at_the_nonce_before() {
        let dir = tmp("audit-fable-names-clear");
        std::fs::create_dir_all(&dir).unwrap();
        let mut ep = Endpoint::new(Config { signer_max: 500, source_max: 500, ..cfg(&dir) });
        let chain = mock();
        let k = owner_key();
        *chain.names.borrow_mut() = NameState { owner: k.address, expires: NOW + 1000, nonce: 1, generation: 1, gate: house(), key_published: true, ..Default::default() };
        let lh = alloy_primitives::keccak256(b"moving");
        let sign = |d: B256| Bytes::from(crate::ticket::sign(&k, d).unwrap().to_vec());
        let here = p00r_sdk::names::Names::new(CHAIN, names_addr());
        let empty = |n: &p00r_sdk::names::Names, label: B256, generation: u32, nonce: u32, deadline: u64| n.update_digest(label, B256::ZERO, B256::ZERO, Address::ZERO, generation, nonce, deadline);
        // The transfer is at nonce 3 (the record is at 1), generation 1, deadline NOW + 600.
        let with = |clear: Bytes| name_body(&k, "transfer", "moving", 3, json!({"clearSig": clear.to_string()}));
        let refused = [
            ("another label", sign(empty(&here, alloy_primitives::keccak256(b"other"), 1, 2, NOW + 600))),
            ("another generation", sign(empty(&here, lh, 2, 2, NOW + 600))),
            ("another deadline", sign(empty(&here, lh, 1, 2, NOW + 601))),
            ("the transfer's own nonce", sign(empty(&here, lh, 1, 3, NOW + 600))),
            ("two nonces below", sign(empty(&here, lh, 1, 1, NOW + 600))),
            ("another chain", sign(empty(&p00r_sdk::names::Names::new(CHAIN + 1, names_addr()), lh, 1, 2, NOW + 600))),
            ("another registry", sign(empty(&p00r_sdk::names::Names::new(CHAIN, Address::repeat_byte(0x99)), lh, 1, 2, NOW + 600))),
            ("an update that is not empty (a p00l address)", sign(here.update_digest(lh, B256::repeat_byte(7), B256::ZERO, Address::ZERO, 1, 2, NOW + 600))),
            ("an update that is not empty (a public 0x)", sign(here.update_digest(lh, B256::ZERO, B256::ZERO, Address::repeat_byte(9), 1, 2, NOW + 600))),
            ("an update that is not empty (an extHash)", sign(here.update_digest(lh, B256::ZERO, p00r_sdk::names::ext_hash(b"u1x", b""), Address::ZERO, 1, 2, NOW + 600))),
            ("the transfer's signature again", sign(here.transfer_digest(lh, Address::repeat_byte(9), 1, 3, NOW + 600))),
            ("a renewal's signature at the clear's nonce", sign(here.renew_digest(lh, 1, 2, NOW + 600))),
        ];
        for (what, clear) in refused {
            assert_eq!(code(&post(&mut ep, &chain, &with(clear), None)), "bad_signature", "{what}");
        }
        // The right clear with a high s, and bytes that are no signature.
        let good = sign(empty(&here, lh, 1, 2, NOW + 600));
        let mut hi = good.to_vec();
        let s = alloy_primitives::U256::from_be_slice(&hi[32..64]);
        let order = alloy_primitives::U256::from_str_radix("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16).unwrap();
        hi[32..64].copy_from_slice(&(order - s).to_be_bytes::<32>());
        hi[64] ^= 1;
        assert_eq!(code(&post(&mut ep, &chain, &with(Bytes::from(hi)), None)), "bad_signature", "high s");
        for junk in ["0x", "0x00", "", "zz"] {
            let mut b = with(good.clone());
            b["clearSig"] = json!(junk);
            assert_eq!(code(&post(&mut ep, &chain, &b, None)), "bad_signature", "clearSig {junk:?}");
        }
        let mut b = with(good.clone());
        b["clearSig"] = json!(null);
        assert_eq!(code(&post(&mut ep, &chain, &b, None)), "bad_signature", "clearSig null");
        // Extra keys, in the envelope or the message.
        let mut b = with(good.clone());
        b["clear"] = json!(true);
        assert_eq!(code(&post(&mut ep, &chain, &b, None)), "bad_message");
        let mut b = with(good.clone());
        b["message"]["p00lAddrHash"] = json!(B256::repeat_byte(7).to_string());
        assert_eq!(code(&post(&mut ep, &chain, &b, None)), "bad_message", "a transfer's message carries no record field");
        // v as 0/1: taken, and queued as 27/28 (what the registry's ECDSA accepts).
        let mut v01 = good.to_vec();
        v01[64] -= 27;
        let id = id_of(&post(&mut ep, &chain, &with(Bytes::from(v01)), None));
        let file = crate::names::names_dir(&cfg(&dir).intents_dir).join(format!("{id}.json"));
        let q = crate::names::NameIntent::from_json(&serde_json::from_str::<Value>(&std::fs::read_to_string(file).unwrap()).unwrap()).unwrap();
        assert_eq!(q.clear_sig, good, "normalized to 27/28");
        q.verify().unwrap();
        // The queued call for the clear: `update` of the label with empty fields at nonce 2 and the clear's signature, nothing else.
        use alloy_sol_types::SolCall;
        let call = crate::names::IP00rNameRegistry::updateCall::abi_decode(&q.clear_calldata().unwrap()).unwrap();
        assert_eq!((call.lh, call.a.nonce, call.a.deadline, call.a.sig.clone()), (lh, 2, NOW + 600, good.clone()));
        assert!(call.f.p00lAddrHash == B256::ZERO && call.f.evmOptIn == Address::ZERO && call.f.zcashShielded.is_empty() && call.f.resolverRef.is_empty());
        // A stored intent whose clear was swapped for another key's: refused when read back.
        let mut forged = q.clone();
        forged.clear_sig = Bytes::from(crate::ticket::sign(&visitor(), q.clear_digest().unwrap()).unwrap().to_vec());
        assert!(forged.verify().is_err());

        // Not the owner: a stranger's transfer with a stranger's clear.
        let dir2 = tmp("audit-fable-names-clear2");
        std::fs::create_dir_all(&dir2).unwrap();
        let mut ep2 = Endpoint::new(Config { signer_max: 500, source_max: 500, ..cfg(&dir2) });
        let st = visitor();
        let n = p00r_sdk::names::Names::new(CHAIN, names_addr());
        let b = name_body(&st, "transfer", "moving", 3, json!({"clearSig": Bytes::from(crate::ticket::sign(&st, empty(&n, lh, 1, 2, NOW + 600)).unwrap().to_vec()).to_string()}));
        assert_eq!(code(&post(&mut ep2, &chain, &b, None)), "not_owner");
        // ... and the stranger's transfer with the OWNER's captured clear: the pair must be one key's.
        let b = name_body(&st, "transfer", "moving", 3, json!({"clearSig": good.to_string()}));
        assert_eq!(code(&post(&mut ep2, &chain, &b, None)), "bad_signature");

        // Observed, liveness only: an EOA owner that names itself as `signer` (allowed key) with
        // its own good signature is refused as not the owner (parse_name leaves `owner` at 0 in
        // that arm); without `signer` the same body is taken.
        let renew = |extra: Value| name_body(&k, "renew", "moving", 2, extra);
        assert_eq!(code(&post(&mut ep2, &chain, &renew(json!({"signer": k.address.to_string()})), None)), "not_owner");
        assert!(id_of(&post(&mut ep2, &chain, &renew(json!({})), None)).starts_with("name-"));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }
