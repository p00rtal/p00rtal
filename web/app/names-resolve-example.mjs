// Resolve a p00rname from any wallet: a copyable example of the resolver kit
// (an internal record). Stage: local testing; unaudited.
//
// `sdk` is the p00r-sdk-wasm package (crates/p00r-sdk-wasm/build.sh), `rpc(method, params)` any
// JSON-RPC function for the registry's chain (jsonRpc below, or the wallet's own provider's
// `request`). Every read pinned to one block: recordOf, ownerOf, the record's RecordSet and, when
// intents followed it, the label's Renewed logs.
// Every revealed value is checked against the record's extHash inside the SDK; the payment choice
// puts private targets first (p00l > zcashShielded > zcashTransparent > evm) and says when it did not.
//
//   import * as sdk from './pkg/p00r_sdk_wasm.js';
//   const r = await resolveName(sdk, jsonRpc('https://sepolia.base.org'), REGISTRY, ENDINGS, 'alice.p00r');
//   if (r.pay.public) confirm(`Paying ${r.pay.target} is public and linked to alice. Go on?`);
//
// The ENDINGS come from the registry's `endings()` (append-only), e.g. ["p00r", "poor", "pobre", "pauvre"].

/** A minimal JSON-RPC client over fetch. Use Tor or the wallet's own provider where it matters:
 *  the RPC learns which name was asked for. */
export function jsonRpc(url) {
  let id = 0;
  return async (method, params) => {
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) });
    const j = await r.json();
    if (j.error) throw new Error(`${method}: ${j.error.message || JSON.stringify(j.error)}`);
    return j.result;
  };
}

/** Resolve `name` and choose where to pay. `opts.priority` / `opts.supports`: the wallet's own
 *  order and what it can pay (e.g. ["p00l"] for a p00l wallet, ["zcashShielded", "zcashTransparent"]
 *  for a Zcash wallet). Throws "code: reason" (not_claimed, expired, event_mismatch, ...).
 *  A name that changed owner after its record was set pays nothing (`ownerCheck` "changed",
 *  `pay` null): its records were the previous owner's. `chunk`: the most blocks an eth_getLogs
 *  range of your RPC takes. */
export async function resolveName(sdk, rpc, registry, endings, name, opts = {}, chunk = 5000) {
  const start = sdk.namesResolveStart(name, registry, endings);
  const block = await rpc('eth_blockNumber', []);
  const [recordOf, ownerOf] = await Promise.all([rpc('eth_call', [start.calls.recordOf, block]), rpc('eth_call', [start.calls.ownerOf, block])]);
  const filter = sdk.namesResolveLogs(start.labelhash, recordOf, ownerOf);
  const logs = filter ? await rpc('eth_getLogs', [{ address: registry, ...filter }]) : [];
  let resolution = sdk.namesResolveFinish({ name, endings, recordOf, ownerOf, logs });
  // Intents followed the record's set (renewals, or a transfer): its Renewed logs since then, up
  // to the block the record was read at. The values stand only if every intent is found as a
  // renewal; a missing log voids them (they may be a previous owner's).
  if (resolution.ownerCheck === 'pending') {
    const renewals = [];
    const at = parseInt(block, 16);
    for (let b = parseInt(resolution.renewalFilter.fromBlock, 16); b <= at; b += chunk) {
      const to = Math.min(at, b + chunk - 1);
      renewals.push(...await rpc('eth_getLogs', [{ address: registry, topics: resolution.renewalFilter.topics, fromBlock: '0x' + b.toString(16), toBlock: '0x' + to.toString(16) }]));
    }
    resolution = sdk.namesResolveFinish({ name, endings, recordOf, ownerOf, logs, renewals });
  }
  const pay = sdk.namesPayTo(resolution, opts);
  return { ...resolution, pay };
}
