// How a signed intent reaches the house executor (roadmap C5). Stage: local testing.
//
// One small module with one shape, so the page does not care which executor runs:
//   send({ v: 1, kind, message, sig }) -> id      kind: "permit" | "open" | "reserve" | "withdraw" | "claim"
//   send({ v: 1, kind: "kit", message, sig, dispute }) -> id   a claim kit for the fill's sponsor
//                                    (the signed claim and the payer's dispute record; W5a)
//   status(id) -> { state: "queued" | "sent" | "mined" | "refused", tx?, reason?, note? }
//   quotes() -> [signed quote]       the fronters' live quotes (open fronting; [] when none)
//
// The HTTP form is the worker's endpoint (POST /v1/intent, GET /v1/intent/<id>; the worker README's
// "The intent endpoint") behind
// our own origin at /intent/ (connect-src 'self'; the web box forwards it). For an envelope
// intent, `message` is the SDK's canonical envelope without its `sig`, and `sig` is that
// signature; a permit travels as kind "permit" with the token's Permit message, as the
// endpoint accepts them.
//
// The dev form (`dev-house.js`, loaded only when config.json says transport "dev") is the
// local test's stand-in, as the C4 page did: the same calls, executed from anvil's unlocked dev
// accounts through /rpc. A build for the demo does not ship that file.

import { withRetry } from './resume.js';

/** Splits an SDK envelope (canonical JSON text) into the transport's item. */
export function itemFromEnvelope(envelopeText) {
  const e = JSON.parse(envelopeText);
  const { sig, ...message } = e;
  return { v: 1, kind: e.kind, message, sig };
}

/** The item back into the envelope text the SDK verifies and the executor submits. */
export function envelopeFromItem(item) {
  return JSON.stringify({ ...item.message, sig: item.sig });
}

// Sealed items (roadmap PQ4): when config.json publishes the endpoint's hybrid key (`sealKey`),
// `seal` is the page's sealer and every item leaves the tab as a box sealed to that key
// (X25519 + ML-KEM-768, the SDK's `sealFor`), posted as application/octet-stream. A claim kit
// carries the payment's opening; sealed, it stays secret if either X25519 or ML-KEM-768 holds,
// whatever key exchange TLS negotiated. The endpoint refuses a plain kit once its key is
// published (`unsealed`).
//
// A 503 (chain_unavailable: the executor's own RPC to the chain failed, often for a moment over
// Tor) is not the item's fault: the same signed item is sent again after 2, 4, 8, 16 and 30 s
// (resume.js withRetry), and `onRetry(attempt, seconds)` lets the page say so meanwhile.
export function httpTransport(base = '/intent', seal = null, { sleep } = {}) {
  const url = (p) => `${base}/v1/intent${p}`;
  const t = {
    name: seal ? `the house executor over HTTP, sealed to its hybrid key ${seal.keyId}` : 'the house executor over HTTP',
    sealed: !!seal,
    onRetry: () => {},
    async send(item) {
      const text = JSON.stringify(item);
      return withRetry(async () => {
        const init = seal
          ? { method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: seal.box(text) }
          : { method: 'POST', headers: { 'content-type': 'application/json' }, body: text };
        const r = await fetch(url(''), init);
        const j = await r.json().catch(() => ({}));
        if (!r.ok || !j.id) {
          const e = new Error(`the executor refused the ${item.kind}: ${j.error || r.status}`);
          e.status = r.status;
          throw e;
        }
        return j.id;
      }, { onRetry: (n, s, e) => t.onRetry(n, s, e), ...(sleep ? { sleep } : {}) });
    },
    async status(id) {
      const r = await fetch(url('/' + encodeURIComponent(id)));
      if (!r.ok) throw new Error(`the executor does not know ${id} (${r.status})`);
      return r.json();
    },
    // Open fronting (the worker's src/fronters.rs): the fronters' live quotes, already checked by
    // the executor (signature, deployment, admitted fronter, early tiers only with its consent).
    // [] when it serves none or does not answer: the offer then goes as before.
    async quotes() {
      try {
        const r = await fetch(url('/quotes'));
        if (!r.ok) return [];
        const j = await r.json();
        return Array.isArray(j.quotes) ? j.quotes : [];
      } catch {
        return [];
      }
    },
  };
  return t;
}

/** The escrow's Cap A (REWARD_PREMIUM_CAP_BPS 500): a quote deeper than this can never be paid. */
export const CAP_A_BPS = 500;
/** A quote must stay live this long after the offer is signed. */
export const QUOTE_LEAD_S = 60;

/** Open fronting (the CLI's escrow.rs pick_quote, the worker's fronters.rs best): among `quotes`
 *  for this chain and escrow that carry `tier` ('0', '3'… or 'final'), front `payout` (BigInt,
 *  zat) and live QUOTE_LEAD_S past `now`, the lowest discount at most Cap A; ties to the lower
 *  address. Returns { fronter, bps, minOut } (minOut = payout x (1 - bps / 10^4)), or null: offer
 *  as before (the house fronter, 90 %). */
export function pickQuote(quotes, { chainId, escrow, tier, payout, now }) {
  let best = null;
  for (const q of quotes || []) {
    const m = (q && q.message) || {};
    const fronter = String(m.fronter || '');
    const bps = Number(m.tiers && m.tiers[tier]);
    if (Number(m.chain) !== Number(chainId) || String(m.escrow || '').toLowerCase() !== String(escrow).toLowerCase()) continue;
    if (!/^0x[0-9a-fA-F]{40}$/.test(fronter) || /^0x0{40}$/.test(fronter)) continue;
    if (!(Number(m.expires) >= now + QUOTE_LEAD_S) || BigInt(m.maxZat || 0) < payout) continue;
    if (!Number.isInteger(bps) || bps < 0 || bps > CAP_A_BPS) continue;
    if (!best || bps < best.bps || (bps === best.bps && fronter.toLowerCase() < best.fronter.toLowerCase())) best = { fronter, bps };
  }
  return best && { ...best, minOut: (payout * BigInt(10000 - best.bps)) / 10000n };
}

/** Whether the executor's note or reason says its key lacks the ETH to send the item (the live
 *  2026-12-08 case: `would revert: eth_estimateGas OutOfFunds` for a reserve's 0.02 ETH fill bond;
 *  the CLI's escrow.rs out_of_funds reads the same words). */
export function outOfFunds(note) {
  const n = String(note || '').toLowerCase().replace(/[\s_-]/g, '');
  return ['outoffunds', 'insufficientfunds', 'insufficientbalance'].some((k) => n.includes(k));
}

/** What an out-of-funds note means to a visitor, in plain words. */
export function fundsLine(kind) {
  return kind === 'reserve'
    ? "the house can't put down the deposit right now (its test ETH is low); try again later. Nothing was paid"
    : `the house can't pay for the ${kind || 'item'}'s transaction right now (its test ETH is low); try again later`;
}

/** Waits for an item to be mined or refused; the executor's states, in words. A new note in the
 *  same state is said too: a queued item's "would revert: …" comes after its first "queued"
 *  (2026-12-08: the reserve's OutOfFunds note was never seen, and the visitor read "still queued"). */
export async function settle(transport, id, onState = () => {}, timeoutMs = 120000) {
  const t0 = Date.now();
  let last = '';
  let note = '';
  for (;;) {
    const s = await transport.status(id);
    if (s.state !== last || (s.note && s.note !== note)) onState(s);
    last = s.state;
    note = s.note || note;
    if (s.state === 'mined') return s;
    if (s.state === 'refused') throw new Error(`the executor refused it: ${s.reason || 'no reason given'}`);
    if (Date.now() - t0 > timeoutMs) throw new Error(`still ${s.state} after ${timeoutMs / 1000} s`);
    await new Promise((r) => setTimeout(r, 1000));
  }
}
