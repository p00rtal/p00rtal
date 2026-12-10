// The house, played in the tab for the local test only (roadmap C5). Stage: local testing.
//
// Loaded only when config.json says transport "dev" (web/app/run.sh writes that); never part of
// a demo build. It stands in for what runs on the house's boxes on the demo: the executor that
// submits signed intents (the worker's planned POST /v1/intent), the faucet, and an LP with an
// open entry order. Every transaction goes from an unlocked anvil dev account through the dev
// proxy's /rpc (web/app/serve.py --dev); the visitor's own key is never involved.
import { envelopeFromItem } from './transport.js';

const ZERO = '0x0000000000000000000000000000000000000000';

export function devHouse({ cfg, rpc, sdk }) {
  const H = cfg.house;
  const ethCall = (to, data) => rpc('eth_call', [{ to, data }, 'latest']);
  const small = async (to, name, bits, args = {}) => sdk.decodeSmall(await ethCall(to, sdk.calldata(name, args)), bits);

  async function send(from, to, data, value = 0n, what = 'tx') {
    const tx = { from, to, data, value: '0x' + BigInt(value).toString(16) };
    await rpc('eth_call', [tx, 'latest']).catch((e) => {
      throw new Error(`${what}: reverts (${e.message})`);
    });
    const hash = await rpc('eth_sendTransaction', [tx]);
    for (let i = 0; i < 100; i++) {
      const rc = await rpc('eth_getTransactionReceipt', [hash]);
      if (rc) {
        if (rc.status !== '0x1') throw new Error(`${what}: transaction failed`);
        return rc;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`${what}: not mined`);
  }

  async function gasPrice() {
    return String(2n * BigInt((await rpc('eth_getBlockByNumber', ['latest', false])).baseFeePerGas));
  }

  /** The executor's fee: what the gas costs it, at most the signer's maxFee. */
  async function fee(gas, maxFee) {
    const share = await small(cfg.escrow, 'premiumShareBps', 16);
    const q = sdk.feeQuote(gas, await gasPrice(), share, maxFee);
    return (BigInt(q.want) < BigInt(maxFee) ? q.want : maxFee).toString();
  }

  const jobs = new Map();
  async function execute(item) {
    const g = sdk.feeGas();
    if (item.kind === 'permit') {
      return send(H.executor, cfg.zzec, sdk.calldata('permit', { ...item.message, sig: item.sig }), 0n, 'permit');
    }
    const envelope = envelopeFromItem(item);
    const now = Number((await rpc('eth_getBlockByNumber', ['latest', false])).timestamp);
    sdk.verifyEnvelope(envelope, cfg.chainId, cfg.escrow, now); // the executor re-verifies, as the worker does
    const maxFee = item.message.intent.maxFee;
    if (item.kind === 'open') return send(H.executor, cfg.escrow, sdk.submitCalldata(envelope, await fee(g.open, maxFee), undefined), 0n, 'openWithSig');
    if (item.kind === 'withdraw') return send(H.executor, cfg.escrow, sdk.submitCalldata(envelope, await fee(g.withdraw, maxFee), undefined), 0n, 'withdrawZzecWithSig');
    if (item.kind === 'reserve') {
      const hPay = (await small(cfg.lightClient, 'tipHeight', 32)) + (await small(cfg.escrow, 'minPayLead', 32));
      const bond = BigInt(sdk.decodeWord(await ethCall(cfg.escrow, sdk.calldata('fillBond', {}))));
      return send(H.executor, cfg.escrow, sdk.submitCalldata(envelope, await fee(g.reserveAll, maxFee), hPay), bond, 'reserveWithSig');
    }
    throw new Error(`the dev executor does not take ${item.kind}`);
  }

  const transport = {
    name: 'the house executor (dev stand-in in this tab, local test only)',
    async send(item) {
      const id = 'dev-' + [...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, '0')).join('');
      try {
        const rc = await execute(item);
        jobs.set(id, { state: 'mined', tx: rc.transactionHash });
      } catch (e) {
        jobs.set(id, { state: 'refused', reason: e.message });
      }
      return id;
    },
    async status(id) {
      return jobs.get(id) || { state: 'refused', reason: 'unknown id' };
    },
  };

  /** The faucet (the demo's is code-gated, B3): test zZEC from the house's float. */
  async function faucet(to, amount) {
    return send(H.faucet, cfg.zzec, sdk.calldata('transfer', { to, value: String(amount) }), 0n, 'faucet');
  }

  /** The house LP's entry order and the sponsor's zZEC for the claim bonds, once. */
  let seeded = null;
  async function seedEntryOrder() {
    if (seeded) return seeded;
    const t = Number((await rpc('eth_getBlockByNumber', ['latest', false])).timestamp);
    await send(H.faucet, cfg.zzec, sdk.calldata('transfer', { to: H.lp, value: '50000000' }), 0n, 'faucet to LP');
    await send(H.lp, cfg.zzec, sdk.calldata('approve', { spender: cfg.escrow, value: '50000000' }), 0n, 'LP approve');
    const salt = '0x' + [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, '0')).join('');
    const order = { direction: 1, locker: H.lp, taker: ZERO, amount: '20000000', minFill: '1000000', recvRoot: sdk.laneTRoot('tmC5HouseLpStandInReceiverAddr00', salt), expiry: String(t + 3600), nonce: String(t), agent: H.lp };
    const rc = await send(H.lp, cfg.escrow, sdk.calldata('open', { order }), 0n, 'LP open');
    await send(H.faucet, cfg.zzec, sdk.calldata('transfer', { to: H.executor, value: '50000000' }), 0n, 'faucet to sponsor');
    await send(H.executor, cfg.zzec, sdk.calldata('approve', { spender: cfg.escrow, value: '50000000' }), 0n, 'sponsor approve');
    seeded = { orderId: sdk.orderId(cfg.chainId, cfg.escrow, order), tx: rc.transactionHash };
    return seeded;
  }

  /** Moves the local chain's clock (anvil only), so an order can expire within the test. */
  async function fastForward(seconds) {
    await rpc('evm_increaseTime', [seconds]);
    await rpc('evm_mine', []);
  }

  /** Anyone may return an expired order's zZEC to its locker as a credit; the house does it here. */
  async function reclaim(orderId) {
    return send(H.faucet, cfg.escrow, sdk.calldata('reclaimExpired', { orderId }), 0n, 'reclaimExpired');
  }

  /** The p00ls' house (C2, B11): the pool relayer that sends a visitor's signed deposit
   * and proven transfers and withdrawals (the worker's `pool-relayer` on the demo), and a faucet
   * for the four test assets from a funded dev account. No fold keeper: the hash-based pool
   * (PrivatePoolV2) pushes a root with every action. */
  const P = cfg.pool;
  const pool = P && {
    relay: (to, data, what) => send(P.relayer, to, data, 0n, what),
    faucet: (token, to, amount) => send(P.funder, token, sdk.calldata('transfer', { to, value: String(amount) }), 0n, 'pool faucet'),
  };

  return { transport, faucet, seedEntryOrder, fastForward, reclaim, pool };
}
