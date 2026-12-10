//! `sweep-gas --to 0x…`: retire a worker by sending its hot key's whole ETH balance, minus the
//! exact gas cost of that one transfer, to another address.
//!
//! - Signed by the local keystore signer (`KEYSTORE`, src/evmkey.rs); dev accounts are refused.
//! - Refuses while anything of the hot key is still in flight, since retiring then would strand
//!   it: a bond on a live checkpoint or fill, a challenger bond on a live challenge, unpulled
//!   ETH or zZEC credits (pulling them needs gas), or a pending transaction.
//! - The transfer sets `maxPriorityFeePerGas = maxFeePerGas = fee`, so on Ethereum L1 (and
//!   anvil) the price paid is exactly `fee` and the balance ends at 0. `fee` comes from the usual
//!   fee rule (2 × base fee + tip, capped by `MAX_FEE_GWEI`); the part above the base fee goes to
//!   the block builder as a tip. Chains that refund the gas price above the base fee (Arbitrum)
//!   leave that refund, a little dust, on the key.
//! - Gas limit: exactly 21,000 for a plain transfer to an EOA; otherwise (a contract recipient,
//!   or an L2 that folds its L1 data fee into gas) the estimate + 20%, unused gas refunded.
//! - **The hot key's zZEC goes first.** Before the ETH leaves, the key's whole zZEC balance is
//!   sent to `LP_BENEFICIARY` (else to `--to`): the transfer needs gas, and a key retired with
//!   zZEC on it loses that zZEC. The ETH sweep refuses while any zZEC is left on the key.
//! - `DRY_RUN=1` builds and signs the transfer but does not send it.
//! - `--retire` is for the caller that destroys the key next (`install.sh --retire`): the
//!   command then succeeds only when the chain shows the key empty. A dry run exits
//!   [`EXIT_DRY_RUN`], not 0, since nothing moved; a balance too small to pay for its own
//!   transfer counts as empty; anything else left on the key is an error.

use crate::rpc::{Evm, Log};
use crate::{
    Book, CL_CHALLENGED, CL_NONE, CP_CHALLENGED, CP_PENDING, CP_PROVEN, Checkpoint, Ctx, FILL_RESERVED, Fill, IEscrow,
    ILightClient, IToken, budget, logs_range,
};
use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;
use anyhow::{Context, Result, bail, ensure};

const TRANSFER_GAS: u64 = 21_000;

/// The exit code of `sweep-gas --retire` and `zsweep --retire` after a dry run: nothing was
/// sent, so the caller must not treat the key as empty.
pub const EXIT_DRY_RUN: i32 = 4;

/// What a sweep command did (also `zsweep`'s).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Sent and, with `--retire`, confirmed: the chain shows the key empty.
    Swept,
    /// A dry run: planned and signed, nothing sent.
    DryRun,
}

/// The process exit code for an outcome. A dry run is a success for someone who asked to see
/// the plan, and a failure for the retire flow, which destroys the key next.
pub fn exit_code(outcome: Outcome, retire: bool) -> i32 {
    match (outcome, retire) {
        (Outcome::DryRun, true) => EXIT_DRY_RUN,
        _ => 0,
    }
}

/// Ends a sweep command with [`exit_code`].
pub fn finish(what: &str, outcome: Outcome, retire: bool) -> Result<()> {
    match exit_code(outcome, retire) {
        0 => Ok(()),
        code => {
            eprintln!("{what} --retire: DRY_RUN is set, so nothing was sent and the key still holds its funds: not swept (exit {code})");
            std::process::exit(code)
        }
    }
}

/// The ETH sweep's gate on the hot key's zZEC: with any left after the transfer, the ETH (its
/// gas) stays. A dry run sends nothing, so it only reports.
pub fn zzec_gate(left: U256, dry_run: bool) -> Result<()> {
    ensure!(
        dry_run || left.is_zero(),
        "refusing to sweep gas: {left} tzat of zZEC is still on the hot key, and moving it needs this gas. Run sweep-gas again"
    );
    Ok(())
}

/// With `--retire`: what may stay on the hot key after the ETH transfer. Nothing on L1; on a
/// chain that refunds the gas price above the base fee, at most the transfer's own cost.
pub fn eth_swept_clean(left: U256, cost: U256) -> Result<()> {
    ensure!(left <= cost, "{left} wei is still on the hot key after the sweep (more than a gas refund of at most {cost} wei): not swept. Run sweep-gas again");
    Ok(())
}

/// Sends the signer's whole balance of `token` to `to`. Returns (sent, left on the key after).
/// In a dry run the node only simulates the transfer: the error is a [`budget::DryRun`].
pub fn sweep_token(evm: &Evm, token: Address, to: Address) -> Result<(U256, U256)> {
    let me = evm.from;
    ensure!(to != Address::ZERO && to != me, "the zZEC goes to another, nonzero address");
    let balance = |who: Address| -> Result<U256> { Ok(IToken::balanceOfCall::abi_decode_returns(&evm.call(token, IToken::balanceOfCall(who).abi_encode())?)?) };
    let have = balance(me)?;
    if have.is_zero() {
        return Ok((U256::ZERO, U256::ZERO));
    }
    evm.send(token, IToken::transferCall { to, amount: have }.abi_encode(), U256::ZERO)?;
    Ok((have, balance(me)?))
}

/// The gas limit for the sweep from `eth_estimateGas`.
pub fn gas_limit(estimate: u64) -> u64 {
    if estimate == TRANSFER_GAS { estimate } else { estimate + estimate / 5 }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub gas: u64,
    pub fee_per_gas: u128,
    /// `gas × fee_per_gas`: the most the transfer can cost (exactly its cost on L1).
    pub cost: U256,
    /// What `to` receives: `balance − cost`.
    pub amount: U256,
}

/// `None` if the balance does not cover the gas (nothing to sweep).
pub fn plan(balance: U256, gas: u64, fee_per_gas: u128) -> Option<Plan> {
    let cost = U256::from(gas).checked_mul(U256::from(fee_per_gas))?;
    (balance > cost).then(|| Plan { gas, fee_per_gas, cost, amount: balance - cost })
}

/// What of `me` is still held by the contracts, one line each (empty = safe to retire).
pub fn in_flight(me: Address, checkpoints: &[(u64, Checkpoint)], fills: &[(U256, Fill)]) -> Vec<String> {
    let mut out = vec![];
    for (id, c) in checkpoints {
        if c.poster == me && matches!(c.status, CP_PENDING | CP_CHALLENGED | CP_PROVEN) {
            out.push(format!("checkpoint #{id} (h={}): poster bond", c.height));
        }
        if c.challenger == me && c.status == CP_CHALLENGED {
            out.push(format!("checkpoint #{id} (h={}): challenger bond", c.height));
        }
    }
    for (id, f) in fills {
        if f.filler == me && f.status == FILL_RESERVED {
            out.push(format!("fill #{id}: fill bond"));
        }
        if f.challenger == me && f.status == FILL_RESERVED && f.claimStatus == CL_CHALLENGED {
            out.push(format!("fill #{id}: challenger bond"));
        }
    }
    out
}

/// What `me` must still do before a deadline, one line each (empty = a reboot or a lease end
/// strands nothing; an internal record §7). Bonds that only wait for
/// time (a proven claim, an unchallenged checkpoint) are not due: anyone settles them later.
pub fn due(me: Address, checkpoints: &[(u64, Checkpoint)], fills: &[(U256, Fill)]) -> Vec<String> {
    let mut out = vec![];
    for (id, c) in checkpoints {
        if c.poster == me && c.status == CP_CHALLENGED {
            out.push(format!("checkpoint #{id} (h={}): challenged, our defence is due", c.height));
        }
    }
    for (id, f) in fills {
        if f.status != FILL_RESERVED {
            continue;
        }
        let ours = f.filler == me || f.beneficiary == me;
        if ours && f.claimStatus == CL_NONE {
            let who = if f.filler == me { "" } else { " (sponsored: we pay)" };
            out.push(format!("fill #{id}: payment or claim due by hPay {}{who}", f.hPay));
        }
        if ours && f.claimStatus == CL_CHALLENGED {
            out.push(format!("fill #{id}: claim challenged, our response is due"));
        }
    }
    out
}

/// `p00r-worker inflight`: what is due (exit 3 from main) and what is only held. With the drain
/// flag up, an empty "due" list means the box may reboot or the lease may lapse now.
pub fn inflight(ctx: &Ctx) -> Result<bool> {
    let me = ctx.evm.from;
    let book = book(ctx)?;
    let cps = book.checkpoints.iter().map(|&id| Ok((id, ctx.cp(id)?))).collect::<Result<Vec<_>>>()?;
    let fills = book.fills.keys().map(|&id| Ok((id, ctx.fill(id)?))).collect::<Result<Vec<_>>>()?;
    let mut due = due(me, &cps, &fills);
    let (latest, pending) = ctx.evm.nonces()?;
    if pending != latest {
        due.push(format!("{} pending transaction(s)", pending - latest));
    }
    let held = in_flight(me, &cps, &fills);
    println!("{me}: {}", if crate::limits::draining() { "draining" } else { "not draining" });
    for d in &due {
        println!("due   {d}");
    }
    for h in held.iter().filter(|h| !due.iter().any(|d| d.split(':').next() == h.split(':').next())) {
        println!("held  {h}");
    }
    if due.is_empty() {
        println!("nothing due{}", if held.is_empty() { "" } else { " (bonds above wait only for time)" });
    }
    Ok(due.is_empty())
}

/// Every checkpoint and fill the deployment's logs name (also zsweep's reserved-fill check).
pub(crate) fn book(ctx: &Ctx) -> Result<Book> {
    let head = ctx.evm.block_number()?;
    let mut book = Book::default();
    let lc: Vec<Log> = logs_range(ctx, ctx.lc(), ctx.start_block, head)?;
    let es: Vec<Log> = logs_range(ctx, ctx.escrow, ctx.start_block, head)?;
    book.ingest(&lc);
    book.ingest(&es);
    Ok(book)
}

pub fn run(ctx: &Ctx, to: Address, retire: bool) -> Result<Outcome> {
    let me = ctx.evm.from;
    ensure!(to != Address::ZERO && to != me, "--to must be another, nonzero address");
    // Where this key's zZEC goes: the owner's cold address when the LP has one, else `--to`.
    let zzec_to: Address = match std::env::var("LP_BENEFICIARY") {
        Ok(a) => a.parse().context("LP_BENEFICIARY must be a 0x address")?,
        Err(_) => to,
    };

    let book = book(ctx)?;
    let cps = book.checkpoints.iter().map(|&id| Ok((id, ctx.cp(id)?))).collect::<Result<Vec<_>>>()?;
    let fills = book.fills.keys().map(|&id| Ok((id, ctx.fill(id)?))).collect::<Result<Vec<_>>>()?;
    let mut held = in_flight(me, &cps, &fills);
    for (c, label) in [(ctx.lc(), "light client"), (ctx.escrow, "escrow")] {
        // ethCredit / zzecCredit have the same selectors on both contracts.
        let e = ctx.view(c, ILightClient::ethCreditCall(me))?;
        let z = ctx.view(c, IEscrow::zzecCreditCall(me))?;
        if !e.is_zero() {
            held.push(format!("{label}: {e} wei ETH credit (pull it first: any role's sweep sends it to PAYOUT)"));
        }
        if !z.is_zero() {
            held.push(format!("{label}: {z} tzat zZEC credit (pulling it needs gas: pull it first)"));
        }
    }
    let (latest, pending) = ctx.evm.nonces()?;
    if pending != latest {
        held.push(format!("{} pending transaction(s)", pending - latest));
    }
    if !held.is_empty() {
        bail!("refusing to sweep gas while the hot key still has value in flight:\n  {}", held.join("\n  "));
    }

    // The zZEC first: its transfer is paid from the gas that the ETH sweep takes away.
    let mut dry = false;
    match sweep_token(&ctx.evm, ctx.zzec, zzec_to) {
        Ok((sent, left)) => {
            if !sent.is_zero() {
                ctx.log(format!("swept {sent} tzat of zZEC to {zzec_to} ; {left} tzat left on {me}"));
            }
            zzec_gate(left, false)?;
        }
        Err(e) => match budget::is_dry_run(&e) {
            Some(d) => {
                dry = true;
                ctx.log(format!("dry  sweep-gas: the hot key's zZEC would go to {zzec_to} first: {}", d.0));
            }
            None => return Err(e.context(format!("the hot key's zZEC could not be sent to {zzec_to}: the gas stays so it can be sent later"))),
        },
    }

    let balance = ctx.evm.balance(me)?;
    if retire && balance.is_zero() {
        ctx.log(format!("nothing to sweep: {me} holds no ETH"));
        return Ok(if dry { Outcome::DryRun } else { Outcome::Swept });
    }
    let gas = gas_limit(ctx.evm.estimate_transfer(to, U256::from(1)).context("estimate the transfer")?);
    let (_, fee) = ctx.evm.fees()?;
    let Some(p) = plan(balance, gas, fee) else {
        // For a retire, a balance that can't pay for its own transfer is as empty as it gets.
        if retire {
            ctx.log(format!("nothing to sweep: balance {balance} wei does not cover the gas ({gas} × {fee} wei); it stays on {me} as dust"));
            return Ok(if dry { Outcome::DryRun } else { Outcome::Swept });
        }
        bail!("balance {balance} wei does not cover the gas ({gas} × {fee} wei): nothing to sweep");
    };
    ctx.log(format!("sweep {} wei to {to}: balance {balance} − gas {} × {} wei = cost {}", p.amount, p.gas, p.fee_per_gas, p.cost));
    match ctx.evm.send_transfer_exact(to, p.amount, p.gas, p.fee_per_gas) {
        Ok(r) => {
            let left = ctx.evm.balance(me)?;
            ctx.log(format!("swept: tx {} ; {left} wei left on {me}", r["transactionHash"].as_str().unwrap_or("?")));
            if retire {
                eth_swept_clean(left, p.cost)?;
            }
            Ok(Outcome::Swept)
        }
        Err(e) => match budget::is_dry_run(&e) {
            Some(d) => {
                ctx.log(format!("dry  sweep-gas: {}", d.0));
                Ok(Outcome::DryRun)
            }
            None => Err(e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amount_is_balance_minus_exact_cost() {
        let p = plan(U256::from(1_000_000_000_000_000u64), 21_000, 3_000_000_000).unwrap();
        assert_eq!(p.cost, U256::from(63_000_000_000_000u64));
        assert_eq!(p.amount, U256::from(1_000_000_000_000_000u64 - 63_000_000_000_000));
        assert_eq!(p.amount + p.cost, U256::from(1_000_000_000_000_000u64), "nothing left behind");
    }

    #[test]
    fn nothing_to_sweep_at_or_below_cost() {
        let cost = U256::from(21_000u64 * 7);
        assert_eq!(plan(cost, 21_000, 7), None, "exactly the cost: would send 0");
        assert_eq!(plan(cost - U256::from(1), 21_000, 7), None);
        assert_eq!(plan(cost + U256::from(1), 21_000, 7).unwrap().amount, U256::from(1));
        assert_eq!(plan(U256::ZERO, 21_000, 0), None);
    }

    #[test]
    fn extreme_values_stay_exact() {
        // u64 gas × u128 fee always fits in U256: no overflow, no rounding.
        let p = plan(U256::MAX, u64::MAX, u128::MAX).unwrap();
        assert_eq!(p.cost, U256::from(u64::MAX) * U256::from(u128::MAX));
        assert_eq!(p.amount + p.cost, U256::MAX);
        assert_eq!(plan(U256::from(u128::MAX), u64::MAX, u128::MAX), None);
    }

    #[test]
    fn gas_limit_exact_for_plain_transfers() {
        assert_eq!(gas_limit(21_000), 21_000);
        assert_eq!(gas_limit(30_000), 36_000);
        assert_eq!(gas_limit(500_000), 600_000);
    }

    #[test]
    fn the_gas_stays_while_zzec_is_on_the_key() {
        // The ETH sweep must not strand zZEC: any left after the transfer stops it.
        assert!(zzec_gate(U256::ZERO, false).is_ok());
        let e = zzec_gate(U256::from(1), false).unwrap_err().to_string();
        assert!(e.contains("1 tzat of zZEC is still on the hot key"), "{e}");
        assert!(zzec_gate(U256::from(1_400_000u64), false).is_err(), "an LP's gas reserve");
        // A dry run moved nothing by design: it reports, and its outcome says so (below).
        assert!(zzec_gate(U256::from(1_400_000u64), true).is_ok());
    }

    #[test]
    fn a_dry_run_is_not_a_sweep_for_the_retire_flow() {
        assert_eq!(exit_code(Outcome::Swept, false), 0);
        assert_eq!(exit_code(Outcome::Swept, true), 0);
        assert_eq!(exit_code(Outcome::DryRun, false), 0, "someone asked to see the plan");
        assert_eq!(exit_code(Outcome::DryRun, true), EXIT_DRY_RUN, "the keys are shredded next: nothing moved, so not 0");
        assert!(EXIT_DRY_RUN != 0 && EXIT_DRY_RUN != 1 && EXIT_DRY_RUN != 3, "distinct from an error and from `inflight`");
    }

    #[test]
    fn a_retire_sweep_leaves_at_most_a_gas_refund() {
        let cost = U256::from(63_000_000_000_000u64);
        assert!(eth_swept_clean(U256::ZERO, cost).is_ok(), "L1: exactly 0");
        assert!(eth_swept_clean(cost, cost).is_ok(), "a chain that refunds above the base fee");
        assert!(eth_swept_clean(cost + U256::from(1), cost).is_err(), "ETH arrived, or the transfer was not this one");
    }

    fn cp(status: u8, poster: Address, challenger: Address) -> Checkpoint {
        Checkpoint { status, poster, challenger, ..Default::default() }
    }

    fn fill(status: u8, claim: u8, filler: Address, challenger: Address) -> Fill {
        Fill { status, claimStatus: claim, filler, challenger, ..Default::default() }
    }

    #[test]
    fn due_is_what_needs_us_before_a_deadline() {
        let me = Address::repeat_byte(1);
        let other = Address::repeat_byte(2);
        let none = Address::ZERO;
        let sponsored = Fill { beneficiary: me, ..fill(1, 0, other, none) };
        let fills = vec![
            (U256::from(1), fill(1, 0, me, none)),   // reserved, unclaimed: pay or claim
            (U256::from(2), fill(1, 1, me, none)),   // claim pending: time only
            (U256::from(3), fill(1, 2, me, other)),  // challenged: respond
            (U256::from(4), fill(1, 3, me, other)),  // proven: time only
            (U256::from(5), fill(2, 0, me, none)),   // settled
            (U256::from(6), sponsored),              // sponsored for us: we pay
            (U256::from(7), fill(1, 0, other, none)), // not ours
        ];
        let cps = vec![(1, cp(2, me, other)), (2, cp(1, me, none)), (3, cp(2, other, me))];
        let d = due(me, &cps, &fills);
        let ids: Vec<&str> = d.iter().map(|l| l.split(':').next().unwrap()).collect();
        assert_eq!(ids, ["checkpoint #1 (h=0)", "fill #1", "fill #3", "fill #6"], "{d:?}");
        assert!(d[3].contains("sponsored"));
        assert!(due(me, &[(2, cp(1, me, none))], &[(U256::from(2), fill(1, 1, me, none))]).is_empty());
    }

    #[test]
    fn in_flight_bonds() {
        let me = Address::repeat_byte(1);
        let other = Address::repeat_byte(2);
        let none = Address::ZERO;
        // Terminal checkpoints (Final 4, Rejected 5, Stale 6) and others' bonds hold nothing of ours.
        let cps = vec![(1, cp(4, me, none)), (2, cp(5, me, other)), (3, cp(6, me, none)), (4, cp(1, other, none))];
        let fills = vec![
            (U256::from(1), fill(2, 0, me, none)),        // settled
            (U256::from(2), fill(3, 0, me, none)),        // released
            (U256::from(3), fill(1, 2, other, other)),    // someone else's dispute
            (U256::from(4), fill(2, 3, other, me)),       // our challenge, already answered and settled
        ];
        assert!(in_flight(me, &cps, &fills).is_empty());

        let cps = vec![(1, cp(1, me, none)), (2, cp(3, me, none)), (3, cp(2, other, me)), (4, cp(2, me, other))];
        let fills = vec![(U256::from(5), fill(1, 0, me, none)), (U256::from(6), fill(1, 2, other, me))];
        let held = in_flight(me, &cps, &fills);
        assert_eq!(held.len(), 6, "{held:?}");
        assert!(held.iter().any(|h| h.starts_with("checkpoint #3") && h.ends_with("challenger bond")));
        assert!(held.iter().any(|h| h.starts_with("fill #6") && h.ends_with("challenger bond")));
    }
}
