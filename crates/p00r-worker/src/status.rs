//! `p00r-worker status`: this worker's roles, pending fills, queue positions, bonds at risk and
//! earnings, from the encrypted journal (src/journal.rs) and the chain. Prints amounts and ids
//! only, never key material.

use crate::journal::{Journal, summarize};
use crate::{Book, CL_CHALLENGED, CL_NONE, CP_CHALLENGED, Ctx, FILL_RESERVED, FILL_SETTLED, IEscrow, ILightClient, cp_terminal, lane_name, logs_range, queue};
use alloy_primitives::U256;
use anyhow::Result;

fn eth(wei: U256) -> String {
    let w: u128 = wei.saturating_to();
    format!("{}.{:06} ETH", w / 1_000_000_000_000_000_000, (w % 1_000_000_000_000_000_000) / 1_000_000_000_000)
}

fn zec(zat: i128) -> String {
    let sign = if zat < 0 { "-" } else { "" };
    let z = zat.unsigned_abs();
    format!("{sign}{}.{:08} ZEC", z / 100_000_000, z % 100_000_000)
}

pub fn run(ctx: &Ctx) -> Result<()> {
    let me = ctx.evm.from;
    println!("worker {} | key {me} | chain {}", ctx.name, ctx.evm.chain_id()?);
    // ---- journal
    let records = match &ctx.journal {
        Some(j) => match Journal::read_all(j.path(), &ctx.sealer("journal")) {
            Ok(r) => r,
            Err(e) => {
                println!("journal: UNREADABLE ({e:#}); showing chain state only");
                vec![]
            }
        },
        None => vec![],
    };
    let s = summarize(&records);
    match &ctx.journal {
        Some(j) => println!(
            "journal: {} records at {}{}",
            records.len(),
            j.path().display(),
            if ctx.sealer("journal").fixture { " (sim fixture key: not secret)" } else { " (sealed with the keystore's store secret)" }
        ),
        None => println!("journal: off"),
    }
    println!("roles run: {}", if s.roles.is_empty() { "none recorded".to_string() } else { s.roles.join(", ") });
    if !s.counts.is_empty() {
        println!("actions: {}", s.counts.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", "));
    }

    // ---- chain
    let mut book = Book::default();
    let head = ctx.evm.block_number()?;
    book.ingest(&logs_range(ctx, ctx.lc(), ctx.start_block, head)?);
    book.ingest(&logs_range(ctx, ctx.escrow, ctx.start_block, head)?);
    let fill_bond = ctx.view(ctx.escrow, IEscrow::fillBondCall {})?;
    let (mut eth_risk, mut zat_risk) = (U256::ZERO, U256::ZERO);
    let (mut pending, mut settled) = (0u32, 0u32);
    println!("pending fills:");
    for (fill_id, (filler, beneficiary)) in &book.parties {
        let fronter = book.fronted.get(fill_id).copied();
        let fallback = book.fallbacks.get(fill_id).copied();
        let mut roles = vec![];
        if *filler == me {
            roles.push(if *beneficiary == me { "filler" } else { "sponsor" });
        }
        if *beneficiary == me && *filler != me {
            roles.push("beneficiary");
        }
        if fronter == Some(me) {
            roles.push("fronter");
        }
        if fallback == Some(me) {
            roles.push("fallback executor");
        }
        if roles.is_empty() {
            continue;
        }
        let f = ctx.fill(*fill_id)?;
        if f.status == FILL_SETTLED {
            settled += 1;
        }
        if f.status != FILL_RESERVED {
            continue;
        }
        pending += 1;
        let claim = ["none", "pending", "challenged", "proven"].get(f.claimStatus as usize).copied().unwrap_or("?");
        let q = if f.claimStatus == CL_NONE { String::new() } else { format!(", {}", queue::describe(crate::queue_wait(ctx, *fill_id)?, crate::zcash_block_secs())) };
        // Our bonds back the fill if we posted them: the filler, unless a fallback claim replaced them.
        let bond_owner = fallback.unwrap_or(*filler);
        let bonds = if bond_owner == me {
            let z = ctx.view(ctx.escrow, IEscrow::fillZzecBondCall { amount: f.amount })?;
            eth_risk += fill_bond;
            zat_risk += z;
            format!(", bonds at risk {} + {}", eth(fill_bond), zec(z.saturating_to()))
        } else {
            String::new()
        };
        println!("  #{fill_id} {} tzat lane {} as {}: claim {claim}{q}{bonds}", f.amount, lane_name(f.lane), roles.join("+"));
    }
    if pending == 0 {
        println!("  none");
    }
    // our challenges and checkpoints
    for (fill_id, ch) in &book.challenged_by {
        if *ch != me {
            continue;
        }
        let f = ctx.fill(*fill_id)?;
        if f.status == FILL_RESERVED && f.claimStatus == CL_CHALLENGED && f.challenger == me {
            let b = ctx.view(ctx.escrow, IEscrow::claimChallengeBondCall { fillId: *fill_id })?;
            eth_risk += b;
            println!("  our challenge on fill #{fill_id}: bond {} until it is answered or slashed", eth(b));
        }
    }
    for &id in &book.checkpoints {
        let c = ctx.cp(id)?;
        if cp_terminal(c.status) {
            continue;
        }
        if c.poster == me {
            let b = ctx.view(ctx.lc(), ILightClient::bondOfCall { id })?;
            eth_risk += b;
            println!("  our checkpoint #{id} h={}: bond {}{}", c.height, eth(b), if c.status == CP_CHALLENGED { " (challenged)" } else { "" });
        } else if c.status == CP_CHALLENGED && c.challenger == me {
            let b = ctx.view(ctx.lc(), ILightClient::challengeBondOfCall { id })?;
            eth_risk += b;
            println!("  our challenge on checkpoint #{id}: bond {}", eth(b));
        }
    }
    println!("bonds at risk: {} + {}", eth(eth_risk), zec(zat_risk.saturating_to()));
    // the v0.08 queues
    let ends = ctx.view(ctx.escrow, IEscrow::queueEndsCall {})?;
    let bl = queue::backlog(ends.capQueue, ends.slotEnd.saturating_to(), crate::queue_capacity(ctx)?, ctx.now()?);
    println!("settlement queues: a claim posted now waits behind {} zat of anchor capacity and {} s of settle slots", bl.cap_ahead, bl.secs_ahead);

    // ---- earnings
    println!("earnings (journal):");
    if s.earned.is_empty() {
        println!("  none recorded");
    }
    for (what, (z, w)) in &s.earned {
        println!("  {what}: {}{}", zec(*z), if *w != 0 { format!(" + {}", eth(U256::from(w.unsigned_abs()))) } else { String::new() });
    }
    if !s.earned.is_empty() {
        println!("  total: {} + {}", zec(s.total_zat), eth(U256::from(s.total_wei.unsigned_abs())));
    }
    let (ee, ez) = (ctx.view(ctx.escrow, IEscrow::ethCreditCall(me))?, ctx.view(ctx.escrow, IEscrow::zzecCreditCall(me))?);
    let (le, lz) = (ctx.view(ctx.lc(), ILightClient::ethCreditCall(me))?, ctx.view(ctx.lc(), ILightClient::zzecCreditCall(me))?);
    println!("withdrawable now: escrow {} + {}, light client {} + {}", eth(ee), zec(ez.saturating_to()), eth(le), zec(lz.saturating_to()));
    println!("fills: {pending} pending, {settled} settled (as filler, sponsor, beneficiary, fronter or fallback executor)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_format() {
        assert_eq!(zec(150_000_000), "1.50000000 ZEC");
        assert_eq!(zec(-1), "-0.00000001 ZEC");
        assert_eq!(eth(U256::from(20_000_000_000_000_000u128)), "0.020000 ETH");
    }
}
