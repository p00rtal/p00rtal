//! `p00r-sdk-demo`: see lib.rs and `--help`. Private testnet; test coins have no value.

use p00r_sdk_demo::{HELP, STEPS, Session, parse, plan_all, step_line, timed};
use std::process::ExitCode;
use std::time::Instant;

fn main() -> ExitCode {
    let o = match parse(std::env::args().skip(1).collect()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("p00r-sdk-demo: {e}");
            return ExitCode::from(2);
        }
    };
    let cmd = o.cmd.clone();
    let Some(step) = cmd.first().cloned().filter(|c| c != "help") else {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    };
    if step != "all" && !STEPS.contains(&step.as_str()) {
        eprintln!("p00r-sdk-demo: unknown step {step}; see --help");
        return ExitCode::from(2);
    }
    let plan = plan_all(&o);
    let mut s = match Session::new(o) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("p00r-sdk-demo: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("p00rtal private testnet: test coins have no value. Steps sign only with --yes.");
    if step != "all" {
        return if timed(&mut s, &step, &cmd[1..]) { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
    let t0 = Instant::now();
    let (mut ok, mut failed, mut skipped) = (0, 0, 0);
    for (k, args) in plan {
        match args {
            Ok(args) => {
                if timed(&mut s, k, &args) {
                    ok += 1;
                } else {
                    failed += 1;
                }
            }
            Err(why) => {
                skipped += 1;
                println!("{}", step_line(k, &Ok(why), 0.0));
            }
        }
    }
    println!("all: {ok} ok, {failed} failed, {skipped} skipped in {:.1} s", t0.elapsed().as_secs_f64());
    if failed == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
