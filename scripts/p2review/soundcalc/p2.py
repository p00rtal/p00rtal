# Drives soundcalc (pinned aa654545) on p00rtal's P2 parameters, without its TOML loader.
import sys, json
sys.path.insert(0, sys.argv[1])
from soundcalc.common.fields import parse_field
from soundcalc.pcs.fri import FRI, FRIConfig
from soundcalc.circuits.deep_ali import DeepAliCircuit, DeepAliConfig

def run(lb=4, q=46, g=20, L=593, C=1024, rows=256, regime=None):
    f = parse_field("BabyBear^5")
    n = (rows).bit_length() - 1
    pcs = FRI(FRIConfig(hash_size_bits=256, rho=2.0**-lb, gap_to_radius=None, trace_length=rows, field=f,
        batch_size=L, power_batching=True, multilinear_batching=False, num_queries=q,
        FRI_folding_factors=[2]*n, FRI_early_stop_degree=2**lb, grinding_query_phase=g,
        grinding_commit_phase=0, grinding_batching_phase=0, initial_tree_widths=None))
    c = DeepAliCircuit(DeepAliConfig(name="p2", pcs=pcs, field=f, num_constraints=C, AIR_max_degree=8,
        max_combo=2, explicit_regime=regime))
    return c.get_security_levels(), c.get_expected_proof_size_bits() / 8 / 1024

lv, kib = run()
print("P2 (lb=4,q=46,g=20,L=593,C<=1024):", json.dumps(lv, indent=1), "\nexpected proof KiB", round(kib, 1))
for name, kw in [("q=60", dict(q=60)), ("q=80", dict(q=80)), ("g=28", dict(g=28)), ("lb=5 q=46", dict(lb=5)), ("lb=5 q=60 g=24", dict(lb=5, q=60, g=24))]:
    lv, kib = run(**kw)
    tot = {r: min(v.values()) if isinstance(v, dict) else v for r, v in lv.items()}
    print(name, tot, "KiB", round(kib, 1))
