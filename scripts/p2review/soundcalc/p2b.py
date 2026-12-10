import sys
sys.path.insert(0, sys.argv[1])
from soundcalc.common.fields import parse_field
from soundcalc.pcs.fri import FRI, FRIConfig
from soundcalc.circuits.deep_ali import DeepAliCircuit, DeepAliConfig
def run(lb=4, q=46, g=20, L=593, power=True, gap=None, gb=0):
    f = parse_field("BabyBear^5")
    pcs = FRI(FRIConfig(hash_size_bits=256, rho=2.0**-lb, gap_to_radius=gap, trace_length=256, field=f,
        batch_size=L, power_batching=power, multilinear_batching=False, num_queries=q,
        FRI_folding_factors=[2]*8, FRI_early_stop_degree=2**lb, grinding_query_phase=g,
        grinding_commit_phase=0, grinding_batching_phase=gb, initial_tree_widths=None))
    c = DeepAliCircuit(DeepAliConfig(name="p2", pcs=pcs, field=f, num_constraints=1024, AIR_max_degree=8, max_combo=2, gap_to_radius=gap))
    lv = c.get_security_levels()
    return {r: (v["total"], v["batching"], v["query phase"]) for r, v in lv.items()}
print("P2 as built           ", run())
print("independent batching  ", run(power=False))
print("batching grinding 10  ", run(gb=10))
for gap in (0.01, 0.02, 0.05):
    print(f"gap_to_radius {gap}    ", run(gap=gap))
print("indep + q=80          ", run(power=False, q=80))
