const { bench } = require('./pkg-simd/p00r_payment_wasm.js');
const iters = Number(process.argv[2] || 3);
console.log(bench(iters));
