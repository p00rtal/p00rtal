import init, { spike } from './pkg/p00r_zweb.js';

onmessage = async (e) => {
  try {
    await init();
    for (let i = 0; i < e.data; i++) {
      const r = JSON.parse(spike(crypto.getRandomValues(new Uint8Array(64))));
      if (i > 0) delete r.raw;
      postMessage(JSON.stringify({ run: i, ua: navigator.userAgent, ...r }));
    }
    postMessage('{"done":true}');
  } catch (err) {
    postMessage(JSON.stringify({ error: String(err) }));
  }
};
