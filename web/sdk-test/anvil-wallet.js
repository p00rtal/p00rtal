// A test wallet for the headless gate (roadmap C4). Stage: local testing.
//
// Announces one anvil dev account as an EIP-6963 wallet. It answers only what the page asks a
// wallet (accounts, chain id, eth_signTypedData_v4, and eth_sendTransaction for the web app's cancel), and anvil signs with the dev account's key,
// the way a browser wallet signs with its own: the page never sees the key and goes through the
// same EIP-6963 discovery and EIP-1193 `request` calls as with a real wallet. Loaded only with
// ?testwallet=anvil; never part of the web app.
export function announceAnvilWallet(rpc, account) {
  const provider = {
    async request({ method, params = [] }) {
      switch (method) {
        case 'eth_requestAccounts':
        case 'eth_accounts':
          return [account.toLowerCase()]; // lowercase, as many wallets answer
        case 'eth_chainId':
          return rpc('eth_chainId');
        case 'eth_signTypedData_v4':
          if (String(params[0]).toLowerCase() !== account.toLowerCase()) throw new Error('test wallet: not this account');
          if (typeof params[1] !== 'string') throw new Error('test wallet: typed data must be a JSON string');
          return rpc('eth_signTypedData_v4', [account, params[1]]);
        case 'eth_sendTransaction': // the web app's cancel (web/app); anvil sends from the unlocked dev account
          if (String(params[0] && params[0].from).toLowerCase() !== account.toLowerCase()) throw new Error('test wallet: not this account');
          return rpc('eth_sendTransaction', [{ ...params[0], from: account }]);
        default:
          throw Object.assign(new Error(`test wallet: ${method} is not supported`), { code: 4200 });
      }
    },
  };
  const info = Object.freeze({ uuid: crypto.randomUUID(), name: 'anvil dev account (test wallet)', icon: 'data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22/%3E', rdns: 'local.p00rtal.test-wallet' });
  const detail = Object.freeze({ info, provider });
  const announce = () => window.dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail }));
  window.addEventListener('eip6963:requestProvider', announce);
  announce();
}
