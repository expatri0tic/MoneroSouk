# MoneroSouk fee addresses

Protocol fee: **50 bps (0.50%)**, taker pays, 0% maker; mandatory on every matched trade.

## Active beta (stagenet, net=1)

```
54SYHiF6rYd6ZxrxBFzobgXRVWeMvwCXvdPREvGNb6X5N5LrYdBM2mSJhzPo9SR2VzXPJPRv1wBsu8AbZFAfc8wQNqC78Et
```

Source of truth: `client/lib/protocol.mjs` → `STAGENET_FEE_ADDRESS`,
`PROTOCOL_FEE_ADDRESS`.

## Reserved for mainnet go-live (net=0)

```
85EV6M5kTmkBpaSctZuGVcZ429VcJvgvAYsMaVchp4PLZTSxPF8VXir1QjcuwPWp8Y74vVtQH9h4bLQUWef2dQJsCXxLM4f
```

Source of truth: `client/lib/protocol.mjs` → `MAINNET_FEE_ADDRESS`.

Mainnet switch requires: change `PROTOCOL_FEE_ADDRESS` to `MAINNET_FEE_ADDRESS`,
switch app network/build to mainnet, rebuild wasm, and reopen audit.
