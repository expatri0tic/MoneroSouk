# MoneroSouk fee addresses

Protocol fee: **100 bps (1.00%)**, taker pays, 0% maker; mandatory on every matched trade. Disputed trades route that same full 100 bps directly to the arbiter fee address.

## Active Mainnet Beta (v0.2.0-beta.3+, net=0)

```
85EV6M5kTmkBpaSctZuGVcZ429VcJvgvAYsMaVchp4PLZTSxPF8VXir1QjcuwPWp8Y74vVtQH9h4bLQUWef2dQJsCXxLM4f
```

Source of truth: `client/lib/protocol.mjs` → `MAINNET_FEE_ADDRESS`,
`PROTOCOL_FEE_ADDRESS` (`PROTOCOL_FEE_ADDRESS = MAINNET_FEE_ADDRESS`).

## Historical: Stagenet fee address (v0.1.0-beta.1, net=1)

```
54SYHiF6rYd6ZxrxBFzobgXRVWeMvwCXvdPREvGNb6X5N5LrYdBM2mSJhzPo9SR2VzXPJPRv1wBsu8AbZFAfc8wQNqC78Et
```

Kept in `client/lib/protocol.mjs` as `STAGENET_FEE_ADDRESS` only for legacy tests and
historical reference. It is not active for Mainnet Beta.
