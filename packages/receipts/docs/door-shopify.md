# The door as a Shopify app

> For a Shopify store that lets agents place orders and ask for refunds. How the door works is in [the door](door.md). The server, its policy, and its smoke test are in [deploy/door/shopify](../../../deploy/door/shopify/README.md).

Shopify hosts the storefront, so no proxy can stand in front of it. A Shopify app is a server that you run. So the app runs the [in-process door](door-middleware.md) in front of two routes that an agent calls. The door decides each request first. The route runs only for a request that the policy allows. Each decision, allowed or refused, gets a door receipt.

The server serves one store for each process. It is `node:http` with no framework.

## What it protects

| route | what it does | Shopify call |
| --- | --- | --- |
| `POST /orders` | makes a draft order for the buyer. The body is `{ "lines": [{ "variant_id", "quantity" }], "email" }`. The answer has the draft order id, the total in minor units, and the `invoice_url`. The total is in the shop's currency (the answer names it), not in the presentment currency of the buyer | `draftOrderCreate` |
| `POST /refunds` | refunds part of an order. The body is `{ "order_id", "amount", "reason" }`. `amount` is an integer in minor units. The request needs an `Idempotency-Key` header | `refundCreate` |

An order moves no money. The draft order has two tags: `agent-custody`, and the tag of the agent that placed it, `agent-custody-` followed by the first 24 hex characters of the sha256 of the agent's did:key. Its note says `agent-custody receipt <receipt id>`, so the store's own record points to the receipt. The buyer pays at the Shopify checkout through the `invoice_url`. The app never completes a draft order.

A refund reads the order's successful `SALE` or `CAPTURE` transaction. It then calls `refundCreate` with a `REFUND` transaction on that parent, with its gateway and its currency. The app converts the minor units to Shopify's decimal string with the ISO 4217 exponent of the currency, from a fixed table in `server.ts`: 1999 USD is `19.99`, 500 JPY is `500`, and 5000 RSD is `50.00`. The app does not use `Intl.NumberFormat`: it gives the display digits of CLDR, which are 0 for RSD and IQD, and which change with the ICU version. A currency that is not in the table gets 422, and the app calls no mutation.

A refund is only for an order that the agent placed. The order must have the agent's tag, which the draft order gave it. A refund of another order gets 403. To let an agent refund an order that it did not place, add its tag to the order in Shopify. The tag is in the draft order that the agent made.

## The policy

`deploy/door/shopify/policy.cedar` is the default policy.

| route | admits | refuses |
| --- | --- | --- |
| `order` | a `verified` agent whose registry passport verified, and that is on the store's `agents` admission list | everything else |
| `refund` | the same agent, when `0 < amount <= 50000` | everything else, and each amount outside the limit |

A signature with no passport is not enough: anyone can make a key. The passport says who the agent is and who owns it. The admission list says that this store accepts it. The list is `deploy/door/shopify/admission.json`. The door reads it again when it changes. To admit an agent, add its registry entry:

```json
{ "lists": { "agents": [{ "registry": "https://app.agent-custody.dev/", "agentId": "agt_..." }] } }
```

Change the limit in `policy.cedar`. The limit is in minor units, so 50000 is 500.00 in a currency with two decimals.

`door.json` binds the registry key to its registry, `{ "key": "keys/registry.pub", "registry": "https://app.agent-custody.dev/" }`, as [agent registry](agent-registry.md) recommends. A passport from another registry name does not verify with that key. If you use another registry, change `registry` to its URL.

`start.ts` refuses a `door.json` with `"mode": "observe"`. In observe mode, the door passes a denied request to the app, and the app has no checks of its own, so a refund over the limit would run.

## The idempotency key

A refund moves money, and an agent may retry. So the app needs an `Idempotency-Key` header (1 to 128 printable characters) and refuses a refund without one.

The app sends `refundCreate` with Shopify's `@idempotent(key: ...)` directive. Shopify requires it for this mutation. The app takes the sha256 hex of the agent and the header, `sha256(agent|key)`, and gives Shopify its first 32 characters in the form of a UUID, as a literal on the `refundCreate` field. So Shopify makes one refund for each key, and one agent cannot read or block the key of another agent.

The app knows the agent from the keyid of the request's Web Bot Auth signature. The door gives the app no subject: it passes only the receipt id and the class. It keeps `Signature-Input`, and the door has checked that signature. Both routes admit only a `verified` arrival, so the keyid is the did:key of the agent that holds the passport. The door checks only the first label that has the tag `web-bot-auth`. So the app refuses a request whose `Signature-Input` has no keyid or more than one: a second label could name another agent.

The app keeps a record in `data/idempotency.json`.

1. The app reads the order's sale or capture. If this read fails, the app writes nothing.
2. It writes the key as `pending`, with the note of the refund, and calls Shopify.
3. It writes the answer as `done` after the call.
4. A retry with a `done` key gets the stored answer. No second refund is made.
5. A retry with a `pending` key, after a failure that left the result unknown or after a restart of the app, sends the same mutation with the same Shopify key. The note is the note of the first try, with its receipt id, so the input is the same. Shopify then returns the first refund or makes it once.
6. A retry with a key that was used for another order, amount, or reason gets 422. The order id counts in its `gid://shopify/Order/...` form.
7. A request gets 409 while another request with the same key is in flight in this process, and while any other refund of the same order is in flight.

If Shopify refuses the refund (`userErrors`, or a 4xx), Shopify did nothing, so the app frees the key. It frees only a key that this request wrote. A `pending` key from an earlier request, whose result is unknown, stays until a retry gets a refund id. If Shopify answers with a refund id, the refund happened and the key is `done`, even when the answer also has errors. If the app then cannot write the record (a full disk, for example), the agent still gets 201 with the refund, and the error goes to the log of the server. The record on disk stays `pending`, so a retry after a restart sends the same Shopify key.

At start, the app drops each `done` key that is older than 90 days. A `pending` key stays, because its result is unknown. So an agent must not retry a key after 90 days. The app writes the whole record twice for each refund. That is enough for the refunds of one store.

If the result of the call is unknown (a 5xx, a timeout, an answer that is not JSON), the agent gets 504 with `{ "error", "outcome_unknown": true, "retry": "same Idempotency-Key" }`. The agent must retry with the same key. The receipt of that try says `failed` with status 504, because the door records each answer of 500 or more as `failed`.

## What a receipt records

- The decision, the policy digest, and the arrival: the class, the passport (the registry, the agent id, the owner), and the admission lists. The receipt has `issuer.framework: "node-middleware"`.
- For a refund, the arguments in clear: the order id, the amount, and the reason. For an order, the arguments are withheld, because they hold the buyer's email.
- The outcome that the agent saw: the HTTP status of the answer, its content type, its size, and its digest. A Shopify `userErrors` value is a 422. A refusal from Shopify (a 4xx, or an error with no data) and a failed order lookup are a 502. A refund whose result is unknown is a 504. The door records a 502 and a 504 as `failed`. The app gives the agent no text of its own errors: the detail goes to the log of the server.

`agent-custody verify` and `verifyBundle` accept each receipt.

## What the app keeps

The app keeps its files in `data/`: the door's key, the receipts in `data/receipts/`, the log `data/log.jsonl`, and the refund keys in `data/idempotency.json`. The app deletes no receipt and no line of the log: they are the evidence, and the log is a chain. They grow by about one receipt (a few kilobytes) for each request. Archive old receipts yourself, and download a receipt that you must keep before you delete it. Keep the log whole.

## Install on a development store

You need Node 22.18 or later, which strips types by default. The published package `@agent-custody/receipts` 0.16.14 has the `./door` export (checked with `npm view`).

1. In the [Shopify Dev Dashboard](https://dev.shopify.com/dashboard), create an app. Give it the scopes `write_draft_orders`, `read_orders`, and `write_orders`. An order that is older than 60 days needs `read_all_orders` too, or the refund route cannot read it.
2. Create a development store, and install the app on it.
3. Get the credentials. Use the client id and the client secret of the app (**Settings** in the Dev Dashboard) as `SHOPIFY_CLIENT_ID` and `SHOPIFY_CLIENT_SECRET`. The app asks for a token with the client-credentials grant (form-encoded) and keeps it until it expires, about 24 hours. On a 401 it drops the token and sends the call again once. The grant works only when the app and the store belong to the same Shopify organization.

   `SHOPIFY_ADMIN_TOKEN` (`shpat_...`) is for a legacy custom app only. Since 2026-01-01 nobody can create a custom app in the Shopify admin, so a new store has no such token.
4. In `deploy/door/shopify`, run `npm install`.
5. Make the door's key, and put the public key of your agent registry in `keys/registry.pub`. If your registry is not `https://app.agent-custody.dev/`, change `trustedRegistryKeys[0].registry` in `door.json` to its URL:

   ```bash
   npx agent-custody keygen --dir data/keys --name door
   ```

6. In `door.json`, set `webBotAuth.authorities` to the host name that agents use for the app, with the port when it is not 443. A signature must cover that `@authority`.
7. Add the agent to `admission.json`.
8. Run it:

   ```bash
   SHOPIFY_SHOP=your-store.myshopify.com SHOPIFY_CLIENT_ID=... SHOPIFY_CLIENT_SECRET=... node start.ts
   ```

`SHOPIFY_SHOP` is the `x.myshopify.com` domain. `PORT` (default 8790) and `HOST` (default `127.0.0.1`) set the address. Put your own TLS in front of it. The app pins one Admin API version, `API_VERSION` in `server.ts`. `SHOPIFY_BASE_URL` replaces `https://$SHOPIFY_SHOP`. The tests use it to reach a stand-in. It skips the check of the `myshopify.com` domain and accepts plain http, so do not set it in production.

Secrets come from the environment only. No file in the repository holds a token.

### Smoke test

`smoke.ts` runs by hand against the development store. CI does not run it, because it needs a real store. Set `SHOPIFY_SHOP`, the credentials, and `SMOKE_VARIANT_ID` (the id of a variant of the store), then run `node deploy/door/shopify/smoke.ts` from the repository root. It makes a registry key, a passport, and an agent. It starts the server, places one order as the agent, and shows that an agent with no passport gets 403. With `SMOKE_REFUND=1`, it also completes the draft order as paid (`draftOrderComplete`), which makes an order with the agent's tag. It then refunds 1 minor unit of that order twice with one key, and checks that both answers are the same refund. Look in the store for one refund. The script then verifies each receipt. It leaves one draft order in the store, and with `SMOKE_REFUND=1` one order.

## Limits

- **One store for each process.** There is no multi-store OAuth and no App Store listing.
- **One process.** The in-flight locks are in the memory of one process, and the record is one file. Two processes on one data directory do not see each other's in-flight refunds. Shopify still makes one refund for each key.
- **No cumulative cap.** The refund limit applies to each call. An agent can refund only an order that it placed, but nothing limits the sum of its refunds of one order, except what Shopify allows for the order (the amount that was paid).
- **No app proxy.** The app does not serve the `/apps/...` path on the storefront domain. Agents call the app at its own address.
- **No completeness check.** The app has no webhooks. It cannot tell you about an order or a refund that someone made in Shopify without the door.
- **The `Idempotency-Key` header is not a signed component.** The door does not require the signature to cover it. An agent can cover it.
- **No idempotency for an order.** A retry of `POST /orders` makes a second draft order. A draft order moves no money.
- **The reason is in clear in the receipt.** The refund's receipt records its arguments in clear, and the free-text `reason` is one of them. Do not put personal data in it.
- **The receipt records the decision and the answer, not the Shopify state.** The note on the draft order is the link back.
- **The framework label is `node-middleware`.** The in-process door has no option for another label.

## What was checked, and how

- `test/door-shopify.test.ts` runs the server with the shipped policy and config, and a stand-in Shopify Admin API on loopback that records each mutation. It checks the admitted order and its tags and receipt, the refusal of an agent with no passport and of an agent that is not on the list (and no call to Shopify), the refund limit, the refund of an order that the agent did not place, a `Signature-Input` with two keyids, the ISO 4217 decimal amount (USD, JPY, KWD, RSD, IQD) and an unknown currency, the idempotency key (one `refundCreate`, the same input on a retry, a changed reason, 409 while pending, a pending key that a failed retry keeps, a missing key), a record that cannot be written after the refund, and the `userErrors` and 500 answers.
- Facts about Shopify that the code follows (checked against shopify.dev on 2026-11-25, not against a store): 2026-10 is the latest stable Admin API version, `refundCreate` requires `@idempotent`, the token request is form-encoded, a transaction's `gateway` may be null, and `RefundInput.currency` is the presentment currency.
- Not checked: that a completed draft order keeps its tags on the order (the smoke test with `SMOKE_REFUND=1` checks it), a real Shopify store, the GraphQL shapes against Shopify's own schema, the client-credentials grant against Shopify, and an agent that calls through the public internet.
