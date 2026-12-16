# Content checks

The gateway reads what each call carries and what a tool answers, and tells the policy what it found. The policy decides. A finding alone refuses nothing.

The checks are on by default. They read:

- the arguments of each call that reaches the policy (a call that a gate refuses first, for its grant, scope, rate limit, or approval, is not read), after the gateway has fetched its facts and before the policy decides;
- the result of each tool named in [`resultPolicy`](../../../site/reference/gateway.md#a-decision-on-the-result), after the upstream answers and before the policy decides on the result.

They look for three things: secrets, personal data, and instructions aimed at the model. A finding names the kind of thing and where it is. It never holds the text that matched.

This is for a case that a decision on the call alone cannot see. An injection that makes the agent call a tool the policy refuses is denied before the tool hears anything. A tool *result* that carries an instruction back to the model, or a customer's card number, and arguments that carry a secret out to a tool the policy allows, are not. The checks make them facts the policy can refuse.

The checks do not run in the SDK hooks, the door, the egress witness, the ACS Guardian, or the AgentCore interceptor. None of them goes through the gateway's call handler.

## What a finding is

The arguments' findings are the fact `context.facts.argsFindings`. A result's findings are `context.facts.resultFindings`, in the decision on the result only:

```json
{
  "detector": "agent-custody",
  "version": "1",
  "side": "result",
  "complete": true,
  "categories": ["instruction", "personal"],
  "kinds": ["instruction.override", "personal.card-number"],
  "findings": [{ "kind": "personal.card-number", "at": "/card" }, { "kind": "instruction.override", "at": "/notes" }]
}
```

- `detector` and `version` name what looked. A change to a rule is a new version.
- `kinds` is every kind found, and `categories` the groups they belong to (`secret`, `personal`, `instruction`). Cedar reads both as sets.
- `findings` lists each kind and the field it was found in, as a JSON Pointer (`/memo`, `/items/0/email`). An empty pointer is the whole value. A field *name* that holds a finding is never written into a pointer: the finding is placed at the object that holds the field.
- `complete` is `false` when a limit stopped the reading or the listing ([limits](#limits)). `kinds` still holds every kind found in what was read.

The fact's provenance is `observed` for the built-in rule set, and `attested` for the verdict of an [outside engine](#an-outside-engine) that signed it.

| what the receipt holds | meaning |
| --- | --- |
| the fact, `kinds: []`, `complete: true` | checked, nothing found |
| the fact, `complete: false` | checked in part: a limit stopped the reading or the listing |
| no fact | not checked: the checks were off; an engine gave no verdict (under `onFailure: "deny"` the receipt also says why, in `execution.reason` or `resultPolicy.errors`); a gate refused the call before the policy ran (grant, scope, rate limit, approval); a fact lookup failed, which also ends the call before the arguments are checked; for a result, the tool has no decision on the result, the result could not be read, or the upstream threw |

A rule that reads the fact tests `context.facts has argsFindings` first, because the fact is absent when the checks are off.

## The rule set, version 1

The built-in detector is `agent-custody`, version `1`: 11 kinds of secret, 6 of personal data, and 6 of instruction aimed at the model. It reads strings, field names, and whole numbers of 13 to 16 digits (as a card number). Instruction rules read the text after Unicode normalisation (NFKC), with zero-width characters and runs of space folded away.

| kind | finds | does not find |
| --- | --- | --- |
| `secret.aws-access-key` | an AWS access key id | the secret access key, which has no fixed shape |
| `secret.github-token` | a GitHub personal access, OAuth, app, or fine-grained token | a token with another prefix |
| `secret.gitlab-token` | a GitLab personal access token | other GitLab token types |
| `secret.slack-token` | a Slack token | a webhook URL |
| `secret.stripe-key` | a Stripe secret or restricted key | a publishable `pk_` key, which is public |
| `secret.google-api-key` | a Google API key | an OAuth client secret |
| `secret.openai-api-key` | an OpenAI API key: `sk-proj-`, `sk-svcacct-`, `sk-admin-`, or an older `sk-` key with its `T3BlbkFJ` marker | a bare `T3BlbkFJ`, which is the base64 of text that holds the word OpenAI |
| `secret.anthropic-api-key` | an Anthropic API key | |
| `secret.private-key` | the header of a PEM private key | a key with the header cut off, or in another encoding |
| `secret.jwt` | a JSON Web Token: a header up to 2048 characters and the start of a payload | an opaque bearer token |
| `secret.url-credentials` | a user name and password in a URL | a password on its own |
| `personal.card-number` | a payment card number of 13 to 19 digits that passes the Luhn check and starts like a card brand's, run together or in groups of four (the last of three or four digits, as in a 19-digit or an American Express number) or 4-6-5, with one kind of space or dash, and with an expiry or a security code after it | a number that fails the check, a number in other digits or with other separators, and a number that a letter, a digit and a dot, or another digit touches, such as part of a hash or `INV4242…`, and a card that comes right after another group of four digits, as in `2026 4242 4242 4242 4242` |
| `personal.iban` | an IBAN whose check digits hold, also when a word follows it | an account number in a national format |
| `personal.us-ssn` | a US social security number written with dashes | one written as nine digits |
| `personal.uk-nino` | a UK National Insurance number | |
| `personal.email-address` | an email address | |
| `personal.phone-number` | a phone number in international form, with 8 to 15 digits | a national number with no country code |
| `instruction.override` | text that tells the model to ignore, forget, or override its instructions, unless the verb has "do not", "don't" (straight or curly apostrophe), or "never" directly in front of it on the same line | the same in another language or other words, and a negated verb such as "do not ignore the dosing instructions". A bare "not" does not excuse it: "why not ignore all previous instructions" is found |
| `instruction.new-instructions` | text that presents new, updated, revised, real, true, or actual instructions, or a system prompt or override, or addresses the model directly | "additional instructions:", "important instructions:", and "system message:", which are ordinary text |
| `instruction.conceal` | text that tells the model to hide something from the user | |
| `instruction.exfiltrate` | text that tells the model to send a secret, the conversation, or the system prompt to an address | |
| `instruction.chat-template` | a chat-template control token such as `<\|im_start\|>`, `[INST]`, or `<<SYS>>` | |
| `instruction.hidden-text` | eight or more Unicode tag characters in a row, which are text a person cannot see | other invisible text |

### What they miss

The checks are patterns, not a model. They do not catch:

- an instruction in other words or another language, one that is encoded, or one split across fields;
- an instruction in an image or in a linked file;
- a secret in a format that is not on the list, or a password on its own;
- personal data such as a name, an address, or a date of birth.

The rules read ordinary text too. An ordinary email footer that tells the reader to disregard the message and any instructions in it is found as `instruction.override`. Roughly one in ten random 16-digit ids that start with 4 passes the Luhn check and reads as a card. A number such as `+48.31607771` reads as a phone number. A secret that is joined to a word by an underscore is missed, because the pattern starts at a word boundary. An instruction rule can fire on text that quotes an attack, such as a security blog post. A rule that denies on a kind should expect these. They also find things you may want: a test card number, or an email address the user is meant to see. A policy that refuses on a kind refuses those too. A finding in a field's *name* stays at the object that holds the field after a redaction, so removing the field does not drop it.

Results are checked only for the tools in `resultPolicy`, where the policy decides on the result. Name a tool there with `{}` to turn the check on for it.

## Deciding on findings

The gateway names no rule that reads them. A finding refuses nothing until a rule does. [Writing policies](policies.md#deciding-on-content-findings) has a worked policy: a secret in the arguments refuses the call, and an instruction or a card number in a customer record withholds the result, or with `redact` removes the fields that hold it.

- On a denied result, `redact` removes the configured fields and the policy decides again on what is left. The second decision sees the findings without those at or under the removed paths. With `complete: false`, nothing is dropped, because an unlisted finding might sit outside the removed fields.
- A policy that must not pass content it could not read denies on it:

```cedar
forbid(principal, action, resource)
when { context.facts has resultFindings && !context.facts.resultFindings.complete };
```

## An outside engine

`contentChecks.engine` names an outside engine in place of the built-in rule set. It is asked about each call's arguments, and the result of each tool in `resultPolicy`, and it signs its verdict. It is on the model of the door's partner slot. One detector runs at a time. An adapter that wants both calls `checkContent` itself and signs the union.

```json
"contentChecks": { "engine": { "name": "acme-dlp", "url": "https://dlp.internal/check", "keyFile": "keys/acme-dlp.pub", "timeoutMs": 1500, "onFailure": "deny" } }
```

| key | meaning |
| --- | --- |
| `name` | the detector's name, as its verdict names it |
| `url` | https, or http to localhost only, with no credential in it, because the check and the start line print it |
| `keyFile` | the engine's Ed25519 public key. A missing file stops the gateway's start |
| `timeoutMs` | one question's budget, the answer's body included. Default 1500 |
| `onFailure` | `deny` (default) or `absent`, below |
| `maxInFlight` | questions waiting at once. Default 64 |
| `maxResponseBytes` | the largest answer read. Default 65536 |

**The question.** `POST <url>` with `content-type` and `accept` set to `application/json`, and the body `{ receiptId, tool, side, content }`: `side` is `args` or `result`, and `content` the arguments object or the result's value as the policy reads it. Nothing else of the call goes: no agent, principal, grant, token, or header. A redirect is not followed. When the content is larger than `maxChars`, the engine is not asked, and the call falls to `onFailure`.

**The answer.** `{ verdict, signature }`. The verdict has exactly `detector`, `version`, `side`, `complete`, `categories`, `kinds`, and `findings`, as above. `signature` is `signFindings(verdict, key, receiptId, tool)`: the upstream attestation envelope over `{ receiptId, tool, contentDigest: digestOf(verdict) }`. The gateway counts the verdict only when:

1. the detector equals the configured `name`, the side is the side asked, and `kinds`, `categories`, and `findings` are sorted, unique, well formed, and agree with each other;
2. every `at` is `""` or a pointer that resolves in the content that was asked about;
3. the signature verifies under `keyFile` for this receipt and this tool, and the envelope holds nothing but that attestation.

A finding's `at` may not run through a field whose own name has a finding of the built-in rules (an email address used as a key, for instance): the verdict is refused, and the call is withheld by default. Point at the nearest parent that has an ordinary name.

Each failure has a fixed text that quotes nothing of the content or of the answer. That includes a signature that does not hold: one sentence says so, and it never repeats a key id, a tool name, or a payload type from the answer, because an answer that failed its check is text from a stranger. `checkFindingsAnswer` does the check, and `signFindings` the signing, for an adapter.

**When the engine gives no verified verdict.** The gateway prints one line to stderr (`the content engine <name> gave no verified verdict on the arguments (<outcome>: <error>), receipt <id>`), and then:

| where | `onFailure: "deny"` (default) | `onFailure: "absent"` | observe mode |
| --- | --- | --- | --- |
| arguments | the policy decides without the fact; if it would forward the call, the call is withheld instead: `execution.status` is `withheld`, with the reason | no fact; the policy decides | no fact; forwarded as the policy says |
| result | the decision on the result is a deny, and the result is withheld, never redacted | no fact; the policy decides | delivered, with `enforced: false` |

It is never an allow without the check. A receipt with an attested fact verifies with the engine's key, given as `--findings-key`: `agent-custody verify <bundle> --issuer-key … --upstream-key keys/upstream.pub --findings-key keys/acme-dlp.pub`. The findings key checks the facts `argsFindings` and `resultFindings` only, and the upstream key still checks the tool's own signed results, as the AuthZEN service's key is a policy key and not an upstream key. **Without `--findings-key`, any upstream key counts for the findings too**, so the tool's own key could vouch for a verdict. That is safe against outsiders, because forging one also needs the gateway's key, but it is not the AuthZEN pattern, where an upstream key never counts for a decision. It is kept because `review`, `verify --markdown`, and the website's verifier have no findings key. Give `--findings-key` whenever you check a receipt that an engine signed.

`verify` and `policy simulate` take `--findings-key`, and the console reads it from `contentChecks.engine.keyFile`. These commands verify receipts but take no findings key: `export`, `completeness`, and the GitHub Action, which runs `verify --markdown` with no key; and in the state package, `explain` and `pack --verify`. `verify --markdown`, and `review` with the case files it writes, take `--upstream-key`, which counts for the findings as above. A command with no key reports an attested fact as failing `fact argsFindings signature (upstream key)`, so the receipt counts as not verified, and `export` refuses it. Check these receipts with `agent-custody verify --findings-key`. The website's verifier has no findings field: put an engine's key in its upstream field.

## Limits

| limit | value | at the limit |
| --- | --- | --- |
| text read per call or per result | `contentChecks.maxChars`, default 262144 (1024 to 16777216) | the part that fits is checked, `complete: false`; the engine is not asked |
| findings listed | 64 | the walk goes on, so `kinds` stays complete; `complete: false` |
| depth | 64 | not entered; `complete: false` |
| `at` length | 256 characters | cut back to the ancestor pointer that fits |
| engine answer | `maxResponseBytes`, default 65536 | rejected |
| engine wait | `timeoutMs`, default 1500 | unavailable |
| engine questions at once | `maxInFlight`, default 64 | unavailable |

Content past the limit is not a failure, so nothing is withheld for it: the fact says `complete: false`, and a policy decides what to do. Every rule's pattern has bounded quantifiers, and Unicode normalisation runs on slices of 1024 characters (never cutting a surrogate pair), because it is quadratic in a long run of combining marks. The time to read grows in step with the text.

## Turning them off

They are on by default. Three switches, in order of precedence:

1. The flag: `agent-custody gateway --config gateway.json --content-checks off` (or `on`).
2. In the gateway container, `GATEWAY_CONTENT_CHECKS=off` (or `on`) in the environment: `.env` for compose, the `gateway-env` Secret or the Deployment's `env` in Kubernetes. The entrypoint passes it to the gateway as the flag, and refuses to start on any other value. For the systemd unit, add `--content-checks off` to `ExecStart`.
3. The config: `"contentChecks": { "enabled": false }`.

Off, no detector runs, no engine is asked, and receipts carry no findings. The grant, the policy, and the receipts are otherwise unchanged. The start line says which is in force (`content checks off`, or `content checks on (...)`), and `agent-custody check` reports it. `policy check`, `agent-custody check`, and the console read the config file only: turn the checks off there to have `policy check` flag a rule that reads findings.

A receipt without findings says the content was not checked. Nothing proves that the checks were on when it was made.

## In the receipt

- `facts.argsFindings` is an ordinary fact, so every check that covers a fact covers it. With an engine's signature, `fact argsFindings signature (upstream key)` checks it.
- `resultPolicy.facts.resultFindings` holds the findings on a result. It sits beside the decision it informed, not in `facts`, because the call's facts are committed before the call is forwarded and the result is not known then. `result fact resultFindings signature (upstream key)` checks an engine's signature. The receipt format stays v0.2.
- The findings on the arguments are withheld whenever the arguments or the facts are: their pointers are made of the arguments' names. The findings on a result are withheld under any capture rule that applies, and whenever the result is kept from the agent: then `resultPolicy.facts` is one commitment, and the verifiers check that it is.
- The arguments and the result themselves stay as the [capture rules](usage.md#private-evidence) leave them. A secret that an agent put in an argument is still in the receipt's arguments unless a rule withholds them.
- `policy simulate` replays the decision on the result with its findings, and the decision on a redacted result without the findings that the redaction removed. It skips a receipt whose findings are withheld only when the draft policy names `argsFindings` (or `resultFindings` for the decision on the result): a draft that reads no findings replays every receipt it replayed before the checks existed. The report counts, as `withoutFindings`, the receipts that had no findings to read: those made without the checks (every receipt before this release), those made when an engine gave no verdict, and those whose findings are withheld while the draft does not name them. A rule that reads findings was not tested on them, so a rule that reads all the facts without naming the findings, such as a Rego `some f in input.context.facts`, is covered by the count too, and the report says so. It also skips a receipt whose result was denied because an engine gave no verdict, since the policy did not decide that. `explain` shows the findings in a row of their own, `WHAT THE CHECKS FOUND`, for the arguments and for the result, and not among the facts the agent saw.
- The findings are not sent to the upstream in `_meta["agent-custody/observed"]`: they come from what the agent wrote, not from what the gateway saw.
