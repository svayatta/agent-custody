# Tested builds

An agent's behaviour comes from its build: the model, the model's parameters, and files such as the system prompt and the tool list. Change one sentence of the prompt and it is another agent, which no test has seen. With `testedBuilds`, the gateway lets an agent call the tools you name only when the build in its grant has passed its test suite.

Three parties take part, and each signs its own part:

| Who | Does what | Signs with |
|---|---|---|
| The evaluator, for example a CI job | runs the test suite against the build and signs the result | the evaluator's key |
| The principal | names the build in the agent's grant | the principal's key |
| The gateway | refuses a protected tool unless a trusted, passing result for that build is in force, and puts the result in the receipt | the gateway's key |

## Set it up

**1. Describe the build.** Put a manifest beside the files that define the agent:

```json
{
  "version": "0.1",
  "model": "model-a-2026-10-01",
  "parameters": { "temperature": 0 },
  "files": ["prompt.md", "tools.json"]
}
```

`files` are paths inside the manifest's directory. `agent-custody build fingerprint build.json` prints the build's fingerprint: one sha256 over the model, the parameters, and the name and digest of each file. The order of the files and the layout of the manifest do not change it. Anything else does, down to one character of the prompt.

List everything that decides how the agent behaves. A file that is not listed can change without changing the fingerprint. Name a fixed version of the model: a name that the provider points at newer versions keeps the same fingerprint when the model behind it changes.

**2. Test it and sign the result.** Run your test suite, then:

```bash
agent-custody keygen --dir keys --name evaluator
agent-custody build attest --manifest build.json --suite refunds.yaml --results results.json --key keys/evaluator.key --dir builds
```

`--results` is the JSON output of promptfoo (`promptfoo eval -o results.json`), or `{ "passed": 12, "failed": 0 }` from any other tool. A test that could not run counts as failed. The signed result goes to `builds/<fingerprint>.json` and holds for 30 days, or for `--ttl-hours`. agent-custody does not run the tests: it signs the counts it is given.

A failing result is signed and written too, and the command exits 1. It takes the place of an earlier pass, so a build that fails a later run loses its access at once.

**3. Name the build in the grant.**

```bash
agent-custody grant --key keys/principal.key --principal user_456 --agent support-agent --scopes customer.lookup,stripe.refund --build build.json --out grant.json
```

The agent cannot claim another build, because the principal signs the grant.

**4. Protect the tools.** In the gateway's config:

```json
  "testedBuilds": { "tools": ["stripe.refund"], "evaluatorKeys": ["keys/evaluator.pub"], "dir": "builds" }
```

`"*"` in `tools` protects every tool. The gateway reads the result on every call, so a new one needs no restart. A tool name that no upstream offers stops the gateway at start.

## What is refused

A refused call gets an error that says `tested build required:` and why, and a signed receipt with the same reason. Nothing goes upstream. Observe mode refuses it too. A protected tool is refused when:

- the grant names no build, or the session was opened with an access token, which cannot name one
- the grant is delegated: the principal signs only the first agent's build, and an agent that delegates would choose the one it names
- the build has no result, or its result cannot be read
- no key in `evaluatorKeys` signed the result
- the result is for another build, has a failed test, has no test at all, is not yet valid, or has expired

The check runs after the rate limits and before the approval check, the facts, and the policy, so nobody is asked to approve a call by an untested build. It runs again just before the call is forwarded. A call that waited for an approver while its result expired, or while a later run failed, is `withheld`, and its approval is not consumed.

## The receipt

A call to a protected tool carries `build`: the fingerprint, `status` (`tested` or `refused`), the reason for a refusal, and the evaluator's signed result. A capture rule does not withhold it, so keep anything private out of the suite's file name. Check it offline with the evaluator's public key:

```bash
agent-custody verify receipts/<id>.json --issuer-key keys/gateway.pub --principal-key keys/principal.pub --evaluator-key keys/evaluator.pub
```

Without `--evaluator-key`, a receipt of a tested build does not verify: the reader cannot confirm who signed the result. The checks are listed in [verification.md](verification.md#what-each-check-means).

## What it does not prove

**It proves which build was registered and tested. It does not prove what is running.** The gateway sees the agent's calls, not its prompt or its model. Someone who holds a grant for a tested build and runs another prompt under it is not caught here. Issue the grant from the pipeline that deploys the agent, from the same files, and give it a short life.

- **The evaluator's word.** The signature covers the counts that the evaluator gave. Whether the suite was a good one, and whether it ran against this build, rests on whoever holds the evaluator's key. Keep it where the people who write the agent cannot use it.
- **Who can write to `dir`.** They cannot forge a pass, but they can delete a result, which refuses the build's calls, or put back an older pass that has not expired. Limit who can write there, and keep `--ttl-hours` short.

The whole path runs offline in [tutorial 76](../examples/76-tested-builds.ts).
