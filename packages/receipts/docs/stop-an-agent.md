# Stop an agent

When an agent misbehaves, stop it at the gateway with one command:

```bash
agent-custody stop --config gateway.json --agent support-agent --reason "repeated refunds to one account"
```

The gateway refuses the agent's next call, and every one after it, until you lift the stop:

```bash
agent-custody resume --config gateway.json --agent support-agent --reason "the refunds were a test"
```

`--all` in place of `--agent` stops every agent at that gateway. `agent-custody stop --list --config gateway.json` shows the stops in force. The [console](console.md) has the same actions, in its Grants tab. There is nothing to set up, and the gateway needs no restart.

In the gateway container, run it where the gateway runs:

```bash
docker compose exec gateway agent-custody stop --config /config/gateway.json --agent support-agent --reason "repeated refunds to one account"
```

## What it reaches

- **Everything the agent holds:** each of its grants, and each of its OAuth access tokens, which `agent-custody revoke` cannot end. An agent with an access token has the id `oauth:<client_id>`.
- **The agents it delegated to.** A stop counts for any agent in the chain of a grant. You can also stop an agent lower in the chain and leave the one above it at work.
- **Calls under way.** The gateway checks again just before it forwards a call. A call that waits for a fact, an approver, or the log when you stop the agent is withheld.
- **Observe mode.** Observe mode suspends the policy and nothing else.

**The id has to be exactly the one in the agent's receipts** (`predicate.agent.id`). The gateway cannot tell a wrong id from an agent that has not called yet, so check that the calls stop, or use `--all`.

`resume` lifts the one stop you name. `resume --all` lifts the stop of every agent, and an agent that you also stopped by its id stays stopped.

## What it does not do

- **It does not end the agent's process,** and it does not undo a call that was already sent.
- **It does not stop a call that does not go through this gateway:** a call made with a credential of the agent's own, a call through another gateway, or one that the door, the AgentCore interceptor, the SDK, or the Claude Code hook handles. Gateways that do not share a receipts directory each need their own stop.
- **It does not end a grant for good.** To do that, [revoke](usage.md) it.

## The record

Each refused call has a signed receipt. It names the stop by its id: `agent "support-agent" was stopped by an operator (stop 97907205-…)`. Your reason is not in it, because the agent reads the refusal.

The stops are in `stopped-agents.jsonl` in the receipts directory, one line for each stop and each resume: when, who, which agent, and why. The gateway does not sign this file. `by` is the user name and host of the command. For the console it is `console@` and the address of the browser, not a person, because everyone who uses the console has the same token. Write in the reason who decided.

The file is the state as well as its history, so keep it. If it is deleted, every stop is lifted. If a line in it is damaged, the gateway refuses every call and prints the line's number, because the stop it cannot read may be the one that matters. `agent-custody check` reports both a damaged file and the stops in force.

An HTTP session stays open while its agent is stopped, so that each call the agent tries has a receipt, and the same session goes on after a resume. Listing the tools fails with the same text as a call.

The whole path runs offline in [tutorial 78](../examples/78-stop-an-agent.ts).
