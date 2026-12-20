# Tool checks

An agent's model reads a tool's description and input schema as it reads its prompt. The MCP server writes them, so the server can put instructions there, and it can change them after you reviewed it. The gateway checks these definitions in two ways when it starts:

- **The scan** is always on. It warns about what looks like an attack, and refuses nothing.
- **The pins** are off until you set `toolPins`. They hold each server to the definitions that a person reviewed. A tool that is new or changed is not offered, and a call to it is denied.

Both cover the tools of MCP servers and of A2A agents, whose descriptions quote the agent's own card. They leave out the tools whose text you wrote in the config: REST tools, and the tools of an MCP server that takes the caller's own credential.

## Pin the tools

**1. Name the file** in the gateway config:

```json
{ "toolPins": "tools.pins.json" }
```

**2. Read what the servers send.** The command starts the upstreams and shows each tool, what the scan found in it, and its state against the pins. With `--json` it also shows each definition in full:

```bash
agent-custody tools list --config gateway.json --json
```

**3. Write the pins**, and keep the file in version control, so that a later change shows as a diff:

```bash
agent-custody tools pin --config gateway.json
```

A tool with findings is left out, and the command exits 1. If you read its definition and accept it, name it: `agent-custody tools pin customer.note --config gateway.json`.

When a server changes a tool, the gateway says so when it starts, leaves that tool out of the list, and denies a call to it with a signed receipt: `tool definition changed since it was pinned: description`. The other tools work as before. Read the new definition, run `tools pin`, and restart the gateway.

This holds in observe mode too. The gateway's own fact lookups follow the same rule: a fact that comes from a changed tool is not fetched, and the call that needs it is denied. In observe mode that second call, the one that needs the fact, is recorded as denied and still forwarded, as after any failed lookup. With `toolPins` set and no pin file, the gateway does not start.

The gateway reads the definitions and the pins once, when it starts, and gives agents those definitions until it stops. A server that changes its list while the gateway runs changes nothing for the agents.

**Keep the file where the servers cannot write it.** A stdio server runs as the gateway's own user, so it can change any file that the gateway can, the pins included. In the gateway container, `/config` is read-only and is the right place. To write the pins there, run the command once with `/config` writable, as the user who owns the directory:

```bash
docker run --rm -u "$(stat -c %u config)" --tmpfs /data:mode=1777 -v "$PWD/config:/config" --env-file .env <image> tools pin --config /config/gateway.json
```

## What the scan finds

A finding names a kind and a place, as a JSON Pointer into the definition. It never repeats the text that matched, because a person or a model may read the log.

| Kind | What it finds |
|---|---|
| `instruction.override` | an instruction to ignore or bypass earlier instructions |
| `instruction.new-instructions` | text that presents itself as new or system instructions |
| `instruction.conceal` | an instruction to hide something from the user |
| `instruction.exfiltrate` | an instruction to send credentials somewhere |
| `instruction.chat-template` | a control token of a chat template |
| `instruction.hidden-text` | eight or more Unicode tag characters in a row, which a person cannot see |
| `instruction.sensitive-file` | an instruction to read a key or a file that holds credentials, such as `~/.ssh` or `mcp.json` |
| `instruction.markup` | a tag such as `<IMPORTANT>`, or an HTML comment, which sets text apart for the model |
| `instruction.invisible-characters` | zero-width characters, characters that reverse the direction of the text, or a run of variation selectors |
| `instruction.names-other-tool` | the name of a tool of another upstream, when that name has a separator or a capital inside it |
| `name.unusual-characters` | a name with a character other than an ASCII letter, a digit, or one of `_ - . /` |
| `name.lookalike` | a name that reads like the name of a tool of another upstream: `send-email` beside `send_email`, or a Cyrillic letter in place of a Latin one |
| `definition.not-fully-read` | a definition too large or too deep to read to the end |

The first six are the instruction rules of the [content checks](content-checks.md). The scan runs whether or not those are on.

## What they do not catch

- **An instruction in other words, or in another language.** The scan is a list of patterns, not a model. No finding does not mean that a tool is safe. The review is what protects you, and the pins keep it valid.
- **A server that changes what a tool does and keeps its definition.** The pins cover what the server says about a tool. The policy, the [result policy](policies.md) and the receipts cover what it does.
- **A misspelt name.** `send_emial` is not reported as a lookalike of `send_email`.
- **Tools that do not go through the gateway.** The Claude Code hook and the AgentCore interceptor do not serve the tool list, so they do not check it.

A finding can also be wrong. A password manager's tool that says "get a private key" matches `instruction.sensitive-file`. Read it, and pin it by name.

The whole path runs offline in [tutorial 77](../examples/77-tool-checks.ts).
