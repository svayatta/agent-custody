// What a Claude Code hook runs for each tool call: the hook alone, without the rest of the CLI.
import { runHook } from "./claude-hook.ts";

process.exit(await runHook(process.argv.slice(2)));
