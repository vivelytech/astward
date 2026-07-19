// src/onboard.js
// The friendly first-run wizard. Asks a few plain questions, then sets things up.
// Designed for vibe coders with no security background: safe defaults, plain words,
// and it NEVER forces anything — answering "n" stops cleanly.

import { createInterface } from "node:readline";
import { writeFileSync, appendFileSync, existsSync, readFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_CONFIG } from "./config.js";
import { defaultFeatures, FEATURES } from "./features.js";

import c from "./colors.js";

function ask(rl, q) {
  return new Promise((res) => rl.question(q, (a) => res(a.trim())));
}

export async function runOnboarding(root = process.cwd()) {
  // If not a TTY (e.g. CI, or npm postinstall in some shells), don't block — just hint.
  if (!process.stdin.isTTY) {
    console.log(c.dim("\n  Astward installed. Run `astward start` to set it up.\n"));
    return;
  }

  const rl = createInterface({ input: process.stdin, output: process.stdout });
  console.log(c.bold("\n  ✳  Welcome to Astward — your security sidecar\n"));
  console.log(c.dim("  It runs alongside your coding to catch secrets, leaks, and risky code.\n"));

  const init = (await ask(rl, "  Initialize Astward in this folder? (Y/n) ")).toLowerCase();
  if (init === "n" || init === "no") {
    console.log(c.dim("\n  No problem — nothing changed. Run `astward start` anytime.\n"));
    rl.close();
    return;
  }

  // build config from defaults
  const cfg = JSON.parse(JSON.stringify(DEFAULT_CONFIG));
  cfg.features = defaultFeatures();

  // All or Select?
  const mode = (await ask(rl, "  Turn on (A)ll recommended tools, or (S)elect? (A/s) ")).toLowerCase();
  if (mode === "s" || mode === "select") {
    for (const [name, f] of Object.entries(FEATURES)) {
      if (f.core) continue;
      const ans = (await ask(rl, `    Enable ${c.bold(name)} — ${f.desc} (${f.default ? "Y/n" : "y/N"}) `)).toLowerCase();
      cfg.features[name] = ans === "" ? f.default : ans === "y" || ans === "yes";
    }
  }

  // Agent type — decides whether the proxy is useful at all
  console.log(c.dim("\n  How do you use your AI coding agent (Claude Code, Codex, Cursor…)?"));
  console.log("    1) " + c.bold("Subscription login") + c.dim("  (you logged in with an account — most common)"));
  console.log("    2) " + c.bold("API key") + c.dim("           (you pasted an API key / set an env var)"));
  console.log("    3) " + c.bold("Not sure"));
  const at = (await ask(rl, "  Choose 1/2/3: ")).trim();

  if (at === "2") {
    cfg.features.proxy = true;
    console.log(c.green("\n  ✓ API key detected — the LLM proxy is ON (extra prompt/response protection)."));
    console.log(c.dim("    After setup, point your agent's base URL at the proxy (we'll show the command)."));
  } else {
    cfg.features.proxy = false;
    console.log(c.yellow("\n  Note: with a subscription login, the LLM proxy can't intercept traffic."));
    console.log(c.green("  ✓ You're still protected — the file watcher + git hooks guard your code."));
  }

  // Run-mode preference: background (invisible) vs terminal (live output)
  console.log(c.dim("\n  How should Astward run the watcher + dashboard?"));
  console.log("    1) " + c.bold("Background") + c.dim("   (runs quietly, no terminal window to keep open — easiest)"));
  console.log("    2) " + c.bold("Terminal") + c.dim("     (runs in one window so you can watch the live output)"));
  const rm = (await ask(rl, "  Choose 1/2: ")).trim();
  cfg.runMode = rm === "1" ? "background" : "terminal";

  // write config + folder
  const cfgPath = join(root, ".astwardrc.json");
  if (!existsSync(cfgPath)) writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
  mkdirSync(join(root, ".astward"), { recursive: true });

  // Offer to add .astward/ to .gitignore (only in git repos)
  const isGitRepo = existsSync(join(root, ".git"));
  if (isGitRepo) {
    const giPath = join(root, ".gitignore");
    const giContent = existsSync(giPath) ? readFileSync(giPath, "utf8") : "";
    if (!/^\.astward\b/m.test(giContent)) {
      const giAns = (await ask(rl, "  Add .astward/ to .gitignore? (Y/n) ")).toLowerCase();
      if (giAns === "" || giAns === "y" || giAns === "yes") {
        const sep = giContent && !giContent.endsWith("\n") ? "\n" : "";
        appendFileSync(giPath, `${sep}\n# Astward internal data — do not commit\n.astward/\n`);
        console.log(c.green("  ✓ Added .astward/ to .gitignore\n"));
      }
    }
  }

  console.log(c.bold("\n  ✓ Astward is set up.\n"));

  // Offer to do the obvious next steps right now so the user doesn't have to remember commands
  let wantsStart = false;
  let wantsHooks = false;

  const startAns = (await ask(rl, `  Start Astward now? ${c.dim("(watcher + dashboard)")} (Y/n) `)).toLowerCase();
  wantsStart = startAns === "" || startAns === "y" || startAns === "yes";

  if (!wantsStart) {
    console.log(c.dim("  → Run `astward go` whenever you're ready.\n"));
  }

  if (existsSync(join(root, ".git")) && cfg.features.hooks !== false) {
    const hooksAns = (await ask(rl, `  Install git commit guard now? ${c.dim("(blocks commits that contain secrets)")} (Y/n) `)).toLowerCase();
    wantsHooks = hooksAns === "" || hooksAns === "y" || hooksAns === "yes";
    if (!wantsHooks) {
      console.log(c.dim("  → Run `astward install-hooks` anytime to add it later.\n"));
    }
  }

  if (cfg.features.proxy) {
    console.log(c.dim("  Proxy tip: after starting, point your agent's base URL at http://localhost:8788\n"));
  }

  console.log(c.dim("  Tip: always run these commands from your PROJECT folder, not the Astward install folder."));
  console.log("");
  rl.close();
  return { cfg, wantsStart, wantsHooks };
}
