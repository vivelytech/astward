#!/usr/bin/env node
// scripts/postinstall.js
// Runs automatically right after `npm install -g astward`.
// It only shows a friendly hint or wizard — it never fails the install and
// never forces anything (respects the user's choice, including "no").

// Skip during CI or when npm runs lifecycle scripts non-interactively, to avoid
// breaking automated installs.
if (process.env.CI || process.env.ASTWARD_NO_ONBOARD) {
  process.exit(0);
}

try {
  // We can't reliably know the user's project folder during a GLOBAL install,
  // so we just greet and point them to `astward start`, which runs in their project.
  const cyan = (s) => `\x1b[36m${s}\x1b[0m`;
  const bold = (s) => `\x1b[1m${s}\x1b[0m`;
  const dim = (s) => `\x1b[2m${s}\x1b[0m`;
  console.log(bold("\n  ✳  Astward installed!\n"));
  console.log("  Next step — go to your project and run:");
  console.log("    " + cyan("cd your-project"));
  console.log("    " + cyan("astward start") + dim("   ← friendly setup wizard\n"));
} catch {
  // never block install
}
process.exit(0);
