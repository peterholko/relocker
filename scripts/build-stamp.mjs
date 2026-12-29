// What a build of the web app or the extension says about itself: its version, the commit it was
// made from and when. So the owner can tell which build is running. The Apple apps have the same
// (apps/apple/scripts/stamp-build.sh).
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

function git(...args) {
  return execFileSync("git", ["--no-optional-locks", "-c", "core.fsmonitor=false", ...args], { cwd: here, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
}

/** `workspace` is a folder with a package.json. Without git, or outside a checkout, there is only the version. */
export function buildStamp(workspace) {
  const { version } = JSON.parse(readFileSync(resolve(workspace, "package.json"), "utf8"));
  const builtAt = new Date().toISOString();
  try {
    const commit = git("rev-parse", "HEAD").slice(0, 7);
    const changed = git("status", "--porcelain", "--untracked-files=no") !== "";
    return { version, builtAt, label: `${version} (${commit}${changed ? ", with changes" : ""})` };
  } catch {
    return { version, builtAt, label: version };
  }
}
