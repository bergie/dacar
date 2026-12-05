#!/usr/bin/env node
/**
 * @file scripts/release.js
 * @description Cut a release in a dacar/rrcp-shaped repository (Python +
 *   JavaScript (+ C++) implementations under a Makefile-driven layout).
 *
 *   The one command a maintainer runs to prepare a release — everything local,
 *   with the versioned artifacts written and committed, and the (manual)
 *   tag/push/publish handed back as printed follow-ups:
 *
 *     1. pre-flight  — clean tree, semver version valid, manifests discovered
 *                      and in lockstep (pyproject.toml / package.json /
 *                      jsr.json all at one version), tag not taken
 *     2. checks      — `make test` (skip with --skip-checks)
 *     3. version     — bump every discovered manifest: python/pyproject.toml,
 *                      python/<pkg>/__init__.py's `__version__` (bumped
 *                      unconditionally, with a loud note when it had drifted —
 *                      it shipped stale in dacar 1.7.0), javascript/package.json,
 *                      javascript/package-lock.json (the two own-package
 *                      entries), javascript/jsr.json when present
 *     4. changelog   — stamp the CHANGELOG.md `## [Unreleased]` heading to
 *                      `## [<version>] - <date>` (fails loudly when the
 *                      heading is missing or duplicated)
 *     5. notes       — write the release section to RELEASE_NOTES.md for
 *                      pasting into the rngit release-notes editor
 *     6. commit      — one "Release <version>" commit (manifests + changelog;
 *                      RELEASE_NOTES.md stays uncommitted, it is a paste
 *                      buffer)
 *     7. follow-ups  — printed, never executed: `git tag v<version>`,
 *                      `git push origin <branch> --tags`, and the rngit
 *                      release command with the notes to paste
 *
 *   --dry-run performs no mutations; it prints the plan.
 *
 *   The script never tags, never pushes, never publishes: cutting the tag and
 *   running the release through rngit is the maintainer's act.
 *
 * Usage:
 *   node scripts/release.js <version> [--date YYYY-MM-DD] [--skip-checks]
 *                           [--dry-run] [--root <dir>]
 */

import { execSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const today = () => new Date().toISOString().slice(0, 10);

// --- pure helpers (exported for the smoketest) ---------------------------

/**
 * The `version = "..."` value from pyproject-style TOML text (the `[project]`
 * table's field — the first `version = "..."` assignment in the file).
 *
 * @param {string} text
 * @returns {string | null}
 */
export function readTomlVersion(text) {
  const match = text.match(/^version\s*=\s*"([^"]+)"/m);
  return match ? match[1] : null;
}

/**
 * Stamp the changelog's single `## [Unreleased]` heading to
 * `## [<version>] - <date>`. Throws unless the heading appears exactly once —
 * a missing heading means there is nothing to release; a duplicated one means
 * the previous release left residue.
 *
 * @param {string} text
 * @param {string} version
 * @param {string} date
 * @returns {string}
 */
export function stampChangelog(text, version, date) {
  const matches = text.match(/^## \[Unreleased\]$/gm) ?? [];
  if (matches.length !== 1) {
    throw new Error(
      `expected exactly one "## [Unreleased]" heading in the changelog, found ${matches.length}`,
    );
  }
  return text.replace(/^## \[Unreleased\]$/m, `## [${version}] - ${date}`);
}

/**
 * Extract the release section for *version* (its heading through the next
 * `## ` heading or EOF) — the release-notes text.
 *
 * @param {string} changelogText already stamped with the version heading
 * @param {string} version
 * @param {string} date
 * @returns {string}
 */
export function releaseSection(changelogText, version, date) {
  const heading = `## [${version}] - ${date}`;
  const start = changelogText.indexOf(`${heading}\n`);
  if (start === -1) {
    throw new Error(`no "${heading}" section found in the changelog`);
  }
  const rest = changelogText.slice(start + heading.length + 1);
  const next = rest.indexOf("\n## ");
  const body = next === -1 ? rest : rest.slice(0, next);
  return `${heading}\n${body}`.trimEnd() + "\n";
}

/**
 * Rewrite *text* so every occurrence of the *old* version becomes *version*,
 * up to *limit* occurrences (package-lock.json carries many `"version"` fields;
 * only the leading own-package entries — the root and `packages[""]` records —
 * must change).
 *
 * @param {string} text
 * @param {string} oldVersion
 * @param {string} version
 * @param {number} [limit]
 * @returns {string}
 */
export function replaceVersionOccurrences(text, oldVersion, version, limit = 0) {
  const needle = `"${oldVersion}"`;
  const segments = text.split(needle);
  if (segments.length === 1) return text; // no occurrence at all
  let count = 0;
  let out = segments[0];
  for (let i = 1; i < segments.length; i++) {
    count += 1;
    const replacement = limit && count > limit ? needle : `"${version}"`;
    out += replacement + segments[i];
  }
  return out;
}

/**
 * Bump one manifest kind's text to *version*. `toml` replaces the first
 * `version = "..."` assignment; `py-init` rewrites the `__version__` literal
 * whatever it currently says (the auxiliary metadata must never ship stale —
 * dacar 1.7.0 shipped a 1.6.1 `__version__`); `json` sets the parsed object's
 * version; `lock` rewrites the two own-package occurrences.
 *
 * @param {"toml" | "py-init" | "json" | "lock"} kind
 * @param {string} text
 * @param {string} oldVersion the manifest's current version (informational
 *        for `py-init`, which rewrites whatever it finds)
 * @param {string} version
 * @returns {string}
 */
export function bumpManifestText(kind, text, oldVersion, version) {
  if (kind === "toml") {
    const needle = `version = "${oldVersion}"`;
    if (!text.includes(needle)) {
      throw new Error(`pyproject.toml has no "${needle}" assignment`);
    }
    return text.replace(needle, `version = "${version}"`);
  }
  if (kind === "py-init") {
    const match = text.match(/^__version__\s*=\s*"([^"]+)"/m);
    if (!match) throw new Error("__init__.py has no __version__ literal");
    if (match[1] !== oldVersion) {
      console.error(
        `  ⚠ __version__ had drifted: ${match[1]} (manifests say ${oldVersion}) — rewriting to ${version}`,
      );
    }
    return text.replace(/^__version__\s*=\s*"[^"]*"/m, `__version__ = "${version}"`);
  }
  if (kind === "json") {
    return JSON.stringify({ ...JSON.parse(text), version }, null, 2) + "\n";
  }
  // lock: only the leading own-package entries ("version" at the root and
  // under packages[""]) — dependency versions elsewhere must not move
  const updated = replaceVersionOccurrences(text, oldVersion, version, 2);
  if (updated === text) {
    throw new Error(`package-lock.json has no "${oldVersion}" own-package entries`);
  }
  return updated;
}

/**
 * Discover the version manifests of a dacar/rrcp-shaped repo. Everything is
 * dynamic so new implementation directories are picked up without touching
 * the script.
 *
 * @param {string} root
 * @returns {Array<{ kind: "toml" | "py-init" | "json" | "lock", path: string }>}
 */
export function discoverManifests(root) {
  /** @type {Array<{ kind: "toml" | "py-init" | "json" | "lock", path: string }>} */
  const manifests = [];
  const pyproject = join(root, "python", "pyproject.toml");
  if (existsSync(pyproject)) manifests.push({ kind: "toml", path: pyproject });
  const pyDir = join(root, "python");
  if (existsSync(pyDir)) {
    for (const entry of readdirSync(pyDir).sort()) {
      const initPath = join(pyDir, entry, "__init__.py");
      if (!existsSync(initPath) || !statSync(initPath).isFile()) continue;
      if (/^__version__\s*=\s*"/m.test(readFileSync(initPath, "utf8"))) {
        manifests.push({ kind: "py-init", path: initPath });
      }
    }
  }
  const jsPkg = join(root, "javascript", "package.json");
  if (existsSync(jsPkg)) {
    manifests.push({ kind: "json", path: jsPkg });
    const lock = join(root, "javascript", "package-lock.json");
    if (existsSync(lock)) manifests.push({ kind: "lock", path: lock });
    const jsr = join(root, "javascript", "jsr.json");
    if (existsSync(jsr)) manifests.push({ kind: "json", path: jsr });
  }
  if (manifests.length === 0) {
    throw new Error(`no version manifests found under ${root} (expected python/ and/or javascript/)`);
  }
  return manifests;
}

/**
 * The current release version: the pyproject.toml value when present (the
 * canonical packaging manifest), else the JavaScript package.json. Cross-checked
 * against every other version-bearing manifest (hard lockstep).
 *
 * @param {ReturnType<typeof discoverManifests>} manifests
 * @returns {string}
 */
export function currentVersion(manifests) {
  /** @type {string | null} */
  let canonical = null;
  /** @type {string[]} */
  const problems = [];
  for (const manifest of manifests) {
    const text = readFileSync(manifest.path, "utf8");
    let version;
    if (manifest.kind === "toml") version = readTomlVersion(text);
    else if (manifest.kind === "json") version = JSON.parse(text).version ?? null;
    else continue; // py-init / lock are rewritten unconditionally
    if (!version) {
      problems.push(`${manifest.path} carries no version`);
      continue;
    }
    if (manifest.kind === "toml" || canonical === null) {
      if (canonical !== null && canonical !== version) {
        problems.push(`${manifest.path} is at ${version}, expected ${canonical}`);
      }
      canonical = canonical ?? version;
    } else if (version !== canonical) {
      problems.push(`${manifest.path} is at ${version}, expected ${canonical}`);
    }
  }
  if (canonical === null || problems.length > 0) {
    throw new Error(
      `version lockstep broken${canonical ? ` (expected ${canonical})` : ""}:\n  ${problems.join("\n  ")}`,
    );
  }
  return canonical;
}

// --- fs / git / make shims ------------------------------------------------

/** @param {string} cmd @param {import("node:child_process").ExecSyncOptions} [opts] */
function run(cmd, opts) {
  return execSync(cmd, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], ...opts });
}

/** Like run(), but returns null on non-zero exit instead of throwing. */
function tryRun(cmd, opts) {
  try {
    return run(cmd, opts);
  } catch {
    return null;
  }
}

/**
 * @param {string} root
 * @returns {boolean}
 */
function gitClean(root) {
  const out = tryRun("git status --porcelain", { cwd: root });
  return out !== null && out.trim() === "";
}

/** @param {string} root @param {string} tag */
function tagExists(root, tag) {
  return tryRun(`git rev-parse -q --verify refs/tags/${tag}`, { cwd: root }) !== null;
}

/** @param {string} root @returns {string | null} */
function currentBranch(root) {
  const out = tryRun("git rev-parse --abbrev-ref HEAD", { cwd: root });
  const branch = out?.trim();
  return branch && branch !== "HEAD" ? branch : null;
}

// --- orchestration --------------------------------------------------------

/**
 * @param {{ version: string, date?: string, root?: string, dryRun?: boolean, skipChecks?: boolean }} opts
 */
export function runRelease({ version, date = today(), root = DEFAULT_ROOT, dryRun = false, skipChecks = false }) {
  if (!/^\d+\.\d+\.\d+(?:-[\w.]+)?$/.test(version)) {
    throw new Error(`Invalid version "${version}" (expected x.y.z)`);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    throw new Error(`Invalid date "${date}" (expected YYYY-MM-DD)`);
  }

  const manifests = discoverManifests(root);
  const changelogPath = join(root, "CHANGELOG.md");
  if (!existsSync(changelogPath)) {
    throw new Error(`no CHANGELOG.md at ${changelogPath}`);
  }

  const current = currentVersion(manifests);
  if (current === version) {
    throw new Error(`Version ${version} == current ${current}; nothing to release`);
  }
  if (tagExists(root, `v${version}`)) {
    throw new Error(`Git tag v${version} already exists`);
  }
  if (!dryRun && !gitClean(root)) {
    throw new Error("Working tree is dirty. Commit or stash before releasing.");
  }

  console.log(
    `Release ${current} -> ${version} (${date})${dryRun ? "  [DRY-RUN]" : ""}\n`,
  );

  // 2. checks
  if (!dryRun && !skipChecks) {
    console.log("Checks:");
    console.log("  $ make test");
    run("make test", { cwd: root, stdio: "inherit" });
    console.log();
  }

  // 3. version bump
  console.log("Version bump:");
  const changedPaths = [];
  for (const manifest of manifests) {
    const text = readFileSync(manifest.path, "utf8");
    const updated = bumpManifestText(manifest.kind, text, current, version);
    const label = manifest.path.replace(root + "/", "");
    console.log(`  ${label}: -> ${version}`);
    if (!dryRun) {
      writeFileSync(manifest.path, updated);
      changedPaths.push(manifest.path);
    }
  }
  console.log();

  // 4. changelog stamp
  console.log("Changelog:");
  const stamped = stampChangelog(readFileSync(changelogPath, "utf8"), version, date);
  console.log(`  ## [Unreleased] -> ## [${version}] - ${date}`);
  if (!dryRun) {
    writeFileSync(changelogPath, stamped);
    changedPaths.push(changelogPath);
  }
  console.log();

  // 5. release notes
  const notesPath = join(root, "RELEASE_NOTES.md");
  const notes = releaseSection(stamped, version, date);
  if (dryRun) {
    console.log(`Release notes (would write to ${notesPath}):`);
    console.log(notes);
  } else {
    writeFileSync(notesPath, notes);
    console.log(`Wrote release notes -> ${notesPath} (paste into the rngit editor)\n`);
  }

  // 6. commit (never the notes — they are a paste buffer)
  if (dryRun) {
    console.log("Would commit: Release " + version);
    console.log(`  ${changedPaths.map((p) => p.replace(root + "/", "")).join(" ")}`);
  } else {
    run(`git add ${changedPaths.map((p) => `"${p}"`).join(" ")}`, { cwd: root });
    run(`git commit -m "Release ${version}"`, { cwd: root, stdio: "inherit" });
    console.log();
  }

  // 7. follow-ups — printed, never executed. Cutting the tag and publishing
  //    through rngit is the maintainer's act.
  const branch = currentBranch(root);
  const repo = tryRun("git remote get-url origin", { cwd: root })?.trim() ?? "<origin>";
  console.log("── Manual follow-ups ──");
  console.log(`  git tag v${version}`);
  console.log(`  git push origin ${branch ?? "<branch>"} --tags`);
  console.log(`  rngit release ${repo} create v${version}:dist   # then paste ${notesPath}`);
}

function printHelp() {
  console.log(
    `Usage: node scripts/release.js <version> [options]

  <version>           semver to release, e.g. 1.8.1
  --date YYYY-MM-DD   override release date (default: today)
  --skip-checks       do not run \`make test\` before releasing
  --dry-run           plan only; no writes, no commit
  --root <dir>        repo root (default: parent of this script)

  The script stops after the release commit: tagging, pushing, and the rngit
  release are manual (git tag v<version> && git push origin <branch> --tags,
  then \`rngit release create v<version>:dist\` with RELEASE_NOTES.md pasted).`,
  );
}

function main() {
  const args = process.argv.slice(2);
  let version = null;
  let date = null;
  let dryRun = false;
  let skipChecks = false;
  let root = DEFAULT_ROOT;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--dry-run") dryRun = true;
    else if (a === "--date") date = args[++i];
    else if (a === "--skip-checks") skipChecks = true;
    else if (a === "--root") root = resolve(args[++i]);
    else if (a === "-h" || a === "--help") {
      printHelp();
      process.exit(0);
    } else if (!version) version = a;
    else {
      console.error(`Unexpected argument: ${a}`);
      printHelp();
      process.exit(1);
    }
  }
  if (!version) {
    printHelp();
    process.exit(1);
  }
  try {
    runRelease({ version, date: date || undefined, dryRun, skipChecks, root });
  } catch (err) {
    console.error(`\n✖ ${/** @type {Error} */ (err).message}`);
    process.exit(1);
  }
}

const invokedDirectly =
  process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) main();
