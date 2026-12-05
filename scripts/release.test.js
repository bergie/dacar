// Smoketest for scripts/release.js — the pure helpers only: the manifest
// discovery, the changelog stamp, the release-notes extraction, and the
// version-bump text rewrites. The orchestration (make test, git commit) is
// exercised by a --dry-run against the real repo in CI-adjacent workflows;
// the mutations themselves are the maintainer's release act.

import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, after } from "node:test";

import {
  bumpManifestText,
  discoverManifests,
  currentVersion,
  readTomlVersion,
  releaseSection,
  replaceVersionOccurrences,
  stampChangelog,
} from "./release.js";

const PYPROJECT = `# dacar — canonical Python implementation
[build-system]
requires = ["setuptools>=61.0"]

[project]
name = "dacar"
version = "1.8.0"
license = { text = "EUPL-1.2" }

[project.scripts]
dacar = "dacar.cli:main"
`;

const CHANGELOG = `# Changelog

All notable changes to Dacar will be documented in this file.

## [Unreleased]

### Added (Spec)

- §11.4, Spool-Based Store-and-Forward (RRCP).

### Fixed (Python)

- something fixed.

## [1.8.0] - 2026-12-05

### Added (Spec)

- earlier release.
`;

describe("readTomlVersion", () => {
  it("reads the [project] version assignment", () => {
    assert.equal(readTomlVersion(PYPROJECT), "1.8.0");
  });

  it("returns null when the manifest carries no version", () => {
    assert.equal(readTomlVersion("[project]\nname = 'x'\n"), null);
  });
});

describe("stampChangelog", () => {
  it("stamps the single Unreleased heading", () => {
    const stamped = stampChangelog(CHANGELOG, "1.9.0", "2026-12-20");
    assert.ok(stamped.includes("## [1.9.0] - 2026-12-20"));
    assert.ok(!stamped.includes("## [Unreleased]"));
    // the released history below stays untouched
    assert.ok(stamped.includes("## [1.8.0] - 2026-12-05"));
  });

  it("fails loudly when the heading is missing", () => {
    const released = CHANGELOG.replace("## [Unreleased]", "## [1.9.0] - 2026-12-20");
    assert.throws(() => stampChangelog(released, "1.9.1", "2026-12-21"), /exactly one/);
  });

  it("fails loudly on a duplicated heading", () => {
    assert.throws(
      () => stampChangelog(`${CHANGELOG}\n## [Unreleased]\n`, "1.9.0", "2026-12-20"),
      /exactly one/,
    );
  });
});

describe("releaseSection", () => {
  it("extracts the stamped section through the next heading", () => {
    const stamped = stampChangelog(CHANGELOG, "1.9.0", "2026-12-20");
    const section = releaseSection(stamped, "1.9.0", "2026-12-20");
    assert.ok(section.startsWith("## [1.9.0] - 2026-12-20"));
    assert.ok(section.includes("§11.4, Spool-Based Store-and-Forward (RRCP)."));
    assert.ok(section.includes("something fixed."));
    assert.ok(!section.includes("earlier release."));
  });
});

describe("replaceVersionOccurrences", () => {
  it("rewrites only the limited leading occurrences", () => {
    const lock = '"version": "1.8.0",\n"version": "1.8.0",\n"dep": {"version": "1.8.0"}';
    const out = replaceVersionOccurrences(lock, "1.8.0", "1.9.0", 2);
    assert.equal(
      out,
      '"version": "1.9.0",\n"version": "1.9.0",\n"dep": {"version": "1.8.0"}',
    );
  });
});

describe("bumpManifestText", () => {
  it("rewrites the pyproject version assignment", () => {
    const out = bumpManifestText("toml", PYPROJECT, "1.8.0", "1.9.0");
    assert.ok(out.includes('version = "1.9.0"'));
    assert.ok(!out.includes('version = "1.8.0"'));
  });

  it("rewrites a drifted __version__ with a note", () => {
    const init = '__version__ = "1.6.1"\n';
    const out = bumpManifestText("py-init", init, "1.8.0", "1.9.0");
    assert.ok(out.includes('__version__ = "1.9.0"'));
  });

  it("sets the package.json version", () => {
    const out = bumpManifestText("json", '{"name":"dacar","version":"1.8.0"}', "1.8.0", "1.9.0");
    const parsed = JSON.parse(out);
    assert.equal(parsed.version, "1.9.0");
    assert.equal(parsed.name, "dacar");
  });

  it("rewrites the two own-package lock entries", () => {
    const lock = '{"version":"1.8.0","packages":{"":{"version":"1.8.0"}}}';
    const out = bumpManifestText("lock", lock, "1.8.0", "1.9.0");
    assert.equal(JSON.parse(out).packages[""].version, "1.9.0");
  });

  it("fails when the pyproject has no matching assignment", () => {
    assert.throws(() => bumpManifestText("toml", PYPROJECT, "0.0.1", "1.9.0"), /no "/);
  });

  it("fails when the lock has no own-package entries", () => {
    assert.throws(
      () => bumpManifestText("lock", '{"version":"0.0.1"}', "1.8.0", "1.9.0"),
      /own-package/,
    );
  });
});

describe("discoverManifests + currentVersion", () => {
  const tmp = mkdtempSync(join(tmpdir(), "dacar-release-"));
  after(() => rmSync(tmp, { recursive: true, force: true }));

  it("discovers the python + javascript manifests of a repo-shaped tree", () => {
    const root = join(tmp, "repo-a");
    mkdirSync(join(root, "python", "dacar"), { recursive: true });
    mkdirSync(join(root, "javascript"), { recursive: true });
    writeFileSync(join(root, "python", "pyproject.toml"), PYPROJECT);
    writeFileSync(join(root, "python", "dacar", "__init__.py"), '__version__ = "1.8.0"\n');
    writeFileSync(join(root, "javascript", "package.json"), '{"name":"@x/dacar","version":"1.8.0"}');
    writeFileSync(join(root, "javascript", "package-lock.json"), '{"version":"1.8.0","packages":{"":{"version":"1.8.0"}}}');
    writeFileSync(join(root, "javascript", "jsr.json"), '{"version":"1.8.0"}');

    const manifests = discoverManifests(root);
    assert.deepEqual(
      manifests.map((m) => m.kind),
      ["toml", "py-init", "json", "lock", "json"],
    );
    assert.equal(currentVersion(manifests), "1.8.0");
  });

  it("fails the lockstep check when a manifest drifted", () => {
    const root = join(tmp, "repo-b");
    mkdirSync(join(root, "python"), { recursive: true });
    mkdirSync(join(root, "javascript"), { recursive: true });
    writeFileSync(join(root, "python", "pyproject.toml"), PYPROJECT);
    writeFileSync(join(root, "javascript", "package.json"), '{"name":"@x/dacar","version":"1.7.0"}');
    const manifests = discoverManifests(root);
    assert.throws(() => currentVersion(manifests), /lockstep broken/);
  });

  it("fails when a repo-shaped tree has no manifests at all", () => {
    const root = join(tmp, "repo-c");
    mkdirSync(root, { recursive: true });
    assert.throws(() => discoverManifests(root), /no version manifests/);
  });
});
