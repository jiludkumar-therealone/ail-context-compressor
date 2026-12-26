# Changelog

All notable changes to this project are listed here. Versions follow semantic versioning.

## Unreleased

- vNext (AILv1-compatible): `@LOG` rejections are hard constraints; optional `reopen_when` / `check`; decision form `chose(^X over !Y because Z)`; trailing ` +pin`; `@ARCHIVE` lines; accountable `compact`; lockfile `flag_reopen` that never clears a rejection; hydrate `max_chars` / `max_tokens` budgets with a truncation notice.
- Review fixes: linear `@LOG` suffix parsing, confined and redacted lockfile reads, pin-safe `@MEM` compaction, strict read budgets, validated merge lines, CLI plan files, and subcommand help.
- MCP `ail_flag_reopen_state` no longer accepts a caller `root`. Lockfile reads stay in the server working directory, or in `AIL_LOCKFILE_ROOT` when the host sets it.
- MCP: `ail_hydrate_state` accepts optional budgets; new tools `ail_compact_state` and `ail_flag_reopen_state`. Existing tools keep their names and required arguments.
- Docs: prompt-only encoder section in README.
- Docs: "Why AIL exists" page (origin and design rationale).

## v1.0.1 (2026-11-01)

Packaging fix only. The skill files are unchanged.

- The release zip now holds one top-level folder, `ail-context-compressor/`, with `SKILL.md` directly inside it. v1.0.0 nested it as `skills/ail-context-compressor/`, which skill marketplaces such as Agensi reject. Unzip into your skills folder (for example `.claude/skills/`) instead of its parent.
- A test checks the zip has a single top-level folder with `SKILL.md` at its root.

## v1.0.0 (2026-11-01)

The first release. It packages the skill as a zip you can unzip straight into a project.

### Format and tool (#1)

- AILv1 format: `!AILv1` header and `@MEM`, `@CTX`, `@ARCH`, `@LOG`, `@SIG` and `@NEXT` sections, with the grammar in the README.
- `skills/ail-context-compressor/scripts/ail_mcp.py`, one standard-library module (`tiktoken` and `mcp` are optional):
  - encoder (`pack`) with secret redaction on by default, `@SIG` lines for Python files and fenced Python blocks, and `@MEM` pointers only where they save tokens. `@LOG` and `@NEXT` entries are passed in explicitly; the encoder does not guess them.
  - parse-only decoder (`parse`, `hydrate`) with header and section validation, single-pass pointer expansion, and caps on input and output size.
  - `@SIG` extractor built on Python's `ast` module.
  - CLI (`pack`, `sig`, `unpack`, `mcp`) and an MCP server with four tools, working with `mcp` 1.x and 2.x.
- `SKILL.md` Agent Skill. It tells the agent to treat a snapshot as data and to confirm with the user before acting on one from someone else.
- Test suite, `verify_ail.py`, SECURITY.md, and pull-request-only CI with SHA-pinned actions and read-only permissions.
- Benchmarks with published, invented inputs. Earlier README figures (94.8% and 87.4% savings, and about 95 to 32 tokens for the short example) could not be reproduced or had no published input, so they were removed. The measured numbers are smaller: 23.6% for automatic packing of a 3-turn session, 79.5% for a hand-written snapshot of it, 87.2% for signatures of `ail_mcp.py`, and a 2.4% to 15.3% increase on a one-paragraph example.

### Hardening (#2)

- `ail_save_checkpoint` no longer takes a directory. It writes only a new `<name>.ail` in the server's working directory, refuses traversal, odd names and existing paths, and does not follow symlinks.
- Redaction also covers IPv6 addresses and credential key/value pairs such as `password=...`, `"api_key": "..."` and `client_secret: str = "..."`. It is still pattern-based; SECURITY.md lists what it misses.
- `benchmarks/run.py --write-readme` rewrites the README table from measured rows, and a test fails if the table drifts.

### Docs (#3)

- Static docs page in `docs/`, served by GitHub Pages from `main`. No JavaScript and no third-party resources. It sets a Content-Security-Policy and a no-referrer policy in meta tags.

### Release packaging

- `scripts/build_release.py` builds `ail-context-compressor-v1.0.0.zip` and a `.sha256` file. The build is deterministic, so the same commit gives the same SHA-256.
- `mcp.example.json` in the skill folder, with the server path for a project-level install.
- Package version set to 1.0.0 in `pyproject.toml`. Nothing is published to PyPI.
