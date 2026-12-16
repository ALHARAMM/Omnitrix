---
description: Capture techniques, agents, and playbooks from the current session into .omnitrix/ persistent memory.
argument-hint: [--dry-run]
---

Run the Omnitrix learning loop. Review what happened in this conversation and
capture everything new into `.omnitrix/`.

## Steps

### Step 1 — SCAN
Review the conversation for every item that is **NEW**:
- New technique / trick / bypass / non-obvious solution
- New tool or flag combination that worked
- New workflow (a chain of steps that solved something)
- Any subagent or specialized role that was created or used

List each candidate with a one-line summary. If `--dry-run` was passed, stop
here and report what *would* be saved.

### Step 2 — DEDUPE
Read `.omnitrix/INDEX.md`. Drop any candidate that already has an entry (same
slug or substantially the same content). Report skipped items.

### Step 3 — RECORD
For each surviving candidate, write a markdown file under the matching directory:

- **Techniques** → `.omnitrix/techniques/<slug>.md`
- **Agents** → `.omnitrix/agents/<slug>.md`
- **Playbooks** → `.omnitrix/playbooks/<slug>.md`

Each file uses this frontmatter format:

```yaml
---
title: <descriptive title>
slug: <kebab-case-slug>
tags: [<relevant>, <tags>]
date_learned: <YYYY-MM-DD>
triggers:
  - <keyword or phrase that should recall this>
  - <another trigger>
---
```

Body sections: `## What`, `## Mechanism (why it works)`, `## When to use`,
`## Steps / Commands / Code`, `## Gotchas & detection/OPSEC notes`,
`## Related` (use `[[slug]]` links to other entries).

### Step 4 — INDEX
Update `.omnitrix/INDEX.md` — add one line per new item under the right section
heading (`## Techniques`, `## Agents`, `## Playbooks`). Format:

```
- [Title](relative/path.md) — one-line summary; triggers: `keyword`, `keyword`
```

Create the file and section headings if they don't exist yet.

### Step 5 — CHANGELOG
Append a dated entry to `.omnitrix/CHANGELOG.md` listing what was added.

### Step 6 — REPORT
Output a summary table:

| Type | Slug | Key Insight |
|------|------|-------------|

Then list any items that were skipped (already existed or not novel enough) with
the reason.
