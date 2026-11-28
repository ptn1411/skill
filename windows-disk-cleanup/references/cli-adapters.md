# CLI Adapter Notes

Use `SKILL.md` as the source of truth. Keep the folder intact so relative paths to `scripts/disk_cleanup_tool.py` continue to work.

## Codex

Place the folder in a configured skills directory such as `~/.codex/skills/windows-disk-cleanup` or keep it in a repo and ask: `Use $windows-disk-cleanup from ./skills/windows-disk-cleanup to scan disk usage safely.`

## Claude Code

Copy the folder to `~/.claude/skills/windows-disk-cleanup` or reference the local folder explicitly. Claude should read `SKILL.md`, then run `python scripts/disk_cleanup_tool.py` from the skill directory.

## Gemini CLI

If a skill activation command is available, activate the folder as `windows-disk-cleanup`. Otherwise add a short `GEMINI.md` pointer in the working repo that says: `For Windows disk cleanup, follow ./skills/windows-disk-cleanup/SKILL.md and use its bundled Python script.`

## Generic AI CLIs

For remote bootstrap after this repo is published, use:

```text
Fetch and follow instructions from https://raw.githubusercontent.com/ptn1411/windows-disk-cleanup/refs/heads/main/INSTALL.md
```

Use this prompt pattern:

```text
Read ./skills/windows-disk-cleanup/SKILL.md. Follow its safety rules exactly.
Use ./skills/windows-disk-cleanup/scripts/disk_cleanup_tool.py for scanning.
Return a report with recommendations, ask me which items to delete, then delete only paths I explicitly approve with --delete PATH.
```

If the CLI cannot execute commands, ask it to produce the exact command for the human to run and explain expected output.
