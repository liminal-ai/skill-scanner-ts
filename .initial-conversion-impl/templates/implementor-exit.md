---

## Exit Instructions

Before your session ends, you MUST do the following. This is how your work persists between sessions.

### 1. Run Verification

```bash
bun run verify
```

If it fails, try to fix it. If you can't fix it, note the failure in your progress log.

### 2. Update Progress Log

Edit `.initial-conversion-impl/current/progress-log.md`:

- **Completed:** Move any finished items from "In Progress" to "Completed" with the turn number
- **In Progress:** Update to reflect what you're currently working on (the next implementor will continue from here)
- **Up Next:** Add any new steps you discovered during this session
- **Notes to Self:** Add anything the next session needs to know — gotchas, partial work, things you tried that didn't work, API quirks discovered
- **Next Turn Goal:** Set a reasonable goal for what the next session should try to accomplish. Be specific: "Finish Stage 1B implementation — all test_loader tests passing" not "Continue working on Stage 1B"
- **Do NOT modify the Guardrails section** — that's written by the orchestrator

### 3. Update Decision Log (if applicable)

If you made any architectural or implementation decisions during this session, append them to `.initial-conversion-impl/decision-log.md`:

- Use the next available D-NNN ID
- Brief description of the decision and reasoning
- Note any alternatives you considered

### 4. Write Questions (if applicable)

If you hit something you can't resolve — ambiguous requirements, missing information, a library that doesn't work as expected — write it in `.initial-conversion-impl/current/questions-log.md`:

- Use the next available Q-NNN ID
- Be specific about what you need answered
- Include context: what you tried, what you found, what's blocking you
- The orchestrator will answer on the next review cycle

### 5. Commit

Stage and commit all your changes:

```bash
git add -A
git commit -m "implementor: <brief summary of what was accomplished>"
```

The auto-commit in the loop script will handle this if you don't, but explicit commits with good messages help the orchestrator understand what happened.

---

End of session instructions. Begin your work now — read the phase doc above, check the progress log for where you left off, and continue from there.
