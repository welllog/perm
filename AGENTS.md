## Strict Constraints & Rules
1. **Intentional Trade-off Annotation**: Behavior that looks like a bug but is a deliberate design trade-off MUST carry an inline comment stating the trade-off, its rationale, and applicable preconditions; never leave such intentional behavior uncommented.
2. **Lessons Learned (Load-on-Demand)**: For code/config changes or debugging, never full-load `doc/lessons/`; inspect `doc/lessons/INDEX.md` (read if compact, grep if large; skip if already known empty in this session) and open only matched `<id>.md` files. Before declaring done on such tasks, check triggers in `doc/lessons/README.md`; on a hit, draft changes and apply (syncing `INDEX.md`) only after user approval.

## Rules for Updating AGENTS.md
- **Anti-Bloat**: Keep strictly concise and machine-readable. No polite prose, tutorials, background narratives, or conversational filler.
- **Global Scope Only**: Only document repository-wide architecture, component boundaries, hard constraints, and global workflows. Local implementation or transient details belong in code/docs, NOT here.
- **In-Place Append**: Update existing sections/tables in place rather than creating sprawling sections; add new rules as single-line, actionable imperatives under `Strict Constraints & Rules`.
- **Prune & Consolidate**: Review existing rules before adding new ones; merge or delete redundant statements to keep token footprint minimal.
- **Interactive Review & Approval**: When requested to add or modify rules, never write directly; first refine and formalize the requirement into crisp, machine-readable instructions, present the proposed draft with a clear Chinese explanation, and only commit to `AGENTS.md` upon explicit user approval.
