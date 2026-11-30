---
name: context-engineering
description: Apply at the start of PersistGuard tasks to load the minimum authoritative context and avoid stale assumptions.
---

# PersistGuard Context Engineering

1. Confirm the current `main` commit and inspect the affected source tree.
2. Read `AGENTS.md`, `CONSTRAINTS.md`, relevant project baselines, component architecture, manifests, tests, and CI.
3. Retrieve only prior failure evidence and decisions relevant to the task; verify them against current source.
4. Separate observed facts, historical claims, assumptions, and unknowns.
5. Identify files that must remain untouched and prohibited operational actions.
6. Maintain a concise task plan and update project status only with evidence.
