# Pull request checks

Pull requests to `master` use the [Excalidraw PR checks](workflows/pr-checks.yml) workflow. To run either check locally, install the repository dependencies and run its command from the repository root:

| GitHub check | Local command |
| --- | --- |
| Excalidraw editor (Vitest) | `pnpm test:app --watch=false` |
| Excalidraw TypeScript | `pnpm test:typecheck` |
