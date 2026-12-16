# Pull request checks

Pull requests to `master` are checked by both the [Excalidraw PR checks](workflows/pr-checks.yml) GitHub Actions workflow and the [Azure Pipelines definition](../azure-pipelines.yml). To run any check locally, install the repository dependencies and run its command from the repository root:

| Provider | Check | Local command |
| --- | --- | --- |
| GitHub Actions | Excalidraw editor (Vitest) | `pnpm test:app --watch=false` |
| GitHub Actions | Excalidraw TypeScript | `pnpm test:typecheck` |
| Azure Pipelines | tmgleitsmann.excalidraw (Excalidraw editor (Vitest)) | `pnpm test:app --watch=false` |
| Azure Pipelines | tmgleitsmann.excalidraw (Excalidraw TypeScript) | `pnpm test:typecheck` |

Azure Pipelines also reports an overall check named `tmgleitsmann.excalidraw` for the whole pipeline run.
