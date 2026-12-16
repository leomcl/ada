# ada

Cloud sandboxes for coding agents (`agy`, `opencode`, `claude`) meant to feel local.

--- 

`ada` spins up a sandbox pod on Kubernetes (using [`agent-sandbox`](https://github.com/kubernetes-sigs/agent-sandbox)) and opens into the agent TUI.

GitHub token and LLM API keys stay in a small in cluster gateway (`ada-gateway`) that proxies Git and model calls and scales to zero when idle, so the sandbox never sees real credentials.

## Quickstart

Needs Go, `kubectl` pointed at a GKE Autopilot cluster, and a fine-grained GitHub PAT (`Contents`, `Pull requests`, `Issues` read/write, no `Workflows`).

```bash
go install github.com/leomcl/ada/cmd/ada@latest
export GITHUB_PAT=github_pat_...
ada install
ada login --api-key gemini   # or openai / anthropic
ada up --harness agy         # run from any github repo
```

Other commands: `ada ls`, `ada down <name>`, `ada ssh <name>`, `ada rex <name>`, `ada doctor`, `ada uninstall`.

## Rex

`rex` is pre-baked into the sandbox image, so you can run sandboxes with `--access rex` instead of a plain terminal session. The sandbox starts a `rex` server (optionally joining your tailnet with `--tailscale-authkey`), letting you attach and manage sessions from Rex across devices via `ada rex <name>`.

```bash
ada up --access rex --harness agy
```

## Notes

- Built and on GKE Autopilot.
- Sandboxes can't push to `main`/`master`, touch other repos, or hit cluster/GCP metadata, though they do have normal internet access so `go mod`, `npm`, etc. work.
- Workspaces are ephemeral for now (push a branch or run `ada-pr` before tearing down). Headless tasks and suspend/resume are next.
- `agy` and `opencode` are pre-baked; `claude` installs on boot.
