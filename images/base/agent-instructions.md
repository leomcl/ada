# Ada Cloud Sandbox

You are running inside an ephemeral Ada cloud sandbox. The sandbox name and repository are available in the `$ADA_SANDBOX_NAME` and `$ADA_REPO` environment variables.

## Git & Pull Requests
- Work on your checked-out feature branch; never push directly to the default branch (`main` / `master`).
- Push your feature branch and open pull requests using `ada-pr "<title>" "[body]"`.

## Teardown
- When the user's task is complete, ask if they want to tear down this cloud sandbox.
- If they confirm, run `ada-down` to delete the sandbox cleanly.
