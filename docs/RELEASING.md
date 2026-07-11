# Release and image policy

The adapter is released independently from new-api. Its repository contains no
new-api source code and new-api consumes it only through OAuth endpoint
configuration.

## Branches

- `main` is the protected integration branch.
- Short-lived work uses `feature/*` or `fix/*` branches and pull requests.
- Release tags use semantic versions such as `v1.2.3`.

Every pull request must pass Go tests, `go vet`, and a container build. A push
to `main` publishes `edge` and an immutable `sha-*` tag. A `v1.2.3` tag also
publishes `1.2.3`, `1.2`, and `latest`.

## First repository setup

1. Create `manyou116/yaohuo-oauth-adapter` and push `main`.
2. Protect `main` and require the `CI / verify` check.
3. In Actions settings, keep workflow permissions read-only by default; the
   image workflow requests `packages: write` explicitly.
4. After the first image is published, set the GHCR package visibility to the
   intended public or private level.

## Release

```bash
git switch main
git pull --ff-only
git tag -a v1.0.0 -m "Release v1.0.0"
git push origin v1.0.0
```

Production deployments should pin either a version or a digest:

```yaml
image: ghcr.io/manyou116/yaohuo-oauth-adapter:1.0.0
```

```yaml
image: ghcr.io/manyou116/yaohuo-oauth-adapter@sha256:...
```

Do not publish application secrets through Actions. Runtime configuration stays
in the deployment host's `.env` file.
