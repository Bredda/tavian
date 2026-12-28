# Contributing

Tavian is pre-alpha and the design is still moving; read [docs/VISION.md](docs/VISION.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) first, and open an issue before starting anything large.

## Development setup

Requirements: Go (see `go.mod`), Docker (for the demo stack), `golangci-lint` v2.

```bash
make test        # unit tests with the race detector
make lint        # golangci-lint
make vuln        # known vulnerabilities the code can reach (govulncheck)
make build       # binaries in ./bin
make demo        # gateway + PostgreSQL + mock backend on localhost:8080, see README
make conformance # official OpenAI Python/Node SDKs against the gateway (needs Python 3, Node 20+)
make test-db     # tests incl. PostgreSQL integration and the demo scenario on the binaries (needs Docker); plain `make test` skips them
make demo-e2e    # the same scenario against the docker compose stack as it ships (needs Docker)
```

The API reference is `internal/docs/openapi.yaml` (hand-written; a test checks that its operations are routed, so update it with any API change) plus a vendored Scalar bundle, refreshed with `scripts/update-scalar.sh <version>`.

No Go toolchain? The CI uses the same commands; locally you can run them through the `golang` Docker image.

## How work is tracked

The work is tracked on GitHub, not in the repository:

- **Issues** are the backlog. Use the forms: *feature*, *bug*, or *decision* (a question to settle before building: design, security, scope). Work is organised in **main issues** (label `epic`): one main issue is a step that is delivered by one pull request or a few stacked ones, and its **sub-issues** are its tasks and the decisions it waits for. A main issue closes when its pull request merges (`Closes #n`); a sub-issue closes when its task is done. Labels say the type (`enhancement`, `bug`, `decision`, `chore`, `epic`, `documentation`) and the area (`area:inspection`, `area:policy`, `area:quota`, `area:audit`, `area:routing`, `area:api`, `area:ops`, `area:security`, `area:ui`).
- **Status on the board** follows the work: *In progress* when the branch is created, *In review* when the pull request is opened (`scripts/project-status.sh "In progress" 27 33` moves the main issue and the sub-issues the pull request delivers), *Done* when it merges, by itself: the pull request says `Closes #<main issue>`, GitHub closes that issue, the `close-sub-issues` workflow closes its open sub-issues (not the `decision` ones, which close with their ADR) and the board's "Item closed" automation sets them to Done. A sub-issue that the pull request does not complete is moved out of the main issue before the merge, or it will be closed with it.
- **Milestones** are the roadmap milestones ([docs/ROADMAP.md](docs/ROADMAP.md) says what each is for); the **project board** adds status, priority and size.
- **Decisions** are made in a `decision` issue, in the open, before the code; the outcome is recorded as an [ADR](docs/adr/README.md) and the issue closed with a link to it.
- **Pull requests** say `Closes #n` in their description, so that merging closes the issue and moves it to *Done*. The documentation describes what the software does today; it does not carry a to-do list.
- **Security problems** are never issues: see [.github/SECURITY.md](.github/SECURITY.md).

## Workflow: trunk-based

`main` is always releasable. There is no `develop` branch.

1. Branch from `main` with a short-lived branch named `<type>/<short-description>` (`feat/oidc-auth`, `fix/stream-usage`). Keep it to a few days at most; split large work into independently mergeable steps and hide unfinished behaviour behind configuration rather than a long-lived branch.
2. Open a pull request. **The PR title is the commit message** (we squash-merge) and must follow [Conventional Commits](https://www.conventionalcommits.org): `type(scope): subject`. CI checks it.
3. Sign off every commit (`git commit -s`, see [Sign-off](#sign-off-dco)). CI must be green (`pr-title`, `lint`, `test`, `build`, `docker`, `workflows`, `conformance`, `demo`, `dco`). Squash-merge; the branch is deleted.

Commit types: `feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `build`, `ci`, `chore`, `revert`. Scope is optional, typically a package (`auth`, `config`, `egress`, `server`, `provider`, `policy`, …). The subject is lowercase, imperative, no trailing period. Mark breaking changes with `!` (`feat(config)!: rename listen.data`) and explain them in the PR description.

### Releases (release-please)

Versions and changelog are generated, never edited by hand.

- On every merge to `main`, release-please updates a single open PR titled `chore: release x.y.z` with the version bump and `CHANGELOG.md` entries computed from the squash commits.
- **Merging that PR is how a release is made**: it creates the tag `vX.Y.Z` and the GitHub release, then CI attaches binaries with checksums and publishes the container image to GHCR.
- Before building the artefacts, the release runs `govulncheck` on the tag. If it fails, the tag and the GitHub release exist without binaries or image: fix on `main`, then release again.
- While the project is `0.x`: `feat` bumps the minor version, `fix` the patch, and a breaking change (`!`) also bumps the minor. `1.0.0` is cut deliberately (`release-as`) when the API and configuration are declared stable.
- `refactor`, `test`, `build`, `ci` and `chore` are hidden from the release notes; `docs` and `perf` are listed. Only `feat`, `fix` and breaking changes are guaranteed to trigger a release.
- Hotfix = a normal `fix:` PR to `main` followed by merging the release PR. A `release/x.y` maintenance branch is created only if an older line must receive a security backport (cherry-pick through a PR).

### One-time repository setup (maintainers)

`scripts/setup-github-repo.sh OWNER/REPO` configures squash-only merges, branch protection on `main`, vulnerability alerts and private vulnerability reporting. It also explains the `RELEASE_PLEASE_TOKEN` secret that lets CI run on release PRs.

## Standards

- **Tests** with every change; `make test` must pass with `-race`.
- **Mutation check** for logic that matters (limits, arithmetic, security decisions): `make mutate PKG=./internal/cost` applies each mutant listed in `scripts/mutants/<package path with / as _>.txt` (`internal_cost.txt`), runs the package's tests and reports `killed` or `SURVIVED`; a survivor is a behaviour no test pins down, so add the test. A manifest line is `file<TAB>old<TAB>new`, where `old` occurs exactly once in `file`; see the header of `scripts/mutate.sh`. Commit your changes first: the files of the manifest must be clean, and are restored from git after each mutant.
- **Never log, trace or label metrics with request or response content**, API keys or backend credentials. Prompts are the most sensitive data this program touches.
- **Fail closed.** If a security decision cannot be made, refuse the request ([ADR-0005](docs/adr/0005-fail-closed.md)).
- **All outbound connections go through `internal/egress`** ([ADR-0008](docs/adr/0008-single-egress-point-and-deployment-profiles.md)). Do not use `http.DefaultClient` or dial directly in production code.
- **Significant decisions get an ADR** in `docs/adr/` (copy the template in its README). An accepted ADR is superseded by a new one, not rewritten.
- Dependencies are a liability here: prefer the standard library, and justify each new module in the PR.
- Keep documentation in sync with behaviour; `docs/` is the design source of truth.

## Reporting vulnerabilities

Do not open a public issue; see [.github/SECURITY.md](.github/SECURITY.md).

## Licence

By contributing you agree that your contribution is licensed under Apache-2.0 ([ADR-0011](docs/adr/0011-apache-2-licence.md)); you keep your copyright, there is no CLA.

### Sign-off (DCO)

Every commit carries a `Signed-off-by: Name <email>` line, which certifies the [Developer Certificate of Origin](https://developercertificate.org) ([ADR-0014](docs/adr/0014-dco-sign-off.md)): you wrote the change or have the right to submit it under the project's licence. Add it with `git commit -s`; for commits already made, `git rebase --signoff origin/main` then `git push --force-with-lease`. The email must be that of the commit's author or committer. The `dco` job runs `scripts/check-dco.sh` on every pull request; commits made by Dependabot and release-please are exempt. The maintainer signs off like everyone else.

### Go version

Tavian is built and tested with the latest stable Go release only ([ADR-0017](docs/adr/0017-go-patch-releases-and-vulnerability-check.md)). The `go` line of `go.mod` names it with its patch number, and the CI and the release binaries use exactly that version. A new minor release is adopted within a month (`go.mod` and Dockerfile together); a patch release that fixes a reported vulnerability is adopted as soon as `govulncheck` reports it.
