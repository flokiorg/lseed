# Contributing to lseed

## Sending a change

1. Fork [flokiorg/lseed](https://github.com/flokiorg/lseed) on GitHub, make your change on a branch, and open a pull request.
2. A member brings it to Flokicoin's own git server, where we review and merge. Your commits keep your name.
3. Within three days your pull request gets one answer, and it is closed with it:
   - **It's in**, with a link to the commit. GitHub's copy of `main` shows it soon after.
   - **It isn't**, with the reason and what would change that. To try again, open a new pull request.

GitHub shows your pull request as closed, not merged, even when your change is in: the merge happens on our server.
We can't write comments on GitHub, so please don't wait for questions there. Say in the pull request what the change does
and why.

Please don't open issues on GitHub, because we can't answer them.

Found a security hole? Write to security@flokicoin.org, never here.

Have an idea for something new? Send it as a [FEP](https://github.com/flokiorg/feps#the-fep-process). Our community is on
Nostr, and [the way in opens soon](https://docs.flokicoin.org/join).

Members bring a pull request over as [feps describes](https://github.com/flokiorg/feps/blob/main/CONTRIBUTING.md#for-members-bringing-a-pull-request-over),
with this repository's name in place of `feps`.

## Building and testing

```sh
go build ./...
go vet ./...
go test ./...
```

These are the same commands CI runs, so run them before opening a pull request.

## Pull requests

- Keep each change focused; split unrelated work into separate pull requests.
- Add a `CHANGELOG.md` entry for anything that changes behaviour, under the
  topmost `## [X.Y.Z]` heading in the matching `### Added` / `### Changed` /
  `### Fixed` subsection. If the last release just shipped and no heading is
  open yet, add one with the version the change warrants.
- Once your pull request has a number, append `(#N)` to the changelog bullets it
  introduces. The release notes are generated from that text, so a bullet
  without its reference loses the link back to the discussion.

## Versioning

There is no `VERSION` file. `CHANGELOG.md` is the only place the version is
recorded, and the released version is the git tag the release workflow creates
from it.

This binary does not report a version of its own, and the previous release
tooling injected none, so nothing in the code needs to track the release.

## How releases are cut

Releases are manual. `.github/workflows/release.yml` is `workflow_dispatch`-only
and does the tagging itself:

```sh
gh workflow run release.yml --repo flokiorg/lseed
```

It resolves the version from the topmost `## [X.Y.Z]` heading in `CHANGELOG.md`
(or from the optional `version` input, given as a bare number with no `v`),
re-runs the CI gate, extracts that changelog section as the release notes, then
creates and pushes the annotated `vX.Y.Z` tag, then publishes the
`lseed` binary with GoReleaser.

Do not create the tag by hand — the workflow creates it, and a manual tag would
collide with the one it makes.
