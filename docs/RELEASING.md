# Releasing

Releases are numbered `pqc-ready 0.1.0`, `0.2.0` and so on. Each one has a
git tag `v<version>` on the commit it was made from.

The number matters to readers, not only to developers. A report made with
the CLI records its pqc-ready version. A release's report links to
`docs/METHODOLOGY.md` and `docs/QUESTIONNAIRE.md` at that release's tag, so
an old report points at the rules it was graded by, even after the
methodology changes (#121). The web app serves the docs it was built with,
at `/methodology` and `/questionnaire`.

## Development builds

Between releases, `main` carries the next version with `.dev0`, for example
`0.1.0.dev0`. No tag exists for a development build, so its reports link to
the methodology on `main` and say, near the top, that a development build
made them and that the linked text may differ from the rules the scan used.
Share reports made from a release.

## Version numbers

Before 1.0:

- Raise the minor number (`0.1.0` → `0.2.0`) when the release changes
  `docs/METHODOLOGY.md` or how an endpoint is graded.
- Raise the patch number (`0.1.0` → `0.1.1`) otherwise.

## Steps

1. Open an issue with the chore form: "Release X.Y.Z".
2. In one PR, set `version = "X.Y.Z"` in `pyproject.toml` (drop `.dev0`) and
   run `uv lock`. The PR body lists the PRs merged since the last release.
3. Once it is merged, the maintainer tags the commit on `main` that sets
   `version = "X.Y.Z"`, and pushes the tag. With rebase-merge there is no
   merge commit, and the commit on `main` has a different hash from the one
   on the PR branch. Find it on `main` (the oldest match: once `main` moves
   to the next `.dev0`, the newest match is the commit that removed the
   line):

   ```sh
   git fetch origin
   C=$(git log --reverse --format=%H -S 'version = "X.Y.Z"' origin/main -- pyproject.toml | head -1)
   git tag -a vX.Y.Z -m "pqc-ready X.Y.Z" "$C"
   git push origin vX.Y.Z
   ```

4. Make a GitHub release from the tag, with the same list of PRs.
5. Check that `https://github.com/enes-alatas/pqc-ready/blob/vX.Y.Z/docs/METHODOLOGY.md`
   opens.
6. In the next PR, set the version to the next number with `.dev0`, for
   example `0.2.0.dev0`.
