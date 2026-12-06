# Releasing

Releases are numbered `pqc-ready 0.1.0`, `0.2.0` and so on. Each one has a
git tag `v<version>` on the commit it was made from.

The number matters to readers, not only to developers. A report made with
the CLI records its pqc-ready version, and links to `docs/METHODOLOGY.md`
and `docs/QUESTIONNAIRE.md` at that release's tag. An old report therefore
points at the rules it was graded by, even after the methodology changes
(#121). The web app serves the docs it was built with, at `/methodology` and
`/questionnaire`.

## Version numbers

Before 1.0:

- Raise the minor number (`0.1.0` → `0.2.0`) when the release changes
  `docs/METHODOLOGY.md` or how an endpoint is graded.
- Raise the patch number (`0.1.0` → `0.1.1`) otherwise.

## Steps

1. Open an issue with the chore form: "Release X.Y.Z".
2. In one PR, set `version = "X.Y.Z"` in `pyproject.toml` and run `uv lock`.
   The PR body lists the PRs merged since the last release.
3. Once it is merged, the maintainer tags the merge commit and pushes the
   tag:

   ```sh
   git tag -a vX.Y.Z -m "pqc-ready X.Y.Z" <merge commit>
   git push origin vX.Y.Z
   ```

4. Make a GitHub release from the tag, with the same list of PRs.
5. Check that `https://github.com/enes-alatas/pqc-ready/blob/vX.Y.Z/docs/METHODOLOGY.md`
   opens.

## Between releases

Code on `main` keeps the last release's number until the next release. A
report made from `main` therefore links to the last release's methodology,
which may not include changes merged since then. Give customers reports made
from a release.
