# Releasing

Go modules are not uploaded anywhere: a `vX.Y.Z` tag on this repository is the
release of `github.com/ssojet/ssojet-go`. On every `v*` tag,
`.github/workflows/release.yml` checks the tag against `ssojet.Version` in
`doc.go`, runs `go vet` and the tests, and then runs
`GOPROXY=proxy.golang.org go list -m github.com/ssojet/ssojet-go@<tag>` so the
module proxy caches the version and pkg.go.dev picks it up.

## One-time setup

- The repository must be public; the module proxy cannot fetch a private
  repository.
- Nothing else: no account, secret or environment is needed.

## Releasing a version

1. Set `Version` in `doc.go` and update `CHANGELOG.md`, in a pull request.
   Merge it to `main`.
2. Tag the merged commit on `main` and push the tag:

   ```sh
   git checkout main && git pull
   git tag v0.1.0 && git push origin v0.1.0
   ```

Never move or delete a pushed tag: the module proxy and checksum database keep
the first content they see for a version forever. Fix mistakes with a new
version.
