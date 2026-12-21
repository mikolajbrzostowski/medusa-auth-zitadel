# Contributing

```bash
npm ci
npm run ci   # typecheck, lint, format check, tests with coverage, build, package checks
```

- Security-relevant changes (token verification, state, redirects) need negative tests.
- Update `CHANGELOG.md` under `[Unreleased]` for any user-visible change.
- Use `npm run format` before committing.

## Releasing (maintainers)

1. Update `CHANGELOG.md` and bump `version` in `package.json`.
2. Commit, then tag: `git tag vX.Y.Z && git push --tags`.
3. The `Release` workflow verifies the tag matches `package.json`, runs `npm run ci`, publishes to npm with
   provenance (requires the `NPM_TOKEN` repository secret, ideally an automation token on an account with 2FA)
   and creates a GitHub release.
4. For a new major/minor, update the [Medusa Integrations](https://medusajs.com/integrations?category=Authentication) listing.
