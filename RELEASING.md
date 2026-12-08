# Releasing

Releases go to npm from GitHub Actions through trusted publishing, so nobody needs an npm token.

## Every release

1. Bump the version: `npm version patch` (or `minor`, `major`). This updates `package.json` and creates a tag such as `v0.1.1`.
2. Push the commit and the tag: `git push --follow-tags`.
3. Create a GitHub release from that tag.
4. The Publish workflow checks that the tag matches `package.json`, runs the tests and waits for approval in the `npm` environment. After approval it publishes to npm with provenance.

## One-time setup

1. Publish the first version by hand from a maintainer's own npm account: `npm login`, then `npm publish`.
2. Give the organization access: `npm access grant read-write revisord:developers revisord`.
3. On npmjs.com, open the package settings and add a trusted publisher: GitHub Actions, owner `revisordhq`, repository `revisord`, workflow `publish.yml`, environment `npm`.
4. In the package settings under Publishing access, choose "Require two-factor authentication and disallow tokens". Trusted publishing keeps working.
5. On GitHub, add required reviewers to the `npm` environment and turn on private vulnerability reporting (Settings > Security).
