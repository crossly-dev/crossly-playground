# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-11-27

### Added

- Webhook signature tester: body + `Crossly-Signature` + secret gives a verdict with the reason (`ok`, `malformed_header`, `bad_signature`, `timestamp_out_of_tolerance`, `missing_secret`) and why, using the same checks as `@crossly/sdk`. CI runs the shared conformance vectors against the exact module the page loads.
- Signature generator, with a ready-to-run curl command for testing your own receiver.
- Token inspector: identifies `crossly_pat_`, `crossly_pk_`, `crossly_ek_`, OAuth JWTs and older formats by shape, says where each may be used, and never sends the token anywhere.
- Automation recipe validator against the published `automation-recipe-v1.json` schema, for single recipes and bundles, cross-checked against Ajv in CI.
- OAuth authorize URL + PKCE (S256) builder for `https://crossly.net/atlas`, with the token exchange as curl. Endpoints and scopes are checked against the live discovery document in CI.
- GitHub Pages deployment, release zip of the static site with build provenance.

[0.1.0]: https://github.com/crossly-dev/crossly-playground/releases/tag/v0.1.0
