# Changelog

All notable changes to `@fastly/common-access-token` are documented in this
file. It's versioned separately from the `common-access-token` crate.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The first version: `signToken`, `verifyToken`, `decodeToken` and the `Token`
  class for HS256, ES256 and PS256 tokens; `CatError` codes; claim-label and
  claim-value enums; `base64UrlEncode`, `base64UrlDecode`, `pemToDer` and
  `currentTimestamp`. One package serves Node.js (22+) and browsers, with
  TypeScript declarations. Built from the `common-access-token` crate as of
  0.5.0 plus the unreleased `js` feature.
