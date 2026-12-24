# Changelog

Changes to the RacksDock subnet software, newest first. A change of the scoring rules is always listed with its version number and its start date. Changes before 24 December 2026 are in the commit history.

## Unreleased

### Added

- **Scoring rules have a version and a start date.** The rules in force are now called version 1; no score changes. The signed scoring snapshot names the version it was built with and announces the next one, so all validators switch in the same window. See [Rule versions](README.md#rule-versions).
- A validator that does not have the announced version warns in every round. From the start date on it sets no weights until it is updated.
- `racksdock-validator audit` shows the rules in force and the next ones, and reports a snapshot that does not follow the published schedule.
- `tests/validator/vectors/rules_v1.json`: the test vectors of version 1 with their inputs, so that another implementation of the scorer can be checked against them. It replaces `tempo_basic.json`.

### What validators have to do

Update once and start the validator again ([how](README.md#quick-start-for-validators)). An older copy keeps working under version 1, but it cannot see a new version coming.
