# Changelog

Changes to the RacksDock subnet software, newest first. A change of the scoring rules is always listed with its version number and its start date. Changes before 24 December 2026 are in the commit history.

## Unreleased

### Added

- **Scoring rules have a version and a start date.** The rules in force are now called version 1; no score changes. The signed scoring snapshot names the version it was built with and announces the next one, so all validators switch in the same window. See [Rule versions](README.md#rule-versions).
- A validator that does not have the announced version warns in every round. From the start date on it sets no weights until it is updated.
- `racksdock-validator audit` shows the rules in force and the next ones, and reports a snapshot that does not follow the published schedule.
- `tests/validator/vectors/rules_v1.json`: the test vectors of version 1 with their inputs, so that another implementation of the scorer can be checked against them. It replaces `tempo_basic.json`.

### Scoring rules version 2, from 4 January 2027, 00:00 UTC

- **Maintenance has limits.** At most 4 hours at a time and 8 hours in 30 days, announced at least 24 hours before the start, and not while a customer rents the server. An announcement outside the limits is refused and excuses nothing. See [Maintenance](README.md#maintenance).
- **Only real maintenance minutes are excused:** the minutes the server is offline inside the announced time. Under version 1 the whole tempo was excused until the announced end, so a server that was online for 2 of 72 minutes could keep the full idle score with an end date in 2099.
- The limits also apply to an announcement made before 4 January when the maintenance ends on or after that date.
- `tests/validator/vectors/rules_v2.json`: the test vectors of version 2, with the counting of the maintenance minutes.

### What validators have to do

Update and start the validator again **before 4 January 2027** ([how](README.md#quick-start-for-validators)). A validator without version 2 sets no weights from that date on. An older copy from before the rule versions cannot see a new version coming.

### What miners have to do

Announce maintenance at least 24 hours before it starts, for at most 4 hours.
