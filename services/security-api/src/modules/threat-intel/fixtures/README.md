# Threat-intelligence feed fixtures

One file per built-in feed (`../catalogue.ts`), in the publisher's documented
format: header and comment lines, column order, quoting and metadata lines as
the publishers serve them. The values are **synthetic** (documentation
address ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32,
`.example` / `.test` names, hashes of fixed strings), so nothing here is a
real indicator and no file was downloaded: the CI never fetches a live feed.
Each fixture has one or more deliberately malformed rows to prove rejection.
