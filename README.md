<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">Enrich IPs, Domains & Hashes against Reputation Feeds in DuckDB</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-threatintel/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-threatintel/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-threatintel/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-threatintel?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/threatintel/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-threatintel</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker, written in **Go**, that enriches cyber
**indicators of compromise** (IPs, domains, URLs, file hashes) against
threat-intelligence **reputation** sources and classifies them offline — all
exposed as DuckDB/SQL functions. It is a **defensive SOC / threat-hunting**
tool, intended for **AUTHORIZED** use, and composes naturally with sibling
workers (`vgi-ioc`, `vgi-cve`, `vgi-yara`, `vgi-sigma`).

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/threatintel/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'threatintel' AS threatintel (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-threatintel'
);

-- Classify an IPv4 address string into its indicator (IoC) type.
SELECT threatintel.main.indicator_type('8.8.8.8') AS kind;

-- Flag a private/reserved (RFC1918) IP that should never be sent to an
-- external reputation feed.
SELECT threatintel.main.is_private_ip('10.0.0.5') AS is_private;

-- Enrich a single indicator against the configured reputation source,
-- projecting the verdict fields.
SELECT indicator, malicious, score, categories
FROM threatintel.main.reputation('1.2.3.4');
```

## Documentation

- **[Orchard: Enrich IPs, Domains & Hashes against Reputation Feeds](https://query.farm/products/orchard/connectors/threatintel/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/threatintel/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```sh
make test       # unit tests + SQL E2E
make test-unit  # go tests only
make test-sql   # haybarn + mock feed over test/sql/*
make lint
```

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
