# Collectors

All six collectors follow the same conceptual contract:

```text
source -> fetch -> parse -> normalize -> publish
```

Each collector must produce the shared `ObservationEvent`.

Collectors:

- `feodo/`
- `rss/`
- `otx/`
- `clearweb/`
- `darknet_paste/`
- `darknet_forum/`

The resilient source subsystem lives in `darknet_sources/` and manages the
lifecycle of darknet paste sources (registry, health, migration, discovery)
while reusing `darknet_paste/` for transport, sanitization and IOC
extraction. See `darknet_sources/README.md`.

## Implementation status

- `darknet_paste/` — implemented. See `darknet_paste/README.md`.
- `darknet_sources/` — implemented. See `darknet_sources/README.md`.
- All other collectors are currently scaffolds.
