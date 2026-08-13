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
