# Backend API Contract

Initial API groups:

```text
GET  /health
POST /assessments
GET  /assessments/{id}
GET  /assessments/{id}/findings
GET  /assessments/{id}/controls
GET  /assessments/{id}/attack-surface
GET  /assessments/{id}/recommendations
GET  /assessments/{id}/history
GET  /reports/{id}
```

The collector layer does not call frontend endpoints directly.

Collectors publish events; backend workers consume and process them.

API schemas must be versioned before major changes.
