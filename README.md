# Sentinel AI

A defensive website-security monitoring prototype.

## Current capabilities
- FastAPI service with a health endpoint.
- Heuristic inspection of submitted HTTP request paths.
- Detection indicators for possible SQL injection, XSS, and path traversal.
- Authenticated, tenant-isolated event dashboard.
- Optional server-to-server site event ingestion using a tenant-scoped secret.
- Minimal event storage: no raw paths, query strings, request bodies, user agents, or credentials.

## Run locally
```bash
python -m pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8000
```

Open `/docs` for the interactive API documentation.

## Test
```bash
pytest -q
```

## Site event ingestion

The `POST /ingest` endpoint accepts only minimal metadata from a trusted server-side integration. It requires both environment variables:

- `SENTINEL_INGEST_API_KEY`: a random secret of at least 32 characters.
- `SENTINEL_INGEST_TENANT_ID`: the tenant ID that owns the incoming events.

Generate a secret with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Send it only from a server-side Worker/Function using the `X-Sentinel-Key` header. Never place this secret in browser JavaScript, HTML, or a public repository. The endpoint is disabled (503) until both variables are configured, rejects raw URL/path fields, and validates all finding labels against a server-side allowlist.

The current environment-variable configuration supports one ingestion key mapped to one tenant. A commercial multi-customer deployment will need managed per-tenant API keys, rotation/revocation, rate limiting, abuse monitoring, and audit controls.

## Persistence warning

The current Vercel configuration uses SQLite at `/tmp/sentinel.db`. Serverless temporary storage is not durable and must not be used for customer security-event retention. Connect a persistent database (for example managed PostgreSQL) and migrate the event/auth stores before enabling real customer ingestion.

## Important security notice

This is an early prototype. It does not sit in front of a website, block traffic, or provide production-grade protection. Its detector is rule-based, not a trained AI model. Results can include false positives and false negatives. Only analyze systems and traffic that you own or are authorized to assess.

## Roadmap
1. Improve input normalization and test coverage.
2. Deploy on durable managed storage.
3. Add per-tenant key management, rate limiting, and audit controls.
4. Evaluate detection quality using an authorized, labeled dataset.
5. Add an opt-in monitoring integration for customer websites.
