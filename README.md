# Sentinel AI

A defensive website-security monitoring prototype.

## Current capabilities
- FastAPI service with a health endpoint.
- Heuristic inspection of submitted HTTP request paths.
- Detection indicators for possible SQL injection, XSS, and path traversal.
- Basic automated tests.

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

## Important security notice
This is an early educational prototype. It does not sit in front of a website, block traffic, or provide production-grade protection. It is rule-based, not a trained AI model. Results can include false positives and false negatives. Only analyze systems and traffic that you own or are authorized to assess.

## Roadmap
1. Improve input normalization and test coverage.
2. Add structured event logging and dashboard.
3. Add authentication, tenant isolation, and rate limiting.
4. Evaluate detection quality using an authorized, labeled dataset.
5. Design an opt-in integration for customer websites with safe monitoring-first behavior.
