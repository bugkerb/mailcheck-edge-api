# MailCheck Edge API

> **Zero-proxy Cloudflare Edge API for Email Deliverability, Disposable Email Blocking & MX / SPF / DMARC Security Audits**
>
> **Live Sandbox & Worker:** https://mailcheck-edge-api.jiratthapol.workers.dev
> **RapidAPI Hub ($0 / $9 / $29):** https://rapidapi.com/jiratthapol/api/mailcheck-email-disposable-mx-spf-dmarc-validator

## Endpoints

| Method & Path | Purpose |
| --- | --- |
| `GET \| POST /v1/validate?email=...` | Syntax, typo suggestion (`didYouMean`), disposable/free/role check, live MX/SPF/DMARC lookup & 0-100 score |
| `POST /v1/validate/batch` | Validate up to 25 emails/call with deduplicated parallel DNS lookups per domain |
| `GET \| POST /v1/domain?domain=...` | Full MX, SPF, DMARC, BIMI & MTA-STS audit with `A+`–`F` security grade & recommendations |
| `GET \| POST /v1/disposable?domain=...` | Sub-5ms disposable/burner & free provider classification |
| `GET /health`, `GET /openapi.json` | Health check & OpenAPI 3.0.3 spec |

## Quick Examples

```bash
# Validate a single email
curl -s "https://mailcheck-edge-api.jiratthapol.workers.dev/v1/validate?email=hello@stripe.com"

# Audit a domain's MX/SPF/DMARC/BIMI/MTA-STS security grade
curl -s "https://mailcheck-edge-api.jiratthapol.workers.dev/v1/domain?domain=stripe.com"

# Batch validate up to 25 emails
curl -s -X POST "https://mailcheck-edge-api.jiratthapol.workers.dev/v1/validate/batch" \
  -H "Content-Type: application/json" \
  -d '{"emails":["hello@stripe.com","test@mailinator.com","user@gmial.com"]}'
```

## Local Development & Tests

```bash
npm install
npm test
npm run dev
```
