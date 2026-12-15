# Cloudflare Workers deployment

This branch provides the same Venice reverse-proxy routes using the Workers
Fetch API. The proxy host serves the primary `venice.ai` site at `/` and
allowed secondary hosts under `/__proxy/<hostname>/...`.

1. Install dependencies with `npm install`.
2. Run locally with `npm run dev:worker`.
3. Authenticate with Wrangler using `npx wrangler login`.
4. Deploy with `npm run deploy:worker`.

The `/ip` endpoint returns the public IP used for an outbound request from the
Worker. Cloudflare egress addresses can vary; this is not a dedicated or
guaranteed static IP. Configure Cloudflare static egress separately if the
upstream requires an allowlisted address.
