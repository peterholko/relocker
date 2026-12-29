# Relocker project website

A static page about Relocker, in the app icons' colours. The Worker serves only `public/`: no bindings, no scripts, and nothing from the vault.

- **Preview:** `npx wrangler dev --config apps/site/wrangler.jsonc --port 8791` from the repository root.
- **Publish:** `npx wrangler deploy --config apps/site/wrangler.jsonc`. It attaches the hostname in `wrangler.jsonc` as a custom domain.

`public/_headers` sets a strict Content Security Policy (styles and images from the site itself, nothing else), so keep the page free of inline scripts and outside resources.
