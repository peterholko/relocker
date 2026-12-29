# Relocker project website

The public project showcase is a standalone, static site. The Worker publishes only `public/` and has no vault bindings.

From the repository root, preview it with `npx wrangler dev --config apps/project-site/wrangler.jsonc`. Before publishing with `npx wrangler deploy --config apps/project-site/wrangler.jsonc`, replace the placeholder domain (`relocker.example.com`) in `wrangler.jsonc` and the HTML metadata with your own custom domain.
