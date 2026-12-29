import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

import { buildStamp } from "../../scripts/build-stamp.mjs";

// The Worker serves dist/ with a strict CSP (no inline scripts or styles,
// no data: fonts, Trusted Types), so the build must not inline anything.
export default defineConfig({
  plugins: [react()],
  define: { __RELOCKER_BUILD__: JSON.stringify(buildStamp(import.meta.dirname)) },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    sourcemap: false
  },
  test: {
    environment: "node",
    include: ["test/**/*.test.ts"],
    testTimeout: 30_000
  }
});
