import { defineConfig } from "vite";
import base from "./vite.config.ts";
import { serviceWorkerURL } from "./src/lib/service-worker.ts";

// Builds the service worker as one classic script, with no chunks to import
// (ADR 0025).
export default defineConfig({
  build: {
    target: base.build?.target,
    outDir: base.build?.outDir,
    emptyOutDir: false,
    copyPublicDir: false,
    rollupOptions: {
      input: "src/sw.ts",
      output: {
        format: "iife",
        entryFileNames: serviceWorkerURL.slice("/".length),
      },
    },
  },
});
