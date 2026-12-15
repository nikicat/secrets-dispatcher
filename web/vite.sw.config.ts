import { defineConfig } from "vite";
import base from "./vite.config.ts";

// The service worker, built on its own into one classic script, since a module
// worker is newer than the browsers the UI supports. It keeps a fixed path,
// which is its scope and the URL a page registers.
export default defineConfig({
  build: {
    target: base.build?.target,
    outDir: "dist",
    emptyOutDir: false,
    copyPublicDir: false,
    rollupOptions: {
      input: "src/sw.ts",
      output: { format: "iife", entryFileNames: "sw.js" },
    },
  },
});
