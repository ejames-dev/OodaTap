import { defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "oodatap",
    compatibilityDate: "2026-11-28",
    workersDev: true,
    observability: {
      enabled: true,
    },
  },
});
