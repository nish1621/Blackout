import { defineConfig } from "vitest/config";

export default defineConfig({
  worker: {
    format: "es",
  },
  build: {
    outDir: "dist",
    sourcemap: false,
  },
  test: {
    include: ["tests/**/*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
    },
  },
});
