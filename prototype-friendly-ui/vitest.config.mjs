import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    setupFiles: ["./tests-unit/setup.js"],
    include: ["tests-unit/**/*.test.jsx"],
    css: false,
    testTimeout: 20000,
    restoreMocks: true,
  },
});
