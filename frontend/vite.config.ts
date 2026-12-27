import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The browser talks to one origin. Vite passes API calls on to the backend.
const backend = "http://127.0.0.1:8410";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "127.0.0.1",
    port: 5410,
    strictPort: true,
    proxy: { "/api": backend, "/v1": backend, "/health": backend },
  },
  // Threads start faster than separate processes on a busy machine.
  test: { environment: "jsdom", globals: true, pool: "threads" },
});
