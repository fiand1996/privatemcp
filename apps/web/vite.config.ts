import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const API_TARGET = process.env.VITE_API_TARGET || "http://localhost:3400";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  define: {
    __APP_VERSION__: JSON.stringify(process.env.APP_VERSION || "0.1.0"),
  },
  server: {
    port: 5175,
    proxy: {
      "^/api(/|$)": {
        target: API_TARGET,
        changeOrigin: true,
      },
      "^/oauth/(register|authorize|token|revoke)(/|$)": {
        target: API_TARGET,
        changeOrigin: true,
      },
      "^/\\.well-known(/|$)": {
        target: API_TARGET,
        changeOrigin: true,
      },
      "^/mcp(-readonly)?(/|$)": {
        target: API_TARGET,
        changeOrigin: true,
      },
    },
  },
});
