import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const daemonTarget = process.env.EGGSEC_DAEMON_HTTP ?? "http://127.0.0.1:9876";

export default defineConfig({
  plugins: [react()],
  base: "/ui/",
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/health": daemonTarget,
      "/capabilities": daemonTarget,
      "/clients": daemonTarget,
      "/sessions": daemonTarget,
    },
  },
  preview: {
    host: "127.0.0.1",
    port: 4173,
    proxy: {
      "/health": daemonTarget,
      "/capabilities": daemonTarget,
      "/clients": daemonTarget,
      "/sessions": daemonTarget,
    },
  },
});