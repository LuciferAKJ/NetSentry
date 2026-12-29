import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig(({ mode }) => {
  const isDemo = mode === "demo" || process.env.VITE_DEMO_MODE === "true";
  return {
    plugins: [react(), tailwindcss()],
    define: isDemo
      ? { "import.meta.env.VITE_DEMO_MODE": JSON.stringify("true") }
      : undefined,
    build: {
      outDir: isDemo ? "dist-demo" : "dist",
    },
    server: {
      host: "127.0.0.1",
      port: 5173,
      fs: {
        allow: [".."],
      },
      proxy: {
        "/api": {
          target: "http://127.0.0.1:5000",
          changeOrigin: true,
        },
      },
    },
  };
});
