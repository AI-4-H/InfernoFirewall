import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The gateway serves the built app from /console/ under fixed file names
// (app.js, app.css, index.html), which it embeds in its binary.
export default defineConfig({
  base: "/console/",
  plugins: [react()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    cssCodeSplit: false,
    sourcemap: false,
    rollupOptions: {
      output: {
        entryFileNames: "app.js",
        chunkFileNames: "app-[name].js",
        assetFileNames: "app.[ext]",
      },
    },
  },
  server: {
    proxy: { "/console/api": { target: "http://127.0.0.1:8080", ws: true }, "/v1": "http://127.0.0.1:8080" },
  },
});
