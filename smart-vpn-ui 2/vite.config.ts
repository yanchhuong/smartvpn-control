import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { viteSingleFile } from "vite-plugin-singlefile";

// Three separate apps, plus index.html, which shows all three on one shared set of sample data.
export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss(), ...(mode === "preview" ? [viteSingleFile()] : [])],
  build: mode === "preview" ? { outDir: "dist-preview" } : { outDir: "dist", rollupOptions: { input: ["index.html", "cloud.html", "server.html", "client.html"] } },
}));
