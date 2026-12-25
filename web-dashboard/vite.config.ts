/// <reference types="vitest/config" />
import { defineConfig, loadEnv, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

/**
 * What the built console may load: its own files, and nothing from anywhere else. No inline script
 * or style, no plugins, no other site to send data to. A second barrier if a mistake ever let
 * someone's text reach the page as markup. Only in the build: the dev server needs inline scripts.
 * The rule against being shown inside another site's frame cannot be set here; the web server in
 * front must send it as a header (README.md, "Before any real deployment").
 */
const CONTENT_SECURITY_POLICY = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
].join('; ')

function contentSecurityPolicy(): Plugin {
  return {
    name: 'smartvpn-content-security-policy',
    apply: 'build',
    transformIndexHtml: () => [
      { tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: CONTENT_SECURITY_POLICY }, injectTo: 'head-prepend' },
    ],
  }
}

// In development the console runs on http://localhost:5173 and forwards /api to the Cloud API, so
// the browser sees one origin and the session and CSRF cookies just work. `vite preview` (the built
// console) forwards the same way.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', '')
  const proxy = { '/api': { target: env.VITE_API_TARGET || 'http://127.0.0.1:8085', changeOrigin: false } }
  return {
    plugins: [react(), tailwindcss(), contentSecurityPolicy()],
    server: { port: 5173, strictPort: true, proxy },
    preview: { port: 4173, strictPort: true, proxy },
    test: {
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
      css: false,
    },
  }
})
