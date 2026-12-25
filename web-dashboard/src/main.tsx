import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router'
import { App } from './App'
import { AuthProvider } from './auth/AuthContext'
import { applyTheme, preferDark } from './components/Frame'
import './index.css'

const root = document.getElementById('root')
if (!root) throw new Error('missing #root')

// Before the first paint, so a dark-theme user never sees a light flash. Here, not in index.html: the
// Content-Security-Policy allows no inline script.
applyTheme(preferDark())

createRoot(root).render(
  <StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <App />
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>,
)
