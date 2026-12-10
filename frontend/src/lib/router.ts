import { useSyncExternalStore } from 'react'

export type Route = 'overview' | 'analyze' | 'history'

export const ROUTE_PATHS: Record<Route, string> = {
  overview: '/',
  analyze: '/analyze',
  history: '/history',
}

function readRoute(): Route {
  const path = window.location.pathname
  // `/review` is the previous results path; keep old links working.
  if (path.startsWith('/analyze') || path.startsWith('/review')) return 'analyze'
  if (path.startsWith('/history')) return 'history'
  return 'overview'
}

function subscribe(onChange: () => void) {
  window.addEventListener('popstate', onChange)
  return () => window.removeEventListener('popstate', onChange)
}

export function useRoute() {
  return useSyncExternalStore(subscribe, readRoute, () => 'overview' as Route)
}

export function navigate(route: Route) {
  if (window.location.pathname !== ROUTE_PATHS[route]) {
    window.history.pushState(null, '', ROUTE_PATHS[route])
    window.dispatchEvent(new PopStateEvent('popstate'))
  }
  requestAnimationFrame(() => window.scrollTo({ top: 0 }))
}
