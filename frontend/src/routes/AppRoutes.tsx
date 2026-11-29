import type { ReactNode } from 'react'
import { Route, Routes } from 'react-router'

interface AppRoutesProps {
  homeElement: ReactNode
}

function RoutePlaceholder({ title }: { title: string }) {
  return (
    <main>
      <h1>{title}</h1>
    </main>
  )
}

export function AppRoutes({ homeElement }: AppRoutesProps) {
  return (
    <Routes>
      <Route path="/" element={homeElement} />
      <Route path="/analysis/:id" element={<RoutePlaceholder title="Analysis" />} />
      <Route path="/examples/:slug" element={<RoutePlaceholder title="Example" />} />
      <Route path="/methodology" element={<RoutePlaceholder title="Methodology" />} />
      <Route path="*" element={<RoutePlaceholder title="Not Found" />} />
    </Routes>
  )
}
