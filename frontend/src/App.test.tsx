import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'

import App from './App'
import { createQueryClient } from './lib/queryClient'

function renderWithProviders(initialEntry = '/') {
  const client = createQueryClient()
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('App', () => {
  it('renders the existing frontend scaffold on /', () => {
    renderWithProviders('/')

    expect(screen.getByRole('heading', { name: 'Get started' })).toBeInTheDocument()
  })

  it('renders the not-found route for unknown paths', () => {
    renderWithProviders('/does-not-exist')

    expect(screen.getByRole('heading', { name: 'Not Found' })).toBeInTheDocument()
  })
})
