import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'

import App from './App'
import { createQueryClient } from './lib/queryClient'

function renderWithProviders(initialEntry = '/') {
  const client = createQueryClient()
  client.setDefaultOptions({
    queries: { retry: false, refetchOnWindowFocus: false },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('App', () => {
  it('renders the npm lockfile submission dashboard', () => {
    renderWithProviders('/')

    expect(
      screen.getByRole('heading', { name: 'Analyze an npm lockfile' }),
    ).toBeInTheDocument()
    expect(screen.getByText('Choose project files')).toBeInTheDocument()
    expect(screen.getByLabelText(/Package manifest/)).toBeInTheDocument()
    expect(screen.getByLabelText(/Package lockfile/)).toBeInTheDocument()
  })

  it('renders a not-found page for unknown paths', () => {
    renderWithProviders('/does-not-exist')

    expect(screen.getByRole('heading', { name: 'Not Found' })).toBeInTheDocument()
  })
})
