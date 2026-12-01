import { QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { apiClient } from '../../api/client'
import { createQueryClient } from '../../lib/queryClient'
import { SubmissionForm } from './SubmissionForm'

function renderForm() {
  const client = createQueryClient()
  client.setDefaultOptions({
    queries: { retry: false, refetchOnWindowFocus: false },
    mutations: { retry: false },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <Routes>
          <Route path="/" element={<SubmissionForm />} />
          <Route path="/analysis/:id" element={<p>Analysis opened</p>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

function makeFile(contents: string, name: string, sizeContents = contents): File {
  const file = new File([sizeContents], name, { type: 'application/json' })
  Object.defineProperty(file, 'text', {
    value: async () => contents,
  })
  Object.defineProperty(file, 'arrayBuffer', {
    value: async () => new TextEncoder().encode(contents).buffer,
  })
  return file
}

function selectFile(label: RegExp, file: File) {
  fireEvent.change(screen.getByLabelText(label), { target: { files: [file] } })
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('SubmissionForm', () => {
  it('requires both package files before submitting', () => {
    const submit = vi.spyOn(apiClient, 'submitAnalysis')
    renderForm()

    fireEvent.click(screen.getByRole('button', { name: 'Analyze project' }))

    expect(screen.getByText('Choose package.json to continue.')).toBeInTheDocument()
    expect(screen.getByText('Choose package-lock.json to continue.')).toBeInTheDocument()
    expect(submit).not.toHaveBeenCalled()
  })

  it('rejects incorrect filenames and files over the manifest size limit', () => {
    renderForm()
    selectFile(
      /Package manifest/,
      makeFile('{"name":"sample"}', 'other.json'),
    )
    expect(screen.getByText('Choose a JSON file named package.json.')).toBeInTheDocument()

    const oversized = new File(
      [new Uint8Array(256 * 1024 + 1)],
      'package.json',
      { type: 'application/json' },
    )
    selectFile(/Package manifest/, oversized)
    expect(screen.getByText('package.json exceeds the 256 KiB limit.')).toBeInTheDocument()
  })

  it('rejects invalid JSON locally without making an API request', async () => {
    const submit = vi.spyOn(apiClient, 'submitAnalysis')
    renderForm()
    selectFile(/Package manifest/, makeFile('{"name":', 'package.json'))
    selectFile(
      /Package lockfile/,
      makeFile('{"lockfileVersion":3}', 'package-lock.json'),
    )

    fireEvent.click(screen.getByRole('button', { name: 'Analyze project' }))

    expect(
      await screen.findByText('package.json must contain a valid JSON object.'),
    ).toBeInTheDocument()
    expect(submit).not.toHaveBeenCalled()
  })

  it('submits both files and analysis options, then opens the accepted analysis', async () => {
    const submit = vi.spyOn(apiClient, 'submitAnalysis').mockResolvedValue({
      analysis_id: 'analysis-123',
      status: 'queued',
      reused: false,
    })
    renderForm()
    selectFile(
      /Package manifest/,
      makeFile('{"name":"sample"}', 'package.json'),
    )
    selectFile(
      /Package lockfile/,
      makeFile('{"lockfileVersion":3}', 'package-lock.json'),
    )
    fireEvent.click(screen.getByLabelText('Development dependencies'))

    fireEvent.click(screen.getByRole('button', { name: 'Analyze project' }))

    expect(await screen.findByText('Analysis opened')).toBeInTheDocument()
    expect(submit).toHaveBeenCalledWith({
      package_json: '{"name":"sample"}',
      package_lock_json: '{"lockfileVersion":3}',
      include_dev: false,
      include_optional: true,
    })
  })

  it('prevents a second submission while file contents are being sent', async () => {
    let resolveSubmission: ((value: {
      analysis_id: string
      status: 'queued'
      reused: false
    }) => void) | undefined
    const submit = vi.spyOn(apiClient, 'submitAnalysis').mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveSubmission = resolve
        }),
    )
    renderForm()
    selectFile(
      /Package manifest/,
      makeFile('{"name":"sample"}', 'package.json'),
    )
    selectFile(
      /Package lockfile/,
      makeFile('{"lockfileVersion":3}', 'package-lock.json'),
    )

    const button = screen.getByRole('button', { name: 'Analyze project' })
    fireEvent.click(button)
    fireEvent.click(button)

    await waitFor(() => expect(submit).toHaveBeenCalledTimes(1))
    expect(screen.getByRole('button', { name: 'Submitting…' })).toBeDisabled()
    resolveSubmission?.({
      analysis_id: 'analysis-123',
      status: 'queued',
      reused: false,
    })
    expect(await screen.findByText('Analysis opened')).toBeInTheDocument()
  })
})
