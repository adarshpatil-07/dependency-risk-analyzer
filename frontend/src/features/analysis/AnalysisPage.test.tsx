import { QueryClientProvider } from '@tanstack/react-query'
import { act, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { ApiClientError, apiClient } from '../../api/client'
import type {
  AnalysisReportResponse,
  AnalysisStatusKind,
  AnalysisStatusResponse,
} from '../../api/types'
import { createQueryClient } from '../../lib/queryClient'
import { AnalysisPage } from './AnalysisPage'

const analysisId = 'analysis-123'

function makeStatus(
  status: AnalysisStatusKind,
  extra: Partial<AnalysisStatusResponse> = {},
): AnalysisStatusResponse {
  return {
    id: analysisId,
    status,
    phase: null,
    created_at: '2026-01-01T00:00:00Z',
    expires_at: '2026-01-02T00:00:00Z',
    summary: null,
    error: null,
    ...extra,
  }
}

function makeReport(
  overrides: Partial<AnalysisReportResponse> = {},
): AnalysisReportResponse {
  return {
    analysis_id: analysisId,
    summary: {
      target: { kind: 'project', name: 'sample-app', version: '1.0.0' },
      resolution_mode: 'lockfile',
      generated_at: '2026-01-01T00:00:00Z',
      osv_checked_at: '2026-01-01T00:00:00Z',
      counts: {
        nodes: 2,
        direct: 1,
        transitive: 1,
        by_scope: { root: 0, prod: 1, optional: 1, dev: 0 },
        by_source: {
          registry: 2,
          registry_other: 0,
          git: 0,
          tarball: 0,
          file: 0,
          link: 0,
          alias: 0,
          unknown: 0,
        },
      },
      depth: { max: 2, longest_chain: 2 },
      advisories: {
        packages_affected: 1,
        total: 1,
        by_bucket: {
          critical: 0,
          high: 0,
          medium: 0,
          low: 0,
          unknown: 1,
        },
        malicious: 0,
      },
      structural: { duplicate_names: 0, cycles: 0, top_chokepoints: [] },
      quality: {
        partial: true,
        truncated: false,
        limits_hit: [],
        osv_unchecked: 2,
        notes: ['One package query failed.'],
      },
    },
    nodes: [
      {
        id: '',
        name: 'sample-app',
        version: '1.0.0',
        install_path: '',
        is_root: true,
        depth: 0,
        scope: 'root',
        source: 'unknown',
        osv_status: 'ok',
        advisory_ids: [],
        dependent_count: 0,
        exclusive_reach: 2,
      },
      {
        id: 'node_modules/@scope/pkg',
        name: '@scope/pkg',
        version: '1.2.3',
        install_path: 'node_modules/@scope/pkg',
        is_root: false,
        depth: 1,
        scope: 'prod',
        source: 'registry',
        osv_status: 'error',
        advisory_ids: ['OSV-TEST'],
        dependent_count: 1,
        exclusive_reach: 1,
      },
      {
        id: 'node_modules/@scope/pkg/node_modules/dep',
        name: 'dep',
        version: '2.0.0',
        install_path: 'node_modules/@scope/pkg/node_modules/dep',
        is_root: false,
        depth: 2,
        scope: 'optional',
        source: 'registry',
        osv_status: 'skipped',
        advisory_ids: [],
        dependent_count: 0,
        exclusive_reach: 0,
      },
    ],
    edges: [
      {
        source: 'node_modules/@scope/pkg',
        target: 'node_modules/@scope/pkg/node_modules/dep',
        kinds: ['prod'],
        range: '^2.0.0',
      },
    ],
    advisories: [
      {
        id: 'OSV-TEST',
        aliases: [],
        summary: 'Example advisory',
        details_text: 'An advisory linked to one resolved package.',
        severity: { bucket: 'unknown', score: null, source: null, vector: null },
        fixed_versions: ['1.2.4'],
        earliest_fix_above_installed: '1.2.4',
        references: [
          { type: 'Advisory page', url: 'https://example.org/advisory' },
          { type: 'Invalid reference', url: 'javascript:alert(1)' },
        ],
        published: null,
        modified: null,
        malicious: false,
      },
    ],
    findings: [
      {
        id: 'graph_diagnostic:123',
        kind: 'data_quality',
        rule_id: 'dependency_edge_unresolved',
        confidence: 'meta',
        title: 'Dependency graph resolution diagnostic',
        description: 'A declared dependency relationship could not be resolved.',
        package_ids: ['node_modules/@scope/pkg'],
        evidence: {
          install_path: 'node_modules/@scope/pkg',
          dependency_name: 'dep',
          dependency_type: 'prod',
          spec: '^2.0.0',
          candidate_paths: ['node_modules/@scope/pkg/node_modules/dep'],
        },
        source: 'graph',
      },
    ],
    ...overrides,
  }
}

function renderPage() {
  const client = createQueryClient()
  client.setDefaultOptions({
    queries: { retry: false, refetchOnWindowFocus: false },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/analysis/${analysisId}`]}>
        <Routes>
          <Route path="/analysis/:id" element={<AnalysisPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('AnalysisPage', () => {
  it('shows the queued state without requesting a report', async () => {
    vi.spyOn(apiClient, 'getAnalysis').mockResolvedValue(makeStatus('queued'))
    const getReport = vi.spyOn(apiClient, 'getReport')
    renderPage()

    expect(await screen.findByText('Waiting in queue')).toBeInTheDocument()
    expect(screen.getByText('Queued')).toBeInTheDocument()
    expect(getReport).not.toHaveBeenCalled()
  })

  it('shows the current phase while running', async () => {
    vi.spyOn(apiClient, 'getAnalysis').mockResolvedValue(
      makeStatus('running', { phase: 'advisories' }),
    )
    renderPage()

    expect(await screen.findByText('Checking OSV advisories')).toBeInTheDocument()
    expect(screen.getByText('Running')).toBeInTheDocument()
  })

  it('shows the sanitized failure message and restart action', async () => {
    vi.spyOn(apiClient, 'getAnalysis').mockResolvedValue(
      makeStatus('failed', {
        error: {
          code: 'analysis_failed',
          message: 'The analysis could not be completed.',
        },
      }),
    )
    renderPage()

    expect(await screen.findByText('Analysis failed')).toBeInTheDocument()
    expect(screen.getByText('The analysis could not be completed.')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Start a new analysis' })).toBeInTheDocument()
  })

  it('explains expired and unavailable analysis IDs', async () => {
    vi.spyOn(apiClient, 'getAnalysis').mockResolvedValue(makeStatus('expired'))
    const { unmount } = renderPage()
    expect(await screen.findByText('Report expired')).toBeInTheDocument()
    unmount()

    vi.spyOn(apiClient, 'getAnalysis').mockRejectedValue(
      new ApiClientError({
        status: 404,
        code: 'analysis_not_found',
        message: 'Analysis not found.',
      }),
    )
    renderPage()
    expect(await screen.findByText('Analysis unavailable')).toBeInTheDocument()
    expect(
      screen.getByText(/may have expired or the ID may be incorrect/),
    ).toBeInTheDocument()
  })

  it('renders partial reports, unknown severity, OSV errors, and traceable evidence', async () => {
    vi.spyOn(apiClient, 'getAnalysis').mockResolvedValue(makeStatus('partial'))
    vi.spyOn(apiClient, 'getReport').mockResolvedValue(makeReport())
    renderPage()

    expect(await screen.findByRole('heading', { name: 'Report overview' })).toBeInTheDocument()
    expect(screen.getByText('Some analysis results are incomplete.')).toBeInTheDocument()
    expect(screen.getByText('Affected package identities')).toBeInTheDocument()
    expect(screen.getByText('Check failed')).toBeInTheDocument()
    expect(screen.getByText('Not checked')).toBeInTheDocument()
    expect(screen.getAllByText('Unknown severity').length).toBeGreaterThan(0)
    expect(
      screen.getByText(/Unchecked packages are not treated as safe/),
    ).toBeInTheDocument()
    expect(screen.getAllByText('node_modules/@scope/pkg').length).toBeGreaterThan(1)
    expect(screen.getAllByText('@scope/pkg@1.2.3').length).toBeGreaterThan(1)
    expect(screen.getByRole('link', { name: 'Advisory page' })).toHaveAttribute(
      'href',
      'https://example.org/advisory',
    )
    expect(
      screen.getByText('Invalid reference (link unavailable)'),
    ).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Invalid reference' })).toBeNull()

    fireEvent.click(screen.getByText('Evidence'))
    expect(screen.getByText(/candidate_paths/)).toBeInTheDocument()
    expect(
      screen.getByText(/Interactive graph exploration is planned for a later stage/),
    ).toBeInTheDocument()
  })

  it('handles a completed root-only report without inventing results', async () => {
    const rootOnly = makeReport({
      summary: {
        ...makeReport().summary,
        counts: {
          ...makeReport().summary.counts,
          nodes: 0,
          direct: 0,
          transitive: 0,
          by_scope: { root: 0, prod: 0, optional: 0, dev: 0 },
        },
        advisories: {
          ...makeReport().summary.advisories,
          packages_affected: 0,
          total: 0,
          by_bucket: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
        },
        quality: {
          ...makeReport().summary.quality,
          partial: false,
          osv_unchecked: 0,
          notes: [],
        },
      },
      nodes: [makeReport().nodes[0]],
      edges: [],
      advisories: [],
      findings: [],
    })
    vi.spyOn(apiClient, 'getAnalysis').mockResolvedValue(makeStatus('done'))
    vi.spyOn(apiClient, 'getReport').mockResolvedValue(rootOnly)
    renderPage()

    expect(await screen.findByText('No advisories are recorded in this report.')).toBeInTheDocument()
    expect(screen.getByText('No findings are recorded in this report.')).toBeInTheDocument()
    expect(screen.getByText('No unchecked dependency instances are reported. This describes query coverage, not a risk score.')).toBeInTheDocument()
  })

  it('polls a running analysis and stops after it reaches a terminal state', async () => {
    vi.useFakeTimers()
    const getAnalysis = vi
      .spyOn(apiClient, 'getAnalysis')
      .mockResolvedValueOnce(makeStatus('running', { phase: 'resolving' }))
      .mockResolvedValueOnce(makeStatus('done'))
    vi.spyOn(apiClient, 'getReport').mockResolvedValue(makeReport())
    renderPage()

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1)
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(screen.getByText('Running')).toBeInTheDocument()
    expect(getAnalysis).toHaveBeenCalledTimes(1)

    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000)
    })
    expect(getAnalysis).toHaveBeenCalledTimes(2)
    expect(screen.getByText('Complete')).toBeInTheDocument()

    await act(async () => {
      await vi.advanceTimersByTimeAsync(6000)
    })
    expect(getAnalysis).toHaveBeenCalledTimes(2)
  })
})
