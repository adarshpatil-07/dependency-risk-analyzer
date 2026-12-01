import { useQuery } from '@tanstack/react-query'
import { Link, useLocation, useParams } from 'react-router'

import { ApiClientError, apiClient } from '../../api/client'
import type { AnalysisPhase, AnalysisStatusKind } from '../../api/types'
import { ReportView } from './ReportView'

const POLL_INTERVAL_MS = 2000

const STATUS_LABELS: Record<AnalysisStatusKind, string> = {
  queued: 'Queued',
  running: 'Running',
  done: 'Complete',
  partial: 'Partial',
  failed: 'Failed',
  expired: 'Expired',
}

const PHASE_LABELS: Record<AnalysisPhase, string> = {
  parsing: 'Validating project files',
  resolving: 'Building the dependency graph',
  advisories: 'Checking OSV advisories',
  enriching: 'Preparing report details',
  analyzing: 'Calculating dependency findings',
}

function statusErrorMessage(error: Error): string {
  if (error instanceof ApiClientError && error.status === 404) {
    return 'This analysis is not available. It may have expired or the ID may be incorrect.'
  }
  if (error instanceof ApiClientError && error.code === 'network_error') {
    return 'Could not reach the analysis API. Check the service and try again.'
  }
  if (error instanceof ApiClientError) return error.message
  return 'The analysis status could not be loaded.'
}

function reportErrorMessage(error: Error): string {
  if (error instanceof ApiClientError && error.status === 410) {
    return 'This report has expired. Submit the project again to create a new analysis.'
  }
  if (error instanceof ApiClientError && error.status === 404) {
    return 'This analysis is not available. Submit the project again to continue.'
  }
  if (error instanceof ApiClientError && error.status === 409) {
    return 'The report is not available yet. Try again in a moment.'
  }
  if (error instanceof ApiClientError && error.code === 'network_error') {
    return 'Could not reach the analysis API. Check the service and try again.'
  }
  if (error instanceof ApiClientError) return error.message
  return 'The report could not be loaded.'
}

export function AnalysisPage() {
  const { id } = useParams()
  const location = useLocation()
  const reused = new URLSearchParams(location.search).get('reused') === '1'

  const statusQuery = useQuery({
    queryKey: ['analysis', id],
    queryFn: () => apiClient.getAnalysis(id ?? ''),
    enabled: Boolean(id),
    refetchInterval: (query) => {
      const status = query.state.data?.status
      return status === 'queued' || status === 'running'
        ? POLL_INTERVAL_MS
        : false
    },
  })

  const reportReady =
    statusQuery.data?.status === 'done' ||
    statusQuery.data?.status === 'partial'

  const reportQuery = useQuery({
    queryKey: ['analysis-report', id],
    queryFn: () => apiClient.getReport(id ?? ''),
    enabled: Boolean(id) && reportReady,
  })

  if (!id) {
    return <p className="page-alert">An analysis ID is required.</p>
  }

  if (statusQuery.isPending) {
    return (
      <section className="analysis-page" aria-labelledby="analysis-title">
        <div className="page-heading">
          <h1 id="analysis-title">Loading analysis</h1>
          <p className="lead">Retrieving the current analysis status.</p>
        </div>
        <div className="loading-panel" role="status" aria-label="Loading analysis">
          <span className="skeleton-line skeleton-heading" />
          <span className="skeleton-line" />
          <span className="skeleton-line skeleton-short" />
        </div>
      </section>
    )
  }

  if (statusQuery.isError && !statusQuery.data) {
    return (
      <section className="analysis-page" aria-labelledby="analysis-title">
        <div className="page-heading">
          <h1 id="analysis-title">Analysis unavailable</h1>
          <p className="lead">{statusErrorMessage(statusQuery.error)}</p>
        </div>
        <button
          className="button button-secondary"
          type="button"
          onClick={() => void statusQuery.refetch()}
        >
          Try again
        </button>
        <Link className="text-link back-link" to="/">
          Start a new analysis
        </Link>
      </section>
    )
  }

  const analysis = statusQuery.data
  if (!analysis) return null

  const terminalMessage =
    analysis.status === 'failed'
      ? analysis.error?.message ??
        'The analysis did not complete. Submit the project again to retry.'
      : analysis.status === 'expired'
        ? 'This analysis has expired. Submit the project again to create a new report.'
        : null

  return (
    <section className="analysis-page" aria-labelledby="analysis-title">
      <div className="analysis-heading">
        <div className="page-heading">
          <h1 id="analysis-title">Analysis report</h1>
          <p className="lead">
            Analysis ID <code>{analysis.id}</code>
          </p>
        </div>
        <span className={`status-badge status-${analysis.status}`}>
          {STATUS_LABELS[analysis.status]}
        </span>
      </div>

      {reused ? (
        <p className="inline-notice" role="status">
          An existing analysis for these files was reused.
        </p>
      ) : null}

      {statusQuery.isError ? (
        <p className="inline-notice notice-warning" role="status">
          {statusErrorMessage(statusQuery.error)}
        </p>
      ) : null}

      {analysis.status === 'queued' || analysis.status === 'running' ? (
        <div className="lifecycle-panel" role="status" aria-live="polite">
          <h2>{analysis.status === 'queued' ? 'Waiting in queue' : 'Analysis in progress'}</h2>
          <p>
            {analysis.status === 'queued'
              ? 'The analysis will start when capacity is available.'
              : analysis.phase
                ? PHASE_LABELS[analysis.phase]
                : 'The analysis is running.'}
          </p>
          {analysis.progress && analysis.progress.total > 0 ? (
            <div className="progress-detail">
              <progress
                value={analysis.progress.done}
                max={analysis.progress.total}
                aria-label="Analysis progress"
              />
              <span>
                {analysis.progress.done} of {analysis.progress.total} complete
              </span>
            </div>
          ) : null}
          <p className="quiet-note">This page checks for updates automatically.</p>
        </div>
      ) : null}

      {analysis.status === 'failed' || analysis.status === 'expired' ? (
        <div className="lifecycle-panel lifecycle-error">
          <h2>{analysis.status === 'failed' ? 'Analysis failed' : 'Report expired'}</h2>
          <p>{terminalMessage}</p>
          <Link className="button button-primary" to="/">
            Start a new analysis
          </Link>
        </div>
      ) : null}

      {reportReady ? (
        <div className="report-content">
          {reportQuery.isPending ? (
            <div className="loading-panel" role="status" aria-label="Loading report">
              <span className="skeleton-line skeleton-heading" />
              <span className="skeleton-line" />
              <span className="skeleton-line skeleton-short" />
            </div>
          ) : null}
          {reportQuery.isError ? (
            <div className="report-error" role="alert">
              <p>{reportErrorMessage(reportQuery.error)}</p>
              <button
                className="button button-secondary"
                type="button"
                onClick={() => void reportQuery.refetch()}
              >
                Retry report
              </button>
            </div>
          ) : null}
          {reportQuery.data &&
          (analysis.status === 'done' || analysis.status === 'partial') ? (
            <ReportView report={reportQuery.data} status={analysis.status} />
          ) : null}
        </div>
      ) : null}
    </section>
  )
}
