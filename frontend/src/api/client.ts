import type {
  AnalysisAcceptedResponse,
  AnalysisReportResponse,
  AnalysisStatusResponse,
  AnalysisSubmissionRequest,
  ErrorDetail,
  ErrorResponse,
  HealthResponse,
} from './types'

const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000'

export class ApiClientError extends Error {
  readonly status: number
  readonly code: string
  readonly details: Record<string, unknown> | null

  constructor(params: {
    status: number
    code: string
    message: string
    details?: Record<string, unknown> | null
  }) {
    super(params.message)
    this.name = 'ApiClientError'
    this.status = params.status
    this.code = params.code
    this.details = params.details ?? null
  }
}

export interface ApiClientOptions {
  baseUrl?: string
  fetchFn?: typeof fetch
}

function normalizeBaseUrl(rawBaseUrl: string | undefined): string {
  const resolved = rawBaseUrl?.trim() || DEFAULT_API_BASE_URL
  return resolved.replace(/\/+$/, '')
}

function isErrorResponse(value: unknown): value is ErrorResponse {
  if (typeof value !== 'object' || value === null || !('error' in value)) {
    return false
  }
  const err = (value as { error: unknown }).error
  if (typeof err !== 'object' || err === null) {
    return false
  }
  const candidate = err as Partial<ErrorDetail>
  return typeof candidate.code === 'string' && typeof candidate.message === 'string'
}

export function createApiClient(options: ApiClientOptions = {}) {
  const baseUrl = normalizeBaseUrl(
    options.baseUrl ?? import.meta.env.VITE_API_BASE_URL,
  )
  const fetchFn = options.fetchFn ?? fetch

  async function requestJson<T>(
    path: string,
    init: RequestInit = {},
  ): Promise<T> {
    const headers = new Headers(init.headers)
    if (init.body !== undefined && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json')
    }
    if (!headers.has('Accept')) {
      headers.set('Accept', 'application/json')
    }

    let response: Response
    try {
      response = await fetchFn(`${baseUrl}${path}`, {
        ...init,
        headers,
      })
    } catch (error) {
      throw new ApiClientError({
        status: 0,
        code: 'network_error',
        message:
          error instanceof Error
            ? error.message
            : 'Network request failed before receiving a response.',
      })
    }

    const contentType = response.headers.get('content-type') ?? ''
    const isJson = contentType.includes('application/json')
    const parsedBody: unknown = isJson
      ? await response.json().catch(() => null)
      : null

    if (!response.ok) {
      if (isErrorResponse(parsedBody)) {
        throw new ApiClientError({
          status: response.status,
          code: parsedBody.error.code,
          message: parsedBody.error.message,
          details: parsedBody.error.details ?? null,
        })
      }

      throw new ApiClientError({
        status: response.status,
        code: `http_${response.status}`,
        message: response.statusText || `Request failed with status ${response.status}.`,
      })
    }

    if (parsedBody === null) {
      throw new ApiClientError({
        status: response.status,
        code: 'invalid_response',
        message: 'Expected a JSON response from the API.',
      })
    }

    return parsedBody as T
  }

  return {
    baseUrl,
    getHealth: () => requestJson<HealthResponse>('/api/v1/health'),
    submitAnalysis: (payload: AnalysisSubmissionRequest) =>
      requestJson<AnalysisAcceptedResponse>('/api/v1/analyses', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    getAnalysis: (analysisId: string) =>
      requestJson<AnalysisStatusResponse>(
        `/api/v1/analyses/${encodeURIComponent(analysisId)}`,
      ),
    getReport: (analysisId: string) =>
      requestJson<AnalysisReportResponse>(
        `/api/v1/analyses/${encodeURIComponent(analysisId)}/report`,
      ),
  }
}

export const apiClient = createApiClient()
