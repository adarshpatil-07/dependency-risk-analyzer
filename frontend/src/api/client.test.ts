import { describe, expect, it, vi } from 'vitest'

import { ApiClientError, createApiClient } from './client'
import type { AnalysisSubmissionRequest } from './types'

describe('createApiClient', () => {
  it('fetches health response from /api/v1/health with normalized base URL', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({ status: 'ok', version: '0.1.0', uptime_s: 12 }),
        {
          status: 200,
          headers: { 'content-type': 'application/json' },
        },
      ),
    )

    const client = createApiClient({
      baseUrl: 'http://127.0.0.1:8000/',
      fetchFn: fetchMock,
    })

    const result = await client.getHealth()

    expect(result).toEqual({ status: 'ok', version: '0.1.0', uptime_s: 12 })
    expect(fetchMock).toHaveBeenCalledWith(
      'http://127.0.0.1:8000/api/v1/health',
      expect.objectContaining({
        headers: expect.any(Headers),
      }),
    )
  })

  it('maps standard API error envelopes to ApiClientError', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          error: {
            code: 'not_implemented',
            message: 'Not implemented yet.',
            details: { stage: 2 },
          },
        }),
        {
          status: 501,
          headers: { 'content-type': 'application/json' },
        },
      ),
    )

    const client = createApiClient({
      baseUrl: 'http://127.0.0.1:8000',
      fetchFn: fetchMock,
    })

    await expect(client.getHealth()).rejects.toMatchObject({
      name: 'ApiClientError',
      status: 501,
      code: 'not_implemented',
      message: 'Not implemented yet.',
      details: { stage: 2 },
    })
  })

  it('wraps network failures in ApiClientError', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockRejectedValue(new TypeError('Failed to fetch'))

    const client = createApiClient({
      baseUrl: 'http://127.0.0.1:8000',
      fetchFn: fetchMock,
    })

    try {
      await client.getHealth()
      expect.fail('Expected getHealth to throw')
    } catch (error) {
      expect(error).toBeInstanceOf(ApiClientError)
      expect((error as ApiClientError).code).toBe('network_error')
      expect((error as ApiClientError).status).toBe(0)
    }
  })

  it('submits both required lockfile inputs using the generated contract', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          analysis_id: 'analysis-123',
          status: 'queued',
          reused: false,
        }),
        {
          status: 202,
          headers: { 'content-type': 'application/json' },
        },
      ),
    )
    const client = createApiClient({
      baseUrl: 'http://127.0.0.1:8000',
      fetchFn: fetchMock,
    })
    const payload: AnalysisSubmissionRequest = {
      package_json: '{"name":"sample"}',
      package_lock_json: '{"lockfileVersion":3}',
      include_dev: true,
      include_optional: true,
    }

    await expect(client.submitAnalysis(payload)).resolves.toEqual({
      analysis_id: 'analysis-123',
      status: 'queued',
      reused: false,
    })
    expect(fetchMock).toHaveBeenCalledWith(
      'http://127.0.0.1:8000/api/v1/analyses',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify(payload),
        headers: expect.any(Headers),
      }),
    )
  })

  it('uses the existing status and report routes with encoded IDs', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            id: 'analysis/with space',
            status: 'done',
            created_at: '2026-01-01T00:00:00Z',
            expires_at: '2026-01-02T00:00:00Z',
          }),
          { headers: { 'content-type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            analysis_id: 'analysis/with space',
            summary: {},
            nodes: [],
            edges: [],
            advisories: [],
            findings: [],
          }),
          { headers: { 'content-type': 'application/json' } },
        ),
      )
    const client = createApiClient({
      baseUrl: 'http://127.0.0.1:8000',
      fetchFn: fetchMock,
    })

    await client.getAnalysis('analysis/with space')
    await client.getReport('analysis/with space')

    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      'http://127.0.0.1:8000/api/v1/analyses/analysis%2Fwith%20space',
      'http://127.0.0.1:8000/api/v1/analyses/analysis%2Fwith%20space/report',
    ])
  })
})
