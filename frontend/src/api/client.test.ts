import { describe, expect, it, vi } from 'vitest'

import { ApiClientError, createApiClient } from './client'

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
})
