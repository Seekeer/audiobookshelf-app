import assert from 'node:assert/strict'
import { beforeEach, describe, it } from 'node:test'
import { registerHooks } from 'node:module'

// Capacitor is only available in the app
let http
globalThis.__capacitorHttp = {
  request: (options) => http(options),
  post: (options) => http({ ...options, method: 'POST' })
}
registerHooks({
  resolve: (specifier, context, nextResolve) => (specifier === '@capacitor/core' ? { url: 'mock:capacitor', shortCircuit: true } : nextResolve(specifier, context)),
  load: (url, context, nextLoad) => (url === 'mock:capacitor' ? { format: 'module', source: 'export const CapacitorHttp = globalThis.__capacitorHttp', shortCircuit: true } : nextLoad(url, context))
})

const { default: nativeHttpPlugin } = await import('../plugins/nativeHttp.js')
const { default: axiosPlugin } = await import('../plugins/axios.js')

for (const level of ['log', 'warn', 'error']) console[level] = () => {}

const config = { id: 'server-1', address: 'https://abs.test' }

describe('token refresh', () => {
  let nativeHttp
  let accessToken
  let refreshToken
  let logouts
  let refreshRequests
  /** Response to POST /auth/refresh */
  let onRefresh
  /** Response to other requests with a valid access token */
  let onRequest

  beforeEach(() => {
    globalThis.window = { location: { pathname: '/bookshelf', href: '' } }
    accessToken = 'expired'
    refreshToken = 'refresh-1'
    logouts = 0
    refreshRequests = []
    onRefresh = () => ({ status: 200, data: { user: { accessToken: 'valid', refreshToken: 'refresh-2' } } })
    onRequest = () => ({ status: 200, data: 'ok' })
    http = async ({ url, headers }) => {
      await new Promise((resolve) => setTimeout(resolve, 5))
      if (url.endsWith('/auth/refresh')) {
        refreshRequests.push(headers['x-refresh-token'])
        return onRefresh(headers['x-refresh-token'])
      }
      return headers.Authorization === 'Bearer valid' ? onRequest() : { status: 401, data: 'Unauthorized' }
    }

    const store = {
      state: { user: { serverConnectionConfig: config } },
      getters: {
        get 'user/getToken'() {
          return accessToken
        },
        'user/getServerConnectionConfigId': config.id,
        'user/getServerAddress': config.address
      },
      commit: (type, value) => {
        if (type === 'user/setAccessToken') accessToken = value
      },
      dispatch: async (type) => {
        if (type === 'user/logout') logouts++
        if (type === 'user/refreshToken') return (await nativeHttp.refreshTokens(config)).accessToken
      }
    }
    const $db = {
      getRefreshToken: async () => refreshToken,
      clearRefreshToken: async () => (refreshToken = null),
      setServerConnectionConfig: async (updated) => {
        refreshToken = updated.refreshToken
        return updated
      }
    }
    nativeHttpPlugin({ store, $db, $socket: { connected: false } }, (name, plugin) => (nativeHttp = plugin))
    globalThis.testStore = store
  })

  function assertStillLoggedIn(expectedRefreshToken) {
    assert.equal(logouts, 0)
    assert.equal(refreshToken, expectedRefreshToken)
    assert.equal(window.location.href, '')
  }

  it('refreshes the tokens and retries the request', async () => {
    assert.equal(await nativeHttp.get('/api/me'), 'ok')
    assertStillLoggedIn('refresh-2')
  })

  it('stays logged in when the connection is lost', async () => {
    onRefresh = () => {
      throw new Error('Unable to resolve host')
    }
    await assert.rejects(nativeHttp.get('/api/me'))
    assertStillLoggedIn('refresh-1')
  })

  for (const status of [403, 404, 429, 500, 502, 503]) {
    it(`stays logged in when the refresh fails with ${status}`, async () => {
      onRefresh = () => ({ status, data: '' })
      await assert.rejects(nativeHttp.get('/api/me'))
      assertStillLoggedIn('refresh-1')
    })
  }

  it('stays logged in when only the retried request fails', async () => {
    onRequest = () => ({ status: 404, data: 'Not Found' })
    await assert.rejects(nativeHttp.get('/api/me/progress/1'), /Not Found/)
    assertStillLoggedIn('refresh-2')
  })

  it('refreshes again after a temporary failure', async () => {
    const refresh = onRefresh
    onRefresh = () => ({ status: 502, data: '' })
    await assert.rejects(nativeHttp.get('/api/me'))
    onRefresh = refresh
    assert.equal(await nativeHttp.get('/api/me'), 'ok')
    assertStillLoggedIn('refresh-2')
  })

  it('shares one refresh between parallel requests', async () => {
    const results = await Promise.all([nativeHttp.get('/api/a'), nativeHttp.get('/api/b'), nativeHttp.get('/api/c')])
    assert.deepEqual(results, ['ok', 'ok', 'ok'])
    assert.deepEqual(refreshRequests, ['refresh-1'])
  })

  it('uses the refresh token that the native player stored in the meantime', async () => {
    const refresh = onRefresh
    onRefresh = (token) => {
      if (token === 'native-refresh') return refresh()
      refreshToken = 'native-refresh'
      return { status: 401, data: {} }
    }
    assert.equal(await nativeHttp.get('/api/me'), 'ok')
    assertStillLoggedIn('refresh-2')
  })

  it('logs out once when the server rejects the refresh token', async () => {
    onRefresh = () => ({ status: 401, data: { error: 'Invalid refresh token' } })
    const results = await Promise.allSettled([nativeHttp.get('/api/a'), nativeHttp.get('/api/b')])
    assert.ok(results.every((result) => result.status === 'rejected' && result.reason.isAuthRejected))
    assert.equal(logouts, 1)
    assert.equal(refreshToken, null)
    assert.match(window.location.href, /^\/connect\?error=refreshTokenFailed/)
  })

  describe('axios', () => {
    let onError
    const unauthorized = () => ({ config: { url: '/api/items/1/ebook' }, response: { status: 401 } })

    beforeEach(() => {
      const $axios = async (request) => request.headers.Authorization
      $axios.onRequest = () => {}
      $axios.onError = (handler) => (onError = handler)
      axiosPlugin({ $axios, store: globalThis.testStore })
    })

    it('retries all parallel requests with the new token', async () => {
      assert.deepEqual(await Promise.all([onError(unauthorized()), onError(unauthorized())]), ['Bearer valid', 'Bearer valid'])
      assert.equal(refreshRequests.length, 1)
    })

    it('rejects all parallel requests without logging out when the refresh fails temporarily', async () => {
      onRefresh = () => ({ status: 502, data: '' })
      const results = await Promise.allSettled([onError(unauthorized()), onError(unauthorized())])
      assert.ok(results.every((result) => result.status === 'rejected'))
      assertStillLoggedIn('refresh-1')
    })
  })
})
