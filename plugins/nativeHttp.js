import { CapacitorHttp } from '@capacitor/core'

/**
 * Error thrown when tokens could not be refreshed.
 *
 * isAuthRejected is only true when the session is really gone (the server rejected the refresh token or there is none).
 * Anything else, e.g. no connection or the server restarting, is temporary and must not log the user out.
 */
export class TokenRefreshError extends Error {
  constructor(message, isAuthRejected = false) {
    super(message)
    this.name = 'TokenRefreshError'
    this.isAuthRejected = isAuthRejected
  }
}

const REFRESH_TIMEOUT_MS = 30000

export default function ({ store, $db, $socket }, inject) {
  /** Refreshes in progress by server connection config id, so that parallel requests share one refresh */
  const pendingRefreshes = new Map()

  const nativeHttp = {
    async request(method, _url, data, options = {}) {
      // When authorizing before a config is set, server config gets passed in as an option
      let serverConnectionConfig = options.serverConnectionConfig || store.state.user.serverConnectionConfig
      delete options.serverConnectionConfig

      let url = _url
      let headers = {}
      if (!url.startsWith('http') && !url.startsWith('capacitor')) {
        const bearerToken = store.getters['user/getToken']
        if (bearerToken) {
          headers['Authorization'] = `Bearer ${bearerToken}`
        } else {
          console.warn('[nativeHttp] No Bearer Token for request')
        }
        if (serverConnectionConfig?.address) {
          url = `${serverConnectionConfig.address}${url}`
        }
      }
      if (data) {
        headers['Content-Type'] = 'application/json'
      }
      if (options.headers) {
        headers = { ...headers, ...options.headers }
        delete options.headers
      }
      console.log(`[nativeHttp] Making ${method} request to ${url}`)

      return CapacitorHttp.request({
        method,
        url,
        data,
        headers,
        ...options
      }).then((res) => {
        if (res.status === 401) {
          console.error(`[nativeHttp] 401 status for url "${url}"`)
          // Handle refresh token automatically
          return this.handleTokenRefresh(method, url, data, headers, options, serverConnectionConfig)
        }
        if (res.status >= 400) {
          console.error(`[nativeHttp] ${res.status} status for url "${url}"`)
          const message = typeof res.data === 'string' ? res.data : `HTTP ${res.status}`
          throw new Error(message)
        }
        return res.data
      })
    },

    /**
     * Handles token refresh when a 401 Unauthorized response is received
     * @param {string} method - HTTP method
     * @param {string} url - Full URL
     * @param {*} data - Request data
     * @param {Object} headers - Request headers
     * @param {Object} options - Additional options
     * @param {{ id: string, address: string, version: string }} serverConnectionConfig
     * @returns {Promise} - Promise that resolves with the response data
     */
    async handleTokenRefresh(method, url, data, headers, options, serverConnectionConfig) {
      const newTokens = await this.refreshTokens(serverConnectionConfig)

      // Retry the original request with the new token
      // The session is valid at this point so a failure here is only a failure of this request
      console.log('[nativeHttp] Retrying original request with new token...')
      const retryResponse = await CapacitorHttp.request({
        method,
        url,
        data,
        headers: {
          ...headers,
          Authorization: `Bearer ${newTokens.accessToken}`
        },
        ...options
      })

      if (retryResponse.status >= 400) {
        console.error(`[nativeHttp] Retry request failed with status ${retryResponse.status}`)
        const message = typeof retryResponse.data === 'string' ? retryResponse.data : `HTTP ${retryResponse.status}`
        throw new Error(message)
      }

      return retryResponse.data
    },

    /**
     * Refreshes the tokens of a server connection and saves them. Logs the user out only if the session is gone.
     * @param {{ id: string, address: string, version: string }} serverConnectionConfig
     * @returns {Promise<{ accessToken: string, refreshToken: string }>}
     * @throws {TokenRefreshError}
     */
    refreshTokens(serverConnectionConfig) {
      if (!serverConnectionConfig?.id || !serverConnectionConfig.address) {
        console.error('[nativeHttp] No server connection config available for token refresh')
        return Promise.reject(new TokenRefreshError('No server connection available'))
      }

      const configId = serverConnectionConfig.id
      if (!pendingRefreshes.has(configId)) {
        const pendingRefresh = this.requestNewTokens(serverConnectionConfig)
          .then(async (newTokens) => {
            await this.updateTokens(newTokens, serverConnectionConfig)
            return newTokens
          })
          .catch(async (error) => {
            console.error('[nativeHttp] Token refresh failed:', error)
            if (error.isAuthRejected) {
              await this.handleRefreshFailure(configId)
            }
            throw error
          })
          .finally(() => pendingRefreshes.delete(configId))
        pendingRefreshes.set(configId, pendingRefresh)
      }
      return pendingRefreshes.get(configId)
    },

    /**
     * Requests new tokens using the refresh token in secure storage
     * @param {{ id: string, address: string }} serverConnectionConfig
     * @param {string} [rejectedRefreshToken] - refresh token the server already rejected
     * @returns {Promise<{ accessToken: string, refreshToken: string }>}
     * @throws {TokenRefreshError}
     */
    async requestNewTokens(serverConnectionConfig, rejectedRefreshToken = null) {
      const refreshToken = await $db.getRefreshToken(serverConnectionConfig.id)
      if (!refreshToken) {
        throw new TokenRefreshError('No refresh token available', true)
      }
      if (refreshToken === rejectedRefreshToken) {
        throw new TokenRefreshError('Refresh token was rejected by the server', true)
      }

      console.log('[nativeHttp] Refreshing access token...')
      const response = await CapacitorHttp.post({
        url: `${serverConnectionConfig.address}/auth/refresh`,
        headers: {
          'Content-Type': 'application/json',
          'x-refresh-token': refreshToken
        },
        data: {},
        // Other requests wait for the refresh so it must not hang
        connectTimeout: REFRESH_TIMEOUT_MS,
        readTimeout: REFRESH_TIMEOUT_MS
      })

      if (response.status === 401) {
        if (rejectedRefreshToken) {
          throw new TokenRefreshError('Refresh token was rejected by the server', true)
        }
        // The native player and downloader refresh tokens too. If one of them just replaced the refresh token then use the new one
        return this.requestNewTokens(serverConnectionConfig, refreshToken)
      }
      if (response.status !== 200) {
        throw new TokenRefreshError(`Token refresh request failed with status ${response.status}`)
      }

      const user = response.data?.user
      if (!user?.accessToken) {
        throw new TokenRefreshError('No access token in refresh response')
      }

      console.log('[nativeHttp] Successfully refreshed access token')
      return {
        accessToken: user.accessToken,
        // Refresh token gets returned when refresh token is sent in x-refresh-token header
        refreshToken: user.refreshToken
      }
    },

    /**
     * Updates the store and secure storage with new tokens
     * @param {Object} tokens - Object containing accessToken and refreshToken
     * @param {{ id: string, address: string, version: string }} serverConnectionConfig
     * @returns {Promise} - Promise that resolves when tokens are updated
     */
    async updateTokens(tokens, serverConnectionConfig) {
      // Update the config with new tokens
      const updatedConfig = {
        ...serverConnectionConfig,
        token: tokens.accessToken,
        refreshToken: tokens.refreshToken
      }

      // Save updated config to secure storage, persists refresh token in secure storage
      // If it cannot be saved the new access token still works, so continue
      const savedConfig = await $db.setServerConnectionConfig(updatedConfig).catch((error) => {
        console.error('[nativeHttp] Failed to save new tokens:', error)
        return null
      })

      // Update the store
      store.commit('user/setAccessToken', tokens.accessToken)

      // Re-authenticate socket if necessary
      if ($socket?.connected && !$socket.isAuthenticated) {
        $socket.sendAuthenticate()
      } else if (!$socket) {
        console.warn('[nativeHttp] Socket not available, cannot re-authenticate')
      }

      if (savedConfig) {
        store.commit('user/setServerConnectionConfig', savedConfig)
      }
    },

    /**
     * Logs the user out after the server rejected the refresh token
     * @param {string} serverConnectionConfigId
     * @returns {Promise} - Promise that resolves when logout is complete
     */
    async handleRefreshFailure(serverConnectionConfigId) {
      try {
        // Clear refresh token for server connection config
        await $db.clearRefreshToken(serverConnectionConfigId)

        // User may have switched to another server in the meantime
        const activeConfigId = store.getters['user/getServerConnectionConfigId']
        if (activeConfigId && activeConfigId !== serverConnectionConfigId) return

        console.log('[nativeHttp] Handling refresh failure - logging out user')

        // Clear store
        await store.dispatch('user/logout')

        // Redirect to login page
        if (window.location.pathname !== '/connect') {
          window.location.href = '/connect?error=refreshTokenFailed&serverConnectionConfigId=' + serverConnectionConfigId
        }
      } catch (error) {
        console.error('[nativeHttp] Failed to handle refresh failure:', error)
      }
    },

    get(url, options = {}) {
      return this.request('GET', url, undefined, options)
    },
    post(url, data, options = {}) {
      return this.request('POST', url, data, options)
    },
    patch(url, data, options = {}) {
      return this.request('PATCH', url, data, options)
    },
    delete(url, options = {}) {
      return this.request('DELETE', url, undefined, options)
    }
  }
  inject('nativeHttp', nativeHttp)
}
