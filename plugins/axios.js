export default function ({ $axios, store }) {
  $axios.onRequest((config) => {
    console.log('[Axios] Making request to ' + config.url)
    if (config.url.startsWith('http:') || config.url.startsWith('https:') || config.url.startsWith('capacitor:')) {
      return
    }

    const bearerToken = store.getters['user/getToken']
    if (bearerToken) {
      config.headers.common['Authorization'] = `Bearer ${bearerToken}`
    } else {
      console.warn('[Axios] No Bearer Token for request')
    }

    const serverUrl = store.getters['user/getServerAddress']
    if (serverUrl) {
      config.url = `${serverUrl}${config.url}`
    }
    console.log('[Axios] Request out', config.url)
  })

  $axios.onError(async (error) => {
    const originalRequest = error.config
    const code = parseInt(error.response && error.response.status)
    const message = error.response ? error.response.data || 'Unknown Error' : 'Unknown Error'

    console.error('Axios error', code, message)

    // Handle 401 Unauthorized (token expired)
    if (code === 401 && !originalRequest._retry) {
      originalRequest._retry = true

      // Shared by all requests that fail while refreshing. Logs the user out if the refresh token was rejected
      const newAccessToken = await store.dispatch('user/refreshToken')

      // Retry the original request with the new token
      if (!originalRequest.headers) {
        originalRequest.headers = {}
      }
      originalRequest.headers['Authorization'] = `Bearer ${newAccessToken}`
      return $axios(originalRequest)
    }

    return Promise.reject(error)
  })
}
