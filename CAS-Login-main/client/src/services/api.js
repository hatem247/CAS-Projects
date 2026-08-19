const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api'

const TOKEN_KEYS = {
  SSO: 'cas_sso_token',
  LEGACY_JWT: 'cas_jwt_token',
  SYSTEM_JWT_PREFIX: 'cas_system_jwt_',
  USER: 'cas_user_info',
}

const getSystemJwtKey = (businessEntityId) =>
  `${TOKEN_KEYS.SYSTEM_JWT_PREFIX}${businessEntityId}`

export const tokenStorage = {
  getSsoToken: () => localStorage.getItem(TOKEN_KEYS.SSO),
  // Kept only for old sessions. New system tokens are never shared between apps.
  getJwtToken: () => localStorage.getItem(TOKEN_KEYS.LEGACY_JWT),
  getSystemJwtToken: (businessEntityId) =>
    localStorage.getItem(getSystemJwtKey(businessEntityId)),
  getUser: () => {
    try {
      const raw = localStorage.getItem(TOKEN_KEYS.USER)
      return raw ? JSON.parse(raw) : null
    } catch {
      return null
    }
  },
  saveSession: (data) => {
    if (data?.ssoToken) localStorage.setItem(TOKEN_KEYS.SSO, data.ssoToken)
    if (data?.jwtToken && data?.businessEntityId) {
      localStorage.setItem(getSystemJwtKey(data.businessEntityId), data.jwtToken)
    }

    const userInfo = {
      accountId: data?.accountId,
      email: data?.email,
      fullNameEn: data?.fullNameEn,
      fullNameAr: data?.fullNameAr,
      role: data?.role,
      businessEntityId: data?.businessEntityId,
      businessEntityName: data?.businessEntityName,
      ssoExpiresAt: data?.ssoExpiresAt,
      jwtExpiresAt: data?.jwtExpiresAt,
    }
    localStorage.setItem(TOKEN_KEYS.USER, JSON.stringify(userInfo))
  },
  clearSession: () => {
    localStorage.removeItem(TOKEN_KEYS.SSO)
    localStorage.removeItem(TOKEN_KEYS.LEGACY_JWT)
    localStorage.removeItem(TOKEN_KEYS.USER)
    Object.keys(localStorage)
      .filter((key) => key.startsWith(TOKEN_KEYS.SYSTEM_JWT_PREFIX))
      .forEach((key) => localStorage.removeItem(key))
  },
  clearSystemSession: (businessEntityId) => {
    // End the shared CAS session, but retain JWTs issued to the other systems.
    localStorage.removeItem(TOKEN_KEYS.SSO)
    localStorage.removeItem(TOKEN_KEYS.USER)
    localStorage.removeItem(getSystemJwtKey(businessEntityId))
  },
}

async function request(endpoint, options = {}) {
  const url = `${API_BASE_URL}${endpoint}`
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  }

  const jwt = tokenStorage.getSsoToken() || tokenStorage.getJwtToken()
  if (jwt && !headers['Authorization']) {
    headers['Authorization'] = `Bearer ${jwt}`
  }

  const response = await fetch(url, {
    ...options,
    headers,
  })

  const responseData = await response.json().catch(() => null)

  if (!response.ok) {
    const errorMessage =
      responseData?.message ||
      responseData?.title ||
      responseData?.errors?.[0] ||
      `Request failed with status ${response.status}`
    const error = new Error(errorMessage)
    error.status = response.status
    error.data = responseData
    throw error
  }

  return responseData
}

export const authApi = {
  login: async (email, password, businessEntityId) => {
    const payload = { email, password, businessEntityId }
    const result = await request('/Auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    })

    if (result?.data) {
      tokenStorage.saveSession(result.data)
    }

    return result
  },

  exchangeToken: async (businessEntityId) => {
    const ssoToken = tokenStorage.getSsoToken()
    const result = await request('/Auth/switch', {
      method: 'POST',
      body: JSON.stringify({ businessEntityId }),
      headers: ssoToken ? { 'Authorization': `Bearer ${ssoToken}` } : {},
    })
    if (result?.data?.jwtToken) {
      localStorage.setItem(getSystemJwtKey(businessEntityId), result.data.jwtToken)
    }
    return result
  },

  validateToken: async () => {
    return await request('/Auth/validate', {
      method: 'POST',
    })
  },

  getBusinessEntities: async () => {
    return await request('/BusinessEntity', {
      method: 'GET',
    })
  },

  getMyBusinessEntities: async () => {
    return await request('/BusinessEntity/my-entities', {
      method: 'GET',
    })
  },
}
