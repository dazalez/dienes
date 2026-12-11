export class ApiError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

let onUnauthorized = () => {}

export function setUnauthorizedHandler(handler) {
  onUnauthorized = handler
}

async function request(method, path, body, type = "application/json") {
  const raw = type !== "application/json"
  const response = await fetch(path, {
    method,
    headers: body === undefined ? {} : { "Content-Type": type },
    body: body === undefined || raw ? body : JSON.stringify(body),
    credentials: "same-origin"
  })
  const data = await response.json().catch(() => ({}))
  if (!response.ok) {
    if (response.status === 401 && !path.endsWith("/login") && !path.endsWith("/session")) {
      onUnauthorized()
    }
    throw new ApiError(response.status, data.error ?? response.statusText)
  }
  return data
}

export const api = {
  get: (path, params) => {
    const query = params ? `?${new URLSearchParams(params)}` : ""
    return request("GET", path + query)
  },
  post: (path, body) => request("POST", path, body),
  upload: (path, file) => request("POST", path, file, "application/octet-stream")
}
