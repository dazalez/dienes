import { defineStore } from "pinia"
import { ref } from "vue"
import { api } from "@/api"

export const useSessionStore = defineStore("session", () => {
  const username = ref(null)
  const version = ref("")
  const checked = ref(false)

  async function check() {
    try {
      const session = await api.get("/api/session")
      username.value = session.username
      version.value = session.version
    } catch {
      username.value = null
    }
    checked.value = true
    return username.value !== null
  }

  async function login(user, password) {
    await api.post("/api/login", { username: user, password })
    return check()
  }

  async function logout() {
    await api.post("/api/logout", {})
    username.value = null
  }

  return { username, version, checked, check, login, logout }
})
