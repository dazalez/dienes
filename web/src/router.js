import { createRouter, createWebHistory } from "vue-router"
import { setUnauthorizedHandler } from "@/api"
import { useSessionStore } from "@/stores/session"

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: "/login", name: "login", component: () => import("@/pages/Login.vue"), meta: { public: true } },
    { path: "/", name: "overview", component: () => import("@/pages/Overview.vue") },
    { path: "/queries", name: "queries", component: () => import("@/pages/Queries.vue") },
    { path: "/routing", name: "routing", component: () => import("@/pages/Routing.vue") },
    { path: "/detector", name: "detector", component: () => import("@/pages/Detector.vue") },
    { path: "/backup", name: "backup", component: () => import("@/pages/Backup.vue") },
    { path: "/config", name: "config", component: () => import("@/pages/Config.vue") },
    { path: "/:rest(.*)*", redirect: "/" }
  ]
})

router.beforeEach(async (to) => {
  const session = useSessionStore()
  if (!session.checked) await session.check()
  if (!to.meta.public && !session.username) {
    return { name: "login", query: to.fullPath === "/" ? {} : { next: to.fullPath } }
  }
  if (to.name === "login" && session.username) return { name: "overview" }
})

setUnauthorizedHandler(() => {
  useSessionStore().username = null
  if (router.currentRoute.value.name !== "login") {
    router.push({ name: "login", query: { next: router.currentRoute.value.fullPath } })
  }
})
