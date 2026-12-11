<template>
  <n-layout>
    <n-layout-header bordered>
      <nav class="navbar layout-container">
        <router-link to="/" class="brand">
          <img src="/favicon.svg" alt="" class="logo" />
          <span>dienes</span>
        </router-link>
        <n-menu mode="horizontal" :value="route.name" :options="menu" responsive class="menu" />
        <div class="actions">
          <LanguageSelect />
          <n-dropdown :options="themeOptions" :value="themeStore.choice" @select="(key) => (themeStore.choice = key)">
            <n-button quaternary circle :aria-label="`${t('nav.theme')}: ${t(`nav.themes.${themeStore.choice}`)}`">
              <template #icon>
                <n-icon :component="themeIcons[themeStore.choice]" />
              </template>
            </n-button>
          </n-dropdown>
          <n-tooltip>
            <template #trigger>
              <n-button quaternary circle :aria-label="t('nav.logout', { user: session.username })" @click="logout">
                <template #icon><n-icon :component="ExitToAppOutlined" /></template>
              </n-button>
            </template>
            {{ t("nav.logout", { user: session.username }) }}
          </n-tooltip>
        </div>
      </nav>
    </n-layout-header>
    <n-layout-content>
      <main class="main layout-container">
        <slot />
      </main>
      <footer class="footer">
        <n-text depth="3">dienes {{ session.version }}</n-text>
      </footer>
    </n-layout-content>
  </n-layout>
</template>

<script setup>
import { BrightnessAutoOutlined, DarkModeOutlined, ExitToAppOutlined, LightModeOutlined } from "@vicons/material"
import { NButton, NDropdown, NIcon, NLayout, NLayoutContent, NLayoutHeader, NMenu, NText, NTooltip } from "naive-ui"
import { computed, h } from "vue"
import { RouterLink, useRoute, useRouter } from "vue-router"
import LanguageSelect from "@/components/LanguageSelect.vue"
import { t } from "@/i18n"
import { useSessionStore } from "@/stores/session"
import { useThemeStore } from "@/stores/theme"

const route = useRoute()
const router = useRouter()
const session = useSessionStore()
const themeStore = useThemeStore()

const link = (name) => ({
  key: name,
  label: () => h(RouterLink, { to: { name } }, { default: () => t(`nav.${name}`) })
})
const menu = computed(() => ["overview", "queries", "routing", "detector", "backup", "config"].map(link))

const themeIcons = { light: LightModeOutlined, dark: DarkModeOutlined, auto: BrightnessAutoOutlined }
const themeOptions = computed(() => ["light", "dark", "auto"].map((key) => ({ key, label: t(`nav.themes.${key}`) })))

async function logout() {
  await session.logout()
  router.push({ name: "login" })
}
</script>

<style scoped>
.navbar {
  height: 64px;
  padding: 0 32px;
  display: flex;
  align-items: center;
  gap: 2rem;
}
.brand {
  display: flex;
  align-items: center;
  gap: 0.6rem;
  font-weight: 600;
  font-size: 1.2rem;
  color: inherit;
  text-decoration: none;
}
.logo {
  height: 32px;
}
.menu {
  flex: 1;
  min-width: 0;
}
.actions {
  display: flex;
  align-items: center;
  gap: 0.25rem;
}
.footer {
  height: 64px;
  display: flex;
  align-items: center;
  justify-content: center;
}
</style>
