<template>
  <n-config-provider
    :theme="themeStore.theme"
    :theme-overrides="themeStore.overrides"
    :locale="naiveLocale.locale"
    :date-locale="naiveLocale.date"
  >
    <n-global-style />
    <n-message-provider>
      <router-view v-if="route.meta.public" />
      <AppLayout v-else>
        <router-view />
      </AppLayout>
    </n-message-provider>
  </n-config-provider>
</template>

<script setup>
import { NConfigProvider, NGlobalStyle, NMessageProvider, dateEnUS, dateEsES, enUS, esES } from "naive-ui"
import { computed, provide } from "vue"
import { THEME_KEY } from "vue-echarts"
import { useRoute } from "vue-router"
import AppLayout from "@/components/AppLayout.vue"
import { locale } from "@/i18n"
import { useThemeStore } from "@/stores/theme"

const themeStore = useThemeStore()
const route = useRoute()
provide(THEME_KEY, () => (themeStore.name === "dark" ? "dark" : undefined))
const naiveLocale = computed(() =>
  locale.value === "es" ? { locale: esES, date: dateEsES } : { locale: enUS, date: dateEnUS }
)
</script>
