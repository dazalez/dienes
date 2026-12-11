import { darkTheme, useOsTheme } from "naive-ui"
import { defineStore } from "pinia"
import { computed, ref, watch } from "vue"
import { darkOverrides, lightOverrides } from "@/themes"

const KEY = "dienes-theme"

export const useThemeStore = defineStore("theme", () => {
  const os = useOsTheme()
  // "light", "dark" or "auto".
  const choice = ref(localStorage.getItem(KEY) ?? "auto")
  watch(choice, (value) => localStorage.setItem(KEY, value))

  const name = computed(() => (choice.value === "auto" ? (os.value ?? "light") : choice.value))
  const theme = computed(() => (name.value === "dark" ? darkTheme : null))
  const overrides = computed(() => (name.value === "dark" ? darkOverrides : lightOverrides))

  return { choice, name, theme, overrides }
})
