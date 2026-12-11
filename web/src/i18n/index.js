// A small in-house i18n: the current language, its messages and `t(key, params)`.
import { computed, ref, watchEffect } from "vue"
import en from "./en"
import es from "./es"

const KEY = "dienes-locale"
const messages = { en, es }

export const locales = [
  { value: "en", label: "English" },
  { value: "es", label: "Español" }
]

function initial() {
  const saved = localStorage.getItem(KEY)
  if (saved in messages) return saved
  return navigator.language?.toLowerCase().startsWith("es") ? "es" : "en"
}

export const locale = ref(initial())

watchEffect(() => {
  localStorage.setItem(KEY, locale.value)
  document.documentElement.lang = locale.value
})

function lookup(dictionary, key) {
  return key.split(".").reduce((node, part) => node?.[part], dictionary)
}

/** The message at `key` (dotted path) in the current language, falling back to English. */
export function t(key, params) {
  const message = lookup(messages[locale.value], key) ?? lookup(en, key) ?? key
  if (!params || typeof message !== "string") return message
  return message.replace(/\{(\w+)\}/g, (match, name) => (name in params ? params[name] : match))
}

/** Reactive messages for templates: `useI18n()` gives `{ t, locale }`. */
export function useI18n() {
  return { t, locale: computed(() => locale.value) }
}
