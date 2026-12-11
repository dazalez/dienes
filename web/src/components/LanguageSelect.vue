<template>
  <n-dropdown :options="options" :value="current" @select="select">
    <n-button quaternary :aria-label="t('nav.language')" class="language">
      <template #icon><n-icon :component="TranslateOutlined" /></template>
      {{ current.toUpperCase() }}
    </n-button>
  </n-dropdown>
</template>

<script setup>
import { TranslateOutlined } from "@vicons/material"
import { NButton, NDropdown, NIcon } from "naive-ui"
import { computed } from "vue"
import { locale, locales, t } from "@/i18n"

const options = locales.map((l) => ({ key: l.value, label: l.label }))
const current = computed(() => locale.value)

function select(key) {
  locale.value = key
}
</script>

<style scoped>
.language {
  padding: 0 8px;
}
</style>
