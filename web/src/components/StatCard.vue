<template>
  <n-card size="small" class="stat">
    <div class="label">
      <n-text depth="3">{{ label }}</n-text>
      <n-tooltip v-if="help">
        <template #trigger>
          <n-icon :component="InfoOutlined" :depth="3" class="help" />
        </template>
        {{ help }}
      </n-tooltip>
    </div>
    <div class="value">{{ value }}</div>
    <n-text v-if="caption" depth="3" class="caption">{{ caption }}</n-text>
  </n-card>
</template>

<script setup>
import { InfoOutlined } from "@vicons/material"
import { NCard, NIcon, NText, NTooltip } from "naive-ui"

defineProps({
  label: { type: String, required: true },
  value: { type: [String, Number], required: true },
  caption: { type: String, default: "" },
  help: { type: String, default: "" }
})
</script>

<style scoped>
.stat {
  height: 100%;
}
.label {
  display: flex;
  align-items: center;
  gap: 0.35rem;
}
.help {
  cursor: help;
}
.value {
  font-size: 1.75rem;
  font-weight: 600;
  line-height: 1.3;
  margin: 0.25rem 0;
}
.caption {
  font-size: 0.85rem;
}
</style>
