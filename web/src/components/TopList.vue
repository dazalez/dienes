<template>
  <n-card :title="title" size="small" class="top">
    <n-empty v-if="!items.length" size="small" :description="t('common.nothing')" />
    <ol v-else class="list">
      <li v-for="item in items" :key="String(item.key)">
        <div class="row">
          <span class="mono name" :title="String(item.key)">{{ format ? format(item.key) : item.key }}</span>
          <span class="numeric">{{ count(item.count) }}</span>
        </div>
        <n-progress
          type="line"
          :percentage="(100 * item.count) / items[0].count"
          :show-indicator="false"
          :height="4"
          :border-radius="4"
        />
      </li>
    </ol>
  </n-card>
</template>

<script setup>
import { NCard, NEmpty, NProgress } from "naive-ui"
import { count } from "@/format"
import { t } from "@/i18n"

defineProps({
  title: { type: String, required: true },
  items: { type: Array, required: true },
  format: { type: Function, default: null }
})
</script>

<style scoped>
.top {
  height: 100%;
}
.list {
  list-style: none;
  padding: 0;
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 0.6rem;
}
.row {
  display: flex;
  justify-content: space-between;
  gap: 1rem;
}
.name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
