<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h1>{{ t("routing.title") }}</h1>
        <p>{{ t("routing.subtitle") }}</p>
      </div>
      <div class="table-header">
        <n-switch v-model:value="live">
          <template #checked>{{ t("common.live") }}</template>
          <template #unchecked>{{ t("common.paused") }}</template>
        </n-switch>
        <n-button size="small" :loading="loading" @click="refresh">
          <template #icon><n-icon :component="RefreshOutlined" /></template>
          {{ t("common.refresh") }}
        </n-button>
      </div>
    </div>

    <n-alert v-if="error" type="error" :title="t('routing.load_error')">{{ error }}</n-alert>
    <n-alert v-if="data && !data.enabled" type="info" :title="t('common.rerouting_off')">
      <span v-html="t('routing.off')" />
    </n-alert>

    <template v-if="data?.enabled">
      <n-card size="small">
        <template #header>
          {{ t("routing.routes") }} <n-text depth="3">· {{ data.routes.length }}</n-text>
        </template>
        <template #header-extra>
          <n-input v-model:value="routeSearch" clearable size="small" :placeholder="t('routing.domain')" class="search-input" />
        </template>
        <n-text depth="3" class="explain">{{ t("routing.routes_help") }}</n-text>
        <n-data-table :columns="routeColumns" :data="routes" :pagination="{ pageSize: 20 }" size="small" :row-key="(r) => r.name" :scroll-x="640" />
      </n-card>

      <n-card size="small">
        <template #header>
          {{ t("routing.open") }} <n-text depth="3">· {{ data.connections.active.length }}</n-text>
        </template>
        <n-data-table :columns="activeColumns" :data="data.connections.active" size="small" :row-key="(r) => r.id" :scroll-x="900" />
      </n-card>

      <n-card size="small" :title="t('routing.recent')">
        <n-data-table
          :columns="recentColumns"
          :data="data.connections.recent"
          :pagination="{ pageSize: 20 }"
          size="small"
          :row-key="(r) => r.id"
          :scroll-x="900"
        />
      </n-card>
    </template>
  </div>
</template>

<script setup>
import { RefreshOutlined } from "@vicons/material"
import { NAlert, NButton, NCard, NDataTable, NIcon, NInput, NSwitch, NTag, NText } from "naive-ui"
import { computed, h, ref } from "vue"
import { api } from "@/api"
import { bytes, duration, rejectReason, time } from "@/format"
import { t } from "@/i18n"
import { usePolling } from "@/polling"

const data = ref(null)
const live = ref(true)
const routeSearch = ref("")
const { loading, error, refresh } = usePolling(async () => {
  data.value = await api.get("/api/routing")
}, computed(() => (live.value ? 5_000 : 0)))

const routes = computed(() => {
  const s = routeSearch.value?.trim().toLowerCase()
  return s ? data.value.routes.filter((r) => r.name.includes(s)) : data.value.routes
})

const mono = (text) => h("span", { class: "mono" }, text)
const col = (key) => t(`routing.columns.${key}`)
const tag = (type, text) => h(NTag, { type, size: "small", round: true, bordered: false }, () => text)

const routeColumns = computed(() => [
  { title: col("domain"), key: "name", minWidth: 200, render: (r) => mono(r.name) },
  { title: col("addresses"), key: "addresses", minWidth: 200, render: (r) => mono(r.addresses.join(", ")) },
  { title: col("expires"), key: "expires_in_secs", width: 140, render: (r) => duration(r.expires_in_secs) }
])

const common = () => [
  { title: col("started"), key: "started", width: 110, render: (c) => time(c.started) },
  { title: col("client"), key: "client", width: 140, render: (c) => mono(c.client) },
  { title: col("protocol"), key: "protocol", width: 100, render: (c) => c.protocol.toUpperCase() },
  { title: col("domain"), key: "name", minWidth: 200, ellipsis: { tooltip: true }, render: (c) => mono(c.name ?? "–") },
  { title: col("target"), key: "target", width: 170, render: (c) => mono(c.target ?? "–") }
]
const activeColumns = computed(() => [
  ...common(),
  { title: col("open_for"), key: "duration_ms", width: 150, render: (c) => duration(c.duration_ms / 1000) }
])
const recentColumns = computed(() => [
  ...common(),
  {
    title: col("result"),
    key: "state",
    // The longest rejection reason, in English, needs 267px.
    width: 280,
    render: (c) => {
      if (c.state !== "rejected") return tag("success", t("routing.closed_after", { time: duration(c.duration_ms / 1000) }))
      const reason = rejectReason(c.reason)
      return tag(reason.tag, reason.label)
    }
  },
  {
    title: col("traffic"),
    key: "bytes",
    width: 170,
    render: (c) => (c.state === "rejected" ? "–" : `↑ ${bytes(c.bytes_to_server)} · ↓ ${bytes(c.bytes_to_client)}`)
  }
])
</script>

<style scoped>
.explain {
  display: block;
  margin-bottom: 0.75rem;
  font-size: 0.9rem;
}
</style>
