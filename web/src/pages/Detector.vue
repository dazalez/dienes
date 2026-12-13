<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h1>{{ t("detector.title") }}</h1>
        <p>{{ t("detector.subtitle") }}</p>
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

    <n-alert v-if="error" type="error" :title="t('detector.load_error')">{{ error }}</n-alert>
    <n-alert v-if="data && !data.enabled" type="info" :title="t('common.rerouting_off')">
      <span v-html="t('detector.off')" />
    </n-alert>

    <template v-if="data?.enabled">
      <n-grid cols="1 s:2 l:4" responsive="screen" :x-gap="16" :y-gap="16">
        <n-gi>
          <StatCard :label="t('detector.proxy')" :value="proxyState" :caption="status?.proxy?.address ?? ''" :help="t('detector.proxy_help')" />
        </n-gi>
        <n-gi>
          <StatCard
            :label="t('detector.blocked')"
            :value="count(data.counts.blocked)"
            :caption="t('detector.cached')"
            :help="t('detector.blocked_help')"
          />
        </n-gi>
        <n-gi>
          <StatCard
            :label="t('detector.reachable')"
            :value="count(data.counts.reachable)"
            :caption="t('detector.cached')"
            :help="t('detector.reachable_help')"
          />
        </n-gi>
        <n-gi>
          <StatCard :label="t('detector.down')" :value="count(data.counts.down)" :caption="t('detector.cached')" :help="t('detector.down_help')" />
        </n-gi>
      </n-grid>

      <n-card size="small" :title="t('detector.feeds')">
        <n-empty v-if="!data.feeds.length" :description="t('detector.no_feeds')" size="small" />
        <n-data-table v-else :columns="feedColumns" :data="data.feeds" size="small" :row-key="(f) => f.url" :scroll-x="900" />
      </n-card>

      <n-card size="small">
        <template #header>{{ t("detector.verdicts") }}</template>
        <template #header-extra>
          <div class="table-header">
            <n-radio-group v-model:value="verdict" size="small">
              <n-radio-button value="" :label="t('detector.all')" />
              <n-radio-button v-for="v in ['blocked', 'reachable', 'down']" :key="v" :value="v" :label="t(`detector.verdict.${v}`)" />
            </n-radio-group>
            <n-input v-model:value="ipSearch" clearable size="small" :placeholder="t('detector.address')" class="search-input" />
          </div>
        </template>
        <n-data-table :columns="verdictColumns" :data="verdicts" :pagination="{ pageSize: 20 }" size="small" :row-key="(v) => v.ip" :scroll-x="580" />
      </n-card>
    </template>
  </div>
</template>

<script setup>
import { RefreshOutlined } from "@vicons/material"
import { NAlert, NButton, NCard, NDataTable, NEmpty, NGi, NGrid, NIcon, NInput, NRadioButton, NRadioGroup, NSwitch, NTag } from "naive-ui"
import { computed, h, ref } from "vue"
import { api } from "@/api"
import StatCard from "@/components/StatCard.vue"
import { ago, count, duration } from "@/format"
import { t } from "@/i18n"
import { usePolling } from "@/polling"

const data = ref(null)
const live = ref(true)
const status = ref(null)
const verdict = ref("")
const ipSearch = ref("")
const { loading, error, refresh } = usePolling(async () => {
  const [detector, current] = await Promise.all([api.get("/api/detector"), api.get("/api/status")])
  data.value = detector
  status.value = current
}, computed(() => (live.value ? 10_000 : 0)))

const proxyState = computed(() => {
  const proxy = status.value?.proxy
  if (!proxy?.checked) return t("detector.checking")
  return t(proxy.healthy ? "detector.healthy" : "detector.unhealthy")
})

const verdicts = computed(() =>
  data.value.verdicts.filter(
    (v) => (!verdict.value || v.verdict === verdict.value) && (!ipSearch.value || v.ip.startsWith(ipSearch.value.trim()))
  )
)

const col = (key) => t(`detector.columns.${key}`)
const tag = (type, text) => h(NTag, { type, size: "small", round: true, bordered: false }, () => text)
const verdictTypes = { blocked: "warning", reachable: "success", down: "error" }

const feedColumns = computed(() => [
  { title: col("list"), key: "url", ellipsis: { tooltip: true }, render: (f) => h("span", { class: "mono" }, f.url) },
  { title: col("type"), key: "type", width: 100, render: (f) => t(f.type === "ips" ? "detector.ips" : "detector.domains") },
  {
    title: col("state"),
    key: "fresh",
    width: 150,
    render: (f) =>
      f.fresh
        ? tag("success", t("detector.up_to_date"))
        : f.age_secs === null
          ? tag("error", t("detector.never"))
          : tag("warning", t("detector.out_of_date"))
  },
  { title: col("entries"), key: "entries", width: 100, render: (f) => count(f.entries) },
  { title: col("fetched"), key: "age_secs", width: 140, render: (f) => (f.age_secs === null ? "–" : ago(f.age_secs)) },
  { title: col("error"), key: "error", ellipsis: { tooltip: true }, render: (f) => f.error ?? "–" }
])

const verdictColumns = computed(() => [
  { title: col("address"), key: "ip", minWidth: 160, render: (v) => h("span", { class: "mono" }, v.ip) },
  { title: col("verdict"), key: "verdict", width: 130, render: (v) => tag(verdictTypes[v.verdict], t(`detector.verdict.${v.verdict}`)) },
  { title: col("probed"), key: "age_secs", width: 150, render: (v) => ago(v.age_secs) },
  { title: col("expires"), key: "expires_in_secs", width: 140, render: (v) => duration(v.expires_in_secs) }
])
</script>
