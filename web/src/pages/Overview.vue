<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h1>{{ t("overview.title") }}</h1>
        <p>
          {{ t("overview.subtitle") }}
          <template v-if="live">{{ t("overview.updated_every", { secs: refreshEvery / 1000 }) }}</template>
        </p>
      </div>
      <div class="table-header">
        <n-radio-group v-model:value="range" size="small">
          <n-radio-button v-for="r in ranges" :key="r" :value="r" :label="t(`overview.ranges.${r}`)" />
        </n-radio-group>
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

    <n-alert v-if="error" type="error" :title="t('overview.load_error')">{{ error }}</n-alert>

    <n-card v-if="status" size="small">
      <div class="status">
        <div v-for="item in statusItems" :key="item.label" class="status-item">
          <n-text depth="3">{{ item.label }}</n-text>
          <n-tag v-if="item.tag" :type="item.tag" size="small" round :bordered="false">{{ item.value }}</n-tag>
          <span v-else>{{ item.value }}</span>
        </div>
      </div>
    </n-card>

    <template v-if="data">
      <n-grid cols="1 s:2 l:4" responsive="screen" :x-gap="16" :y-gap="16">
        <n-gi>
          <StatCard
            :label="t('overview.kpi.queries')"
            :value="count(totals.queries)"
            :caption="t('overview.kpi.queries_caption', { n: perMinute })"
            :help="t('overview.kpi.queries_help')"
          />
        </n-gi>
        <n-gi>
          <StatCard
            :label="t('overview.kpi.cache')"
            :value="percent(byPath('cache'), totals.queries)"
            :caption="t('overview.kpi.cache_caption', { n: count(byPath('cache')) })"
            :help="t('overview.kpi.cache_help')"
          />
        </n-gi>
        <n-gi>
          <StatCard
            :label="t('overview.kpi.latency')"
            :value="ms(totals.mean_ms)"
            :caption="t('overview.kpi.latency_caption', { value: ms(totals.p95_ms) })"
            :help="t('overview.kpi.latency_help')"
          />
        </n-gi>
        <n-gi>
          <StatCard
            :label="t('overview.kpi.changed')"
            :value="count(changed)"
            :caption="
              t('overview.kpi.changed_caption', {
                rerouted: count(decided('rerouted')),
                substituted: count(decided('substituted')),
                filtered: count(decided('filtered'))
              })
            "
            :help="t('overview.kpi.changed_help')"
          />
        </n-gi>
        <n-gi>
          <StatCard
            :label="t('overview.kpi.tunnels')"
            :value="count(totals.forwarded)"
            :caption="t('overview.kpi.tunnels_caption', { rejected: count(totals.rejected), open: status?.tunnels_active ?? 0 })"
            :help="t('overview.kpi.tunnels_help')"
          />
        </n-gi>
        <n-gi>
          <StatCard
            :label="t('overview.kpi.traffic')"
            :value="bytes(totals.bytes_to_server + totals.bytes_to_client)"
            :caption="`↑ ${bytes(totals.bytes_to_server)} · ↓ ${bytes(totals.bytes_to_client)}`"
            :help="t('overview.kpi.traffic_help')"
          />
        </n-gi>
        <n-gi>
          <StatCard
            :label="t('overview.kpi.probes')"
            :value="count(totals.probes[0] + totals.probes[1] + totals.probes[2])"
            :caption="
              t('overview.kpi.probes_caption', {
                blocked: count(totals.probes[1]),
                reachable: count(totals.probes[0]),
                down: count(totals.probes[2])
              })
            "
            :help="t('overview.kpi.probes_help')"
          />
        </n-gi>
        <n-gi>
          <StatCard
            :label="t('overview.kpi.failures')"
            :value="count(totals.upstream_failures)"
            :caption="t('overview.kpi.failures_caption', { stale: count(byPath('stale')), failed: count(byPath('failed')) })"
            :help="t('overview.kpi.failures_help')"
          />
        </n-gi>
      </n-grid>

      <n-grid cols="1 l:2" responsive="screen" :x-gap="16" :y-gap="16">
        <n-gi>
          <n-card :title="t('overview.charts.paths')" size="small">
            <v-chart class="chart" :option="pathsChart" autoresize />
          </n-card>
        </n-gi>
        <n-gi>
          <n-card :title="t('overview.charts.decisions')" size="small">
            <v-chart class="chart" :option="decisionsChart" autoresize />
          </n-card>
        </n-gi>
        <n-gi>
          <n-card :title="t('overview.charts.latency')" size="small">
            <v-chart class="chart" :option="latencyChart" autoresize />
          </n-card>
        </n-gi>
        <n-gi>
          <n-card :title="t('overview.charts.traffic')" size="small">
            <v-chart class="chart" :option="trafficChart" autoresize />
          </n-card>
        </n-gi>
      </n-grid>

      <n-alert v-if="!data.tops" type="info" :title="t('overview.tops_off_title')">
        <span v-html="t('overview.tops_off')" />
      </n-alert>
      <template v-else>
        <n-text v-if="topsShort" depth="3">{{ t("overview.tops_window", { time: duration(data.tops.window_secs) }) }}</n-text>
        <n-grid cols="1 m:2 l:4" responsive="screen" :x-gap="16" :y-gap="16">
          <n-gi><TopList :title="t('overview.top_domains')" :items="data.tops.domains" /></n-gi>
          <n-gi><TopList :title="t('overview.top_changed')" :items="data.tops.affected" /></n-gi>
          <n-gi><TopList :title="t('overview.top_clients')" :items="data.tops.clients" /></n-gi>
          <n-gi>
            <n-card :title="t('overview.record_types')" size="small" class="fill">
              <v-chart class="donut" :option="qtypesChart" autoresize />
            </n-card>
          </n-gi>
        </n-grid>
      </template>
    </template>
    <n-spin v-else-if="!error" class="loading" />
  </div>
</template>

<script setup>
import { RefreshOutlined } from "@vicons/material"
import { NAlert, NButton, NCard, NGi, NGrid, NIcon, NRadioButton, NRadioGroup, NSpin, NSwitch, NTag, NText } from "naive-ui"
import { computed, ref, watch } from "vue"
import VChart from "vue-echarts"
import { api } from "@/api"
import { barsOption, donutOption, linesOption, stackedOption, useChartTheme } from "@/charts"
import StatCard from "@/components/StatCard.vue"
import TopList from "@/components/TopList.vue"
import { bytes, count, decision, duration, ms, path, percent, qtype } from "@/format"
import { t } from "@/i18n"
import { usePolling } from "@/polling"

const ranges = ["1h", "24h", "7d", "30d"]
// Answers whose addresses the policy changed; the same set in the KPI, the chart and the top list.
const changedDecisions = ["filtered", "substituted", "rerouted"]
const rangeMs = { "1h": 3_600_000, "24h": 86_400_000, "7d": 7 * 86_400_000, "30d": 30 * 86_400_000 }
const range = ref(localStorage.getItem("dienes-range") ?? "24h")
const data = ref(null)
const status = ref(null)
const live = ref(true)
const theme = useChartTheme()
const refreshEvery = computed(() => (range.value === "1h" ? 10_000 : 60_000))

const { loading, error, refresh } = usePolling(async () => {
  const [overview, current] = await Promise.all([
    api.get("/api/overview", { range: range.value }),
    api.get("/api/status")
  ])
  data.value = overview
  status.value = current
}, computed(() => (live.value ? refreshEvery.value : 0)))

watch(range, (value) => {
  localStorage.setItem("dienes-range", value)
  data.value = null
  refresh()
})

// Recomputed with every fetch, since it reads `data`. Points sit at the start of their step and bars
// are centred on them, so the axis runs from half a step before the first step to half after the last.
const span = computed(() => {
  if (!data.value) return null
  const step = data.value.step_secs * 1000
  const now = Date.now()
  const first = Math.floor((now - rangeMs[range.value]) / step) * step
  return [first - step / 2, Math.floor(now / step) * step + step / 2]
})
// Top lists are counted in 10-minute buckets, so a full range can fall short by up to one.
const topsShort = computed(() => data.value.tops.window_secs * 1000 + 600_000 < rangeMs[range.value])
const totals = computed(() => data.value.totals)
const byPath = (name) => totals.value.paths[data.value.paths.indexOf(name)] ?? 0
const decisionIndex = (name) => data.value.decisions.indexOf(name)
const decided = (name) => totals.value.decisions[decisionIndex(name)] ?? 0
const changed = computed(() => changedDecisions.reduce((sum, name) => sum + decided(name), 0))
const perMinute = computed(() => {
  const minutes = data.value.covered_secs / 60
  return minutes ? count(Math.round(totals.value.queries / minutes)) : "–"
})

const statusItems = computed(() => {
  const s = status.value
  const st = (key) => t(`overview.status.${key}`)
  const proxy = !s.rerouting
    ? { value: st("rerouting_off"), tag: "default" }
    : !s.proxy?.checked
      ? { value: st("checking"), tag: "info" }
      : s.proxy.healthy
        ? { value: st("healthy"), tag: "success" }
        : { value: st("unhealthy"), tag: "error" }
  const feeds = {
    active: { value: st("block_active"), tag: "warning" },
    inactive: { value: st("no_block"), tag: "success" },
    unknown: { value: st("unavailable"), tag: "error" }
  }
  return [
    { label: st("proxy"), ...proxy },
    { label: st("feed"), ...(feeds[s.feed] ?? { value: st("not_configured"), tag: "default" }) },
    { label: st("query_log"), value: st(s.query_log ? "on" : "off"), tag: s.query_log ? "info" : "default" },
    { label: st("uptime"), value: duration(s.uptime_secs) },
    { label: st("upstreams"), value: s.upstreams.join(", ") }
  ]
})

const labelsOf = (names, info) => Object.fromEntries(names.map((name) => [name, info(name).label]))
const colorsOf = (names, info) => names.map((name) => theme.value.tagColor(info(name).tag))

const pathsChart = computed(() =>
  stackedOption(theme.value, {
    points: data.value.points,
    span: span.value,
    names: data.value.paths,
    labels: labelsOf(data.value.paths, path),
    colors: colorsOf(data.value.paths, path),
    value: (p, i) => p.paths[i],
    formatter: (v) => count(v)
  })
)
const decisionsChart = computed(() =>
  stackedOption(theme.value, {
    points: data.value.points,
    span: span.value,
    names: changedDecisions,
    labels: labelsOf(changedDecisions, decision),
    colors: colorsOf(changedDecisions, decision),
    value: (p, i) => p.decisions[decisionIndex(changedDecisions[i])],
    kind: "bar",
    formatter: (v) => count(v)
  })
)
const latencyChart = computed(() =>
  linesOption(theme.value, {
    points: data.value.points,
    span: span.value,
    lines: [
      { name: t("overview.charts.mean"), value: (p) => p.mean_ms },
      { name: "p95", value: (p) => p.p95_ms }
    ],
    formatter: (v) => (v === null || v === undefined ? "–" : ms(v))
  })
)
const trafficChart = computed(() =>
  barsOption(theme.value, {
    points: data.value.points,
    span: span.value,
    name: t("overview.charts.traffic"),
    value: (p) => p.bytes,
    formatter: (v) => bytes(v)
  })
)
const qtypesChart = computed(() => {
  const all = data.value.tops.qtypes
  const shown = all.slice(0, 4).map((c) => ({ name: qtype(c.key), value: c.count }))
  const rest = all.slice(4).reduce((sum, c) => sum + c.count, 0)
  if (rest) shown.push({ name: t("overview.charts.other"), value: rest, other: true })
  return donutOption(theme.value, { items: shown, formatter: count })
})
</script>

<style scoped>
.status {
  display: flex;
  flex-wrap: wrap;
  gap: 1rem 2.5rem;
}
.status-item {
  display: flex;
  flex-direction: column;
  gap: 0.2rem;
  align-items: flex-start;
}
.donut {
  height: 220px;
}
.fill {
  height: 100%;
}
.loading {
  align-self: center;
  margin: 4rem;
}
</style>
