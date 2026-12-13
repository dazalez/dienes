<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h1>{{ t("queries.title") }}</h1>
        <p>{{ t("queries.subtitle") }}</p>
      </div>
      <div class="table-header">
        <n-switch v-model:value="live" :disabled="!enabled">
          <template #checked>{{ t("common.live") }}</template>
          <template #unchecked>{{ t("common.paused") }}</template>
        </n-switch>
        <n-button size="small" :loading="loading" @click="refresh">
          <template #icon><n-icon :component="RefreshOutlined" /></template>
          {{ t("common.refresh") }}
        </n-button>
      </div>
    </div>

    <n-alert v-if="!enabled" type="info" :title="t('queries.off_title')">
      <span v-html="t('queries.off')" />
    </n-alert>
    <n-alert v-if="error" type="error" :title="t('queries.load_error')">{{ error }}</n-alert>

    <div class="table-header">
      <n-input v-model:value="search" clearable :placeholder="t('queries.search')" class="search-input" :disabled="!enabled" />
      <n-select
        v-model:value="decisionFilter"
        clearable
        :placeholder="t('queries.decision')"
        :options="decisionOptions"
        class="filter"
        :disabled="!enabled"
      />
      <n-select v-model:value="pathFilter" clearable :placeholder="t('queries.path')" :options="pathOptions" class="filter" :disabled="!enabled" />
      <n-select
        v-model:value="type"
        clearable
        filterable
        :placeholder="t('queries.type')"
        :options="qtypeOptions"
        class="filter-small"
        :disabled="!enabled"
      />
    </div>

    <n-data-table
      remote
      :columns="columns"
      :data="rows"
      :row-key="(row) => row.id"
      :pagination="pagination"
      :loading="loading && !rows.length"
      :scroll-x="1100"
      size="small"
      @update:page="(page) => ((pagination.page = page), refresh())"
      @update:page-size="(size) => ((pagination.pageSize = size), (pagination.page = 1), refresh())"
    />
  </div>
</template>

<script setup>
import { RefreshOutlined } from "@vicons/material"
import { NAlert, NButton, NDataTable, NIcon, NInput, NSelect, NSwitch, NTag, NTooltip } from "naive-ui"
import { computed, h, onBeforeUnmount, reactive, ref, watch } from "vue"
import { api } from "@/api"
import QueryFlow from "@/components/QueryFlow.vue"
import { decision, decisionNames, micros, path, pathNames, qtype, qtypeOptions, rcode, time } from "@/format"
import { t } from "@/i18n"
import { usePolling } from "@/polling"
import { useThemeStore } from "@/stores/theme"
import { tagProps } from "@/themes"

const themeStore = useThemeStore()
const rows = ref([])
const enabled = ref(true)
const live = ref(true)
const search = ref("")
const decisionFilter = ref(null)
const pathFilter = ref(null)
const type = ref(null)
const pagination = reactive({
  page: 1,
  pageSize: 50,
  itemCount: 0,
  showSizePicker: true,
  pageSizes: [25, 50, 100, 200],
  prefix: ({ itemCount }) => t("queries.count", { n: itemCount })
})

const { loading, error, refresh } = usePolling(
  async () => {
    const page = await api.get("/api/queries", {
      search: search.value?.trim() ?? "",
      decision: decisionFilter.value ?? "",
      path: pathFilter.value ?? "",
      qtype: type.value ?? "",
      offset: (pagination.page - 1) * pagination.pageSize,
      limit: pagination.pageSize
    })
    enabled.value = page.enabled
    pagination.itemCount = page.total
    rows.value = page.items
  },
  computed(() => (live.value && enabled.value && pagination.page === 1 ? 3_000 : 0))
)

let debounce = null
watch([search, decisionFilter, pathFilter, type], () => {
  clearTimeout(debounce)
  debounce = setTimeout(() => {
    pagination.page = 1
    refresh()
  }, 250)
})

// On a phone only the first columns fit: the queried name goes first.
const narrowQuery = window.matchMedia("(max-width: 640px)")
const narrow = ref(narrowQuery.matches)
const onNarrow = (e) => (narrow.value = e.matches)
narrowQuery.addEventListener("change", onNarrow)
onBeforeUnmount(() => narrowQuery.removeEventListener("change", onNarrow))

const decisionOptions = computed(() => decisionNames.map((value) => ({ value, label: decision(value).label })))
const pathOptions = computed(() => pathNames.map((value) => ({ value, label: path(value).label })))

function tag(info) {
  const label = h(NTag, { ...tagProps(info.tag, themeStore.name), size: "small", round: true }, () => info.label)
  return h(NTooltip, null, { trigger: () => label, default: () => info.help })
}

const columns = computed(() => {
  const name = {
    title: t("queries.columns.name"),
    key: "name",
    minWidth: narrow.value ? 200 : 260,
    ellipsis: { tooltip: true },
    render: (row) => h("span", { class: "mono" }, row.name || "–")
  }
  const timeAndClient = [
    { title: t("queries.columns.time"), key: "at", width: 170, render: (row) => h("span", { class: "numeric" }, time(row.at, { day: true })) },
    { title: t("queries.columns.client"), key: "client", width: 140, render: (row) => h("span", { class: "mono" }, row.client) }
  ]
  return [
    { type: "expand", renderExpand: (row) => h(QueryFlow, { query: row }) },
    ...(narrow.value ? [name, ...timeAndClient] : [...timeAndClient, name]),
    ...rest.value
  ]
})

const rest = computed(() => [
  { title: t("queries.columns.type"), key: "qtype", width: 80, render: (row) => (row.qtype ? qtype(row.qtype) : "–") },
  { title: t("queries.columns.path"), key: "path", width: 110, render: (row) => tag(path(row.path)) },
  { title: t("queries.columns.decision"), key: "decision", width: 140, render: (row) => tag(decision(row.decision)) },
  {
    title: t("queries.columns.answer"),
    key: "answer",
    minWidth: 180,
    ellipsis: { tooltip: true },
    render: (row) =>
      row.rcode !== 0
        ? h("span", { class: "muted" }, rcode(row.rcode))
        : h("span", { class: "mono" }, row.addresses.join(", ") || (row.decision === "suppressed" ? t("queries.no_records") : "–"))
  },
  {
    title: t("queries.columns.elapsed"),
    key: "elapsed_us",
    width: 110,
    align: "right",
    render: (row) => h("span", { class: "numeric" }, micros(row.elapsed_us))
  }
])
</script>

<style scoped>
.filter {
  width: 11rem;
}
.filter-small {
  width: 8rem;
}
@media (max-width: 640px) {
  .filter,
  .filter-small {
    flex: 1 1 8rem;
  }
}
</style>
