<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h1>{{ t("backup.title") }}</h1>
        <p>{{ t("backup.subtitle") }}</p>
      </div>
      <n-button size="small" :loading="loading" @click="refresh">
        <template #icon><n-icon :component="RefreshOutlined" /></template>
        {{ t("common.refresh") }}
      </n-button>
    </div>

    <n-alert v-if="error" type="error" :title="t('backup.load_error')">{{ error }}</n-alert>
    <n-alert v-if="status && !storage" type="info" :title="t('backup.off_title')">
      <span v-html="t('backup.off')" />
    </n-alert>

    <template v-if="storage">
      <n-grid cols="1 s:2" responsive="screen" :x-gap="16" :y-gap="16">
        <n-gi>
          <StatCard :label="t('backup.size')" :value="bytes(storage.size_bytes)" />
        </n-gi>
        <n-gi>
          <StatCard :label="t('backup.retention')" :value="retention(storage.retention_secs)" />
        </n-gi>
      </n-grid>

      <n-grid cols="1 m:3" responsive="screen" :x-gap="16" :y-gap="16">
        <n-gi>
          <n-card size="small" :title="t('backup.export')" class="action">
            <n-text depth="3">{{ t("backup.export_help") }}</n-text>
            <template #action>
              <n-button tag="a" href="/api/backup" :download="fileName()">
                <template #icon><n-icon :component="FileDownloadOutlined" /></template>
                {{ t("backup.download") }}
              </n-button>
            </template>
          </n-card>
        </n-gi>
        <n-gi>
          <n-card size="small" :title="t('backup.import')" class="action">
            <n-text depth="3">{{ t("backup.import_help") }}</n-text>
            <template #action>
              <input ref="picker" type="file" accept=".sqlite,.db,application/vnd.sqlite3" hidden @change="picked" />
              <n-popconfirm :show="file !== null" :positive-text="t('backup.replace')" @positive-click="upload" @negative-click="clear" @clickoutside="clear">
                <template #trigger>
                  <n-button :loading="importing" @click="picker.click()">
                    <template #icon><n-icon :component="FileUploadOutlined" /></template>
                    {{ t("backup.choose") }}
                  </n-button>
                </template>
                {{ t("backup.confirm", { file: file?.name ?? "" }) }}
              </n-popconfirm>
            </template>
          </n-card>
        </n-gi>
        <n-gi>
          <n-card size="small" :title="t('backup.prune')" class="action">
            <n-text depth="3">{{ t("backup.prune_help") }}</n-text>
            <template #action>
              <n-button :loading="pruning" @click="prune">
                <template #icon><n-icon :component="CleaningServicesOutlined" /></template>
                {{ t("backup.prune_now") }}
              </n-button>
            </template>
          </n-card>
        </n-gi>
      </n-grid>
    </template>
  </div>
</template>

<script setup>
import { CleaningServicesOutlined, FileDownloadOutlined, FileUploadOutlined, RefreshOutlined } from "@vicons/material"
import { NAlert, NButton, NCard, NGi, NGrid, NIcon, NPopconfirm, NText, useMessage } from "naive-ui"
import { computed, ref } from "vue"
import { api } from "@/api"
import StatCard from "@/components/StatCard.vue"
import { bytes, duration } from "@/format"
import { t } from "@/i18n"
import { usePolling } from "@/polling"

const message = useMessage()
const status = ref(null)
const picker = ref(null)
const file = ref(null)
const retention = (secs) => (secs % 86400 === 0 ? t("backup.retention_value", { days: secs / 86400 }) : duration(secs))
const importing = ref(false)
const pruning = ref(false)
const { loading, error, refresh } = usePolling(async () => {
  status.value = await api.get("/api/status")
}, 30_000)

const storage = computed(() => status.value?.storage)

function fileName() {
  return `dienes-${new Date().toISOString().slice(0, 10)}.sqlite`
}

function picked(event) {
  file.value = event.target.files[0] ?? null
}

function clear() {
  file.value = null
  picker.value.value = ""
}

async function upload() {
  const chosen = file.value
  clear()
  importing.value = true
  try {
    await api.upload("/api/backup", chosen)
    message.success(t("backup.imported"))
    refresh()
  } catch (e) {
    message.error(t("backup.import_error", { error: e.message }))
  } finally {
    importing.value = false
  }
}

async function prune() {
  pruning.value = true
  try {
    const { size_bytes } = await api.post("/api/backup/prune", {})
    message.success(t("backup.pruned", { size: bytes(size_bytes) }))
    refresh()
  } catch (e) {
    message.error(t("backup.prune_error", { error: e.message }))
  } finally {
    pruning.value = false
  }
}
</script>

<style scoped>
.action {
  height: 100%;
}
</style>
