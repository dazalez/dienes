<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h1>{{ t("config.title") }}</h1>
        <p>{{ t("config.subtitle") }}</p>
      </div>
      <n-button size="small" :loading="loading" @click="refresh">
        <template #icon><n-icon :component="RefreshOutlined" /></template>
        {{ t("common.refresh") }}
      </n-button>
    </div>

    <n-alert v-if="error" type="error" :title="t('config.load_error')">{{ error }}</n-alert>
    <n-alert v-if="loaded && !file" type="info" :title="t('config.no_file_title')">
      <span v-html="t('config.no_file')" />
    </n-alert>

    <template v-if="file">
      <n-alert v-if="!file.writable" type="warning" :title="t('config.read_only_title')">
        {{ t("config.read_only") }}
      </n-alert>
      <n-alert v-if="file.error" type="error" :title="t('config.not_applied')">
        <pre class="message">{{ file.error }}</pre>
      </n-alert>
      <n-alert v-else-if="!file.applied" type="info" :title="t('config.applying')" />

      <n-card size="small" class="card">
        <template #header>
          <code class="path" :title="file.path">{{ file.path }}</code>
        </template>
        <template #header-extra>
          <n-tag v-if="dirty" size="small" type="warning">{{ t("config.unsaved") }}</n-tag>
          <n-tag v-else-if="file.applied" size="small" type="success">{{ t("config.applied") }}</n-tag>
        </template>
        <n-input
          v-model:value="text"
          type="textarea"
          :readonly="!file.writable"
          :input-props="{ spellcheck: false }"
          class="editor"
        />
        <n-text depth="3" class="help" v-html="t('config.help')" />
        <template #action>
          <n-space>
            <n-button :loading="checking" @click="validate">
              <template #icon><n-icon :component="RuleOutlined" /></template>
              {{ t("config.validate") }}
            </n-button>
            <n-button type="primary" :disabled="!file.writable || !dirty" :loading="saving" @click="save">
              <template #icon><n-icon :component="SaveOutlined" /></template>
              {{ t("config.save") }}
            </n-button>
            <n-button :disabled="!dirty" @click="discard">
              <template #icon><n-icon :component="UndoOutlined" /></template>
              {{ t("config.discard") }}
            </n-button>
          </n-space>
        </template>
      </n-card>
    </template>
  </div>
</template>

<script setup>
import { RefreshOutlined, RuleOutlined, SaveOutlined, UndoOutlined } from "@vicons/material"
import { NAlert, NButton, NCard, NIcon, NInput, NSpace, NTag, NText, useMessage } from "naive-ui"
import { computed, ref } from "vue"
import { api } from "@/api"
import { t } from "@/i18n"
import { usePolling } from "@/polling"

/** Time a saved file has to be applied: dienes restarts its listeners meanwhile. */
const APPLY_TIMEOUT_MS = 20_000

const message = useMessage()
const loaded = ref(false)
const file = ref(null)
const text = ref("")
const checking = ref(false)
const saving = ref(false)

const dirty = computed(() => file.value !== null && text.value !== file.value.text)

async function load() {
  const keep = dirty.value
  file.value = (await api.get("/api/config")).file
  loaded.value = true
  if (!keep && file.value) text.value = file.value.text
}

const { loading, error, refresh } = usePolling(load, 10_000)

function discard() {
  text.value = file.value.text
}

async function validate() {
  checking.value = true
  try {
    await api.post("/api/config/validate", { text: text.value })
    message.success(t("config.valid"))
  } catch (e) {
    message.error(e.message, { duration: 10_000 })
  } finally {
    checking.value = false
  }
}

async function save() {
  saving.value = true
  try {
    await api.post("/api/config", { text: text.value })
    file.value = { ...file.value, text: text.value, applied: false, error: null }
    await waitUntilApplied()
  } catch (e) {
    message.error(e.message, { duration: 10_000 })
  } finally {
    saving.value = false
  }
}

async function waitUntilApplied() {
  const deadline = Date.now() + APPLY_TIMEOUT_MS
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 1_000))
    try {
      await load()
    } catch {
      continue // the listener is being restarted
    }
    if (file.value.error) return message.error(t("config.apply_failed"))
    if (file.value.applied) return message.success(t("config.saved"))
  }
  message.warning(t("config.apply_slow"))
}
</script>

<style scoped>
/* The card header (file name and state) and the editor fit in the viewport together. */
.editor {
  height: calc(100dvh - 52px);
}
/* One line whatever the path, so the editor height above holds. */
.card :deep(.n-card-header__main) {
  min-width: 0;
}
.path {
  display: block;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.editor :deep(textarea) {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
}
.help {
  display: block;
  margin-top: 8px;
}
.message {
  margin: 0;
  white-space: pre-wrap;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
</style>
