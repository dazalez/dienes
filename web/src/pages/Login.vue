<template>
  <n-layout class="login-page" :content-style="centered">
    <n-card class="login-card" :bordered="false" size="large">
      <div class="brand">
        <img src="/favicon.svg" alt="" class="logo" />
        <h1>dienes</h1>
        <div class="language"><LanguageSelect /></div>
      </div>
      <n-form @submit.prevent="submit">
        <n-form-item :label="t('login.username')" :show-feedback="false">
          <n-input v-model:value="username" placeholder="" :input-props="{ autocomplete: 'username', name: 'username' }" autofocus />
        </n-form-item>
        <n-form-item :label="t('login.password')" :show-feedback="false" class="password">
          <n-input
            v-model:value="password"
            placeholder=""
            type="password"
            show-password-on="click"
            :input-props="{ autocomplete: 'current-password', name: 'password' }"
          />
        </n-form-item>
        <n-alert v-if="error" type="error" :show-icon="false" class="error">{{ error }}</n-alert>
        <n-button type="primary" attr-type="submit" block :loading="loading" :disabled="!username || !password">
          {{ t("login.submit") }}
        </n-button>
      </n-form>
    </n-card>
  </n-layout>
</template>

<script setup>
import { NAlert, NButton, NCard, NForm, NFormItem, NInput, NLayout } from "naive-ui"
import { ref } from "vue"
import { useRoute, useRouter } from "vue-router"
import LanguageSelect from "@/components/LanguageSelect.vue"
import { t } from "@/i18n"
import { useSessionStore } from "@/stores/session"

const session = useSessionStore()
const router = useRouter()
const route = useRoute()
const username = ref("")
const password = ref("")
const error = ref("")
const loading = ref(false)
// Applied by naive-ui to the layout's inner container, which a scoped style cannot reach.
const centered = {
  minHeight: "100%",
  display: "flex",
  alignItems: "center",
  justifyContent: "center",
  padding: "16px",
  boxSizing: "border-box"
}

async function submit() {
  if (!username.value || !password.value) return
  loading.value = true
  error.value = ""
  try {
    await session.login(username.value, password.value)
    const next = typeof route.query.next === "string" && route.query.next.startsWith("/") ? route.query.next : "/"
    router.replace(next)
  } catch (e) {
    error.value = e.status === 401 ? t("login.wrong") : e.message
  } finally {
    loading.value = false
  }
}
</script>

<style scoped>
.login-page {
  height: 100dvh;
}
.login-card {
  width: min(380px, calc(100vw - 32px));
}
.brand {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  margin-bottom: 1.5rem;
}
.logo {
  height: 40px;
}
.language {
  margin-left: auto;
}
.password {
  margin: 1rem 0 1.5rem;
}
.error {
  margin-bottom: 1rem;
}
</style>
