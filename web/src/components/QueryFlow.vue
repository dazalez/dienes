<template>
  <n-timeline class="flow">
    <n-timeline-item
      v-for="(step, i) in steps"
      :key="i"
      :type="step.type ?? 'default'"
      :title="step.title"
      :content="step.content"
      :time="step.time"
    />
  </n-timeline>
</template>

<script setup>
import { NTimeline, NTimelineItem } from "naive-ui"
import { computed } from "vue"
import { cause, decision, micros, qtype, rcode, time } from "@/format"
import { t } from "@/i18n"

const props = defineProps({ query: { type: Object, required: true } })

const step = (key, params, extra = {}) => ({
  title: t(`flow.${key}_title`, params),
  content: t(`flow.${key}`, params),
  ...extra
})

const steps = computed(() => {
  const q = props.query
  const out = [
    {
      title: `${qtype(q.qtype)} ${q.name || t("flow.unparsed")}`,
      content: t("flow.received", { transport: q.transport.toUpperCase(), client: q.client }),
      time: time(q.at, { day: true })
    }
  ]

  switch (q.path) {
    case "local":
      out.push(step("local"))
      break
    case "cache":
      out.push(step("cache", null, { type: "success" }))
      break
    case "resolved":
      out.push(step("miss"))
      out.push(
        q.upstream
          ? step("upstream", { upstream: q.upstream }, { type: "info", time: micros(q.upstream_us) })
          : step("kept", null, { type: "info" })
      )
      break
    case "stale":
      out.push(step("stale", null, { type: "warning" }))
      break
    case "failed":
      out.push(step("failed", null, { type: "error" }))
      break
  }

  if (q.path !== "local" && q.path !== "failed") {
    const d = decision(q.decision)
    const why = cause(q.cause)
    const notes = [d.help]
    if (why) notes.push(t("flow.cause", { cause: why }))
    if (q.configured) notes.push(t("flow.configured"))
    if (q.ttl_cap) notes.push(t("flow.ttl_cap", { ttl: q.ttl_cap }))
    out.push({
      type: { rerouted: "info", substituted: "info", filtered: "warning", proxy_down: "error" }[q.decision] ?? "default",
      title: t("flow.policy_title", { decision: d.label }),
      content: notes.join(" ")
    })
  }

  const answer = q.addresses.length ? q.addresses.join(", ") : t("flow.no_a")
  let content = q.qtype === 1 ? t("flow.served", { answer }) : ""
  if (q.decision === "rerouted") content += t("flow.rerouted")
  out.push({
    type: q.rcode === 0 ? "success" : "warning",
    title: t("flow.answered_title", { rcode: rcode(q.rcode) }),
    content,
    time: t("flow.in_dienes", { time: micros(q.elapsed_us) })
  })
  return out
})
</script>

<style scoped>
/* Sticky, and no wider than the screen: the expanded row spans the whole scrolled table. */
.flow {
  position: sticky;
  left: 0;
  padding: 0.5rem 1rem;
  max-width: min(900px, calc(100vw - 6rem));
}
</style>
