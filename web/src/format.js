// Labels and explanations for what the API reports, plus number and time formatting, in the
// current language.
import { locale, t } from "@/i18n"

// A naive-ui tag type, or "violet"/"violet-outline": seven decisions need more than its six types,
// and "primary" is too close to "success" to tell rerouted from kept.
const pathTags = { cache: "success", resolved: "info", stale: "warning", failed: "error", local: "default" }
const decisionTags = {
  untouched: "default",
  kept: "success",
  filtered: "warning",
  substituted: "info",
  rerouted: "violet",
  proxy_down: "error",
  suppressed: "violet-outline"
}
const rejectTags = { busy: "warning", handshake: "default", not_rerouted: "info", proxy: "error" }

export const pathNames = Object.keys(pathTags)
export const decisionNames = Object.keys(decisionTags)

/** `{ label, help, tag }` of a path. */
export function path(name) {
  return { label: t(`paths.${name}.label`), help: t(`paths.${name}.help`), tag: pathTags[name] ?? "default" }
}

/** `{ label, help, tag }` of a decision. */
export function decision(name) {
  return {
    label: t(`decisions.${name}.label`),
    help: t(`decisions.${name}.help`),
    tag: decisionTags[name] ?? "default"
  }
}

/** Why a decision was taken, or null when there is nothing to say. */
export function cause(name) {
  return name && name !== "none" ? t(`causes.${name}`) : null
}

/** `{ label, tag }` of the reason the forwarder rejected a connection. */
export function rejectReason(name) {
  return { label: t(`reject.${name}`), tag: rejectTags[name] ?? "warning" }
}

const qtypeNames = {
  1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
  33: "SRV", 35: "NAPTR", 43: "DS", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY"
}

export const qtypeOptions = Object.entries(qtypeNames).map(([value, label]) => ({ label, value }))

export function qtype(n) {
  return qtypeNames[n] ?? `TYPE${n}`
}

const rcodeNames = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"]

export function rcode(n) {
  return rcodeNames[n] ?? `RCODE${n}`
}

export function count(n) {
  const options = n >= 100_000 ? { notation: "compact", maximumFractionDigits: 1 } : {}
  return new Intl.NumberFormat(locale.value, options).format(n)
}

function decimal(n, digits) {
  return new Intl.NumberFormat(locale.value, { minimumFractionDigits: digits, maximumFractionDigits: digits }).format(n)
}

export function percent(part, total) {
  if (!total) return "–"
  return `${decimal((100 * part) / total, 1)} %`
}

export function ms(value) {
  if (value === null || value === undefined) return "–"
  if (value < 1) return `${Math.round(value * 1000)} µs`
  if (value < 100) return `${decimal(value, 1)} ms`
  return `${Math.round(value)} ms`
}

export function micros(us) {
  return us === null || us === undefined ? "–" : ms(us / 1000)
}

export function bytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"]
  let i = 0
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024
    i++
  }
  return `${i === 0 ? n : decimal(n, 1)} ${units[i]}`
}

export function duration(secs) {
  if (secs === null || secs === undefined) return "–"
  if (secs < 60) return `${Math.round(secs)} s`
  if (secs < 3600) return `${Math.floor(secs / 60)} min ${Math.round(secs % 60)} s`
  if (secs < 86400) return `${Math.floor(secs / 3600)} h ${Math.floor((secs % 3600) / 60)} min`
  return `${Math.floor(secs / 86400)} d ${Math.floor((secs % 86400) / 3600)} h`
}

export function ago(secs) {
  return t("common.ago", { time: duration(secs) })
}

/** `day`: show the date even for today. */
export function time(ms, { day = false } = {}) {
  const d = new Date(ms)
  const today = !day && new Date().toDateString() === d.toDateString()
  const options = today
    ? { hour: "2-digit", minute: "2-digit", second: "2-digit" }
    : { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }
  return new Intl.DateTimeFormat(locale.value, options).format(d)
}
