import { onBeforeUnmount, onMounted, ref, unref, watch } from "vue"

/** Calls `load` now and then every `every` ms (a number or a ref) while the page is visible. */
export function usePolling(load, every) {
  const loading = ref(false)
  const error = ref(null)
  let timer = null

  let again = false

  // A call while loading runs once more afterwards, so a changed filter is never lost.
  async function run() {
    if (loading.value) {
      again = true
      return
    }
    loading.value = true
    try {
      await load()
      error.value = null
    } catch (e) {
      error.value = e.message
    } finally {
      loading.value = false
    }
    if (again) {
      again = false
      run()
    }
  }

  function schedule() {
    clearInterval(timer)
    const interval = unref(every)
    if (interval) timer = setInterval(() => document.visibilityState === "visible" && run(), interval)
  }

  onMounted(() => {
    run()
    schedule()
  })
  watch(() => unref(every), schedule)
  onBeforeUnmount(() => clearInterval(timer))

  return { loading, error, refresh: run }
}
