// ECharts setup and option builders shared by the pages.
import { BarChart, LineChart, PieChart } from "echarts/charts"
import { GridComponent, LegendComponent, TooltipComponent } from "echarts/components"
import { use } from "echarts/core"
import { CanvasRenderer } from "echarts/renderers"
import { useThemeVars } from "naive-ui"
import { computed } from "vue"
import { useThemeStore } from "@/stores/theme"
import { chartInk, series, tagColor } from "@/themes"

use([CanvasRenderer, LineChart, BarChart, PieChart, GridComponent, LegendComponent, TooltipComponent])

export function useChartTheme() {
  const theme = useThemeStore()
  const vars = useThemeVars()
  return computed(() => ({
    colors: series[theme.name],
    ink: chartInk[theme.name],
    tagColor: (tag) => tagColor(tag, vars.value, theme.name)
  }))
}

/** `span`: [from, to] in ms, so the axis covers the whole range even where there are no points. */
function base({ ink }, valueFormatter, span) {
  return {
    backgroundColor: "transparent",
    textStyle: { fontFamily: "'Inter Variable', Inter, system-ui, sans-serif", color: ink.secondary },
    grid: { left: 8, right: 16, top: 40, bottom: 8, containLabel: true },
    legend: { top: 0, left: 0, icon: "roundRect", itemWidth: 12, itemHeight: 12, textStyle: { color: ink.secondary } },
    tooltip: {
      trigger: "axis",
      axisPointer: { type: "line", lineStyle: { color: ink.axis } },
      valueFormatter
    },
    xAxis: {
      type: "time",
      min: span?.[0],
      max: span?.[1],
      axisLine: { lineStyle: { color: ink.axis } },
      axisTick: { show: false },
      axisLabel: { color: ink.secondary, hideOverlap: true },
      splitLine: { show: false }
    },
    yAxis: {
      type: "value",
      axisLabel: { color: ink.secondary, formatter: valueFormatter },
      splitLine: { lineStyle: { color: ink.grid } }
    }
  }
}

/**
 * One series per name; `value(point, i)` gives the i-th series' value at a point. `colors`, one per
 * name, replaces the categorical slots.
 */
export function stackedOption(theme, { points, span, names, labels, colors, value, kind = "line", formatter }) {
  const option = base(theme, formatter, span)
  // Series that stay at zero would draw their line over the total; the colour still follows the
  // series' slot, never its position among those shown.
  const shown = names.map((name, i) => [name, i]).filter(([, i]) => points.some((p) => value(p, i) > 0))
  option.series = shown.map(([name, i]) => ({
    name: labels?.[name] ?? name,
    type: kind,
    stack: "total",
    color: colors?.[i] ?? theme.colors[i],
    showSymbol: false,
    symbolSize: 8,
    lineStyle: { width: 2 },
    areaStyle: kind === "line" ? { opacity: 0.25 } : undefined,
    // A 2px surface gap between stacked segments.
    itemStyle: kind === "bar" ? { borderColor: theme.ink.surface, borderWidth: 1 } : undefined,
    barMaxWidth: 16,
    emphasis: { focus: "series" },
    data: points.map((p) => [p.t * 1000, value(p, i)])
  }))
  return option
}

export function linesOption(theme, { points, span, lines, formatter }) {
  const option = base(theme, formatter, span)
  option.series = lines.map(({ name, value }, i) => ({
    name,
    type: "line",
    color: theme.colors[i],
    showSymbol: false,
    symbolSize: 8,
    connectNulls: false,
    lineStyle: { width: 2 },
    data: points.map((p) => [p.t * 1000, value(p)])
  }))
  return option
}

export function barsOption(theme, { points, span, name, value, formatter }) {
  const option = base(theme, formatter, span)
  option.legend = { show: false }
  option.grid.top = 16
  option.series = [
    {
      name,
      type: "bar",
      color: theme.colors[0],
      barMaxWidth: 16,
      itemStyle: { borderRadius: [4, 4, 0, 0] },
      data: points.map((p) => [p.t * 1000, value(p)])
    }
  ]
  return option
}

/** `items`: [{ name, value }], at most a few; the rest is folded by the caller into "Other". */
export function donutOption(theme, { items, formatter }) {
  const { colors, ink } = theme
  return {
    backgroundColor: "transparent",
    textStyle: { fontFamily: "'Inter Variable', Inter, system-ui, sans-serif", color: ink.secondary },
    tooltip: { trigger: "item", valueFormatter: formatter },
    legend: { orient: "vertical", right: 0, top: "middle", icon: "roundRect", itemWidth: 12, itemHeight: 12, textStyle: { color: ink.secondary } },
    series: [
      {
        type: "pie",
        radius: ["55%", "80%"],
        center: ["35%", "50%"],
        avoidLabelOverlap: true,
        label: { show: false },
        itemStyle: { borderColor: ink.surface, borderWidth: 2 },
        data: items.map((item, i) => ({
          ...item,
          itemStyle: { color: item.other ? ink.other : colors[i] }
        }))
      }
    ]
  }
}
