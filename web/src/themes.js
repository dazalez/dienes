const common = {
  fontFamily: "'Inter Variable', Inter, system-ui, sans-serif",
  fontFamilyMono: "ui-monospace, 'SF Mono', Consolas, monospace",
  borderRadius: "8px"
}

export const lightOverrides = {
  common: {
    ...common,
    primaryColor: "rgb(18, 128, 122)",
    primaryColorHover: "rgba(18, 128, 122, 0.85)",
    primaryColorPressed: "rgba(18, 128, 122, 0.85)",
    primaryColorSuppl: "rgba(18, 128, 122, 0.12)"
  },
  Layout: { color: "#fafafa", headerColor: "#fafafa", footerColor: "#fafafa" },
  // The switch text is white in both states: the default off rail is too pale for it.
  Switch: { railColor: "#757575" },
  Scrollbar: { width: "8px", height: "8px" }
}

export const darkOverrides = {
  common: {
    ...common,
    primaryColor: "rgb(92, 207, 196)",
    primaryColorHover: "rgba(92, 207, 196, 0.9)",
    primaryColorPressed: "rgba(92, 207, 196, 0.9)",
    primaryColorSuppl: "rgba(92, 207, 196, 0.18)"
  },
  // The switch text is white in both states: the light primary is too pale for it.
  Switch: { railColorActive: "rgb(18, 128, 122)", textColor: "#fff" },
  Scrollbar: { width: "8px", height: "8px" }
}

// Categorical slots, always assigned in this order (validated for colour-vision deficiencies).
export const series = {
  light: ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"],
  dark: ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"]
}

const violet = (themeName) => series[themeName === "dark" ? "dark" : "light"][6]
const fade = (hex, alpha) => `rgba(${[1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(", ")}, ${alpha})`

/** NTag props for a tag of `format.js`: a naive-ui type, or one of the violet variants. */
export function tagProps(tag, themeName) {
  if (!tag.startsWith("violet")) return { type: tag, bordered: false }
  const color = violet(themeName)
  return tag === "violet"
    ? { color: { color: fade(color, 0.14), textColor: color }, bordered: false }
    : { color: { color: "transparent", textColor: color, borderColor: fade(color, 0.5) }, bordered: true }
}

/** Chart colour of a tag of `format.js`, so a series looks like the tags of what it counts. */
export function tagColor(tag, themeVars, themeName) {
  if (tag === "violet") return violet(themeName)
  if (tag === "violet-outline") return fade(violet(themeName), 0.5)
  if (tag === "default") return chartInk[themeName === "dark" ? "dark" : "light"].other
  return themeVars[`${tag}Color`]
}

export const chartInk = {
  light: { surface: "#ffffff", text: "#191919", secondary: "#666666", grid: "#e7e7e7", axis: "#c2c2c2", other: "#9c9c9c" },
  dark: { surface: "#18181c", text: "#efefef", secondary: "#9c9c9c", grid: "#303030", axis: "#474747", other: "#666666" }
}
