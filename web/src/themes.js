const common = {
  fontFamily: "'Inter Variable', Inter, system-ui, sans-serif",
  fontFamilyMono: "ui-monospace, 'SF Mono', Consolas, monospace",
  borderRadius: "8px"
}

export const lightOverrides = {
  common: {
    ...common,
    primaryColor: "rgb(106, 106, 208)",
    primaryColorHover: "rgba(106, 106, 208, 0.85)",
    primaryColorPressed: "rgba(106, 106, 208, 0.85)",
    primaryColorSuppl: "rgba(106, 106, 208, 0.12)"
  },
  Layout: { color: "#fafafa", headerColor: "#fafafa", footerColor: "#fafafa" },
  Scrollbar: { width: "8px", height: "8px" }
}

export const darkOverrides = {
  common: {
    ...common,
    primaryColor: "rgb(182, 182, 242)",
    primaryColorHover: "rgba(182, 182, 242, 0.9)",
    primaryColorPressed: "rgba(182, 182, 242, 0.9)",
    primaryColorSuppl: "rgba(182, 182, 242, 0.18)"
  },
  Switch: { railColorActive: "rgb(182, 182, 242)" },
  Scrollbar: { width: "8px", height: "8px" }
}

// Categorical slots, always assigned in this order (validated for colour-vision deficiencies).
export const series = {
  light: ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"],
  dark: ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"]
}

export const chartInk = {
  light: { surface: "#ffffff", text: "#191919", secondary: "#666666", grid: "#e7e7e7", axis: "#c2c2c2", other: "#9c9c9c" },
  dark: { surface: "#18181c", text: "#efefef", secondary: "#9c9c9c", grid: "#303030", axis: "#474747", other: "#666666" }
}
