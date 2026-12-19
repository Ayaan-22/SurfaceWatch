import type { Config } from "tailwindcss";

function palette(group: string, shades: number[]) {
  return Object.fromEntries(shades.map((shade) => [shade, `rgb(var(--${group}-${shade}) / <alpha-value>)`]));
}

const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}", "./lib/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Segoe UI Variable"', 'Inter', '"Segoe UI"', 'system-ui', 'sans-serif'],
        mono: ['"Cascadia Code"', '"SFMono-Regular"', 'Consolas', 'monospace']
      },
      colors: {
        white: "rgb(var(--foreground) / <alpha-value>)",
        surface: palette("surface", [950, 900, 850, 800, 700]),
        slate: palette("slate", [100, 200, 300, 400, 500, 950]),
        cyan: palette("cyan", [50, 100, 200, 300, 950]),
        emerald: palette("emerald", [100, 200, 300, 400, 500]),
        amber: palette("amber", [50, 100, 200, 300, 400, 500]),
        orange: palette("orange", [100, 400, 500]),
        red: palette("red", [100, 200, 300, 400, 500]),
        signal: {
          cyan: "rgb(var(--cyan-300) / <alpha-value>)",
          green: "rgb(var(--emerald-400) / <alpha-value>)",
          amber: "rgb(var(--amber-400) / <alpha-value>)",
          orange: "rgb(var(--orange-400) / <alpha-value>)",
          red: "rgb(var(--red-400) / <alpha-value>)"
        }
      },
      opacity: { 6: ".06", 8: ".08", 12: ".12", 14: ".14", 15: ".15" },
      boxShadow: {
        glow: "var(--panel-shadow)"
      }
    }
  },
  plugins: []
};

export default config;
