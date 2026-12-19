import type { Config } from "tailwindcss";

function palette(group: string, shades: number[]) {
  return Object.fromEntries(shades.map((shade) => [shade, `rgb(var(--${group}-${shade}) / <alpha-value>)`]));
}

function scaledFont(size: string, lineHeight: string): [string, { lineHeight: string }] {
  return [`calc(${size} * var(--font-scale))`, { lineHeight: lineHeight === "1" ? "1" : `calc(${lineHeight} * var(--font-scale))` }];
}

const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}", "./lib/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["var(--interface-font)"],
        mono: ['"Cascadia Code"', '"SFMono-Regular"', 'Consolas', 'monospace']
      },
      fontWeight: {
        medium: "600",
        semibold: "700",
        bold: "750"
      },
      fontSize: {
        xs: scaledFont("0.75rem", "1rem"),
        sm: scaledFont("0.875rem", "1.25rem"),
        base: scaledFont("1rem", "1.5rem"),
        lg: scaledFont("1.125rem", "1.75rem"),
        xl: scaledFont("1.25rem", "1.75rem"),
        "2xl": scaledFont("1.5rem", "2rem"),
        "3xl": scaledFont("1.875rem", "2.25rem"),
        "4xl": scaledFont("2.25rem", "2.5rem"),
        "5xl": scaledFont("3rem", "1"),
        "6xl": scaledFont("3.75rem", "1"),
        "7xl": scaledFont("4.5rem", "1"),
        "8xl": scaledFont("6rem", "1"),
        "9xl": scaledFont("8rem", "1")
      },
      borderRadius: {
        sm: "calc(0.125rem * var(--radius-scale))",
        DEFAULT: "calc(0.25rem * var(--radius-scale))",
        md: "calc(0.375rem * var(--radius-scale))",
        lg: "calc(0.5rem * var(--radius-scale))",
        xl: "calc(0.75rem * var(--radius-scale))",
        "2xl": "calc(1rem * var(--radius-scale))",
        "3xl": "calc(1.5rem * var(--radius-scale))"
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
