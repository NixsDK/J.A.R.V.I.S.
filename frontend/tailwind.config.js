/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        // Cyber-holographic palette: dark slate base, cyan/neon-blue accents.
        cyber: {
          bg: "#0a0f1a",
          panel: "#0f172a",
          border: "#1e3a5f",
          accent: "#22d3ee",
          neon: "#38bdf8",
          danger: "#ef4444",
        },
      },
      boxShadow: {
        glow: "0 0 20px rgba(34, 211, 238, 0.35)",
        "glow-danger": "0 0 20px rgba(239, 68, 68, 0.45)",
      },
      fontFamily: {
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
    },
  },
  plugins: [],
};
