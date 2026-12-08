/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ['./src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ink: { DEFAULT: '#0b1220', soft: '#1a2436', muted: '#64748b' },
        // Band colours are shared with the API's score bands so a TRUSTED
        // endpoint and a LOW risk case never render in conflicting palettes.
        band: {
          good: '#059669', info: '#0284c7', warn: '#d97706',
          high: '#ea580c', crit: '#dc2626',
        },
      },
    },
  },
  plugins: [],
};
