/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        cyber: {
          bg: '#030a15',
          surface: '#071728',
          surfaceAlt: '#0b213a',
          cyan: '#42e4ff',
          blue: '#168fff',
          ice: '#eaf8ff',
          muted: '#85b6d3',
          warning: '#ffb020',
          danger: '#ff4d6d',
          success: '#00f090',
        },
      },
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
    },
  },
  plugins: [],
}
