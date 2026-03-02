import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
})
// import { defineConfig } from 'vite';

// export default defineConfig({
//   build: {
//     lib: {
//       entry: 'src/embed/dom-monitor.js',
//       name: 'WebSecScopeDOM',
//       fileName: () => 'websecscope.js',
//       formats: ['iife'],
//     },
//     rollupOptions: {
//       output: {
//         inlineDynamicImports: true,
//       },
//     },
//   },
// });

