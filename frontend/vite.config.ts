import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'
export default defineConfig({plugins:[react()],test:{environment:'jsdom',setupFiles:'./src/testSetup.ts',include:['src/**/*.{test,spec}.{js,ts,jsx,tsx}']},server:{host:'127.0.0.1'}})
