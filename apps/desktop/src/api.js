import { invoke } from '@tauri-apps/api/core'

export const inApp = '__TAURI_INTERNALS__' in window

export async function call(command, args) {
  if (inApp) return invoke(command, args)
  // Data contoh hanya untuk mengembangkan tampilan di browser; tidak ikut di build.
  if (import.meta.env.DEV) return (await import('./mock.js')).default[command] ?? null
  throw new Error('Hanya berjalan di aplikasi Moonronda.')
}
