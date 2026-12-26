import { reactive, ref, watch } from 'vue'
import { inApp } from './api.js'

// Tiap tingkat punya irama kentongan sendiri; makin genting makin cepat dan tinggi.
// Irama beruntun tanpa jeda meniru "titir", tanda darurat ronda.
export const levels = {
  critical: { title: 'Kritis', pattern: 'titir, sembilan ketukan beruntun', pitch: 920, hits: [0, 0.11, 0.22, 0.33, 0.44, 0.55, 0.66, 0.77, 0.88], gain: 0.9 },
  high: { title: 'Tinggi', pattern: 'tiga ketukan, dua kali', pitch: 720, hits: [0, 0.18, 0.36, 0.8, 0.98, 1.16], gain: 0.75 },
  medium: { title: 'Sedang', pattern: 'dua ketukan', pitch: 540, hits: [0, 0.3], gain: 0.6 },
  low: { title: 'Rendah', pattern: 'satu ketukan pelan', pitch: 390, hits: [0], gain: 0.4 },
}

export const muted = ref(localStorage.getItem('senyap') === '1')
watch(muted, (v) => localStorage.setItem('senyap', v ? '1' : '0'))
export const toasts = reactive([])

let audio
export function ketuk(level) {
  if (muted.value) return
  audio ??= new AudioContext()
  audio.resume()
  const { pitch, hits, gain } = levels[level]
  for (const offset of hits) {
    const at = audio.currentTime + 0.02 + offset
    // Bunyi kayu berongga: dua nada yang cepat meredam.
    for (const [ratio, share] of [[1, 1], [2.4, 0.35]]) {
      const tone = audio.createOscillator()
      const volume = audio.createGain()
      tone.type = 'triangle'
      tone.frequency.setValueAtTime(pitch * ratio * 1.15, at)
      tone.frequency.exponentialRampToValueAtTime(pitch * ratio, at + 0.03)
      volume.gain.setValueAtTime(0.0001, at)
      volume.gain.exponentialRampToValueAtTime(gain * share * 0.5, at + 0.004)
      volume.gain.exponentialRampToValueAtTime(0.0001, at + 0.14)
      tone.connect(volume).connect(audio.destination)
      tone.start(at)
      tone.stop(at + 0.16)
    }
  }
}

let nextId = 0
export function dismiss(id) {
  const i = toasts.findIndex((t) => t.id === id)
  if (i >= 0) toasts.splice(i, 1)
}

const order = ['critical', 'high', 'medium', 'low']

/** Satu bunyi untuk sekumpulan temuan, memakai tingkat tertinggi, supaya tidak gaduh. */
export async function notify(items) {
  if (!items.length) return
  const sorted = [...items].sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level))
  const top = sorted[0]
  const more = sorted.length > 1 ? ` (+${sorted.length - 1} lainnya)` : ''
  const toast = { id: ++nextId, level: top.level, title: levels[top.level].title + more, text: top.text }
  toasts.push(toast)
  if (toasts.length > 4) toasts.shift()
  // Kritis tetap tampil sampai ditutup.
  if (top.level !== 'critical') setTimeout(() => dismiss(toast.id), 8000)
  ketuk(top.level)
  if (!inApp) return
  try {
    const os = await import('@tauri-apps/plugin-notification')
    const allowed = (await os.isPermissionGranted()) || (await os.requestPermission()) === 'granted'
    if (allowed) os.sendNotification({ title: `Ronda: ${toast.title}`, body: toast.text })
  } catch (e) {
    console.warn('notifikasi sistem gagal', e)
  }
}
