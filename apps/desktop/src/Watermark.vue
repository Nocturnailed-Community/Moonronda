<script setup>
import { computed, nextTick, reactive, ref, watch } from 'vue'
import { call, inApp } from './api.js'
import { draw, fit, stampText } from './watermark.js'

// Semua diproses di komputer ini. Kanvas menulis ulang gambar, jadi EXIF (termasuk lokasi) ikut hilang.
const presets = {
  ktp: ['ID card (KTP)', 'HANYA UNTUK {purpose} - {date}'],
  dokumen: ['SIM, passport, KK', 'SALINAN - HANYA UNTUK {purpose} - {date}'],
  foto: ['Photo or design', '© {purpose}'],
  rahasia: ['Internal document', 'CONFIDENTIAL - {purpose} - {date}'],
}
const form = reactive({
  preset: 'ktp',
  text: presets.ktp[1],
  purpose: '',
  pattern: 'tile',
  color: '#d11a1a',
  opacity: 40,
  size: 4,
  angle: -30,
})
const date = new Date().toLocaleDateString('id-ID', { day: '2-digit', month: '2-digit', year: 'numeric' })
const canvas = ref(null)
const image = ref(null)
const name = ref('')
const covers = ref([])
const saved = ref('')
const error = ref('')
let start = null

const text = computed(() => stampText(form.text, form.purpose, date))

function choose() {
  form.text = presets[form.preset][1]
}
async function load(event) {
  const file = event.target.files?.[0]
  if (!file) return
  error.value = saved.value = ''
  try {
    image.value = await createImageBitmap(file)
    name.value = file.name.replace(/\.[^.]*$/, '')
    covers.value = []
  } catch {
    image.value = null
    error.value = 'Could not read that image. Use JPG, PNG, or WebP.'
  }
}
function render(extra) {
  const c = canvas.value
  if (!c || !image.value) return
  const size = fit(image.value.width, image.value.height)
  if (c.width !== size.width || c.height !== size.height) Object.assign(c, size)
  draw(c.getContext('2d'), image.value, { ...form, text: text.value }, extra ? [...covers.value, extra] : covers.value)
}
watch([image, form, covers, text], () => nextTick(() => render()), { deep: true })

// Tarik di gambar untuk menutup bagian sensitif dengan kotak hitam.
function point(event) {
  const box = canvas.value.getBoundingClientRect()
  return { x: ((event.clientX - box.left) * canvas.value.width) / box.width, y: ((event.clientY - box.top) * canvas.value.height) / box.height }
}
const area = (a, b) => ({ x: Math.min(a.x, b.x), y: Math.min(a.y, b.y), w: Math.abs(a.x - b.x), h: Math.abs(a.y - b.y) })
function down(event) {
  start = point(event)
  canvas.value.setPointerCapture(event.pointerId)
}
function move(event) {
  if (start) render(area(start, point(event)))
}
function up(event) {
  if (!start) return
  const cover = area(start, point(event))
  start = null
  if (cover.w > 4 && cover.h > 4) covers.value.push(cover)
  else render()
}

async function save(type) {
  error.value = saved.value = ''
  const extension = type === 'image/png' ? 'png' : 'jpg'
  const file = `${name.value || 'image'}-watermark.${extension}`
  try {
    const blob = await new Promise((done) => canvas.value.toBlob(done, type, 0.92))
    if (inApp) {
      const data = Array.from(new Uint8Array(await blob.arrayBuffer()))
      saved.value = `Saved to ${await call('save_image', { name: file, data })}`
    } else {
      const link = Object.assign(document.createElement('a'), { href: URL.createObjectURL(blob), download: file })
      link.click()
      URL.revokeObjectURL(link.href)
      saved.value = `Downloaded ${file}`
    }
  } catch (e) {
    error.value = String(e)
  }
}
</script>

<template>
  <section>
    <h1>Watermark</h1>
    <p class="dim">Mark copies of your ID card or documents with what they are for, so they are harder to reuse. Images stay on this computer.</p>
    <div class="tile form">
      <label for="gambar">Image (JPG, PNG, WebP)</label>
      <input id="gambar" type="file" accept="image/jpeg,image/png,image/webp" @change="load" />
      <label for="jenis">Kind</label>
      <select id="jenis" v-model="form.preset" @change="choose">
        <option v-for="(p, id) in presets" :key="id" :value="id">{{ p[0] }}</option>
      </select>
      <label for="tujuan">Purpose or owner</label>
      <input id="tujuan" v-model="form.purpose" placeholder="VERIFIKASI BANK ABC" />
      <label for="teks">Text ({purpose} and {date} are filled in)</label>
      <input id="teks" v-model="form.text" />
      <div class="actions">
        <label>Pattern
          <select v-model="form.pattern">
            <option value="tile">Repeated</option>
            <option value="center">Center</option>
            <option value="corner">Corner</option>
          </select>
        </label>
        <label>Color <input v-model="form.color" type="color" /></label>
        <label>Opacity <input v-model.number="form.opacity" type="range" min="10" max="100" /></label>
        <label>Size <input v-model.number="form.size" type="range" min="2" max="10" step="0.5" /></label>
        <label>Angle <input v-model.number="form.angle" type="range" min="-60" max="60" step="5" /></label>
      </div>
    </div>
    <p v-if="error" class="bad" role="alert">{{ error }}</p>
    <template v-if="image">
      <p class="dim">Drag on the picture to black out sensitive parts, such as some digits of an ID number.</p>
      <canvas ref="canvas" aria-label="Watermarked preview" @pointerdown="down" @pointermove="move" @pointerup="up"></canvas>
      <div class="actions">
        <button class="solid" @click="save('image/jpeg')">Save JPG</button>
        <button @click="save('image/png')">Save PNG</button>
        <button :disabled="!covers.length" @click="covers.pop()">Undo black box</button>
      </div>
      <p v-if="saved" class="dim" role="status">{{ saved }}</p>
    </template>
  </section>
</template>

<style scoped>
canvas { max-width: 100%; height: auto; cursor: crosshair; touch-action: none; border-radius: 8px; margin-bottom: 8px; }
.tile { margin-bottom: 8px; }
</style>
