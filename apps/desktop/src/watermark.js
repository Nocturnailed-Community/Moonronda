// Menggambar cap air dan kotak penutup di kanvas.

// Gambar sangat besar diperkecil supaya tetap ringan disimpan.
export function fit(width, height, max = 3000) {
  const scale = Math.min(1, max / Math.max(width, height))
  return { width: Math.round(width * scale), height: Math.round(height * scale) }
}

export const stampText = (template, purpose, date) =>
  template.replaceAll('{purpose}', purpose.trim() || 'VERIFIKASI').replaceAll('{date}', date)

export function draw(ctx, image, options, covers) {
  const { width: w, height: h } = ctx.canvas
  ctx.drawImage(image, 0, 0, w, h)
  ctx.fillStyle = '#000'
  for (const c of covers) ctx.fillRect(c.x, c.y, c.w, c.h)

  const size = Math.max(10, (Math.max(w, h) * options.size) / 100)
  ctx.save()
  ctx.globalAlpha = options.opacity / 100
  ctx.fillStyle = options.color
  ctx.font = `bold ${size}px sans-serif`
  ctx.textBaseline = 'middle'
  const angle = (options.angle * Math.PI) / 180
  if (options.pattern === 'corner') {
    ctx.textAlign = 'right'
    ctx.fillText(options.text, w - size / 2, h - size, w - size)
  } else {
    ctx.textAlign = 'center'
    ctx.translate(w / 2, h / 2)
    ctx.rotate(angle)
    if (options.pattern === 'center') {
      ctx.fillText(options.text, 0, 0, w * 0.95)
    } else {
      // Baris berselang-seling memenuhi diagonal gambar, supaya tidak bisa dipotong.
      const reach = Math.hypot(w, h) / 2
      const step = ctx.measureText(options.text).width + size * 2
      for (let row = 0, y = -reach; y <= reach; row++, y += size * 3) {
        for (let x = -reach - (row % 2) * (step / 2); x <= reach + step / 2; x += step) ctx.fillText(options.text, x, y)
      }
    }
  }
  ctx.restore()
}
