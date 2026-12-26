import { reactive, watch } from 'vue'

export const providers = [
  { name: 'Nocturnailed AI', base: 'https://ai.nocturnailed.com/v1' },
  { name: 'OpenAI', base: 'https://api.openai.com/v1' },
  { name: 'Anthropic', base: 'https://api.anthropic.com/v1' },
  { name: 'Google Gemini', base: 'https://generativelanguage.googleapis.com/v1beta/openai' },
  { name: 'OpenCode (model berbayar atau Go)', base: 'https://opencode.ai/inference/openai/v1' },
  { name: 'Ollama (lokal, gratis)', base: 'http://localhost:11434/v1' },
]

// Yang disimpan di sini hanya alamat dan nama model. API key ada di brankas OS.
const saved = JSON.parse(localStorage.getItem('ai') ?? 'null')
export const settings = reactive({ base: providers[0].base, models: {}, ...saved })
watch(settings, (v) => localStorage.setItem('ai', JSON.stringify(v)), { deep: true })
