import { reactive } from 'vue'

export type ToastTone = 'success' | 'error' | 'info'

export interface ToastItem {
  id: number
  tone: ToastTone
  message: string
}

const items = reactive<ToastItem[]>([])
let nextId = 1

function push(tone: ToastTone, message: string, timeout = 3600) {
  const id = nextId++
  items.push({ id, tone, message })
  window.setTimeout(() => remove(id), timeout)
  return id
}

function remove(id: number) {
  const index = items.findIndex((item) => item.id === id)
  if (index >= 0) items.splice(index, 1)
}

export const toast = {
  items,
  remove,
  success(message: string) {
    return push('success', message)
  },
  error(message: string) {
    return push('error', message, 6000)
  },
  info(message: string) {
    return push('info', message)
  },
}
