let locks = 0
let originalOverflow = ''

export function lockBodyScroll() {
  if (typeof document === 'undefined') return
  if (locks === 0) {
    originalOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
  }
  locks += 1
}

export function unlockBodyScroll() {
  if (typeof document === 'undefined') return
  locks = Math.max(0, locks - 1)
  if (locks === 0) document.body.style.overflow = originalOverflow
}
