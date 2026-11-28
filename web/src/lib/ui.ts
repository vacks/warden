function tone(color: string, soft: string): Record<string, string> {
  return { background: `var(--${soft})`, color: `var(--${color})` }
}

function actionColor(action: string | null | undefined): string {
  switch (action) {
    case 'allow':
      return 'teal'
    case 'block':
      return 'danger'
    case 'reset':
      return 'rose'
    case 'redirect':
      return 'warning'
    case 'rewrite':
      return 'violet'
    case 'relay':
      return 'sky'
    case 'mock':
      return 'lime'
    default:
      return 'accent'
  }
}

export function actionStyle(action: string | null | undefined): Record<string, string> {
  const color = actionColor(action)
  return tone(color, `${color}-soft`)
}

export function actionDotColor(action: string | null | undefined): string {
  return `var(--${actionColor(action)})`
}

function methodColor(method: string): string {
  switch (method.toUpperCase()) {
    case 'GET':
      return 'accent'
    case 'POST':
      return 'teal'
    case 'PUT':
      return 'amber'
    case 'PATCH':
      return 'violet'
    case 'DELETE':
      return 'danger'
    case 'HEAD':
      return 'cyan'
    case 'OPTIONS':
      return 'pink'
    case 'TRACE':
      return 'lime'
    case 'CONNECT':
      return 'indigo'
    default:
      return 'sky'
  }
}

export function methodStyle(method: string): Record<string, string> {
  const color = methodColor(method)
  return tone(color, `${color}-soft`)
}

export function protocolStyle(protocol: string | null | undefined): Record<string, string> {
  const value = (protocol || '').toLowerCase()
  if (value.startsWith('websocket')) return tone('violet', 'violet-soft')
  if (value.startsWith('grpc')) return tone('teal', 'teal-soft')
  if (value.startsWith('sse')) return tone('sky', 'sky-soft')
  if (value.startsWith('tls')) return tone('indigo', 'indigo-soft')
  if (value === 'tcp' || value.includes('tcp')) return tone('amber', 'amber-soft')
  if (value.startsWith('http')) return tone('accent', 'accent-soft')
  return tone('sky', 'sky-soft')
}

export function dnsActionStyle(action: string | null | undefined): Record<string, string> {
  switch (action) {
    case 'proxy':
      return tone('accent', 'accent-soft')
    case 'direct':
      return tone('teal', 'teal-soft')
    case 'block':
      return tone('danger', 'danger-soft')
    case 'redirect':
      return tone('warning', 'warning-soft')
    case 'forward':
      return tone('violet', 'violet-soft')
    case 'fail':
      return tone('rose', 'rose-soft')
    default:
      return tone('sky', 'sky-soft')
  }
}

export function statusColor(status: number | string | null | undefined): string {
  if (status === null || status === undefined || status === '') return 'var(--muted)'
  const code = Number(status)
  if (!Number.isFinite(code) || code === 0) return 'var(--muted)'
  if (code >= 400) return 'var(--danger)'
  if (code === 101) return 'var(--warning)'
  if (code >= 300) return 'var(--sky)'
  return 'var(--teal)'
}

export function statusPillStyle(status: number | string | null | undefined): Record<string, string> {
  return { background: 'var(--surface-2)', color: statusColor(status) }
}
