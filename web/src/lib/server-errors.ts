import { useI18n } from './i18n'

/**
 * The API speaks English internally. The UI is bilingual, so translate the
 * user-facing validation errors here instead of leaking English into the
 * Chinese interface. Unknown messages fall back to a status-based Chinese
 * message; the original text is kept in the console for troubleshooting.
 */

type Translation = string | ((match: RegExpMatchArray) => string)

const fieldNames: Record<string, string> = {
  deployment_mode: '部署模式',
  proxy_answer_ip: '代理应答 IP',
  egress_ip: '出口 IP',
  capture_max_bytes: '抓取上限',
  binary_capture_max_bytes: '二进制正文抓取上限',
  binary_prefix_bytes: '超限保留文件头',
  binary_full_capture_types: '始终完整捕获的 MIME',
  inspect_max_bytes: '检查上限',
  rewrite_max_bytes: '改写上限',
  stream_capture_max_bytes: '流式抓取上限',
  stream_preview_bytes: '流式预览上限',
  preview_bytes: '预览上限',
  max_decoded_bytes: '解压上限',
  max_compression_ratio: '最大压缩比',
  buffer_budget_bytes: '缓冲预算',
  daily_quota_bytes: '每日配额',
  session_days: '会话有效期',
  cookie_secure: '安全 Cookie',
  metadata_days: '请求元数据保留天数',
  body_days: '正文保留天数',
  dns_days: 'DNS 审计保留天数',
  audit_days: '管理审计保留天数',
  cache_min_ttl_secs: '缓存最小 TTL',
  cache_max_ttl_secs: '缓存最大 TTL',
  proxy_ttl_secs: '代理应答 TTL',
  negative_ttl_secs: '负缓存 TTL',
  interval_secs: '清理间隔',
}

function field(name: string): string {
  return fieldNames[name] ?? name
}

const translations: Array<[RegExp, Translation]> = [
  // Generic API.
  [/^database operation failed$/, '数据库操作失败，请稍后重试。'],
  [/^transaction not found$/, '请求记录不存在或已被清理。'],
  [/^body not found$/, '正文记录不存在或已被清理。'],
  [/^body content is unavailable$/, '正文内容不可用。'],
  [/^body content has expired or was removed$/, '正文已过期或已被删除。'],
  [/^ts is required$/, '缺少时间参数。'],
  [/^invalid client_ip$/, '客户端 IP 无效。'],
  [/^timestamps must be RFC3339$/, '时间格式无效。'],
  [/^cursor must be ts\|id$/, '分页参数无效。'],
  [/^invalid cursor timestamp$/, '分页时间参数无效。'],
  [/^invalid cursor id$/, '分页参数无效。'],
  [/^dir must be older or newer$/, '分页方向无效。'],
  [/^target must be an IP:port socket address$/, '目标必须是 IP:端口 格式。'],
  [/^mode must be normal, direct or relay$/, '模式必须是 normal、direct 或 relay。'],
  [/^rule name is required$/, '请输入规则名称。'],
  [/^group name is required$/, '请输入对象组名称。'],
  [/^group name already exists$/, '对象组名称已存在，请换一个名称。'],
  [/^group kind must be domain or ip$/, '对象组类型必须是域名或 IP 地址。'],
  [/^invalid domain pattern: (.*)$/, (m) => `域名格式无效：${m[1]}。`],
  [/^duplicate domain pattern: (.*)$/, (m) => `域名重复：${m[1]}。`],
  [/^invalid IP address or CIDR: (.*)$/, (m) => `IP 地址或 CIDR 格式无效：${m[1]}。`],
  [/^duplicate IP address: (.*)$/, (m) => `IP 地址重复：${m[1]}。`],
  [/^rule not found$/, '规则不存在或已被删除。'],
  [/^group not found$/, '对象组不存在或已被删除。'],
  [/^DNS policy not found$/, 'DNS 策略不存在或已被删除。'],
  [/^invalid DNS policy action$/, 'DNS 策略动作无效。'],
  [/^policy name is required$/, '请输入策略名称。'],

  // Retention / system settings.
  [/^(metadata_days|body_days|dns_days|audit_days) must be between 1 and 3650$/, (m) => `${field(m[1])}必须在 1 到 3650 之间。`],
  [/^interval_secs must be at least 60$/, '清理间隔不能小于 60 秒。'],
  [/^deployment_mode must be on_demand_proxy or unified_egress, got .*$/, '部署模式必须是 on_demand_proxy 或 unified_egress。'],
  [/^(\w+) is not a valid IP address$/, (m) => `${field(m[1])}不是有效的 IP 地址。`],
  [/^(\w+) must be a string or null$/, (m) => `${field(m[1])}格式无效。`],
  [/^(\w+) must be > 0$/, (m) => `${field(m[1])}必须大于 0。`],
  [/^body\.binary_capture_max_bytes .* must be 0 or <= body\.capture_max_bytes .*$/, '二进制正文抓取上限必须为 0 或不大于单次捕获上限。'],
  [/^body\.binary_prefix_bytes .* must be <= body\.capture_max_bytes .*$/, '超限保留文件头不能大于单次捕获上限。'],
  [/^body\.binary_prefix_bytes .* must be <= body\.binary_capture_max_bytes .*$/, '超限保留文件头不能大于二进制正文捕获上限。'],
  [/^body\.binary_full_capture_types must contain at most 64 entries$/, '始终完整捕获的 MIME 最多 64 项。'],
  [/^body\.binary_full_capture_types contains an invalid MIME pattern$/, '始终完整捕获的 MIME 包含无效项。'],
  [/^binary_full_capture_types must be an array of strings$/, '始终完整捕获的 MIME 格式无效。'],
  [/^(\w+) must be a non-negative integer$/, (m) => `${field(m[1])}必须是非负整数。`],
  [/^session_days must be between 1 and 3650$/, '会话有效期必须在 1 到 3650 天之间。'],

  // DNS policy and settings.
  [/^empty DNS domain pattern$/, 'DNS 域名规则不能为空。'],
  [/^invalid DNS wildcard: (.*)$/, 'DNS 通配符格式无效。'],
  [/^invalid client CIDR:? (.*)$/, '客户端 CIDR 格式无效。'],
  [/^dns cache_min_ttl_secs must be <= cache_max_ttl_secs$/, '缓存最小 TTL 不能大于最大 TTL。'],
  [/^no A\/AAAA records for (.*)$/, (m) => `域名 ${m[1]} 没有解析到 A/AAAA 记录。`],
  [/^redirect policy requires params\.ip$/, '重定向策略需要填写目标 IP。'],
  [/^invalid IP address syntax$/, '目标 IP 地址格式无效。'],
  [/^unsupported DNS policy action: (.*)$/, (m) => `不支持的 DNS 策略动作：${m[1]}。`],
  [/^unsupported DNS match field: (.*)$/, (m) => `不支持的 DNS 匹配字段：${m[1]}。`],
  [/^DNS policy params must be an object$/, 'DNS 策略参数格式错误。'],
  [/^DNS domains must be strings$/, 'DNS 域名规则格式错误。'],
  [/^DNS domains must be a string or array$/, 'DNS 域名规则格式错误。'],
  [/^client_cidrs must be an array$/, '客户端 CIDR 格式错误。'],
  [/^client_cidrs must contain strings$/, '客户端 CIDR 格式错误。'],
  [/^qtypes must be an array$/, '查询类型格式错误。'],
  [/^invalid qtype: (.*)$/, (m) => `无效的查询类型：${m[1]}。`],
  [/^qtypes must contain strings or numbers$/, '查询类型格式错误。'],
  [/^upstream resolved to no address: (.*)$/, (m) => `DNS 上游 ${m[1]} 未解析到地址。`],
  [/^invalid upstream (.*?): .*$/, (m) => `DNS 上游 ${m[1]} 无效。`],
  [/^no valid DNS upstream configured$/, '没有可用的 DNS 上游，请检查上游配置。'],
  [/^empty upstream$/, 'DNS 上游不能为空。'],
  [/^DNS upstream hostname resolved to no addresses$/, 'DNS 上游域名未解析到地址。'],
  [/^cache_min_ttl_secs must be <= cache_max_ttl_secs$/, '缓存最小 TTL 不能大于最大 TTL。'],
  [/^cache_max_ttl_secs must be > 0$/, '缓存最大 TTL 必须大于 0。'],
  [/^proxy_ttl_secs must be > 0$/, '代理应答 TTL 必须大于 0。'],
  [/^upstream_mode must be parallel, load_balance or sequential$/, '上游模式必须是并行、负载均衡或顺序。'],
  [/^negative_ttl_secs must be > 0$/, '负缓存 TTL 必须大于 0。'],
  [/^rate_limit_qps is too large$/, '限速 QPS 过大。'],

  // Rule compilation.
  [/^phase must be connect, request, response or stream$/, '阶段必须是 connect、request、response 或 stream。'],
  [/^add at least one match condition or set all=true$/, '请至少添加一个有效的匹配条件，或勾选“全部请求”。'],
  [/^status conditions require the response or stream phase$/, '状态码条件只能在“响应”或“流式”阶段使用。'],
  [/^response header conditions require the response or stream phase$/, '响应头条件只能在“响应”或“流式”阶段使用。'],
  [/^action (\S+) is not supported in the (\S+) phase$/, '当前阶段不支持所选动作。'],
  [/^unsupported rule action: (.*)$/, (m) => `不支持的规则动作：${m[1]}。`],
  [/^unsupported text operator: (.*)$/, (m) => `不支持的文本匹配方式：${m[1]}。`],
  [/^unsupported host operator: (.*)$/, (m) => `不支持的域名匹配方式：${m[1]}。`],
  [/^unsupported query operator: (.*)$/, (m) => `不支持的查询参数匹配方式：${m[1]}。`],
  [/^unsupported header operator: (.*)$/, (m) => `不支持的 Header 匹配方式：${m[1]}。`],
  [/^empty host pattern$/, '域名匹配内容不能为空。'],
  [/^invalid host:port value: (.*)$/, (m) => `“域名:端口”格式无效：${m[1]}。`],
  [/^invalid port in host:port value: (.*)$/, (m) => `“域名:端口”中的端口无效：${m[1]}。`],
  [/^query matcher requires a name$/, '查询参数条件需要填写参数名。'],
  [/^header matcher requires a name$/, 'Header 条件需要填写名称。'],
  [/^invalid header name: (.*)$/, (m) => `Header 名称无效：${m[1]}。`],
  [/^invalid status range: (.*)$/, (m) => `状态码范围无效：${m[1]}。`],
  [/^unknown domain group (.*)$/, (m) => `域名对象组不存在：${m[1]}。`],
  [/^unknown IP group (.*)$/, (m) => `IP 对象组不存在：${m[1]}。`],
  [/^invalid CIDR:? (.*)$/, 'CIDR 格式无效。'],
  [/^actions must be an object$/, '动作配置格式错误。'],
  [/^body replacements must be an array$/, '正文替换规则格式错误。'],
  [/^body replacement must be an object$/, '正文替换规则格式错误。'],
  [/^invalid body regex: .*$/, '正文替换正则表达式无效。'],
  [/^regex parse error:.*$/s, '正则表达式无效。'],

  // Certificates.
  [/^CA not found$/, 'CA 不存在或已被删除。'],
  [/^host certificate not found$/, '域名证书不存在或已被删除。'],
  [/^no active CA is available$/, '没有可用的 CA，请先生成或上传 CA。'],
  [/^the active CA cannot be deleted; activate another CA first$/, '当前激活的 CA 不能删除，请先激活其他 CA。'],
  [/^the first CA must include a private key so it can be activated$/, '第一张 CA 必须包含私钥，才能激活。'],
  [/^usage must be client_facing or upstream_client$/, '证书用途必须是 SSL Pinning 或 mTLS。'],
  [/^invalid host or wildcard pattern$/, '域名或通配符格式无效。'],
  [/^a private key is required for a per-domain certificate$/, '上传域名证书时必须提供私钥。'],
  [/^invalid certificate PEM: .*$/, '证书 PEM 格式无效。'],
  [/^certificate PEM contains no certificate$/, '证书 PEM 中没有有效证书。'],
  [/^invalid X\.509 certificate: .*$/, 'X.509 证书格式无效。'],
  [/^uploaded certificate has already expired$/, '上传的证书已过期。'],
  [/^uploaded CA certificate has already expired$/, '上传的 CA 证书已过期。'],
  [/^invalid private key: .*$/, '私钥格式无效。'],
  [/^private key does not match the uploaded certificate$/, '私钥与上传的证书不匹配。'],
  [/^common_name is required$/, '请输入 Common Name。'],
  [/^common_name is too long$/, 'Common Name 不能超过 128 个字符。'],
  [/^key_type must be ecdsa-p256, rsa-2048 or rsa-4096$/, '密钥算法必须是 ecdsa-p256、rsa-2048 或 rsa-4096。'],
  [/^uploaded certificate is not a CA.*$/, '上传的证书不是 CA 证书（需要 basicConstraints CA:true）。'],
  [/^invalid chain PEM: .*$/, '证书链 PEM 格式无效。'],
  [/^only a CA with a private key can be activated$/, '只有包含私钥的 CA 才能被激活。'],
  [/^CA has no private key and cannot be activated for signing$/, '该 CA 没有私钥，无法激活用于签发证书。'],
  [/^unsupported certificate format: (.*)$/, (m) => `不支持的证书格式：${m[1]}。`],

  // Authentication.
  [/^username and password are required$/, '请输入用户名和密码。'],
  [/^too many failed sign-in attempts; try again later$/, '登录失败次数过多，请稍后再试。'],
  [/^invalid username or password$/, '用户名或密码错误。'],
  [/^new password must be at least 8 characters$/, '新密码至少需要 8 个字符。'],
  [/^session user no longer exists$/, '登录状态已失效，请重新登录。'],
  [/^current password is incorrect$/, '当前密码不正确。'],
]

function fallback(status: number): string {
  if (status === 400) return '请求参数有误，请检查输入后重试。'
  if (status === 401) return '登录状态已失效，请重新登录。'
  if (status === 403) return '没有权限执行此操作。'
  if (status === 404) return '请求的资源不存在或已被删除。'
  if (status === 409) return '操作冲突，请刷新后重试。'
  if (status === 429) return '操作过于频繁，请稍后再试。'
  if (status >= 500) return '服务暂时不可用，请稍后重试。'
  return '操作失败，请稍后重试。'
}

function matchTranslation(text: string): string | null {
  for (const [pattern, translation] of translations) {
    const match = text.match(pattern)
    if (!match) continue
    return typeof translation === 'function' ? translation(match) : translation
  }
  return null
}

export function localizeServerError(message: string, status: number): string {
  const { locale } = useI18n()
  if (locale.value !== 'zh') return message
  const text = message.trim()
  if (!text) return fallback(status)
  // Rule validation prefixes errors with the rule name, e.g. "rule: ...".
  const unprefixed = text.replace(/^rule(?:\s+[^:]*)?:\s*/, '')
  const translated = matchTranslation(text) ?? matchTranslation(unprefixed)
  if (translated) return translated
  if (/\p{Script=Han}/u.test(text)) return text
  console.warn('[Warden] Untranslated API error:', message)
  return fallback(status)
}
