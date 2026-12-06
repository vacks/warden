<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { ChevronDown, Filter, Pencil, Plus, RefreshCw, RotateCcw, Search, Trash2 } from '@lucide/vue'

import AppDialog from '../components/AppDialog.vue'
import EmptyState from '../components/EmptyState.vue'
import PaginationBar from '../components/PaginationBar.vue'
import { ApiError, api, type GroupRow, type RuleRow } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { invalidateRuleNames } from '../lib/rule-names'
import { randomKey } from '../lib/random'
import { actionStyle } from '../lib/ui'
import { toast } from '../lib/toast'

type ConditionType =
  | 'domain'
  | 'host_port'
  | 'path'
  | 'url'
  | 'query'
  | 'method'
  | 'request_header'
  | 'response_header'
  | 'status'
  | 'content_type'
  | 'client_ip'
  | 'domain_group'
  | 'ip_group'
  | 'scheme'
  | 'port'
  | 'http_version'

interface Condition {
  key: string
  type: ConditionType
  op: string
  value: string
  name: string
  invert: boolean
  group: string
}

interface HeaderPair {
  name: string
  value: string
}

const { t } = useI18n()
const tab = ref<'rules' | 'groups'>('rules')
const rules = ref<RuleRow[]>([])
const groups = ref<GroupRow[]>([])
const loading = ref(true)
const ruleFilters = ref({ q: '', phase: '', action: '', enabled: '' })
const groupFilters = ref({ q: '', kind: '' })
const ruleActionOptions = ['allow', 'block', 'reset', 'redirect', 'rewrite', 'relay', 'mock']

const ruleOpen = ref(false)
const editingRule = ref<RuleRow | null>(null)
const saving = ref(false)
const formError = ref('')
const unknownWarning = ref('')
const showJson = ref(false)
const conditionToAdd = ref<ConditionType | ''>('')

interface BodyReplaceRow {
  pattern: string
  replacement: string
  regex: boolean
}

const form = ref({
  name: '',
  enabled: true,
  priority: 1000,
  phase: 'request',
  stop: true,
  audit: true,
  matchAll: false,
  matchMode: 'all' as 'all' | 'any',
  conditions: [] as Condition[],
  actionType: 'block',
  status: '',
  location: '',
  body: '',
  headers: [] as HeaderPair[],
  requestSet: [] as HeaderPair[],
  requestRemove: '',
  responseSet: [] as HeaderPair[],
  responseRemove: '',
  requestBody: '',
  responseBody: '',
  requestReplace: [] as BodyReplaceRow[],
  responseReplace: [] as BodyReplaceRow[],
  contentType: '',
  requestContentType: '',
  responseContentType: '',
})

let extraMatch: Record<string, unknown> = {}
let extraActions: Record<string, unknown> = {}

watch(
  form,
  () => {
    if (formError.value) formError.value = ''
  },
  { deep: true },
)

const groupOpen = ref(false)
const editingGroup = ref<GroupRow | null>(null)
const groupForm = ref({ name: '', kind: 'domain', description: '', members: '' })
const groupError = ref('')

watch(
  groupForm,
  () => {
    if (groupError.value) groupError.value = ''
  },
  { deep: true },
)

const phases = [
  { value: 'connect', labelKey: 'rules.phaseConnect' },
  { value: 'request', labelKey: 'rules.phaseRequest' },
  { value: 'response', labelKey: 'rules.phaseResponse' },
  { value: 'stream', labelKey: 'rules.phaseStream' },
]
const groupKinds = ['domain', 'ip']

function groupKindLabel(kind: string) {
  return t(`rules.groupKind.${kind}`)
}

function groupTitle(row: GroupRow) {
  return row.description ? `${row.name} · ${row.description}` : row.name
}
const conditionTypes: ConditionType[] = [
  'domain',
  'host_port',
  'path',
  'url',
  'query',
  'method',
  'request_header',
  'response_header',
  'status',
  'content_type',
  'client_ip',
  'scheme',
  'port',
  'http_version',
  'domain_group',
  'ip_group',
]
const textOps = [
  { value: 'equals', labelKey: 'rules.op.equals' },
  { value: 'contains', labelKey: 'rules.op.contains' },
  { value: 'prefix', labelKey: 'rules.op.prefix' },
  { value: 'suffix', labelKey: 'rules.op.suffix' },
  { value: 'regex', labelKey: 'rules.op.regex' },
]
const hostOps = [...textOps, { value: 'wildcard', labelKey: 'rules.op.wildcard' }]
const headerOps = [...textOps, { value: 'exists', labelKey: 'rules.op.exists' }]

const methodOptions = [
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
  'TRACE',
  'CONNECT',
]
const schemeOptions = ['http', 'https']
const httpVersionOptions = ['HTTP/1.0', 'HTTP/1.1', 'HTTP/2.0']
const statusClassOptions = ['1xx', '2xx', '3xx', '4xx', '5xx']
const statusCodeOptions = [
  '200',
  '201',
  '202',
  '204',
  '301',
  '302',
  '303',
  '307',
  '308',
  '400',
  '401',
  '403',
  '404',
  '405',
  '408',
  '409',
  '410',
  '413',
  '418',
  '429',
  '451',
  '500',
  '501',
  '502',
  '503',
  '504',
]
const contentTypeOptions = [
  'application/json',
  'text/plain; charset=utf-8',
  'text/html; charset=utf-8',
  'application/xml',
  'application/x-www-form-urlencoded',
  'application/octet-stream',
  'text/css; charset=utf-8',
  'application/javascript; charset=utf-8',
  'image/svg+xml',
  'application/pdf',
]

function withCurrentValues(options: string[], current: string) {
  const values = splitLines(current)
  return [...new Set([...options, ...values])]
}

function singleChoices(options: string[], current: string) {
  return current && !options.includes(current) ? [...options, current] : options
}

function isConditionValueSelected(condition: Condition, value: string) {
  return splitLines(condition.value).includes(value)
}

function toggleConditionValue(condition: Condition, value: string) {
  const values = splitLines(condition.value)
  const index = values.indexOf(value)
  if (index >= 0) values.splice(index, 1)
  else values.push(value)
  condition.value = values.join('\n')
}

const actionTypes = computed(() => {
  if (form.value.phase === 'connect') return ['allow', 'block', 'reset', 'relay']
  if (form.value.phase === 'stream') return ['allow', 'block']
  if (form.value.phase === 'request') return ['allow', 'block', 'redirect', 'rewrite', 'mock']
  return ['allow', 'block', 'redirect', 'rewrite']
})

const defaultActionStatus = computed(() =>
  form.value.actionType === 'redirect' ? '302' : form.value.actionType === 'mock' ? '200' : '403',
)
const sortedRules = computed(() => [...rules.value].sort((a, b) => a.priority - b.priority))
const filteredRules = computed(() => {
  const query = ruleFilters.value.q.trim().toLowerCase()
  return sortedRules.value.filter((row) => {
    if (query && !`${row.name} ${matchSummary(row)}`.toLowerCase().includes(query)) return false
    if (ruleFilters.value.phase && row.phase !== ruleFilters.value.phase) return false
    if (ruleFilters.value.action && ruleActionType(row) !== ruleFilters.value.action) return false
    if (ruleFilters.value.enabled === 'enabled' && !row.enabled) return false
    if (ruleFilters.value.enabled === 'disabled' && row.enabled) return false
    return true
  })
})
const filteredGroups = computed(() => {
  const query = groupFilters.value.q.trim().toLowerCase()
  return groups.value.filter((row) => {
    if (groupFilters.value.kind && row.kind !== groupFilters.value.kind) return false
    if (!query) return true
    return [row.name, row.description ?? '', ...row.members].join(' ').toLowerCase().includes(query)
  })
})
const rulePage = ref(1)
const rulePageSize = ref(50)
const groupPage = ref(1)
const groupPageSize = ref(50)
const rulePageCount = computed(() => Math.max(1, Math.ceil(filteredRules.value.length / rulePageSize.value)))
const groupPageCount = computed(() => Math.max(1, Math.ceil(filteredGroups.value.length / groupPageSize.value)))
const pagedRules = computed(() => filteredRules.value.slice((rulePage.value - 1) * rulePageSize.value, rulePage.value * rulePageSize.value))
const pagedGroups = computed(() => filteredGroups.value.slice((groupPage.value - 1) * groupPageSize.value, groupPage.value * groupPageSize.value))

watch(() => filteredRules.value.length, () => {
  if (rulePage.value > rulePageCount.value) rulePage.value = rulePageCount.value
})
watch(() => filteredGroups.value.length, () => {
  if (groupPage.value > groupPageCount.value) groupPage.value = groupPageCount.value
})
watch(ruleFilters, () => { rulePage.value = 1 }, { deep: true })
watch(groupFilters, () => { groupPage.value = 1 }, { deep: true })

function prevRulePage() { if (rulePage.value > 1) rulePage.value -= 1 }
function nextRulePage() { if (rulePage.value < rulePageCount.value) rulePage.value += 1 }
function changeRulePageSize(value: number) { rulePageSize.value = value; rulePage.value = 1 }
function prevGroupPage() { if (groupPage.value > 1) groupPage.value -= 1 }
function nextGroupPage() { if (groupPage.value < groupPageCount.value) groupPage.value += 1 }
function changeGroupPageSize(value: number) { groupPageSize.value = value; groupPage.value = 1 }
const domainGroups = computed(() => groups.value.filter((group) => group.kind === 'domain'))
const ipGroups = computed(() => groups.value.filter((group) => group.kind === 'ip'))
const groupMemberPlaceholder = computed(() =>
  groupForm.value.kind === 'domain'
    ? 'example.com\n*.example.com\n**.example.com\nfile-*.example.com'
    : '192.168.1.10\n10.0.0.0/8\nfd00::/8',
)

let loadSeq = 0
async function load() {
  const seq = ++loadSeq
  loading.value = true
  try {
    const [ruleRows, groupRows] = await Promise.all([
      api<RuleRow[]>('/api/v1/rules'),
      api<GroupRow[]>('/api/v1/groups'),
    ])
    if (seq !== loadSeq) return
    rules.value = ruleRows
    groups.value = groupRows
  } catch (cause) {
    if (seq === loadSeq) {
      toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
    }
  } finally {
    if (seq === loadSeq) loading.value = false
  }
}

function newCondition(type: ConditionType): Condition {
  return {
    key: randomKey(),
    type,
    op: type === 'query' || type === 'request_header' || type === 'response_header' ? 'contains' : 'equals',
    value: '',
    name: '',
    invert: false,
    group: '',
  }
}

function addCondition() {
  if (!conditionToAdd.value) return
  form.value.conditions.push(newCondition(conditionToAdd.value))
  conditionToAdd.value = ''
}

function removeCondition(index: number) {
  form.value.conditions.splice(index, 1)
}

function addBodyReplacement(list: BodyReplaceRow[]) {
  list.push({ pattern: '', replacement: '', regex: true })
}

function addPair(list: HeaderPair[]) {
  list.push({ name: '', value: '' })
}

function removePair(list: HeaderPair[], index: number) {
  list.splice(index, 1)
}

function ensureAction() {
  if (!actionTypes.value.includes(form.value.actionType)) {
    form.value.actionType = actionTypes.value[0] ?? 'allow'
  }
  if (form.value.phase === 'connect') {
    form.value.status = ''
    form.value.body = ''
    form.value.headers = []
  }
}

function onActionChange() {
  const defaults: Record<string, string> = { block: '403', redirect: '302', mock: '200' }
  form.value.status = defaults[form.value.actionType] ?? ''
  if (form.value.actionType === 'mock' && !form.value.contentType.trim()) {
    form.value.contentType = 'application/json'
  }
}

function conditionLabel(type: ConditionType) {
  return t(`rules.cond.${type}`)
}

function splitLines(value: string) {
  return value
    .split(/\r?\n|,/)
    .map((item) => item.trim())
    .filter(Boolean)
}

function splitRows(value: string) {
  return value
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean)
}

function parseMatch(match: Record<string, unknown>, phase: string) {
  const conditions: Condition[] = []
  let matchAll = match.all === true
  const matchMode: 'all' | 'any' = match.match_mode === 'any' ? 'any' : 'all'
  const known = new Set([
    'all',
    'match_mode',
    'hosts',
    'host',
    'host_ports',
    'paths',
    'path',
    'urls',
    'url',
    'query',
    'methods',
    'request_headers',
    'response_headers',
    'headers',
    'statuses',
    'content_types',
    'client_cidrs',
    'domain_groups',
    'ip_groups',
    'schemes',
    'ports',
    'http_versions',
  ])
  extraMatch = Object.fromEntries(Object.entries(match).filter(([key]) => !known.has(key)))

  const pushGrouped = (type: ConditionType, values: unknown[]) => {
    const defaultOp =
      type === 'path' || type === 'url'
        ? 'prefix'
        : type === 'content_type'
          ? 'contains'
          : 'equals'
    const byKey = new Map<string, { op: string; invert: boolean; values: string[] }>()
    const add = (op: string, value: string, invert: boolean) => {
      const key = `${op}|${invert}`
      const entry = byKey.get(key) ?? { op, invert, values: [] }
      entry.values.push(value)
      byKey.set(key, entry)
    }
    for (const item of values) {
      if (typeof item === 'string') {
        const op = type === 'domain' && item.startsWith('*.') ? 'wildcard' : defaultOp
        add(op, item, false)
      } else if (item && typeof item === 'object') {
        const object = item as Record<string, unknown>
        const value = String(object.value ?? '')
        if (value) add(String(object.op ?? 'equals'), value, object.invert === true)
      }
    }
    for (const { op, invert, values } of byKey.values()) {
      conditions.push({
        ...newCondition(type),
        op,
        value: values.join('\n'),
        invert,
      })
    }
  }

  const pushValueList = (type: ConditionType, values: unknown[]) => {
    const grouped = new Map<boolean, string[]>()
    const add = (value: string, invert: boolean) => {
      grouped.set(invert, [...(grouped.get(invert) ?? []), value])
    }
    for (const item of values) {
      if (typeof item === 'string' || typeof item === 'number') {
        add(String(item), false)
      } else if (item && typeof item === 'object') {
        const object = item as Record<string, unknown>
        const value = object.value
        if (value !== undefined && value !== null && value !== '') {
          add(String(value), object.invert === true)
        }
      }
    }
    for (const [invert, values] of grouped) {
      conditions.push({ ...newCondition(type), value: values.join('\n'), invert })
    }
  }

  if (Array.isArray(match.hosts)) pushGrouped('domain', match.hosts)
  else if (typeof match.host === 'string') pushGrouped('domain', [match.host])

  if (Array.isArray(match.host_ports)) pushValueList('host_port', match.host_ports)
  for (const key of ['path', 'paths'] as const) {
    if (Array.isArray(match[key])) pushGrouped('path', match[key] as unknown[])
    else if (typeof match[key] === 'string' || (match[key] && typeof match[key] === 'object'))
      pushGrouped('path', [match[key]])
  }
  for (const key of ['url', 'urls'] as const) {
    if (Array.isArray(match[key])) pushGrouped('url', match[key] as unknown[])
    else if (typeof match[key] === 'string' || (match[key] && typeof match[key] === 'object'))
      pushGrouped('url', [match[key]])
  }

  if (Array.isArray(match.query)) {
    for (const item of match.query) {
      const object = item as Record<string, unknown>
      conditions.push({
        ...newCondition('query'),
        name: String(object.name ?? ''),
        op: String(object.op ?? 'equals'),
        value: String(object.value ?? ''),
        invert: object.invert === true,
      })
    }
  }
  if (Array.isArray(match.methods)) pushValueList('method', match.methods)
  const parseHeaders = (type: ConditionType, value: unknown) => {
    if (!Array.isArray(value)) return
    for (const item of value) {
      const object = item as Record<string, unknown>
      conditions.push({
        ...newCondition(type),
        name: String(object.name ?? ''),
        op: String(object.op ?? 'contains'),
        value: String(object.value ?? ''),
        invert: object.invert === true,
      })
    }
  }
  parseHeaders('request_header', match.request_headers)
  parseHeaders('response_header', match.response_headers)
  parseHeaders(phase === 'response' ? 'response_header' : 'request_header', match.headers)
  if (Array.isArray(match.statuses)) pushValueList('status', match.statuses)
  if (Array.isArray(match.content_types)) pushGrouped('content_type', match.content_types)
  if (Array.isArray(match.client_cidrs)) pushValueList('client_ip', match.client_cidrs)
  if (Array.isArray(match.domain_groups)) {
    for (const item of match.domain_groups) {
      const object = item && typeof item === 'object' ? (item as Record<string, unknown>) : null
      const group = object ? String(object.name ?? '') : String(item)
      if (group) {
        conditions.push({
          ...newCondition('domain_group'),
          group,
          invert: object?.invert === true,
        })
      }
    }
  }
  if (Array.isArray(match.ip_groups)) {
    for (const item of match.ip_groups) {
      const object = item && typeof item === 'object' ? (item as Record<string, unknown>) : null
      const group = object ? String(object.name ?? '') : String(item)
      if (group) {
        conditions.push({
          ...newCondition('ip_group'),
          group,
          invert: object?.invert === true,
        })
      }
    }
  }
  if (Array.isArray(match.schemes)) pushValueList('scheme', match.schemes)
  if (Array.isArray(match.ports)) pushValueList('port', match.ports)
  if (Array.isArray(match.http_versions)) pushValueList('http_version', match.http_versions)
  return { conditions, matchAll, matchMode }
}

function bodyReplacementRows(value: unknown): BodyReplaceRow[] {
  if (!Array.isArray(value)) return []
  return value.map((item) => {
    const object = item as Record<string, unknown>
    return {
      pattern: String(object.pattern ?? ''),
      replacement: String(object.replacement ?? ''),
      regex: object.regex !== false,
    }
  })
}

function bodyReplacementObject(rows: BodyReplaceRow[]) {
  return rows
    .filter((row) => row.pattern.trim())
    .map((row) => ({
      pattern: row.pattern,
      replacement: row.replacement,
      regex: row.regex,
    }))
}

function parseActions(actions: Record<string, unknown>) {
  const known = new Set([
    'type',
    'action',
    'status',
    'location',
    'body',
    'headers',
    'request_set',
    'request_remove',
    'response_set',
    'response_remove',
    'request_body',
    'response_body',
    'request_body_replace',
    'response_body_replace',
    'content_type',
    'request_content_type',
    'response_content_type',
  ])
  extraActions = Object.fromEntries(Object.entries(actions).filter(([key]) => !known.has(key)))
  const pairs = (value: unknown): HeaderPair[] =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.entries(value as Record<string, unknown>).map(([name, value]) => ({
          name,
          value: String(value),
        }))
      : []
  return {
    actionType: String(actions.type ?? actions.action ?? 'allow'),
    status: actions.status ? String(actions.status) : '',
    location: String(actions.location ?? ''),
    body: String(actions.body ?? ''),
    headers: pairs(actions.headers),
    requestSet: pairs(actions.request_set),
    requestRemove: Array.isArray(actions.request_remove)
      ? actions.request_remove.join('\n')
      : '',
    responseSet: pairs(actions.response_set),
    responseRemove: Array.isArray(actions.response_remove)
      ? actions.response_remove.join('\n')
      : '',
    requestBody: String(actions.request_body ?? ''),
    responseBody: String(actions.response_body ?? ''),
    requestReplace: bodyReplacementRows(actions.request_body_replace),
    responseReplace: bodyReplacementRows(actions.response_body_replace),
    contentType: String(actions.content_type ?? ''),
    requestContentType: String(actions.request_content_type ?? ''),
    responseContentType: String(actions.response_content_type ?? ''),
  }
}

function resetForm() {
  form.value = {
    name: '',
    enabled: true,
    priority: 1000,
    phase: 'request',
    stop: true,
    audit: true,
    matchAll: false,
    matchMode: 'all',
    conditions: [],
    actionType: 'block',
    status: '',
    location: '',
    body: '',
    headers: [],
    requestSet: [],
    requestRemove: '',
    responseSet: [],
    responseRemove: '',
    requestBody: '',
    responseBody: '',
    requestReplace: [],
    responseReplace: [],
    contentType: '',
    requestContentType: '',
    responseContentType: '',
  }
  extraMatch = {}
  extraActions = {}
  unknownWarning.value = ''
  formError.value = ''
  showJson.value = false
}

function openNewRule() {
  editingRule.value = null
  resetForm()
  ruleOpen.value = true
}

function openEditRule(row: RuleRow) {
  editingRule.value = row
  resetForm()
  const parsedMatch = parseMatch(row.match ?? {}, row.phase)
  const parsedAction = parseActions(row.actions ?? {})
  form.value = {
    ...form.value,
    name: row.name,
    enabled: row.enabled,
    priority: row.priority,
    phase: row.phase,
    stop: row.stop,
    audit: row.audit !== false,
    matchAll: parsedMatch.matchAll,
    matchMode: parsedMatch.matchMode,
    conditions: parsedMatch.conditions,
    ...parsedAction,
  }
  if (Object.keys(extraMatch).length || Object.keys(extraActions).length) {
    unknownWarning.value = t('rules.unknownFields')
  }
  ruleOpen.value = true
}

function pairObject(pairs: HeaderPair[]) {
  return Object.fromEntries(
    pairs
      .map((pair) => [pair.name.trim(), pair.value])
      .filter(([name]) => Boolean(name)),
  )
}

function invertibleValues(values: Array<string | number>, invert: boolean): unknown[] {
  return values.map((value) => (invert ? { value, invert: true } : value))
}

function buildMatch() {
  const match: Record<string, unknown> = { ...extraMatch }
  if (form.value.matchAll) {
    match.all = true
    return match
  }
  if (form.value.matchMode === 'any') {
    match.match_mode = 'any'
  }
  for (const condition of form.value.conditions) {
    const values = splitRows(condition.value)
    switch (condition.type) {
      case 'domain': {
        const entries = (match.hosts as unknown[]) ?? []
        for (const value of values) {
          entries.push({ op: condition.op, value, invert: condition.invert })
        }
        match.hosts = entries
        break
      }
      case 'host_port':
        match.host_ports = [
          ...((match.host_ports as unknown[]) ?? []),
          ...invertibleValues(values, condition.invert),
        ]
        break
      case 'path':
      case 'url': {
        const key = condition.type === 'path' ? 'paths' : 'urls'
        const entries = (match[key] as unknown[]) ?? []
        for (const value of values) entries.push({ op: condition.op, value, invert: condition.invert })
        match[key] = entries
        break
      }
      case 'query':
        if (condition.name.trim()) {
          match.query = [
            ...((match.query as unknown[]) ?? []),
            {
              name: condition.name.trim(),
              op: condition.op,
              value: condition.op === 'exists' ? '' : condition.value,
              invert: condition.invert,
            },
          ]
        }
        break
      case 'method':
        match.methods = [
          ...((match.methods as unknown[]) ?? []),
          ...invertibleValues(
            splitLines(condition.value).map((value) => value.toUpperCase()),
            condition.invert,
          ),
        ]
        break
      case 'request_header':
      case 'response_header': {
        const key =
          condition.type === 'request_header' ? 'request_headers' : 'response_headers'
        if (condition.name.trim()) {
          match[key] = [
            ...((match[key] as unknown[]) ?? []),
            {
              name: condition.name.trim(),
              op: condition.op,
              value: condition.op === 'exists' ? '' : condition.value,
              invert: condition.invert,
            },
          ]
        }
        break
      }
      case 'status':
        match.statuses = [
          ...((match.statuses as unknown[]) ?? []),
          ...invertibleValues(splitLines(condition.value), condition.invert),
        ]
        break
      case 'content_type': {
        const entries = (match.content_types as unknown[]) ?? []
        for (const value of values) entries.push({ op: condition.op, value, invert: condition.invert })
        match.content_types = entries
        break
      }
      case 'client_ip':
        match.client_cidrs = [
          ...((match.client_cidrs as unknown[]) ?? []),
          ...invertibleValues(splitLines(condition.value), condition.invert),
        ]
        break
      case 'domain_group':
        if (condition.group) {
          match.domain_groups = [
            ...((match.domain_groups as unknown[]) ?? []),
            condition.invert ? { name: condition.group, invert: true } : condition.group,
          ]
        }
        break
      case 'ip_group':
        if (condition.group) {
          match.ip_groups = [
            ...((match.ip_groups as unknown[]) ?? []),
            condition.invert ? { name: condition.group, invert: true } : condition.group,
          ]
        }
        break
      case 'scheme':
        match.schemes = [
          ...((match.schemes as unknown[]) ?? []),
          ...invertibleValues(splitLines(condition.value), condition.invert),
        ]
        break
      case 'port':
        match.ports = [
          ...((match.ports as unknown[]) ?? []),
          ...invertibleValues(
            splitLines(condition.value)
              .map(Number)
              .filter((value) => Number.isFinite(value)),
            condition.invert,
          ),
        ]
        break
      case 'http_version':
        match.http_versions = [
          ...((match.http_versions as unknown[]) ?? []),
          ...invertibleValues(splitLines(condition.value), condition.invert),
        ]
        break
    }
  }
  return match
}

function conditionHasInput(condition: Condition): boolean {
  if (condition.type === 'domain_group' || condition.type === 'ip_group') {
    return condition.group.trim() !== ''
  }
  if (
    condition.type === 'query' ||
    condition.type === 'request_header' ||
    condition.type === 'response_header'
  ) {
    return condition.name.trim() !== ''
  }
  return condition.value.trim() !== ''
}

function hasMatchCriteria(match: Record<string, unknown>): boolean {
  return Object.entries(match).some(([key, value]) => {
    if (key === 'all') return false
    if (Array.isArray(value)) return value.length > 0
    if (typeof value === 'string') return value.trim() !== ''
    if (value && typeof value === 'object') return Object.keys(value).length > 0
    return value !== null && value !== undefined
  })
}

function buildActions() {
  const actions: Record<string, unknown> = { type: form.value.actionType, ...extraActions }
  if (form.value.status.trim()) actions.status = Number(form.value.status)
  if (form.value.actionType === 'redirect' && form.value.location.trim()) {
    actions.location = form.value.location.trim()
  }
  if (form.value.body.trim()) actions.body = form.value.body
  const headers = pairObject(form.value.headers)
  if (Object.keys(headers).length) actions.headers = headers
  if (form.value.actionType === 'block' || form.value.actionType === 'mock') {
    if (form.value.contentType.trim()) actions.content_type = form.value.contentType.trim()
  }
  if (form.value.actionType === 'rewrite' && form.value.phase === 'request') {
    if (form.value.requestBody !== '') actions.request_body = form.value.requestBody
    if (form.value.requestContentType.trim()) actions.request_content_type = form.value.requestContentType.trim()
    const requestReplace = bodyReplacementObject(form.value.requestReplace)
    if (requestReplace.length) actions.request_body_replace = requestReplace
    const requestSet = pairObject(form.value.requestSet)
    if (Object.keys(requestSet).length) actions.request_set = requestSet
    const requestRemove = splitLines(form.value.requestRemove)
    if (requestRemove.length) actions.request_remove = requestRemove
  }
  if (form.value.actionType === 'rewrite' && form.value.phase === 'response') {
    if (form.value.responseBody !== '') actions.response_body = form.value.responseBody
    if (form.value.responseContentType.trim()) actions.response_content_type = form.value.responseContentType.trim()
    const responseReplace = bodyReplacementObject(form.value.responseReplace)
    if (responseReplace.length) actions.response_body_replace = responseReplace
    const responseSet = pairObject(form.value.responseSet)
    if (Object.keys(responseSet).length) actions.response_set = responseSet
    const responseRemove = splitLines(form.value.responseRemove)
    if (responseRemove.length) actions.response_remove = responseRemove
  }
  return actions
}

const generatedJson = computed(() =>
  JSON.stringify({ match: buildMatch(), actions: buildActions() }, null, 2),
)

async function saveRule() {
  if (saving.value) return
  formError.value = ''
  if (!form.value.name.trim()) {
    formError.value = t('rules.nameRequired')
    return
  }
  const invalidPort = form.value.conditions.find(
    (condition) =>
      condition.type === 'port' &&
      splitLines(condition.value).some((value) => {
        const port = Number(value)
        return !Number.isInteger(port) || port < 1 || port > 65535
      }),
  )
  if (invalidPort) {
    formError.value = t('rules.portInvalid')
    return
  }
  const match = buildMatch()
  if (!form.value.matchAll) {
    if (!form.value.conditions.length && !hasMatchCriteria(match)) {
      formError.value = t('rules.atLeastOneCondition')
      return
    }
    if (form.value.conditions.some((condition) => !conditionHasInput(condition))) {
      formError.value = t('rules.conditionValueRequired')
      return
    }
    if (!hasMatchCriteria(match)) {
      formError.value = t('rules.atLeastOneCondition')
      return
    }
  }
  const needsResponsePhase = form.value.conditions.some(
    (condition) => condition.type === 'status' || condition.type === 'response_header',
  )
  if (needsResponsePhase && form.value.phase !== 'response' && form.value.phase !== 'stream') {
    formError.value = t('rules.responseConditionPhase')
    return
  }
  saving.value = true
  try {
    const body = {
      name: form.value.name.trim(),
      enabled: form.value.enabled,
      priority: Number.isFinite(Number(form.value.priority)) ? Number(form.value.priority) : 1000,
      phase: form.value.phase,
      stop: form.value.stop,
      audit: form.value.audit,
      match,
      actions: buildActions(),
    }
    if (editingRule.value) {
      await api(`/api/v1/rules/${editingRule.value.id}`, {
        method: 'PUT',
        body: JSON.stringify(body),
      })
    } else {
      await api('/api/v1/rules', { method: 'POST', body: JSON.stringify(body) })
    }
    ruleOpen.value = false
    invalidateRuleNames()
    toast.success(t('rules.saved'))
    await load()
  } catch (cause) {
    formError.value =
      cause instanceof ApiError ? cause.message : cause instanceof Error ? cause.message : t('common.error')
  } finally {
    saving.value = false
  }
}

async function toggleRule(row: RuleRow) {
  try {
    await api(`/api/v1/rules/${row.id}/enabled`, {
      method: 'POST',
      body: JSON.stringify({ enabled: !row.enabled }),
    })
    await load()
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

async function removeRule(row: RuleRow) {
  if (!window.confirm(t('rules.deleteConfirm'))) return
  try {
    await api(`/api/v1/rules/${row.id}`, { method: 'DELETE' })
    invalidateRuleNames()
    toast.success(t('rules.deleted'))
    await load()
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

function resetGroupForm() {
  groupForm.value = { name: '', kind: 'domain', description: '', members: '' }
  groupError.value = ''
}

function openNewGroup() {
  editingGroup.value = null
  resetGroupForm()
  groupOpen.value = true
}

function openEditGroup(row: GroupRow) {
  editingGroup.value = row
  resetGroupForm()
  groupForm.value = {
    name: row.name,
    kind: row.kind,
    description: row.description ?? '',
    members: row.members.join('\n'),
  }
  groupOpen.value = true
}

async function saveGroup() {
  if (saving.value) return
  groupError.value = ''
  if (!groupForm.value.name.trim()) {
    groupError.value = t('rules.groupNameRequired')
    return
  }
  const members = groupForm.value.members
    .split(/\r?\n|,/)
    .map((member) => member.trim())
    .filter(Boolean)
  const seen = new Set<string>()
  for (const member of members) {
    const key =
      groupForm.value.kind === 'domain'
        ? member.replace(/\.+$/, '').toLowerCase()
        : member.toLowerCase()
    if (seen.has(key)) {
      groupError.value = t('rules.duplicateGroupMember', { value: member })
      return
    }
    seen.add(key)
  }
  saving.value = true
  try {
    const body = {
      name: groupForm.value.name.trim(),
      kind: groupForm.value.kind,
      description: groupForm.value.description.trim() || null,
      members,
    }
    if (editingGroup.value) {
      await api(`/api/v1/groups/${editingGroup.value.id}`, {
        method: 'PUT',
        body: JSON.stringify(body),
      })
    } else {
      await api('/api/v1/groups', { method: 'POST', body: JSON.stringify(body) })
    }
    groupOpen.value = false
    toast.success(t('rules.saved'))
    await load()
  } catch (cause) {
    groupError.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    saving.value = false
  }
}

async function removeGroup(row: GroupRow) {
  if (!window.confirm(t('rules.deleteGroupConfirm'))) return
  try {
    await api(`/api/v1/groups/${row.id}`, { method: 'DELETE' })
    toast.success(t('rules.groupDeleted'))
    await load()
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

function actionLabel(action: string) {
  const known = ['allow', 'block', 'rewrite', 'relay', 'reset', 'redirect', 'mock']
  return known.includes(action) ? t(`action.${action}`) : action
}

function opLabel(op: string, invert = false) {
  const known = ['equals', 'exact', 'contains', 'prefix', 'suffix', 'regex', 'wildcard', 'exists']
  if (!known.includes(op)) return op
  const normalized = op === 'exact' ? 'equals' : op
  if (invert) {
    const negated: Record<string, string> = {
      equals: 'notEquals',
      exact: 'notEquals',
      contains: 'notContains',
      prefix: 'notPrefix',
      suffix: 'notSuffix',
      regex: 'notRegex',
      wildcard: 'notWildcard',
      exists: 'notExists',
    }
    return t(`rules.op.${negated[normalized]}`)
  }
  return t(`rules.op.${normalized}`)
}

function ruleActionType(row: RuleRow) {
  return String(row.actions?.type ?? row.actions?.action ?? 'allow')
}

function actionSummary(row: RuleRow) {
  const action = ruleActionType(row)
  const label =
    (action === 'block' || action === 'reset') && row.actions?.status
      ? `${actionLabel(action)} ${row.actions.status}`
      : actionLabel(action)
  return `${label}[${row.audit === false ? t('common.auditOff') : t('common.auditOn')}]`
}

function clearRuleFilters() {
  ruleFilters.value = { q: '', phase: '', action: '', enabled: '' }
}

function clearGroupFilters() {
  groupFilters.value = { q: '', kind: '' }
}

function phaseLabel(phase: string) {
  const keys: Record<string, string> = {
    connect: 'rules.phaseConnect',
    request: 'rules.phaseRequest',
    response: 'rules.phaseResponse',
    stream: 'rules.phaseStream',
  }
  return keys[phase] ? t(keys[phase]) : phase
}

function addMatcher(
  parts: string[],
  label: string,
  op: string,
  value: string,
  invert = false,
) {
  const clean = value.trim()
  if (!clean && op !== 'exists') return
  parts.push(
    op === 'exists'
      ? `${label} ${opLabel(op, invert)}`
      : `${label} ${opLabel(op, invert)} ${clean}`,
  )
}

function addTextMatchers(
  parts: string[],
  label: string,
  value: unknown,
  defaultOp = 'equals',
) {
  const push = (op: string, raw: string, invert = false) => {
    addMatcher(parts, label, raw.startsWith('*.') ? 'wildcard' : op, raw, invert)
  }
  if (typeof value === 'string') {
    push(defaultOp, value)
    return
  }
  if (!Array.isArray(value)) {
    if (value && typeof value === 'object') {
      const object = value as Record<string, unknown>
      push(
        String(object.op ?? defaultOp),
        String(object.value ?? ''),
        Boolean(object.invert ?? false),
      )
    }
    return
  }
  for (const item of value) {
    if (typeof item === 'string') {
      push(defaultOp, item)
    } else if (item && typeof item === 'object') {
      const object = item as Record<string, unknown>
      push(
        String(object.op ?? defaultOp),
        String(object.value ?? ''),
        Boolean(object.invert ?? false),
      )
    }
  }
}

function addNamedMatchers(parts: string[], label: string, value: unknown) {
  const items = Array.isArray(value) ? value : value && typeof value === 'object' ? [value] : []
  for (const item of items) {
    if (!item || typeof item !== 'object') continue
    const object = item as Record<string, unknown>
    const name = String(object.name ?? '').trim()
    if (!name) continue
    addMatcher(
      parts,
      `${label} ${name}`,
      String(object.op ?? 'contains'),
      String(object.value ?? ''),
      Boolean(object.invert ?? false),
    )
  }
}

function addList(parts: string[], label: string, value: unknown) {
  const items = Array.isArray(value) ? value : typeof value === 'string' ? [value] : []
  const rendered: string[] = []
  for (const item of items) {
    if (item && typeof item === 'object') {
      const object = item as Record<string, unknown>
      const raw = String(object.value ?? object.name ?? '')
      if (!raw) continue
      rendered.push(
        object.invert === true ? `${t('rules.summary.not')} ${raw}` : raw,
      )
    } else if (item !== null && item !== undefined && String(item)) {
      rendered.push(String(item))
    }
  }
  if (rendered.length) parts.push(`${label} ${rendered.join(', ')}`)
}

function matchSummary(row: RuleRow) {
  const match = row.match ?? {}
  if (match.all === true) return t('rules.matchAll')
  const parts: string[] = []
  addTextMatchers(parts, t('rules.summary.domain'), match.hosts ?? match.host)
  addList(parts, t('rules.summary.hostPort'), match.host_ports)
  addTextMatchers(parts, t('rules.summary.url'), match.urls ?? match.url)
  addTextMatchers(parts, t('rules.summary.path'), match.paths ?? match.path, 'prefix')
  addNamedMatchers(parts, t('rules.summary.query'), match.query)
  addList(parts, t('rules.summary.method'), match.methods)
  addNamedMatchers(parts, t('rules.summary.requestHeader'), match.request_headers)
  addNamedMatchers(parts, t('rules.summary.responseHeader'), match.response_headers)
  addTextMatchers(parts, t('rules.summary.contentType'), match.content_types)
  addList(parts, t('rules.summary.status'), match.statuses)
  addList(parts, t('rules.summary.clientIp'), match.client_cidrs ?? match.client_nets)
  addList(parts, t('rules.summary.domainGroup'), match.domain_groups)
  addList(parts, t('rules.summary.ipGroup'), match.ip_groups)
  addList(parts, t('rules.summary.scheme'), match.schemes)
  addList(parts, t('rules.summary.port'), match.ports)
  addList(parts, t('rules.summary.httpVersion'), match.http_versions)
  if (!parts.length) return t('rules.summary.none')
  const prefix = match.match_mode === 'any' ? `${t('rules.relationAnyShort')}：` : ''
  const limit = 4
  if (parts.length > limit) {
    return `${prefix}${parts.slice(0, limit).join(' · ')} · ${t('rules.summary.more', { count: parts.length - limit })}`
  }
  return `${prefix}${parts.join(' · ')}`
}

onMounted(load)
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col gap-3">
    <section class="card shrink-0 px-3 py-2.5">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex items-center gap-1 rounded-xl bg-surface-2 p-1">
          <button type="button" class="tab-btn" :class="{ active: tab === 'rules' }" @click="tab = 'rules'">
            {{ t('rules.tab') }} ({{ rules.length }})
          </button>
          <button type="button" class="tab-btn" :class="{ active: tab === 'groups' }" @click="tab = 'groups'">
            {{ t('rules.groups') }} ({{ groups.length }})
          </button>
        </div>
        <div class="ml-auto flex items-center gap-2">
          <button type="button" class="btn btn-ghost btn-sm h-8 w-8 p-0" :disabled="loading" :aria-label="t('common.refresh')" :title="t('common.refresh')" @click="load">
            <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" :stroke-width="1.8" />
          </button>
          <button v-if="tab === 'rules'" type="button" class="btn btn-primary btn-sm" @click="openNewRule">
            <Plus class="h-3.5 w-3.5" :stroke-width="2" /> {{ t('rules.new') }}
          </button>
          <button v-else type="button" class="btn btn-primary btn-sm" @click="openNewGroup">
            <Plus class="h-3.5 w-3.5" :stroke-width="2" /> {{ t('rules.newGroup') }}
          </button>
        </div>
      </div>
    </section>

    <section class="card shrink-0 px-3 py-2.5">
      <div v-if="tab === 'rules'" class="flex flex-wrap items-center gap-2 min-[1280px]:flex-nowrap">
        <Filter class="h-3.5 w-3.5 shrink-0 text-muted" :stroke-width="1.8" />
        <label class="relative w-[220px] min-w-[180px] max-w-full shrink-0">
          <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" :stroke-width="1.8" />
          <input v-model="ruleFilters.q" class="input h-8 py-1 pl-8 text-[11.5px]" :placeholder="t('rules.filterSearch')" :aria-label="t('rules.filterSearch')" />
        </label>
        <select v-model="ruleFilters.phase" class="select h-8 w-[120px] py-0 text-[11.5px]" :aria-label="t('rules.phase')">
          <option value="">{{ t('rules.allPhases') }}</option>
          <option v-for="phase in phases" :key="phase.value" :value="phase.value">{{ t(phase.labelKey) }}</option>
        </select>
        <select v-model="ruleFilters.action" class="select h-8 w-[120px] py-0 text-[11.5px]" :aria-label="t('common.action')">
          <option value="">{{ t('rules.allActions') }}</option>
          <option v-for="action in ruleActionOptions" :key="action" :value="action">{{ actionLabel(action) }}</option>
        </select>
        <select v-model="ruleFilters.enabled" class="select h-8 w-[112px] py-0 text-[11.5px]" :aria-label="t('table.status')">
          <option value="">{{ t('rules.allStatus') }}</option>
          <option value="enabled">{{ t('common.enabled') }}</option>
          <option value="disabled">{{ t('common.disabled') }}</option>
        </select>
        <button type="button" class="btn btn-ghost btn-sm h-8 w-8 shrink-0 p-0" :title="t('common.clear')" :aria-label="t('common.clear')" @click="clearRuleFilters">
          <RotateCcw class="h-3.5 w-3.5" :stroke-width="1.8" />
        </button>
      </div>
      <div v-else class="flex flex-wrap items-center gap-2">
        <Filter class="h-3.5 w-3.5 shrink-0 text-muted" :stroke-width="1.8" />
        <label class="relative w-[220px] min-w-[180px] max-w-full shrink-0">
          <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" :stroke-width="1.8" />
          <input v-model="groupFilters.q" class="input h-8 py-1 pl-8 text-[11.5px]" :placeholder="t('rules.filterGroups')" :aria-label="t('rules.filterGroups')" />
        </label>
        <select v-model="groupFilters.kind" class="select h-8 w-[132px] py-0 text-[11.5px]" :aria-label="t('rules.groupKind')">
          <option value="">{{ t('rules.allKinds') }}</option>
          <option v-for="kind in groupKinds" :key="kind" :value="kind">{{ groupKindLabel(kind) }}</option>
        </select>
        <button type="button" class="btn btn-ghost btn-sm h-8 w-8 shrink-0 p-0" :title="t('common.clear')" :aria-label="t('common.clear')" @click="clearGroupFilters">
          <RotateCcw class="h-3.5 w-3.5" :stroke-width="1.8" />
        </button>
      </div>
    </section>

    <section v-if="tab === 'rules'" class="card flex min-h-0 flex-1 flex-col overflow-hidden">
      <div class="hidden shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-4 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted xl:grid" style="grid-template-columns: minmax(0, 220px) 80px 56px 100px minmax(0, 1fr) 112px">
        <span>{{ t('rules.name') }}</span>
        <span>{{ t('rules.phase') }}</span>
        <span>{{ t('common.priority') }}</span>
        <span>{{ t('common.action') }}</span>
        <span>{{ t('rules.matchSummary') }}</span>
        <span class="text-right">{{ t('common.actions') }}</span>
      </div>

      <div class="scroll-thin min-h-0 flex-1 overflow-y-auto">
        <ul class="divide-y divide-line xl:hidden">
          <li v-for="row in pagedRules" :key="row.id" class="flex h-[46px] items-center gap-2 px-3">
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-1.5">
                <span class="min-w-0 truncate text-[11.5px] text-text" :title="row.name">{{ row.name }}</span>
                <span class="pill shrink-0 bg-surface-2 text-[9px] text-muted">{{ phaseLabel(row.phase) }}</span>
              </div>
              <div class="mt-0.5 flex items-center gap-1.5">
                <span class="pill shrink-0 text-[9px]" :style="actionStyle(ruleActionType(row))" :title="actionSummary(row)">{{ actionSummary(row) }}</span>
                <span class="truncate font-mono text-[9px] text-muted" :title="matchSummary(row)">{{ matchSummary(row) }}</span>
              </div>
            </div>
            <div class="flex shrink-0 items-center gap-1">
              <button
                type="button"
                role="switch"
                class="relative h-5 w-9 shrink-0 rounded-full transition"
                :style="{ background: row.enabled ? 'var(--accent)' : 'var(--surface-3)' }"
                :aria-checked="row.enabled"
                :title="row.enabled ? t('rules.disableRule') : t('rules.enableRule')"
                :aria-label="row.enabled ? t('rules.disableRule') : t('rules.enableRule')"
                @click="toggleRule(row)"
              >
                <span class="absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all" :style="{ left: row.enabled ? '18px' : '2px' }"></span>
              </button>
              <button type="button" class="icon-btn h-7 w-7" :title="t('common.edit')" :aria-label="t('common.edit')" @click="openEditRule(row)"><Pencil class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
              <button type="button" class="icon-btn h-7 w-7" :title="t('common.delete')" :aria-label="t('common.delete')" @click="removeRule(row)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
            </div>
          </li>
        </ul>

        <div class="hidden xl:block">
          <div
            v-for="row in pagedRules"
            :key="row.id"
            class="grid h-[38px] items-center gap-2 border-b border-line/30 px-4"
            style="grid-template-columns: minmax(0, 220px) 80px 56px 100px minmax(0, 1fr) 112px"
          >
            <div class="truncate text-[12px] text-text" :title="row.name">{{ row.name }}</div>
            <div><span class="pill bg-surface-2 text-muted">{{ phaseLabel(row.phase) }}</span></div>
            <div class="font-mono text-[11px] text-muted">{{ row.priority }}</div>
            <div class="min-w-0"><span class="pill max-w-full truncate" :style="actionStyle(ruleActionType(row))" :title="actionSummary(row)">{{ actionSummary(row) }}</span></div>
            <div class="truncate font-mono text-[10px] text-muted" :title="matchSummary(row)">{{ matchSummary(row) }}</div>
            <div class="flex items-center justify-end gap-1">
              <button
                type="button"
                role="switch"
                class="relative h-5 w-9 shrink-0 rounded-full transition"
                :style="{ background: row.enabled ? 'var(--accent)' : 'var(--surface-3)' }"
                :aria-checked="row.enabled"
                :title="row.enabled ? t('rules.disableRule') : t('rules.enableRule')"
                :aria-label="row.enabled ? t('rules.disableRule') : t('rules.enableRule')"
                @click="toggleRule(row)"
              >
                <span class="absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all" :style="{ left: row.enabled ? '18px' : '2px' }"></span>
              </button>
              <button type="button" class="icon-btn h-7 w-7" :title="t('common.edit')" :aria-label="t('common.edit')" @click="openEditRule(row)"><Pencil class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
              <button type="button" class="icon-btn h-7 w-7" :title="t('common.delete')" :aria-label="t('common.delete')" @click="removeRule(row)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
            </div>
          </div>
        </div>

        <EmptyState
          v-if="!loading && !filteredRules.length"
          :title="rules.length ? t('common.noResults') : t('rules.empty')"
          :body="rules.length ? '' : t('rules.emptyBody')"
        />
      </div>
      <div v-if="pagedRules.length" class="shrink-0 px-4 pb-3">
        <PaginationBar
          :page="rulePage"
          :count="pagedRules.length"
          :has-prev="rulePage > 1"
          :has-next="rulePage < rulePageCount"
          :page-size="rulePageSize"
          :loading="loading"
          @prev="prevRulePage"
          @next="nextRulePage"
          @update:page-size="changeRulePageSize"
        />
      </div>
    </section>

    <section v-else class="card flex min-h-0 flex-1 flex-col overflow-hidden">
      <div class="hidden shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-4 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted xl:grid" style="grid-template-columns: minmax(0, 220px) 88px 64px minmax(0, 1fr) 80px">
        <span>{{ t('common.name') }}</span>
        <span>{{ t('rules.groupKind') }}</span>
        <span class="text-right">{{ t('common.count') }}</span>
        <span>{{ t('rules.members') }}</span>
        <span class="text-right">{{ t('common.actions') }}</span>
      </div>

      <div class="scroll-thin min-h-0 flex-1 overflow-y-auto">
        <ul class="divide-y divide-line xl:hidden">
          <li v-for="row in pagedGroups" :key="row.id" class="flex h-[46px] items-center gap-2 px-3">
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-1.5">
                <span class="min-w-0 truncate text-[11.5px] text-text" :title="groupTitle(row)">{{ row.name }}</span>
                <span class="pill shrink-0 bg-surface-2 text-[9px] text-muted">{{ groupKindLabel(row.kind) }}</span>
                <span class="shrink-0 font-mono text-[9px] text-muted">{{ row.members.length }}</span>
              </div>
              <span class="mt-0.5 block truncate font-mono text-[9px] text-muted" :title="row.members.join(', ') || '—'">{{ row.members.join(', ') || '—' }}</span>
            </div>
            <div class="flex shrink-0 items-center gap-1">
              <button type="button" class="icon-btn h-7 w-7" :title="t('common.edit')" :aria-label="t('common.edit')" @click="openEditGroup(row)"><Pencil class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
              <button type="button" class="icon-btn h-7 w-7" :title="t('common.delete')" :aria-label="t('common.delete')" @click="removeGroup(row)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
            </div>
          </li>
        </ul>

        <div class="hidden xl:block">
          <div
            v-for="row in pagedGroups"
            :key="row.id"
            class="grid h-[38px] items-center gap-2 border-b border-line/30 px-4"
            style="grid-template-columns: minmax(0, 220px) 88px 64px minmax(0, 1fr) 80px"
          >
            <div class="truncate text-[12px] text-text" :title="groupTitle(row)">{{ row.name }}</div>
            <div><span class="pill bg-surface-2 text-muted">{{ groupKindLabel(row.kind) }}</span></div>
            <div class="text-right font-mono text-[10px] text-muted">{{ row.members.length }}</div>
            <div class="truncate font-mono text-[10px] text-muted" :title="row.members.join(', ') || '—'">{{ row.members.join(', ') || '—' }}</div>
            <div class="flex items-center justify-end gap-1">
              <button type="button" class="icon-btn h-7 w-7" :title="t('common.edit')" :aria-label="t('common.edit')" @click="openEditGroup(row)"><Pencil class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
              <button type="button" class="icon-btn h-7 w-7" :title="t('common.delete')" :aria-label="t('common.delete')" @click="removeGroup(row)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
            </div>
          </div>
        </div>

        <EmptyState
          v-if="!loading && !filteredGroups.length"
          :title="groups.length ? t('common.noResults') : t('rules.groupEmpty')"
        />
      </div>
      <div v-if="pagedGroups.length" class="shrink-0 px-4 pb-3">
        <PaginationBar
          :page="groupPage"
          :count="pagedGroups.length"
          :has-prev="groupPage > 1"
          :has-next="groupPage < groupPageCount"
          :page-size="groupPageSize"
          :loading="loading"
          @prev="prevGroupPage"
          @next="nextGroupPage"
          @update:page-size="changeGroupPageSize"
        />
      </div>
    </section>

    <AppDialog
      :open="ruleOpen"
      :title="editingRule ? t('rules.edit') : t('rules.new')"
      :subtitle="t('rules.subtitle')"
      :error="formError"
      wide
      @close="ruleOpen = false"
    >
      <template #actions>
        <button type="button" class="btn btn-ghost btn-sm" @click="ruleOpen = false">{{ t('common.cancel') }}</button>
        <button type="button" class="btn btn-primary btn-sm" :disabled="saving" @click="saveRule">
          {{ saving ? t('common.saving') : t('common.save') }}
        </button>
      </template>
      <form class="space-y-4" @submit.prevent="saveRule">
        <p v-if="unknownWarning" class="rounded-xl border border-line bg-surface-2 px-3 py-2 text-[10px] leading-5 text-muted">
          {{ unknownWarning }}
        </p>

        <div class="rounded-2xl border border-line p-4">
          <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label class="block sm:col-span-2">
              <span class="field-label">{{ t('rules.name') }}</span>
              <input v-model="form.name" class="input" required />
            </label>
            <label class="block">
              <span class="field-label">{{ t('rules.phase') }}</span>
              <select v-model="form.phase" class="select" @change="ensureAction">
                <option v-for="phase in phases" :key="phase.value" :value="phase.value">{{ t(phase.labelKey) }}</option>
              </select>
              <span class="mt-1 block text-[10px] leading-5 text-muted">{{ t(`rules.phaseHint.${form.phase}`) }}</span>
            </label>
            <label class="block">
              <span class="field-label">{{ t('common.priority') }}</span>
              <input v-model.number="form.priority" class="input" type="number" min="0" />
            </label>
          </div>
          <div class="mt-3 flex flex-wrap items-center gap-4">
            <label class="inline-flex items-center gap-2 text-[11px] text-text">
              <input v-model="form.enabled" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
              {{ t('common.enabled') }}
            </label>
            <label class="inline-flex items-center gap-2 text-[11px] text-text">
              <input v-model="form.stop" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
              {{ t('rules.stop') }}
            </label>
            <label class="inline-flex items-center gap-2 text-[11px] text-text">
              <input v-model="form.audit" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
              {{ t('common.audit') }}
            </label>
          </div>
          <p class="mt-1 text-[10px] leading-5 text-muted">{{ t('common.auditHint') }}</p>
        </div>

        <section class="rounded-2xl border p-4" style="border-color: color-mix(in srgb, var(--accent) 28%, var(--border))">
          <header class="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p class="text-[10px] font-semibold uppercase tracking-[0.16em] text-accent-strong">{{ t('rules.conditions') }}</p>
              <p class="mt-1 text-[10px] text-muted">{{ t('rules.conditionsHint') }}</p>
            </div>
            <label class="inline-flex items-center gap-2 text-[11px] text-text">
              <input v-model="form.matchAll" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
              {{ t('rules.matchAllHint') }}
            </label>
          </header>

          <div v-if="!form.matchAll" class="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-line bg-surface-2/40 px-3 py-2">
            <span class="text-[10px] font-medium text-muted">{{ t('rules.conditionRelation') }}</span>
            <select v-model="form.matchMode" class="select h-8 w-auto text-[11px]">
              <option value="all">{{ t('rules.relationAll') }}</option>
              <option value="any">{{ t('rules.relationAny') }}</option>
            </select>
            <span class="text-[10px] text-muted">{{ t('rules.relationHint') }}</span>
          </div>

          <div v-if="!form.matchAll" class="mt-4 space-y-3">
            <article
              v-for="(condition, index) in form.conditions"
              :key="condition.key"
              class="rounded-xl border border-line bg-surface-2/40 p-3"
            >
              <div class="flex items-center gap-2">
                <span class="pill" style="background: var(--accent-soft); color: var(--accent-strong)">{{ conditionLabel(condition.type) }}</span>
                <span class="text-[10px] text-muted">{{ form.matchMode === 'any' ? t('rules.or') : t('rules.and') }}</span>
                <label class="ml-auto inline-flex items-center gap-1.5 text-[10px] text-muted">
                  <input v-model="condition.invert" type="checkbox" class="h-3.5 w-3.5 accent-[var(--accent)]" />
                  {{ t('rules.invert') }}
                </label>
                <button type="button" class="icon-btn h-8 w-8" :aria-label="t('common.delete')" @click="removeCondition(index)">
                  <Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" />
                </button>
              </div>

              <div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
                <template v-if="['domain', 'path', 'url', 'content_type'].includes(condition.type)">
                  <label class="block">
                    <span class="field-label">{{ t('rules.operator') }}</span>
                    <select v-model="condition.op" class="select">
                      <option v-for="op in condition.type === 'domain' ? hostOps : textOps" :key="op.value" :value="op.value">{{ t(op.labelKey) }}</option>
                    </select>
                  </label>
                  <label class="block sm:col-span-2">
                    <span class="field-label">{{ t('rules.valueLines') }}</span>
                    <textarea v-model="condition.value" class="textarea font-mono" rows="3" spellcheck="false" />
                  </label>
                </template>

                <template v-else-if="condition.type === 'host_port'">
                  <label class="block sm:col-span-2">
                    <span class="field-label">{{ t('rules.hostPortValues') }}</span>
                    <textarea v-model="condition.value" class="textarea font-mono" rows="3" spellcheck="false" placeholder="api.example.com:443" />
                  </label>
                </template>

                <template v-else-if="condition.type === 'query' || condition.type === 'request_header' || condition.type === 'response_header'">
                  <label class="block">
                    <span class="field-label">{{ condition.type === 'query' ? t('rules.paramName') : t('rules.headerName') }}</span>
                    <input v-model="condition.name" class="input font-mono" />
                  </label>
                  <label class="block">
                    <span class="field-label">{{ t('rules.operator') }}</span>
                    <select v-model="condition.op" class="select">
                      <option v-for="op in headerOps" :key="op.value" :value="op.value">{{ t(op.labelKey) }}</option>
                    </select>
                  </label>
                  <label v-if="condition.op !== 'exists'" class="block sm:col-span-2">
                    <span class="field-label">{{ t('rules.value') }}</span>
                    <input v-model="condition.value" class="input font-mono" />
                  </label>
                </template>

                <template v-else-if="condition.type === 'method'">
                  <div class="sm:col-span-2">
                    <span class="field-label">{{ t('rules.methodValues') }}</span>
                    <div class="mt-1 flex flex-wrap gap-1.5">
                      <button
                        v-for="method in withCurrentValues(methodOptions, condition.value)"
                        :key="method"
                        type="button"
                        class="pill transition"
                        :style="isConditionValueSelected(condition, method)
                          ? { background: 'var(--accent)', color: '#fff' }
                          : { background: 'var(--surface-2)', color: 'var(--muted)' }"
                        @click="toggleConditionValue(condition, method)"
                      >
                        {{ method }}
                      </button>
                    </div>
                  </div>
                </template>

                <template v-else-if="condition.type === 'status'">
                  <div class="sm:col-span-2">
                    <span class="field-label">{{ t('rules.statusValues') }}</span>
                    <p class="mt-1 text-[10px] text-muted">{{ t('rules.statusSelectHint') }}</p>
                    <div class="mt-2 flex flex-wrap gap-1.5">
                      <button
                        v-for="value in withCurrentValues([...statusClassOptions, ...statusCodeOptions], condition.value)"
                        :key="value"
                        type="button"
                        class="pill transition"
                        :style="isConditionValueSelected(condition, value)
                          ? { background: 'var(--accent)', color: '#fff' }
                          : { background: 'var(--surface-2)', color: 'var(--muted)' }"
                        @click="toggleConditionValue(condition, value)"
                      >
                        {{ value }}
                      </button>
                    </div>
                  </div>
                </template>

                <template v-else-if="condition.type === 'client_ip'">
                  <label class="block sm:col-span-2">
                    <span class="field-label">{{ t('rules.cidrValues') }}</span>
                    <textarea v-model="condition.value" class="textarea font-mono" rows="3" placeholder="10.0.0.0/8" />
                  </label>
                </template>

                <template v-else-if="condition.type === 'domain_group' || condition.type === 'ip_group'">
                  <label class="block sm:col-span-2">
                    <span class="field-label">{{ t('rules.groupSelect') }}</span>
                    <select v-model="condition.group" class="select">
                      <option value="">{{ t('rules.selectGroup') }}</option>
                      <option v-for="group in condition.type === 'domain_group' ? domainGroups : ipGroups" :key="group.id" :value="group.name">{{ group.name }}</option>
                    </select>
                  </label>
                </template>

                <template v-else-if="condition.type === 'scheme'">
                  <div class="sm:col-span-2">
                    <span class="field-label">{{ t('rules.schemeValues') }}</span>
                    <div class="mt-1 flex flex-wrap gap-1.5">
                      <button
                        v-for="scheme in withCurrentValues(schemeOptions, condition.value)"
                        :key="scheme"
                        type="button"
                        class="pill transition"
                        :style="isConditionValueSelected(condition, scheme)
                          ? { background: 'var(--accent)', color: '#fff' }
                          : { background: 'var(--surface-2)', color: 'var(--muted)' }"
                        @click="toggleConditionValue(condition, scheme)"
                      >
                        {{ scheme }}
                      </button>
                    </div>
                  </div>
                </template>

                <template v-else-if="condition.type === 'http_version'">
                  <div class="sm:col-span-2">
                    <span class="field-label">{{ t('rules.httpVersionValues') }}</span>
                    <div class="mt-1 flex flex-wrap gap-1.5">
                      <button
                        v-for="version in withCurrentValues(httpVersionOptions, condition.value)"
                        :key="version"
                        type="button"
                        class="pill transition"
                        :style="isConditionValueSelected(condition, version)
                          ? { background: 'var(--accent)', color: '#fff' }
                          : { background: 'var(--surface-2)', color: 'var(--muted)' }"
                        @click="toggleConditionValue(condition, version)"
                      >
                        {{ version }}
                      </button>
                    </div>
                  </div>
                </template>

                <template v-else-if="condition.type === 'port'">
                  <label class="block sm:col-span-2">
                    <span class="field-label">{{ t('rules.portValues') }}</span>
                    <input
                      v-model="condition.value"
                      class="input font-mono"
                      inputmode="numeric"
                      placeholder="443, 8443"
                    />
                    <span class="mt-1 block text-[10px] text-muted">{{ t('rules.portHint') }}</span>
                  </label>
                </template>
              </div>
            </article>

            <div class="flex flex-col gap-2 sm:flex-row">
              <select v-model="conditionToAdd" class="select sm:flex-1">
                <option value="" disabled>{{ t('rules.chooseCondition') }}</option>
                <option v-for="type in conditionTypes" :key="type" :value="type">{{ conditionLabel(type) }}</option>
              </select>
              <button type="button" class="btn btn-ghost" :disabled="!conditionToAdd" @click="addCondition">
                <Plus class="h-3.5 w-3.5" :stroke-width="2" /> {{ t('rules.addCondition') }}
              </button>
            </div>
            <div v-if="!form.conditions.length" class="rounded-xl border border-dashed border-line px-3 py-3 text-[10px] text-muted">
              {{ t('rules.chooseConditionHint') }}
            </div>
          </div>
        </section>

        <section class="rounded-2xl border p-4" style="border-color: color-mix(in srgb, var(--teal) 28%, var(--border))">
          <header>
            <p class="text-[10px] font-semibold uppercase tracking-[0.16em]" style="color: var(--teal)">{{ t('rules.actionsSection') }}</p>
            <p class="mt-1 text-[10px] text-muted">{{ t('rules.actionsHint') }}</p>
          </header>

          <div class="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label class="block">
              <span class="field-label">{{ t('rules.actionType') }}</span>
              <select v-model="form.actionType" class="select" @change="onActionChange">
                <option v-for="action in actionTypes" :key="action" :value="action">{{ t(`action.${action}`) }}</option>
              </select>
            </label>
            <label v-if="form.phase !== 'connect' && (form.actionType === 'block' || form.actionType === 'redirect' || form.actionType === 'mock')" class="block">
              <span class="field-label">{{ t('rules.statusCode') }}</span>
              <select v-model="form.status" class="select">
                <option value="">{{ t('rules.statusDefault') }} {{ defaultActionStatus }}</option>
                <option v-for="code in singleChoices(statusCodeOptions, form.status)" :key="code" :value="code">
                  {{ code }}
                </option>
              </select>
            </label>
            <label v-if="form.actionType === 'redirect'" class="block sm:col-span-2">
              <span class="field-label">{{ t('rules.location') }}</span>
              <input v-model="form.location" class="input font-mono" placeholder="https://example.com/blocked" />
            </label>
            <label v-if="form.phase !== 'connect' && (form.actionType === 'block' || form.actionType === 'mock')" class="block">
              <span class="field-label">{{ t('rules.contentType') }}</span>
              <select v-model="form.contentType" class="select font-mono">
                <option value="">{{ t('rules.contentTypeNone') }}</option>
                <option v-for="type in singleChoices(contentTypeOptions, form.contentType)" :key="type" :value="type">
                  {{ type }}
                </option>
              </select>
            </label>
            <label v-if="form.phase !== 'connect' && (form.actionType === 'block' || form.actionType === 'mock')" class="block sm:col-span-2">
              <span class="field-label">{{ form.actionType === 'mock' ? t('rules.mockBody') : t('rules.blockBody') }}</span>
              <textarea v-model="form.body" class="textarea" rows="3" :placeholder="form.actionType === 'mock' ? t('rules.mockBodyPlaceholder') : ''" />
            </label>
          </div>

          <div v-if="form.phase !== 'connect' && (form.actionType === 'block' || form.actionType === 'mock')" class="mt-3">
            <div class="flex items-center justify-between">
              <span class="field-label">{{ t('rules.responseHeaders') }}</span>
              <button type="button" class="btn btn-ghost btn-sm" @click="addPair(form.headers)">
                <Plus class="h-3 w-3" :stroke-width="2" /> {{ t('rules.addHeader') }}
              </button>
            </div>
            <div v-for="(pair, index) in form.headers" :key="index" class="mt-2 flex gap-2">
              <input v-model="pair.name" class="input font-mono" :placeholder="t('rules.headerName')" />
              <input v-model="pair.value" class="input font-mono" :placeholder="t('rules.value')" />
              <button type="button" class="icon-btn shrink-0" @click="removePair(form.headers, index)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
            </div>
          </div>

          <div v-if="form.actionType === 'rewrite'" class="mt-4 space-y-4">
            <div v-if="form.phase === 'request'">
              <div class="flex items-center justify-between">
                <span class="field-label">{{ t('rules.requestSet') }}</span>
                <button type="button" class="btn btn-ghost btn-sm" @click="addPair(form.requestSet)"><Plus class="h-3 w-3" :stroke-width="2" /> {{ t('rules.addHeader') }}</button>
              </div>
              <div v-for="(pair, index) in form.requestSet" :key="index" class="mt-2 flex gap-2">
                <input v-model="pair.name" class="input font-mono" :placeholder="t('rules.headerName')" />
                <input v-model="pair.value" class="input font-mono" :placeholder="t('rules.value')" />
                <button type="button" class="icon-btn shrink-0" @click="removePair(form.requestSet, index)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
              </div>
              <label class="mt-2 block">
                <span class="field-label">{{ t('rules.requestRemove') }}</span>
                <input v-model="form.requestRemove" class="input font-mono" placeholder="x-internal-token" />
              </label>
            </div>
            <div v-if="form.phase === 'response'">
              <div class="flex items-center justify-between">
                <span class="field-label">{{ t('rules.responseSet') }}</span>
                <button type="button" class="btn btn-ghost btn-sm" @click="addPair(form.responseSet)"><Plus class="h-3 w-3" :stroke-width="2" /> {{ t('rules.addHeader') }}</button>
              </div>
              <div v-for="(pair, index) in form.responseSet" :key="index" class="mt-2 flex gap-2">
                <input v-model="pair.name" class="input font-mono" :placeholder="t('rules.headerName')" />
                <input v-model="pair.value" class="input font-mono" :placeholder="t('rules.value')" />
                <button type="button" class="icon-btn shrink-0" @click="removePair(form.responseSet, index)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
              </div>
              <label class="mt-2 block">
                <span class="field-label">{{ t('rules.responseRemove') }}</span>
                <input v-model="form.responseRemove" class="input font-mono" placeholder="server" />
              </label>
            </div>

            <div class="border-t border-line pt-4">
              <p class="text-[10px] font-semibold uppercase tracking-[0.12em] text-muted">{{ t('rules.bodyRewrite') }}</p>
              <p class="mt-1 text-[10px] leading-5 text-muted">{{ t(`rules.rewritePhaseHint.${form.phase}`) }}</p>
              <div class="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label v-if="form.phase === 'request'" class="block">
                  <span class="field-label">{{ t('rules.requestBodyReplace') }}</span>
                  <textarea v-model="form.requestBody" class="textarea font-mono" rows="3" :placeholder="t('rules.bodyReplacePlaceholder')" />
                </label>
                <label v-if="form.phase === 'response'" class="block">
                  <span class="field-label">{{ t('rules.responseBodyReplace') }}</span>
                  <textarea v-model="form.responseBody" class="textarea font-mono" rows="3" :placeholder="t('rules.bodyReplacePlaceholder')" />
                </label>
                <label v-if="form.phase === 'request'" class="block">
                  <span class="field-label">{{ t('rules.requestContentType') }}</span>
                  <select v-model="form.requestContentType" class="select font-mono">
                    <option value="">{{ t('rules.contentTypeKeep') }}</option>
                    <option v-for="type in singleChoices(contentTypeOptions, form.requestContentType)" :key="type" :value="type">
                      {{ type }}
                    </option>
                  </select>
                </label>
                <label v-if="form.phase === 'response'" class="block">
                  <span class="field-label">{{ t('rules.responseContentType') }}</span>
                  <select v-model="form.responseContentType" class="select font-mono">
                    <option value="">{{ t('rules.contentTypeKeep') }}</option>
                    <option v-for="type in singleChoices(contentTypeOptions, form.responseContentType)" :key="type" :value="type">
                      {{ type }}
                    </option>
                  </select>
                </label>
              </div>

              <div v-for="target in [{ key: 'request', rows: form.requestReplace, title: t('rules.requestRegex') }, { key: 'response', rows: form.responseReplace, title: t('rules.responseRegex') }].filter((item) => item.key === form.phase)" :key="target.key" class="mt-3">
                <div class="flex items-center justify-between">
                  <span class="field-label">{{ target.title }}</span>
                  <button type="button" class="btn btn-ghost btn-sm" @click="addBodyReplacement(target.rows)">
                    <Plus class="h-3 w-3" :stroke-width="2" /> {{ t('rules.addReplacement') }}
                  </button>
                </div>
                <div v-for="(row, index) in target.rows" :key="index" class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-[1fr_1fr_auto_auto]">
                  <input v-model="row.pattern" class="input font-mono" :placeholder="t('rules.pattern')" />
                  <input v-model="row.replacement" class="input font-mono" :placeholder="t('rules.replacement')" />
                  <label class="flex items-center gap-2 text-[10px] text-muted">
                    <input v-model="row.regex" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
                    {{ t('rules.regex') }}
                  </label>
                  <button type="button" class="icon-btn shrink-0" @click="target.rows.splice(index, 1)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
                </div>
              </div>
            </div>
          </div>
        </section>

        <div class="rounded-2xl border border-line">
          <button type="button" class="flex w-full items-center justify-between px-4 py-2.5 text-left text-[11px] text-muted" @click="showJson = !showJson">
            <span>{{ t('rules.generatedJson') }}</span>
            <ChevronDown class="h-3.5 w-3.5 transition" :class="{ 'rotate-180': showJson }" :stroke-width="1.8" />
          </button>
          <pre v-if="showJson" class="code-block mx-4 mb-4">{{ generatedJson }}</pre>
        </div>

      </form>
    </AppDialog>

    <AppDialog
      :open="groupOpen"
      :title="editingGroup ? t('rules.editGroup') : t('rules.newGroup')"
      :error="groupError"
      @close="groupOpen = false"
    >
      <template #actions>
        <button type="button" class="btn btn-ghost btn-sm" @click="groupOpen = false">{{ t('common.cancel') }}</button>
        <button type="button" class="btn btn-primary btn-sm" :disabled="saving" @click="saveGroup">
          {{ saving ? t('common.saving') : t('common.save') }}
        </button>
      </template>
      <form class="space-y-3" @submit.prevent="saveGroup">
        <label class="block">
          <span class="field-label">{{ t('rules.groupName') }}</span>
          <input v-model="groupForm.name" class="input" required />
        </label>
        <label class="block">
          <span class="field-label">{{ t('rules.groupKind') }}</span>
          <select v-model="groupForm.kind" class="select">
            <option v-for="kind in groupKinds" :key="kind" :value="kind">{{ groupKindLabel(kind) }}</option>
          </select>
        </label>
        <label class="block">
          <span class="field-label">{{ t('rules.groupDescription') }}</span>
          <input v-model="groupForm.description" class="input" />
        </label>
        <label class="block">
          <span class="field-label">{{ t('rules.groupMembers') }}</span>
          <textarea
            v-model="groupForm.members"
            class="textarea font-mono"
            rows="6"
            spellcheck="false"
            :placeholder="groupMemberPlaceholder"
          />
          <span class="mt-1 block text-[10px] leading-5 text-muted">
            {{ groupForm.kind === 'domain' ? t('rules.domainMembersHint') : t('rules.ipMembersHint') }}
          </span>
        </label>
      </form>
    </AppDialog>
  </div>
</template>
