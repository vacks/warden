import type { Component } from 'vue'
import {
  Activity,
  Archive,
  FileClock,
  Globe2,
  KeyRound,
  LayoutDashboard,
  Radio,
  ScrollText,
  Search,
  Settings,
  ShieldCheck,
} from '@lucide/vue'

export interface NavItem {
  to: string
  label: string
  icon: Component
}

export interface NavGroup {
  label: string
  items: NavItem[]
}

export const navGroups: NavGroup[] = [
  {
    label: 'nav.observe',
    items: [
      { to: '/', label: 'nav.dashboard', icon: LayoutDashboard },
      { to: '/live', label: 'nav.live', icon: Radio },
      { to: '/traffic', label: 'nav.traffic', icon: Activity },
      { to: '/sessions', label: 'nav.sessions', icon: ScrollText },
      { to: '/dns-audit', label: 'nav.dnsAudit', icon: Search },
    ],
  },
  {
    label: 'nav.control',
    items: [
      { to: '/rules', label: 'nav.rules', icon: ShieldCheck },
      { to: '/dns', label: 'nav.dns', icon: Globe2 },
      { to: '/certificates', label: 'nav.certificates', icon: KeyRound },
    ],
  },
  {
    label: 'nav.system',
    items: [
      { to: '/retention', label: 'nav.retention', icon: Archive },
      { to: '/audit', label: 'nav.audit', icon: FileClock },
      { to: '/settings', label: 'nav.settings', icon: Settings },
    ],
  },
]
