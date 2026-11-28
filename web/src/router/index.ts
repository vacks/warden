import { createRouter, createWebHistory } from 'vue-router'

import { auth, setUnauthorizedHandler } from '../lib/api'
import DashboardView from '../views/DashboardView.vue'
import LoginView from '../views/LoginView.vue'

const AuditView = () => import('../views/AuditView.vue')
const ChangePasswordView = () => import('../views/ChangePasswordView.vue')
const CertificatesView = () => import('../views/CertificatesView.vue')
const DnsAuditView = () => import('../views/DnsAuditView.vue')
const DnsView = () => import('../views/DnsView.vue')
const LiveView = () => import('../views/LiveView.vue')
const RetentionView = () => import('../views/RetentionView.vue')
const RulesView = () => import('../views/RulesView.vue')
const SessionsView = () => import('../views/SessionsView.vue')
const SettingsView = () => import('../views/SettingsView.vue')
const TrafficView = () => import('../views/TrafficView.vue')

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    {
      path: '/login',
      name: 'login',
      component: LoginView,
      meta: { title: 'login.title', public: true },
    },
    {
      path: '/',
      name: 'dashboard',
      component: DashboardView,
      meta: { title: 'nav.dashboard' },
    },
    {
      path: '/live',
      name: 'live',
      component: LiveView,
      meta: { title: 'nav.live', fullHeight: true },
    },
    {
      path: '/traffic',
      name: 'traffic',
      component: TrafficView,
      meta: { title: 'nav.traffic', fullHeight: true },
    },
    {
      path: '/sessions',
      name: 'sessions',
      component: SessionsView,
      meta: { title: 'nav.sessions', fullHeight: true },
    },
    {
      path: '/dns-audit',
      name: 'dns-audit',
      component: DnsAuditView,
      meta: { title: 'nav.dnsAudit', fullHeight: true },
    },
    {
      path: '/rules',
      name: 'rules',
      component: RulesView,
      meta: { title: 'nav.rules', fullHeight: true },
    },
    {
      path: '/dns',
      name: 'dns',
      component: DnsView,
      meta: { title: 'nav.dns', fullHeight: true },
    },
    {
      path: '/certificates',
      name: 'certificates',
      component: CertificatesView,
      meta: { title: 'nav.certificates', fullHeight: true },
    },
    {
      path: '/retention',
      name: 'retention',
      component: RetentionView,
      meta: { title: 'nav.retention' },
    },
    {
      path: '/audit',
      name: 'audit',
      component: AuditView,
      meta: { title: 'nav.audit', fullHeight: true },
    },
    {
      path: '/password',
      name: 'password',
      component: ChangePasswordView,
      meta: { title: 'settings.changePassword' },
    },
    {
      path: '/settings',
      name: 'settings',
      component: SettingsView,
      meta: { title: 'nav.settings' },
    },
    {
      path: '/:pathMatch(.*)*',
      redirect: '/',
    },
  ],
})

setUnauthorizedHandler(() => {
  const current = router.currentRoute.value
  if (current.meta.public) return
  void router.replace({ name: 'login', query: { redirect: current.fullPath } })
})

router.beforeEach(async (to) => {
  if (to.meta.public) {
    if (to.name === 'login') {
      if (!auth.checked.value) await auth.refresh()
      if (auth.authenticated.value) return { name: 'dashboard' }
    }
    return true
  }
  if (!auth.checked.value) {
    await auth.refresh()
  }
  if (!auth.authenticated.value) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }
  return true
})

export default router
