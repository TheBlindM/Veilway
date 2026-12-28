import { createRouter, createWebHistory } from 'vue-router'
import { nextTick } from 'vue'
import { installAuthGuard } from './auth'

const router = createRouter({
  history: createWebHistory(),
  async scrollBehavior(to) {
    // The console scrolls inside <main>, rather than on window.
    if (to.hash) {
      await nextTick()
      document.getElementById(to.hash.slice(1))?.scrollIntoView({ block: 'start' })
    } else {
      document.getElementById('main-content')?.scrollTo({ top: 0 })
    }
  },
  routes: [
    {
      path: '/join',
      name: 'join',
      component: () => import('../features/login/JoinPage.vue'),
      meta: { public: true },
    },
    {
      path: '/login',
      name: 'login',
      component: () => import('../features/login/LoginPage.vue'),
      meta: { public: true },
    },
    {
      path: '/',
      redirect: '/overview',
    },
    {
      path: '/overview',
      name: 'overview',
      component: () => import('../features/overview/OverviewPage.vue'),
    },
    {
      path: '/applications',
      name: 'applications',
      component: () => import('../features/applications/ApplicationsPage.vue'),
    },
    {
      path: '/applications/new',
      name: 'new-application',
      component: () => import('../features/applications/NewApplicationPage.vue'),
    },
    {
      path: '/applications/:id/assets',
      name: 'jump-assets',
      component: () => import('../features/ssh/JumpAssetsPage.vue'),
      props: true,
    },
    {
      path: '/workspaces',
      name: 'workspaces',
      component: () => import('../features/workspaces/WorkspaceListPage.vue'),
    },
    {
      path: '/permission-templates',
      name: 'permission-templates',
      component: () => import('../features/permissions/TemplatesPage.vue'),
    },
    {
      path: '/credentials',
      name: 'credentials',
      component: () => import('../features/workspaces/CredentialsPage.vue'),
    },
    {
      path: '/agents',
      name: 'connect-agent',
      component: () => import('../features/applications/AgentsPage.vue'),
    },
    {
      path: '/devices',
      name: 'devices',
      component: () => import('../features/devices/DevicesPage.vue'),
    },
    {
      path: '/ssh-verification',
      name: 'ssh-verification',
      component: () => import('../features/ssh/SshVerificationPage.vue'),
    },
    {
      path: '/device',
      name: 'device-approval',
      component: () => import('../features/devices/DeviceApprovalPage.vue'),
    },
    {
      path: '/onboard/:id',
      name: 'onboarding-confirm',
      component: () => import('../features/onboarding/OnboardingConfirmPage.vue'),
      props: true,
    },
    {
      path: '/activity',
      name: 'activity',
      component: () => import('../features/usage/ActivityPage.vue'),
    },
    {
      path: '/users',
      name: 'users',
      component: () => import('../features/users/UsersPage.vue'),
    },
    {
      path: '/settings/security',
      name: 'account-security',
      component: () => import('../features/settings/SecurityPage.vue'),
    },
    {
      path: '/settings',
      name: 'settings',
      component: () => import('../features/settings/SettingsPage.vue'),
    },
    {
      path: '/workspaces/:slug',
      name: 'workspace-detail',
      component: () => import('../features/workspaces/WorkspaceDetailPage.vue'),
      props: true,
    },
    {
      path: '/workspaces/:slug/usage',
      name: 'usage',
      component: () => import('../features/usage/UsagePage.vue'),
      props: true,
    },
    { path: '/:pathMatch(.*)*', redirect: '/overview' },
  ],
})

installAuthGuard(router)

export default router
