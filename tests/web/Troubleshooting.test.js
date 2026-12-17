import { mount, flushPromises } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('../../src_assets/common/assets/web/Navbar.vue', () => ({
  default: { template: '<div />' },
}))

import Troubleshooting from '../../src_assets/common/assets/web/Troubleshooting.vue'
import { apiFetch, resetCsrfTokenCacheForTesting } from '../../src_assets/common/assets/web/fetch_utils.js'
import { notifyKey } from '../../src_assets/common/assets/web/Notification.vue'
import createSunshineI18n from '../../src_assets/common/assets/web/locale.js'
import en from '../../src_assets/common/assets/web/public/assets/locale/en.json'

/**
 * @brief Mount troubleshooting with mocked API responses and an optional Vue I18n instance.
 *
 * @param {string} platform Host platform.
 * @param {string} gamepadDriver Selected gamepad driver.
 * @param {object} licenseStatus License status overrides.
 * @param {Array} permissions Platform permissions.
 * @param {object|null} i18n Optional Vue I18n plugin.
 * @return {Promise<object>} Mounted troubleshooting wrapper.
 */
async function mountTroubleshooting(platform, gamepadDriver, licenseStatus = {}, permissions = [], i18n = null, clientsResponse = { status: true, named_certs: [] }) {
  vi.stubGlobal('fetch', vi.fn(async (url) => {
    if (url === '/api/config') {
      return { json: async () => ({ platform, gamepad_driver: gamepadDriver }) }
    }
    if (url === '/api/virtual-input/status') {
      return {
        json: async () => ({
          virtualhid: {
            installed: true,
            version: '2026.914.1218',
            version_compatible: true,
            supported_versions: '>= 2026.914.1218',
          },
          vigembus: { installed: false },
        }),
      }
    }
    if (url === '/api/virtual-input/license') {
      return { ok: true, json: async () => ({ service_available: true, state: 'licensed', licensed: true, ...licenseStatus }) }
    }
    if (url === './api/permissions') {
      return { ok: true, json: async () => ({ permissions }) }
    }
    if (url === './api/permissions/request') {
      return { ok: true, json: async () => ({ status: true }) }
    }
    if (url === './api/logs') {
      return { text: async () => '' }
    }
    if (url === './api/clients/list') {
      return { json: async () => clientsResponse }
    }
    if (url === './api/csrf-token') {
      return { ok: true, status: 200, json: async () => ({ csrf_token: 'test-csrf-token' }) }
    }
    return {
      ok: true,
      json: async () => ({ tag_name: 'v2026.914.1218.10', html_url: 'https://example.com/release' }),
    }
  }))

  const wrapper = mount(Troubleshooting, {
    global: {
      mocks: i18n ? {} : { $t: key => key },
      plugins: i18n ? [i18n] : [],
      stubs: { Navbar: true, RouterLink: true },
    },
  })
  await flushPromises()
  return wrapper
}

afterEach(() => {
  resetCsrfTokenCacheForTesting()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('virtual input troubleshooting', () => {
  it.each([
    ['valid', false],
    ['malformed', true],
  ])('renders Linux permissions and device management with %s translation messages', async (_description, malformed) => {
    const catalog = structuredClone(en)
    catalog._common.loading = malformed ? 'Loadingchar@@0' : 'Translated loading'
    catalog.troubleshooting.driver_release_checking = malformed ? 'Checkingchar@@0' : 'Translated checking'
    catalog.troubleshooting.permissions_name = malformed ? 'Permissionchar@@0' : 'Translated permission'
    catalog.apps.delete_confirm = 'Delete translated {name}?'
    catalog.troubleshooting.troubleshooting = 'Translated troubleshooting'
    catalog.troubleshooting.unpair_title = 'Translated unpair'
    catalog.troubleshooting.logs = 'Translated logs'

    vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.stubGlobal('fetch', vi.fn(async url => ({
      json: async () => url === './api/configLocale' ? { locale: 'de' } : catalog,
    })))
    const i18n = await createSunshineI18n()
    const wrapper = await mountTroubleshooting('linux', 'none', {}, [
      { id: 'input', status: 'granted', required: true },
    ], i18n)

    try {
      expect(i18n.global.t('_common.loading')).toBe(malformed ? en._common.loading : catalog._common.loading)
      expect(i18n.global.t('troubleshooting.driver_release_checking')).toBe(
        malformed ? en.troubleshooting.driver_release_checking : catalog.troubleshooting.driver_release_checking
      )
      expect(i18n.global.t('apps.delete_confirm', { name: 'Moonlight' })).toBe(
        catalog.apps.delete_confirm.replace('{name}', 'Moonlight')
      )
      expect(wrapper.get('h1').text()).toBe(catalog.troubleshooting.troubleshooting)
      expect(wrapper.get('.permission-table-shell th').text()).toBe(
        malformed ? en.troubleshooting.permissions_name : catalog.troubleshooting.permissions_name
      )
      expect(wrapper.get('#unpair').text()).toBe(catalog.troubleshooting.unpair_title)
      expect(wrapper.get('#logs').text()).toBe(catalog.troubleshooting.logs)
      expect(wrapper.find('.permission-table-shell tbody tr').exists()).toBe(true)
    } finally {
      wrapper.unmount()
      i18n.dispose()
    }
  })

  it('orders permission rows consistently across platforms', async () => {
    const permissions = [
      { id: 'local_network', status: 'on_use', required: true },
      { id: 'config_directory', status: 'granted', required: true },
      { id: 'microphone', status: 'granted', required: false },
      { id: 'system_audio', status: 'on_use', required: true },
      { id: 'notifications', status: 'granted', required: false },
      { id: 'input', status: 'granted', required: true },
      { id: 'screen_recording', status: 'granted', required: true },
    ]
    for (const platform of ['macos', 'windows']) {
      const wrapper = await mountTroubleshooting(platform, 'none', {}, permissions)
      expect(wrapper.findAll('.permission-table-shell tbody tr').map(row => row.get('strong').text())).toEqual([
        'troubleshooting.permission_screen_recording',
        'troubleshooting.permission_input',
        'troubleshooting.permission_notifications',
        'troubleshooting.permission_microphone',
        'troubleshooting.permission_system_audio',
        'troubleshooting.permission_local_network',
        'troubleshooting.permission_config_directory',
      ])
      wrapper.unmount()
    }
  })

  it('shows macOS permission status and requests access from the row button', async () => {
    const wrapper = await mountTroubleshooting('macos', 'all', {}, [
      { id: 'screen_recording', status: 'denied', required: true, requestable: true },
      { id: 'notifications', status: 'granted', required: false },
      { id: 'system_audio', status: 'on_use', required: true, requestable: true },
    ])

    expect(wrapper.get('#permissions').text()).toBe('troubleshooting.permissions_title')
    const card = wrapper.findAll('.card').find(item => item.find('#permissions').exists())
    expect(card.findAll('.permission-table-shell tbody tr')).toHaveLength(3)
    expect(card.get('.permission-table-shell thead').text()).toContain('troubleshooting.permissions_requirement')
    expect(card.findAll('.permission-table-shell tbody button')).toHaveLength(2)
    const screenRow = card.findAll('.permission-table-shell tbody tr').find(row => row.text().includes('permission_screen_recording'))
    expect(screenRow.get('.status-icon').classes()).toContain('status-icon-danger')
    expect(screenRow.get('.status-icon svg').exists()).toBe(true)
    expect(screenRow.get('.status-icon .visually-hidden').text()).toBe('troubleshooting.permissions_status_denied')
    expect(screenRow.get('.status-icon').attributes('title')).toBe('troubleshooting.permissions_status_denied')
    expect(screenRow.get('.status-icon').attributes('role')).toBeUndefined()
    expect(screenRow.get('.status-icon').attributes('tabindex')).toBeUndefined()
    const audioRow = card.findAll('.permission-table-shell tbody tr').find(row => row.text().includes('permission_system_audio'))
    expect(audioRow.get('.status-icon').classes()).toContain('status-icon-primary')
    expect(audioRow.get('.status-icon').attributes('title')).toBe('troubleshooting.permissions_status_on_use')
    await screenRow.get('button').trigger('click')
    await flushPromises()
    expect(fetch).toHaveBeenCalledWith('./api/permissions/request', expect.objectContaining({
      method: 'POST',
      body: JSON.stringify({ id: 'screen_recording' }),
    }))
    expect(screenRow.text()).toContain('troubleshooting.permission_screen_recording_help')
    wrapper.unmount()
  })

  it('shows macOS input access recovery steps when the request button is used', async () => {
    const wrapper = await mountTroubleshooting('macos', 'all', {}, [
      { id: 'input', status: 'denied', required: true, requestable: true },
    ])

    const row = wrapper.get('.permission-table-shell tbody tr')
    await row.get('button').trigger('click')
    await flushPromises()
    expect(fetch).toHaveBeenCalledWith('./api/permissions/request', expect.objectContaining({
      method: 'POST',
      body: JSON.stringify({ id: 'input' }),
    }))
    expect(row.text()).toContain('troubleshooting.permission_input_help')
    wrapper.unmount()
  })

  it('shows Local Network setup steps after opening Privacy & Security', async () => {
    const wrapper = await mountTroubleshooting('macos', 'all', {}, [
      { id: 'local_network', status: 'on_use', required: true, requestable: true },
    ])

    const row = wrapper.get('.permission-table-shell tbody tr')
    expect(row.get('button').text()).toBe('troubleshooting.permissions_privacy_settings')
    await row.get('button').trigger('click')
    await flushPromises()
    expect(fetch).toHaveBeenCalledWith('./api/permissions/request', expect.objectContaining({
      method: 'POST',
      body: JSON.stringify({ id: 'local_network' }),
    }))
    expect(row.text()).toContain('troubleshooting.permission_local_network_help')
    wrapper.unmount()
  })

  it('shows Windows directory access with setup steps', async () => {
    const wrapper = await mountTroubleshooting('windows', 'all', {}, [
      { id: 'config_directory', status: 'denied', required: true, verifiable: true, requestable: false },
    ])
    expect(wrapper.find('#permissions').exists()).toBe(true)
    const row = wrapper.get('.permission-table-shell tbody tr')
    await row.get('button').trigger('click')
    expect(row.find('output').exists()).toBe(true)
    expect(row.text()).toContain('troubleshooting.permission_config_directory_help')
    expect(fetch).not.toHaveBeenCalledWith('./api/permissions/request', expect.anything())
    wrapper.unmount()
  })

  it('shows Linux input setup steps', async () => {
    const wrapper = await mountTroubleshooting('linux', 'none', {}, [
      { id: 'input', status: 'denied', required: true, verifiable: true, requestable: false },
    ])
    await wrapper.get('.permission-table-shell tbody button').trigger('click')
    expect(wrapper.text()).toContain('troubleshooting.permission_input_help_linux')
    wrapper.unmount()
  })

  it('shows the broker version table without ViGEmBus on macOS', async () => {
    const wrapper = await mountTroubleshooting('macos', 'all')

    expect(wrapper.find('.virtual-gamepad-section').exists()).toBe(true)
    expect(wrapper.findAll('.driver-table-shell tbody tr')).toHaveLength(1)
    expect(wrapper.find('.driver-table-shell').text()).toContain('2026.914.1218')
    const status = wrapper.get('.driver-status-icon')
    expect(status.classes()).toContain('status-icon-success')
    expect(status.get('svg').exists()).toBe(true)
    expect(status.get('.visually-hidden').text()).toBe('troubleshooting.driver_status_compatible')
    expect(status.attributes('title')).toBe('troubleshooting.driver_status_compatible')
    expect(status.attributes('role')).toBeUndefined()
    expect(status.attributes('tabindex')).toBeUndefined()
    expect(fetch).toHaveBeenCalledWith('/api/virtual-input/status')
    wrapper.unmount()
  })

  it.each(['macos', 'windows'])('shows only the license activation limit on %s', async platform => {
    const wrapper = await mountTroubleshooting(platform, 'all', { activation_usage: 1, activation_limit: 5 })

    const activation = wrapper.findAll('.virtualhid-license-stat').find(stat =>
      stat.find('dt').text() === 'troubleshooting.virtualhid_license_activation_limit'
    )
    expect(activation.find('dd').text()).toBe('5')
    wrapper.unmount()
  })

  it.each(['linux', 'macos', 'windows'])('only requests the local Web UI API on %s', async platform => {
    const wrapper = await mountTroubleshooting(platform, 'all')
    await wrapper.vm.refreshDriverInformation()
    await flushPromises()

    const urls = fetch.mock.calls.map(([url]) => String(url))
    expect(urls.length).toBeGreaterThan(0)
    for (const url of urls) {
      expect(url).toMatch(/^\.?\/(api\/|$)/)
    }
    wrapper.unmount()
  })

  it('keeps both backend rows on Windows when all backends are enabled', async () => {
    const wrapper = await mountTroubleshooting('windows', 'all')

    expect(wrapper.findAll('.driver-table-shell tbody tr')).toHaveLength(2)
    const vigembusStatus = wrapper.get('#vigembus .driver-status-icon')
    expect(vigembusStatus.classes()).toContain('status-icon-neutral')
    expect(vigembusStatus.attributes('title')).toBe('troubleshooting.driver_status_not_installed')
    expect(vigembusStatus.get('.visually-hidden').text()).toBe('troubleshooting.driver_status_not_installed')
    wrapper.vm.virtualhid.version_compatible = false
    await wrapper.vm.$nextTick()
    const unsupportedStatus = wrapper.get('.driver-table-shell tbody tr:first-child .driver-status-icon')
    expect(unsupportedStatus.classes()).toContain('status-icon-danger')
    expect(unsupportedStatus.attributes('title')).toBe('troubleshooting.driver_status_unsupported')
    expect(unsupportedStatus.get('.visually-hidden').text()).toBe('troubleshooting.driver_status_unsupported')
    wrapper.unmount()
  })

  it('shows distinct icons for granted, unrequested, and unknown permissions', async () => {
    const wrapper = await mountTroubleshooting('macos', 'all', {}, [
      { id: 'notifications', status: 'granted', required: false },
      { id: 'microphone', status: 'not_determined', required: false, requestable: true },
      { id: 'input', status: 'unknown', required: true },
    ])

    const icons = wrapper.findAll('.permission-table-shell tbody .status-icon')
    expect(icons.every(icon => icon.find('svg').exists())).toBe(true)
    expect(icons.map(icon => icon.classes().find(name => name.startsWith('status-icon-')))).toEqual([
      'status-icon-warning', 'status-icon-success', 'status-icon-neutral',
    ])
    expect(icons.map(icon => icon.attributes('title'))).toEqual([
      'troubleshooting.permissions_status_unknown',
      'troubleshooting.permissions_status_granted',
      'troubleshooting.permissions_status_not_determined',
    ])
    expect(wrapper.findAll('.permission-table-shell tbody button')).toHaveLength(2)
    wrapper.unmount()
  })
})

describe('apiFetch CSRF handling', () => {
  it('routes toggleClient POST requests through apiFetch with X-CSRF-Token', async () => {
    const wrapper = await mountTroubleshooting('linux', 'none')
    wrapper.vm.toggleClient('client-1', false)
    await flushPromises()

    expect(fetch).toHaveBeenCalledWith('./api/csrf-token', { method: 'GET' })
    expect(fetch).toHaveBeenCalledWith('./api/clients/update', expect.objectContaining({
      method: 'POST',
      headers: expect.objectContaining({
        'Content-Type': 'application/json',
        'X-CSRF-Token': 'test-csrf-token',
      }),
      body: JSON.stringify({ uuid: 'client-1', enabled: false }),
    }))
    wrapper.unmount()
  })

  it('caches CSRF tokens across mutations and retries once when invalid or expired', async () => {
    const notifySpy = vi.spyOn(notifyKey, 'error').mockImplementation(() => {})
    let csrfFetches = 0
    let attempt = 0
    vi.stubGlobal('fetch', vi.fn(async (url, options) => {
      if (url === './api/csrf-token') {
        csrfFetches += 1
        return {
          ok: true,
          status: 200,
          json: async () => ({ csrf_token: `token-${csrfFetches}` }),
        }
      }
      if (url === './api/config' && options?.method === 'POST') {
        attempt += 1
        if (attempt === 2) {
          return {
            ok: false,
            status: 400,
            clone: () => ({ json: async () => ({ error: 'CSRF token expired' }) }),
          }
        }
        return { ok: true, status: 200, clone: () => ({ json: async () => ({ status: true }) }) }
      }
      return { ok: true, status: 200, json: async () => ({}) }
    }))

    // GET requests should neither fetch nor send a CSRF token.
    await apiFetch('./api/logs', { method: 'GET' })
    expect(csrfFetches).toBe(0)

    // Two sequential POSTs reuse the cached token-1.
    await apiFetch('./api/config', { method: 'POST', body: '{}' })
    expect(csrfFetches).toBe(1)
    expect(fetch).toHaveBeenLastCalledWith('./api/config', expect.objectContaining({
      headers: expect.objectContaining({ 'X-CSRF-Token': 'token-1' }),
    }))

    // Second POST encounters 400 CSRF token expired -> refreshes to token-2 and retries once.
    const retryResult = await apiFetch('./api/config', { method: 'POST', body: '{}' })
    expect(retryResult.status).toBe(200)
    expect(csrfFetches).toBe(2)
    expect(fetch).toHaveBeenLastCalledWith('./api/config', expect.objectContaining({
      headers: expect.objectContaining({ 'X-CSRF-Token': 'token-2' }),
    }))
    expect(notifySpy).not.toHaveBeenCalled()
  })

  it('notifies without retrying when Origin is rejected by CSRF protection', async () => {
    const notifySpy = vi.spyOn(notifyKey, 'error').mockImplementation(() => {})
    let postCalls = 0
    vi.stubGlobal('fetch', vi.fn(async (url) => {
      if (url === './api/csrf-token') {
        return { ok: true, status: 200, json: async () => ({ csrf_token: 'token-1' }) }
      }
      postCalls += 1
      return {
        ok: false,
        status: 400,
        clone: () => ({ json: async () => ({ error: 'Origin not allowed' }) }),
      }
    }))

    const response = await apiFetch('./api/restart', { method: 'POST' })
    expect(response.status).toBe(400)
    expect(postCalls).toBe(1)
    expect(notifySpy).toHaveBeenCalledWith('_common.csrf_error_desc', '_common.csrf_error')
  })
})

describe('CNSA 2.0 client compatibility badge', () => {
  it('renders warning badge only when cnsa2_required is true and cnsa2_compliant is false', async () => {
    const wrapper = await mountTroubleshooting('linux', 'none', {}, [], null, {
      status: true,
      cnsa2_required: true,
      named_certs: [
        { uuid: 'legacy-1', name: 'Legacy Client', enabled: true, permissions: [], cnsa2_compliant: false },
        { uuid: 'modern-1', name: 'Modern Client', enabled: true, permissions: [], cnsa2_compliant: true },
        { uuid: 'unknown-1', name: 'Unknown Field Client', enabled: true, permissions: [] },
      ],
    })

    const badges = wrapper.findAll('[data-testid="client-cnsa2-incompatible"]')
    expect(badges).toHaveLength(1)
    expect(badges[0].text()).toBe('troubleshooting.cnsa2_incompatible_badge')
    const rows = wrapper.findAll('.list-group-item')
    const legacyRow = rows.find(row => row.text().includes('Legacy Client'))
    const modernRow = rows.find(row => row.text().includes('Modern Client'))
    const unknownRow = rows.find(row => row.text().includes('Unknown Field Client'))
    expect(legacyRow.find('[data-testid="client-cnsa2-incompatible"]').exists()).toBe(true)
    expect(modernRow.find('[data-testid="client-cnsa2-incompatible"]').exists()).toBe(false)
    expect(unknownRow.find('[data-testid="client-cnsa2-incompatible"]').exists()).toBe(false)
    wrapper.unmount()
  })

  it('hides warning badge when cnsa2_required is false or omitted', async () => {
    for (const clientsResponse of [
      {
        status: true,
        cnsa2_required: false,
        named_certs: [{ uuid: 'legacy-1', name: 'Legacy Client', enabled: true, permissions: [], cnsa2_compliant: false }],
      },
      {
        status: true,
        named_certs: [{ uuid: 'legacy-2', name: 'Legacy Client 2', enabled: true, permissions: [], cnsa2_compliant: false }],
      },
    ]) {
      const wrapper = await mountTroubleshooting('linux', 'none', {}, [], null, clientsResponse)
      expect(wrapper.findAll('[data-testid="client-cnsa2-incompatible"]')).toHaveLength(0)
      wrapper.unmount()
    }
  })
})
