;(function () {
  'use strict'
  if (
    typeof window === 'undefined' ||
    typeof document === 'undefined' ||
    window.__CORDIS_HMR_CLIENT__
  ) {
    return
  }
  const L = new Map()
  const O = new Map()
  function on(e, h) {
    if (typeof e !== 'string' || !e || typeof h !== 'function') return
    let b = L.get(e)
    if (!b) {
      b = new Set()
      L.set(e, b)
    }
    b.add(h)
  }
  function off(e, h) {
    if (typeof e !== 'string' || !e || typeof h !== 'function') return
    const b = L.get(e)
    const om = O.get(e)
    if (b) b.delete(h)
    if (om) {
      const w = om.get(h)
      if (w) {
        om.delete(h)
        if (b) b.delete(w)
        if (!om.size) O.delete(e)
      }
    }
    if (b && !b.size) L.delete(e)
  }
  function once(e, h) {
    if (typeof e !== 'string' || !e || typeof h !== 'function') return
    let om = O.get(e)
    if (!om) {
      om = new Map()
      O.set(e, om)
    }
    if (om.has(h)) return
    function w(d, v) {
      off(e, h)
      h(d, v)
    }
    om.set(h, w)
    on(e, w)
  }
  function emit(e, d, v) {
    const b = L.get(e)
    if (!b || !b.size) return
    const s = Array.from(b)
    for (let i = 0; i < s.length; i++) {
      try {
        s[i](d, v)
      } catch (err) {
        if (typeof reportError === 'function') {
          reportError(err)
        } else if (
          typeof CustomEvent === 'function' &&
          typeof window.dispatchEvent === 'function'
        ) {
          window.dispatchEvent(new CustomEvent('cordis-hmr-error', { detail: err }))
        }
      }
    }
  }
  window.__CORDIS_HMR_CLIENT__ = Object.freeze({ on, off, once })
  const OT = 'cordis-error-overlay'
  const ST = 'cordis-hmr-status'
  const sc = document.currentScript
  const ss = sc && typeof sc.src === 'string' ? sc.src : ''
  const sn =
    (sc && typeof sc.nonce === 'string' && sc.nonce) ||
    (sc && typeof sc.getAttribute === 'function' && sc.getAttribute('nonce')) ||
    ''
  function rr(p) {
    if (!ss || typeof URL === 'undefined') return p
    try {
      const r = new URL(p, ss)
      return typeof window.location !== 'undefined' && r.origin === window.location.origin
        ? p
        : r.toString()
    } catch (_) {
      return p
    }
  }
  const EU = rr('/hmr/events')
  const CU = rr('/hmr/client.js')
  const SCSS =
    ':host{all:initial;position:fixed;right:16px;bottom:16px;z-index:2147483646;pointer-events:none;font-family:ui-monospace,monospace}.pill{display:inline-flex;align-items:center;gap:8px;padding:7px 12px;border-radius:9999px;background:rgba(20,23,31,.92);border:1px solid #303646;color:#e5e7eb;font-size:12px}.dot{width:8px;height:8px;border-radius:50%;background:#f59e0b}'
  const OCSS =
    ':host{all:initial;position:fixed;inset:0;z-index:2147483647;display:flex;align-items:flex-start;justify-content:center;padding:40px 20px;box-sizing:border-box;background:rgba(10,12,16,.78);font-family:ui-monospace,monospace;color:#f3f4f6;overflow:auto}.panel{width:100%;max-width:820px;background:#14171f;border:1px solid #303646;border-top:4px solid #ef4444;border-radius:10px;overflow:hidden}.header{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 18px;background:#1b1f2a;border-bottom:1px solid #2a3040}.badge{padding:3px 8px;border-radius:4px;background:rgba(239,68,68,.18);border:1px solid rgba(239,68,68,.45);color:#fca5a5;font-size:11px;font-weight:700;text-transform:uppercase}.title{margin:0;font-size:14px;font-weight:700;color:#fff}.dismiss{border:1px solid #3a4256;background:#232836;color:#e5e7eb;border-radius:6px;padding:6px 12px;font:inherit;font-size:12px;cursor:pointer}.body{padding:18px}.message{margin:0;padding:14px;border-radius:6px;background:#0d1017;border:1px solid #262c3a;color:#fecaca;font-size:13px;white-space:pre-wrap;word-break:break-word}'
  function el(t, c, x) {
    const n = document.createElement(t)
    if (t === 'style' && sn) {
      n.nonce = sn
      if (typeof n.setAttribute === 'function') n.setAttribute('nonce', sn)
    }
    if (c) n.className = c
    if (x !== undefined) n.textContent = x
    return n
  }
  function clr(n) {
    while (n.firstChild) n.removeChild(n.firstChild)
  }
  if (typeof customElements !== 'undefined' && !customElements.get(OT)) {
    class E extends HTMLElement {
      constructor() {
        super()
        this._s = this.attachShadow({ mode: 'open' })
        this._k = function (e) {
          if (e && e.key === 'Escape') this.remove()
        }.bind(this)
      }
      connectedCallback() {
        window.addEventListener('keydown', this._k)
      }
      disconnectedCallback() {
        window.removeEventListener('keydown', this._k)
      }
      setError(err) {
        const r = this._s
        clr(r)
        r.appendChild(el('style', '', OCSS))
        const p = el('div', 'panel')
        const h = el('div', 'header')
        const ph = (err && err.phase) || 'error'
        const nm = (err && err.plugin_name) || 'unknown'
        p.setAttribute('role', 'alertdialog')
        h.appendChild(el('span', 'badge', ph))
        h.appendChild(el('h2', 'title', 'HMR Reload Failed: ' + nm))
        const b = el('button', 'dismiss', 'Dismiss (Esc)')
        const s = this
        b.type = 'button'
        b.addEventListener('click', function () {
          s.remove()
        })
        h.appendChild(b)
        p.appendChild(h)
        const bd = el('div', 'body')
        bd.appendChild(el('pre', 'message', (err && err.message) || 'Hot reload failed.'))
        p.appendChild(bd)
        r.appendChild(p)
      }
    }
    customElements.define(OT, E)
  }
  if (typeof customElements !== 'undefined' && !customElements.get(ST)) {
    class S extends HTMLElement {
      constructor() {
        super()
        this._s = this.attachShadow({ mode: 'open' })
      }
      setStatus(t) {
        const r = this._s
        clr(r)
        r.appendChild(el('style', '', SCSS))
        const p = el('div', 'pill')
        p.setAttribute('role', 'status')
        p.appendChild(el('span', 'dot'))
        p.appendChild(el('span', '', t))
        r.appendChild(p)
      }
    }
    customElements.define(ST, S)
  }
  function mount(t, f, a) {
    const ex = document.querySelector(t)
    const n = ex || document.createElement(t)
    if (typeof n[f] === 'function') n[f](a)
    if (!ex) {
      const p = document.body || document.documentElement
      if (p) p.appendChild(n)
    }
  }
  function rm(t) {
    const ex = document.querySelector(t)
    if (ex) ex.remove()
  }
  function pj(raw) {
    try {
      return JSON.parse(raw)
    } catch (_) {
      return null
    }
  }
  function bh() {
    return window.location && typeof window.location.href === 'string'
      ? window.location.href
      : 'http://localhost/'
  }
  function ncss(raw) {
    if (typeof raw !== 'string') return ''
    let s = raw.trim().split('\\').join('/')
    if (!s) return ''
    if (typeof URL !== 'undefined') {
      try {
        return new URL(s, bh()).pathname
      } catch (_) {}
    }
    const h = s.indexOf('#')
    if (h !== -1) s = s.slice(0, h)
    const q = s.indexOf('?')
    if (q !== -1) s = s.slice(0, q)
    return s.charAt(0) === '/' ? s : '/' + s
  }
  function bust(raw, ts) {
    const st = String(ts)
    if (typeof URL !== 'undefined') {
      try {
        const u = new URL(raw, bh())
        u.searchParams.set('t', st)
        return u.href
      } catch (_) {}
    }
    const h = raw.indexOf('#')
    const hs = h !== -1 ? raw.slice(h) : ''
    const bs = h !== -1 ? raw.slice(0, h) : raw
    return bs + (bs.indexOf('?') === -1 ? '?' : '&') + 't=' + encodeURIComponent(st) + hs
  }
  function swapCss(href, ts) {
    const t = ncss(href)
    if (!t || typeof document.querySelectorAll !== 'function') return 0
    const ls = document.querySelectorAll('link[rel="stylesheet"]')
    let m = 0
    for (let i = 0; i < ls.length; i++) {
      const l = ls[i]
      if (l.dataset && l.dataset.cordisHmrPending === '1') continue
      const raw = typeof l.getAttribute === 'function' ? l.getAttribute('href') : l.href
      if (!raw || ncss(raw) !== t || !l.parentNode) continue
      const nx = l.cloneNode(false)
      const ln =
        (typeof l.nonce === 'string' && l.nonce) ||
        (typeof l.getAttribute === 'function' && l.getAttribute('nonce')) ||
        sn
      if (ln) {
        nx.nonce = ln
        if (typeof nx.setAttribute === 'function') nx.setAttribute('nonce', ln)
      }
      if (nx.dataset) nx.dataset.cordisHmrPending = '1'
      nx.href = bust(raw, ts)
      ;(function (o, n) {
        let d = false
        n.onload = function () {
          if (d) return
          d = true
          if (n.dataset) delete n.dataset.cordisHmrPending
          if (o.parentNode) o.parentNode.removeChild(o)
        }
        n.onerror = function () {
          if (d) return
          d = true
          if (n.parentNode) n.parentNode.removeChild(n)
        }
      })(l, nx)
      l.parentNode.insertBefore(nx, l.nextSibling)
      m++
    }
    return m
  }
  if (typeof EventSource === 'undefined') return
  const ae = new Map()
  let cs = null
  let rt = null
  let rd = 250
  let rc = false
  function refresh() {
    if (typeof fetch !== 'function') {
      rc = false
      connect()
      return
    }
    fetch(CU, { method: 'HEAD', credentials: 'include', cache: 'no-store' })
      .then(function (r) {
        rc = false
        if (r && (r.ok || r.status === 204)) connect()
        else sched()
      })
      .catch(function () {
        rc = false
        sched()
      })
  }
  function sched() {
    if (rc) return
    rc = true
    if (cs) {
      cs.close()
      cs = null
    }
    mount(ST, 'setStatus', 'HMR reconnecting...')
    const d = rd
    rd = Math.min(rd * 2, 5000)
    if (rt !== null) clearTimeout(rt)
    rt = setTimeout(function () {
      rt = null
      refresh()
    }, d)
  }
  function connect() {
    if (cs) cs.close()
    const src = new EventSource(EU, { withCredentials: true })
    cs = src
    src.onerror = function () {
      if (cs === src) sched()
    }
    src.addEventListener('connected', function (e) {
      rd = 250
      rm(ST)
      const p = pj(e.data)
      if (p) emit('connected', p.event, p)
    })
    src.addEventListener('failed', function (e) {
      const p = pj(e.data)
      if (!p || !p.event) return
      const err = p.event.error || p.event
      ae.set(p.event.path || err.plugin_name || '_', err)
      mount(OT, 'setError', err)
      emit('failed', p.event, p)
    })
    src.addEventListener('reloaded', function (e) {
      const p = pj(e.data)
      if (!p) return
      if (p.event && p.event.path) ae.delete(p.event.path)
      if (!ae.size) rm(OT)
      else mount(OT, 'setError', ae.values().next().value)
      emit('reloaded', p.event, p)
    })
    src.addEventListener('skipped', function (e) {
      const p = pj(e.data)
      if (p) emit('skipped', p.event, p)
    })
    src.addEventListener('full-reload', function (e) {
      const p = pj(e.data)
      if (p) emit('full-reload', p.event, p)
      window.location.reload()
    })
    src.addEventListener('custom', function (e) {
      const p = pj(e.data)
      if (!p || !p.event || !p.event.event) return
      const n = p.event.event
      const d = { event: n, payload: p.event.payload || '' }
      emit(n, d, p)
      if (n !== 'custom') emit('custom', d, p)
    })
    src.addEventListener('css-update', function (e) {
      const p = pj(e.data)
      if (!p || !p.event) return
      const d = p.event
      const h = d.href || d.path || ''
      const ts = d.timestamp_ms || p.timestamp_ms || Date.now()
      if (h) swapCss(h, ts)
      emit('css-update', d, p)
    })
  }
  connect()
})()
