if (!customElements.get('cordis-island')) {
  ;(function () {
    const dp = typeof Document === 'function' && Document.prototype,
      ep = typeof EventTarget === 'function' && EventTarget.prototype,
      rsd = dp && Object.getOwnPropertyDescriptor(dp, 'readyState'),
      rs = rsd && rsd.get ? rsd.get.call(document) : document.readyState,
      ael = ep && ep.addEventListener,
      rel = ep && ep.removeEventListener,
      de = ['click', 'focusin', 'keydown', 'pointerdown'],
      q = Object.create(null),
      im = Object.create(null)
    function pe(t) {
      const raw = t.getAttribute('data-cordis-events')
      if (!raw) return de
      const out = [],
        ps = raw.split(',')
      for (let i = 0; i < ps.length; i++) {
        const s = ps[i].trim()
        if (s && out.indexOf(s) < 0) out.push(s)
      }
      return out.length ? out : de
    }
    function ev(e, t, d) {
      try {
        e.dispatchEvent(new CustomEvent(t, { bubbles: true, detail: d }))
      } catch (_) {}
    }
    function so(u, strict) {
      if (!u || u.indexOf('\\') >= 0) return false
      if (strict) {
        if (u.charCodeAt(0) !== 47 || u.charCodeAt(1) === 47) return false
        for (let i = 0; i < u.length; i++) {
          const c = u.charCodeAt(i)
          if (c <= 32 || c === 127) return false
        }
      }
      const lo = typeof location === 'object' && location && location.origin
      if (!lo || lo === 'null') return false
      try {
        return new URL(u, lo).origin === lo
      } catch (_) {
        return false
      }
    }
    function sw(e, html) {
      if (typeof DOMParser === 'function') {
        const doc = new DOMParser().parseFromString(html, 'text/html')
        const body = doc && doc.body
        const ns = []
        if (body && body.childNodes) {
          for (let i = 0; i < body.childNodes.length; i++) {
            const ch = body.childNodes[i]
            ns.push(typeof document.importNode === 'function' ? document.importNode(ch, true) : ch)
          }
        }
        if (typeof e.replaceChildren === 'function') {
          e.replaceChildren.apply(e, ns)
        } else {
          while (e.firstChild) e.removeChild(e.firstChild)
          for (let i = 0; i < ns.length; i++) e.appendChild(ns[i])
        }
      } else if (typeof document.createElement === 'function') {
        const tp = document.createElement('template')
        if ('content' in tp) {
          tp.innerHTML = html
          if (typeof e.replaceChildren === 'function') {
            e.replaceChildren(tp.content)
          } else {
            while (e.firstChild) e.removeChild(e.firstChild)
            e.appendChild(tp.content)
          }
        } else {
          e.innerHTML = html
        }
      } else {
        e.innerHTML = html
      }
    }
    function enq(n, e) {
      let s = q[n]
      if (!s) q[n] = s = new Set()
      s.add(e)
      e._p = n
    }
    function deq(e) {
      const n = e._p
      if (n) {
        const s = q[n]
        if (s) {
          s.delete(e)
          if (!s.size) delete q[n]
        }
        e._p = null
      }
    }
    function fl(n) {
      const s = q[n]
      if (!s) return
      delete q[n]
      s.forEach(function (e) {
        e._p = null
        if (e.isConnected) e._y()
      })
    }
    function wrap(r) {
      return typeof Proxy === 'function'
        ? new Proxy(r, {
            set: function (t, k, v) {
              t[k] = v
              if (typeof v === 'function') fl(k)
              return true
            },
          })
        : r
    }
    const b0 = window.$cordisIslands
    window.$cordisIslands = wrap(b0 && typeof b0 === 'object' ? b0 : Object.create(null))
    window.$cordisRegisterIsland = function (n, fn) {
      let r = window.$cordisIslands
      if (!r || typeof r !== 'object') r = window.$cordisIslands = wrap(Object.create(null))
      r[n] = fn
      if (typeof fn === 'function') fl(n)
    }
    if (rs === 'loading') {
      ;(ael || document.addEventListener).call(
        document,
        'DOMContentLoaded',
        function () {
          const r = window.$cordisIslands
          if (!r) return
          const ks = Object.keys(q)
          for (let i = 0; i < ks.length; i++) {
            const k = ks[i]
            if (Object.prototype.hasOwnProperty.call(r, k) && typeof r[k] === 'function') fl(k)
          }
        },
        { once: true },
      )
    }
    class C extends HTMLElement {
      connectedCallback() {
        if (this._h) return
        this._k = 0
        this._x()
        this._d(1)
        deq(this)
        const t = this,
          c = t.getAttribute('data-cordis-client') || 'load'
        if (c === 'interaction') {
          t._a()
        } else if (c === 'idle') {
          t._a()
          const to = Number(t.getAttribute('data-cordis-timeout'))
          if (window.requestIdleCallback) {
            const i = requestIdleCallback(
              function () {
                t._y()
              },
              to > 0 && isFinite(to) ? { timeout: to } : undefined,
            )
            t._c = function () {
              cancelIdleCallback(i)
            }
          } else {
            const i = setTimeout(function () {
              t._y()
            }, 1)
            t._c = function () {
              clearTimeout(i)
            }
          }
        } else if (c === 'visible') {
          if (window.IntersectionObserver) {
            t._a()
            const mg = t.getAttribute('data-cordis-margin')
            const o = new IntersectionObserver(
              function (es) {
                for (let i = 0; i < es.length; i++) {
                  if (es[i].isIntersecting) {
                    t._y()
                    break
                  }
                }
              },
              mg ? { rootMargin: mg } : undefined,
            )
            o.observe(t)
            t._c = function () {
              o.disconnect()
            }
          } else {
            t._y()
            if (!t._k && t.isConnected) t._a()
          }
        } else if (c === 'media') {
          const mq = t.getAttribute('data-cordis-media')
          if (mq && window.matchMedia) {
            const m = matchMedia(mq)
            if (m.matches) {
              t._y()
              if (!t._k && t.isConnected) t._a()
            } else {
              t._a()
              const f = function (e) {
                if (e.matches) t._y()
              }
              m.addEventListener('change', f)
              t._c = function () {
                m.removeEventListener('change', f)
              }
            }
          } else {
            t._y()
            if (!t._k && t.isConnected) t._a()
          }
        } else {
          t._y()
          if (!t._k && t.isConnected) t._a()
        }
      }
      disconnectedCallback() {
        this._g = (this._g || 0) + 1
        if (this._h) this._h = 0
        this._x()
        this._d(1)
        deq(this)
        this._l = null
        if (this._ac) {
          try {
            this._ac.abort()
          } catch (_) {}
          this._ac = null
        }
        const wasHydrated = this._k === 1
        if (this._k) this._k = 0
        this._m()
        if (wasHydrated) ev(this, 'cordis:unmount', { name: this.getAttribute('data-cordis-island') })
      }
      _m() {
        const us = this._u
        this._u = null
        if (!us) return
        for (let i = 0; i < us.length; i++) {
          try {
            us[i]()
          } catch (_) {}
        }
      }
      _x() {
        if (this._c) {
          this._c()
          this._c = null
        }
      }
      _a() {
        if (this._i || this._k) return
        const t = this,
          es = pe(t),
          add = ael || t.addEventListener
        if (typeof add !== 'function') return
        const f = function (evObj) {
          if (t._k) return
          if (!t._q) t._q = []
          const qs = t._q
          if (!t._h) {
            t._x()
            t._y()
          }
          if (!t._k && qs.length < 16)
            qs.push({ t: evObj && evObj.target ? evObj.target : t, e: evObj })
        }
        for (let i = 0; i < es.length; i++) add.call(t, es[i], f, true)
        t._i = [es, f]
      }
      _d(clr) {
        const info = this._i
        if (info) {
          this._i = null
          const rem = rel || this.removeEventListener
          if (typeof rem === 'function') {
            const es = info[0],
              f = info[1]
            for (let i = 0; i < es.length; i++) rem.call(this, es[i], f, true)
          }
        }
        if (clr) this._q = null
      }
      _r() {
        const qs = this._q
        this._q = null
        if (!qs || !this.isConnected) return
        for (let i = 0; i < qs.length; i++) {
          const tgt = qs[i].t,
            evObj = qs[i].e
          if (!tgt || !evObj) continue
          const ok =
            tgt === this
              ? this.isConnected
              : tgt.isConnected !== false &&
                typeof this.contains === 'function' &&
                this.contains(tgt)
          if (!ok) continue
          try {
            tgt.dispatchEvent(evObj)
          } catch (_) {}
        }
      }
      _f(n) {
        this._k = 1
        this._d(0)
        ev(this, 'cordis:hydrate', { name: n })
        this._r()
      }
      _e(n, err) {
        this._k = 2
        this._d(1)
        this._m()
        ev(this, 'cordis:hydrate-error', { name: n, error: err })
      }
      _se(n, u, err) {
        this._k = 2
        this._d(1)
        ev(this, 'cordis:server-error', { name: n, url: u, error: err })
      }
      _s() {
        const e = this,
          n = e.getAttribute('data-cordis-island'),
          u = e.getAttribute('data-cordis-url')
        if (!e.isConnected) return
        if (!so(u, true)) {
          e._se(n, u, new Error('Blocked server island URL: ' + u))
          return
        }
        if (typeof fetch !== 'function') {
          e._se(n, u, new Error('fetch is unavailable'))
          return
        }
        e._h = 1
        const g = (e._g = (e._g || 0) + 1),
          p = e.getAttribute('data-cordis-props') || '',
          gu = p ? u + (u.indexOf('?') < 0 ? '?p=' : '&p=') + encodeURIComponent(p) : u,
          full = new URL(gu, location.origin).href,
          useGet = full.length <= 2048,
          ac = typeof AbortController === 'function' ? new AbortController() : null
        e._ac = ac
        const init = useGet
          ? {
              method: 'GET',
              credentials: 'same-origin',
              headers: { Accept: 'text/html' },
              signal: ac ? ac.signal : undefined,
            }
          : {
              method: 'POST',
              credentials: 'same-origin',
              headers: { 'Content-Type': 'text/plain; charset=utf-8', Accept: 'text/html' },
              body: p,
              signal: ac ? ac.signal : undefined,
            }
        Promise.resolve()
          .then(function () {
            return fetch(useGet ? gu : u, init)
          })
          .then(function (res) {
            if (!e.isConnected || e._g !== g) return null
            if (!res || !res.ok) throw new Error('Server island HTTP ' + (res ? res.status : 0))
            return res.text()
          })
          .then(
            function (html) {
              if (html === null || !e.isConnected || e._g !== g) return
              e._ac = null
              sw(e, html)
              e._k = 1
              e._d(1)
              ev(e, 'cordis:server-load', { name: n, url: u })
            },
            function (err) {
              if (!e.isConnected || e._g !== g) return
              e._ac = null
              e._se(n, u, err)
            },
          )
      }
      _y() {
        if (this._h) return
        this._x()
        if (this.getAttribute('data-cordis-server') === '1') {
          this._s()
          return
        }
        const e = this,
          n = e.getAttribute('data-cordis-island'),
          r = window.$cordisIslands,
          fn = n && r && Object.prototype.hasOwnProperty.call(r, n) && r[n]
        if (typeof fn === 'function') {
          deq(e)
          if (!e.isConnected) return
          e._h = 1
          const g = (e._g = (e._g || 0) + 1)
          const reg = function (cb) {
            if (typeof cb !== 'function') return
            if (!e.isConnected || e._g !== g) {
              try {
                cb()
              } catch (_) {}
              return
            }
            ;(e._u || (e._u = [])).push(cb)
          }
          try {
            const p = e.getAttribute('data-cordis-props')
            let b
            if (p) {
              const s = atob(p)
              b = new Uint8Array(s.length)
              for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i)
            } else b = new Uint8Array(0)
            const res = fn(e, b, {
              client: e.getAttribute('data-cordis-client'),
              media: e.getAttribute('data-cordis-media'),
              only: e.getAttribute('data-cordis-only'),
              margin: e.getAttribute('data-cordis-margin'),
              events: e.getAttribute('data-cordis-events'),
              deferred: window.$cordisData,
              onUnmount: reg,
            })
            if (res && typeof res.then === 'function') {
              res.then(
                function (cl) {
                  if (!e.isConnected || e._g !== g) {
                    if (typeof cl === 'function') {
                      try {
                        cl()
                      } catch (_) {}
                    }
                    return
                  }
                  if (typeof cl === 'function') reg(cl)
                  e._f(n)
                },
                function (err) {
                  if (!e.isConnected || e._g !== g) return
                  e._e(n, err)
                },
              )
            } else {
              if (!e.isConnected || e._g !== g) {
                if (typeof res === 'function') {
                  try {
                    res()
                  } catch (_) {}
                }
                return
              }
              if (typeof res === 'function') reg(res)
              e._f(n)
            }
          } catch (err) {
            if (e.isConnected && e._g === g) e._e(n, err)
            else e._m()
          }
        } else if (n && e.isConnected) {
          enq(n, e)
          const u = e.getAttribute('data-cordis-url')
          if (u && e._l !== u) {
            if (!so(u, false)) {
              deq(e)
              e._e(n, new Error('Blocked island module URL: ' + u))
              return
            }
            const g = e._g || 0
            e._l = u
            let pr = im[u]
            if (!pr) {
              pr = im[u] = import(u).catch(function (err) {
                delete im[u]
                throw err
              })
            }
            pr.then(
              function (m) {
                if ((e._g || 0) !== g) return
                e._l = null
                if (e._h || !e.isConnected) return
                const h =
                  m &&
                  (Object.prototype.hasOwnProperty.call(m, n) && typeof m[n] === 'function'
                    ? m[n]
                    : typeof m.default === 'function'
                      ? m.default
                      : null)
                if (h) {
                  window.$cordisRegisterIsland(n, h)
                  if (!e._h && e.isConnected) e._y()
                } else {
                  deq(e)
                  e._e(n, new Error('Missing island handler: ' + n))
                }
              },
              function (err) {
                if ((e._g || 0) !== g) return
                e._l = null
                if (e._h || !e.isConnected) return
                deq(e)
                e._e(n, err)
              },
            )
          }
        }
      }
    }
    customElements.define('cordis-island', C)
  })()
}
