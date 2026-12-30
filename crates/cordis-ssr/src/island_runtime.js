if (!customElements.get('cordis-island')) {
  ;(function () {
    const dp = typeof Document === 'function' && Document.prototype,
      ep = typeof EventTarget === 'function' && EventTarget.prototype,
      rsd = dp && Object.getOwnPropertyDescriptor(dp, 'readyState'),
      rs = rsd && rsd.get ? rsd.get.call(document) : document.readyState,
      ael = ep && ep.addEventListener,
      q = Object.create(null),
      im = Object.create(null)
    function ev(e, t, d) {
      try {
        e.dispatchEvent(new CustomEvent(t, { bubbles: true, detail: d }))
      } catch (_) {}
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
    if (!window.$cordisData) {
      const dd = Object.create(null),
        dp0 = Object.create(null),
        csd = dp && Object.getOwnPropertyDescriptor(dp, 'currentScript'),
        rm = function () {
          const cs = csd && csd.get ? csd.get.call(document) : document.currentScript
          if (cs) cs.remove()
        }
      window.$cordisD = function (k, v, bin) {
        let val
        try {
          if (bin) {
            const s = atob(v)
            val = new Uint8Array(s.length)
            for (let i = 0; i < s.length; i++) val[i] = s.charCodeAt(i)
          } else {
            val = JSON.parse(v)
          }
        } catch (err) {
          dd[k] = { s: 2, e: err }
          const e = dp0[k]
          if (e) {
            delete dp0[k]
            e.j(err)
          }
          rm()
          return
        }
        dd[k] = { s: 1, v: val }
        const e = dp0[k]
        if (e) {
          delete dp0[k]
          e.r(val)
        }
        rm()
      }
      window.$cordisDE = function (k, msg) {
        const err = new Error(msg)
        dd[k] = { s: 2, e: err }
        const e = dp0[k]
        if (e) {
          delete dp0[k]
          e.j(err)
        }
        rm()
      }
      window.$cordisData = function (k) {
        const hit = dd[k]
        if (hit) return hit.s === 1 ? Promise.resolve(hit.v) : Promise.reject(hit.e)
        const wait = dp0[k]
        if (wait) return wait.p
        let r, j
        const pr = new Promise(function (resolve, reject) {
          r = resolve
          j = reject
        })
        dp0[k] = { p: pr, r, j }
        return pr
      }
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
        this._x()
        deq(this)
        const t = this,
          c = t.getAttribute('data-cordis-client') || 'load'
        if (c === 'idle') {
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
          } else t._y()
        } else if (c === 'media') {
          const mq = t.getAttribute('data-cordis-media')
          if (mq && window.matchMedia) {
            const m = matchMedia(mq)
            if (m.matches) t._y()
            else {
              const f = function (e) {
                if (e.matches) t._y()
              }
              m.addEventListener('change', f)
              t._c = function () {
                m.removeEventListener('change', f)
              }
            }
          } else t._y()
        } else t._y()
      }
      disconnectedCallback() {
        this._x()
        deq(this)
        this._l = null
      }
      _x() {
        if (this._c) {
          this._c()
          this._c = null
        }
      }
      _y() {
        if (this._h) return
        this._x()
        const e = this,
          n = e.getAttribute('data-cordis-island'),
          r = window.$cordisIslands,
          fn = n && r && Object.prototype.hasOwnProperty.call(r, n) && r[n]
        if (typeof fn === 'function') {
          deq(e)
          if (!e.isConnected) return
          e._h = 1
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
              deferred: window.$cordisData,
            })
            if (res && typeof res.then === 'function') {
              res.then(
                function () {
                  ev(e, 'cordis:hydrate', { name: n })
                },
                function (err) {
                  ev(e, 'cordis:hydrate-error', { name: n, error: err })
                },
              )
            } else ev(e, 'cordis:hydrate', { name: n })
          } catch (err) {
            ev(e, 'cordis:hydrate-error', { name: n, error: err })
          }
        } else if (n && e.isConnected) {
          enq(n, e)
          const u = e.getAttribute('data-cordis-url')
          if (u && e._l !== u) {
            const lo = typeof location === 'object' && location && location.origin
            let ok = false
            if (lo && lo !== 'null' && u.indexOf('\\') < 0) {
              try {
                ok = new URL(u, lo).origin === lo
              } catch (_) {}
            }
            if (!ok) {
              deq(e)
              ev(e, 'cordis:hydrate-error', {
                name: n,
                error: new Error('Blocked island module URL: ' + u),
              })
              return
            }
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
                  ev(e, 'cordis:hydrate-error', {
                    name: n,
                    error: new Error('Missing island handler: ' + n),
                  })
                }
              },
              function (err) {
                e._l = null
                if (e._h || !e.isConnected) return
                deq(e)
                ev(e, 'cordis:hydrate-error', { name: n, error: err })
              },
            )
          }
        }
      }
    }
    customElements.define('cordis-island', C)
  })()
}
;(function () {
  const dp = typeof Document === 'function' && Document.prototype,
    d = dp && Object.getOwnPropertyDescriptor(dp, 'currentScript'),
    cs = d && d.get ? d.get.call(document) : document.currentScript
  if (cs) cs.remove()
})()
