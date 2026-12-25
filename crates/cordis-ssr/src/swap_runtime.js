window.$cordisRC = (() => {
  const dp = typeof Document === 'function' && Document.prototype,
    ge = dp && dp.getElementById,
    ce = dp && dp.createElement,
    pg = (p) => {
      const d = dp && Object.getOwnPropertyDescriptor(dp, p)
      return d && d.get ? () => d.get.call(document) : () => document[p]
    },
    gD = pg('documentElement'),
    gH = pg('head'),
    gB = pg('body'),
    gA = pg('activeElement'),
    gC = pg('currentScript'),
    byId = (i) => (ge ? ge.call(document, i) : document.getElementById(i)),
    mk = (t) => (ce ? ce.call(document, t) : document.createElement(t)),
    ga = (e, a) => e.getAttribute(a),
    sa = (e, a, v) => e.setAttribute(a, v),
    lc = (s) => s.toLowerCase()
  let hk
  function k(e) {
    const n = e.tagName
    let a, r, u, t
    if (n === 'TITLE') return 't'
    if (n === 'META') {
      if (e.hasAttribute('charset')) return 'mc'
      if ((a = ga(e, 'name')) != null) return 'mn:' + lc(a)
      if ((a = ga(e, 'property')) != null) return 'mp:' + lc(a)
      if ((a = ga(e, 'http-equiv')) != null) return 'mh:' + lc(a)
    }
    if (n === 'LINK') {
      r = lc(ga(e, 'rel') || '')
      if (r === 'canonical') return 'lc'
      if ((u = ga(e, 'href')) != null) {
        if (r === 'stylesheet' || r === 'modulepreload') return 'e:' + r[0] + ':' + u
        if (r === 'preload') {
          return 'e:p:' + ((t = ga(e, 'as')) == null ? '0' : '1' + lc(t)) + '\x00' + u
        }
      }
    }
    return ''
  }
  function mh(h) {
    const hd = gH()
    let c, y, n, ex
    if (!hd) return
    if (!hk) {
      hk = Object.create(null)
      for (c = hd.firstElementChild; c; c = c.nextElementSibling) if ((y = k(c))) hk[y] = c
    }
    while ((n = h.content.firstChild)) {
      if (n.nodeType === 1 && (y = k(n))) {
        if (y.slice(0, 2) === 'e:' && hk[y]) {
          n.remove()
          continue
        }
        if ((ex = hk[y]) && ex.parentNode) {
          ex.replaceWith(n)
          hk[y] = n
          continue
        }
        hk[y] = n
      }
      hd.appendChild(n)
    }
    h.remove()
  }
  function ma(i, el) {
    const t = byId(i),
      s = t?.content?.firstElementChild
    if (s && el) {
      for (const a of s.attributes) {
        if (a.name === 'class') {
          if (a.value) {
            const c = ga(el, 'class')
            sa(el, 'class', c ? c + ' ' + a.value : a.value)
          }
        } else sa(el, a.name, a.value)
      }
    }
    t?.remove()
  }
  gC()?.remove()
  return (i) => {
    const h = byId('cordis-head-' + i)
    h && mh(h)
    ma('cordis-ha-' + i, gD())
    ma('cordis-ba-' + i, gB())
    const t = byId('cordis-c-' + i),
      s = byId('cordis-s-' + i)
    if (t && s) {
      const tc = t.content,
        end = '/cordis-s-' + i,
        a = gA()
      let f = 0,
        n = s.nextSibling,
        nx
      while (n) {
        if (n.nodeType === 8 && n.nodeValue === end) {
          n.remove()
          break
        }
        if (a && (n === a || n.contains?.(a))) f = 1
        nx = n.nextSibling
        n.remove()
        n = nx
      }
      const al = !!tc.querySelector('[role="alert"]')
      let e,
        fb = 0
      if (
        f &&
        !(e = tc.querySelector(
          'a[href],button:not([disabled]),input:not([disabled]):not([type="hidden"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])',
        ))
      ) {
        e = tc.firstElementChild
        fb = 1
      }
      s.replaceWith(t.content)
      t.remove()
      if (e) {
        if (fb) e.setAttribute('tabindex', '-1')
        e.focus?.({ preventScroll: true })
      }
      const bd = gB()
      if (!al && bd) {
        let lr = byId('cordis-live')
        if (!lr) {
          lr = mk('div')
          lr.id = 'cordis-live'
          sa(lr, 'role', 'status')
          sa(lr, 'aria-live', 'polite')
          sa(lr, 'aria-atomic', 'true')
          lr.style.cssText =
            'position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap'
          bd.appendChild(lr)
        }
        lr.textContent = ''
        setTimeout(() => {
          lr.textContent = 'Content updated'
        }, 0)
      }
    }
    gC()?.remove()
  }
})()
