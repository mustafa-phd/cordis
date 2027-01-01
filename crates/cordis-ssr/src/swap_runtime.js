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
    lc = (s) => s.toLowerCase(),
    po = 'reset,base,low,default,medium,components,utilities,,overrides,high'.split(','),
    rk = (p) => ((p = po.indexOf(p)) < 0 ? 7 : p),
    cp = (a, b) => rk(a) - rk(b) || (a < b ? -1 : a > b ? 1 : 0),
    nx = (e) => (e.nextSibling !== undefined ? e.nextSibling : e.nextElementSibling || null),
    ib = (hd, n, r) =>
      r && r.parentNode === hd && hd.insertBefore ? hd.insertBefore(n, r) : hd.appendChild(n),
    pr = (e) => {
      const s =
        e.tagName === 'STYLE' || (e.tagName === 'LINK' && lc(ga(e, 'rel') || '') === 'stylesheet')
          ? (ga(e, 'data-cordis-p') ?? ga(e, 'precedence') ?? '').trim()
          : ''
      if (!s || s.length > 64) return ''
      for (let i = s.length, c, d; i--;) {
        c = s.charCodeAt(i)
        d = c | 32
        if (!((c > 47 && c < 58) || (d > 96 && d < 123) || c === 45 || c === 95)) return ''
      }
      return lc(s)
    },
    ps = Object.create(null)
  let hk, bk
  function wt(n, y) {
    const m =
      n.tagName === 'LINK' &&
      lc(ga(n, 'rel') || '') === 'stylesheet' &&
      !n.sheet &&
      !n.disabled &&
      !n.hasAttribute?.('disabled') &&
      typeof n.addEventListener === 'function'
        ? ga(n, 'media') || ''
        : null
    if (
      m === null ||
      (m && m !== 'all' && typeof matchMedia === 'function' && !matchMedia(m).matches)
    ) {
      return null
    }
    let p = ps[y]
    if (!p) {
      const c = []
      p = ps[y] = (f) => c.push(f)
      const d = () => {
        if (ps[y] !== p) return
        delete ps[y]
        n.removeEventListener?.('load', d)
        n.removeEventListener?.('error', d)
        for (const f of c) f()
      }
      n.addEventListener('load', d, { once: true })
      n.addEventListener('error', d, { once: true })
    }
    return p
  }
  function k(e) {
    const n = e.tagName
    let a, r, u, t
    if (n === 'TITLE') return 't'
    if (n === 'STYLE') {
      a = ga(e, 'data-cordis-sk') || ga(e, 'href')
      return a ? 's:' + a : ''
    }
    if (n === 'META') {
      if (e.hasAttribute('charset')) return 'mc'
      for (t of ['name', 'property', 'http-equiv']) {
        if ((a = ga(e, t)) != null) return 'm' + t[0] + ':' + lc(a)
      }
    }
    if (n === 'LINK') {
      r = lc(ga(e, 'rel') || '')
      if (r === 'canonical') return 'lc'
      if ((u = ga(e, 'href')) != null) {
        if (r === 'stylesheet' || r === 'modulepreload' || r === 'dns-prefetch') {
          return 'e:' + r[0] + ':' + u
        }
        if (r === 'preload' || r === 'preconnect') {
          t = ga(e, r[3] === 'l' ? 'as' : 'crossorigin')
          return 'e:' + r[3] + ':' + (t == null ? '0' : '1' + lc(t)) + '\x00' + u
        }
      }
    }
    if (n === 'SCRIPT' && (u = ga(e, 'src'))) {
      return 'j:' + (lc((ga(e, 'type') || '').trim()) === 'module' ? 'm:' : 's:') + u
    }
    return ''
  }
  function mh(h, w) {
    const hd = gH()
    let c, y, n, p, q, r, b, e, g
    if (!hd) return
    const ok = (x) => x[0].parentNode === hd && x[1].parentNode === hd,
      sb = () => {
        bk = Object.create(null)
        for (c = hd.firstElementChild; c; c = c.nextElementSibling) {
          if ((e = pr(c))) bk[e] ? (bk[e][1] = c) : (bk[e] = [c, c])
        }
      },
      aw = (f) => {
        if (f && w && !w.includes(f)) w.push(f)
      }
    if (!hk) {
      hk = Object.create(null)
      for (c = hd.firstElementChild; c; c = c.nextElementSibling) if ((y = k(c))) hk[y] = c
      sb()
    }
    while ((n = h.content.firstChild)) {
      if (n.nodeType === 1) {
        g = null
        if ((y = k(n))) {
          if (hk[y] && hk[y].parentNode) {
            aw(ps[y])
            n.remove()
            continue
          }
          hk[y] = n
          g = wt(n, y)
        }
        if ((p = pr(n))) {
          let d = 0
          for (let t = 2; t--;) {
            if ((e = bk[p])) {
              if (!ok(e)) {
                sb()
                continue
              }
              ib(hd, n, nx(e[1]))
              e[1] = n
              d = 1
              break
            }
            q = r = ''
            for (b in bk) {
              if (!ok(bk[b])) {
                sb()
                q = 0
                break
              }
              cp(b, p) < 0 ? (!q || cp(b, q) > 0) && (q = b) : (!r || cp(b, r) < 0) && (r = b)
            }
            if (q !== 0) {
              ib(hd, n, q ? nx(bk[q][1]) : r ? bk[r][0] : null)
              bk[p] = [n, n]
              d = 1
              break
            }
          }
          if (!d) hd.appendChild(n)
          if (g && ps[y] === g) aw(g)
          continue
        }
        hd.appendChild(n)
        if (g && ps[y] === g) aw(g)
        continue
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
  return (i, p = '') => {
    const x = p + i,
      h = byId('cordis-head-' + x),
      w = []
    h && mh(h, w)
    ma('cordis-ha-' + x, gD())
    ma('cordis-ba-' + x, gB())
    const t = byId('cordis-c-' + x),
      s = byId('cordis-s-' + x)
    if (t && s) {
      const sw = () => {
        const tc = t.content,
          end = '/cordis-s-' + x,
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
            const st = lr.style
            st.position = 'absolute'
            st.width = '1px'
            st.height = '1px'
            st.overflow = 'hidden'
            st.clipPath = 'inset(50%)'
            st.whiteSpace = 'nowrap'
            bd.appendChild(lr)
          }
          lr.textContent = ''
          setTimeout(() => {
            lr.textContent = 'Content updated'
          }, 0)
        }
      }
      if (w.length) {
        let rem = w.length,
          ran = 0,
          tm = 0
        const go = () => {
            if (!ran) {
              ran = 1
              clearTimeout(tm)
              sw()
            }
          },
          st = () => {
            if (--rem <= 0) go()
          }
        tm = setTimeout(go, 5000)
        if (!ran) for (const fn of w) fn(st)
      } else sw()
    }
    gC()?.remove()
  }
})()
