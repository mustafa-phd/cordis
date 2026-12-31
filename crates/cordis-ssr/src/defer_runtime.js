;(function () {
  const dp = typeof Document === 'function' && Document.prototype,
    csd = dp && Object.getOwnPropertyDescriptor(dp, 'currentScript'),
    rm = function () {
      const cs = csd && csd.get ? csd.get.call(document) : document.currentScript
      if (cs) cs.remove()
    }
  if (!window.$cordisData) {
    const d = Object.create(null),
      p = Object.create(null)
    function dec(b64) {
      const s = atob(b64),
        b = new Uint8Array(s.length)
      for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i)
      return b
    }
    window.$cordisD = function (k, v, bin) {
      let val
      try {
        val = bin ? dec(v) : JSON.parse(v)
      } catch (err) {
        d[k] = { s: 2, e: err }
        const e = p[k]
        if (e) {
          delete p[k]
          e.j(err)
        }
        rm()
        return
      }
      d[k] = { s: 1, v: val }
      const e = p[k]
      if (e) {
        delete p[k]
        e.r(val)
      }
      rm()
    }
    window.$cordisDE = function (k, msg, dg) {
      const err = new Error(msg)
      if (dg != null) err.digest = dg
      d[k] = { s: 2, e: err }
      const e = p[k]
      if (e) {
        delete p[k]
        e.j(err)
      }
      rm()
    }
    window.$cordisData = function (k) {
      const hit = d[k]
      if (hit) return hit.s === 1 ? Promise.resolve(hit.v) : Promise.reject(hit.e)
      const wait = p[k]
      if (wait) return wait.p
      let r, j
      const pr = new Promise(function (resolve, reject) {
        r = resolve
        j = reject
      })
      p[k] = { p: pr, r, j }
      return pr
    }
  }
  rm()
})()
