use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use cordis_core::encode_hex_lower;
use cordis_core::integrity::{Blake3Hash, blake3_hash};
use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie};
use cordis_server::sse::SseEvent;
use futures_util::stream;
use ntex::util::Bytes;
use ntex::web;
use tokio::sync::broadcast::error::RecvError;
use url::{Host, Url};

use super::watcher::{WasmHmr, now_ms};
use super::{
    HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, POSTCARD_CONTENT_TYPE, ReloadEvent,
    SSE_CONTENT_TYPE, decode_postcard, encode_postcard,
};

pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";
pub const HMR_EVENTS_ROUTE: &str = "/hmr/events";
pub const HMR_CLIENT_ROUTE: &str = "/hmr/client.js";
pub const HMR_SESSION_COOKIE_NAME: &str = "cordis_hmr_session";
pub const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";

pub const fn loopback_bind_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[derive(Clone)]
pub struct HmrHttpControl {
    hmr: WasmHmr,
    auth_token: Arc<str>,
    auth_digest: Blake3Hash,
}

impl HmrHttpControl {
    pub fn new(hmr: WasmHmr) -> Self {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("OS CSPRNG failed");
        Self::with_token(hmr, encode_hex_lower(&bytes))
    }

    pub fn with_token(hmr: WasmHmr, token: impl Into<String>) -> Self {
        let token = token.into();
        let auth_digest = blake3_hash(token.as_bytes());
        Self {
            hmr,
            auth_token: Arc::from(token),
            auth_digest,
        }
    }

    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }

    pub async fn handle_ntex_request(
        &self,
        req: &web::HttpRequest,
        body: Bytes,
    ) -> web::HttpResponse {
        if !is_valid_loopback_request(req) {
            return web::HttpResponse::Forbidden().body("forbidden");
        }
        match (req.method().as_str(), req.path()) {
            ("GET" | "HEAD", HMR_CLIENT_ROUTE) => {
                self.handle_client_js(req, req.method() == "HEAD")
            }
            ("GET", HMR_EVENTS_ROUTE) if self.has_bearer(req) || self.has_cookie(req) => {
                self.handle_events(req)
            }
            ("POST", HMR_RELOAD_ROUTE) if self.has_bearer(req) => {
                self.handle_reload(req, body).await
            }
            _ if !self.has_bearer(req) => web::HttpResponse::Unauthorized().body("unauthorized"),
            _ => web::HttpResponse::NotFound().body("not found"),
        }
    }

    fn verify(&self, tok: &str) -> bool {
        !self.auth_token.is_empty()
            && !tok.is_empty()
            && self.auth_digest == blake3_hash(tok.as_bytes())
    }

    fn has_bearer(&self, req: &web::HttpRequest) -> bool {
        single_hdr(req, "authorization", 4096).is_some_and(|raw| {
            let s = raw.trim();
            s.len() >= 7
                && s.is_char_boundary(7)
                && s[..7].eq_ignore_ascii_case("bearer ")
                && self.verify(s[7..].trim_start())
        })
    }

    fn has_cookie(&self, req: &web::HttpRequest) -> bool {
        let (mut bytes, mut pairs) = (0usize, 0usize);
        for v in req.headers().get_all("cookie") {
            bytes += v.as_bytes().len();
            let Some(raw) = (bytes <= 4096).then(|| v.to_str().ok()).flatten() else {
                return false;
            };
            for (k, val) in raw.split(';').filter_map(|s| s.split_once('=')) {
                pairs += 1;
                if pairs > 64 {
                    return false;
                }
                if k.trim() == HMR_SESSION_COOKIE_NAME {
                    return self.verify(val.trim().trim_matches('"'));
                }
            }
        }
        false
    }

    fn handle_client_js(&self, req: &web::HttpRequest, head: bool) -> web::HttpResponse {
        if self.auth_token.is_empty() {
            return web::HttpResponse::Unauthorized().body("unauthorized");
        }
        let opts = CookieOptions::new()
            .with_path(HMR_EVENTS_ROUTE)
            .with_same_site(SameSite::Strict);
        let Ok(cookie) = format_set_cookie(HMR_SESSION_COOKIE_NAME, &self.auth_token, &opts) else {
            return web::HttpResponse::InternalServerError().body("invalid cookie");
        };
        let mut r = if head {
            web::HttpResponse::NoContent()
        } else {
            web::HttpResponse::Ok()
        };
        r.set_header("cache-control", "no-store")
            .set_header("set-cookie", cookie);
        if head {
            apply_cors(&mut r, req);
            return r.build();
        }
        r.set_header("content-type", JS_CONTENT_TYPE)
            .body(HMR_CLIENT_JS)
    }

    async fn handle_reload(&self, req: &web::HttpRequest, body: Bytes) -> web::HttpResponse {
        let ct_ok = single_hdr(req, "content-type", 256)
            .and_then(|r| r.split(';').next())
            .is_some_and(|m| m.trim().eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE));
        if !ct_ok {
            return web::HttpResponse::UnsupportedMediaType()
                .body("requires application/x-postcard");
        }
        let parsed = if body.is_empty() {
            HmrReloadRequest::default()
        } else {
            match decode_postcard::<HmrReloadRequest>(&body) {
                Ok(v) => v,
                Err(e) => return web::HttpResponse::BadRequest().body(e.to_string()),
            }
        };
        let results = self.hmr.reload_paths(&parsed.paths).await;
        web::HttpResponse::Ok()
            .set_header("content-type", POSTCARD_CONTENT_TYPE)
            .body(encode_postcard(&HmrReloadResponse { results }).unwrap_or_default())
    }

    fn handle_events(&self, req: &web::HttpRequest) -> web::HttpResponse {
        let (rx, seq) = (self.hmr.subscribe(), self.hmr.latest_seq());
        let body = stream::unfold((true, rx, seq), |(first, mut rx, mut s)| async move {
            let mk = |seq, event| HmrEventEnvelope {
                seq,
                timestamp_ms: now_ms(),
                event,
            };
            let env = if first {
                mk(s, ReloadEvent::Connected { latest_seq: s })
            } else {
                match rx.recv().await {
                    Ok(env) => {
                        s = env.seq;
                        env
                    }
                    Err(RecvError::Lagged(n)) => mk(
                        s,
                        ReloadEvent::FullReload {
                            reason: format!("lagged {n}"),
                        },
                    ),
                    Err(RecvError::Closed) => return None,
                }
            };
            Some((
                Ok::<Bytes, std::io::Error>(encode_sse(&env)),
                (false, rx, s),
            ))
        });
        let mut resp = web::HttpResponse::Ok();
        resp.set_header("content-type", SSE_CONTENT_TYPE)
            .set_header("cache-control", "no-cache");
        apply_cors(&mut resp, req);
        resp.streaming(Box::pin(body))
    }

    pub fn configure_ntex(self, cfg: &mut web::ServiceConfig) {
        for (path, route) in [
            (HMR_CLIENT_ROUTE, web::get()),
            (HMR_CLIENT_ROUTE, web::head()),
            (HMR_EVENTS_ROUTE, web::get()),
            (HMR_RELOAD_ROUTE, web::post()),
        ] {
            let c = self.clone();
            cfg.route(
                path,
                route.to(move |req: web::HttpRequest, body: Bytes| {
                    let c = c.clone();
                    async move { c.handle_ntex_request(&req, body).await }
                }),
            );
        }
    }
}

fn apply_cors(resp: &mut web::HttpResponseBuilder, req: &web::HttpRequest) {
    if let Some(o) = single_hdr(req, "origin", 128)
        .map(str::trim)
        .filter(|o| is_loopback(o, false))
    {
        resp.set_header("access-control-allow-origin", o)
            .set_header("access-control-allow-credentials", "true")
            .set_header("vary", "Origin");
    }
}

fn is_valid_loopback_request(req: &web::HttpRequest) -> bool {
    if !single_hdr(req, "host", 128).is_some_and(|h| {
        let h = h.trim();
        !h.is_empty()
            && !h.contains(['/', '?', '#', '@', '\\'])
            && is_loopback(&format!("http://{h}"), false)
    }) {
        return false;
    }
    let allow_ss = matches!(
        (req.method().as_str(), req.path()),
        ("GET" | "HEAD", HMR_CLIENT_ROUTE) | ("GET", HMR_EVENTS_ROUTE)
    );
    let mut saw_ss = false;
    let mut sfs_count = 0usize;
    for v in req.headers().get_all("sec-fetch-site") {
        sfs_count += 1;
        if sfs_count > 1 {
            return false;
        }
        let Some(t) = (v.as_bytes().len() <= 32)
            .then(|| v.to_str().ok())
            .flatten()
        else {
            return false;
        };
        match t.trim().to_ascii_lowercase().as_str() {
            "same-origin" | "none" => {}
            "same-site" if allow_ss => saw_ss = true,
            _ => return false,
        }
    }
    let hdr_ok = [("origin", 128, false), ("referer", 2048, true)]
        .into_iter()
        .all(|(n, max, ap)| {
            req.headers().get_all(n).all(|v| {
                v.as_bytes().len() <= max && v.to_str().is_ok_and(|s| is_loopback(s.trim(), ap))
            })
        });
    hdr_ok
        && (!saw_ss
            || req.headers().contains_key("origin")
            || req.headers().contains_key("referer"))
}

fn is_loopback(raw: &str, allow_path: bool) -> bool {
    let Some(url) = (!raw.contains('\\'))
        .then(|| Url::parse(raw).ok())
        .flatten()
    else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port() == Some(0)
    {
        return false;
    }
    let after = raw.get(url.scheme().len() + 3..).unwrap_or("");
    if after
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .contains('@')
    {
        return false;
    }
    let ok = match url.host() {
        Some(Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(Ipv4Addr::LOCALHOST)) => after.starts_with("127.0.0.1"),
        Some(Host::Ipv6(Ipv6Addr::LOCALHOST)) => after.starts_with("[::1]"),
        _ => false,
    };
    ok && (allow_path
        || (url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && !raw.ends_with(['/', ':', '?', '#'])))
}

fn single_hdr<'a>(req: &'a web::HttpRequest, name: &str, max: usize) -> Option<&'a str> {
    let mut it = req.headers().get_all(name);
    let v = it.next()?;
    (it.next().is_none() && v.as_bytes().len() <= max)
        .then(|| v.to_str().ok())
        .flatten()
}

fn encode_sse(env: &HmrEventEnvelope) -> Bytes {
    let val = serde_json::to_value(&env.event).unwrap_or_default();
    let ev = val
        .as_object()
        .and_then(|o| o.iter().next().map(|(_, v)| v));
    let data = serde_json::json!({ "seq": env.seq, "timestamp_ms": env.timestamp_ms, "type": env.event.event_type(), "event": ev }).to_string();
    SseEvent::new()
        .id(env.seq.to_string())
        .and_then(|e| e.event(env.event.event_type()))
        .map(|e| Bytes::from(e.data(&data).into_bytes().to_vec()))
        .unwrap_or_default()
}

#[doc(hidden)]
pub const HMR_CLIENT_JS: &str = r##"(function(){"use strict";if(typeof window==="undefined"||typeof document==="undefined"||window.__CORDIS_HMR_CLIENT__)return;var L=new Map(),O=new Map();function on(e,h){if(typeof e!=="string"||!e||typeof h!=="function")return;var b=L.get(e);if(!b){b=new Set();L.set(e,b);}b.add(h);}function off(e,h){if(typeof e!=="string"||!e||typeof h!=="function")return;var b=L.get(e),om=O.get(e);if(b)b.delete(h);if(om){var w=om.get(h);if(w){om.delete(h);if(b)b.delete(w);if(!om.size)O.delete(e);}}if(b&&!b.size)L.delete(e);}function once(e,h){if(typeof e!=="string"||!e||typeof h!=="function")return;var om=O.get(e);if(!om){om=new Map();O.set(e,om);}if(om.has(h))return;function w(d,v){off(e,h);h(d,v);}om.set(h,w);on(e,w);}function emit(e,d,v){var b=L.get(e);if(!b||!b.size)return;for(var s=Array.from(b),i=0;i<s.length;i++)try{s[i](d,v);}catch(err){if(typeof console!=="undefined"&&typeof console.error==="function")console.error("[cordis-hmr]",err);}}window.__CORDIS_HMR_CLIENT__=Object.freeze({on:on,off:off,once:once});var OT="cordis-error-overlay",ST="cordis-hmr-status",ss=document.currentScript&&typeof document.currentScript.src==="string"?document.currentScript.src:"";function rr(p){if(!ss||typeof URL==="undefined")return p;try{var r=new URL(p,ss);return typeof window.location!=="undefined"&&r.origin===window.location.origin?p:r.toString();}catch(_){return p;}}var EU=rr("/hmr/events"),CU=rr("/hmr/client.js"),SCSS=":host{all:initial;position:fixed;right:16px;bottom:16px;z-index:2147483646;pointer-events:none;font-family:ui-monospace,monospace}.pill{display:inline-flex;align-items:center;gap:8px;padding:7px 12px;border-radius:9999px;background:rgba(20,23,31,.92);border:1px solid #303646;color:#e5e7eb;font-size:12px}.dot{width:8px;height:8px;border-radius:50%;background:#f59e0b}",OCSS=":host{all:initial;position:fixed;inset:0;z-index:2147483647;display:flex;align-items:flex-start;justify-content:center;padding:40px 20px;box-sizing:border-box;background:rgba(10,12,16,.78);font-family:ui-monospace,monospace;color:#f3f4f6;overflow:auto}.panel{width:100%;max-width:820px;background:#14171f;border:1px solid #303646;border-top:4px solid #ef4444;border-radius:10px;overflow:hidden}.header{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 18px;background:#1b1f2a;border-bottom:1px solid #2a3040}.badge{padding:3px 8px;border-radius:4px;background:rgba(239,68,68,.18);border:1px solid rgba(239,68,68,.45);color:#fca5a5;font-size:11px;font-weight:700;text-transform:uppercase}.title{margin:0;font-size:14px;font-weight:700;color:#fff}.dismiss{border:1px solid #3a4256;background:#232836;color:#e5e7eb;border-radius:6px;padding:6px 12px;font:inherit;font-size:12px;cursor:pointer}.body{padding:18px}.message{margin:0;padding:14px;border-radius:6px;background:#0d1017;border:1px solid #262c3a;color:#fecaca;font-size:13px;white-space:pre-wrap;word-break:break-word}";function el(t,c,x){var n=document.createElement(t);if(c)n.className=c;if(x!==undefined)n.textContent=x;return n;}function clr(n){while(n.firstChild)n.removeChild(n.firstChild);}if(typeof customElements!=="undefined"&&!customElements.get(OT)){class E extends HTMLElement{constructor(){super();this._s=this.attachShadow({mode:"open"});this._k=function(e){if(e&&e.key==="Escape")this.remove();}.bind(this);}connectedCallback(){window.addEventListener("keydown",this._k);}disconnectedCallback(){window.removeEventListener("keydown",this._k);}setError(err){var r=this._s;clr(r);r.appendChild(el("style","",OCSS));var p=el("div","panel"),h=el("div","header"),ph=err&&err.phase||"error",nm=err&&err.plugin_name||"unknown";p.setAttribute("role","alertdialog");h.appendChild(el("span","badge",ph));h.appendChild(el("h2","title","HMR Reload Failed: "+nm));var b=el("button","dismiss","Dismiss (Esc)"),s=this;b.type="button";b.addEventListener("click",function(){s.remove();});h.appendChild(b);p.appendChild(h);var bd=el("div","body");bd.appendChild(el("pre","message",err&&err.message||"Hot reload failed."));p.appendChild(bd);r.appendChild(p);}}customElements.define(OT,E);}if(typeof customElements!=="undefined"&&!customElements.get(ST)){class S extends HTMLElement{constructor(){super();this._s=this.attachShadow({mode:"open"});}setStatus(t){var r=this._s;clr(r);r.appendChild(el("style","",SCSS));var p=el("div","pill");p.setAttribute("role","status");p.appendChild(el("span","dot"));p.appendChild(el("span","",t));r.appendChild(p);}}customElements.define(ST,S);}function mount(t,f,a){var ex=document.querySelector(t),n=ex||document.createElement(t);if(typeof n[f]==="function")n[f](a);if(!ex){var p=document.body||document.documentElement;if(p)p.appendChild(n);}}function rm(t){var ex=document.querySelector(t);if(ex)ex.remove();}function pj(raw){try{return JSON.parse(raw);}catch(_){return null;}}function bh(){return window.location&&typeof window.location.href==="string"?window.location.href:"http://localhost/";}function ncss(raw){if(typeof raw!=="string")return"";var s=raw.trim().split("\\").join("/");if(!s)return"";if(typeof URL!=="undefined"){try{return new URL(s,bh()).pathname;}catch(_){}}var h=s.indexOf("#");if(h!==-1)s=s.slice(0,h);var q=s.indexOf("?");if(q!==-1)s=s.slice(0,q);return s.charAt(0)==="/"?s:"/"+s;}function bust(raw,ts){var st=String(ts);if(typeof URL!=="undefined"){try{var u=new URL(raw,bh());u.searchParams.set("t",st);return u.href;}catch(_){}}var h=raw.indexOf("#"),hs=h!==-1?raw.slice(h):"",bs=h!==-1?raw.slice(0,h):raw;return bs+(bs.indexOf("?")===-1?"?":"&")+"t="+encodeURIComponent(st)+hs;}function swapCss(href,ts){var t=ncss(href);if(!t||typeof document.querySelectorAll!=="function")return 0;var ls=document.querySelectorAll('link[rel="stylesheet"]'),m=0;for(var i=0;i<ls.length;i++){var l=ls[i];if(l.dataset&&l.dataset.cordisHmrPending==="1")continue;var raw=typeof l.getAttribute==="function"?l.getAttribute("href"):l.href;if(!raw||ncss(raw)!==t||!l.parentNode)continue;var nx=l.cloneNode(false);if(nx.dataset)nx.dataset.cordisHmrPending="1";nx.href=bust(raw,ts);(function(o,n){var d=false;n.onload=function(){if(d)return;d=true;if(n.dataset)delete n.dataset.cordisHmrPending;if(o.parentNode)o.parentNode.removeChild(o);};n.onerror=function(){if(d)return;d=true;if(n.parentNode)n.parentNode.removeChild(n);};})(l,nx);l.parentNode.insertBefore(nx,l.nextSibling);m++;}return m;}if(typeof EventSource==="undefined")return;var ae=new Map(),cs=null,rt=null,rd=250,rc=false;function refresh(){if(typeof fetch!=="function"){rc=false;connect();return;}fetch(CU,{method:"HEAD",credentials:"include",cache:"no-store"}).then(function(r){rc=false;if(r&&(r.ok||r.status===204))connect();else sched();}).catch(function(){rc=false;sched();});}function sched(){if(rc)return;rc=true;if(cs){cs.close();cs=null;}mount(ST,"setStatus","HMR reconnecting...");var d=rd;rd=Math.min(rd*2,5000);if(rt!==null)clearTimeout(rt);rt=setTimeout(function(){rt=null;refresh();},d);}function connect(){if(cs)cs.close();var src=new EventSource(EU,{withCredentials:true});cs=src;src.onerror=function(){if(cs===src)sched();};src.addEventListener("connected",function(e){rd=250;rm(ST);var p=pj(e.data);if(p)emit("connected",p.event,p);});src.addEventListener("failed",function(e){var p=pj(e.data);if(!p||!p.event)return;var err=p.event.error||p.event;ae.set(p.event.path||err.plugin_name||"_",err);mount(OT,"setError",err);emit("failed",p.event,p);});src.addEventListener("reloaded",function(e){var p=pj(e.data);if(!p)return;if(p.event&&p.event.path)ae.delete(p.event.path);if(!ae.size)rm(OT);else mount(OT,"setError",ae.values().next().value);emit("reloaded",p.event,p);});src.addEventListener("skipped",function(e){var p=pj(e.data);if(p)emit("skipped",p.event,p);});src.addEventListener("full-reload",function(e){var p=pj(e.data);if(p)emit("full-reload",p.event,p);window.location.reload();});src.addEventListener("custom",function(e){var p=pj(e.data);if(!p||!p.event||!p.event.event)return;var n=p.event.event,d={event:n,payload:p.event.payload||""};emit(n,d,p);if(n!=="custom")emit("custom",d,p);});src.addEventListener("css-update",function(e){var p=pj(e.data);if(!p||!p.event)return;var d=p.event,h=d.href||d.path||"",ts=d.timestamp_ms||p.timestamp_ms||Date.now();if(h)swapCss(h,ts);emit("css-update",d,p);});}connect();})();"##;
