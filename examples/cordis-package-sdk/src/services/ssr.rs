//! Typed `postcard` client for the `ssr` host service.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use super::SERVICE_SSR;
#[cfg(feature = "runtime")]
use crate::codec::GuestError;
#[cfg(feature = "runtime")]
use crate::runtime::call_service;

/// Escaped head element contributed by a WASM plugin (wire-compatible with `cordis_ssr::HeadElement`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeadElement {
    /// `<meta name="..." content="...">`
    Meta {
        /// Meta `name` attribute.
        name: String,
        /// Meta `content` attribute.
        content: String,
    },
    /// `<link rel="..." href="...">`
    Link {
        /// Link `rel` attribute.
        rel: String,
        /// Link `href` attribute.
        href: String,
    },
    /// `<style>...</style>` CSS text.
    Style(String),
}

/// Fragment body payload returned by SSR fragment renderers (wire-compatible with `cordis_ssr::FragmentBody`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FragmentBody {
    /// Plain text to be HTML-escaped by the host.
    Text(String),
    /// Pre-escaped HTML markup.
    Markup(String),
    /// Render error message.
    Error(String),
}

/// Deferred SSR fragment request envelope (wire-compatible with `cordis_ssr::FragmentRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentRequest {
    /// Suspense slot identifier assigned by the host renderer.
    pub slot_id: u64,
    /// Target WASM plugin name.
    pub plugin: String,
    /// Named fragment entrypoint exported by the plugin.
    pub fragment: String,
    /// Request path being rendered.
    pub path: String,
    /// Opaque binary `postcard`-encoded props payload.
    pub props: Vec<u8>,
}

/// Deferred SSR fragment response envelope (wire-compatible with `cordis_ssr::FragmentResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentResponse {
    /// Matching suspense slot identifier.
    pub slot_id: u64,
    /// Optional head elements contributed by the guest.
    pub head: Vec<HeadElement>,
    /// Fragment body or error.
    pub body: FragmentBody,
}

/// Request to render a named SSR fragment through the host `ssr` service (`ssr::render_fragment`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderFragmentRequest {
    /// Named fragment identifier.
    pub fragment: String,
    /// Request path being rendered.
    pub path: String,
    /// `postcard`-encoded props payload.
    pub props: Vec<u8>,
}

/// Response returned by `ssr::render_fragment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderFragmentResponse {
    /// Head elements emitted while rendering the fragment.
    pub head: Vec<HeadElement>,
    /// Rendered fragment body or error.
    pub body: FragmentBody,
}

/// Request to register a `<head>` rendering hook routed to a guest event (`ssr::register_head_hook`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterHeadHookRequest {
    /// Event name delivered to `lifecycle.on-event` when rendering `<head>`.
    pub event_name: String,
    /// Ordering priority (lower values execute earlier).
    pub priority: i32,
}

/// Response returned by `ssr::register_head_hook`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterHeadHookResponse {
    /// Host-assigned head hook handle ID.
    pub hook_id: u64,
}

/// Request to unregister a previously registered `<head>` hook (`ssr::unregister_head_hook`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterHeadHookRequest {
    /// Hook ID returned by [`register_head_hook`].
    pub hook_id: u64,
}

/// Response returned by `ssr::unregister_head_hook`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterHeadHookResponse {
    /// `true` if the hook existed and was removed.
    pub removed: bool,
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct RenderFragmentRequestRef<'a> {
    pub fragment: &'a str,
    pub path: &'a str,
    pub props: &'a [u8],
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct RegisterHeadHookRequestRef<'a> {
    pub event_name: &'a str,
    pub priority: i32,
}

/// Renders a named SSR fragment with typed `postcard`-encoded `props`.
#[cfg(feature = "runtime")]
pub fn render_fragment<P: Serialize + ?Sized>(
    fragment: &str,
    path: &str,
    props: &P,
) -> Result<RenderFragmentResponse, GuestError> {
    let props_bytes = crate::codec::encode(props)?;
    call_service(
        SERVICE_SSR,
        "render_fragment",
        &RenderFragmentRequestRef {
            fragment,
            path,
            props: &props_bytes,
        },
    )
}

/// Registers a `<head>` rendering hook routed to `event_name` with the given `priority`.
#[cfg(feature = "runtime")]
pub fn register_head_hook(event_name: &str, priority: i32) -> Result<u64, GuestError> {
    let resp: RegisterHeadHookResponse = call_service(
        SERVICE_SSR,
        "register_head_hook",
        &RegisterHeadHookRequestRef {
            event_name,
            priority,
        },
    )?;
    Ok(resp.hook_id)
}

/// Unregisters a previously registered `<head>` rendering hook by ID.
#[cfg(feature = "runtime")]
pub fn unregister_head_hook(hook_id: u64) -> Result<bool, GuestError> {
    let resp: UnregisterHeadHookResponse = call_service(
        SERVICE_SSR,
        "unregister_head_hook",
        &UnregisterHeadHookRequest { hook_id },
    )?;
    Ok(resp.removed)
}

/// Dynamic template prop value wire-compatible via `postcard` with
/// `cordis_template::TemplateValue`.
///
/// Uses `BTreeMap<String, TemplateValue>` for `#![no_std]` + `alloc` compatibility
/// while matching the exact 7-variant enum order of `cordis_template::TemplateValue`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub enum TemplateValue {
    /// Null / absent value.
    #[default]
    Null,
    /// Boolean value.
    Bool(bool),
    /// 64-bit signed integer.
    Int(i64),
    /// 64-bit floating-point number.
    Float(f64),
    /// UTF-8 string.
    String(String),
    /// Ordered list of values.
    List(Vec<TemplateValue>),
    /// Key-value map.
    Map(BTreeMap<String, TemplateValue>),
}

impl From<bool> for TemplateValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<i64> for TemplateValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<i32> for TemplateValue {
    fn from(v: i32) -> Self {
        Self::Int(i64::from(v))
    }
}

impl From<f64> for TemplateValue {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}

impl From<String> for TemplateValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<&str> for TemplateValue {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}

impl From<Vec<TemplateValue>> for TemplateValue {
    fn from(v: Vec<TemplateValue>) -> Self {
        Self::List(v)
    }
}

impl From<BTreeMap<String, TemplateValue>> for TemplateValue {
    fn from(v: BTreeMap<String, TemplateValue>) -> Self {
        Self::Map(v)
    }
}

/// Request to render a host-registered template through the `ssr` service (`ssr::render_template`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderTemplateRequest {
    /// Logical template identifier or path registered on the host.
    pub template_id: String,
    /// Opaque binary `postcard`-encoded props payload.
    pub props: Vec<u8>,
}

/// Response returned by `ssr::render_template`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderTemplateResponse {
    /// Rendered and host-bounded HTML output.
    pub html: String,
}

/// Untrusted content source contributed by a WASM plugin to a named layout slot.
///
/// All guest slot output is escaped on the host with `cordis_ssr::escape_text`
/// and bounded by `MAX_OUTPUT` — external WASM plugins never receive raw HTML bypasses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotProviderSource {
    /// Static untrusted text contribution (HTML-escaped on the host).
    Text(String),
    /// Dynamic guest event name invoked via `lifecycle.on-event` (output HTML-escaped on the host).
    Event(String),
}

/// Request to register a named layout slot provider (`ssr::register_slot_provider`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterSlotProviderRequest {
    /// Target named layout slot (e.g. `"sidebar"`, `"footer"`).
    pub slot_name: String,
    /// Static text or dynamic guest event source (always escaped on the host).
    pub source: SlotProviderSource,
    /// Ordering priority within the slot (lower values render earlier).
    pub priority: i32,
}

/// Response returned by `ssr::register_slot_provider`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterSlotProviderResponse {
    /// Host-assigned slot provider handle ID.
    pub slot_id: u64,
}

/// Request to unregister a previously registered layout slot provider (`ssr::unregister_slot_provider`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterSlotProviderRequest {
    /// Slot provider ID returned by [`register_slot_provider`].
    pub slot_id: u64,
}

/// Response returned by `ssr::unregister_slot_provider`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterSlotProviderResponse {
    /// `true` if the slot provider existed and was removed.
    pub removed: bool,
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct RenderTemplateRequestRef<'a> {
    pub template_id: &'a str,
    pub props: &'a [u8],
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub enum SlotProviderSourceRef<'a> {
    Text(&'a str),
    Event(&'a str),
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[derive(Serialize)]
pub struct RegisterSlotProviderRequestRef<'a> {
    pub slot_name: &'a str,
    pub source: SlotProviderSourceRef<'a>,
    pub priority: i32,
}

#[cfg(feature = "runtime")]
fn register_slot_provider_ref(
    slot_name: &str,
    source: SlotProviderSourceRef<'_>,
    priority: i32,
) -> Result<u64, GuestError> {
    let resp: RegisterSlotProviderResponse = call_service(
        SERVICE_SSR,
        "register_slot_provider",
        &RegisterSlotProviderRequestRef {
            slot_name,
            source,
            priority,
        },
    )?;
    Ok(resp.slot_id)
}

/// Renders a host-registered template with typed `postcard`-encoded `props`.
#[cfg(feature = "runtime")]
pub fn render_template<P: Serialize + ?Sized>(
    template_id: &str,
    props: &P,
) -> Result<RenderTemplateResponse, GuestError> {
    let props_bytes = crate::codec::encode(props)?;
    call_service(
        SERVICE_SSR,
        "render_template",
        &RenderTemplateRequestRef {
            template_id,
            props: &props_bytes,
        },
    )
}

/// Renders a host-registered template with typed [`TemplateValue`] props encoded via `postcard`.
///
/// The wire encoding of `BTreeMap<String, TemplateValue>` is directly compatible with the host's
/// `HashMap<String, cordis_template::TemplateValue>` decoder in `SsrBridge::set_template_service`.
#[cfg(feature = "runtime")]
pub fn render_template_values(
    template_id: &str,
    props: &BTreeMap<String, TemplateValue>,
) -> Result<RenderTemplateResponse, GuestError> {
    render_template(template_id, props)
}

/// Registers a named layout slot provider owned by the calling plugin.
#[cfg(feature = "runtime")]
pub fn register_slot_provider(
    slot_name: &str,
    source: SlotProviderSource,
    priority: i32,
) -> Result<u64, GuestError> {
    let source_ref = match &source {
        SlotProviderSource::Text(text) => SlotProviderSourceRef::Text(text),
        SlotProviderSource::Event(event_name) => SlotProviderSourceRef::Event(event_name),
    };
    register_slot_provider_ref(slot_name, source_ref, priority)
}

/// Convenience helper registering a static text layout slot contribution (escaped on host).
#[cfg(feature = "runtime")]
pub fn register_slot_text(slot_name: &str, text: &str, priority: i32) -> Result<u64, GuestError> {
    register_slot_provider_ref(slot_name, SlotProviderSourceRef::Text(text), priority)
}

/// Convenience helper registering a dynamic event-backed layout slot provider (output escaped on host).
#[cfg(feature = "runtime")]
pub fn register_slot_event(
    slot_name: &str,
    event_name: &str,
    priority: i32,
) -> Result<u64, GuestError> {
    register_slot_provider_ref(
        slot_name,
        SlotProviderSourceRef::Event(event_name),
        priority,
    )
}

/// Unregisters a previously registered layout slot provider by ID.
#[cfg(feature = "runtime")]
pub fn unregister_slot_provider(slot_id: u64) -> Result<bool, GuestError> {
    let resp: UnregisterSlotProviderResponse = call_service(
        SERVICE_SSR,
        "unregister_slot_provider",
        &UnregisterSlotProviderRequest { slot_id },
    )?;
    Ok(resp.removed)
}
