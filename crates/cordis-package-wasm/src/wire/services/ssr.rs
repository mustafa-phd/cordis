//! Shared `postcard` wire DTO types for the `ssr` host service.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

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

/// Request to register a `<head>` rendering hook dispatched via `guest.on-call` on service `"ssr"` (`ssr::register_head_hook`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterHeadHookRequest {
  /// Method name invoked by the host through `guest.on-call` on service `"ssr"` when rendering `<head>`.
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
  /// Hook ID returned by `ssr::register_head_hook`.
  pub hook_id: u64,
}

/// Response returned by `ssr::unregister_head_hook`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterHeadHookResponse {
  /// `true` if the hook existed and was removed.
  pub removed: bool,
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

macro_rules! impl_from_template_value {
  ($($src:ty => |$v:ident| $body:expr),* $(,)?) => {
    $(
      impl From<$src> for TemplateValue {
        fn from($v: $src) -> Self {
          $body
        }
      }
    )*
  };
}

impl_from_template_value!(
  bool => |v| Self::Bool(v),
  i64 => |v| Self::Int(v),
  i32 => |v| Self::Int(i64::from(v)),
  f64 => |v| Self::Float(v),
  String => |v| Self::String(v),
  &str => |v| Self::String(v.to_owned()),
  Vec<TemplateValue> => |v| Self::List(v),
  BTreeMap<String, TemplateValue> => |v| Self::Map(v),
);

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
  /// Dynamic guest callback method name dispatched by the host through `guest.on-call` on service `"ssr"` (output HTML-escaped on the host).
  Event(String),
}

/// Request to register a named layout slot provider (`ssr::register_slot_provider`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterSlotProviderRequest {
  /// Target named layout slot (e.g. `"sidebar"`, `"footer"`).
  pub slot_name: String,
  /// Static text or dynamic guest callback source invoked via `guest.on-call` on service `"ssr"` (always escaped on the host).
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
  /// Slot provider ID returned by `ssr::register_slot_provider`.
  pub slot_id: u64,
}

/// Response returned by `ssr::unregister_slot_provider`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterSlotProviderResponse {
  /// `true` if the slot provider existed and was removed.
  pub removed: bool,
}
