use crate::cli::{CliOutputOptions, find_closest_match};
use crate::{
  CANONICAL_CORDIS_PLUGIN_WIT, CANONICAL_WASI_CLOUD_WIT_FILES, CANONICAL_WASI_HTTP_WIT_FILES, DEFAULT_PUBLIC_KEY_PATH, DEFAULT_SECRET_KEY_PATH, SUPPORTED_PLUGIN_LANGS, SUPPORTED_TEMPLATE_NAMES,
  ensure,
};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write as _};
use std::path::{Component, Path, PathBuf};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateFile {
  pub path: &'static str,
  pub contents: &'static str,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateArgs {
  pub dry_run: bool,
  pub forced: bool,
  pub ignore_existing: bool,
  pub git: bool,
  pub template: Option<String>,
  #[serde(default)]
  pub lang: Option<String>,
  #[serde(default)]
  pub from_git: Option<String>,
  #[serde(default)]
  pub branch: Option<String>,
  #[serde(default)]
  pub subdir: Option<String>,
  pub yes: bool,
  pub project: Option<String>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddArgs {
  pub name: Option<String>,
  pub template: Option<String>,
  #[serde(default)]
  pub lang: Option<String>,
  pub output: Option<String>,
  pub file: Option<String>,
  pub yes: bool,
  pub force: bool,
  pub dry_run: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaffoldOptions {
  pub name: String,
  pub version: String,
  pub template: String,
  #[serde(skip)]
  pub output: CliOutputOptions,
}
const fn tf(path: &'static str, contents: &'static str) -> TemplateFile {
  TemplateFile { path, contents }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuiltinTemplate {
  RustApp,
  WasmPlugin,
  WasiHttp,
  WasiCloud,
  WasiMessagingHandler,
}
pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] =
  &[BuiltinTemplate::RustApp, BuiltinTemplate::WasmPlugin, BuiltinTemplate::WasiHttp, BuiltinTemplate::WasiCloud, BuiltinTemplate::WasiMessagingHandler];
macro_rules! common_tpl_files {
  ($dir:literal, $toolchain:literal, $($extra:expr),* $(,)?) => {
    &[
      tf("rust-toolchain.toml", include_str!(concat!("../templates/", $toolchain))),
      tf("Cargo.toml", include_str!(concat!("../templates/", $dir, "/Cargo.toml.tmpl"))),
      tf("cordis.yml", include_str!(concat!("../templates/", $dir, "/cordis.yml"))),
      tf("src/lib.rs", include_str!(concat!("../templates/", $dir, "/src/lib.rs"))),
      $($extra,)*
      tf(".gitignore", include_str!("../templates/shared/gitignore.tmpl")),
      tf("README.md", include_str!(concat!("../templates/", $dir, "/README.md"))),
    ]
  };
}
const META: &[(&str, &str, &[TemplateFile])] = &[
  (
    "rust-app",
    "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)",
    common_tpl_files!(
      "rust-app",
      "rust-app/rust-toolchain.toml",
      tf("src/main.rs", include_str!("../templates/rust-app/src/main.rs")),
      tf("tests/health_tests.rs", include_str!("../templates/rust-app/tests/health_tests.rs")),
    ),
  ),
  (
    "wasm-plugin",
    "Cordis Rust WASM Component Model plugin (cordis:plugin@1.0.0, cordis-package-sdk, wasm32-wasip2, postcard)",
    common_tpl_files!(
      "wasm-plugin",
      "shared/wasm-rust-toolchain.toml",
      tf("tests/plugin_tests.rs", include_str!("../templates/wasm-plugin/tests/plugin_tests.rs")),
      tf("wit/cordis-plugin.wit", CANONICAL_CORDIS_PLUGIN_WIT),
    ),
  ),
  (
    "wasi-http",
    "Cordis Rust WASI HTTP proxy plugin (wasi:http/proxy, wasm32-wasip2, declarative HTTP routes)",
    common_tpl_files!("wasi-http", "shared/wasm-rust-toolchain.toml", tf("tests/http_tests.rs", include_str!("../templates/wasi-http/tests/http_tests.rs")),),
  ),
  (
    "wasi-cloud",
    "Cordis Rust WASI Cloud plugin (cordis:wasi-cloud, wasm32-wasip2, keyvalue/config/logging)",
    common_tpl_files!("wasi-cloud", "shared/wasm-rust-toolchain.toml", tf("tests/cloud_tests.rs", include_str!("../templates/wasi-cloud/tests/cloud_tests.rs")),),
  ),
  (
    "wasi-messaging-handler",
    "Cordis Rust WASI Messaging handler plugin (wasi:messaging/incoming-handler, wasm32-wasip2)",
    common_tpl_files!("wasi-messaging-handler", "shared/wasm-rust-toolchain.toml", tf("tests/messaging_tests.rs", include_str!("../templates/wasi-messaging-handler/tests/messaging_tests.rs")),),
  ),
];
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PluginLang {
  #[default]
  Rust,
  C,
  Cpp,
  Go,
  Js,
  Python,
  Ts,
}
pub const PLUGIN_LANGS: &[PluginLang] = &[PluginLang::Rust, PluginLang::C, PluginLang::Cpp, PluginLang::Go, PluginLang::Js, PluginLang::Python, PluginLang::Ts];
const SHARED_GITIGNORE: &str = include_str!("../templates/shared/gitignore.tmpl");
const SHARED_GO_MOD: &str = "module {{project_name}}\n\ngo 1.23\n\nrequire go.bytecodealliance.org/cm v0.2.2\n";
const SHARED_PYPROJECT_TOML: &str =
  "[project]\nname = \"{{project_name}}\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\ndependencies = []\n\n[project.optional-dependencies]\ndev = [\"componentize-py>=0.16\"]\n";
const SHARED_TSCONFIG_JSON: &str = "{\n  \"compilerOptions\": {\n    \"target\": \"ES2022\",\n    \"module\": \"ES2022\",\n    \"moduleResolution\": \"bundler\",\n    \"outDir\": \"dist\",\n    \"rootDir\": \"src\",\n    \"strict\": true,\n    \"skipLibCheck\": true\n  },\n  \"include\": [\"src/**/*.ts\"]\n}\n";
macro_rules! pkg_json {
  ($scripts:literal, js) => {
    concat!(
      "{\n  \"name\": \"{{project_name}}\",\n  \"version\": \"0.1.0\",\n  \"private\": true,\n  \"type\": \"module\",\n", $scripts,
      "  \"devDependencies\": {\n    \"@bytecodealliance/componentize-js\": \"^0.18.0\",\n    \"@bytecodealliance/jco\": \"^1.11.0\"\n  }\n}\n"
    )
  };
  ($scripts:literal, ts) => {
    concat!(
      "{\n  \"name\": \"{{project_name}}\",\n  \"version\": \"0.1.0\",\n  \"private\": true,\n  \"type\": \"module\",\n", $scripts,
      "  \"devDependencies\": {\n    \"@bytecodealliance/componentize-js\": \"^0.18.0\",\n    \"@bytecodealliance/jco\": \"^1.11.0\",\n    \"typescript\": \"^5.7.0\"\n  }\n}\n"
    )
  };
}
macro_rules! cordis_host_dts {
  ($extra:literal) => {
    concat!(
      "declare module 'cordis:plugin/host@1.0.0' {\n  export type Level = 'trace' | 'debug' | 'info' | 'warn' | 'error';\n  export function log(level: Level, message: string): void;\n  export function subscribe(topic: string): void;\n  export function emit(topic: string, payload: Uint8Array): number;\n  export function provide(service: string): void;\n  export function call(service: string, method: string, payload: Uint8Array): Uint8Array;\n}\n",
      $extra
    )
  };
}
const SHARED_JS_PACKAGE_JSON: &str = pkg_json!("", js);
const SHARED_TS_PACKAGE_JSON: &str = pkg_json!("", ts);
const SHARED_CORDIS_HOST_DTS: &str = cordis_host_dts!("");
const SHARED_WASI_CLOUD_DTS: &str = cordis_host_dts!(
  "\ndeclare module 'wasi:logging/logging@0.1.0-draft' {\n  export type Level = 'trace' | 'debug' | 'info' | 'warn' | 'error' | 'critical';\n  export function log(level: Level, context: string, message: string): void;\n}\n\ndeclare module 'cordis:sql/store@0.1.0' {\n  export type SqlValue =\n    | { tag: 'null' }\n    | { tag: 'boolean'; val: boolean }\n    | { tag: 'int64'; val: bigint }\n    | { tag: 'float64'; val: number }\n    | { tag: 'text'; val: string }\n    | { tag: 'blob'; val: Uint8Array };\n  export interface Column { name: string; dataType: string; }\n  export interface RowSet { columns: Column[]; rows: SqlValue[][]; }\n  export interface ExecuteResult { rowsAffected: bigint; lastInsertId?: bigint; }\n  export type Error =\n    | { tag: 'no-such-database' }\n    | { tag: 'access-denied' }\n    | { tag: 'invalid-query'; val: string }\n    | { tag: 'other'; val: string };\n  export class Transaction {\n    query(sql: string, params: SqlValue[]): RowSet;\n    execute(sql: string, params: SqlValue[]): ExecuteResult;\n    commit(): void;\n    rollback(): void;\n    [Symbol.dispose](): void;\n  }\n  export class Connection {\n    query(sql: string, params: SqlValue[]): RowSet;\n    execute(sql: string, params: SqlValue[]): ExecuteResult;\n    begin(): Transaction;\n    [Symbol.dispose](): void;\n  }\n  export function open(database: string): Connection;\n}\n\ndeclare module 'wasi:keyvalue/store@0.2.0-draft2' {\n  export type Error =\n    | { tag: 'no-such-store' }\n    | { tag: 'access-denied' }\n    | { tag: 'other'; val: string };\n  export interface KeyResponse { keys: string[]; cursor?: string; }\n  export class Bucket {\n    get(key: string): Uint8Array | undefined;\n    set(key: string, value: Uint8Array): void;\n    delete(key: string): void;\n    exists(key: string): boolean;\n    listKeys(cursor?: string): KeyResponse;\n    [Symbol.dispose](): void;\n  }\n  export function open(identifier: string): Bucket;\n}\n\ndeclare module 'wasi:keyvalue/atomics@0.2.0-draft2' {\n  import type { Bucket } from 'wasi:keyvalue/store@0.2.0-draft2';\n  export class Cas {\n    static new(bucket: Bucket, key: string): Cas;\n    current(): Uint8Array | undefined;\n    [Symbol.dispose](): void;\n  }\n  export function increment(bucket: Bucket, key: string, delta: bigint): bigint;\n  export function swap(cas: Cas, value: Uint8Array): void;\n}\n\ndeclare module 'wasi:keyvalue/batch@0.2.0-draft2' {\n  import type { Bucket } from 'wasi:keyvalue/store@0.2.0-draft2';\n  export function getMany(bucket: Bucket, keys: string[]): Array<[string, Uint8Array | undefined]>;\n  export function setMany(bucket: Bucket, keyValues: Array<[string, Uint8Array]>): void;\n  export function deleteMany(bucket: Bucket, keys: string[]): void;\n}\n\ndeclare module 'wasi:blobstore/types@0.2.0-draft' {\n  export type ContainerName = string;\n  export type ObjectName = string;\n  export type ObjectSize = bigint;\n  export type Timestamp = bigint;\n  export type Error = string;\n  export interface ContainerMetadata { name: ContainerName; createdAt: Timestamp; }\n  export interface ObjectMetadata { name: ObjectName; container: ContainerName; createdAt: Timestamp; size: ObjectSize; }\n  export interface ObjectId { container: ContainerName; object: ObjectName; }\n  export class OutgoingValue {\n    static newOutgoingValue(): OutgoingValue;\n    outgoingValueWriteBody(): unknown;\n    static finish(body: OutgoingValue): void;\n    [Symbol.dispose](): void;\n  }\n  export class IncomingValue {\n    incomingValueConsumeSync(): Uint8Array;\n    incomingValueConsumeAsync(): unknown;\n    size(): ObjectSize;\n    [Symbol.dispose](): void;\n  }\n}\n\ndeclare module 'wasi:blobstore/container@0.2.0-draft' {\n  import type { ContainerMetadata, IncomingValue, ObjectMetadata, ObjectName, OutgoingValue } from 'wasi:blobstore/types@0.2.0-draft';\n  export class StreamObjectNames {\n    readStreamObjectNames(len: bigint): [ObjectName[], boolean];\n    skipStreamObjectNames(num: bigint): [bigint, boolean];\n    [Symbol.dispose](): void;\n  }\n  export class Container {\n    name(): string;\n    info(): ContainerMetadata;\n    getData(name: ObjectName, start: bigint, end: bigint): IncomingValue;\n    writeData(name: ObjectName, data: OutgoingValue): void;\n    listObjects(): StreamObjectNames;\n    deleteObject(name: ObjectName): void;\n    deleteObjects(names: ObjectName[]): void;\n    hasObject(name: ObjectName): boolean;\n    objectInfo(name: ObjectName): ObjectMetadata;\n    clear(): void;\n    [Symbol.dispose](): void;\n  }\n}\n\ndeclare module 'wasi:blobstore/blobstore@0.2.0-draft' {\n  import type { Container } from 'wasi:blobstore/container@0.2.0-draft';\n  import type { ContainerName, ObjectId } from 'wasi:blobstore/types@0.2.0-draft';\n  export function createContainer(name: ContainerName): Container;\n  export function getContainer(name: ContainerName): Container;\n  export function deleteContainer(name: ContainerName): void;\n  export function containerExists(name: ContainerName): boolean;\n  export function copyObject(src: ObjectId, dest: ObjectId): void;\n  export function moveObject(src: ObjectId, dest: ObjectId): void;\n}\n\ndeclare module 'wasi:config/store@0.2.0-rc.1' {\n  export type Error = { tag: 'upstream'; val: string } | { tag: 'io'; val: string };\n  export function get(key: string): string | undefined;\n  export function getAll(): Array<[string, string]>;\n}\n\ndeclare module 'wasi:messaging/types@0.2.0-draft' {\n  export type Topic = string;\n  export type Metadata = Array<[string, string]>;\n  export type Error =\n    | { tag: 'timeout' }\n    | { tag: 'connection'; val: string }\n    | { tag: 'permission-denied'; val: string }\n    | { tag: 'other'; val: string };\n  export class Client {\n    static connect(name: string): Client;\n    disconnect(): void;\n    [Symbol.dispose](): void;\n  }\n  export class Message {\n    constructor(data: Uint8Array);\n    topic(): Topic | undefined;\n    contentType(): string | undefined;\n    setContentType(contentType: string): void;\n    data(): Uint8Array;\n    setData(data: Uint8Array): void;\n    metadata(): Metadata | undefined;\n    addMetadata(key: string, value: string): void;\n    setMetadata(meta: Metadata): void;\n    removeMetadata(key: string): void;\n    [Symbol.dispose](): void;\n  }\n}\n\ndeclare module 'wasi:messaging/producer@0.2.0-draft' {\n  import type { Client, Message, Topic } from 'wasi:messaging/types@0.2.0-draft';\n  export function send(c: Client, topic: Topic, message: Message): void;\n}\n\ndeclare module 'wasi:messaging/request-reply@0.2.0-draft' {\n  import type { Client, Message, Topic } from 'wasi:messaging/types@0.2.0-draft';\n  export interface RequestOptions { timeoutMs?: number; expectedReplies?: number; }\n  export function request(c: Client, topic: Topic, message: Message, options?: RequestOptions): Message[];\n  export function reply(replyTo: Message, message: Message): void;\n}\n\ndeclare module 'wasmcloud:secrets/store@0.1.0-draft' {\n  export type SecretsError =\n    | { tag: 'upstream-error'; val: string }\n    | { tag: 'io-error'; val: string }\n    | { tag: 'secret-not-found' }\n    | { tag: 'decryption-error'; val: string };\n  export class Secret {\n    [Symbol.dispose](): void;\n  }\n  export function get(key: string): Secret;\n  export function getOpaque(key: string, field: string): Secret;\n}\n\ndeclare module 'wasmcloud:secrets/reveal@0.1.0-draft' {\n  import type { Secret } from 'wasmcloud:secrets/store@0.1.0-draft';\n  export type SecretValue =\n    | { tag: 'string'; val: string }\n    | { tag: 'bytes'; val: Uint8Array };\n  export function reveal(s: Secret): SecretValue;\n}\n"
);

fn render_plugin_yaml_entry(tpl: BuiltinTemplate, id: &str, name_yaml: &str, source_yaml: &str, toolchain: &str, profile: &str) -> String {
  match tpl {
    BuiltinTemplate::WasmPlugin => format!(
      "- id: {id}\n  name: {name_yaml}\n  source: {source_yaml}\n  toolchain: {toolchain}\n  profile: {profile}\n  allowed_provides: [{id}]\n  allowed_events: [lifecycle:disposed]\n  config:\n    greeting: Hello\n"
    ),
    BuiltinTemplate::WasiHttp => format!(
      "- id: {id}\n  name: {name_yaml}\n  source: {source_yaml}\n  toolchain: {toolchain}\n  world: wasi-http\n  profile: {profile}\n  routes:\n    - method: GET\n      path: /\n    - method: GET\n      path: /health\n"
    ),
    BuiltinTemplate::WasiCloud => format!(
      "- id: {id}\n  name: {name_yaml}\n  source: {source_yaml}\n  toolchain: {toolchain}\n  world: wasi-cloud\n  profile: {profile}\n  allowed_provides: [{id}]\n  allowed_kv_stores:\n    - default\n  allowed_blob_containers:\n    - default\n  allowed_variables:\n    - greeting\n  allowed_messaging_topics:\n    - events.>\n  allowed_sql_databases:\n    - default\n"
    ),
    BuiltinTemplate::WasiMessagingHandler => format!(
      "- id: {id}\n  name: {name_yaml}\n  source: {source_yaml}\n  toolchain: {toolchain}\n  world: wasi-messaging-handler\n  profile: {profile}\n  allowed_messaging_topics:\n    - jobs.echo\n  messaging_topics:\n    - jobs.echo\n"
    ),
    BuiltinTemplate::RustApp => String::new(),
  }
}

fn polyglot_lang_meta(lang: PluginLang) -> (&'static str, &'static str, bool) {
  match lang {
    PluginLang::C => ("C", "WASI SDK (`WASI_SDK_PATH` / `clang`) and `wit-bindgen`", false),
    PluginLang::Cpp => ("C++", "WASI SDK (`WASI_SDK_PATH` / `clang++`) and `wit-bindgen`", false),
    PluginLang::Go => ("Go (TinyGo)", "`tinygo` and `wit-bindgen-go`", false),
    PluginLang::Js => ("JavaScript", "Node.js `>= 20` and `jco`", true),
    PluginLang::Python => ("Python", "Python `>= 3.11` and `componentize-py`", false),
    PluginLang::Ts => ("TypeScript", "Node.js `>= 20`, `typescript`, and `jco`", true),
    PluginLang::Rust => ("Rust", "Rust", false),
  }
}

fn polyglot_cordis_yml(lang: PluginLang, tpl: BuiltinTemplate) -> String {
  if tpl == BuiltinTemplate::RustApp {
    return String::new();
  }
  let (label, _, _) = polyglot_lang_meta(lang);
  let header = match tpl {
    BuiltinTemplate::WasmPlugin => format!("# Cordis {label} WASM plugin ({{{{project_name}}}}, cordis:plugin@1.0.0)\n"),
    BuiltinTemplate::WasiHttp => {
      format!("# Cordis {label} WASI HTTP proxy plugin ({{{{project_name}}}}, wasi:http/proxy)\n- id: server\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: 5140\n\n")
    }
    BuiltinTemplate::WasiCloud => format!("# Cordis {label} WASI Cloud plugin ({{{{project_name}}}}, cordis:wasi-cloud)\n"),
    BuiltinTemplate::WasiMessagingHandler => format!("# Cordis {label} WASI Messaging handler plugin ({{{{project_name}}}}, wasi:messaging/incoming-handler)\n"),
    BuiltinTemplate::RustApp => String::new(),
  };
  let entry = render_plugin_yaml_entry(tpl, "{{project_name}}", "./build/{{crate_name}}.wasm", ".", lang.name(), lang.default_profile());
  format!("{header}{entry}")
}

fn polyglot_readme(lang: PluginLang, tpl: BuiltinTemplate) -> String {
  let (label, reqs, has_npm) = polyglot_lang_meta(lang);
  let (kind, wit) = match tpl {
    BuiltinTemplate::WasmPlugin => ("WASM", "cordis:plugin@1.0.0"),
    BuiltinTemplate::WasiHttp => ("WASI HTTP", "wasi:http/proxy"),
    BuiltinTemplate::WasiCloud => ("WASI Cloud", "cordis:wasi-cloud"),
    BuiltinTemplate::WasiMessagingHandler => ("WASI Messaging Handler", "wasi:messaging/incoming-handler"),
    BuiltinTemplate::RustApp => ("", ""),
  };
  let npm = if has_npm { "npm install\n" } else { "" };
  format!("# {{{{project_name}}}}\n\nCordis {label} {kind} plugin (`{wit}`). Requires {reqs}.\n\n```bash\n{npm}cordis check\ncordis doctor\ncordis build\n```\n")
}

fn push_polyglot_src_files(lang: PluginLang, tpl: BuiltinTemplate, out: &mut Vec<TemplateFile>) {
  let files: &[TemplateFile] = match (tpl, lang) {
    (BuiltinTemplate::WasmPlugin, PluginLang::C) => &[tf(
      "src/plugin.c",
      "#include \"plugin.h\"\n#include <string.h>\n\nbool exports_cordis_plugin_guest_apply(plugin_list_u8_t *cfg, plugin_string_t *err) {\n  (void)cfg;\n  plugin_string_t svc = { .ptr = (uint8_t *)\"{{project_name}}\", .len = sizeof(\"{{project_name}}\") - 1 };\n  return cordis_plugin_host_provide(&svc, err);\n}\nbool exports_cordis_plugin_guest_on_event(plugin_string_t *topic, plugin_list_u8_t *payload, plugin_string_t *err) {\n  (void)topic; (void)payload; (void)err;\n  return true;\n}\nbool exports_cordis_plugin_guest_on_call(plugin_string_t *svc, plugin_string_t *m, plugin_list_u8_t *a, plugin_list_u8_t *ret, plugin_string_t *err) {\n  (void)svc; (void)m; (void)a; (void)err;\n  ret->ptr = NULL; ret->len = 0;\n  return true;\n}\nvoid exports_cordis_plugin_guest_dispose(void) {\n  plugin_string_t ev = { .ptr = (uint8_t *)\"lifecycle:disposed\", .len = 18 };\n  plugin_list_u8_t payload = { .ptr = NULL, .len = 0 };\n  uint32_t delivered = 0;\n  plugin_string_t err = { 0 };\n  if (!cordis_plugin_host_emit(&ev, &payload, &delivered, &err)) {\n    plugin_string_free(&err);\n  }\n}\n",
    )],
    (BuiltinTemplate::WasmPlugin, PluginLang::Cpp) => &[tf(
      "src/plugin.cpp",
      "extern \"C\" {\n#include \"plugin.h\"\n}\n\nextern \"C\" bool exports_cordis_plugin_guest_apply(plugin_list_u8_t *, plugin_string_t *err) {\n  plugin_string_t svc{reinterpret_cast<uint8_t *>(const_cast<char *>(\"{{project_name}}\")), sizeof(\"{{project_name}}\") - 1};\n  return cordis_plugin_host_provide(&svc, err);\n}\nextern \"C\" bool exports_cordis_plugin_guest_on_event(plugin_string_t *, plugin_list_u8_t *, plugin_string_t *) {\n  return true;\n}\nextern \"C\" bool exports_cordis_plugin_guest_on_call(plugin_string_t *, plugin_string_t *, plugin_list_u8_t *, plugin_list_u8_t *ret, plugin_string_t *) {\n  ret->ptr = nullptr; ret->len = 0;\n  return true;\n}\nextern \"C\" void exports_cordis_plugin_guest_dispose(void) {\n  plugin_string_t ev{reinterpret_cast<uint8_t *>(const_cast<char *>(\"lifecycle:disposed\")), 18};\n  plugin_list_u8_t payload{nullptr, 0};\n  uint32_t delivered = 0;\n  plugin_string_t err{};\n  if (!cordis_plugin_host_emit(&ev, &payload, &delivered, &err)) {\n    plugin_string_free(&err);\n  }\n}\n",
    )],
    (BuiltinTemplate::WasmPlugin, PluginLang::Go) => &[
      tf("go.mod", SHARED_GO_MOD),
      tf(
        "main.go",
        "package main\n\nimport (\n\t\"go.bytecodealliance.org/cm\"\n\t\"{{project_name}}/internal/gen/cordis/plugin/guest\"\n\t\"{{project_name}}/internal/gen/cordis/plugin/host\"\n)\n\nfunc init() {\n\tguest.Exports.Apply = func(_ cm.List[uint8]) cm.Result[string, struct{}, string] {\n\t\tif r := host.Provide(\"{{project_name}}\"); r.IsErr() {\n\t\t\treturn cm.Err[cm.Result[string, struct{}, string]](*r.Err())\n\t\t}\n\t\treturn cm.OK[cm.Result[string, struct{}, string]](struct{}{})\n\t}\n\tguest.Exports.OnEvent = func(_ string, _ cm.List[uint8]) cm.Result[string, struct{}, string] {\n\t\treturn cm.OK[cm.Result[string, struct{}, string]](struct{}{})\n\t}\n\tguest.Exports.OnCall = func(_, _ string, _ cm.List[uint8]) cm.Result[string, cm.List[uint8], string] {\n\t\treturn cm.OK[cm.Result[string, cm.List[uint8], string]](cm.NewList[uint8](nil, 0))\n\t}\n\tguest.Exports.Dispose = func() {\n\t\t_ = host.Emit(\"lifecycle:disposed\", cm.NewList[uint8](nil, 0))\n\t}\n}\n\nfunc main() {}\n",
      ),
    ],
    (BuiltinTemplate::WasmPlugin, PluginLang::Js) => &[
      tf("package.json", pkg_json!("  \"scripts\": {\n    \"build\": \"npx --no-install jco componentize src/plugin.js --wit wit --world-name plugin -o build/{{crate_name}}.wasm\"\n  },\n", js)),
      tf(
        "src/plugin.js",
        "import { emit, provide } from 'cordis:plugin/host@1.0.0';\n\nexport const guest = {\n  apply() { provide('{{project_name}}'); },\n  onEvent(_topic, _payload) {},\n  onCall() { return new Uint8Array(); },\n  dispose() { try { emit('lifecycle:disposed', new Uint8Array()); } catch {} },\n};\n",
      ),
    ],
    (BuiltinTemplate::WasmPlugin, PluginLang::Python) => &[
      tf("pyproject.toml", SHARED_PYPROJECT_TOML),
      tf(
        "app.py",
        "from plugin.exports import Guest as BaseGuest\nfrom plugin.imports import host\n\nclass Guest(BaseGuest):\n    def apply(self, config: bytes) -> None:\n        host.provide(\"{{project_name}}\")\n\n    def on_event(self, topic: str, payload: bytes) -> None:\n        del topic, payload\n\n    def on_call(self, service: str, method: str, args: bytes) -> bytes:\n        return b\"\"\n\n    def dispose(self) -> None:\n        try:\n            host.emit(\"lifecycle:disposed\", b\"\")\n        except Exception:\n            pass\n",
      ),
    ],
    (BuiltinTemplate::WasmPlugin, PluginLang::Ts) => &[
      tf(
        "package.json",
        pkg_json!(
          "  \"scripts\": {\n    \"typecheck\": \"npx --no-install tsc --noEmit\",\n    \"build\": \"npx --no-install tsc && npx --no-install jco componentize dist/plugin.js --wit wit --world-name plugin -o build/{{crate_name}}.wasm\"\n  },\n",
          ts
        ),
      ),
      tf("tsconfig.json", SHARED_TSCONFIG_JSON),
      tf("src/wit.d.ts", SHARED_CORDIS_HOST_DTS),
      tf(
        "src/plugin.ts",
        "import { emit, provide } from 'cordis:plugin/host@1.0.0';\n\nexport const guest = {\n  apply(_config: Uint8Array): void { provide('{{project_name}}'); },\n  onEvent(_topic: string, _payload: Uint8Array): void {},\n  onCall(_service: string, _method: string, _args: Uint8Array): Uint8Array { return new Uint8Array(); },\n  dispose(): void { try { emit('lifecycle:disposed', new Uint8Array()); } catch {} },\n};\n",
      ),
    ],
    (BuiltinTemplate::WasiHttp, PluginLang::C) => &[tf(
      "src/plugin.c",
      "#include \"proxy.h\"\n#include <string.h>\n\nvoid exports_wasi_http_incoming_handler_handle(wasi_http_types_own_incoming_request_t req, wasi_http_types_own_response_outparam_t out) {\n  wasi_http_types_incoming_request_drop_own(req);\n  wasi_http_types_own_fields_t hdrs = wasi_http_types_constructor_fields();\n  wasi_http_types_own_outgoing_response_t resp = wasi_http_types_constructor_outgoing_response(hdrs);\n  wasi_http_types_method_outgoing_response_set_status_code(wasi_http_types_borrow_outgoing_response(resp), 200);\n  wasi_http_types_own_outgoing_body_t body;\n  bool has_body = wasi_http_types_method_outgoing_response_body(wasi_http_types_borrow_outgoing_response(resp), &body);\n  wasi_http_types_result_own_outgoing_response_error_code_t res = { .is_err = false, .val = { .ok = resp } };\n  wasi_http_types_static_response_outparam_set(out, &res);\n  if (has_body) {\n    wasi_io_streams_own_output_stream_t stream;\n    if (wasi_http_types_method_outgoing_body_write(wasi_http_types_borrow_outgoing_body(body), &stream)) {\n      const char *msg = \"Hello from {{project_name}}\\n\";\n      proxy_list_u8_t bytes = { .ptr = (uint8_t *)msg, .len = strlen(msg) };\n      wasi_io_streams_stream_error_t write_err;\n      wasi_io_streams_method_output_stream_blocking_write_and_flush(wasi_io_streams_borrow_output_stream(stream), &bytes, &write_err);\n      wasi_io_streams_output_stream_drop_own(stream);\n    }\n    wasi_http_types_error_code_t finish_err;\n    wasi_http_types_static_outgoing_body_finish(body, NULL, &finish_err);\n  }\n}\n",
    )],
    (BuiltinTemplate::WasiHttp, PluginLang::Cpp) => &[tf(
      "src/plugin.cpp",
      "extern \"C\" {\n#include \"proxy.h\"\n}\n#include <cstring>\n\nextern \"C\" void exports_wasi_http_incoming_handler_handle(wasi_http_types_own_incoming_request_t req, wasi_http_types_own_response_outparam_t out) {\n  wasi_http_types_incoming_request_drop_own(req);\n  auto hdrs = wasi_http_types_constructor_fields();\n  auto resp = wasi_http_types_constructor_outgoing_response(hdrs);\n  wasi_http_types_method_outgoing_response_set_status_code(wasi_http_types_borrow_outgoing_response(resp), 200);\n  wasi_http_types_own_outgoing_body_t body{};\n  bool has_body = wasi_http_types_method_outgoing_response_body(wasi_http_types_borrow_outgoing_response(resp), &body);\n  wasi_http_types_result_own_outgoing_response_error_code_t res{};\n  res.is_err = false;\n  res.val.ok = resp;\n  wasi_http_types_static_response_outparam_set(out, &res);\n  if (has_body) {\n    wasi_io_streams_own_output_stream_t stream{};\n    if (wasi_http_types_method_outgoing_body_write(wasi_http_types_borrow_outgoing_body(body), &stream)) {\n      const char *msg = \"Hello from {{project_name}}\\n\";\n      proxy_list_u8_t bytes{reinterpret_cast<uint8_t *>(const_cast<char *>(msg)), std::strlen(msg)};\n      wasi_io_streams_stream_error_t write_err{};\n      wasi_io_streams_method_output_stream_blocking_write_and_flush(wasi_io_streams_borrow_output_stream(stream), &bytes, &write_err);\n      wasi_io_streams_output_stream_drop_own(stream);\n    }\n    wasi_http_types_error_code_t finish_err{};\n    wasi_http_types_static_outgoing_body_finish(body, nullptr, &finish_err);\n  }\n}\n",
    )],
    (BuiltinTemplate::WasiHttp, PluginLang::Go) => &[
      tf("go.mod", SHARED_GO_MOD),
      tf(
        "main.go",
        "package main\n\nimport (\n\t\"go.bytecodealliance.org/cm\"\n\t\"{{project_name}}/internal/gen/wasi/http/incoming-handler\"\n\t\"{{project_name}}/internal/gen/wasi/http/types\"\n)\n\nfunc init() {\n\tincominghandler.Exports.Handle = func(req types.IncomingRequest, out types.ResponseOutparam) {\n\t\treq.ResourceDrop()\n\t\tresp := types.NewOutgoingResponse(types.NewFields())\n\t\tresp.SetStatusCode(200)\n\t\tbodyRes := resp.Body()\n\t\ttypes.ResponseOutparamSet(out, cm.OK[cm.Result[types.ErrorCodeShape, types.OutgoingResponse, types.ErrorCode]](resp))\n\t\tif bodyRes.IsOK() {\n\t\t\tbody := *bodyRes.OK()\n\t\t\tif streamRes := body.Write(); streamRes.IsOK() {\n\t\t\t\tstream := *streamRes.OK()\n\t\t\t\tpayload := []byte(\"Hello from {{project_name}}\\n\")\n\t\t\t\t_ = stream.BlockingWriteAndFlush(cm.NewList(payload, uint(len(payload))))\n\t\t\t\tstream.ResourceDrop()\n\t\t\t}\n\t\t\t_ = types.OutgoingBodyFinish(body, cm.None[types.Fields]())\n\t\t}\n\t}\n}\n\nfunc main() {}\n",
      ),
    ],
    (BuiltinTemplate::WasiHttp, PluginLang::Js) => &[
      tf("package.json", SHARED_JS_PACKAGE_JSON),
      tf(
        "src/plugin.js",
        "import { Fields, OutgoingBody, OutgoingResponse, ResponseOutparam } from 'wasi:http/types@0.2.0';\n\nexport const incomingHandler = {\n  handle(_req, out) {\n    try {\n      const resp = new OutgoingResponse(new Fields());\n      resp.setStatusCode(200);\n      const body = resp.body();\n      ResponseOutparam.set(out, { tag: 'ok', val: resp });\n      const stream = body.write();\n      try {\n        stream.blockingWriteAndFlush(new TextEncoder().encode('Hello from {{project_name}}\\n'));\n      } finally {\n        stream[Symbol.dispose]();\n      }\n      OutgoingBody.finish(body, undefined);\n    } finally {\n      _req[Symbol.dispose]();\n    }\n  },\n};\n",
      ),
    ],
    (BuiltinTemplate::WasiHttp, PluginLang::Ts) => &[
      tf("package.json", SHARED_TS_PACKAGE_JSON),
      tf("tsconfig.json", SHARED_TSCONFIG_JSON),
      tf(
        "src/wit.d.ts",
        "declare module 'wasi:http/types@0.2.0' {\n  export type FieldKey = string;\n  export type FieldValue = Uint8Array;\n  export type StatusCode = number;\n  export type Result<T, E> = { tag: 'ok'; val: T } | { tag: 'err'; val: E };\n  export interface OutputStream {\n    blockingWriteAndFlush(contents: Uint8Array): void;\n    write(contents: Uint8Array): void;\n    flush(): void;\n    blockingFlush(): void;\n    [Symbol.dispose](): void;\n  }\n  export class IncomingRequest {\n    [Symbol.dispose](): void;\n  }\n  export class Fields {\n    constructor();\n    static fromList(entries: Array<[FieldKey, FieldValue]>): Fields;\n    get(name: FieldKey): FieldValue[];\n    has(name: FieldKey): boolean;\n    set(name: FieldKey, value: FieldValue[]): void;\n    delete(name: FieldKey): void;\n    append(name: FieldKey, value: FieldValue): void;\n    entries(): Array<[FieldKey, FieldValue]>;\n    clone(): Fields;\n  }\n  export type Headers = Fields;\n  export type Trailers = Fields;\n  export class OutgoingBody {\n    write(): OutputStream;\n    static finish(body: OutgoingBody, trailers?: Trailers): void;\n  }\n  export class OutgoingResponse {\n    constructor(headers: Headers);\n    statusCode(): StatusCode;\n    setStatusCode(statusCode: StatusCode): void;\n    headers(): Headers;\n    body(): OutgoingBody;\n  }\n  export class ResponseOutparam {\n    static set(param: unknown, response: Result<OutgoingResponse, unknown>): void;\n  }\n}\n",
      ),
      tf(
        "src/plugin.ts",
        "import { Fields, IncomingRequest, OutgoingBody, OutgoingResponse, ResponseOutparam } from 'wasi:http/types@0.2.0';\n\nexport const incomingHandler = {\n  handle(_req: IncomingRequest, out: unknown): void {\n    try {\n      const resp = new OutgoingResponse(new Fields());\n      resp.setStatusCode(200);\n      const body = resp.body();\n      ResponseOutparam.set(out, { tag: 'ok', val: resp });\n      const stream = body.write();\n      try {\n        stream.blockingWriteAndFlush(new TextEncoder().encode('Hello from {{project_name}}\\n'));\n      } finally {\n        stream[Symbol.dispose]();\n      }\n      OutgoingBody.finish(body, undefined);\n    } finally {\n      _req[Symbol.dispose]();\n    }\n  },\n};\n",
      ),
    ],
    (BuiltinTemplate::WasiHttp, PluginLang::Python) => &[
      tf("pyproject.toml", SHARED_PYPROJECT_TOML),
      tf(
        "app.py",
        "from proxy import exports\nfrom proxy.imports.types import Fields, OutgoingBody, OutgoingResponse, ResponseOutparam\nfrom proxy.types import Ok\n\nclass IncomingHandler(exports.IncomingHandler):\n    def handle(self, request, response_out):\n        del request\n        resp = OutgoingResponse(Fields())\n        resp.set_status_code(200)\n        body = resp.body()\n        ResponseOutparam.set(response_out, Ok(resp))\n        with body.write() as stream:\n            stream.blocking_write_and_flush(b\"Hello from {{project_name}}\\n\")\n        OutgoingBody.finish(body, None)\n",
      ),
    ],
    (BuiltinTemplate::WasiCloud, PluginLang::C) => &[tf(
      "src/plugin.c",
      "#include \"wasi_cloud_plugin.h\"\n#include <stddef.h>\n\nbool exports_cordis_plugin_guest_apply(wasi_cloud_plugin_list_u8_t *cfg, wasi_cloud_plugin_string_t *err) {\n  (void)cfg;\n  wasi_cloud_plugin_string_t svc = { .ptr = (uint8_t *)\"{{project_name}}\", .len = sizeof(\"{{project_name}}\") - 1 };\n  if (!cordis_plugin_host_provide(&svc, err)) {\n    return false;\n  }\n  wasi_cloud_plugin_string_t msg = { .ptr = (uint8_t *)\"initialized\", .len = 11 };\n  wasi_logging_logging_log(WASI_LOGGING_LOGGING_LEVEL_INFO, &svc, &msg);\n  return true;\n}\nbool exports_cordis_plugin_guest_on_event(wasi_cloud_plugin_string_t *topic, wasi_cloud_plugin_list_u8_t *payload, wasi_cloud_plugin_string_t *err) {\n  (void)topic; (void)payload; (void)err;\n  return true;\n}\nbool exports_cordis_plugin_guest_on_call(wasi_cloud_plugin_string_t *svc, wasi_cloud_plugin_string_t *m, wasi_cloud_plugin_list_u8_t *a, wasi_cloud_plugin_list_u8_t *ret, wasi_cloud_plugin_string_t *err) {\n  (void)svc; (void)m; (void)a; (void)err;\n  ret->ptr = NULL; ret->len = 0;\n  return true;\n}\nvoid exports_cordis_plugin_guest_dispose(void) {}\n",
    )],
    (BuiltinTemplate::WasiCloud, PluginLang::Cpp) => &[tf(
      "src/plugin.cpp",
      "extern \"C\" {\n#include \"wasi_cloud_plugin.h\"\n}\n\nextern \"C\" bool exports_cordis_plugin_guest_apply(wasi_cloud_plugin_list_u8_t *, wasi_cloud_plugin_string_t *err) {\n  wasi_cloud_plugin_string_t svc{reinterpret_cast<uint8_t *>(const_cast<char *>(\"{{project_name}}\")), sizeof(\"{{project_name}}\") - 1};\n  if (!cordis_plugin_host_provide(&svc, err)) {\n    return false;\n  }\n  wasi_cloud_plugin_string_t msg{reinterpret_cast<uint8_t *>(const_cast<char *>(\"initialized\")), 11};\n  wasi_logging_logging_log(WASI_LOGGING_LOGGING_LEVEL_INFO, &svc, &msg);\n  return true;\n}\nextern \"C\" bool exports_cordis_plugin_guest_on_event(wasi_cloud_plugin_string_t *, wasi_cloud_plugin_list_u8_t *, wasi_cloud_plugin_string_t *) {\n  return true;\n}\nextern \"C\" bool exports_cordis_plugin_guest_on_call(wasi_cloud_plugin_string_t *, wasi_cloud_plugin_string_t *, wasi_cloud_plugin_list_u8_t *, wasi_cloud_plugin_list_u8_t *ret, wasi_cloud_plugin_string_t *) {\n  ret->ptr = nullptr; ret->len = 0;\n  return true;\n}\nextern \"C\" void exports_cordis_plugin_guest_dispose(void) {}\n",
    )],
    (BuiltinTemplate::WasiCloud, PluginLang::Go) => &[
      tf("go.mod", SHARED_GO_MOD),
      tf(
        "main.go",
        "package main\n\nimport (\n\t\"go.bytecodealliance.org/cm\"\n\t\"{{project_name}}/internal/gen/cordis/plugin/guest\"\n\t\"{{project_name}}/internal/gen/cordis/plugin/host\"\n\t\"{{project_name}}/internal/gen/wasi/logging/logging\"\n)\n\nfunc init() {\n\tguest.Exports.Apply = func(_ cm.List[uint8]) cm.Result[string, struct{}, string] {\n\t\tif r := host.Provide(\"{{project_name}}\"); r.IsErr() {\n\t\t\treturn cm.Err[cm.Result[string, struct{}, string]](*r.Err())\n\t\t}\n\t\tlogging.Log(logging.LevelInfo, \"{{project_name}}\", \"initialized\")\n\t\treturn cm.OK[cm.Result[string, struct{}, string]](struct{}{})\n\t}\n\tguest.Exports.OnEvent = func(_ string, _ cm.List[uint8]) cm.Result[string, struct{}, string] {\n\t\treturn cm.OK[cm.Result[string, struct{}, string]](struct{}{})\n\t}\n\tguest.Exports.OnCall = func(_, _ string, _ cm.List[uint8]) cm.Result[string, cm.List[uint8], string] {\n\t\treturn cm.OK[cm.Result[string, cm.List[uint8], string]](cm.NewList[uint8](nil, 0))\n\t}\n\tguest.Exports.Dispose = func() {}\n}\n\nfunc main() {}\n",
      ),
    ],
    (BuiltinTemplate::WasiCloud, PluginLang::Js) => &[
      tf("package.json", SHARED_JS_PACKAGE_JSON),
      tf(
        "src/plugin.js",
        "import { provide } from 'cordis:plugin/host@1.0.0';\nimport { log } from 'wasi:logging/logging@0.1.0-draft';\n\nexport const guest = {\n  apply() {\n    provide('{{project_name}}');\n    log('info', '{{project_name}}', 'initialized');\n  },\n  onEvent(_topic, _payload) {},\n  onCall() { return new Uint8Array(); },\n  dispose() {},\n};\n",
      ),
    ],
    (BuiltinTemplate::WasiCloud, PluginLang::Ts) => &[
      tf("package.json", SHARED_TS_PACKAGE_JSON),
      tf("tsconfig.json", SHARED_TSCONFIG_JSON),
      tf("src/wit.d.ts", SHARED_WASI_CLOUD_DTS),
      tf(
        "src/plugin.ts",
        "import { provide } from 'cordis:plugin/host@1.0.0';\nimport { log } from 'wasi:logging/logging@0.1.0-draft';\n\nexport const guest = {\n  apply(_config: Uint8Array): void {\n    provide('{{project_name}}');\n    log('info', '{{project_name}}', 'initialized');\n  },\n  onEvent(_topic: string, _payload: Uint8Array): void {},\n  onCall(_service: string, _method: string, _args: Uint8Array): Uint8Array { return new Uint8Array(); },\n  dispose(): void {},\n};\n",
      ),
    ],
    (BuiltinTemplate::WasiCloud, PluginLang::Python) => &[
      tf("pyproject.toml", SHARED_PYPROJECT_TOML),
      tf(
        "app.py",
        "from wasi_cloud_plugin.exports import Guest as BaseGuest\nfrom wasi_cloud_plugin.imports import host, logging\n\nclass Guest(BaseGuest):\n    def apply(self, config: bytes) -> None:\n        del config\n        host.provide(\"{{project_name}}\")\n        logging.log(logging.Level.INFO, \"{{project_name}}\", \"initialized\")\n\n    def on_event(self, topic: str, payload: bytes) -> None:\n        del topic, payload\n\n    def on_call(self, service: str, method: str, args: bytes) -> bytes:\n        del service, method, args\n        return b\"\"\n\n    def dispose(self) -> None:\n        pass\n",
      ),
    ],
    (BuiltinTemplate::WasiMessagingHandler, PluginLang::C) => &[tf(
      "src/plugin.c",
      "#include \"wasi_messaging_handler.h\"\n\nbool exports_wasi_messaging_incoming_handler_handle(wasi_messaging_types_own_message_t msg, wasi_messaging_types_error_t *err) {\n  (void)err;\n  wasi_messaging_types_message_drop_own(msg);\n  return true;\n}\n",
    )],
    (BuiltinTemplate::WasiMessagingHandler, PluginLang::Cpp) => &[tf(
      "src/plugin.cpp",
      "extern \"C\" {\n#include \"wasi_messaging_handler.h\"\n}\n\nextern \"C\" bool exports_wasi_messaging_incoming_handler_handle(wasi_messaging_types_own_message_t msg, wasi_messaging_types_error_t *) {\n  wasi_messaging_types_message_drop_own(msg);\n  return true;\n}\n",
    )],
    (BuiltinTemplate::WasiMessagingHandler, PluginLang::Go) => &[
      tf("go.mod", SHARED_GO_MOD),
      tf(
        "main.go",
        "package main\n\nimport (\n\t\"go.bytecodealliance.org/cm\"\n\t\"{{project_name}}/internal/gen/wasi/messaging/incoming-handler\"\n\t\"{{project_name}}/internal/gen/wasi/messaging/types\"\n)\n\nfunc init() {\n\tincominghandler.Exports.Handle = func(message types.Message) cm.Result[types.ErrorShape, struct{}, types.Error] {\n\t\tmessage.ResourceDrop()\n\t\treturn cm.OK[cm.Result[types.ErrorShape, struct{}, types.Error]](struct{}{})\n\t}\n}\n\nfunc main() {}\n",
      ),
    ],
    (BuiltinTemplate::WasiMessagingHandler, PluginLang::Js) => &[tf("package.json", SHARED_JS_PACKAGE_JSON), tf("src/plugin.js", "export const incomingHandler = {\n  handle(_message) {},\n};\n")],
    (BuiltinTemplate::WasiMessagingHandler, PluginLang::Ts) => &[
      tf("package.json", SHARED_TS_PACKAGE_JSON),
      tf("tsconfig.json", SHARED_TSCONFIG_JSON),
      tf("src/wit.d.ts", SHARED_WASI_CLOUD_DTS),
      tf("src/plugin.ts", "export const incomingHandler = {\n  handle(_message: unknown): void {},\n};\n"),
    ],
    (BuiltinTemplate::WasiMessagingHandler, PluginLang::Python) => &[
      tf("pyproject.toml", SHARED_PYPROJECT_TOML),
      tf("app.py", "from wasi_messaging_handler import exports\n\nclass IncomingHandler(exports.IncomingHandler):\n    def handle(self, message):\n        del message\n"),
    ],
    _ => &[],
  };
  out.extend_from_slice(files);
}

fn extend_wit_files(out: &mut Vec<TemplateFile>, wit: &'static [(&'static str, &'static str)]) {
  out.extend(wit.iter().map(|&(rel, contents)| TemplateFile { path: Box::leak(format!("wit/{rel}").into_boxed_str()), contents }));
}

fn merge_wit_files(base: &'static [TemplateFile], wit: &'static [(&'static str, &'static str)]) -> Vec<TemplateFile> {
  let mut out = base.to_vec();
  extend_wit_files(&mut out, wit);
  out
}

fn build_polyglot_files(lang: PluginLang, tpl: BuiltinTemplate) -> Vec<TemplateFile> {
  let mut out = vec![tf("cordis.yml", Box::leak(polyglot_cordis_yml(lang, tpl).into_boxed_str()))];
  push_polyglot_src_files(lang, tpl, &mut out);
  if tpl == BuiltinTemplate::WasmPlugin {
    out.push(tf("wit/cordis-plugin.wit", CANONICAL_CORDIS_PLUGIN_WIT));
  }
  out.push(tf(".gitignore", SHARED_GITIGNORE));
  out.push(tf("README.md", Box::leak(polyglot_readme(lang, tpl).into_boxed_str())));
  match tpl {
    BuiltinTemplate::WasiHttp => extend_wit_files(&mut out, CANONICAL_WASI_HTTP_WIT_FILES),
    BuiltinTemplate::WasiCloud | BuiltinTemplate::WasiMessagingHandler => extend_wit_files(&mut out, CANONICAL_WASI_CLOUD_WIT_FILES),
    _ => {}
  }
  out
}
impl PluginLang {
  pub fn from_name(raw: &str) -> Option<Self> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "rust" | "rs" => Some(Self::Rust),
      "c" => Some(Self::C),
      "cpp" | "c++" | "cxx" => Some(Self::Cpp),
      "go" | "golang" => Some(Self::Go),
      "js" | "javascript" => Some(Self::Js),
      "python" | "py" => Some(Self::Python),
      "ts" | "typescript" => Some(Self::Ts),
      _ => None,
    }
  }
  pub const fn name(self) -> &'static str {
    ["rust", "c", "cpp", "go", "js", "python", "ts"][self as usize]
  }
  pub const fn default_profile(self) -> &'static str {
    match self {
      Self::Js | Self::Ts | Self::Python => "polyglot",
      Self::Rust | Self::C | Self::Cpp | Self::Go => "standard",
    }
  }
  pub fn output_wasm_rel(self, rel_dir: &str, crate_name: &str) -> String {
    match self {
      Self::Rust => format!("./{rel_dir}/target/wasm32-wasip2/release/{crate_name}.wasm"),
      _ => format!("./{rel_dir}/build/{crate_name}.wasm"),
    }
  }
  pub fn wasm_plugin_files(self) -> &'static [TemplateFile] {
    self.template_files(BuiltinTemplate::WasmPlugin)
  }
  pub fn template_files(self, tpl: BuiltinTemplate) -> &'static [TemplateFile] {
    if self == Self::Rust || tpl == BuiltinTemplate::RustApp {
      return tpl.files();
    }
    static CACHE: [[std::sync::OnceLock<Vec<TemplateFile>>; 6]; 4] = [const { [const { std::sync::OnceLock::new() }; 6] }; 4];
    CACHE[tpl as usize - 1][self as usize - 1].get_or_init(|| build_polyglot_files(self, tpl))
  }
}
fn format_unknown_choice(kind: &str, plural: &str, input: &str, names: &[&str], supported: &str, min_len: usize) -> String {
  let q = input.to_ascii_lowercase();
  let h = (q.len() >= min_len).then(|| find_closest_match(&q, names)).flatten().map(|n| format!(" Did you mean \"{n}\"? "));
  format!("unknown {kind} \"{input}\".{}Supported {plural}: {supported}", h.as_deref().unwrap_or(" "))
}
pub fn format_unknown_lang_error(lang: &str) -> String {
  let names: Vec<&str> = PLUGIN_LANGS.iter().map(|l| l.name()).collect();
  format_unknown_choice("language", "languages", lang, &names, SUPPORTED_PLUGIN_LANGS, 1)
}
impl BuiltinTemplate {
  pub fn from_name(n: &str) -> Option<Self> {
    match n.trim().to_ascii_lowercase().as_str() {
      "rust-app" => Some(Self::RustApp),
      "wasm-plugin" => Some(Self::WasmPlugin),
      "wasi-http" | "wasi-http-plugin" => Some(Self::WasiHttp),
      "wasi-cloud" | "wasi-cloud-plugin" => Some(Self::WasiCloud),
      "wasi-messaging-handler" | "wasi-messaging-handler-plugin" => Some(Self::WasiMessagingHandler),
      _ => None,
    }
  }
  pub const fn name(self) -> &'static str {
    META[self as usize].0
  }
  pub const fn description(self) -> &'static str {
    META[self as usize].1
  }
  pub fn files(self) -> &'static [TemplateFile] {
    use std::sync::LazyLock;
    static WASI_HTTP_ALL: LazyLock<Vec<TemplateFile>> = LazyLock::new(|| merge_wit_files(META[BuiltinTemplate::WasiHttp as usize].2, CANONICAL_WASI_HTTP_WIT_FILES));
    static WASI_CLOUD_ALL: LazyLock<Vec<TemplateFile>> = LazyLock::new(|| merge_wit_files(META[BuiltinTemplate::WasiCloud as usize].2, CANONICAL_WASI_CLOUD_WIT_FILES));
    static WASI_MESSAGING_HANDLER_ALL: LazyLock<Vec<TemplateFile>> = LazyLock::new(|| merge_wit_files(META[BuiltinTemplate::WasiMessagingHandler as usize].2, CANONICAL_WASI_CLOUD_WIT_FILES));
    match self {
      Self::WasiHttp => &WASI_HTTP_ALL,
      Self::WasiCloud => &WASI_CLOUD_ALL,
      Self::WasiMessagingHandler => &WASI_MESSAGING_HANDLER_ALL,
      _ => META[self as usize].2,
    }
  }
}
pub fn to_valid_cargo_name(name: &str) -> String {
  let mut out = String::with_capacity(name.len());
  name
    .trim()
    .bytes()
    .map(|b| b.to_ascii_lowercase())
    .for_each(|b| if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' { out.push(b as char) } else { _ = (!out.is_empty() && !out.ends_with('-')).then(|| out.push('-')) });
  match out.trim_matches(['-', '_']) {
    "" => "cordis-app".into(),
    t if t.as_bytes()[0].is_ascii_digit() => format!("cordis-{t}"),
    t => t.into(),
  }
}
pub fn validate_template_rel_path(p: &str) -> Result<PathBuf, String> {
  let (err, path) = (|| format!("unsafe template path \"{p}\""), Path::new(p));
  ensure(!(p.is_empty() || p.contains('\\') || p.chars().any(char::is_control) || cordis_fs::has_traversal_or_abs(path)), err)?;
  let mut clean = PathBuf::new();
  for c in path.components() {
    if let Component::Normal(s) = c {
      ensure(!s.eq_ignore_ascii_case(".git"), err)?;
      clean.push(s);
    }
  }
  (!clean.as_os_str().is_empty()).then_some(clean).ok_or_else(err)
}
pub fn format_unknown_template_error(tpl: &str) -> String {
  let names: Vec<&str> = BUILTIN_TEMPLATES.iter().map(|t| t.name()).collect();
  format_unknown_choice("template", "templates", tpl, &names, SUPPORTED_TEMPLATE_NAMES, 2)
}
impl Default for ScaffoldOptions {
  fn default() -> Self {
    Self { name: "cordis".into(), version: env!("CARGO_PKG_VERSION").into(), template: "rust-app".into(), output: CliOutputOptions::default() }
  }
}
type ScaffoldRes<T = ()> = Result<T, Box<dyn std::error::Error>>;
#[doc(hidden)]
pub enum TargetState {
  NotFound,
  EmptyDir,
  NonEmptyDir,
  File,
}
#[allow(clippy::needless_pass_by_value)]
pub fn run_add_with_args(o: ScaffoldOptions, a: AddArgs, cwd: &Path) -> i32 {
  run_add_with_args_reader(&o, &a, cwd, &mut std::io::stdin().lock())
}
#[doc(hidden)]
pub fn run_add_with_args_reader<R: BufRead>(o: &ScaffoldOptions, a: &AddArgs, cwd: &Path, r: &mut R) -> i32 {
  let c = o.output.color.should_color_stderr();
  add_run_inner(o, a, cwd, r).err().map_or(0, |e| (eprintln!("{} {e}", if c { "\x1b[1;31merror\x1b[0m" } else { "error" }), 1).1)
}
const ADD_PLUGIN_TEMPLATES: &[BuiltinTemplate] = &[BuiltinTemplate::WasmPlugin, BuiltinTemplate::WasiHttp, BuiltinTemplate::WasiCloud, BuiltinTemplate::WasiMessagingHandler];
const ADD_OMITTED_FILES: &[&str] = &["cordis.yml", "rust-toolchain.toml", ".gitignore"];
fn strip_yaml_line_comment(line: &str) -> &str {
  let bytes = line.as_bytes();
  let (mut i, mut in_single, mut in_double) = (0, false, false);
  while i < bytes.len() {
    let b = bytes[i];
    if in_single {
      if b == b'\'' {
        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
          i += 2;
          continue;
        }
        in_single = false;
      }
    } else if in_double {
      if b == b'\\' {
        i += 2;
        continue;
      }
      if b == b'"' {
        in_double = false;
      }
    } else {
      match b {
        b'\'' => in_single = true,
        b'"' => in_double = true,
        b'#' if i == 0 || matches!(bytes[i - 1], b' ' | b'\t') => return &line[..i],
        _ => {}
      }
    }
    i += 1;
  }
  line
}
fn find_first_yaml_content_byte(raw: &str) -> Option<(usize, u8)> {
  let mut offset = 0usize;
  for line in raw.split_inclusive('\n') {
    let code = strip_yaml_line_comment(line.trim_end_matches(['\r', '\n']));
    let trimmed = code.trim();
    if !trimmed.is_empty() && trimmed != "---" {
      let lead = code.len() - code.trim_start().len();
      return Some((offset + lead, code.as_bytes()[lead]));
    }
    offset += line.len();
  }
  None
}
fn find_empty_flow_seq_span(raw: &str) -> Option<(usize, usize)> {
  let (open_idx, first) = find_first_yaml_content_byte(raw)?;
  if first != b'[' {
    return None;
  }
  let mut offset = open_idx + 1;
  let rest = &raw[offset..];
  for line in rest.split_inclusive('\n') {
    let code = strip_yaml_line_comment(line.trim_end_matches(['\r', '\n']));
    for (j, b) in code.bytes().enumerate() {
      if b.is_ascii_whitespace() {
        continue;
      }
      return (b == b']').then_some((open_idx, offset + j + 1));
    }
    offset += line.len();
  }
  None
}
fn pick_unique_server_id(items: &[cordis_spec::value::ConfigValue], new_plugin_id: &str) -> String {
  let is_taken = |cand: &str| cand == new_plugin_id || items.iter().any(|it| it.spec_id() == Some(cand));
  if !is_taken("server") {
    return "server".to_owned();
  }
  if !is_taken("http-server") {
    return "http-server".to_owned();
  }
  (2usize..).map(|n| format!("http-server-{n}")).find(|cand| !is_taken(cand)).unwrap_or_else(|| "http-server".to_owned())
}
fn yaml_scalar(s: &str) -> String {
  let mut out = String::with_capacity(s.len() + 2);
  crate::yaml::write_yaml_str(&mut out, s);
  out
}
fn render_add_yaml_snippet(tpl: BuiltinTemplate, lang: PluginLang, cargo: &str, wasm_name: &str, rel_dir: &str, items: &[cordis_spec::value::ConfigValue]) -> String {
  let mut out = String::with_capacity(256);
  if tpl == BuiltinTemplate::WasiHttp && !items.iter().any(|it| it.spec_name() == Some("@cordisjs/server")) {
    let server_id = pick_unique_server_id(items, cargo);
    out.push_str(&format!("- id: {server_id}\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: 5140\n\n"));
  }
  let name_yaml = yaml_scalar(wasm_name);
  let source_yaml = yaml_scalar(rel_dir);
  out.push_str(&render_plugin_yaml_entry(tpl, cargo, &name_yaml, &source_yaml, lang.name(), lang.default_profile()));
  out
}
fn merge_plugin_yaml(existing: &str, items: &[cordis_spec::value::ConfigValue], snippet: &str, expected_id: &str, expected_name: &str, expected_source: &str) -> Result<String, String> {
  let updated = if items.is_empty() {
    if let Some((start, end)) = find_empty_flow_seq_span(existing) {
      let before = &existing[..start];
      let after = &existing[end..];
      let mut out = String::with_capacity(existing.len() + snippet.len() + 2);
      out.push_str(before);
      if !before.is_empty() && !before.ends_with('\n') {
        out.push('\n');
      }
      out.push_str(snippet.trim_end_matches('\n'));
      if after.is_empty() {
        out.push('\n');
      } else {
        out.push_str(after);
      }
      out
    } else {
      let mut out = existing.to_owned();
      if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
      }
      out.push_str(snippet);
      out
    }
  } else {
    if find_first_yaml_content_byte(existing).is_some_and(|(_, b)| b == b'[') {
      return Err("cannot append to a non-empty inline flow array in cordis.yml; convert it to block sequence syntax (`- ...`) first".to_owned());
    }
    let mut out = existing.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
      out.push('\n');
    }
    if !out.ends_with("\n\n") {
      out.push('\n');
    }
    out.push_str(snippet);
    out
  };
  let reparsed = crate::yaml::parse_yaml(&updated);
  if let Some(err) = reparsed.errors.first() {
    return Err(format!("updated cordis.yml failed YAML validation: {err}"));
  }
  let cordis_spec::value::ConfigValue::Array(reparsed_items) = reparsed.value else {
    return Err("updated cordis.yml is not a top-level YAML sequence".to_owned());
  };
  let mut seen_ids = std::collections::HashSet::with_capacity(reparsed_items.len());
  for item in &reparsed_items {
    if let Some(id) = item.spec_id()
      && !seen_ids.insert(id)
    {
      return Err(format!("updated cordis.yml contains duplicate plugin id \"{id}\""));
    }
  }
  let Some(last) = reparsed_items.last() else {
    return Err("updated cordis.yml is empty after appending plugin".to_owned());
  };
  let actual_source = last.as_object_ref().and_then(|o| o.get("source")).and_then(cordis_spec::value::ConfigValue::as_str);
  ensure(last.spec_id() == Some(expected_id) && last.spec_name() == Some(expected_name) && actual_source == Some(expected_source), || {
    "updated cordis.yml failed integrity verification for appended plugin entry".to_owned()
  })?;
  Ok(updated)
}
fn prompt_template_choice<R: BufRead>(header: &str, choices: &[BuiltinTemplate], default: BuiltinTemplate, msg: &str, eof: &str, r: &mut R) -> ScaffoldRes<BuiltinTemplate> {
  println!("{header}");
  choices.iter().enumerate().for_each(|(i, &t)| println!("  {}) {:<18} - {}", i + 1, t.name(), t.description()));
  loop {
    let ans = scaffold_prompt(msg, eof, r)?;
    let t = ans.trim();
    if t.is_empty() {
      return Ok(default);
    }
    if let Some(tpl) = choices.get(t.parse::<usize>().unwrap_or(0).wrapping_sub(1)).copied().or_else(|| BuiltinTemplate::from_name(t).filter(|x| choices.contains(x))) {
      return Ok(tpl);
    }
    eprintln!("Invalid template selection.");
  }
}
fn is_nofollow_symlink_err(e: &std::io::Error) -> bool {
  cordis_integrity::fs_confinement::is_eloop(e) || (e.kind() == std::io::ErrorKind::InvalidInput && e.to_string().contains("symlink"))
}
fn probe_target_state(path: &Path) -> ScaffoldRes<TargetState> {
  use TargetState::*;
  match cordis_integrity::fs_confinement::open_path_nofollow(path) {
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(NotFound),
    Err(e) if is_nofollow_symlink_err(&e) => Err("refusing symlink target".into()),
    Err(e) => Err(e.into()),
    Ok(cordis_integrity::fs_confinement::PathTarget::Dir(dir)) => {
      if dir.entries()?.any(|e| !e.is_ok_and(|e| e.file_name().eq_ignore_ascii_case(".git"))) {
        Ok(NonEmptyDir)
      } else {
        Ok(EmptyDir)
      }
    }
    Ok(cordis_integrity::fs_confinement::PathTarget::File(_)) => Ok(File),
  }
}
fn pick_add_tpl<R: BufRead>(a: &AddArgs, r: &mut R) -> ScaffoldRes<BuiltinTemplate> {
  let raw = a.template.as_deref().unwrap_or("").trim();
  if !raw.is_empty() {
    let tpl = BuiltinTemplate::from_name(raw).ok_or_else(|| format_unknown_template_error(raw))?;
    ensure(tpl != BuiltinTemplate::RustApp, || "template \"rust-app\" is for standalone projects; use one of: wasm-plugin, wasi-http, wasi-cloud, wasi-messaging-handler".to_owned())?;
    return Ok(tpl);
  }
  if a.yes {
    return Ok(BuiltinTemplate::WasmPlugin);
  }
  prompt_template_choice(
    "Select a plugin template:",
    ADD_PLUGIN_TEMPLATES,
    BuiltinTemplate::WasmPlugin,
    "Template [1-4 or name] (wasm-plugin): ",
    "pass --template <wasm-plugin|wasi-http|wasi-cloud|wasi-messaging-handler> or --yes",
    r,
  )
}
fn add_run_inner<R: BufRead>(o: &ScaffoldOptions, a: &AddArgs, cwd: &Path, r: &mut R) -> ScaffoldRes {
  use TargetState::*;
  let (quiet, c_out) = (o.output.quiet, o.output.color.should_color_stdout());
  let say = |msg: &str| _ = (!quiet).then(|| println!("{msg}"));
  let manifest_path = if let Some(f) = a.file.as_deref() {
    cordis_fs::resolve_relative_path(cwd, f)
  } else {
    let discovered = PathBuf::from(crate::cli::discover_config_path(cwd));
    if discovered.is_absolute() { discovered } else { cwd.join(&discovered) }
  };
  match cordis_integrity::fs_confinement::open_path_nofollow(&manifest_path) {
    Ok(cordis_integrity::fs_confinement::PathTarget::File(_)) => {}
    Ok(cordis_integrity::fs_confinement::PathTarget::Dir(_)) => return Err(format!("manifest path \"{}\" is a directory", manifest_path.display()).into()),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return Err(format!("manifest not found at \"{}\"; run `cordis new` or `cordis init` first, or pass --file <path>", manifest_path.display()).into());
    }
    Err(e) if is_nofollow_symlink_err(&e) => {
      return Err(format!("refusing symlink manifest \"{}\"", manifest_path.display()).into());
    }
    Err(e) => return Err(e.into()),
  }
  let manifest_raw = cordis_fs::read_bounded_string(&manifest_path, crate::MAX_CONFIG_FILE_BYTES)?;
  let parsed = crate::yaml::parse_yaml(&manifest_raw);
  if let Some(err) = parsed.errors.first() {
    return Err(format!("failed to parse {}: {err}", manifest_path.display()).into());
  }
  let cordis_spec::value::ConfigValue::Array(items) = parsed.value else {
    return Err(format!("{} must contain a top-level YAML sequence", manifest_path.display()).into());
  };
  let raw_name = match a.name.as_deref() {
    Some(p) => p.to_owned(),
    None if a.yes => "my-plugin".to_owned(),
    None => Some(scaffold_prompt("Plugin name (my-plugin): ", "pass name or --yes", r)?.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| "my-plugin".to_owned()),
  };
  ensure(!(raw_name.is_empty() || raw_name.bytes().any(|b| b == 0)), || "invalid plugin name")?;
  let cargo = to_valid_cargo_name(&raw_name);
  let crate_name = cargo.replace('-', "_");
  let tpl = pick_add_tpl(a, r)?;
  let lang = match a.lang.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    Some(raw) => PluginLang::from_name(raw).ok_or_else(|| format_unknown_lang_error(raw))?,
    None => PluginLang::Rust,
  };
  if items.iter().any(|it| it.spec_id() == Some(cargo.as_str())) {
    return Err(format!("plugin id \"{cargo}\" already exists in {}", manifest_path.display()).into());
  }
  let manifest_dir = cordis_fs::parent_dir_or_dot(&manifest_path).to_path_buf();
  let rel_path = match a.output.as_deref() {
    Some(out) => validate_template_rel_path(out)?,
    None => validate_template_rel_path(&format!("plugins/{cargo}"))?,
  };
  let rel_dir = rel_path.to_string_lossy().replace('\\', "/");
  let target_dir = manifest_dir.join(&rel_path);
  let wasm_name = lang.output_wasm_rel(&rel_dir, &crate_name);
  let snippet = render_add_yaml_snippet(tpl, lang, &cargo, &wasm_name, &rel_dir, &items);
  let updated_yaml = merge_plugin_yaml(&manifest_raw, &items, &snippet, &cargo, &wasm_name, &rel_dir)?;
  let st = probe_target_state(&target_dir)?;
  match st {
    File if !a.force && !a.dry_run => return Err(format!("target \"{rel_dir}\" is a file; pass --force to replace").into()),
    NonEmptyDir if !a.force && !a.dry_run => return Err(format!("target directory \"{rel_dir}\" is not empty; pass --force to overwrite").into()),
    NonEmptyDir if a.force => ensure_safe_overwrite_target(&target_dir, &manifest_dir, &rel_dir)?,
    _ => {}
  }
  let tpl_files: Vec<TemplateFile> = lang.template_files(tpl).iter().copied().filter(|f| !ADD_OMITTED_FILES.contains(&f.path)).collect();
  if a.dry_run {
    println!("  Dry run (no files will be modified)\n  Manifest: {}\n  Template: {} (built-in offline)\n  Planned files:", manifest_path.display(), tpl.name());
    tpl_files.iter().try_for_each(|f| validate_template_rel_path(f.path).map(|_| println!("    - {rel_dir}/{}", f.path)))?;
    println!("  Planned cordis.yml entry:\n{snippet}");
    return Ok(());
  }
  let mut created_ancestors: Vec<PathBuf> = Vec::new();
  if matches!(st, NotFound) {
    let mut cur: &Path = &target_dir;
    while cur != manifest_dir && !cur.exists() {
      created_ancestors.push(cur.to_path_buf());
      let Some(p) = cur.parent() else { break };
      cur = p;
    }
  }
  prepare_dir(&target_dir, &manifest_dir, &rel_dir, &st, false)?;
  say(&format!("  Scaffolding {} plugin \"{cargo}\" in {rel_dir} ...", tpl.name()));
  if let Err(e) = write_resolved_template_files(&target_dir, &cargo, &tpl_files, false) {
    for dir in &created_ancestors {
      let _ = std::fs::remove_dir(dir);
    }
    return Err(e.into());
  }
  if let Err(e) = crate::signing::write_file_atomic(&manifest_path, updated_yaml.as_bytes(), "cordis.yml") {
    if matches!(st, NotFound) {
      let _ = std::fs::remove_dir_all(&target_dir);
      for dir in created_ancestors.iter().skip(1) {
        let _ = std::fs::remove_dir(dir);
      }
    } else if matches!(st, EmptyDir) {
      for f in &tpl_files {
        let _ = std::fs::remove_file(target_dir.join(f.path));
      }
    }
    return Err(format!("failed to update {} (rolled back scaffolded plugin): {e}", manifest_path.display()).into());
  }
  let done_label = if c_out { "\x1b[32mDone.\x1b[0m" } else { "Done." };
  say(&format!("  {done_label} Added plugin \"{cargo}\" to {}\n", manifest_path.display()));
  Ok(())
}
#[allow(clippy::needless_pass_by_value)]
pub fn run_scaffold_with_args(o: ScaffoldOptions, a: CreateArgs, cwd: &Path) -> i32 {
  run_scaffold_with_args_reader(&o, &a, cwd, &mut std::io::stdin().lock())
}
#[doc(hidden)]
pub fn run_scaffold_with_args_reader<R: BufRead>(o: &ScaffoldOptions, a: &CreateArgs, cwd: &Path, r: &mut R) -> i32 {
  let c = o.output.color.should_color_stderr();
  scaffold_run_inner(o, a, cwd, r).err().map_or(0, |e| (eprintln!("{} {e}", if c { "\x1b[1;31merror\x1b[0m" } else { "error" }), 1).1)
}
#[doc(hidden)]
pub fn ensure_safe_overwrite_target(root: &Path, cwd: &Path, proj: &str) -> Result<(), String> {
  match cordis_fs::canonicalize_confined(root, cwd, true) {
    Ok(_) => Err(format!("refusing ancestor directory \"{proj}\"")),
    Err(cordis_fs::ConfineError::Escapes) => Ok(()),
    Err(cordis_fs::ConfineError::BaseIo(e) | cordis_fs::ConfineError::TargetIo(e)) => Err(e.to_string()),
  }
}
#[doc(hidden)]
pub fn prepare_dir(r: &Path, cwd: &Path, p: &str, st: &TargetState, ign: bool) -> Result<(), String> {
  use cordis_integrity::fs_confinement::{SafeOpenOptions, create_dir_all_nofollow, open_leaf_nofollow_in_dir, step_or_create_dir};
  (|| -> ScaffoldRes {
    match st {
      TargetState::NotFound => _ = create_dir_all_nofollow(r, true)?,
      TargetState::File => {
        let parent = r.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let leaf = r.file_name().ok_or("invalid scaffold target path")?;
        let parent_dir = cordis_fs::open_dir_leaf_nofollow(parent)?;
        let _ = open_leaf_nofollow_in_dir(&parent_dir, leaf, SafeOpenOptions::read_only())?;
        parent_dir.remove_file(leaf)?;
        let _ = step_or_create_dir(&parent_dir, leaf, Some(None))?;
      }
      TargetState::NonEmptyDir if !ign => {
        ensure_safe_overwrite_target(r, cwd, p)?;
        let root_dir = cordis_fs::open_dir_leaf_nofollow(r)?;
        for e in root_dir.entries()? {
          let e = e?;
          let name = e.file_name();
          if !name.eq_ignore_ascii_case(".git") {
            let ft = e.file_type()?;
            if ft.is_dir() && !ft.is_symlink() {
              root_dir.remove_dir_all(&name)?;
            } else {
              root_dir.remove_file(&name)?;
            }
          }
        }
      }
      _ => {}
    }
    Ok(())
  })()
  .map_err(|e| e.to_string())
}
#[doc(hidden)]
pub fn write_template_files(root: &Path, proj: &str, tpl: BuiltinTemplate, ign: bool) -> Result<(), String> {
  write_resolved_template_files(root, proj, tpl.files(), ign)
}
fn write_resolved_template_files(root: &Path, proj: &str, files: &[TemplateFile], ign: bool) -> Result<(), String> {
  write_template_entries(root, proj, files.iter().map(|f| (f.path, f.contents.as_bytes(), true)), ign)
}
fn write_template_entries<'a>(root: &Path, proj: &str, entries: impl Iterator<Item = (&'a str, &'a [u8], bool)>, ign: bool) -> Result<(), String> {
  use cordis_integrity::fs_confinement::{SafeOpenOptions, create_temp_file, is_eloop, open_leaf_nofollow_in_dir, step_or_create_dir_status};
  use std::sync::atomic::{AtomicU64, Ordering};
  static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);
  let root_dir = cordis_fs::open_dir_leaf_nofollow(root).map_err(|e| if is_eloop(&e) { "refusing symlink target".to_owned() } else { e.to_string() })?;
  let mut log: Vec<(PathBuf, bool)> = Vec::new();
  let res = (|| -> ScaffoldRes {
    let cargo = to_valid_cargo_name(proj);
    let id = cargo.replace('-', "_");
    for (path, raw_bytes, render_text) in entries {
      let rel = validate_template_rel_path(path)?;
      let mut cur_dir = root_dir.try_clone()?;
      let mut cur_rel = PathBuf::new();
      for c in rel.parent().into_iter().flat_map(Path::components) {
        if let Component::Normal(comp) = c {
          cur_rel.push(comp);
          let (next_dir, created) = step_or_create_dir_status(&cur_dir, comp, Some(None)).map_err(|e| -> Box<dyn std::error::Error> {
            if is_eloop(&e) {
              "refusing symlinked directory".into()
            } else if e.kind() == std::io::ErrorKind::NotADirectory || e.kind() == std::io::ErrorKind::AlreadyExists {
              "expected directory".into()
            } else {
              e.into()
            }
          })?;
          if created {
            log.push((cur_rel.clone(), true));
          }
          cur_dir = next_dir;
        }
      }
      let leaf = rel.file_name().ok_or("invalid template file path")?;
      let rendered_owned = if render_text { std::str::from_utf8(raw_bytes).ok().map(|s| s.replace("{{project_name}}", &cargo).replace("{{crate_name}}", &id).into_bytes()) } else { None };
      let out_bytes = rendered_owned.as_deref().unwrap_or(raw_bytes);
      match open_leaf_nofollow_in_dir(&cur_dir, leaf, SafeOpenOptions::write_create_new()) {
        Ok(mut file) => {
          file.write_all(out_bytes)?;
          log.push((rel, false));
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match open_leaf_nofollow_in_dir(&cur_dir, leaf, SafeOpenOptions::read_only()) {
          Ok(_) if ign => continue,
          Ok(_) => {
            let pid = std::process::id();
            let (mut tmp, guard) = create_temp_file(&cur_dir, 16, Some(0o644), true, || format!(".cordis-tpl-{pid}-{}", NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed)))?;
            tmp.write_all(out_bytes)?;
            drop(tmp);
            guard.commit(leaf, false)?;
            log.push((rel, false));
          }
          Err(err) => {
            if is_eloop(&err) || cur_dir.symlink_metadata(leaf).is_ok_and(|m| m.file_type().is_symlink()) {
              return Err("refusing symlink".into());
            }
            if ign {
              return Err("expected file".into());
            }
            return Err(err.into());
          }
        },
        Err(e) => return Err(if is_eloop(&e) { "refusing symlink".into() } else { e.into() }),
      }
    }
    Ok(())
  })();
  if res.is_err() {
    for (rel, is_dir) in log.iter().rev() {
      let _ = if *is_dir { root_dir.remove_dir(rel) } else { root_dir.remove_file(rel) };
    }
  }
  res.map_err(|e| e.to_string())
}
const MAX_GIT_TEMPLATE_FILES: usize = 512;
const MAX_GIT_TEMPLATE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_GIT_CLONE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const MAX_GIT_CLONE_OUTPUT_BYTES: usize = 256 * 1024;
fn validate_authority_no_leading_dash(u: &str, authority: &str) -> Result<(), String> {
  ensure(!authority.is_empty() && !authority.starts_with('-'), || format!("invalid Git template URL `{u}`: invalid authority `{authority}`"))?;
  let (user_part, host_port) = match authority.rsplit_once('@') {
    Some((user, hp)) => (Some(user), hp),
    None => (None, authority),
  };
  if let Some(user) = user_part {
    let uname = user.split_once(':').map_or(user, |(n, _)| n);
    ensure(!uname.is_empty() && !uname.starts_with('-'), || format!("invalid Git template URL `{u}`: username cannot be empty or start with `-`"))?;
  }
  ensure(!host_port.is_empty() && !host_port.starts_with('-'), || format!("invalid Git template URL `{u}`: host cannot be empty or start with `-`"))?;
  Ok(())
}
pub fn validate_git_template_url(raw: &str) -> Result<&str, String> {
  let u = raw.trim();
  ensure(!u.is_empty(), || "external Git template URL cannot be empty".to_owned())?;
  ensure(!u.starts_with('-'), || format!("invalid Git template URL `{u}`: cannot start with `-`"))?;
  ensure(!u.bytes().any(|b| b <= 0x20 || b == 0x7f), || format!("invalid Git template URL `{u}`: contains whitespace or control characters"))?;
  ensure(!u.contains("::"), || format!("invalid Git template URL `{u}`: remote helper syntax (`::`) is not allowed"))?;
  if let Some(rest) = u.strip_prefix("https://").or_else(|| u.strip_prefix("ssh://")) {
    let (authority, path) = rest.split_once('/').ok_or_else(|| format!("invalid Git template URL `{u}`: missing repository path"))?;
    validate_authority_no_leading_dash(u, authority)?;
    ensure(!path.is_empty(), || format!("invalid Git template URL `{u}`: missing host or path"))?;
    return Ok(u);
  }
  if let Some(rest) = u.strip_prefix("file://") {
    ensure(rest.starts_with('/'), || format!("invalid Git template URL `{u}`: `file://` URL must use an absolute path"))?;
    return Ok(u);
  }
  if let Some(rest) = u.strip_prefix("http://") {
    let (authority, path) = rest.split_once('/').ok_or_else(|| format!("invalid Git template URL `{u}`: missing repository path"))?;
    validate_authority_no_leading_dash(u, authority)?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = host_port.strip_prefix('[').and_then(|s| s.split_once(']').map(|(h, _)| h)).unwrap_or_else(|| host_port.split(':').next().unwrap_or(""));
    ensure(!path.is_empty() && (host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"), || {
      format!("refusing non-loopback plain HTTP Git template URL `{u}` (use `https://` or `ssh://`)")
    })?;
    return Ok(u);
  }
  if let Some((user_host, path)) = u.split_once(':')
    && let Some((user, host)) = user_host.split_once('@')
    && !user.is_empty()
    && !user.starts_with('-')
    && !host.is_empty()
    && !host.starts_with('-')
    && !host.contains('/')
    && !path.is_empty()
    && !path.starts_with('-')
    && user.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
  {
    return Ok(u);
  }
  Err(format!("unsupported Git template URL `{u}` (expected `https://`, `ssh://`, `file://`, loopback `http://`, or `user@host:path`)"))
}
pub fn validate_git_ref(raw: &str) -> Result<&str, String> {
  let r = raw.trim();
  ensure(!r.is_empty() && r.len() <= 256, || format!("invalid Git ref `{r}`"))?;
  ensure(
    !r.starts_with('-')
      && !r.starts_with('/')
      && !r.ends_with('/')
      && !r.starts_with('.')
      && !r.ends_with('.')
      && !r.contains("..")
      && !r.contains("//")
      && !r.contains("@{")
      && !r.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\'))
      && !r.split('/').any(|seg| seg.is_empty() || seg.ends_with(".lock")),
    || format!("invalid Git ref `{r}`"),
  )?;
  Ok(r)
}
fn fetch_git_template_files(raw_url: &str, branch: Option<&str>, subdir: Option<&str>) -> Result<Vec<(String, Vec<u8>, bool)>, String> {
  fetch_git_template_files_with_bounds(raw_url, branch, subdir, DEFAULT_GIT_CLONE_TIMEOUT, MAX_GIT_CLONE_OUTPUT_BYTES)
}
#[doc(hidden)]
pub fn fetch_git_template_files_with_bounds(
  raw_url: &str, branch: Option<&str>, subdir: Option<&str>, timeout: std::time::Duration, max_output_bytes: usize,
) -> Result<Vec<(String, Vec<u8>, bool)>, String> {
  let url = validate_git_template_url(raw_url)?;
  let branch_ref = branch.map(validate_git_ref).transpose()?;
  let subdir_rel = subdir.map(|s| validate_template_rel_path(s).map_err(|e| e.to_string())).transpose()?;
  let guard = crate::PrivateTempDir::create("cordis-git-tpl")?;
  let tmp_dir = guard.0.join("repo");
  let mut cmd = std::process::Command::new("git");
  #[cfg(unix)]
  const NULL_PATH: &str = "/dev/null";
  #[cfg(not(unix))]
  const NULL_PATH: &str = "NUL";
  cmd.env("GIT_TERMINAL_PROMPT", "0").env("GIT_CONFIG_NOSYSTEM", "1").args([
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "core.symlinks=false",
    "-c",
    &format!("core.hooksPath={NULL_PATH}"),
    "-c",
    "core.fsmonitor=false",
    "-c",
    "submodule.recurse=false",
    "-c",
    "filter.lfs.smudge=",
    "-c",
    "filter.lfs.process=",
    "-c",
    "filter.lfs.required=false",
    "clone",
    "--depth",
    "1",
    "--no-recurse-submodules",
  ]);
  if let Some(br) = branch_ref {
    cmd.args(["--single-branch", "--branch", br]);
  }
  cmd.arg("--").arg(url).arg(&tmp_dir);
  let (status, _stdout, stderr) = crate::run_command_bounded_sync_raw(&mut cmd, "git clone", timeout, max_output_bytes).map_err(|e| format!("failed to execute `git clone` for `{url}`: {e}"))?;
  ensure(status.success(), || format!("`git clone` failed for `{url}`: {}", String::from_utf8_lossy(&stderr).trim()))?;
  let src_root = match subdir_rel {
    Some(ref rel) => tmp_dir.join(rel),
    None => tmp_dir.clone(),
  };
  let root_meta = std::fs::symlink_metadata(&src_root).map_err(|e| format!("template directory `{}` not found in repository: {e}", src_root.display()))?;
  ensure(root_meta.is_dir() && !root_meta.file_type().is_symlink(), || format!("template subdirectory `{}` is not a regular directory", subdir.unwrap_or(".")))?;
  let mut files: Vec<(String, Vec<u8>, bool)> = Vec::new();
  let mut total_bytes = 0usize;
  let mut stack = vec![(src_root, String::new())];
  while let Some((dir, prefix)) = stack.pop() {
    for entry in std::fs::read_dir(&dir).map_err(|e| format!("read template dir {}: {e}", dir.display()))? {
      let entry = entry.map_err(|e| format!("read template entry: {e}"))?;
      let name = entry.file_name();
      if name == ".git" {
        continue;
      }
      let name_str = name.to_str().ok_or_else(|| format!("non-UTF-8 filename in Git template: {:?}", name))?;
      let rel = if prefix.is_empty() { name_str.to_owned() } else { format!("{prefix}/{name_str}") };
      let path = entry.path();
      let meta = std::fs::symlink_metadata(&path).map_err(|e| format!("stat template entry `{rel}`: {e}"))?;
      ensure(!meta.file_type().is_symlink(), || format!("refusing symlink `{rel}` in external Git template"))?;
      if meta.is_dir() {
        stack.push((path, rel));
      } else if meta.is_file() {
        ensure(files.len() < MAX_GIT_TEMPLATE_FILES, || format!("external Git template exceeds maximum file limit ({MAX_GIT_TEMPLATE_FILES})"))?;
        validate_template_rel_path(&rel).map_err(|e| e.to_string())?;
        let remaining = MAX_GIT_TEMPLATE_BYTES.saturating_sub(total_bytes);
        let bytes = cordis_fs::read_bounded_bytes(&path, remaining).map_err(|e| format!("read template file `{rel}`: {e}"))?;
        total_bytes = total_bytes.saturating_add(bytes.len());
        let is_utf8 = std::str::from_utf8(&bytes).is_ok();
        files.push((rel, bytes, is_utf8));
      }
    }
  }
  ensure(!files.is_empty(), || format!("external Git template `{url}` contains no files"))?;
  files.sort_by(|a, b| a.0.cmp(&b.0));
  Ok(files)
}
fn scaffold_prompt<R: BufRead>(msg: &str, eof: &str, r: &mut R) -> ScaffoldRes<String> {
  (print!("{msg}"), _ = std::io::stdout().flush());
  let mut s = String::new();
  (r.read_line(&mut s)? > 0).then_some(s).ok_or_else(|| eof.into())
}
fn scaffold_run_inner<R: BufRead>(o: &ScaffoldOptions, a: &CreateArgs, cwd: &Path, r: &mut R) -> ScaffoldRes {
  use {BuiltinTemplate::*, TargetState::*};
  ensure(!(a.forced && a.ignore_existing), || "cannot use --force and --ignore-existing together")?;
  let (quiet, c_out) = (o.output.quiet, o.output.color.should_color_stdout());
  let say = |msg: &str| _ = (!quiet).then(|| println!("{msg}"));
  say(&if c_out { format!("\n  \x1b[1;36mcreate {}\x1b[0m  v{}\n", o.name, o.version) } else { format!("\n  create {}  v{}\n", o.name, o.version) });
  let def = format!("{}-app", if o.name.is_empty() { "cordis" } else { &o.name });
  let name = match a.project.as_deref() {
    Some(p) => p.to_owned(),
    None if a.yes => def,
    None => Some(scaffold_prompt(&format!("Project name ({def}): "), "pass name or --yes", r)?.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or(def),
  };
  ensure(!(name.is_empty() || name.bytes().any(|b| b == 0)), || "invalid project name")?;
  let root = cordis_fs::normalize_lexical_path(&if name == "." { cwd.to_path_buf() } else { cwd.join(&name) });
  let proj = root.file_name().and_then(|s| s.to_str()).unwrap_or(&name);
  enum ResolvedSource {
    Builtin(BuiltinTemplate, PluginLang, &'static [TemplateFile]),
    Git(String, Vec<(String, Vec<u8>, bool)>),
  }
  let source = if let Some(git_url) = a.from_git.as_deref() {
    ensure(a.template.is_none(), || "cannot use `--from-git` and `--template` together")?;
    ensure(a.lang.is_none(), || "cannot use `--from-git` and `--lang` together")?;
    let files = fetch_git_template_files(git_url, a.branch.as_deref(), a.subdir.as_deref())?;
    ResolvedSource::Git(git_url.trim().to_owned(), files)
  } else {
    ensure(a.branch.is_none() && a.subdir.is_none(), || "`--branch` and `--subdir` require `--from-git <url>`")?;
    let tpl = pick_tpl(a, o, r)?;
    let lang = match a.lang.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      Some(raw) => PluginLang::from_name(raw).ok_or_else(|| format_unknown_lang_error(raw))?,
      None => PluginLang::Rust,
    };
    ensure(lang == PluginLang::Rust || tpl != RustApp, || {
      format!("--lang \"{}\" is not supported with `--template rust-app`; use wasm-plugin, wasi-http, wasi-cloud, or wasi-messaging-handler", lang.name())
    })?;
    ResolvedSource::Builtin(tpl, lang, lang.template_files(tpl))
  };
  let st = probe_target_state(&root)?;
  let ign = match st {
    File if a.ignore_existing => return Err("not a directory; --ignore-existing".into()),
    File if a.yes && !a.forced && !a.dry_run => return Err("not a directory; pass --force".into()),
    NonEmptyDir if a.forced => (ensure_safe_overwrite_target(&root, cwd, proj)?, false).1,
    NonEmptyDir if a.ignore_existing => true,
    NonEmptyDir if a.yes => return Err("is not empty; --force or --ignore-existing".into()),
    NotFound | EmptyDir => false,
    _ if a.forced || a.dry_run => false,
    File => match scaffold_prompt("Remove existing files and continue? (Y/n) ", "pass --force", r)?.trim().to_ascii_lowercase().as_str() {
      "" | "y" | "yes" => false,
      _ => return Ok(()),
    },
    NonEmptyDir => {
      println!("  Target directory \"{proj}\" is not empty.\n  1) Cancel operation\n  2) Remove existing files and continue\n  3) Ignore files and continue");
      loop {
        match scaffold_prompt("Select an action [1-3] (1): ", "pass --force or --ignore-existing", r)?.trim().to_ascii_lowercase().as_str() {
          "" | "1" | "cancel" | "c" | "n" | "no" => return Ok(()),
          "2" | "remove" | "overwrite" | "y" | "yes" => break (ensure_safe_overwrite_target(&root, cwd, proj)?, false).1,
          "3" | "ignore" | "ignore-existing" | "i" => break true,
          _ => eprintln!("Invalid selection."),
        }
      }
    }
  };
  const NO_GIT: &str = "requested `--git`, but `git` was not found on PATH; omit `--git`";
  let git_ok = !a.git || std::process::Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success());
  if a.dry_run {
    let act = match st {
      NonEmptyDir if a.forced => "overwrite non-empty directory",
      NonEmptyDir if a.ignore_existing => "scaffold ignoring existing files",
      _ => "scaffold",
    };
    let (pre, sep) = if name == "." { ("", "") } else { (proj, "/") };
    match &source {
      ResolvedSource::Builtin(tpl, _, tpl_files) => {
        println!("  Dry run (no files will be modified)\n  Target action: {act} \"{proj}\"\n  Template: {} (built-in offline)\n  Planned files:", tpl.name());
        tpl_files.iter().try_for_each(|f| validate_template_rel_path(f.path).map(|_| println!("    - {pre}{sep}{}", f.path)))?;
      }
      ResolvedSource::Git(url, files) => {
        println!("  Dry run (no files will be modified)\n  Target action: {act} \"{proj}\"\n  Template: {url} (git)\n  Planned files:");
        files.iter().try_for_each(|(p, _, _)| validate_template_rel_path(p).map(|_| println!("    - {pre}{sep}{p}")))?;
      }
    }
    a.git.then(|| println!("  Planned git: {}", if git_ok { "git init" } else { "unavailable\n" }));
    return ensure(git_ok, || NO_GIT.into());
  }
  ensure(git_ok, || NO_GIT)?;
  prepare_dir(&root, cwd, proj, &st, ign)?;
  match &source {
    ResolvedSource::Builtin(tpl, _, tpl_files) => {
      say(&format!("  Scaffolding {} project in {proj} ...", tpl.name()));
      write_resolved_template_files(&root, proj, tpl_files, ign)?;
    }
    ResolvedSource::Git(url, files) => {
      say(&format!("  Scaffolding project in {proj} from {url} ..."));
      write_template_entries(&root, proj, files.iter().map(|(p, b, r)| (p.as_str(), b.as_slice(), *r)), ign)?;
    }
  }
  let done_label = if c_out { "\x1b[32mDone.\x1b[0m" } else { "Done." };
  say(&format!("  {done_label}\n"));
  if a.git {
    say("  Initializing git repository ...");
    let out = std::process::Command::new("git").arg("init").current_dir(&root).output()?;
    ensure(out.status.success(), || String::from_utf8_lossy(&out.stderr).trim().to_owned())?;
    say(&format!("  {done_label}\n"));
  }
  let false = quiet else { return Ok(()) };
  let cd = root.strip_prefix(cwd).ok().filter(|p| !p.as_os_str().is_empty()).map_or(String::new(), |p| format!("  cd {}\n", p.display()));
  let (id, sk, pk) = (to_valid_cargo_name(proj).replace('-', "_"), DEFAULT_SECRET_KEY_PATH, DEFAULT_PUBLIC_KEY_PATH);
  match source {
    ResolvedSource::Git(_, _) => print!("  Next steps:\n\n{cd}  cordis check\n  cordis doctor\n  cordis run\n\n"),
    ResolvedSource::Builtin(RustApp, _, _) => print!("  You can build and run it with:\n\n{cd}  cargo check\n  cargo test\n  cargo run\n  cordis check\n  cordis doctor\n  cordis run\n\n"),
    ResolvedSource::Builtin(_, lang, _) if lang != PluginLang::Rust => {
      print!("  Next steps:\n\n{cd}  cordis check\n  cordis dev\n  cordis doctor\n  cordis keygen\n  cordis build --sign-key {sk}\n  cordis run --trust-key {pk}\n\n")
    }
    ResolvedSource::Builtin(tpl, _, _) => {
      let (w, extra) = match tpl {
        WasmPlugin => ("", format!("  cordis run --wasm ./target/wasm32-wasip2/release/{id}.wasm --trust-key {pk}\n")),
        _ => (tpl.name(), String::new()),
      };
      let (wit_line, world_arg) = if w.is_empty() { (String::new(), String::new()) } else { (format!("  cordis wit export --world {w} --out ./wit\n"), format!(" --world {w}")) };
      print!(
        "  Next steps:\n\n{cd}  cargo test\n  cordis dev\n  cordis check\n  cordis doctor\n\
         {wit_line}  cordis keygen\n  cordis build --release{world_arg} --sign-key {sk}\n  cordis run --trust-key {pk}\n{extra}\n"
      );
    }
  }
  Ok(())
}
fn pick_tpl<R: BufRead>(a: &CreateArgs, o: &ScaffoldOptions, r: &mut R) -> ScaffoldRes<BuiltinTemplate> {
  let t = a.template.as_deref().unwrap_or("").trim();
  let true = t.is_empty() else { return BuiltinTemplate::from_name(t).ok_or_else(|| format_unknown_template_error(t).into()) };
  let false = a.yes else { return Ok(BuiltinTemplate::from_name(&o.template).unwrap_or(BuiltinTemplate::RustApp)) };
  let (eof, msg) = (format!("pass --template <{SUPPORTED_TEMPLATE_NAMES}> or --yes"), format!("Template [1-{} or name] (rust-app): ", BUILTIN_TEMPLATES.len()));
  prompt_template_choice("Select a template:", BUILTIN_TEMPLATES, BuiltinTemplate::RustApp, &msg, &eof, r)
}
