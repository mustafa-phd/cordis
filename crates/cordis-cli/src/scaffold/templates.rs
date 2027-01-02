use crate::cli::find_closest_match;
use crate::{CANONICAL_CORDIS_PLUGIN_WIT, CANONICAL_WASI_CLOUD_WIT_FILES, CANONICAL_WASI_HTTP_WIT_FILES, SUPPORTED_PLUGIN_LANGS, SUPPORTED_TEMPLATE_NAMES};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateFile {
  pub path: &'static str,
  pub contents: &'static str,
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
      tf("rust-toolchain.toml", include_str!(concat!("../../templates/", $toolchain))),
      tf("Cargo.toml", include_str!(concat!("../../templates/", $dir, "/Cargo.toml.tmpl"))),
      tf("cordis.yml", include_str!(concat!("../../templates/", $dir, "/cordis.yml"))),
      tf("src/lib.rs", include_str!(concat!("../../templates/", $dir, "/src/lib.rs"))),
      $($extra,)*
      tf(".gitignore", include_str!("../../templates/shared/gitignore.tmpl")),
      tf("README.md", include_str!(concat!("../../templates/", $dir, "/README.md"))),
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
      tf("src/main.rs", include_str!("../../templates/rust-app/src/main.rs")),
      tf("tests/health_tests.rs", include_str!("../../templates/rust-app/tests/health_tests.rs")),
    ),
  ),
  (
    "wasm-plugin",
    "Cordis Rust WASM Component Model plugin (cordis:plugin@1.0.0, cordis-package-sdk, wasm32-wasip2, postcard)",
    common_tpl_files!(
      "wasm-plugin",
      "shared/wasm-rust-toolchain.toml",
      tf("tests/plugin_tests.rs", include_str!("../../templates/wasm-plugin/tests/plugin_tests.rs")),
      tf("wit/cordis-plugin.wit", CANONICAL_CORDIS_PLUGIN_WIT),
    ),
  ),
  (
    "wasi-http",
    "Cordis Rust WASI HTTP proxy plugin (wasi:http/proxy, wasm32-wasip2, declarative HTTP routes)",
    common_tpl_files!("wasi-http", "shared/wasm-rust-toolchain.toml", tf("tests/http_tests.rs", include_str!("../../templates/wasi-http/tests/http_tests.rs")),),
  ),
  (
    "wasi-cloud",
    "Cordis Rust WASI Cloud plugin (cordis:wasi-cloud, wasm32-wasip2, keyvalue/config/logging)",
    common_tpl_files!("wasi-cloud", "shared/wasm-rust-toolchain.toml", tf("tests/cloud_tests.rs", include_str!("../../templates/wasi-cloud/tests/cloud_tests.rs")),),
  ),
  (
    "wasi-messaging-handler",
    "Cordis Rust WASI Messaging handler plugin (wasi:messaging/incoming-handler, wasm32-wasip2)",
    common_tpl_files!("wasi-messaging-handler", "shared/wasm-rust-toolchain.toml", tf("tests/messaging_tests.rs", include_str!("../../templates/wasi-messaging-handler/tests/messaging_tests.rs")),),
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
const SHARED_GITIGNORE: &str = include_str!("../../templates/shared/gitignore.tmpl");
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
  "\ndeclare module 'wasi:logging/logging@0.1.0-draft' {\n  export type Level = 'trace' | 'debug' | 'info' | 'warn' | 'error' | 'critical';\n  export function log(level: Level, context: string, message: string): void;\n}\n\ndeclare module 'wasi:clocks/wall-clock@0.2.0' {\n  export interface Datetime { seconds: bigint; nanoseconds: number; }\n  export function now(): Datetime;\n  export function resolution(): Datetime;\n}\n\ndeclare module 'cordis:sql/store@0.1.0' {\n  export type SqlValue =\n    | { tag: 'null' }\n    | { tag: 'bool'; val: boolean }\n    | { tag: 's64'; val: bigint }\n    | { tag: 'f64'; val: number }\n    | { tag: 'text'; val: string }\n    | { tag: 'blob'; val: Uint8Array };\n  export interface Column { name: string; typeName: string; }\n  export interface RowSet { columns: Column[]; rows: SqlValue[][]; }\n  export interface ExecuteResult { rowsAffected: bigint; lastInsertId?: bigint; }\n  export type Error =\n    | { tag: 'access-denied'; val: string }\n    | { tag: 'invalid-query'; val: string }\n    | { tag: 'timeout' }\n    | { tag: 'connection'; val: string }\n    | { tag: 'limit-exceeded'; val: string }\n    | { tag: 'other'; val: string };\n  export class Transaction {\n    query(sql: string, params: SqlValue[]): RowSet;\n    execute(sql: string, params: SqlValue[]): ExecuteResult;\n    commit(): void;\n    rollback(): void;\n    [Symbol.dispose](): void;\n  }\n  export class Connection {\n    query(sql: string, params: SqlValue[]): RowSet;\n    execute(sql: string, params: SqlValue[]): ExecuteResult;\n    begin(): Transaction;\n    [Symbol.dispose](): void;\n  }\n  export function open(database: string): Connection;\n}\n\ndeclare module 'wasi:keyvalue/store@0.2.0-draft2' {\n  export type Error =\n    | { tag: 'no-such-store' }\n    | { tag: 'access-denied' }\n    | { tag: 'other'; val: string };\n  export interface KeyResponse { keys: string[]; cursor?: string; }\n  export class Bucket {\n    get(key: string): Uint8Array | undefined;\n    set(key: string, value: Uint8Array): void;\n    delete(key: string): void;\n    exists(key: string): boolean;\n    listKeys(cursor?: string): KeyResponse;\n    [Symbol.dispose](): void;\n  }\n  export function open(identifier: string): Bucket;\n}\n\ndeclare module 'wasi:keyvalue/atomics@0.2.0-draft2' {\n  import type { Bucket } from 'wasi:keyvalue/store@0.2.0-draft2';\n  export class Cas {\n    static new(bucket: Bucket, key: string): Cas;\n    current(): Uint8Array | undefined;\n    [Symbol.dispose](): void;\n  }\n  export function increment(bucket: Bucket, key: string, delta: bigint): bigint;\n  export function swap(cas: Cas, value: Uint8Array): void;\n}\n\ndeclare module 'wasi:keyvalue/batch@0.2.0-draft2' {\n  import type { Bucket } from 'wasi:keyvalue/store@0.2.0-draft2';\n  export function getMany(bucket: Bucket, keys: string[]): Array<[string, Uint8Array | undefined]>;\n  export function setMany(bucket: Bucket, keyValues: Array<[string, Uint8Array]>): void;\n  export function deleteMany(bucket: Bucket, keys: string[]): void;\n}\n\ndeclare module 'wasi:blobstore/types@0.2.0-draft' {\n  export type ContainerName = string;\n  export type ObjectName = string;\n  export type ObjectSize = bigint;\n  export type Timestamp = bigint;\n  export type Error = string;\n  export interface ContainerMetadata { name: ContainerName; createdAt: Timestamp; }\n  export interface ObjectMetadata { name: ObjectName; container: ContainerName; createdAt: Timestamp; size: ObjectSize; }\n  export interface ObjectId { container: ContainerName; object: ObjectName; }\n  export class OutgoingValue {\n    static newOutgoingValue(): OutgoingValue;\n    outgoingValueWriteBody(): unknown;\n    static finish(body: OutgoingValue): void;\n    [Symbol.dispose](): void;\n  }\n  export class IncomingValue {\n    static incomingValueConsumeSync(this_: IncomingValue): Uint8Array;\n    static incomingValueConsumeAsync(this_: IncomingValue): unknown;\n    size(): ObjectSize;\n    [Symbol.dispose](): void;\n  }\n}\n\ndeclare module 'wasi:blobstore/container@0.2.0-draft' {\n  import type { ContainerMetadata, IncomingValue, ObjectMetadata, ObjectName, OutgoingValue } from 'wasi:blobstore/types@0.2.0-draft';\n  export class StreamObjectNames {\n    readStreamObjectNames(len: bigint): [ObjectName[], boolean];\n    skipStreamObjectNames(num: bigint): [bigint, boolean];\n    [Symbol.dispose](): void;\n  }\n  export class Container {\n    name(): string;\n    info(): ContainerMetadata;\n    getData(name: ObjectName, start: bigint, end: bigint): IncomingValue;\n    writeData(name: ObjectName, data: OutgoingValue): void;\n    listObjects(): StreamObjectNames;\n    deleteObject(name: ObjectName): void;\n    deleteObjects(names: ObjectName[]): void;\n    hasObject(name: ObjectName): boolean;\n    objectInfo(name: ObjectName): ObjectMetadata;\n    clear(): void;\n    [Symbol.dispose](): void;\n  }\n}\n\ndeclare module 'wasi:blobstore/blobstore@0.2.0-draft' {\n  import type { Container } from 'wasi:blobstore/container@0.2.0-draft';\n  import type { ContainerName, ObjectId } from 'wasi:blobstore/types@0.2.0-draft';\n  export function createContainer(name: ContainerName): Container;\n  export function getContainer(name: ContainerName): Container;\n  export function deleteContainer(name: ContainerName): void;\n  export function containerExists(name: ContainerName): boolean;\n  export function copyObject(src: ObjectId, dest: ObjectId): void;\n  export function moveObject(src: ObjectId, dest: ObjectId): void;\n}\n\ndeclare module 'wasi:config/store@0.2.0-rc.1' {\n  export type Error = { tag: 'upstream'; val: string } | { tag: 'io'; val: string };\n  export function get(key: string): string | undefined;\n  export function getAll(): Array<[string, string]>;\n}\n\ndeclare module 'wasi:messaging/types@0.2.0-draft' {\n  export type Topic = string;\n  export type Metadata = Array<[string, string]>;\n  export type Error =\n    | { tag: 'timeout' }\n    | { tag: 'connection'; val: string }\n    | { tag: 'permission-denied'; val: string }\n    | { tag: 'other'; val: string };\n  export class Client {\n    static connect(name: string): Client;\n    disconnect(): void;\n    [Symbol.dispose](): void;\n  }\n  export class Message {\n    constructor(data: Uint8Array);\n    topic(): Topic | undefined;\n    contentType(): string | undefined;\n    setContentType(contentType: string): void;\n    data(): Uint8Array;\n    setData(data: Uint8Array): void;\n    metadata(): Metadata | undefined;\n    addMetadata(key: string, value: string): void;\n    setMetadata(meta: Metadata): void;\n    removeMetadata(key: string): void;\n    [Symbol.dispose](): void;\n  }\n}\n\ndeclare module 'wasi:messaging/producer@0.2.0-draft' {\n  import type { Client, Message, Topic } from 'wasi:messaging/types@0.2.0-draft';\n  export function send(c: Client, topic: Topic, message: Message): void;\n}\n\ndeclare module 'wasi:messaging/request-reply@0.2.0-draft' {\n  import type { Client, Message, Topic } from 'wasi:messaging/types@0.2.0-draft';\n  export interface RequestOptions { timeoutMs?: number; expectedReplies?: number; }\n  export function request(c: Client, topic: Topic, message: Message, options?: RequestOptions): Message[];\n  export function reply(replyTo: Message, message: Message): void;\n}\n\ndeclare module 'wasmcloud:secrets/store@0.1.0-draft' {\n  export type SecretsError =\n    | { tag: 'upstream'; val: string }\n    | { tag: 'io'; val: string }\n    | { tag: 'not-found' };\n  export type SecretValue =\n    | { tag: 'string'; val: string }\n    | { tag: 'binary'; val: Uint8Array };\n  export class Secret {\n    [Symbol.dispose](): void;\n  }\n  export function get(key: string): Secret;\n  export function getOpaque(key: string, field?: string): Secret;\n}\n\ndeclare module 'wasmcloud:secrets/reveal@0.1.0-draft' {\n  import type { Secret, SecretValue } from 'wasmcloud:secrets/store@0.1.0-draft';\n  export type { SecretValue };\n  export function reveal(s: Secret): SecretValue;\n}\n\ndeclare module 'wasi:otel/types@0.2.0-rc.2' {\n  export type Key = string;\n  export type Value = string;\n  export interface KeyValue { key: Key; value: Value; }\n  export interface Resource { attributes: KeyValue[]; schemaUrl?: string; }\n  export interface InstrumentationScope { name: string; version?: string; schemaUrl?: string; attributes: KeyValue[]; }\n}\n\ndeclare module 'wasi:otel/tracing@0.2.0-rc.2' {\n  import type { Datetime } from 'wasi:clocks/wall-clock@0.2.0';\n  import type { InstrumentationScope, KeyValue } from 'wasi:otel/types@0.2.0-rc.2';\n  export interface TraceFlags { sampled?: boolean; }\n  export interface SpanContext { traceId: string; spanId: string; traceFlags: TraceFlags; isRemote: boolean; traceState: Array<[string, string]>; }\n  export type SpanKind = 'client' | 'server' | 'producer' | 'consumer' | 'internal';\n  export interface Event { name: string; time: Datetime; attributes: KeyValue[]; }\n  export interface Link { spanContext: SpanContext; attributes: KeyValue[]; droppedAttributes: number; }\n  export type Status = { tag: 'unset' } | { tag: 'ok' } | { tag: 'error'; val: string };\n  export interface SpanData {\n    spanContext: SpanContext;\n    parentSpanId: string;\n    spanKind: SpanKind;\n    name: string;\n    startTime: Datetime;\n    endTime: Datetime;\n    attributes: KeyValue[];\n    events: Event[];\n    links: Link[];\n    status: Status;\n    instrumentationScope: InstrumentationScope;\n    droppedAttributes: number;\n    droppedEvents: number;\n    droppedLinks: number;\n  }\n  export function onStart(context: SpanContext): void;\n  export function onEnd(span: SpanData): void;\n  export function outerSpanContext(): SpanContext;\n}\n\ndeclare module 'wasi:otel/metrics@0.2.0-rc.2' {\n  import type { Datetime } from 'wasi:clocks/wall-clock@0.2.0';\n  import type { InstrumentationScope, KeyValue, Resource } from 'wasi:otel/types@0.2.0-rc.2';\n  export type Temporality = 'cumulative' | 'delta' | 'low-memory';\n  export type MetricNumber = { tag: 'float'; val: number } | { tag: 'int'; val: bigint } | { tag: 'uint'; val: bigint };\n  export interface Exemplar { filteredAttributes: KeyValue[]; time: Datetime; value: MetricNumber; spanId: string; traceId: string; }\n  export interface GaugeDataPoint { attributes: KeyValue[]; value: MetricNumber; exemplars: Exemplar[]; }\n  export interface Gauge { dataPoints: GaugeDataPoint[]; startTime?: Datetime; time: Datetime; }\n  export interface SumDataPoint { attributes: KeyValue[]; value: MetricNumber; exemplars: Exemplar[]; }\n  export interface Sum { dataPoints: SumDataPoint[]; startTime: Datetime; time: Datetime; temporality: Temporality; isMonotonic: boolean; }\n  export interface HistogramDataPoint { attributes: KeyValue[]; count: bigint; bounds: number[]; bucketCounts: bigint[]; min?: MetricNumber; max?: MetricNumber; sum: MetricNumber; exemplars: Exemplar[]; }\n  export interface Histogram { dataPoints: HistogramDataPoint[]; startTime: Datetime; time: Datetime; temporality: Temporality; }\n  export interface ExponentialBucket { offset: number; counts: bigint[]; }\n  export interface ExponentialHistogramDataPoint { attributes: KeyValue[]; count: bigint; min?: MetricNumber; max?: MetricNumber; sum: MetricNumber; scale: number; zeroCount: bigint; positiveBucket: ExponentialBucket; negativeBucket: ExponentialBucket; zeroThreshold: number; exemplars: Exemplar[]; }\n  export interface ExponentialHistogram { dataPoints: ExponentialHistogramDataPoint[]; startTime: Datetime; time: Datetime; temporality: Temporality; }\n  export type AggregatedMetrics = { tag: 'f64'; val: MetricData } | { tag: 'u64'; val: MetricData } | { tag: 's64'; val: MetricData };\n  export type MetricData = { tag: 'gauge'; val: Gauge } | { tag: 'sum'; val: Sum } | { tag: 'histogram'; val: Histogram } | { tag: 'exponential-histogram'; val: ExponentialHistogram };\n  export interface Metric { name: string; description: string; unit: string; data: AggregatedMetrics; }\n  export interface ScopeMetrics { scope: InstrumentationScope; metrics: Metric[]; }\n  export interface ResourceMetrics { resource: Resource; scopeMetrics: ScopeMetrics[]; }\n  export function export_(rm: ResourceMetrics): void;\n}\n\ndeclare module 'wasi:otel/logs@0.2.0-rc.2' {\n  import type { Datetime } from 'wasi:clocks/wall-clock@0.2.0';\n  import type { InstrumentationScope, KeyValue, Value } from 'wasi:otel/types@0.2.0-rc.2';\n  export interface LogRecord {\n    timestamp?: Datetime;\n    observedTimestamp?: Datetime;\n    severityText?: string;\n    severityNumber?: number;\n    body?: Value;\n    attributes?: KeyValue[];\n    eventName?: string;\n    resource?: KeyValue[];\n    instrumentationScope?: InstrumentationScope;\n    traceId?: string;\n    spanId?: string;\n    traceFlags?: number;\n  }\n  export function onEmit(data: LogRecord): void;\n}\n"
);

pub(super) fn render_plugin_yaml_entry(tpl: BuiltinTemplate, id: &str, name_yaml: &str, source_yaml: &str, toolchain: &str, profile: &str) -> String {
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
      "#include \"plugin.h\"\n#include <string.h>\n\nbool exports_cordis_plugin_guest_apply(plugin_list_u8_t *cfg, plugin_string_t *err) {\n  plugin_list_u8_free(cfg);\n  plugin_string_t svc = { .ptr = (uint8_t *)\"{{project_name}}\", .len = sizeof(\"{{project_name}}\") - 1 };\n  return cordis_plugin_host_provide(&svc, err);\n}\nbool exports_cordis_plugin_guest_on_event(plugin_string_t *topic, plugin_list_u8_t *payload, plugin_string_t *err) {\n  plugin_string_free(topic);\n  plugin_list_u8_free(payload);\n  (void)err;\n  return true;\n}\nbool exports_cordis_plugin_guest_on_call(plugin_string_t *svc, plugin_string_t *m, plugin_list_u8_t *a, plugin_list_u8_t *ret, plugin_string_t *err) {\n  plugin_string_free(svc);\n  plugin_string_free(m);\n  plugin_list_u8_free(a);\n  (void)err;\n  ret->ptr = NULL; ret->len = 0;\n  return true;\n}\nvoid exports_cordis_plugin_guest_dispose(void) {\n  plugin_string_t ev = { .ptr = (uint8_t *)\"lifecycle:disposed\", .len = 18 };\n  plugin_list_u8_t payload = { .ptr = NULL, .len = 0 };\n  uint32_t delivered = 0;\n  plugin_string_t err = { 0 };\n  if (!cordis_plugin_host_emit(&ev, &payload, &delivered, &err)) {\n    plugin_string_free(&err);\n  }\n}\n",
    )],
    (BuiltinTemplate::WasmPlugin, PluginLang::Cpp) => &[tf(
      "src/plugin.cpp",
      "extern \"C\" {\n#include \"plugin.h\"\n}\n\nextern \"C\" bool exports_cordis_plugin_guest_apply(plugin_list_u8_t *cfg, plugin_string_t *err) {\n  plugin_list_u8_free(cfg);\n  plugin_string_t svc{reinterpret_cast<uint8_t *>(const_cast<char *>(\"{{project_name}}\")), sizeof(\"{{project_name}}\") - 1};\n  return cordis_plugin_host_provide(&svc, err);\n}\nextern \"C\" bool exports_cordis_plugin_guest_on_event(plugin_string_t *topic, plugin_list_u8_t *payload, plugin_string_t *) {\n  plugin_string_free(topic);\n  plugin_list_u8_free(payload);\n  return true;\n}\nextern \"C\" bool exports_cordis_plugin_guest_on_call(plugin_string_t *svc, plugin_string_t *m, plugin_list_u8_t *a, plugin_list_u8_t *ret, plugin_string_t *) {\n  plugin_string_free(svc);\n  plugin_string_free(m);\n  plugin_list_u8_free(a);\n  ret->ptr = nullptr; ret->len = 0;\n  return true;\n}\nextern \"C\" void exports_cordis_plugin_guest_dispose(void) {\n  plugin_string_t ev{reinterpret_cast<uint8_t *>(const_cast<char *>(\"lifecycle:disposed\")), 18};\n  plugin_list_u8_t payload{nullptr, 0};\n  uint32_t delivered = 0;\n  plugin_string_t err{};\n  if (!cordis_plugin_host_emit(&ev, &payload, &delivered, &err)) {\n    plugin_string_free(&err);\n  }\n}\n",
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
      "#include \"wasi_cloud_plugin.h\"\n#include <stddef.h>\n\nbool exports_cordis_plugin_guest_apply(wasi_cloud_plugin_list_u8_t *cfg, wasi_cloud_plugin_string_t *err) {\n  wasi_cloud_plugin_list_u8_free(cfg);\n  wasi_cloud_plugin_string_t svc = { .ptr = (uint8_t *)\"{{project_name}}\", .len = sizeof(\"{{project_name}}\") - 1 };\n  if (!cordis_plugin_host_provide(&svc, err)) {\n    return false;\n  }\n  wasi_cloud_plugin_string_t msg = { .ptr = (uint8_t *)\"initialized\", .len = 11 };\n  wasi_logging_logging_log(WASI_LOGGING_LOGGING_LEVEL_INFO, &svc, &msg);\n  return true;\n}\nbool exports_cordis_plugin_guest_on_event(wasi_cloud_plugin_string_t *topic, wasi_cloud_plugin_list_u8_t *payload, wasi_cloud_plugin_string_t *err) {\n  wasi_cloud_plugin_string_free(topic);\n  wasi_cloud_plugin_list_u8_free(payload);\n  (void)err;\n  return true;\n}\nbool exports_cordis_plugin_guest_on_call(wasi_cloud_plugin_string_t *svc, wasi_cloud_plugin_string_t *m, wasi_cloud_plugin_list_u8_t *a, wasi_cloud_plugin_list_u8_t *ret, wasi_cloud_plugin_string_t *err) {\n  wasi_cloud_plugin_string_free(svc);\n  wasi_cloud_plugin_string_free(m);\n  wasi_cloud_plugin_list_u8_free(a);\n  (void)err;\n  ret->ptr = NULL; ret->len = 0;\n  return true;\n}\nvoid exports_cordis_plugin_guest_dispose(void) {}\n",
    )],
    (BuiltinTemplate::WasiCloud, PluginLang::Cpp) => &[tf(
      "src/plugin.cpp",
      "extern \"C\" {\n#include \"wasi_cloud_plugin.h\"\n}\n\nextern \"C\" bool exports_cordis_plugin_guest_apply(wasi_cloud_plugin_list_u8_t *cfg, wasi_cloud_plugin_string_t *err) {\n  wasi_cloud_plugin_list_u8_free(cfg);\n  wasi_cloud_plugin_string_t svc{reinterpret_cast<uint8_t *>(const_cast<char *>(\"{{project_name}}\")), sizeof(\"{{project_name}}\") - 1};\n  if (!cordis_plugin_host_provide(&svc, err)) {\n    return false;\n  }\n  wasi_cloud_plugin_string_t msg{reinterpret_cast<uint8_t *>(const_cast<char *>(\"initialized\")), 11};\n  wasi_logging_logging_log(WASI_LOGGING_LOGGING_LEVEL_INFO, &svc, &msg);\n  return true;\n}\nextern \"C\" bool exports_cordis_plugin_guest_on_event(wasi_cloud_plugin_string_t *topic, wasi_cloud_plugin_list_u8_t *payload, wasi_cloud_plugin_string_t *) {\n  wasi_cloud_plugin_string_free(topic);\n  wasi_cloud_plugin_list_u8_free(payload);\n  return true;\n}\nextern \"C\" bool exports_cordis_plugin_guest_on_call(wasi_cloud_plugin_string_t *svc, wasi_cloud_plugin_string_t *m, wasi_cloud_plugin_list_u8_t *a, wasi_cloud_plugin_list_u8_t *ret, wasi_cloud_plugin_string_t *) {\n  wasi_cloud_plugin_string_free(svc);\n  wasi_cloud_plugin_string_free(m);\n  wasi_cloud_plugin_list_u8_free(a);\n  ret->ptr = nullptr; ret->len = 0;\n  return true;\n}\nextern \"C\" void exports_cordis_plugin_guest_dispose(void) {}\n",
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
    (BuiltinTemplate::WasiMessagingHandler, PluginLang::Js) => {
      &[tf("package.json", SHARED_JS_PACKAGE_JSON), tf("src/plugin.js", "export const incomingHandler = {\n  handle(message) {\n    message[Symbol.dispose]();\n  },\n};\n")]
    }
    (BuiltinTemplate::WasiMessagingHandler, PluginLang::Ts) => &[
      tf("package.json", SHARED_TS_PACKAGE_JSON),
      tf("tsconfig.json", SHARED_TSCONFIG_JSON),
      tf("src/wit.d.ts", SHARED_WASI_CLOUD_DTS),
      tf(
        "src/plugin.ts",
        "import type { Message } from 'wasi:messaging/types@0.2.0-draft';\n\nexport const incomingHandler = {\n  handle(message: Message): void {\n    message[Symbol.dispose]();\n  },\n};\n",
      ),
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

pub fn format_unknown_template_error(tpl: &str) -> String {
  let names: Vec<&str> = BUILTIN_TEMPLATES.iter().map(|t| t.name()).collect();
  format_unknown_choice("template", "templates", tpl, &names, SUPPORTED_TEMPLATE_NAMES, 2)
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
