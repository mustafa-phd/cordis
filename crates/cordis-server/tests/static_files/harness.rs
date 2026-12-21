pub(crate) use std::collections::BTreeMap;
pub(crate) use std::path::{Path, PathBuf};
pub(crate) use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
pub(crate) use std::sync::{Arc, Mutex};
pub(crate) use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) use cordis_core::Context;
pub(crate) use cordis_fs::local::LocalFs;
pub(crate) use cordis_fs::memory::{MemoryFs, MemoryTree};
pub(crate) use cordis_fs::{
    BoxFuture, ByteStream, Capabilities, Fs, FsError, FsErrorCode, FsProvider, FsResult,
    ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps,
};
pub(crate) use cordis_http::{Http, HttpConfig, RedirectMode, RequestConfig};
pub(crate) use cordis_server::static_files::{Disposition, DotfilesPolicy, StaticConfig, register};
pub(crate) use cordis_server::{
    HttpResponseData, RouteOptions, Server, ServerConfig, ServerIntercept, ServerLogger,
};
pub(crate) use futures_util::stream::{self, StreamExt};
pub(crate) use url::Url;

pub(crate) const PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x64, 0x60, 0xF8, 0x5F,
    0x0F, 0x00, 0x02, 0x87, 0x01, 0x80, 0xEB, 0x47, 0xBA, 0x92, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

pub(crate) fn make_zip(name: &str, size: usize) -> Vec<u8> {
    let filename = name.as_bytes();
    let mut local = [0u8; 30];
    local[0..4].copy_from_slice(&0x0403_4B50u32.to_le_bytes());
    local[4..6].copy_from_slice(&10u16.to_le_bytes());
    local[18..22].copy_from_slice(&(size as u32).to_le_bytes());
    local[22..26].copy_from_slice(&(size as u32).to_le_bytes());
    local[26..28].copy_from_slice(&(filename.len() as u16).to_le_bytes());

    let mut central = [0u8; 46];
    central[0..4].copy_from_slice(&0x0201_4B50u32.to_le_bytes());
    central[4..6].copy_from_slice(&10u16.to_le_bytes());
    central[6..8].copy_from_slice(&10u16.to_le_bytes());
    central[20..24].copy_from_slice(&(size as u32).to_le_bytes());
    central[24..28].copy_from_slice(&(size as u32).to_le_bytes());
    central[28..30].copy_from_slice(&(filename.len() as u16).to_le_bytes());

    let mut end = [0u8; 22];
    end[0..4].copy_from_slice(&0x0605_4B50u32.to_le_bytes());
    end[8..10].copy_from_slice(&1u16.to_le_bytes());
    end[10..12].copy_from_slice(&1u16.to_le_bytes());
    end[12..16].copy_from_slice(&((central.len() + filename.len()) as u32).to_le_bytes());
    end[16..20].copy_from_slice(&((local.len() + filename.len() + size) as u32).to_le_bytes());

    let mut out = Vec::with_capacity(
        local.len() + filename.len() + size + central.len() + filename.len() + end.len(),
    );
    out.extend_from_slice(&local);
    out.extend_from_slice(filename);
    out.resize(out.len() + size, 0);
    out.extend_from_slice(&central);
    out.extend_from_slice(filename);
    out.extend_from_slice(&end);
    out
}

pub(crate) fn default_site() -> BTreeMap<String, MemoryTree> {
    let mut m = BTreeMap::new();
    m.insert(".secret".to_owned(), MemoryTree::text("sensitive data\n"));
    m.insert(
        "errors/404.html".to_owned(),
        MemoryTree::text("<h1>Not Found</h1>\n"),
    );
    m.insert(
        "hello.html".to_owned(),
        MemoryTree::text("<h1>Hello</h1>\n"),
    );
    m.insert(
        "index.html".to_owned(),
        MemoryTree::text("<h1>Index</h1>\n"),
    );
    m.insert("noext".to_owned(), MemoryTree::text("plain text\n"));
    m.insert(
        "page".to_owned(),
        MemoryTree::text("<h1>Page without extension</h1>\n"),
    );
    m.insert(
        "page.html".to_owned(),
        MemoryTree::text("<h1>Page with extension</h1>\n"),
    );
    m.insert(
        "sub/index.html".to_owned(),
        MemoryTree::text("<h1>Sub Index</h1>\n"),
    );
    m
}

pub(crate) fn build_memory_fs(site_files: BTreeMap<String, MemoryTree>) -> MemoryFs {
    let mem = MemoryFs::new();
    let mut root_tree = BTreeMap::new();
    root_tree.insert("site".to_owned(), MemoryTree::Dir(site_files));
    mem.populate("memory:", &root_tree).unwrap();
    mem
}

pub(crate) struct TestEnv {
    pub(crate) ctx: Context,
    pub(crate) server: Server,
    pub(crate) client: Http,
    pub(crate) url: String,
    pub(crate) _mount: cordis_fs::MountGuard,
}

impl TestEnv {
    pub(crate) async fn with_provider(
        config: StaticConfig,
        provider: Arc<dyn FsProvider>,
        prefix: Option<&str>,
    ) -> Self {
        let ctx = Context::new();
        let fs = Fs::with_base_url("memory:///").unwrap();
        let mount = fs.mount("memory:", provider).unwrap();
        let _ = ctx.provide_named("std:fs", Arc::new(fs));

        let server = Server::start(
            &ctx,
            ServerConfig {
                host: "127.0.0.1".to_owned(),
                port: 0,
                ..ServerConfig::default()
            },
        )
        .await
        .unwrap();
        let url = server.public_url();

        if let Some(p) = prefix {
            let scoped = ctx.intercept::<Server>(ServerIntercept {
                path: Some(p.to_owned()),
                ..ServerIntercept::default()
            });
            register(&scoped, config).unwrap();
        } else {
            register(&ctx, config).unwrap();
        }

        let client = Http::register(&ctx, HttpConfig::default()).unwrap();
        Self {
            ctx,
            server,
            client,
            url,
            _mount: mount,
        }
    }

    pub(crate) async fn setup(config: StaticConfig) -> Self {
        let mem = build_memory_fs(default_site());
        Self::with_provider(config, Arc::new(mem), None).await
    }

    pub(crate) async fn setup_files(
        config: StaticConfig,
        files: BTreeMap<String, MemoryTree>,
    ) -> Self {
        let mem = build_memory_fs(files);
        Self::with_provider(config, Arc::new(mem), None).await
    }

    pub(crate) async fn setup_local(root_dir: &Path, mut config: StaticConfig) -> Self {
        let ctx = Context::new();
        let root_url = Url::from_directory_path(root_dir).unwrap();
        if config.root.is_empty() {
            config.root = root_url.as_str().to_owned();
        }
        let fs = Fs::with_base_url(root_url.as_str()).unwrap();
        let mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
        let _ = ctx.provide_named("std:fs", Arc::new(fs));

        let server = Server::start(
            &ctx,
            ServerConfig {
                host: "127.0.0.1".to_owned(),
                port: 0,
                ..ServerConfig::default()
            },
        )
        .await
        .unwrap();
        let url = server.public_url();
        register(&ctx, config).unwrap();
        let client = Http::register(&ctx, HttpConfig::default()).unwrap();
        Self {
            ctx,
            server,
            client,
            url,
            _mount: mount,
        }
    }

    pub(crate) async fn get(&self, path: &str) -> cordis_http::HttpResponse {
        let mut cfg = RequestConfig::new();
        cfg.redirect = RedirectMode::Manual;
        self.client
            .request(&format!("{}{}", self.url, path), cfg)
            .await
            .unwrap()
    }

    pub(crate) async fn req(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> cordis_http::HttpResponse {
        let mut cfg = RequestConfig::new();
        cfg.method = Some(method.to_owned());
        cfg.redirect = RedirectMode::Manual;
        for &(k, v) in headers {
            cfg.config.headers = cfg.config.headers.set(k, v);
        }
        self.client
            .request(&format!("{}{}", self.url, path), cfg)
            .await
            .unwrap()
    }

    pub(crate) async fn dispose(self) {
        let _ = self.ctx.fiber().dispose().await;
    }
}

pub(crate) struct RawResp {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
}

impl RawResp {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) async fn raw_get(port: u16, request_path: &str) -> RawResp {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = format!(
        "GET {request_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    RawResp {
        status,
        headers,
        body: body.to_owned(),
    }
}

pub(crate) fn make_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cordis-static-{label}-{}-{nanos}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(crate) struct TempDirGuard(pub(crate) PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// 1. root
// ============================================================================
