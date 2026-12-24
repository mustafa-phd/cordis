use crate::common::{TestRequest, send, send_raw_chunked, start_server};
use cordis_core::Context;
use cordis_server::accept::negotiate_media_type;
use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie};
use cordis_server::{BodyLimit, Headers, MultipartLimits, POSTCARD_CONTENT_TYPE, Request, Response, RouteOptions, Server, ServerConfig, ServerError, async_handler, async_middleware};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct SearchQuery {
  q: String,
  #[serde(default = "default_page")]
  page: u32,
  tag: Option<String>,
}
fn default_page() -> u32 {
  1
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct OptionalQuery {
  q: Option<String>,
  #[serde(default)]
  limit: u32,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct LoginForm {
  username: String,
  remember: bool,
  note: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct OrgItemParams {
  org: String,
  id: u64,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct PostcardEcho {
  id: u64,
  label: String,
  tags: Vec<String>,
}

#[tokio::test]
async fn extractor_json_form_and_body_limit() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .post_async(&ctx, "/json", |req, res| async move {
      let v: Value = req.json().await?;
      res.json(&json!({ "echo": v }))?;
      Ok(())
    })
    .unwrap();
  server
    .on_with_options(&ctx, "POST", "/limited", RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)), |req, res| async move {
      let v: Value = req.json().await?;
      res.json(&json!({ "echo": v }))?;
      Ok(())
    })
    .unwrap();
  server
    .post_async(&ctx, "/form", |req, res| async move {
      res.json(&req.form().await?)?;
      Ok(())
    })
    .unwrap();

  let ok = send(&server, TestRequest::post("/json").header("content-type", "application/json").body(br#"{"a":1}"#.to_vec())).await;
  assert_eq!(ok.status, 200);
  assert!(ok.text().contains(r#""a":1"#));
  assert_eq!(send(&server, TestRequest::post("/json").body(b"{bad".to_vec())).await.status, 400);
  assert_eq!(send(&server, TestRequest::post("/limited").body(vec![b'x'; 128])).await.status, 413);

  let form = send(&server, TestRequest::post("/form").header("content-type", "application/x-www-form-urlencoded").body(b"name=alice&role=admin".to_vec())).await;
  assert_eq!(form.status, 200);
  assert!(form.text().contains("alice"));
  assert_eq!(send(&server, TestRequest::post("/form").header("content-type", "text/plain").body(b"a=1".to_vec())).await.status, 415);

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn cookie_format_set_cookie_defaults_and_samesite_validation() {
  let set_hdr = format_set_cookie("sid", "sid-123", &CookieOptions::new()).unwrap();
  assert!(set_hdr.contains("HttpOnly") && set_hdr.contains("SameSite=Lax"));
  assert!(format_set_cookie("sid", "val", &CookieOptions { same_site: Some(SameSite::None), secure: false, ..CookieOptions::default() }).is_err());
}

#[tokio::test]
async fn query_param_and_query_as_extractors() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .get_async(&ctx, "/search", |req, res| async move {
      let first_tag = req.query_param("tag").map(str::to_owned);
      let parsed: SearchQuery = req.query_as()?;
      res.json(&json!({ "parsed": parsed, "first_tag": first_tag }))?;
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/optional", |req, res| async move {
      res.json(&req.query_as::<OptionalQuery>()?)?;
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/dup", |req, res| async move {
      let first_tag = req.query_param("tag").map(str::to_owned);
      let pairs: Vec<(String, String)> = req.query_as()?;
      res.json(&json!({ "first_tag": first_tag, "pairs": pairs }))?;
      Ok(())
    })
    .unwrap();

  let resp = send(&server, TestRequest::get("/search?q=hello%20world&tag=rust")).await;
  assert_eq!(resp.status(), 200);
  let body: Value = resp.json();
  assert_eq!((&body["parsed"]["q"], &body["parsed"]["page"], &body["parsed"]["tag"], &body["first_tag"]), (&json!("hello world"), &json!(1), &json!("rust"), &json!("rust")));

  let dup = send(&server, TestRequest::get("/dup?tag=rust&tag=web")).await;
  assert_eq!(dup.status(), 200);
  let body: Value = dup.json();
  assert_eq!(body["first_tag"], "rust");
  assert_eq!(body["pairs"], json!([["tag", "rust"], ["tag", "web"]]));

  let empty_ok = send(&server, TestRequest::get("/optional")).await;
  assert_eq!(empty_ok.status(), 200);
  assert_eq!(empty_ok.json::<OptionalQuery>(), OptionalQuery { q: None, limit: 0 });

  for bad_url in ["/search?q=ok&tag=rust&tag=web", "/search?page=2", "/search?q=ok&page=notanumber"] {
    let r = send(&server, TestRequest::get(bad_url)).await;
    assert_eq!(r.status(), 400, "url={bad_url}");
    assert_eq!(r.json::<Value>()["code"], "INVALID_QUERY");
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn param_as_and_params_as_extractors() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .get_async(&ctx, "/orgs/:org/items/:id", |req, res| async move {
      let id: u64 = req.param_as("id")?;
      let all: OrgItemParams = req.params_as()?;
      assert_eq!(id, all.id);
      res.json(&all)?;
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/missing-param", |req, res| async move {
      let _: u64 = req.param_as("id")?;
      res.text("unreachable");
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/empty-params", |req, res| async move {
      res.json(&req.params_as::<OptionalQuery>()?)?;
      Ok(())
    })
    .unwrap();

  let ok = send(&server, TestRequest::get("/orgs/cordis%20labs/items/42")).await;
  assert_eq!(ok.status(), 200);
  assert_eq!(ok.json::<OrgItemParams>(), OrgItemParams { org: "cordis labs".into(), id: 42 });

  for bad_url in ["/orgs/cordis/items/abc", "/missing-param"] {
    let r = send(&server, TestRequest::get(bad_url)).await;
    assert_eq!(r.status(), 400, "url={bad_url}");
    assert_eq!(r.json::<Value>()["code"], "INVALID_PARAM");
  }

  let empty = send(&server, TestRequest::get("/empty-params")).await;
  assert_eq!(empty.status(), 200);
  assert_eq!(empty.json::<OptionalQuery>(), OptionalQuery { q: None, limit: 0 });

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn form_as_enforces_content_type_body_limit_and_decoding() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .on_with_options(&ctx, "POST", "/login", RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)), |req, res| async move {
      res.json(&req.form_as::<LoginForm>().await?)?;
      Ok(())
    })
    .unwrap();

  let ok =
    send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded; charset=utf-8").body(b"username=alice%40example.com&remember=true&note=hi+there".to_vec()))
      .await;
  assert_eq!(ok.status(), 200);
  assert_eq!(ok.json::<LoginForm>(), LoginForm { username: "alice@example.com".into(), remember: true, note: Some("hi there".into()) });

  assert_eq!(send(&server, TestRequest::post("/login").header("content-type", "application/json").body(b"{}".to_vec())).await.status(), 415);

  let bad = send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded").body(b"username=bob&remember=maybe".to_vec())).await;
  assert_eq!(bad.status(), 400);
  assert_eq!(bad.json::<Value>()["code"], "INVALID_FORM");

  let big = format!("username={}&remember=true", "x".repeat(128));
  let too_big = send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded").body(big.into_bytes())).await;
  assert_eq!(too_big.status(), 413);
  assert_eq!(too_big.json::<Value>()["code"], "PAYLOAD_TOO_LARGE");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn request_and_response_cookie_redirect_and_postcard_helpers() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .get_async(&ctx, "/cookie-read", |req, res| async move {
      res.json(&json!({ "session": req.cookie("session").unwrap_or("missing"), "theme": req.cookie("theme").unwrap_or("none") }))?;
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/cookie-set", |_req, res| async move {
      let sid = CookieOptions::new().with_path("/").with_max_age(3600).with_http_only(true).with_secure(true).with_same_site(SameSite::Strict);
      let theme = CookieOptions::new().with_path("/").with_http_only(false).with_same_site(SameSite::Lax);
      res.set_cookie("session", "tok123", &sid)?.set_cookie("theme", "dark", &theme)?.text("ok");
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/redir-default", |_, res| async move {
      res.redirect("/dashboard")?;
      Ok(())
    })
    .unwrap();
  server
    .post_async(&ctx, "/redir-temp", |_, res| async move {
      res.redirect_temporary("/v2/submit")?;
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/redir-perm", |_, res| async move {
      res.redirect_permanent("https://example.com/new")?;
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/redir-302", |_, res| async move {
      res.redirect_with_status(302, "/found")?;
      Ok(())
    })
    .unwrap();
  server
    .post_async(&ctx, "/postcard", |req, res| async move {
      let mut msg: PostcardEcho = req.postcard().await?;
      msg.tags.push("server".into());
      res.postcard(&msg)?;
      Ok(())
    })
    .unwrap();

  let rc = send(&server, TestRequest::get("/cookie-read").header("cookie", "session=abc123; theme=solarized")).await;
  assert_eq!(rc.status(), 200);
  assert_eq!(rc.json::<Value>(), json!({ "session": "abc123", "theme": "solarized" }));
  assert_eq!(send(&server, TestRequest::get("/cookie-read")).await.json::<Value>()["session"], "missing");

  let rset = send(&server, TestRequest::get("/cookie-set")).await;
  assert_eq!(rset.status(), 200);
  let set_cookies = rset.headers().get_all("set-cookie");
  assert_eq!(set_cookies.len(), 2);
  assert!(
    set_cookies[0].contains("session=tok123")
      && set_cookies[0].contains("Max-Age=3600")
      && set_cookies[0].contains("HttpOnly")
      && set_cookies[0].contains("Secure")
      && set_cookies[0].contains("SameSite=Strict")
  );
  assert!(set_cookies[1].contains("theme=dark") && !set_cookies[1].contains("HttpOnly") && set_cookies[1].contains("SameSite=Lax"));

  for (req, expected_status, expected_loc) in [
    (TestRequest::get("/redir-default"), 303, "/dashboard"),
    (TestRequest::post("/redir-temp"), 307, "/v2/submit"),
    (TestRequest::get("/redir-perm"), 308, "https://example.com/new"),
    (TestRequest::get("/redir-302"), 302, "/found"),
  ] {
    let r = send(&server, req).await;
    assert_eq!(r.status(), expected_status);
    assert_eq!(r.header("location").as_deref(), Some(expected_loc));
    assert!(r.body().is_empty());
  }

  let res = Response::new();
  for bad_loc in ["/ok\r\nSet-Cookie: evil=1", "/ok\nX-Injected: 1", "/ok\r", "/ok\0", ""] {
    assert!(res.redirect(bad_loc).is_err(), "loc={bad_loc:?}");
  }
  assert!(res.redirect_with_status(200, "/ok").is_err());
  assert!(res.redirect_with_status(404, "/ok").is_err());
  assert!(res.set_cookie("bad;name", "val", &CookieOptions::new()).is_err());
  assert!(res.set_cookie("ok", "val", &CookieOptions::new().with_same_site(SameSite::None).with_secure(false)).is_err());

  let payload = PostcardEcho { id: 7, label: "cordis".into(), tags: vec!["rust".into()] };
  let encoded = postcard::to_allocvec(&payload).unwrap();
  let rpc = send(&server, TestRequest::post("/postcard").header("content-type", POSTCARD_CONTENT_TYPE).body(encoded.clone())).await;
  assert_eq!(rpc.status(), 200);
  assert_eq!(rpc.header("content-type").as_deref(), Some(POSTCARD_CONTENT_TYPE));
  assert_eq!(postcard::from_bytes::<PostcardEcho>(rpc.body()).unwrap(), PostcardEcho { id: 7, label: "cordis".into(), tags: vec!["rust".into(), "server".into()] });

  let mut trailing_pc = encoded;
  trailing_pc.extend_from_slice(&[0xaa, 0xbb]);
  for bad_body in [vec![0xff, 0xff], trailing_pc] {
    let r = send(&server, TestRequest::post("/postcard").header("content-type", POSTCARD_CONTENT_TYPE).body(bad_body)).await;
    assert_eq!(r.status(), 400);
    assert_eq!(r.json::<Value>()["code"], "INVALID_POSTCARD");
  }

  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  enum NestedPostcard {
    Leaf(u32),
    Wrap(Box<NestedPostcard>),
  }
  server
    .post_async(&ctx, "/postcard-nested", |req, res| async move {
      res.postcard(&req.postcard::<NestedPostcard>().await?)?;
      Ok(())
    })
    .unwrap();

  let shallow = NestedPostcard::Wrap(Box::new(NestedPostcard::Leaf(42)));
  let shallow_res = send(&server, TestRequest::post("/postcard-nested").header("content-type", POSTCARD_CONTENT_TYPE).body(postcard::to_allocvec(&shallow).unwrap())).await;
  assert_eq!(shallow_res.status(), 200);
  assert_eq!(postcard::from_bytes::<NestedPostcard>(shallow_res.body()).unwrap(), shallow);

  let mut deep = vec![1u8; 200];
  deep.extend_from_slice(&[0, 0]);
  let deep_res = send(&server, TestRequest::post("/postcard-nested").header("content-type", POSTCARD_CONTENT_TYPE).body(deep)).await;
  assert_eq!(deep_res.status(), 400);
  assert_eq!(deep_res.json::<Value>()["code"], "INVALID_POSTCARD");

  server
    .on_with_options(&ctx, "POST", "/postcard-big", RouteOptions::new().with_body_limit(BodyLimit::Unlimited), |req, res| async move {
      let _: Vec<u8> = req.postcard().await?;
      res.text("ok");
      Ok(())
    })
    .unwrap();
  let big_res = send(&server, TestRequest::post("/postcard-big").header("content-type", POSTCARD_CONTENT_TYPE).body(vec![0u8; 4 * 1024 * 1024 + 1])).await;
  assert_eq!(big_res.status(), 413);
  assert_eq!(big_res.json::<Value>()["code"], "PAYLOAD_TOO_LARGE");

  ctx.fiber().dispose().await.unwrap();
}

async fn named_user_handler(req: Request, res: Response) -> Result<(), ServerError> {
  let id: u64 = req.param_as("id")?;
  res.json(&json!({ "user_id": id }))?;
  Ok(())
}

#[tokio::test]
async fn ergonomic_async_handlers_on_server_and_route_group() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server.get_async(&ctx, "/users/:id", named_user_handler).unwrap();
  server
    .post_async(&ctx, "/echo", |req, res| async move {
      res.status(201).text(format!("echo:{}", req.text().await?));
      Ok(())
    })
    .unwrap();
  server
    .on(&ctx, "PUT", "/items/:id", |req, res| async move {
      res.text(format!("put:{}", req.param_as::<u64>("id")?));
      Ok(())
    })
    .unwrap();
  server
    .get(
      &ctx,
      "/chain",
      async_middleware(|_, res, next| async move {
        res.set_header("x-mw", "ran");
        next().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get(
      &ctx,
      "/chain",
      async_handler(|_, res| async move {
        res.text("chained-ok");
        Ok(())
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let api = server.group(&ctx, "/api/v1");
  api.get_async("/users/:id", named_user_handler).unwrap();
  api
    .delete_async("/users/:id", |req, res| async move {
      res.status(200).text(format!("deleted:{}", req.param_as::<u64>("id")?));
      Ok(())
    })
    .unwrap();
  api
    .fallback_async(|req, res| async move {
      res.status(404).text(format!("api-404:{}", req.path()));
      Ok(())
    })
    .unwrap();
  server
    .fallback_async(&ctx, |req, res| async move {
      res.status(404).text(format!("root-404:{}", req.path()));
      Ok(())
    })
    .unwrap();

  assert_eq!(send(&server, TestRequest::get("/users/42")).await.json::<Value>()["user_id"], 42);
  let r2 = send(&server, TestRequest::post("/echo").body(b"hello".to_vec())).await;
  assert_eq!((r2.status(), r2.text().as_str()), (201, "echo:hello"));
  assert_eq!(send(&server, TestRequest::put("/items/9")).await.text(), "put:9");
  let r4 = send(&server, TestRequest::get("/chain")).await;
  assert_eq!((r4.status(), r4.header("x-mw").as_deref(), r4.text().as_str()), (200, Some("ran"), "chained-ok"));
  assert_eq!(send(&server, TestRequest::get("/api/v1/users/99")).await.json::<Value>()["user_id"], 99);
  assert_eq!(send(&server, TestRequest::delete("/api/v1/users/99")).await.text(), "deleted:99");
  let r7 = send(&server, TestRequest::get("/api/v1/unknown")).await;
  assert_eq!((r7.status(), r7.text().as_str()), (404, "api-404:/api/v1/unknown"));
  let r8 = send(&server, TestRequest::get("/missing")).await;
  assert_eq!((r8.status(), r8.text().as_str()), (404, "root-404:/missing"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn extractor_multipart_fields_files_streaming_and_skip() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .post_async(&ctx, "/upload", |req, res| async move {
      let mut mp = req.multipart().await?;
      let mut out = Vec::new();
      while let Some(mut field) = mp.next_field().await? {
        let (name, file_name, ct, tag) =
          (field.name().map(str::to_owned), field.file_name().map(str::to_owned), field.content_type().map(str::to_owned), field.headers().get_first("x-part-tag").map(str::to_owned));
        if name.as_deref() == Some("skip_me") {
          continue;
        }
        let body = match name.as_deref() {
          Some("after_skip") => {
            let mut buf = Vec::new();
            while let Some(chunk) = field.chunk().await? {
              buf.extend_from_slice(&chunk);
            }
            String::from_utf8(buf).unwrap()
          }
          Some("upload") => field.bytes().await?.iter().map(|b| format!("{b:02x}")).collect::<String>(),
          _ => field.text().await?,
        };
        out.push(json!({ "name": name, "file_name": file_name, "content_type": ct, "tag": tag, "body": body }));
      }
      res.json(&out)?;
      Ok(())
    })
    .unwrap();

  let bnd = "cordis-bnd-42";
  let mut payload = Vec::new();
  payload.extend_from_slice(b"preamble text with inline --cordis-bnd-42 ignored\r\n");
  payload.extend_from_slice(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello 🌍\r\n").as_bytes());
  payload.extend_from_slice(
    format!("--{bnd}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"report \\\"1\\\";final.bin\"\r\nContent-Type: application/octet-stream\r\nX-Part-Tag: v1\r\n\r\n").as_bytes(),
  );
  payload.extend_from_slice(&[0x00, 0x01, 0x0d, 0x0a, 0xff, 0xfe]);
  payload.extend_from_slice(format!("\r\n--{bnd}\r\nContent-Disposition: form-data; name=\"empty\"\r\n\r\n\r\n").as_bytes());
  payload.extend_from_slice(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"skip_me\"\r\n\r\nunread payload bytes\r\n").as_bytes());
  payload.extend_from_slice(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"after_skip\"\r\n\r\nstreamed-ok\r\n--{bnd}--\r\n").as_bytes());

  let resp = send(&server, TestRequest::post("/upload").header("content-type", format!("multipart/form-data; boundary=\"{bnd}\"")).body(payload)).await;
  assert_eq!(resp.status(), 200, "body: {}", resp.text());
  let items: Vec<Value> = resp.json();
  assert_eq!(
    items,
    vec![
      json!({ "name": "title", "file_name": null, "content_type": null, "tag": null, "body": "hello 🌍" }),
      json!({ "name": "upload", "file_name": "report \"1\";final.bin", "content_type": "application/octet-stream", "tag": "v1", "body": "00010d0afffe" }),
      json!({ "name": "empty", "file_name": null, "content_type": null, "tag": null, "body": "" }),
      json!({ "name": "after_skip", "file_name": null, "content_type": null, "tag": null, "body": "streamed-ok" }),
    ]
  );

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn extractor_multipart_chunk_split_boundaries() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  async fn read_mp_pairs(mut mp: cordis_server::Multipart) -> Result<Vec<(String, String)>, ServerError> {
    let mut pairs = Vec::new();
    while let Some(field) = mp.next_field().await? {
      pairs.push((field.name().unwrap_or_default().to_owned(), field.text().await?));
    }
    Ok(pairs)
  }

  server
    .post_async(&ctx, "/chunked-mp", |req, res| async move {
      res.json(&read_mp_pairs(req.multipart().await?).await?)?;
      Ok(())
    })
    .unwrap();
  server
    .post_async(&ctx, "/chunked-mp-hdr-limit", |req, res| async move {
      res.json(&read_mp_pairs(req.multipart_with_limits(MultipartLimits::new().with_max_header_bytes(256)).await?).await?)?;
      Ok(())
    })
    .unwrap();

  async fn send_chunked_pieces<C: AsRef<[u8]>>(server: &Server, path: &str, boundary: &str, pieces: &[C]) -> String {
    let header =
      format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", server.port());
    String::from_utf8_lossy(&send_raw_chunked(server, header.as_bytes(), pieces).await).into_owned()
  }

  let bnd = "SplitBoundary99";
  let body = format!("--{bnd}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nfirst\r\nline\r\n--{bnd}\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nsecond-value\r\n--{bnd}--\r\n");
  for chunk_size in [1usize, 3] {
    let chunks: Vec<&[u8]> = body.as_bytes().chunks(chunk_size).collect();
    let text = send_chunked_pieces(&server, "/chunked-mp", bnd, &chunks).await;
    assert!(text.starts_with("HTTP/1.1 200"), "chunk_size={chunk_size} failed: {text}");
    let pairs: Vec<(String, String)> = serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(pairs, vec![("a".into(), "first\r\nline".into()), ("b".into(), "second-value".into())]);
  }

  let hdr_prefix = format!("--{bnd}\r\nContent-Disposition: form-data; name=\"k\"\r\nX-Pad: {}", "p".repeat(160));
  let suffix = format!("ok-val\r\n--{bnd}--\r\n");
  for (split_a, split_b) in [(&b"\r"[..], &b"\n\r\n"[..]), (&b"\r\n"[..], &b"\r\n"[..]), (&b"\r\n\r"[..], &b"\n"[..])] {
    let mut pieces: Vec<Vec<u8>> = hdr_prefix.as_bytes().chunks(17).map(|c| c.to_vec()).collect();
    pieces.extend([split_a.to_vec(), split_b.to_vec(), suffix.as_bytes().to_vec()]);
    let resp = send_chunked_pieces(&server, "/chunked-mp-hdr-limit", bnd, &pieces).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "split ({}, {}) failed: {resp}", split_a.len(), split_b.len());
    let pairs: Vec<(String, String)> = serde_json::from_str(resp.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(pairs, vec![("k".into(), "ok-val".into())]);
  }

  let oversized = format!("--{bnd}\r\nContent-Disposition: form-data; name=\"k\"\r\nX-Big: {}\r\n\r\nval\r\n--{bnd}--\r\n", "z".repeat(260));
  let pieces: Vec<&[u8]> = oversized.as_bytes().chunks(16).collect();
  let resp_413 = send_chunked_pieces(&server, "/chunked-mp-hdr-limit", bnd, &pieces).await;
  assert!(resp_413.starts_with("HTTP/1.1 413"), "expected 413 for fragmented oversized header, got: {resp_413}");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn extractor_multipart_errors_and_limits() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  async fn drain_mp(mut mp: cordis_server::Multipart) -> Result<usize, ServerError> {
    let mut count = 0;
    while let Some(field) = mp.next_field().await? {
      let _ = field.bytes().await?;
      count += 1;
    }
    Ok(count)
  }

  server
    .post_async(&ctx, "/mp", |req, res| async move {
      res.text(format!("count={}", drain_mp(req.multipart().await?).await?));
      Ok(())
    })
    .unwrap();
  server
    .on_with_options(&ctx, "POST", "/mp-body-limit", RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)), |req, res| async move {
      drain_mp(req.multipart().await?).await?;
      res.text("ok");
      Ok(())
    })
    .unwrap();
  server
    .post_async(&ctx, "/mp-limits", |req, res| async move {
      let limits = MultipartLimits::new().with_max_fields(2).with_max_header_bytes(48).with_max_field_bytes(8);
      drain_mp(req.multipart_with_limits(limits).await?).await?;
      res.text("ok");
      Ok(())
    })
    .unwrap();

  let long_bnd = format!("multipart/form-data; boundary={}", "a".repeat(71));
  let big_body = format!("--lim\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n{}\r\n--lim--\r\n", "x".repeat(128));
  let big_hdr = format!("--mh\r\nContent-Disposition: form-data; name=\"a\"\r\nX-Pad: {}\r\n\r\nok\r\n--mh--\r\n", "z".repeat(64));
  let cases: Vec<(&str, Option<&str>, &[u8], u16)> = vec![
    ("/mp", None, b"--b--\r\n", 415),
    ("/mp", Some("application/json"), b"{}", 415),
    ("/mp", Some("multipart/form-data"), b"--b--\r\n", 400),
    ("/mp", Some("multipart/form-data; boundary=\"\""), b"--\r\n", 400),
    ("/mp", Some(&long_bnd), b"--a--\r\n", 400),
    ("/mp", Some("multipart/form-data; boundary=\"abc \""), b"--abc --\r\n", 400),
    ("/mp", Some("multipart/form-data; boundary=trunc"), b"--trunc\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\npartial", 400),
    ("/mp", Some("multipart/form-data; boundary=bh"), b"--bh\r\nMalformedHeader\r\n\r\nval\r\n--bh--\r\n", 400),
    ("/mp-body-limit", Some("multipart/form-data; boundary=lim"), big_body.as_bytes(), 413),
    ("/mp-limits", Some("multipart/form-data; boundary=mf"), b"--mf\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--mf\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--mf\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n3\r\n--mf--\r\n", 413),
    ("/mp-limits", Some("multipart/form-data; boundary=mh"), big_hdr.as_bytes(), 413),
    ("/mp-limits", Some("multipart/form-data; boundary=mb"), b"--mb\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n0123456789ab\r\n--mb--\r\n", 413),
  ];
  for (path, ct, body, expected) in cases {
    let mut req = TestRequest::post(path).body(body.to_vec());
    if let Some(ct) = ct {
      req = req.header("content-type", ct);
    }
    assert_eq!(send(&server, req).await.status(), expected, "path={path} ct={ct:?}");
  }

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn accept_negotiate_media_type_rfc9110() {
  let cases: &[(Option<&str>, &[&str], Option<&str>)] = &[
    // Missing, empty, whitespace-only headers, and empty offered list
    (None, &["application/json", "text/html"], Some("application/json")),
    (Some(""), &["application/json", "text/html"], Some("application/json")),
    (Some("   \t  "), &["text/html", "application/json"], Some("text/html")),
    (None, &[], None),
    (Some("*/*"), &[], None),
    // Exact type/subtype match and ASCII case-insensitivity
    (Some("APPLICATION/JSON"), &["text/html", "application/json"], Some("application/json")),
    (Some("text/HTML; CHARSET=\"utf-8\""), &["text/html", "text/html; charset=utf-8"], Some("text/html; charset=utf-8")),
    // Parameter specificity beats bare type/subtype, which beats type/* and */*
    (Some("text/html; level=1; q=0.9, text/html; q=0.5"), &["text/html", "text/html; level=1"], Some("text/html; level=1")),
    (Some("text/html; level=1; q=0.2, text/html; q=0.8"), &["text/html; level=1", "text/html"], Some("text/html")),
    (Some("text/*, text/html"), &["text/plain", "text/html"], Some("text/html")),
    (Some("*/*, text/*"), &["application/json", "text/plain"], Some("text/plain")),
    // Wildcards: type/* and */*
    (Some("text/*"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("*/*"), &["application/json", "text/plain"], Some("application/json")),
    (Some("image/*"), &["application/json", "text/plain"], None),
    // q-weight ordering and tie-breaking
    (Some("text/html; q=0.5, application/json; q=0.9"), &["text/html", "application/json"], Some("application/json")),
    (Some("text/plain; q=0.8, text/html; q=0.8"), &["text/html", "text/plain"], Some("text/html")),
    (Some("text/html; level=1; q=0.8, text/html; q=0.8"), &["text/html", "text/html; level=1"], Some("text/html; level=1")),
    // q=0 exclusions
    (Some("text/html; q=0, */*; q=0.8"), &["text/html", "application/json"], Some("application/json")),
    (Some("*/*; q=0.8, text/html; q=0"), &["text/html", "application/json"], Some("application/json")),
    (Some("text/html; q=0, */*; q=0"), &["text/html", "application/json"], None),
    (Some("application/json; q=0"), &["application/json"], None),
    // Invalid q values ignored
    (Some("application/json; q=1.5, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("application/json; q=-0.1, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("application/json; q=NaN, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("application/json; q=inf, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("application/json; q=abc, text/plain; q=0.5"), &["application/json", "text/plain"], Some("text/plain")),
    (Some("application/json; q=0.1234"), &["application/json"], None),
    (Some("application/json; q=2.0"), &["application/json"], None),
    // Quoted strings, escapes, delimiters, and unterminated quotes
    (Some(r#"text/html; note="a\"b\\c""#), &["text/html", r#"text/html; note="a\"b\\c""#], Some(r#"text/html; note="a\"b\\c""#)),
    (Some(r#"text/html; note="unterminated"#), &[r#"text/html; note="unterminated""#], None),
    (Some(r#"text/html; note="unterminated"#), &["text/html; note=unterminated"], None),
    (Some(r#"text/html; note="bad\"#), &["text/html; note=bad"], None),
    (Some(r#"text/html; note="bad\", text/plain; q=0.5"#), &["text/html", "text/plain"], None),
    (Some(r#"text/html; note="a"extra, text/plain; q=0.5"#), &["text/html", "text/plain"], Some("text/plain")),
    (
      Some(r#"application/vnd.test; profile="a,b;c\"d\\e"; q=0.9, text/plain; q=0.5"#),
      &["text/plain", r#"application/vnd.test; profile="a,b;c\"d\\e""#],
      Some(r#"application/vnd.test; profile="a,b;c\"d\\e""#),
    ),
    (Some(r#"text/html; note="x, application/json; q=1"; q=0.2, text/plain; q=0.8"#), &["application/json", "text/plain"], Some("text/plain")),
    // Invalid parameter tokens, duplicate keys, accept-ext, malformed */subtype
    (Some("text/html; bad name=1, text/plain; q=0.5"), &["text/html", "text/plain"], Some("text/plain")),
    (Some("text/html; a/b=1"), &["text/html"], None),
    (Some("text/html; level=1; LEVEL=1; q=0.8, text/html; level=1; charset=utf-8; q=0.8"), &["text/html; level=1", "text/html; level=1; charset=utf-8"], Some("text/html; level=1; charset=utf-8")),
    (Some("text/html; level=1; level=1; q=0.8, text/html; charset=utf-8; q=0.8"), &["text/html; charset=utf-8", "text/html; level=1"], Some("text/html; charset=utf-8")),
    (Some("text/html; q=0.8; ext=1; flag=yes, text/plain; q=0.5"), &["text/plain", "text/html"], Some("text/html")),
    (Some("text/html; q=0.8; ext1=a; ext2=b, text/html; level=1; q=0.8"), &["text/html", "text/html; level=1"], Some("text/html; level=1")),
    (Some("*/html"), &["text/html"], None),
    (Some("*/html, text/plain; q=0.5"), &["text/html", "text/plain"], Some("text/plain")),
  ];
  for &(hdr, offered, expected) in cases {
    assert_eq!(negotiate_media_type(hdr, offered), expected, "hdr={hdr:?} offered={offered:?}");
  }

  let mut headers = Headers::new();
  headers.append("Accept", "text/html; q=0.4");
  headers.append("Accept", "application/json; q=0.9");
  let req = Request::new("GET", "/items", headers, None, BodyLimit::default());
  assert_eq!(req.accepts(&["text/html", "application/json"]), Some("application/json"));
  assert_eq!(req.accepts(&["application/xml"]), None);
  assert_eq!(req.accepts(&[]), None);
}

#[tokio::test]
async fn request_accepts_handler_negotiation_and_406() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .get_async(&ctx, "/negotiate", |req, res| async move {
      match req.accepts(&["application/json", "text/plain"]) {
        Some("application/json") => {
          res.json(&json!({ "ok": true }))?;
        }
        Some("text/plain") => {
          res.text("ok");
        }
        _ => {
          res.status(406).text("Not Acceptable");
        }
      }
      Ok(())
    })
    .unwrap();

  let missing = send(&server, TestRequest::get("/negotiate")).await;
  assert_eq!(missing.status(), 200);
  assert!(missing.text().contains(r#""ok":true"#));

  let multi = send(&server, TestRequest::get("/negotiate").header("accept", "application/json; q=0.2").header("accept", "text/plain; q=0.8")).await;
  assert_eq!((multi.status(), multi.text().as_str()), (200, "ok"));

  assert_eq!(send(&server, TestRequest::get("/negotiate").header("accept", "application/xml")).await.status(), 406);
  assert_eq!(send(&server, TestRequest::get("/negotiate").header("accept", "application/json; q=0, text/plain; q=0, */*; q=0.5")).await.status(), 406);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn response_clear_cookie_and_no_content_helpers() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .post_async(&ctx, "/logout", |_, res| async move {
      let opts = CookieOptions::new().with_path("/app").with_domain("example.com").with_max_age(3600).with_http_only(true).with_secure(true).with_same_site(SameSite::Strict);
      res.set_header("content-type", "application/json").set_header("content-length", "42").clear_cookie("session", &opts)?.no_content();
      assert_eq!(res.status_code(), 204);
      assert!(res.is_finalized());
      assert!(!res.has_header("content-type"));
      assert!(!res.has_header("content-length"));
      Ok(())
    })
    .unwrap();

  let r = send(&server, TestRequest::post("/logout")).await;
  assert_eq!(r.status(), 204);
  assert!(r.body().is_empty());
  assert_eq!(r.header("content-type"), None);
  let cookies = r.headers().get_all("set-cookie");
  assert_eq!(cookies.len(), 1);
  assert_eq!(cookies[0], "session=; Max-Age=0; Domain=example.com; Path=/app; HttpOnly; Secure; SameSite=Strict");

  let unit_res = Response::new();
  assert!(unit_res.clear_cookie("bad;name", &CookieOptions::new()).is_err());
  assert!(unit_res.clear_cookie("session", &CookieOptions::new().with_same_site(SameSite::None).with_secure(false)).is_err());

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn response_set_status_text_custom_and_empty_handling() {
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();

  let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let obs_hook = std::sync::Arc::clone(&observed);
  let group = server.group(&ctx, "/status").on_send(move |_req, res| {
    let obs = std::sync::Arc::clone(&obs_hook);
    Box::pin(async move {
      obs.lock().unwrap().push(res.status_text());
      Ok(())
    })
  });

  group
    .get_async("/custom", |_, res| async move {
      res.status(418).set_status_text("Short And Stout").text("tea");
      assert_eq!(res.status_text(), "Short And Stout");
      Ok(())
    })
    .unwrap();

  group
    .get_async("/cleared", |_, res| async move {
      res.status(201).set_status_text("Temp").set_status_text("").text("ok");
      assert_eq!(res.status_text(), "Created");
      Ok(())
    })
    .unwrap();

  group
    .get_async("/sanitized", |_, res| async move {
      res.status(200).set_status_text("Clean\r\nX-Evil: 1").text("ok");
      Ok(())
    })
    .unwrap();

  group
    .get_async("/control-only", |_, res| async move {
      res.status(202).set_status_text("\r\n\x00").text("ok");
      Ok(())
    })
    .unwrap();

  let r1 = server.inject(Request::new("GET", "/status/custom", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(r1.status, 418);
  assert_eq!(r1.status_text.as_deref(), Some("Short And Stout"));

  let r2 = server.inject(Request::new("GET", "/status/cleared", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(r2.status, 201);
  assert_eq!(r2.status_text, None);

  let r3 = server.inject(Request::new("GET", "/status/sanitized", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(r3.status, 200);
  assert_eq!(r3.status_text.as_deref(), Some("CleanX-Evil: 1"));

  let r4 = server.inject(Request::new("GET", "/status/control-only", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(r4.status, 202);
  assert_eq!(r4.status_text, None);

  assert_eq!(*observed.lock().unwrap(), vec!["Short And Stout", "Created", "CleanX-Evil: 1", "Accepted"]);

  ctx.fiber().dispose().await.unwrap();
}
