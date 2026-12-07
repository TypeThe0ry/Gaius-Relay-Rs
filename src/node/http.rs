//! Response helpers and the CORS header set (`main.js:3902-3920`).

use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Response, StatusCode};

pub type Body = BoxBody<Bytes, std::io::Error>;

fn never(error: Infallible) -> std::io::Error {
    match error {}
}

pub fn full(text: impl Into<Bytes>) -> Body {
    Full::new(text.into()).map_err(never).boxed()
}

pub fn empty() -> Body {
    Empty::new().map_err(never).boxed()
}

pub type Headers = Vec<(&'static str, String)>;

/// `createCorsHeaders(origin)`.
pub fn cors(origin: Option<&str>) -> Headers {
    let Some(origin) = origin else {
        return Vec::new();
    };
    vec![
        ("access-control-allow-origin", origin.to_string()),
        ("access-control-allow-methods", "GET, POST, PUT, DELETE, OPTIONS".into()),
        (
            "access-control-allow-headers",
            "authorization, content-type, x-minecraft-pack-format, x-minecraft-username, x-minecraft-uuid, \
             x-minecraft-version, x-minecraft-version-id, x-gaius-realms-cookie, is-prerelease"
                .into(),
        ),
        ("access-control-expose-headers", "content-type, content-length, content-disposition, retry-after".into()),
        ("vary", "Origin".into()),
    ]
}

pub fn response(status: u16, headers: &[(&'static str, String)], body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    for (name, value) in headers {
        if let Ok(value) = HeaderValue::from_str(value) {
            response
                .headers_mut()
                .append(HeaderName::from_static(name), value);
        }
    }
    response
}

/// A `text/plain; charset=utf-8` response.
pub fn text(status: u16, extra: &[(&'static str, String)], body: &'static str) -> Response<Body> {
    let mut headers = extra.to_vec();
    headers.push(("content-type", "text/plain; charset=utf-8".into()));
    response(status, &headers, full(body))
}

pub fn text_owned(status: u16, extra: &[(&'static str, String)], body: String) -> Response<Body> {
    let mut headers = extra.to_vec();
    headers.push(("content-type", "text/plain; charset=utf-8".into()));
    response(status, &headers, full(body))
}

/// The first value of a query parameter, `URLSearchParams.get` style.
pub fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// Headers Node keeps only the first value of (`IncomingMessage` duplicate rules).
const FIRST_WINS: &[&str] = &[
    "age",
    "authorization",
    "content-length",
    "content-type",
    "etag",
    "expires",
    "from",
    "host",
    "if-modified-since",
    "if-unmodified-since",
    "last-modified",
    "location",
    "max-forwards",
    "proxy-authorization",
    "referer",
    "retry-after",
    "server",
    "user-agent",
];

/// A request header as Node exposes it: values decoded as latin1, the first
/// one for [`FIRST_WINS`] names, `cookie` joined with `; `, others with `, `.
pub fn header(headers: &hyper::HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter().map(|value| {
        value
            .as_bytes()
            .iter()
            .map(|&byte| char::from(byte))
            .collect::<String>()
    });
    if FIRST_WINS.contains(&name) {
        return values.next();
    }
    let values: Vec<String> = values.collect();
    let separator = if name == "cookie" { "; " } else { ", " };
    (!values.is_empty()).then(|| values.join(separator))
}
