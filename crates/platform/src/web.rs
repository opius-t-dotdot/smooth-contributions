//! Fetching documents, and new versions of the program.
use smooth_core::ext::url::Url;
use std::ffi::c_void;
use windows::core::*;
use windows::Win32::Foundation::{ERROR_FILE_TOO_LARGE, E_INVALIDARG};
use windows::Win32::Networking::WinHttp::*;

struct Handle(*mut c_void);
impl Handle {
    fn new(p: *mut c_void) -> Result<Handle> {
        if p.is_null() {
            Err(Error::from_thread())
        } else {
            Ok(Handle(p))
        }
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = WinHttpCloseHandle(self.0);
        }
    }
}

const LIMIT: usize = 8 << 20;

pub fn get(url: &str) -> Result<String> {
    get_up_to(url, LIMIT)
}
/// The same for what may be longer.
pub fn get_up_to(url: &str, limit: usize) -> Result<String> {
    fetch(url, limit, |_| {}).map(|b| String::from_utf8_lossy(&b).into_owned())
}
/// The server has answered that there is no such thing.
pub fn missing(e: &Error) -> bool {
    e.code() == status(404)
}
fn status(code: u32) -> HRESULT {
    HRESULT(0x8019_0000u32 as i32 | code as i32)
}

/// What is longer than `limit` bytes is an error: a part of it could be taken for the whole. `so_far` hears how many there are.
pub fn fetch(url: &str, limit: usize, so_far: impl FnMut(usize)) -> Result<Vec<u8>> {
    unsafe {
        let wide: Vec<u16> = url.encode_utf16().collect();
        // A length of 0 tells WinHTTP to look for a terminating NUL, which wide does not have.
        if wide.is_empty() {
            return Err(E_INVALIDARG.into());
        }
        let mut u = URL_COMPONENTS { dwStructSize: size_of::<URL_COMPONENTS>() as u32, dwHostNameLength: u32::MAX, dwUrlPathLength: u32::MAX, ..Default::default() };
        WinHttpCrackUrl(&wide, 0, &mut u)?;
        // Nothing the shell fetches has a reason to travel unencrypted.
        if u.nScheme != WINHTTP_INTERNET_SCHEME_HTTPS {
            return Err(E_INVALIDARG.into());
        }
        let host = HSTRING::from_wide(std::slice::from_raw_parts(u.lpszHostName.0, u.dwHostNameLength as usize));
        // SAFETY: the host pointer lies inside wide, which outlives this block.
        let after = u.lpszHostName.0.offset_from(wide.as_ptr()) as usize + u.dwHostNameLength as usize;
        let path = HSTRING::from_wide(&request_path(&wide[after..]));
        let agent = HSTRING::from(concat!("Smooth/", env!("CARGO_PKG_VERSION")));
        let s = Handle::new(WinHttpOpen(&agent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, None, None, 0))?;
        WinHttpSetTimeouts(s.0, 5000, 5000, 5000, 10000)?;
        // No compression: with it, reading fails on some machines, and the documents are small.
        let c = Handle::new(WinHttpConnect(s.0, &host, u.nPort, 0))?;
        let r = Handle::new(WinHttpOpenRequest(c.0, w!("GET"), &path, None, None, std::ptr::null(), WINHTTP_FLAG_SECURE))?;
        WinHttpSendRequest(r.0, None, None, 0, 0, 0)?;
        WinHttpReceiveResponse(r.0, std::ptr::null_mut())?;
        let (mut code, mut n) = (0u32, 4u32);
        WinHttpQueryHeaders(r.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, None, Some(&mut code as *mut _ as _), &mut n, std::ptr::null_mut())?;
        if code != 200 {
            return Err(Error::new(status(code), format!("HTTP {code}")));
        }
        read(&r, limit, so_far)
    }
}

/// A request that an extension has thought of.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub method: String,
    /// The last one of each: whether it is a secret, and only for the place that was asked first.
    pub headers: Vec<(String, String, bool)>,
    pub body: Vec<u8>,
}
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u32,
    pub url: Url,
    /// By name, in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Ask for something in the name of somebody who may not ask everywhere: `allowed` is asked about every place on the way, so
/// that a redirect leads nowhere else. Nothing of the user goes along: no cookies, and no password of Windows.
pub fn ask(mut url: Url, mut q: Request, limit: usize, allowed: impl Fn(&Url) -> bool) -> std::result::Result<Reply, String> {
    if !["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].contains(&q.method.as_str()) {
        return Err(format!("{} is not a method", q.method));
    }
    if let Some((name, ..)) = q.headers.iter().find(|h| !fit(&h.0, &h.1)) {
        return Err(format!("the header {name} cannot be sent"));
    }
    for _ in 0..6 {
        if !allowed(&url) {
            return Err(format!("{} is not among the permissions", url.host));
        }
        let r = once(&url, &q, limit).map_err(|e| if e.code() == ERROR_FILE_TOO_LARGE.to_hresult() { "the answer is too long".into() } else { e.message() })?;
        let to = r.headers.iter().find(|h| h.0 == "location").filter(|_| matches!(r.status, 301 | 302 | 303 | 307 | 308));
        let Some((_, to)) = to else { return Ok(r) };
        let next = url.follow(to).ok_or("a redirect leads to an address that cannot be asked")?;
        if !url.same_place(&next) {
            q.headers.retain(|h| !h.2 && !["authorization", "cookie"].contains(&h.0.to_ascii_lowercase().as_str()));
        }
        if r.status == 303 || r.status < 303 && q.method == "POST" {
            q.method = "GET".into();
            q.body.clear();
        }
        url = next;
    }
    Err("there are too many redirects".into())
}
/// Whether a header is one line, and not one of those that say how the request itself is sent.
fn fit(name: &str, value: &str) -> bool {
    let token = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
    let low = name.to_ascii_lowercase();
    let ours = ["host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "expect"].contains(&low.as_str()) || low.starts_with("proxy-");
    token && !ours && value.len() <= 8192 && value.bytes().all(|b| (0x20..0x7f).contains(&b))
}
fn once(url: &Url, q: &Request, limit: usize) -> Result<Reply> {
    unsafe {
        let s = Handle::new(WinHttpOpen(w!("Smooth"), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, None, None, 0))?;
        WinHttpSetTimeouts(s.0, 5000, 5000, 10000, 15000)?;
        let c = Handle::new(WinHttpConnect(s.0, &HSTRING::from(&url.host), url.port, 0))?;
        let flags = if url.secure { WINHTTP_FLAG_SECURE } else { WINHTTP_OPEN_REQUEST_FLAGS(0) };
        let r = Handle::new(WinHttpOpenRequest(c.0, &HSTRING::from(&q.method), &HSTRING::from(&url.path), None, None, std::ptr::null(), flags))?;
        let off = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION;
        WinHttpSetOption(Some(r.0), WINHTTP_OPTION_DISABLE_FEATURE, Some(&off.to_ne_bytes()))?;
        for (name, value, _) in &q.headers {
            let line: Vec<u16> = format!("{name}: {value}\r\n").encode_utf16().collect();
            WinHttpAddRequestHeaders(r.0, &line, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE)?;
        }
        let n = q.body.len() as u32;
        WinHttpSendRequest(r.0, None, (n > 0).then_some(q.body.as_ptr() as _), n, n, 0)?;
        WinHttpReceiveResponse(r.0, std::ptr::null_mut())?;
        let (mut status, mut n) = (0u32, 4u32);
        WinHttpQueryHeaders(r.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, None, Some(&mut status as *mut _ as _), &mut n, std::ptr::null_mut())?;
        let mut n = 0;
        let _ = WinHttpQueryHeaders(r.0, WINHTTP_QUERY_RAW_HEADERS_CRLF, None, None, &mut n, std::ptr::null_mut());
        let mut raw = vec![0u16; n as usize / 2];
        WinHttpQueryHeaders(r.0, WINHTTP_QUERY_RAW_HEADERS_CRLF, None, Some(raw.as_mut_ptr() as _), &mut n, std::ptr::null_mut())?;
        let raw = crate::util::text(&raw);
        let headers = raw.lines().skip(1).filter_map(|l| l.split_once(':')).take(100).map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
        Ok(Reply { status, url: url.clone(), headers, body: read(&r, limit, |_| {})? })
    }
}
/// The whole body of an answer.
unsafe fn read(r: &Handle, limit: usize, mut so_far: impl FnMut(usize)) -> Result<Vec<u8>> {
    let mut out = vec![];
    let mut b = [0u8; 16384];
    loop {
        let mut n = 0;
        WinHttpReadData(r.0, b.as_mut_ptr() as _, b.len() as u32, &mut n)?;
        if n == 0 {
            return Ok(out);
        }
        if out.len() + n as usize > limit {
            return Err(ERROR_FILE_TOO_LARGE.into());
        }
        out.extend_from_slice(&b[..n as usize]);
        so_far(out.len());
    }
}

/// What follows the host in a URL, as the path of a request: `:port` is dropped, a missing path
/// becomes `/` (also before a query), and the `#fragment` is never sent.
fn request_path(rest: &[u16]) -> Vec<u16> {
    let rest = rest.strip_prefix(&[b':' as u16]).map_or(rest, |r| {
        let n = r.iter().take_while(|c| (b'0' as u16..=b'9' as u16).contains(c)).count();
        &r[n..]
    });
    let rest = &rest[..rest.iter().position(|c| *c == b'#' as u16).unwrap_or(rest.len())];
    let mut out = vec![];
    if rest.first() != Some(&(b'/' as u16)) {
        out.push(b'/' as u16);
    }
    out.extend_from_slice(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn path(s: &str) -> String {
        String::from_utf16(&request_path(&s.encode_utf16().collect::<Vec<_>>())).unwrap()
    }
    #[test]
    fn a_missing_path_is_the_root() {
        assert_eq!(path(""), "/");
        assert_eq!(path("?ics=1"), "/?ics=1");
        assert_eq!(path(":8443"), "/");
        assert_eq!(path(":8443?x=1#f"), "/?x=1");
    }
    #[test]
    fn paths_stay_and_fragments_go() {
        assert_eq!(path("/a/b?x=1#frag"), "/a/b?x=1");
        assert_eq!(path(":443/cal.ics#top"), "/cal.ics");
    }
    /// Answers as many requests as there are answers, and gives back what it was sent.
    fn server(answers: Vec<String>) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let all = move || {
            let one = |a: String| {
                let (mut s, _) = l.accept().unwrap();
                let (mut got, mut b) = (String::new(), [0; 4096]);
                while !got.contains("\r\n\r\n") || got.starts_with("POST") && !got.ends_with("end") {
                    let n = s.read(&mut b).unwrap();
                    got += std::str::from_utf8(&b[..n]).unwrap();
                }
                s.write_all(a.as_bytes()).unwrap();
                got
            };
            answers.into_iter().map(one).collect()
        };
        (port, std::thread::spawn(all))
    }
    fn here(port: u16, path: &str) -> Url {
        smooth_core::ext::url::parse(&format!("http://127.0.0.1:{port}{path}")).unwrap()
    }
    #[test]
    fn a_request_with_all_that_belongs_to_it() {
        let (port, got) = server(vec!["HTTP/1.1 404 No\r\nX-Left: 3\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi".into()]);
        let q = Request { method: "POST".into(), headers: vec![("X-A".into(), "b".into(), false)], body: b"the end".to_vec() };
        let r = ask(here(port, "/p?q"), q, 100, |_| true).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (404, &b"hi"[..]));
        assert!(r.headers.contains(&("x-left".into(), "3".into())));
        let got = got.join().unwrap().remove(0);
        assert!(got.starts_with("POST /p?q HTTP/1.1") && got.contains("X-A: b") && got.ends_with("the end"), "{got}");
    }
    #[test]
    fn a_redirect_takes_no_secret_to_another_place() {
        let (second, got) = server(vec!["HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()]);
        let (first, _) = server(vec![format!("HTTP/1.1 302 Go\r\nLocation: http://127.0.0.1:{second}/b\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")]);
        let q = || Request { method: "GET".into(), headers: vec![("X-Key".into(), "hidden".into(), true), ("Accept".into(), "x/y".into(), false)], body: vec![] };
        assert_eq!(ask(here(first, "/a"), q(), 100, |_| true).unwrap().url.path, "/b");
        let got = got.join().unwrap().remove(0);
        assert!(got.contains("x/y") && !got.contains("hidden"), "{got}");
        // And to one that is not allowed it does not go at all.
        let (first, _) = server(vec!["HTTP/1.1 302 Go\r\nLocation: https://example.com/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()]);
        assert!(ask(here(first, "/a"), q(), 100, |u| u.host == "127.0.0.1").unwrap_err().contains("example.com"));
    }
    #[test]
    fn a_header_is_one_line() {
        assert!(fit("Authorization", "Bearer x"));
        for (n, v) in [("X", "a\r\nHost: b"), ("X\r\nY", "a"), ("Host", "a"), ("Proxy-Authorization", "a"), ("", "a"), ("X", "ż")] {
            assert!(!fit(n, v), "{n}: {v}");
        }
    }
    #[test]
    fn only_https_is_fetched() {
        assert!(fetch("http://example.com/a", 10, |_| {}).is_err());
        assert!(fetch("", 10, |_| {}).is_err());
    }
}
