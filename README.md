# Curl: HTTP and HTTPS for y--

libcurl for y--: a `Session` that makes requests with safe defaults and returns `Response` objects. Its own library, separate from `Http`.

Install: `yenv install curl` (needs the libcurl development package: `libcurl4-openssl-dev`, `libcurl-devel`, `curl`). On Windows nothing needs installing: the build downloads curl 8.24.0 and zlib 1.4 and links them statically; TLS uses Schannel, the system certificate store.

- **Session**: `Curl.Session()`. Requests: `get`, `head`, `post`, `put`, `patch`, `http_delete` (`delete` is a keyword of y--), `options`, `request(method, url, body?, content_type?, headers?)`, `post_form(url, fields)`, `post_json(url, data)`, `post_multipart(url, fields, files?)`, `download(url, path)`, `upload(url, path, method?)`. A body is `bytes` or `str`; every request takes an optional dict of headers.
- **Response**: fields `status`, `reason`, `url` (after redirects), `http_version`, `content_type`, `headers` (lower-case names, repeated ones joined with `, `), `raw_headers`, `body` (bytes), `elapsed`, `redirects`; methods `ok()`, `text()` (UTF-8, `ValueError` otherwise), `header(name, default?)`, `header_all(name)`, `raise_for_status()`. A 404 is an answer, not an exception.
- **Settings**: `set_header`, `remove_header`, `set_user_agent`, `set_timeout` (default 300 s), `set_connect_timeout` (30 s), `follow_redirects(max)` (default 10, 0 = none), `set_max_size` (default 256 MiB in memory), `set_compression`, `set_basic_auth`, `set_bearer_token`, `enable_cookies(jar?)`, `set_proxy`, `set_http_version`.
- **Safe by default**: TLS certificate and host name are checked (`verify_tls(false)` is the explicit opt-out; `set_ca_file`, `set_ca_path`, `set_client_cert` change the trust); only `http` and `https` are allowed, also for redirects (a redirect to `file://` is refused); header names and values with line breaks are refused; a response larger than the limit raises `RangeError`, also when it is a gzip bomb (the limit counts decoded bytes).
- **Errors** keep libcurl's message and code: a timeout is `TimeoutError`, a bad or unsupported URL `ValueError`, a connection, TLS or transfer failure `IOError`, an oversized response `RangeError`. `session.error_code()` gives the libcurl code (`Curl.ErrorCode`).
- Everything closes itself; `close()` ends a Session early. A Response stays valid after its Session is gone.
- Not offered: FTP, SFTP, SMTP and the other protocols, streaming a body into a callback, proxies with authentication settings other than the URL, progress callbacks.

```ymm
import Curl

define function main(): {
    let s = Curl.Session()
    s.set_proxy("")
    let r = s.post_json("http://127.0.0.1:8000/echo", {"name": "ada", "n": [1, 2]})
    println(r.status, r.content_type, r.text().lines()[0])
}
```

(Run against the test server: `python3 -I tests/server.py` prints its port; use that port in the URL.)

Tests: `bash ../y-lib-kit/libtest.sh . ../y---lang` (they start `tests/server.py` on 127.0.0.1 and stop it; `tests/certs/` holds throw-away certificates for the TLS test).

## Code of other projects

On Windows, when no libcurl package is installed, the DLL contains these projects, linked statically. On Linux and macOS it links the libcurl of the system and contains none.

- curl 8.24.0, with Schannel (part of Windows). Curl licence, a permissive MIT-style licence: [COPYING](https://github.com/curl/curl/blob/curl-8_24_0/COPYING).
- zlib 1.4. zlib licence: [LICENSE](https://github.com/madler/zlib/blob/v1.4/LICENSE).

CMake downloads both from their releases and checks their SHA-256.
