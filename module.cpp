// Curl for y--: a Session over libcurl's easy interface (HTTP and HTTPS), Response objects, safe defaults:
// TLS verification on, only http and https (also for redirects), a timeout, a cap on the size of a response in memory.
#include "ymmlib.hpp"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <curl/curl.h>
#include <sys/stat.h>
using namespace ymmlib;

namespace {

#define HEADERS "dict[str, str]"
const long long DEFAULT_MAX_SIZE = 256LL << 20;

struct Cfg {
	std::vector<std::pair<std::string, std::string>> headers;
	double timeout = 300, connectTimeout = 30;
	long follow = 10;
	bool verify = true, cookies = false, compress = true, proxySet = false;
	std::string caFile, caPath, cert, key, proxy, userAgent = "y--lang-curl", user, pass, bearer, cookieJar;
	long httpVersion = CURL_HTTP_VERSION_NONE;
	long long maxSize = DEFAULT_MAX_SIZE;
};
struct SessionH {
	CURL *h = nullptr;
	Cfg cfg;
	int lastCode = 0;
	std::string lastMessage;
	~SessionH() {
		if (h)
			curl_easy_cleanup(h);
	}
};

Class *gResp;

struct CodeName { int code; const char *name; };
const CodeName CODES[] = {{0, "OK"}, {1, "UNSUPPORTED_PROTOCOL"}, {3, "URL_MALFORMAT"}, {5, "COULDNT_RESOLVE_PROXY"}, {6, "COULDNT_RESOLVE_HOST"}, {7, "COULDNT_CONNECT"}, {22, "HTTP_RETURNED_ERROR"}, {23, "WRITE_ERROR"}, {28, "OPERATION_TIMEDOUT"}, {35, "SSL_CONNECT_ERROR"}, {42, "ABORTED_BY_CALLBACK"}, {47, "TOO_MANY_REDIRECTS"}, {52, "GOT_NOTHING"}, {55, "SEND_ERROR"}, {56, "RECV_ERROR"}, {58, "SSL_CERTPROBLEM"}, {60, "PEER_FAILED_VERIFICATION"}, {77, "SSL_CACERT_BADFILE"}};
std::string codeName(int c) {
	for (const auto &n : CODES)
		if (n.code == c)
			return std::string("CURLE_") + n.name;
	return "CURLE_" + std::to_string(c);
}

std::string lc(std::string s) {
	for (char &c : s)
		c = (char)tolower((unsigned char)c);
	return s;
}
std::string trimmed(const std::string &s) {
	size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
	return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}

SessionH &live(Args &a) { return *a.handle<SessionH>(); }

void checkHeader(const std::string &n, const std::string &v, const std::string &fn, int l, int c) {
	if (n.empty() || n.find_first_of(":\r\n \t") != std::string::npos)
		throw ValueError(fn + ": bad header name '" + n + "'", l, c);
	if (v.find_first_of("\r\n") != std::string::npos)
		throw ValueError(fn + ": a header value may not hold a line break", l, c);
}

// body of a bytes or str argument
std::string bodyOf(const Value &v) {
	if (v.type == ValueType::STRING)
		return v.asString();
	const auto &d = static_cast<BytesObject *>(v.ref.get())->data;
	return std::string(d.begin(), d.end());
}

bool validUtf8(const std::string &s) {
	size_t i = 0, n = s.size();
	while (i < n) {
		unsigned char c = (unsigned char)s[i];
		int len = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
		if (!len || i + (size_t)len > n)
			return false;
		for (int k = 1; k < len; k++)
			if (((unsigned char)s[i + (size_t)k] >> 6) != 2)
				return false;
		if ((len == 2 && c < 0xc2) || (len == 3 && c == 0xe0 && (unsigned char)s[i + 1] < 0xa0) || (len == 3 && c == 0xed && (unsigned char)s[i + 1] >= 0xa0) || (len == 4 && (c > 0xf4 || (c == 0xf0 && (unsigned char)s[i + 1] < 0x90) || (c == 0xf4 && (unsigned char)s[i + 1] >= 0x90))))
			return false;
		i += (size_t)len;
	}
	return true;
}

// ---- a JSON text of a y-- value (post_json) ----
void jsonText(const Value &v, std::string &o, int depth, const std::string &fn, int l, int c) {
	if (depth > 200)
		throw ValueError(fn + ": the value is nested too deep or contains itself", l, c);
	switch (v.type) {
	case ValueType::NONE: o += "null"; return;
	case ValueType::BOOL: o += v.asBool() ? "true" : "false"; return;
	case ValueType::INT: o += std::to_string(v.asInt()); return;
	case ValueType::FLOAT: {
		if (!std::isfinite(v.asFloat()))
			throw ValueError(fn + ": JSON has no NaN or infinity", l, c);
		char buf[40];
		snprintf(buf, sizeof buf, "%.17g", v.asFloat());
		o += buf;
		return;
	}
	case ValueType::STRING: {
		o += '"';
		for (unsigned char ch : v.asString()) {
			if (ch == '"' || ch == '\\')
				o += '\\', o += (char)ch;
			else if (ch == '\n')
				o += "\\n";
			else if (ch == '\r')
				o += "\\r";
			else if (ch == '\t')
				o += "\\t";
			else if (ch < 0x20) {
				char b[8];
				snprintf(b, sizeof b, "\\u%04x", ch);
				o += b;
			} else
				o += (char)ch;
		}
		o += '"';
		return;
	}
	case ValueType::LIST:
	case ValueType::TUPLE: {
		const auto &el = v.type == ValueType::LIST ? (const std::vector<Value> &)static_cast<ListObject *>(v.ref.get())->elements : static_cast<TupleObject *>(v.ref.get())->elements;
		o += '[';
		for (size_t i = 0; i < el.size(); i++) {
			if (i)
				o += ',';
			jsonText(el[i], o, depth + 1, fn, l, c);
		}
		o += ']';
		return;
	}
	case ValueType::DICT: {
		o += '{';
		bool first = true;
		for (const auto &kv : static_cast<DictObject *>(v.ref.get())->items) {
			if (kv.first.type != ValueType::STRING)
				throw TypeError(fn + ": a JSON key must be a str, got " + typeOf(kv.first), l, c);
			if (!first)
				o += ',';
			first = false;
			jsonText(kv.first, o, depth + 1, fn, l, c);
			o += ':';
			jsonText(kv.second, o, depth + 1, fn, l, c);
		}
		o += '}';
		return;
	}
	default: throw TypeError(fn + ": a " + typeOf(v) + " has no JSON form", l, c);
	}
}

// ---- one transfer ----
struct Req {
	std::string method = "GET", url, body, contentType, downloadPath, uploadPath;
	bool hasBody = false, upload = false, download = false, failOnError = false;
	long long downloadMax = 0;
	std::vector<std::pair<std::string, std::string>> headers; // of this request
	std::vector<std::pair<std::string, std::string>> fields;  // multipart
	std::vector<std::pair<std::string, std::string>> files;   // multipart: field -> path
	bool multipart = false;
};

struct Sink {
	std::string body;
	long long max = 0, written = 0;
	bool exceeded = false, writeFailed = false;
	FILE *file = nullptr;
	std::vector<std::pair<std::string, std::string>> headers;
	std::vector<std::string> raw;
	std::string reason, version;
	FILE *in = nullptr; // upload
};

size_t onWrite(char *p, size_t sz, size_t n, void *ud) {
	auto *s = static_cast<Sink *>(ud);
	size_t len = sz * n;
	if (s->max > 0 && s->written + (long long)len > s->max) {
		s->exceeded = true;
		return 0;
	}
	s->written += (long long)len;
	if (s->file) {
		if (fwrite(p, 1, len, s->file) != len) {
			s->writeFailed = true;
			return 0;
		}
		return len;
	}
	s->body.append(p, len);
	return len;
}
size_t onHeader(char *p, size_t sz, size_t n, void *ud) {
	auto *s = static_cast<Sink *>(ud);
	size_t len = sz * n;
	std::string line = trimmed(std::string(p, len));
	if (line.compare(0, 5, "HTTP/") == 0) { // a new response (also after a redirect): start again
		s->headers.clear();
		s->raw.clear();
		size_t sp = line.find(' ');
		s->version = line.substr(5, sp == std::string::npos ? std::string::npos : sp - 5);
		size_t sp2 = sp == std::string::npos ? sp : line.find(' ', sp + 1);
		s->reason = sp2 == std::string::npos ? "" : line.substr(sp2 + 1);
		return len;
	}
	size_t colon = line.find(':');
	if (colon == std::string::npos || colon == 0)
		return len;
	s->headers.push_back({lc(line.substr(0, colon)), trimmed(line.substr(colon + 1))});
	s->raw.push_back(line);
	return len;
}
size_t onRead(char *p, size_t sz, size_t n, void *ud) { return fread(p, sz, n, static_cast<Sink *>(ud)->in); }

[[noreturn]] void curlFail(SessionH &s, CURLcode rc, const char *errbuf, const Sink &sink, const std::string &fn, int l, int c) {
	s.lastCode = (int)rc;
	std::string msg = errbuf && *errbuf ? errbuf : curl_easy_strerror(rc);
	s.lastMessage = msg;
	if (sink.exceeded)
		throw RangeError(fn + ": the response is larger than the limit of " + std::to_string(sink.max) + " bytes", l, c);
	std::string text = fn + ": " + msg + " (" + codeName((int)rc) + ", code " + std::to_string((int)rc) + ")";
	switch (rc) {
	case CURLE_OPERATION_TIMEDOUT: throw TimeoutError(text, l, c);
	case CURLE_URL_MALFORMAT:
	case CURLE_UNSUPPORTED_PROTOCOL:
	case CURLE_BAD_FUNCTION_ARGUMENT:
	case CURLE_NOT_BUILT_IN: throw ValueError(text, l, c);
	default: throw IOError(text, l, c);
	}
}

#define OPT(opt, val) \
	do { \
		CURLcode oc_ = curl_easy_setopt(h, opt, val); \
		if (oc_ != CURLE_OK) \
			throw ValueError(fn + ": cannot set " #opt ": " + curl_easy_strerror(oc_), l, c); \
	} while (0)

Value perform(SessionH &s, Req &rq, const std::string &fn, int l, int c) {
	CURL *h = s.h;
	curl_easy_reset(h);
	const Cfg &cfg = s.cfg;
	char err[CURL_ERROR_SIZE] = {0};
	Sink sink;
	sink.max = rq.download ? rq.downloadMax : cfg.maxSize;
	struct Cleanup {
		curl_slist *list = nullptr;
		curl_mime *mime = nullptr;
		FILE *out = nullptr, *in = nullptr;
		~Cleanup() {
			if (list)
				curl_slist_free_all(list);
			if (mime)
				curl_mime_free(mime);
			if (out)
				fclose(out);
			if (in)
				fclose(in);
		}
	} cl;

	OPT(CURLOPT_URL, rq.url.c_str());
	OPT(CURLOPT_PROTOCOLS_STR, "http,https");
	OPT(CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
	OPT(CURLOPT_NOSIGNAL, 1L);
	OPT(CURLOPT_ERRORBUFFER, err);
	OPT(CURLOPT_FOLLOWLOCATION, cfg.follow > 0 ? 1L : 0L);
	if (cfg.follow > 0)
		OPT(CURLOPT_MAXREDIRS, cfg.follow);
	OPT(CURLOPT_TIMEOUT_MS, (long)(cfg.timeout * 1000));
	OPT(CURLOPT_CONNECTTIMEOUT_MS, (long)(cfg.connectTimeout * 1000));
	OPT(CURLOPT_SSL_VERIFYPEER, cfg.verify ? 1L : 0L);
	OPT(CURLOPT_SSL_VERIFYHOST, cfg.verify ? 2L : 0L);
	if (!cfg.caFile.empty())
		OPT(CURLOPT_CAINFO, cfg.caFile.c_str());
	if (!cfg.caPath.empty())
		OPT(CURLOPT_CAPATH, cfg.caPath.c_str());
	if (!cfg.cert.empty())
		OPT(CURLOPT_SSLCERT, cfg.cert.c_str());
	if (!cfg.key.empty())
		OPT(CURLOPT_SSLKEY, cfg.key.c_str());
	OPT(CURLOPT_USERAGENT, cfg.userAgent.c_str());
	if (cfg.proxySet)
		OPT(CURLOPT_PROXY, cfg.proxy.c_str());
	if (!cfg.user.empty()) {
		OPT(CURLOPT_HTTPAUTH, (long)CURLAUTH_BASIC);
		OPT(CURLOPT_USERNAME, cfg.user.c_str());
		OPT(CURLOPT_PASSWORD, cfg.pass.c_str());
	} else if (!cfg.bearer.empty()) {
		OPT(CURLOPT_HTTPAUTH, (long)CURLAUTH_BEARER);
		OPT(CURLOPT_XOAUTH2_BEARER, cfg.bearer.c_str());
	}
	if (cfg.compress)
		OPT(CURLOPT_ACCEPT_ENCODING, "");
	if (cfg.httpVersion != CURL_HTTP_VERSION_NONE)
		OPT(CURLOPT_HTTP_VERSION, cfg.httpVersion);
	if (cfg.cookies) {
		OPT(CURLOPT_COOKIEFILE, "");
		if (!cfg.cookieJar.empty())
			OPT(CURLOPT_COOKIEJAR, cfg.cookieJar.c_str());
	}
	if (rq.failOnError)
		OPT(CURLOPT_FAILONERROR, 1L);

	// headers: the session's, then the request's (same name replaces, case does not matter)
	std::vector<std::pair<std::string, std::string>> hs = cfg.headers;
	auto put = [&](const std::string &n, const std::string &v) {
		for (auto &p : hs)
			if (lc(p.first) == lc(n)) {
				p.second = v;
				return;
			}
		hs.push_back({n, v});
	};
	for (const auto &p : rq.headers)
		put(p.first, p.second);
	bool hasCT = false;
	for (const auto &p : hs)
		if (lc(p.first) == "content-type")
			hasCT = true;
	if (rq.hasBody && !rq.contentType.empty() && !hasCT)
		put("Content-Type", rq.contentType);
	for (const auto &p : hs)
		cl.list = curl_slist_append(cl.list, (p.first + (p.second.empty() ? ";" : ": " + p.second)).c_str()); // "Name;" sends an empty header
	if (rq.hasBody || rq.upload)
		cl.list = curl_slist_append(cl.list, "Expect:"); // no 100-continue round trip
	if (cl.list)
		OPT(CURLOPT_HTTPHEADER, cl.list);

	// method and body
	if (rq.multipart) {
		cl.mime = curl_mime_init(h);
		for (const auto &f : rq.fields) {
			curl_mimepart *part = curl_mime_addpart(cl.mime);
			curl_mime_name(part, f.first.c_str());
			curl_mime_data(part, f.second.data(), f.second.size());
		}
		for (const auto &f : rq.files) {
			curl_mimepart *part = curl_mime_addpart(cl.mime);
			curl_mime_name(part, f.first.c_str());
			if (curl_mime_filedata(part, f.second.c_str()) != CURLE_OK)
				throw IOError(fn + ": cannot read '" + f.second + "'", l, c);
		}
		OPT(CURLOPT_MIMEPOST, cl.mime);
	} else if (rq.upload) {
		cl.in = fopen(rq.uploadPath.c_str(), "rb");
		if (!cl.in)
			throw FileNotFoundError(fn + ": cannot open '" + rq.uploadPath + "'", l, c);
		struct stat st;
		if (fstat(fileno(cl.in), &st) != 0)
			throw IOError(fn + ": cannot read '" + rq.uploadPath + "'", l, c);
		sink.in = cl.in;
		OPT(CURLOPT_READFUNCTION, onRead);
		OPT(CURLOPT_READDATA, &sink);
		if (rq.method == "POST") {
			OPT(CURLOPT_POST, 1L);
			OPT(CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)st.st_size);
		} else {
			OPT(CURLOPT_UPLOAD, 1L);
			OPT(CURLOPT_INFILESIZE_LARGE, (curl_off_t)st.st_size);
			if (rq.method != "PUT")
				OPT(CURLOPT_CUSTOMREQUEST, rq.method.c_str());
		}
	} else if (rq.method == "HEAD") {
		OPT(CURLOPT_NOBODY, 1L);
	} else if (rq.method == "POST") {
		OPT(CURLOPT_POST, 1L);
		OPT(CURLOPT_POSTFIELDS, rq.body.data());
		OPT(CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)rq.body.size());
	} else if (rq.method != "GET") {
		OPT(CURLOPT_CUSTOMREQUEST, rq.method.c_str());
		if (rq.hasBody) {
			OPT(CURLOPT_POSTFIELDS, rq.body.data());
			OPT(CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)rq.body.size());
		}
	}

	if (rq.download) {
		cl.out = fopen(rq.downloadPath.c_str(), "wb");
		if (!cl.out)
			throw IOError(fn + ": cannot write '" + rq.downloadPath + "'", l, c);
		sink.file = cl.out;
	}
	OPT(CURLOPT_WRITEFUNCTION, onWrite);
	OPT(CURLOPT_WRITEDATA, &sink);
	OPT(CURLOPT_HEADERFUNCTION, onHeader);
	OPT(CURLOPT_HEADERDATA, &sink);

	CURLcode rc = curl_easy_perform(h);
	if (rc != CURLE_OK) {
		if (cl.out) {
			fclose(cl.out);
			cl.out = nullptr;
			remove(rq.downloadPath.c_str());
		}
		if (rc == CURLE_HTTP_RETURNED_ERROR) {
			long code = 0;
			curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
			s.lastCode = (int)rc;
			s.lastMessage = "HTTP " + std::to_string(code);
			throw IOError(fn + ": the server answered HTTP " + std::to_string(code) + (sink.reason.empty() ? "" : " " + sink.reason) + " for " + rq.url + " (" + codeName((int)rc) + ", code 22)", l, c);
		}
		curlFail(s, rc, err, sink, fn, l, c);
	}
	if (cl.out) {
		bool bad = fclose(cl.out) != 0 || sink.writeFailed;
		cl.out = nullptr;
		if (bad) {
			remove(rq.downloadPath.c_str());
			throw IOError(fn + ": writing '" + rq.downloadPath + "' failed", l, c);
		}
	}
	s.lastCode = 0;
	s.lastMessage.clear();

	long status = 0, redirects = 0;
	char *eff = nullptr, *ctype = nullptr;
	curl_off_t t = 0;
	curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_getinfo(h, CURLINFO_REDIRECT_COUNT, &redirects);
	curl_easy_getinfo(h, CURLINFO_EFFECTIVE_URL, &eff);
	curl_easy_getinfo(h, CURLINFO_CONTENT_TYPE, &ctype);
	curl_easy_getinfo(h, CURLINFO_TOTAL_TIME_T, &t);

	Value v = gResp->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	f["status"] = Value::Int(status);
	f["reason"] = Value::String(sink.reason);
	f["url"] = Value::String(eff ? eff : rq.url);
	f["http_version"] = Value::String(sink.version);
	f["content_type"] = Value::String(ctype ? ctype : "");
	f["elapsed"] = Value::Float((double)t / 1e6);
	f["redirects"] = Value::Int(redirects);
	ValueMap hm;
	for (const auto &p : sink.headers) {
		Value k = Value::String(p.first);
		auto it = hm.find(k);
		if (it == hm.end())
			hm[k] = Value::String(p.second);
		else
			it->second = Value::String(it->second.asString() + ", " + p.second);
	}
	f["headers"] = Value::Dict(hm);
	std::vector<Value> raw;
	for (const auto &r : sink.raw)
		raw.push_back(Value::String(r));
	f["raw_headers"] = Value::List(raw);
	f["body"] = Value::Bytes(std::vector<uint8_t>(sink.body.begin(), sink.body.end()));
	return v;
}

void headersArg(Args &a, size_t i, Req &rq, const std::string &fn) {
	if (!a.has(i))
		return;
	for (const auto &kv : static_cast<DictObject *>(a.v(i).ref.get())->items) {
		if (kv.first.type != ValueType::STRING || kv.second.type != ValueType::STRING)
			throw TypeError(fn + ": headers are a dict of str to str", a.line, a.col);
		checkHeader(kv.first.asString(), kv.second.asString(), fn, a.line, a.col);
		rq.headers.push_back({kv.first.asString(), kv.second.asString()});
	}
}
void pairsArg(Args &a, size_t i, std::vector<std::pair<std::string, std::string>> &out, const std::string &fn) {
	if (!a.has(i))
		return;
	for (const auto &kv : static_cast<DictObject *>(a.v(i).ref.get())->items) {
		if (kv.first.type != ValueType::STRING || kv.second.type != ValueType::STRING)
			throw TypeError(fn + ": fields are a dict of str to str", a.line, a.col);
		out.push_back({kv.first.asString(), kv.second.asString()});
	}
}

std::string urlEncode(const std::string &s) {
	char *e = curl_easy_escape(nullptr, s.data(), (int)s.size());
	std::string r = e ? e : "";
	curl_free(e);
	return r;
}

Value respField(Args &a, const char *name) {
	auto &f = a.self()->fields;
	auto it = f.find(name);
	return it == f.end() ? Value::None() : it->second;
}

std::string upperOf(std::string s) {
	std::transform(s.begin(), s.end(), s.begin(), [](unsigned char ch) { return (char)toupper(ch); });
	return s;
}

} // namespace

extern "C" void YlangLoadModule(std::shared_ptr<Env> env, const std::vector<std::string> &symbols) {
	static bool inited = (curl_global_init(CURL_GLOBAL_DEFAULT), true);
	(void)inited;
	Module m(env, symbols, "Curl", "HTTP and HTTPS transfers with libcurl: a Session that makes requests and returns Response objects.");
	m.version("0.1.1");
	m.enumeration("HttpVersion", "The HTTP version to ask for (Session.set_http_version).", {{"DEFAULT", 0}, {"V1_0", 1}, {"V1_1", 2}, {"V2", 3}, {"V2_PRIOR_KNOWLEDGE", 5}});
	std::vector<std::pair<std::string, long long>> codes;
	for (const auto &n : CODES)
		codes.push_back({n.name, n.code});
	m.enumeration("ErrorCode", "libcurl result codes (Session.error_code()): the common ones.", codes);
	m.value("DEFAULT_MAX_SIZE", Value::Int(DEFAULT_MAX_SIZE), "int", "The default limit for a response held in memory (256 MiB).");

	Class &R = m.cls("Response", "The answer to a request. Fields: status, reason, url (after redirects), http_version, content_type, headers (lower-case names; repeated ones joined with ', '), raw_headers (the lines), body (bytes), elapsed (seconds), redirects.");
	gResp = &R;
	R.ctor({}, "A Response comes from a Session request.", [](Args &a) -> void * { throw TypeError("Curl.Response: use a Session request", a.line, a.col); });
	R.property("status", "int", "The HTTP status code (200, 404, ...).", true);
	R.property("reason", "str", "The reason phrase of the status line ('' under HTTP/2).", true);
	R.property("url", "str", "The URL the answer came from, after redirects.", true);
	R.property("http_version", "str", "'1.1', '2', ...", true);
	R.property("content_type", "str", "The Content-Type header, '' when none.", true);
	R.property("headers", HEADERS, "The headers of the final answer, names in lower case; a repeated header is joined with ', '.", true);
	R.property("raw_headers", "list[str]", "The header lines of the final answer, 'Name: value'.", true);
	R.property("body", "bytes", "The body (empty for HEAD and for a download to a file).", true);
	R.property("elapsed", "float", "Seconds the transfer took.", true);
	R.property("redirects", "int", "How many redirects were followed.", true);
	R.method("ok", {}, "bool", "True for a status from 200 to 299.", [](Args &a) {
		long long s = respField(a, "status").asInt();
		return Value::Bool(s >= 200 && s < 300);
	});
	R.method("text", {}, "str", "The body as text (UTF-8). Raises ValueError when it is not valid UTF-8; use body for raw bytes.", [](Args &a) {
		Value b = respField(a, "body");
		const auto &d = static_cast<BytesObject *>(b.ref.get())->data;
		std::string s(d.begin(), d.end());
		if (!validUtf8(s))
			throw ValueError("Curl.Response.text: the body is not valid UTF-8", a.line, a.col);
		return Value::String(s);
	});
	R.method("header", {{"name", "str"}, {"default?", "str"}}, "str", "A header by name (any case); the default (or '') when absent.", [](Args &a) {
		Value hv = respField(a, "headers");
		const auto &items = static_cast<DictObject *>(hv.ref.get())->items;
		auto it = items.find(Value::String(lc(a.s(0))));
		if (it != items.end())
			return it->second;
		return Value::String(a.has(1) ? a.s(1) : "");
	});
	R.method("header_all", {{"name", "str"}}, "list[str]", "Every value of a header (a repeated header such as Set-Cookie), in order.", [](Args &a) {
		Value rv = respField(a, "raw_headers");
		std::vector<Value> out;
		std::string want = lc(a.s(0));
		for (const auto &e : static_cast<ListObject *>(rv.ref.get())->elements) {
			std::string line = e.asString();
			size_t colon = line.find(':');
			if (colon != std::string::npos && lc(line.substr(0, colon)) == want)
				out.push_back(Value::String(trimmed(line.substr(colon + 1))));
		}
		return Value::List(out);
	});
	R.method("raise_for_status", {}, "None", "Raises IOError when the status is 400 or more.", [](Args &a) {
		long long s = respField(a, "status").asInt();
		if (s >= 400)
			throw IOError("Curl.Response.raise_for_status: HTTP " + std::to_string(s) + " " + respField(a, "reason").asString() + " for " + respField(a, "url").asString(), a.line, a.col);
		return Value::None();
	});

	Class &S = m.cls("Session", "A client: settings (headers, timeouts, redirects, TLS, auth, cookies) and the requests that use them. It keeps connections open between requests. Every request returns a Response; an HTTP error status is not an exception (see Response.raise_for_status).");
	S.resource([](void *p) { delete static_cast<SessionH *>(p); });
	S.ctor({}, "A session with safe defaults: TLS verified, up to 10 redirects, 30 s to connect, 300 s per request, responses up to 256 MiB in memory, only http and https.", [](Args &a) -> void * {
		auto *s = new SessionH();
		s->h = curl_easy_init();
		if (!s->h) {
			delete s;
			throw MemoryError("Curl.Session: libcurl could not start", a.line, a.col);
		}
		return s;
	});
	S.method("set_timeout", {{"seconds", "float"}}, "None", "The longest a whole request may take (default 300; 0 = no limit).", [](Args &a) {
		if (a.f(0) < 0)
			throw ValueError("Curl.Session.set_timeout: seconds cannot be negative", a.line, a.col);
		live(a).cfg.timeout = a.f(0);
		return Value::None();
	});
	S.method("set_connect_timeout", {{"seconds", "float"}}, "None", "The longest the connection may take to open (default 30).", [](Args &a) {
		if (a.f(0) < 0)
			throw ValueError("Curl.Session.set_connect_timeout: seconds cannot be negative", a.line, a.col);
		live(a).cfg.connectTimeout = a.f(0);
		return Value::None();
	});
	S.method("set_header", {{"name", "str"}, {"value", "str"}}, "None", "A header sent with every request (a request's own header of the same name replaces it).", [](Args &a) {
		checkHeader(a.s(0), a.s(1), "Curl.Session.set_header", a.line, a.col);
		auto &hs = live(a).cfg.headers;
		for (auto &p : hs)
			if (lc(p.first) == lc(a.s(0))) {
				p.second = a.s(1);
				return Value::None();
			}
		hs.push_back({a.s(0), a.s(1)});
		return Value::None();
	});
	S.method("remove_header", {{"name", "str"}}, "bool", "Stop sending a session header; false when there was none.", [](Args &a) {
		auto &hs = live(a).cfg.headers;
		size_t n = hs.size();
		hs.erase(std::remove_if(hs.begin(), hs.end(), [&](const auto &p) { return lc(p.first) == lc(a.s(0)); }), hs.end());
		return Value::Bool(hs.size() != n);
	});
	S.method("clear_headers", {}, "None", "Remove every session header.", [](Args &a) {
		live(a).cfg.headers.clear();
		return Value::None();
	});
	S.method("set_user_agent", {{"text", "str"}}, "None", "The User-Agent header (default 'y--lang-curl').", [](Args &a) {
		checkHeader("User-Agent", a.s(0), "Curl.Session.set_user_agent", a.line, a.col);
		live(a).cfg.userAgent = a.s(0);
		return Value::None();
	});
	S.method("follow_redirects", {{"max", "int"}}, "None", "Follow at most max redirects (default 10); 0 returns the 3xx answer itself. Only http and https targets are followed.", [](Args &a) {
		if (a.i(0) < 0)
			throw ValueError("Curl.Session.follow_redirects: max cannot be negative", a.line, a.col);
		live(a).cfg.follow = (long)a.i(0);
		return Value::None();
	});
	S.method("verify_tls", {{"on", "bool"}}, "None", "Check the server's certificate and host name (on by default). Turning it off makes every HTTPS answer untrustworthy.", [](Args &a) {
		live(a).cfg.verify = a.b(0);
		return Value::None();
	});
	S.method("set_ca_file", {{"path", "str"}}, "None", "Trust the CA certificates in this PEM file instead of the system ones.", [](Args &a) {
		live(a).cfg.caFile = a.s(0);
		return Value::None();
	});
	S.method("set_ca_path", {{"path", "str"}}, "None", "Trust the CA certificates in this (hashed) directory.", [](Args &a) {
		live(a).cfg.caPath = a.s(0);
		return Value::None();
	});
	S.method("set_client_cert", {{"cert", "str"}, {"key?", "str"}}, "None", "Present a client certificate (PEM file), with its private key file when it is separate.", [](Args &a) {
		live(a).cfg.cert = a.s(0);
		live(a).cfg.key = a.has(1) ? a.s(1) : "";
		return Value::None();
	});
	S.method("set_proxy", {{"url", "str"}}, "None", "Use this proxy ('http://host:port'); '' turns proxies off, even those named by the environment. Without a call libcurl reads the usual environment variables.", [](Args &a) {
		live(a).cfg.proxy = a.s(0);
		live(a).cfg.proxySet = true;
		return Value::None();
	});
	S.method("set_basic_auth", {{"user", "str"}, {"password", "str"}}, "None", "Send HTTP Basic credentials.", [](Args &a) {
		SessionH &s = live(a);
		s.cfg.user = a.s(0);
		s.cfg.pass = a.s(1);
		s.cfg.bearer.clear();
		return Value::None();
	});
	S.method("set_bearer_token", {{"token", "str"}}, "None", "Send 'Authorization: Bearer <token>'.", [](Args &a) {
		SessionH &s = live(a);
		s.cfg.bearer = a.s(0);
		s.cfg.user.clear();
		s.cfg.pass.clear();
		return Value::None();
	});
	S.method("clear_auth", {}, "None", "Stop sending credentials.", [](Args &a) {
		SessionH &s = live(a);
		s.cfg.user.clear();
		s.cfg.pass.clear();
		s.cfg.bearer.clear();
		return Value::None();
	});
	S.method("enable_cookies", {{"jar_path?", "str"}}, "None", "Keep cookies between requests (in memory); with jar_path they are written to that file when the session closes.", [](Args &a) {
		SessionH &s = live(a);
		s.cfg.cookies = true;
		s.cfg.cookieJar = a.has(0) ? a.s(0) : "";
		return Value::None();
	});
	S.method("set_max_size", {{"bytes", "int"}}, "None", "The largest response held in memory (default 256 MiB); a bigger one raises RangeError. Does not apply to download().", [](Args &a) {
		if (a.i(0) <= 0)
			throw ValueError("Curl.Session.set_max_size: bytes must be positive", a.line, a.col);
		live(a).cfg.maxSize = a.i(0);
		return Value::None();
	});
	S.method("set_http_version", {{"version", "HttpVersion"}}, "None", "Ask for an HTTP version (libcurl falls back when the server cannot).", [](Args &a) {
		live(a).cfg.httpVersion = a.i(0) == 0 ? CURL_HTTP_VERSION_NONE : a.i(0) == 1 ? CURL_HTTP_VERSION_1_0 : a.i(0) == 2 ? CURL_HTTP_VERSION_1_1 : a.i(0) == 3 ? CURL_HTTP_VERSION_2TLS : CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE;
		return Value::None();
	});
	S.method("set_compression", {{"on", "bool"}}, "None", "Ask for gzip and deflate (and what libcurl supports) and decode the answer (on by default). The size limit counts the decoded bytes.", [](Args &a) {
		live(a).cfg.compress = a.b(0);
		return Value::None();
	});
	S.method("error_code", {}, "int", "The libcurl code of the latest failed request (0 when the last one worked); see ErrorCode.", [](Args &a) { return Value::Int(live(a).lastCode); });
	S.method("error_message", {}, "str", "libcurl's message for the latest failed request ('' when none).", [](Args &a) { return Value::String(live(a).lastMessage); });

	// requests
	S.method("request", {{"method", "str"}, {"url", "str"}, {"body?", "bytes | str"}, {"content_type?", "str"}, {"headers?", HEADERS}}, "Response", "Any method (GET, POST, PUT, PATCH, DELETE, OPTIONS, ...), with an optional body.", [](Args &a) {
		Req rq;
		rq.method = upperOf(a.s(0));
		if (rq.method.empty() || rq.method.find_first_of(" \r\n\t") != std::string::npos)
			throw ValueError("Curl.Session.request: bad method '" + a.s(0) + "'", a.line, a.col);
		rq.url = a.s(1);
		if (a.has(2)) {
			if (rq.method == "GET" || rq.method == "HEAD")
				throw ValueError("Curl.Session.request: a " + rq.method + " request has no body", a.line, a.col);
			rq.body = bodyOf(a.v(2));
			rq.hasBody = true;
			rq.contentType = a.has(3) ? a.s(3) : a.v(2).type == ValueType::STRING ? "text/plain; charset=utf-8" : "application/octet-stream";
		}
		headersArg(a, 4, rq, "Curl.Session.request");
		return perform(live(a), rq, "Curl.Session.request", a.line, a.col);
	});
	struct Simple { const char *name, *method, *doc; };
	static const Simple simple[] = {{"get", "GET", "GET a URL."}, {"head", "HEAD", "HEAD a URL: the headers, no body."}, {"http_delete", "DELETE", "DELETE a URL (the method cannot be called delete: that is a keyword of the language)."}, {"options", "OPTIONS", "OPTIONS for a URL."}};
	for (const Simple &sm : simple)
		S.method(sm.name, {{"url", "str"}, {"headers?", HEADERS}}, "Response", sm.doc, [&sm](Args &a) {
			Req rq;
			rq.method = sm.method;
			rq.url = a.s(0);
			std::string fn = std::string("Curl.Session.") + sm.name;
			headersArg(a, 1, rq, fn);
			return perform(live(a), rq, fn, a.line, a.col);
		});
	static const Simple withBody[] = {{"post", "POST", "POST a body (a str is sent as text/plain, bytes as application/octet-stream, unless content_type is given)."}, {"put", "PUT", "PUT a body."}, {"patch", "PATCH", "PATCH with a body."}};
	for (const Simple &sm : withBody)
		S.method(sm.name, {{"url", "str"}, {"body", "bytes | str"}, {"content_type?", "str"}, {"headers?", HEADERS}}, "Response", sm.doc, [&sm](Args &a) {
			Req rq;
			rq.method = sm.method;
			rq.url = a.s(0);
			rq.body = bodyOf(a.v(1));
			rq.hasBody = true;
			rq.contentType = a.has(2) ? a.s(2) : a.v(1).type == ValueType::STRING ? "text/plain; charset=utf-8" : "application/octet-stream";
			std::string fn = std::string("Curl.Session.") + sm.name;
			headersArg(a, 3, rq, fn);
			return perform(live(a), rq, fn, a.line, a.col);
		});
	S.method("post_form", {{"url", "str"}, {"fields", HEADERS}, {"headers?", HEADERS}}, "Response", "POST fields as application/x-www-form-urlencoded.", [](Args &a) {
		Req rq;
		rq.method = "POST";
		rq.url = a.s(0);
		std::vector<std::pair<std::string, std::string>> f;
		pairsArg(a, 1, f, "Curl.Session.post_form");
		for (const auto &p : f)
			rq.body += (rq.body.empty() ? "" : "&") + urlEncode(p.first) + "=" + urlEncode(p.second);
		rq.hasBody = true;
		rq.contentType = "application/x-www-form-urlencoded";
		headersArg(a, 2, rq, "Curl.Session.post_form");
		return perform(live(a), rq, "Curl.Session.post_form", a.line, a.col);
	});
	S.method("post_json", {{"url", "str"}, {"data", "json"}, {"headers?", HEADERS}}, "Response", "POST a value (dict, list, str, number, bool, None) as application/json.", [](Args &a) {
		Req rq;
		rq.method = "POST";
		rq.url = a.s(0);
		jsonText(a.v(1), rq.body, 0, "Curl.Session.post_json", a.line, a.col);
		rq.hasBody = true;
		rq.contentType = "application/json";
		headersArg(a, 2, rq, "Curl.Session.post_json");
		return perform(live(a), rq, "Curl.Session.post_json", a.line, a.col);
	});
	S.method("post_multipart", {{"url", "str"}, {"fields", HEADERS}, {"files?", HEADERS}, {"headers?", HEADERS}}, "Response", "POST multipart/form-data: text fields, and files (a dict of field name to file path).", [](Args &a) {
		Req rq;
		rq.method = "POST";
		rq.url = a.s(0);
		rq.multipart = true;
		pairsArg(a, 1, rq.fields, "Curl.Session.post_multipart");
		pairsArg(a, 2, rq.files, "Curl.Session.post_multipart");
		for (const auto &f : rq.files) {
			struct stat st;
			if (stat(f.second.c_str(), &st) != 0 || (st.st_mode & S_IFMT) == S_IFDIR)
				throw FileNotFoundError("Curl.Session.post_multipart: cannot open '" + f.second + "'", a.line, a.col);
		}
		headersArg(a, 3, rq, "Curl.Session.post_multipart");
		return perform(live(a), rq, "Curl.Session.post_multipart", a.line, a.col);
	});
	S.method("download", {{"url", "str"}, {"path", "str"}, {"headers?", HEADERS}, {"max_size?", "int"}}, "Response", "GET a URL into a file (replaced). A status of 400 or more raises IOError and leaves no file; so does any failure. The Response has an empty body. max_size (bytes) is not set by default: a download is not held in memory.", [](Args &a) {
		Req rq;
		rq.url = a.s(0);
		rq.download = true;
		rq.downloadPath = a.s(1);
		rq.failOnError = true;
		if (a.has(3)) {
			if (a.i(3) <= 0)
				throw ValueError("Curl.Session.download: max_size must be positive", a.line, a.col);
			rq.downloadMax = a.i(3);
		}
		headersArg(a, 2, rq, "Curl.Session.download");
		return perform(live(a), rq, "Curl.Session.download", a.line, a.col);
	});
	S.method("upload", {{"url", "str"}, {"path", "str"}, {"method?", "str"}, {"headers?", HEADERS}}, "Response", "Send a file as the request body (PUT unless method is 'POST' or another), without reading it into memory.", [](Args &a) {
		Req rq;
		rq.method = a.has(2) ? upperOf(a.s(2)) : "PUT";
		if (rq.method == "GET" || rq.method == "HEAD")
			throw ValueError("Curl.Session.upload: a " + rq.method + " request has no body", a.line, a.col);
		rq.url = a.s(0);
		rq.upload = true;
		rq.uploadPath = a.s(1);
		headersArg(a, 3, rq, "Curl.Session.upload");
		bool hasCT = false;
		for (const auto &p : rq.headers)
			hasCT = hasCT || lc(p.first) == "content-type";
		if (!hasCT)
			rq.headers.push_back({"Content-Type", "application/octet-stream"});
		return perform(live(a), rq, "Curl.Session.upload", a.line, a.col);
	});

	m.fn("url_encode", {{"text", "str"}}, "str", "Percent-encode text for a URL component.", [](Args &a) { return Value::String(urlEncode(a.s(0))); });
	m.fn("url_decode", {{"text", "str"}}, "str", "Decode %XX escapes. Raises ValueError for a bad escape.", [](Args &a) {
		int outlen = 0;
		char *d = curl_easy_unescape(nullptr, a.s(0).data(), (int)a.s(0).size(), &outlen);
		if (!d)
			throw ValueError("Curl.url_decode: bad percent escape in '" + a.s(0) + "'", a.line, a.col);
		std::string r(d, (size_t)outlen);
		curl_free(d);
		return Value::String(r);
	});
	m.fn("version", {}, "str", "The version of libcurl in use, e.g. '8.24.0'.", [](Args &) { return Value::String(curl_version_info(CURLVERSION_NOW)->version); });
	m.finish();
}
