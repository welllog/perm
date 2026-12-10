package perm

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

var routeURLPool = sync.Pool{
	New: func() any { return new(url.URL) },
}

type routeMatcher struct {
	mux *http.ServeMux
}

type apiRouteHandler struct {
	codes []string
}

func (apiRouteHandler) ServeHTTP(http.ResponseWriter, *http.Request) {}

func splitRoutePattern(key string) (method, path string, err error) {
	parts := strings.Fields(key)
	switch len(parts) {
	case 1:
		path = parts[0]
	case 2:
		method, path = parts[0], parts[1]
	default:
		return "", "", fmt.Errorf("%w: API pattern %q", ErrInvalid, key)
	}

	if !isCleanRoutePath(path) || strings.ContainsAny(path, "?#\r\n\t ") || !utf8.ValidString(path) || hasControlChar(path) {
		return "", "", fmt.Errorf("%w: API path %q", ErrInvalid, path)
	}
	if method != "" {
		for _, ch := range method {
			if ch < 'A' || ch > 'Z' {
				return "", "", fmt.Errorf("%w: API method", ErrInvalid)
			}
		}
	}
	if key != path && key != method+" "+path {
		return "", "", fmt.Errorf("%w: noncanonical API pattern", ErrInvalid)
	}
	return method, path, nil
}

type routeEntry struct {
	PermissionCode string
	Key            string
	Status         Status
}

type detectedRouteStyle uint8

const (
	routeStyleNeutral detectedRouteStyle = iota
	routeStyleBrace
	routeStyleColon
)

func buildRouteMatcher(resources []Resource) (*routeMatcher, error) {
	entries := make([]routeEntry, 0, len(resources))
	for _, res := range resources {
		if res.ResourceType != API {
			continue
		}
		entries = append(entries, routeEntry{
			PermissionCode: res.PermissionCode,
			Key:            res.ResourceKey,
			Status:         res.Status,
		})
	}
	return buildRouteEntries(entries)
}

func buildRouteEntries(entries []routeEntry) (matcher *routeMatcher, err error) {
	var currentKey string
	defer func() {
		if recovered := recover(); recovered != nil {
			matcher = nil
			err = formatMuxPanicError(currentKey, recovered)
		}
	}()

	seenKeys := make(map[string]struct{}, len(entries))
	keys := make([]string, 0, len(entries))
	permissions := make(map[string][]string, len(entries))
	for _, entry := range entries {
		// 设计取舍（Intentional Trade-off）：Disabled 状态的 API 资源仍注册进 ServeMux（对应权限切片为空），
		// 使命中该模板的请求返回 Matched()==true && Allowed()==false（fail-closed），防止被业务公共路由透传中间件误放行，
		// 同时避免请求回退匹配到更宽泛的通配路由（如 GET /{path...}）造成越权；前提是 ListAPIRoutesRuntime 全量加载启用与禁用路由。
		if _, ok := seenKeys[entry.Key]; !ok {
			seenKeys[entry.Key] = struct{}{}
			keys = append(keys, entry.Key)
		}
		if entry.Status == Enabled {
			permissions[entry.Key] = append(permissions[entry.Key], entry.PermissionCode)
		}
	}
	slices.Sort(keys)

	var appStyle detectedRouteStyle
	var appStyleKey string
	mux := http.NewServeMux()
	for _, key := range keys {
		currentKey = key
		method, path, splitErr := splitRoutePattern(key)
		if splitErr != nil {
			return nil, splitErr
		}

		pattern, keyStyle, normErr := normalizeRoutePattern(key, method, path)
		if normErr != nil {
			return nil, normErr
		}
		if keyStyle != routeStyleNeutral {
			if appStyle == routeStyleNeutral {
				appStyle = keyStyle
				appStyleKey = key
			} else if appStyle != keyStyle {
				return nil, fmt.Errorf("%w: mixed route styles between %q and %q", ErrInvalid, appStyleKey, key)
			}
		}

		codes := permissions[key]
		if len(codes) > 1 {
			slices.Sort(codes)
			codes = slices.Compact(codes)
		}
		mux.Handle(pattern, apiRouteHandler{codes: codes})
	}
	return &routeMatcher{mux: mux}, nil
}

func formatMuxPanicError(routeKey string, recovered any) error {
	cleaned := stripRegisteredLocations(fmt.Sprint(recovered))
	if strings.Contains(cleaned, "conflicts with pattern") {
		return fmt.Errorf("%w: route %q conflict: %s", ErrInvalid, routeKey, cleaned)
	}
	return fmt.Errorf("%w: route %q invalid syntax: %s", ErrInvalid, routeKey, cleaned)
}

func stripRegisteredLocations(msg string) string {
	const marker = " (registered at "
	for {
		start := strings.Index(msg, marker)
		if start < 0 {
			return msg
		}
		rest := msg[start+len(marker):]
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			return msg[:start]
		}
		msg = msg[:start] + rest[end+1:]
	}
}

type preparedAPIRequest struct {
	normMethod string
	urlPath    string
	urlRawPath string
	clean      bool
}

func prepareAPIRequest(method, path string) (preparedAPIRequest, error) {
	normMethod, ok := normalizeHTTPMethod(method)
	if !ok {
		return preparedAPIRequest{}, fmt.Errorf("%w: HTTP method %q", ErrInvalid, method)
	}
	var u url.URL
	if err := fillRequestURL(&u, path); err != nil {
		return preparedAPIRequest{}, err
	}
	return preparedAPIRequest{
		normMethod: normMethod,
		urlPath:    u.Path,
		urlRawPath: u.RawPath,
		clean:      isCleanRoutePath(path),
	}, nil
}

func (m *routeMatcher) Match(method, path string) ([]string, bool, error) {
	prep, err := prepareAPIRequest(method, path)
	if err != nil {
		return nil, false, err
	}
	codes, matched := m.matchPrepared(prep)
	return codes, matched, nil
}

func (m *routeMatcher) matchPrepared(prep preparedAPIRequest) ([]string, bool) {
	// 校验的是转义后的原始路径 path（保存在 prep.clean 中），而非解码后的 u.Path：http.ServeMux 按 EscapedPath 匹配且不会对 %2e、%2F 解码后再清理，
	// 因此 /files/%2e%2e 会命中 GET /files/{single}；若此处改用解码路径，该请求会被判为未匹配，接入方按“未纳管”透传即可绕过受控路由。
	if !prep.clean {
		return nil, false
	}

	u := routeURLPool.Get().(*url.URL)
	u.Path = prep.urlPath
	u.RawPath = prep.urlRawPath
	req := http.Request{
		Method: prep.normMethod,
		URL:    u,
		Host:   "perm.local",
	}
	h, _ := m.mux.Handler(&req)
	u.Path = ""
	u.RawPath = ""
	routeURLPool.Put(u)

	// 设计取舍（Intentional Trade-off）：直接复用标准库 http.ServeMux.Handler 执行路由匹配，不自研独立路由树。
	// 若同应用同时注册宽泛多段通配（如 GET /{path...}）与更具体的尾斜杠/深层通配路由（如 GET /orders/ 或 GET /orders/{rest...}），
	// 请求无尾斜杠路径（GET /orders）时 ServeMux.Handler 会因内置尾斜杠重定向机制返回 *http.redirectHandler 而非 apiRouteHandler，
	// 从而使此处返回 matched=false。适用前提：业务路由层遵循 net/http（或开启自动尾斜杠重定向的框架）标准语义，
	// 实际请求会先被重定向至 /orders/ 再由精确路由鉴权；若需无斜杠路径单独鉴权请显式注册 GET /orders。
	ah, ok := h.(apiRouteHandler)
	if !ok {
		return nil, false
	}
	return ah.codes, true
}

// normalizeRoutePattern 将 API 路由规范化为 http.ServeMux 支持的 Brace 精确匹配模式：
//   - 自动识别 Brace（{id}/{path...}）与 Colon（:id/*path）风格，将 Colon 转为 Brace；
//   - 单条路由内混用 Brace 与 Colon 直接返回 ErrInvalid；
//   - 权限路由不做尾斜杠子树前缀匹配：以 '/' 结尾的路径自动追加 '{$}' 精准匹配，并禁止调用方显式手写 '{$}'；
//   - 统一允许省略 HTTP Method（匹配任意方法）；静态段允许段内字面量 ':'（如 /v1/orders:batchGet），拒绝段内 '*' 防误写 glob。
func normalizeRoutePattern(key, method, path string) (string, detectedRouteStyle, error) {
	if path == "/" {
		if method == "" {
			return "/{$}", routeStyleNeutral, nil
		}
		return method + " /{$}", routeStyleNeutral, nil
	}

	trailingSlash := strings.HasSuffix(path, "/")
	trimmed := path[1:]
	if trailingSlash {
		trimmed = trimmed[:len(trimmed)-1]
	}

	segs := strings.Split(trimmed, "/")
	var seenParams map[string]struct{}
	var hasBrace, hasColon bool

	recordParam := func(name, rawSeg string, catchAll bool) error {
		if !isValidWildcardName(name) {
			if catchAll {
				return fmt.Errorf("%w: invalid catch-all %q in route %q", ErrInvalid, rawSeg, key)
			}
			return fmt.Errorf("%w: invalid param %q in route %q", ErrInvalid, rawSeg, key)
		}
		if seenParams == nil {
			seenParams = make(map[string]struct{}, 2)
		} else if _, dup := seenParams[name]; dup {
			return fmt.Errorf("%w: duplicate param %q in route %q", ErrInvalid, name, key)
		}
		seenParams[name] = struct{}{}
		return nil
	}

	var b strings.Builder
	b.Grow(len(method) + len(path) + 8)
	if method != "" {
		b.WriteString(method)
		b.WriteByte(' ')
	}

	for i, seg := range segs {
		if seg == "" {
			return "", routeStyleNeutral, fmt.Errorf("%w: empty path segment in route %q", ErrInvalid, key)
		}
		b.WriteByte('/')

		hasBraceChar := strings.ContainsAny(seg, "{}")
		isColonSeg := seg[0] == ':' || seg[0] == '*'
		if hasBraceChar && isColonSeg {
			return "", routeStyleNeutral, fmt.Errorf("%w: mixed route styles in %q", ErrInvalid, key)
		}

		switch {
		case hasBraceChar:
			if hasColon {
				return "", routeStyleNeutral, fmt.Errorf("%w: mixed route styles in %q", ErrInvalid, key)
			}
			hasBrace = true
			if len(seg) < 3 || seg[0] != '{' || seg[len(seg)-1] != '}' {
				return "", routeStyleNeutral, fmt.Errorf("%w: invalid wildcard segment %q in route %q", ErrInvalid, seg, key)
			}
			inner := seg[1 : len(seg)-1]
			if strings.ContainsAny(inner, "{}") {
				return "", routeStyleNeutral, fmt.Errorf("%w: invalid wildcard segment %q in route %q", ErrInvalid, seg, key)
			}
			if inner == "$" {
				return "", routeStyleNeutral, fmt.Errorf("%w: route %q must not use '{$}' directly; use trailing '/' for exact match", ErrInvalid, key)
			}
			if name, isCatchAll := strings.CutSuffix(inner, "..."); isCatchAll {
				if trailingSlash || i != len(segs)-1 {
					return "", routeStyleNeutral, fmt.Errorf("%w: catch-all %q must be final segment in route %q", ErrInvalid, seg, key)
				}
				if err := recordParam(name, seg, true); err != nil {
					return "", routeStyleNeutral, err
				}
			} else if err := recordParam(inner, seg, false); err != nil {
				return "", routeStyleNeutral, err
			}
			b.WriteString(seg)

		case seg[0] == ':':
			if hasBrace {
				return "", routeStyleNeutral, fmt.Errorf("%w: mixed route styles in %q", ErrInvalid, key)
			}
			hasColon = true
			name := seg[1:]
			if err := recordParam(name, seg, false); err != nil {
				return "", routeStyleNeutral, err
			}
			b.WriteByte('{')
			b.WriteString(name)
			b.WriteByte('}')

		case seg[0] == '*':
			if hasBrace {
				return "", routeStyleNeutral, fmt.Errorf("%w: mixed route styles in %q", ErrInvalid, key)
			}
			hasColon = true
			if trailingSlash || i != len(segs)-1 {
				return "", routeStyleNeutral, fmt.Errorf("%w: catch-all %q must be final segment in route %q", ErrInvalid, seg, key)
			}
			name := seg[1:]
			if err := recordParam(name, seg, true); err != nil {
				return "", routeStyleNeutral, err
			}
			b.WriteByte('{')
			b.WriteString(name)
			b.WriteString("...}")

		default:
			if strings.ContainsRune(seg, '*') {
				return "", routeStyleNeutral, fmt.Errorf("%w: invalid wildcard in segment %q of route %q", ErrInvalid, seg, key)
			}
			b.WriteString(seg)
		}
	}

	if trailingSlash {
		b.WriteString("/{$}")
	}

	switch {
	case hasBrace:
		return b.String(), routeStyleBrace, nil
	case hasColon:
		return b.String(), routeStyleColon, nil
	default:
		return b.String(), routeStyleNeutral, nil
	}
}

func isValidWildcardName(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if !unicode.IsLetter(c) && c != '_' && (i == 0 || !unicode.IsDigit(c)) {
			return false
		}
	}
	return true
}

func fillRequestURL(u *url.URL, path string) error {
	if path == "" || path[0] != '/' {
		return fmt.Errorf("%w: request path must start with '/'", ErrInvalid)
	}
	hasEscape := false
	for i := 0; i < len(path); i++ {
		b := path[i]
		if b < 0x20 || b == 0x7f || b == '?' || b == '#' {
			return fmt.Errorf("%w: request path contains forbidden character", ErrInvalid)
		}
		if b == '%' {
			hasEscape = true
		}
	}
	if !hasEscape {
		u.Path = path
		u.RawPath = ""
		return nil
	}
	unescaped, err := url.PathUnescape(path)
	if err != nil {
		return fmt.Errorf("%w: request path", ErrInvalid)
	}
	if hasControlChar(unescaped) {
		return fmt.Errorf("%w: request path", ErrInvalid)
	}
	u.Path = unescaped
	u.RawPath = canonicalRawPath(path)
	return nil
}

func normalizeHTTPMethod(method string) (string, bool) {
	if method == "" {
		return "", false
	}
	hasLower := false
	for i := 0; i < len(method); i++ {
		b := method[i]
		if b >= 'A' && b <= 'Z' {
			continue
		}
		if b >= 'a' && b <= 'z' {
			hasLower = true
			continue
		}
		return "", false
	}
	if !hasLower {
		return method, true
	}
	buf := make([]byte, len(method))
	for i := 0; i < len(method); i++ {
		b := method[i]
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}
		buf[i] = b
	}
	return string(buf), true
}

func isCleanRoutePath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	if p == "/" {
		return true
	}
	n := len(p)
	for i := 1; i < n; {
		if p[i] == '/' {
			return false
		}
		start := i
		for i < n && p[i] != '/' {
			i++
		}
		seg := p[start:i]
		if seg == "." || seg == ".." {
			return false
		}
		if i < n {
			i++
		}
	}
	return true
}

const upperHexDigits = "0123456789ABCDEF"

func isValidRawPathByte(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '-', '.', '_', '~', '/', ':', '@', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=':
		return true
	default:
		return false
	}
}

// canonicalRawPath 在保留原有合法 %XX 转义的前提下，对其余非 RFC 3986 合法路径字节补做百分号编码，
// 防止 url.URL.EscapedPath 因检测到中文/空格等字节而静默丢弃 RawPath 回退到已解码的 Path。
func canonicalRawPath(path string) string {
	needsEncode := false
	for i := 0; i < len(path); {
		if path[i] == '%' && i+3 <= len(path) {
			i += 3
			continue
		}
		if !isValidRawPathByte(path[i]) {
			needsEncode = true
			break
		}
		i++
	}
	if !needsEncode {
		return path
	}
	var b strings.Builder
	b.Grow(len(path) + 16)
	for i := 0; i < len(path); {
		if path[i] == '%' && i+3 <= len(path) {
			b.WriteString(path[i : i+3])
			i += 3
			continue
		}
		c := path[i]
		if isValidRawPathByte(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHexDigits[c>>4])
			b.WriteByte(upperHexDigits[c&0x0f])
		}
		i++
	}
	return b.String()
}
