package perm

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/julienschmidt/httprouter"
)

type routes struct {
	style       RouteStyle
	mux         *http.ServeMux
	colon       *httprouter.Router
	permissions map[string][]string
}

func trim(s string) string { return strings.TrimSpace(s) }
func splitPattern(key string) (method, path string, e error) {
	parts := strings.Fields(key)
	if len(parts) == 1 {
		path = parts[0]
	} else if len(parts) == 2 {
		method, path = parts[0], parts[1]
	} else {
		return "", "", ErrInvalid
	}
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\r\n\t ") {
		return "", "", fmt.Errorf("%w: API path %q", ErrInvalid, path)
	}
	if method != "" {
		for _, r := range method {
			if r < 'A' || r > 'Z' {
				return "", "", fmt.Errorf("%w: API method", ErrInvalid)
			}
		}
	}
	if key != path && key != method+" "+path {
		return "", "", fmt.Errorf("%w: noncanonical API pattern", ErrInvalid)
	}
	return
}
func buildRoutes(style RouteStyle, resources []Resource) (result *routes, err error) {
	defer func() {
		if p := recover(); p != nil {
			result = nil
			err = fmt.Errorf("%w: route conflict: %v", ErrInvalid, p)
		}
	}()
	r := &routes{style: style, mux: http.NewServeMux(), colon: httprouter.New(), permissions: map[string][]string{}}
	r.colon.RedirectTrailingSlash = false
	r.colon.RedirectFixedPath = false
	r.colon.HandleMethodNotAllowed = false
	keys := []string{}
	for _, v := range resources {
		if v.ResourceType != API {
			continue
		}
		if _, ok := r.permissions[v.ResourceKey]; !ok {
			keys = append(keys, v.ResourceKey)
		}
		r.permissions[v.ResourceKey] = append(r.permissions[v.ResourceKey], v.PermissionCode)
	}
	sort.Strings(keys)
	for _, key := range keys {
		method, path, e := splitPattern(key)
		if e != nil {
			return nil, e
		}
		if style == Brace {
			for _, seg := range strings.Split(path, "/") {
				if strings.HasPrefix(seg, ":") || strings.HasPrefix(seg, "*") {
					return nil, fmt.Errorf("%w: COLON syntax in BRACE route", ErrInvalid)
				}
			}
			r.mux.Handle(key, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		} else {
			if method == "" || strings.ContainsAny(path, "{}") {
				return nil, fmt.Errorf("%w: COLON routes require METHOD and colon syntax", ErrInvalid)
			}
			pattern := key
			r.colon.Handle(method, path, func(w http.ResponseWriter, _ *http.Request, _ httprouter.Params) {
				w.Header().Set("X-Perm-Pattern", pattern)
			})
		}
	}
	return r, nil
}
func (r *routes) match(method, path string) ([]string, error) {
	if method == "" || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\r\n") {
		return nil, ErrInvalid
	}
	u, e := url.ParseRequestURI(path)
	if e != nil {
		return nil, fmt.Errorf("%w: request path", ErrInvalid)
	}
	if r.style == Colon {
		h, _, _ := r.colon.Lookup(method, u.Path)
		if h == nil {
			return nil, nil
		}
		w := &routeWriter{header: http.Header{}}
		h(w, &http.Request{Method: method, URL: u}, nil)
		return r.permissions[w.header.Get("X-Perm-Pattern")], nil
	}
	req := &http.Request{Method: method, URL: u, Host: "perm.local"}
	_, pattern := r.mux.Handler(req)
	// ServeMux 的重定向不授予请求路径的权限。
	if pattern == "" {
		return nil, nil
	}
	canonical := &routeWriter{header: http.Header{}}
	r.mux.ServeHTTP(canonical, req)
	if canonical.status >= 300 {
		return nil, nil
	}
	return r.permissions[pattern], nil
}

type routeWriter struct {
	header http.Header
	status int
}

func (w *routeWriter) Header() http.Header         { return w.header }
func (w *routeWriter) WriteHeader(s int)           { w.status = s }
func (w *routeWriter) Write(b []byte) (int, error) { return len(b), nil }
