package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"log"
	"net/http"
	"net/url"
	"strings"
)

const sessionCookie = "aibroker_session"
const pbkdf2Iterations = 120000

func base64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// pbkdf2Key implements PBKDF2-HMAC-SHA256 with only the standard library.
func pbkdf2Key(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	var counter [4]byte
	out := make([]byte, 0, blocks*hashLen)
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(counter[:], uint32(block))
		prf.Write(counter[:])
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func hashPassword(password, saltHex string) string {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(pbkdf2Key([]byte(password), salt, pbkdf2Iterations, 32))
}

// sameOrigin mitigates DNS-rebinding / CSRF for browser-initiated requests.
// 经 fnConnect（实测网关把 Host 改写为内网地址、不携带 X-Forwarded-*）
// 这类代理访问时，无法从请求头区分"经网关"与"直连"，因此除按层级校验外，
// 允许 Origin 命中管理员配置的白名单（settings.trusted_origins，仅管理员
// 会话可写）。白名单之外的校验行为与直连场景一致。
//  1. 无 Origin（非浏览器客户端，仍需会话或令牌才能操作）；
//  2. Origin 与 Host / X-Forwarded-Host / X-Original-Host 一致；
//  3. Origin 命中管理员白名单；
//  4. 请求带 X-Forwarded-For（确经代理转发）。浏览器无法伪造
//     X-Forwarded-*（跨站自定义头会被 CORS 预检拦截），非浏览器客户端
//     本来就可以不带 Origin，所以第 4 条不会给跨站攻击开口子。
func (s *Server) sameOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	for _, host := range candidateHosts(r) {
		if strings.EqualFold(u.Host, host) {
			return true
		}
	}
	for _, trusted := range s.store.TrustedOrigins() {
		if trusted.Disabled {
			continue
		}
		if originHostMatches(u.Host, trusted.Host) {
			log.Printf("放行白名单请求: Origin=%q IP=%s", origin, clientIP(r))
			return true
		}
	}
	if r.Header.Get("X-Forwarded-For") != "" {
		log.Printf("放行代理请求: Origin=%q Host=%q X-Forwarded-Host=%q IP=%s",
			origin, r.Host, r.Header.Get("X-Forwarded-Host"), clientIP(r))
		return true
	}
	log.Printf("拒绝跨站请求: Origin=%q Host=%q X-Forwarded-Host=%q IP=%s",
		origin, r.Host, r.Header.Get("X-Forwarded-Host"), clientIP(r))
	return false
}

// candidateHosts 返回允许与 Origin 匹配的主机头列表。
func candidateHosts(r *http.Request) []string {
	hosts := []string{r.Host}
	for _, key := range []string{"X-Forwarded-Host", "X-Original-Host"} {
		v := strings.TrimSpace(r.Header.Get(key))
		if v == "" {
			continue
		}
		// 代理链可能返回逗号分隔的多个值，取最初客户端可见的那个
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		if v != "" {
			hosts = append(hosts, v)
		}
	}
	return hosts
}

// originHostMatches 比较 Origin 的 host:port 与白名单条目。
// 条目端口为 *（或省略端口）时匹配该域名任意端口，
// 用于 fnConnect 这类每次重连可能重新分配映射端口的网关。
func originHostMatches(originHost, entry string) bool {
	originHost = strings.ToLower(strings.TrimSpace(originHost))
	entry = strings.ToLower(strings.TrimSpace(entry))
	if entry == "" {
		return false
	}
	if entry == "*:*" {
		return true
	}
	originHostOnly, originPort, _ := strings.Cut(originHost, ":")
	entryHost, entryPort, hasPort := strings.Cut(entry, ":")
	if !strings.EqualFold(originHostOnly, entryHost) && entryHost != "*" {
		return false
	}
	if !hasPort || entryPort == "" || entryPort == "*" {
		return true
	}
	return originPort == entryPort
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func clientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		return strings.TrimSpace(strings.Split(fwd, ",")[0])
	}
	host, _, ok := strings.Cut(r.RemoteAddr, ":")
	if !ok {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !s.store.VerifySession(readSessionCookie(r)) {
		http.Error(w, "未登录或会话已过期", http.StatusUnauthorized)
		return false
	}
	return true
}

func readSessionCookie(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

func setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}
