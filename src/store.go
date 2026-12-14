package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	errInvalidOrigin = errors.New("域名格式无效（示例：myapp.example.fnconnect.com:35803）")
	errOriginExists  = errors.New("该条目已在白名单中")
	errOriginLimit   = errors.New("白名单最多 20 条")
	errWrongPassword = errors.New("当前口令错误")
	errOriginMissing = errors.New("条目不存在")
)

// TokenRecord stores only a hash of the issued token. The plaintext is shown once.
type TokenRecord struct {
	ID        string    `json:"id"`
	Hash      string    `json:"hash"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	MaxUses   int       `json:"max_uses"`
	Used      int       `json:"used"`
	Revoked   bool      `json:"revoked"`
}

func (t *TokenRecord) Active() bool {
	return !t.Revoked && time.Now().Before(t.ExpiresAt) && (t.MaxUses == 0 || t.Used < t.MaxUses)
}

type AdminRecord struct {
	Salt      string    `json:"salt"`
	Hash      string    `json:"hash"`
	CreatedAt time.Time `json:"created_at"`
}

type AuditEntry struct {
	Time       time.Time `json:"time"`
	TokenID    string    `json:"token_id"`
	Command    string    `json:"command"`
	ExitCode   int       `json:"exit_code"`
	DurationMS int64     `json:"duration_ms"`
	OK         bool      `json:"ok"`
	Note       string    `json:"note,omitempty"`
	Source     string    `json:"source,omitempty"` // manual | auto
}

type loginFailure struct {
	Count int
	Until time.Time
}

type MCPIdentity struct {
	Key       string `json:"key"`
	CreatedAt string `json:"created_at"`
}

type Settings struct {
	AutoIssue bool `json:"auto_issue"`
	// TrustedOrigins 额外放行的 Origin 主机（host:port），用于 fnConnect
	// 这类改写 Host、不加转发头的网关。由管理员会话写入，存 settings.json。
	// Disabled 条目保留配置但不参与放行。
	TrustedOrigins []TrustedOrigin `json:"trusted_origins,omitempty"`
}

type TrustedOrigin struct {
	Host     string `json:"host"`
	Disabled bool   `json:"disabled,omitempty"`
}

type ephemeralToken struct {
	ID      string
	Expires time.Time
}

type Store struct {
	mu        sync.Mutex
	dataDir   string
	admin     *AdminRecord
	mcpKey    *MCPIdentity
	settings  Settings
	tokens    []*TokenRecord
	audit     []AuditEntry
	sessions  map[string]time.Time
	failed    map[string]*loginFailure
	ephemeral map[string]*ephemeralToken // hash -> one-time auto token
}

func NewStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		dataDir:   dataDir,
		sessions:  make(map[string]time.Time),
		failed:    make(map[string]*loginFailure),
		ephemeral: make(map[string]*ephemeralToken),
	}
	if _, err := s.loadJSON("settings.json", &s.settings); err != nil {
		return nil, err
	}
	var admin AdminRecord
	if exists, err := s.loadJSON("admin.json", &admin); err != nil {
		return nil, err
	} else if exists {
		if !validHex(admin.Salt, 16) || !validHex(admin.Hash, 32) {
			return nil, fmt.Errorf("admin.json: invalid administrator record")
		}
		s.admin = &admin
	}
	if _, err := s.loadJSON("tokens.json", &s.tokens); err != nil {
		return nil, err
	}
	ids, hashes := make(map[string]bool), make(map[string]bool)
	for _, token := range s.tokens {
		if token == nil || token.ID == "" || !validHex(token.Hash, 32) || token.ExpiresAt.IsZero() ||
			token.MaxUses < 0 || token.Used < 0 || ids[token.ID] || hashes[token.Hash] {
			return nil, fmt.Errorf("tokens.json: invalid token record")
		}
		ids[token.ID], hashes[token.Hash] = true, true
	}
	if b, err := os.ReadFile(s.path("audit.jsonl")); err == nil {
		lines := splitLines(string(b))
		start := len(lines) - 1000
		if start < 0 {
			start = 0
		}
		for _, line := range lines[start:] {
			var e AuditEntry
			if json.Unmarshal([]byte(line), &e) == nil {
				s.audit = append(s.audit, e)
			}
		}
	}
	var identity MCPIdentity
	if exists, err := s.loadJSON("mcp_identity.json", &identity); err != nil {
		return nil, err
	} else if exists {
		if identity.Key == "" {
			return nil, fmt.Errorf("mcp_identity.json: invalid identity record")
		}
		s.mcpKey = &identity
	}
	if s.mcpKey == nil {
		if err := s.regenerateMCPKeyLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Missing files are expected on first startup. Existing invalid files must not
// silently reset authentication or rotate the identity key. Do not echo JSON
// decoder errors: their messages can contain credential fragments.
func (s *Store) loadJSON(name string, dst any) (bool, error) {
	b, err := os.ReadFile(s.path(name))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", name, err)
	}
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		return false, fmt.Errorf("%s: invalid null record", name)
	}
	if json.Unmarshal(b, dst) != nil {
		return false, fmt.Errorf("%s: invalid JSON", name)
	}
	return true, nil
}

func validHex(value string, size int) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == size
}

func (s *Store) regenerateMCPKeyLocked() error {
	k := &MCPIdentity{
		Key:       base64URL(randomBytes(32)),
		CreatedAt: time.Now().Format(time.RFC3339),
	}
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	if err := writePrivate(s.path("mcp_identity.json"), b); err != nil {
		return err
	}
	s.mcpKey = k
	return nil
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			if line := s[start:i]; line != "" {
				out = append(out, line)
			}
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func (s *Store) path(name string) string { return filepath.Join(s.dataDir, name) }

func writePrivate(path string, data []byte) error {
	tmp := path + ".tmp." + hex.EncodeToString(randomBytes(6))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return b
}

func (s *Store) saveTokensLocked() error {
	b, err := json.MarshalIndent(s.tokens, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(s.path("tokens.json"), b)
}

func (s *Store) HasAdmin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.admin != nil
}

func (s *Store) SetupAdmin(password string) error {
	if len(password) < 8 {
		return errors.New("管理员口令至少 8 个字符")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.admin != nil {
		return errors.New("管理员已初始化")
	}
	salt := hex.EncodeToString(randomBytes(16))
	next := &AdminRecord{Salt: salt, Hash: hashPassword(password, salt), CreatedAt: time.Now()}
	b, _ := json.Marshal(next)
	if err := writePrivate(s.path("admin.json"), b); err != nil {
		return err
	}
	s.admin = next
	return nil
}

func (s *Store) VerifyAdmin(password string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.admin == nil {
		return false
	}
	got := hashPassword(password, s.admin.Salt)
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.admin.Hash)) == 1
}

// ChangeAdminPassword 验证旧口令后重设口令；成功后作废所有已有会话。
func (s *Store) ChangeAdminPassword(oldPassword, newPassword string) error {
	if len(newPassword) < 8 {
		return errors.New("新口令至少 8 个字符")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.admin == nil {
		return errors.New("管理员尚未初始化")
	}
	got := hashPassword(oldPassword, s.admin.Salt)
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.admin.Hash)) != 1 {
		return errWrongPassword
	}
	salt := hex.EncodeToString(randomBytes(16))
	next := &AdminRecord{Salt: salt, Hash: hashPassword(newPassword, salt), CreatedAt: s.admin.CreatedAt}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := writePrivate(s.path("admin.json"), b); err != nil {
		return err
	}
	s.admin = next
	s.sessions = make(map[string]time.Time)
	return nil
}

func (s *Store) CreateSession() string {
	id := hex.EncodeToString(randomBytes(32))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[id] = time.Now().Add(12 * time.Hour)
	return id
}

func (s *Store) VerifySession(id string) bool {
	if id == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[id]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.sessions, id)
		return false
	}
	return true
}

func (s *Store) DeleteSession(id string) {
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
}

func (s *Store) TooManyFailures(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.failed[ip]
	if !ok || time.Now().After(f.Until) {
		return false
	}
	return f.Count >= 8
}

func (s *Store) RecordFailure(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.failed[ip]
	if f == nil || time.Now().After(f.Until) {
		f = &loginFailure{Until: time.Now().Add(15 * time.Minute)}
		s.failed[ip] = f
	}
	f.Count++
}

func (s *Store) ClearFailures(ip string) {
	s.mu.Lock()
	delete(s.failed, ip)
	s.mu.Unlock()
}

func (s *Store) CreateToken(label string, ttl, maxUses int) (*TokenRecord, string, error) {
	plain := base64URL(randomBytes(32))
	sum := sha256.Sum256([]byte(plain))
	now := time.Now()
	rec := &TokenRecord{
		ID:        hex.EncodeToString(randomBytes(8)),
		Hash:      hex.EncodeToString(sum[:]),
		Label:     label,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Duration(ttl) * time.Second),
		MaxUses:   maxUses,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = append(s.tokens, rec)
	if err := s.saveTokensLocked(); err != nil {
		s.tokens = s.tokens[:len(s.tokens)-1]
		return nil, "", err
	}
	return rec, plain, nil
}

// VerifyToken looks up a plaintext token by hash, checks expiry/uses/revocation,
// and consumes one use atomically.
func (s *Store) VerifyToken(plain string) (*TokenRecord, bool, error) {
	sum := sha256.Sum256([]byte(plain))
	want := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range s.tokens {
		if subtle.ConstantTimeCompare([]byte(rec.Hash), []byte(want)) != 1 {
			continue
		}
		if !rec.Active() {
			return nil, false, nil
		}
		rec.Used++
		if err := s.saveTokensLocked(); err != nil {
			rec.Used--
			return nil, false, err
		}
		copyRec := *rec
		return &copyRec, true, nil
	}
	// One-time tokens auto-issued by MCP exist only in memory and are never listed.
	if e, ok := s.ephemeral[want]; ok {
		delete(s.ephemeral, want)
		if time.Now().After(e.Expires) {
			return nil, false, nil
		}
		return &TokenRecord{ID: e.ID, Label: "auto", MaxUses: 1, Used: 1}, true, nil
	}
	return nil, false, nil
}

// IssueEphemeralToken creates a one-time token that never touches the token list or disk.
func (s *Store) IssueEphemeralToken() (string, string) {
	plain := base64URL(randomBytes(32))
	sum := sha256.Sum256([]byte(plain))
	id := "auto-" + hex.EncodeToString(randomBytes(8))
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, e := range s.ephemeral {
		if time.Now().After(e.Expires) {
			delete(s.ephemeral, h)
		}
	}
	s.ephemeral[hex.EncodeToString(sum[:])] = &ephemeralToken{
		ID: id, Expires: time.Now().Add(5 * time.Minute),
	}
	return plain, id
}

type TokenView struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
	MaxUses   int    `json:"max_uses"`
	Used      int    `json:"used"`
	Revoked   bool   `json:"revoked"`
	Active    bool   `json:"active"`
}

func (s *Store) ListTokens() []TokenView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]TokenView, 0, len(s.tokens))
	for _, t := range s.tokens {
		out = append(out, TokenView{
			ID: t.ID, Label: t.Label,
			CreatedAt: t.CreatedAt.Format(time.RFC3339),
			ExpiresAt: t.ExpiresAt.Format(time.RFC3339),
			MaxUses:   t.MaxUses, Used: t.Used, Revoked: t.Revoked, Active: t.Active(),
		})
	}
	return out
}

func (s *Store) RevokeToken(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if t.ID == id {
			previous := t.Revoked
			t.Revoked = true
			if err := s.saveTokensLocked(); err != nil {
				t.Revoked = previous
				return false, err
			}
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) AddAudit(e AuditEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.Time = time.Now()
	s.audit = append(s.audit, e)
	compact := false
	if len(s.audit) > 1000 {
		s.audit = s.audit[len(s.audit)-1000:]
		compact = true
	}
	if compact {
		var buf bytes.Buffer
		for _, item := range s.audit {
			b, err := json.Marshal(item)
			if err != nil {
				continue
			}
			buf.Write(b)
			buf.WriteByte('\n')
		}
		_ = os.WriteFile(s.path("audit.jsonl"), buf.Bytes(), 0o600)
		return
	}
	if b, err := json.Marshal(e); err == nil {
		f, err := os.OpenFile(s.path("audit.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			_, _ = f.Write(append(b, '\n'))
			_ = f.Close()
		}
	}
}

func (s *Store) RecentAudit(n int) []AuditEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > len(s.audit) {
		n = len(s.audit)
	}
	out := make([]AuditEntry, 0, n)
	for _, e := range s.audit[len(s.audit)-n:] {
		out = append(out, e)
	}
	return out
}

// Page[T] is a generic paginated result for the admin tables.
type Page[T any] struct {
	Items    []T `json:"items"`
	Total    int `json:"total"`
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
	Pages    int `json:"pages"`
}

func clampPage(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 200 {
		pageSize = 20
	}
	return page, pageSize
}

func slicePage[T any](items []T, page, pageSize int) Page[T] {
	page, pageSize = clampPage(page, pageSize)
	total := len(items)
	pages := (total + pageSize - 1) / pageSize
	if pages < 1 {
		pages = 1
	}
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	out := items[start:end]
	if out == nil {
		out = []T{}
	}
	return Page[T]{Items: out, Total: total, Page: page, PageSize: pageSize, Pages: pages}
}

// TokensPage filters and paginates tokens, newest first.
func (s *Store) TokensPage(page, pageSize int, query, status string) Page[TokenView] {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := strings.ToLower(strings.TrimSpace(query))
	all := make([]TokenView, 0, len(s.tokens))
	for i := len(s.tokens) - 1; i >= 0; i-- {
		t := s.tokens[i]
		if q != "" && !strings.Contains(strings.ToLower(t.Label), q) && !strings.Contains(t.ID, q) {
			continue
		}
		switch status {
		case "active":
			if !t.Active() {
				continue
			}
		case "revoked":
			if !t.Revoked {
				continue
			}
		case "expired":
			if t.Revoked || time.Now().Before(t.ExpiresAt) {
				continue
			}
		}
		all = append(all, TokenView{
			ID: t.ID, Label: t.Label,
			CreatedAt: t.CreatedAt.Format(time.RFC3339),
			ExpiresAt: t.ExpiresAt.Format(time.RFC3339),
			MaxUses:   t.MaxUses, Used: t.Used, Revoked: t.Revoked, Active: t.Active(),
		})
	}
	return slicePage(all, page, pageSize)
}

// AuditPage filters and paginates audit entries, newest first.
func (s *Store) AuditPage(page, pageSize int, query, result string) Page[AuditEntry] {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := strings.ToLower(strings.TrimSpace(query))
	all := make([]AuditEntry, 0, len(s.audit))
	for i := len(s.audit) - 1; i >= 0; i-- {
		e := s.audit[i]
		if q != "" && !strings.Contains(strings.ToLower(e.TokenID), q) && !strings.Contains(strings.ToLower(e.Command), q) {
			continue
		}
		switch result {
		case "success":
			if !e.OK {
				continue
			}
		case "failed":
			if e.OK {
				continue
			}
		}
		all = append(all, e)
	}
	return slicePage(all, page, pageSize)
}

// Stats powers the overview cards.
func (s *Store) Stats() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	today := time.Now().Format("2006-01-02")
	active, todayTokens, ended := 0, 0, 0
	for _, t := range s.tokens {
		if t.Active() {
			active++
		} else {
			ended++
		}
		if t.CreatedAt.Format("2006-01-02") == today {
			todayTokens++
		}
	}
	execs, success := 0, 0
	for _, e := range s.audit {
		if e.Time.Format("2006-01-02") == today {
			execs++
			if e.OK {
				success++
			}
		}
	}
	return map[string]any{
		"tokens_total":  len(s.tokens),
		"tokens_active": active,
		"tokens_ended":  ended,
		"tokens_today":  todayTokens,
		"exec_today":    execs,
		"success_today": success,
		"hourly_exec":   s.hourlyExecLocked(),
	}
}

// hourlyExecLocked buckets audit entries of the last 24 hours into
// 24 {hour,total,fail} slots, oldest first. The hour value is the
// wall-clock hour of each bucket's start. Callers must hold s.mu.
func (s *Store) hourlyExecLocked() [][3]int {
	now := time.Now()
	start := now.Add(-23 * time.Hour).Truncate(time.Hour)
	buckets := make([][3]int, 24) // hour_offset, total, fail
	for i := range buckets {
		buckets[i][0] = int(start.Add(time.Duration(i) * time.Hour).Hour())
	}
	for _, e := range s.audit {
		d := e.Time.Sub(start)
		if d < 0 || d >= 24*time.Hour {
			continue
		}
		b := int(d / time.Hour)
		buckets[b][1]++
		if !e.OK {
			buckets[b][2]++
		}
	}
	return buckets
}

// MCPIdentityKey returns a copy of the long-lived MCP connection key.
func (s *Store) MCPIdentityKey() MCPIdentity {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.mcpKey
}

// RegenerateMCPKey rotates the MCP connection key; the old key stops working immediately.
func (s *Store) RegenerateMCPKey() (MCPIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.regenerateMCPKeyLocked(); err != nil {
		return MCPIdentity{}, err
	}
	return *s.mcpKey, nil
}

// VerifyMCPKey checks the long-lived transport key in constant time.
func (s *Store) VerifyMCPKey(plain string) bool {
	if plain == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return subtle.ConstantTimeCompare([]byte(s.mcpKey.Key), []byte(plain)) == 1
}

// Settings returns a copy of the current settings.
func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneSettings(s.settings)
}

func cloneSettings(settings Settings) Settings {
	settings.TrustedOrigins = append([]TrustedOrigin(nil), settings.TrustedOrigins...)
	return settings
}

func (s *Store) saveSettingsLocked(next Settings) error {
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := writePrivate(s.path("settings.json"), b); err != nil {
		return err
	}
	s.settings = next
	return nil
}

// SetAutoIssue toggles automatic one-time token issuance for MCP tool calls.
func (s *Store) SetAutoIssue(enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneSettings(s.settings)
	next.AutoIssue = enabled
	return s.saveSettingsLocked(next)
}

// normalizeOriginHost 统一 Origin 白名单条目为小写 host:port 形式。
// 端口为 * 时保留（匹配任意端口），如 myapp.example.fnconnect.com:*。
func normalizeOriginHost(v string) string {
	v = strings.TrimSpace(strings.ToLower(v))
	v = strings.TrimPrefix(v, "http://")
	v = strings.TrimPrefix(v, "https://")
	v = strings.TrimSuffix(v, "/")
	return v
}

// SetTrustedOrigins replaces the Origin allowlist for proxied access.
func (s *Store) SetTrustedOrigins(list []TrustedOrigin) error {
	out := make([]TrustedOrigin, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, item := range list {
		host := normalizeOriginHost(item.Host)
		if host == "" || len(host) > 255 || seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, TrustedOrigin{Host: host, Disabled: item.Disabled})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneSettings(s.settings)
	next.TrustedOrigins = out
	return s.saveSettingsLocked(next)
}

// AddTrustedOrigin appends an enabled entry; duplicate hosts keep the first entry.
func (s *Store) AddTrustedOrigin(host string) error {
	host = normalizeOriginHost(host)
	if host == "" || len(host) > 255 {
		return errInvalidOrigin
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range s.settings.TrustedOrigins {
		if item.Host == host {
			return errOriginExists
		}
	}
	if len(s.settings.TrustedOrigins) >= 20 {
		return errOriginLimit
	}
	next := cloneSettings(s.settings)
	next.TrustedOrigins = append(next.TrustedOrigins, TrustedOrigin{Host: host})
	return s.saveSettingsLocked(next)
}

// SetTrustedOriginDisabled toggles an entry's Disabled flag by host.
func (s *Store) SetTrustedOriginDisabled(host string, disabled bool) error {
	host = normalizeOriginHost(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.settings.TrustedOrigins {
		if s.settings.TrustedOrigins[i].Host == host {
			next := cloneSettings(s.settings)
			next.TrustedOrigins[i].Disabled = disabled
			return s.saveSettingsLocked(next)
		}
	}
	return errOriginMissing
}

// RemoveTrustedOrigin deletes an entry by host; reports whether it existed.
func (s *Store) RemoveTrustedOrigin(host string) error {
	host = normalizeOriginHost(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.settings.TrustedOrigins
	for i := range list {
		if list[i].Host == host {
			next := cloneSettings(s.settings)
			next.TrustedOrigins = append(next.TrustedOrigins[:i], next.TrustedOrigins[i+1:]...)
			return s.saveSettingsLocked(next)
		}
	}
	return errOriginMissing
}

// TrustedOrigins returns a copy of the current Origin allowlist.
func (s *Store) TrustedOrigins() []TrustedOrigin {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]TrustedOrigin(nil), s.settings.TrustedOrigins...)
}
