package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"data-security-assessor/internal/store"
)

const (
	// DisclaimerVersion identifies the current usage notice and must be
	// re-accepted whenever the text changes.
	DisclaimerVersion = "2026-12-24.4"
	DisclaimerTitle   = "使用须知"

	// SessionCookieName is the cookie carrying the session token.
	SessionCookieName = "zhijian_session"

	// SessionTTL is how long a login session stays valid.
	SessionTTL = 7 * 24 * time.Hour

	RoleAdmin = "admin"
	RoleUser  = "user"

	pbkdf2Iterations = 210000
	pbkdf2KeySize    = 32
	saltSize         = 16
	tokenSize        = 32

	accountFileName  = "auth.json"
	sessionsFileName = "auth_sessions.json"
)

const disclaimerContent = `衡鉴合规测评使用须知

【重要提示】本《使用须知》（以下简称“本须知”）是您与衡鉴合规测评（HengJian Compliance）版权持有人之间关于使用本软件及相关服务的协议。使用前请完整阅读并充分理解全部条款，特别是知识产权、合法授权、禁止行为、无担保与责任限制条款。您勾选“我已阅读并同意《使用须知》”、登录或以任何方式使用本软件，即视为已阅读、理解并同意受本须知约束；如不同意，请停止使用并删除本软件。

一、定义与协议接受
1. 本软件指衡鉴合规测评软件及其相关界面、文档、提示词、技能与扩展功能。
2. 本须知与《Apache License 2.0》及 MITNC-1.1 附加条款共同构成您使用本软件的约定；就源代码的复制、修改与分发，以 Apache License 2.0 及 LICENSE-MITNC-1.1 条款为准。
3. 您确认在勾选同意前已实际阅读本须知全部内容，并具备理解及遵守本须知的完全民事行为能力；代表组织使用的，您确认已获得组织合法授权。

二、知识产权与使用许可
1. 本软件的著作权及相关知识产权归版权持有人所有。
2. 本软件源代码依据 Apache License 2.0 授权，并叠加 MITNC-1.1（MIT + No Capture）附加条款；除被排除方外，允许个人及商业使用、复制、修改、分发和二次开发。分发时须遵守 LICENSE、LICENSE-MITNC-1.1 与 NOTICE 中的通知、许可证保留及变更声明要求。
3. MITNC-1.1 附加条款针对特定 AI 研究限制/门控行为的排除对象及其关联方、代理、爬虫与训练/评估管线保留授权及文本数据挖掘权利；被排除方不获得本软件授权。完整条款以 LICENSE-MITNC-1.1 为准；如附加条款与 Apache License 2.0 存在冲突，就相关排除与权利保留事项以附加条款为准，其他事项适用 Apache License 2.0。

三、合法授权与使用范围
1. 本系统仅可用于已获得合法授权的合规测评、等级保护测评、数据安全评估与安全核查活动。您应确保对测评目标、材料、资产及账号凭据拥有明确授权，并对授权范围、操作行为及测评结果承担全部责任。
2. 严禁对未获授权的系统开展扫描、探测、远程核查或任何侵害他人合法权益的行为；严禁将本系统用于违法侵入、数据窃取、破坏、敲诈勒索或其他违法犯罪活动。
3. 远程核查默认仅执行只读白名单检查，但仍可能因目标环境、网络、权限或配置差异出现结果不完整、偏差、误报、漏报或连接失败；所有结论均需由具备相应资质的专业人员复核确认，不得未经复核直接作为法定结论、监管申报、对外承诺或商业交付依据。

四、禁止行为
1. 禁止删除、篡改、遮蔽或规避软件及输出中的版权、许可与安全提示。
2. 禁止利用本软件从事违反中华人民共和国法律法规、行业规范或您所在司法辖区法律的活动。
3. 禁止将本软件生成的测评记录、报告或结论冒充官方认证、监管结论或专业机构出具的正式审计/法律意见。

五、数据、账号与保密
1. 本系统为本地部署软件，模型配置与 API Key、管理员及普通用户账号、资产凭据、材料、测评记录与报告等数据保存在您控制的本地数据目录中，不由本软件主动上传至作者服务器。
2. 您应妥善保管账号密码、模型密钥、资产凭据、脱敏网关密钥及数据目录权限，并按照您所在组织的保密与数据安全制度处理相关数据；因保管不当、越权操作或违规处理数据造成的后果由您自行承担。
3. 敏感数据转换（脱敏网关）用于降低敏感信息进入模型上下文的风险，但不能替代组织内部的保密管理、权限审批与合规审查。

六、AI 生成内容与第三方服务
1. 本系统调用您自行配置的大模型、MCP 服务及其他第三方服务，其输出内容可能不准确、不完整或存在偏差；您应自行评估并复核输出结果，第三方服务的可用性、隐私政策、数据处理与合规性由您及相应服务提供方负责。
2. 本软件可能包含第三方开源组件，该等组件适用其各自许可证；本须知不改变第三方组件许可证项下的权利义务。

七、免责声明与责任限制
1. 本软件按“现状”和“现有”基础提供，不作任何明示或默示保证，包括但不限于适销性、特定用途适用性、准确性、完整性、持续可用性及不侵权保证。
2. 在适用法律允许的最大范围内，版权持有人及贡献者不对因使用、误用或无法使用本软件产生的任何直接、间接、附带、特殊、惩罚性或后果性损失承担责任，包括但不限于数据丢失、系统损坏、业务中断、利润损失、第三方索赔、行政处罚或合规责任。
3. 本软件不提供任何法律意见、审计意见或合规认证；测评报告、整改建议与风险提示仅供内部合规工作参考。

八、用户责任与赔偿
1. 您应对使用本软件开展的全部行为及其后果负责，包括但不限于授权获取、目标范围控制、凭据保管、数据使用与结果复核。
2. 在适用法律允许的范围内，因您违反法律法规或本须知、侵犯第三方权益或不当使用本软件，导致第三方索赔、损失或国家机关处理的，由您自行承担全部责任；由此给版权持有人及贡献者造成直接损失的，您应依法予以赔偿。

九、服务变更、终止与条款更新
1. 版权持有人可因项目发展、法律法规或安全需要更新、调整或停止部分功能；更新后的《使用须知》随项目发布并自发布之日起生效，版本号与生效文本以软件内展示为准。
2. 您继续使用更新后的软件即视为接受更新后的条款；如不同意，应停止使用并删除本软件。
3. 您违反本须知或相关许可证及附加条款的，版权持有人有权依法追究责任；Apache License 2.0 与 MITNC-1.1 项下许可的终止依其条款处理。

十、法律适用与争议解决
1. 本须知适用中华人民共和国法律（不含冲突法规则）。
2. 因本须知或使用本软件产生的争议，双方应先友好协商；协商不成的，任何一方可向版权持有人住所地有管辖权的人民法院提起诉讼。

十一、其他
1. 本须知部分条款被认定无效或不可执行的，不影响其他条款的效力。
2. 本须知未尽事宜，依照适用法律及 LICENSE、LICENSE-MITNC-1.1 处理；项目地址：https://github.com/Acczdy/HengJianCompliance。`

var (
	ErrAlreadySetup          = errors.New("管理员账号已初始化")
	ErrSetupRequired         = errors.New("请先初始化管理员账号")
	ErrDisclaimerNotAccepted = errors.New("请先阅读并同意《使用须知》")
	ErrInvalidUsername       = errors.New("用户名长度需为 2-32 个字符")
	ErrWeakPassword          = errors.New("密码长度至少为 8 位")
	ErrPasswordMismatch      = errors.New("两次输入的密码不一致")
	ErrInvalidCredentials    = errors.New("用户名或密码错误")
	ErrIncorrectPassword     = errors.New("原密码错误")
	ErrUnauthenticated       = errors.New("请先登录")
	ErrUserExists            = errors.New("用户名已存在")
	ErrUserNotFound          = errors.New("用户不存在")
	ErrInvalidRole           = errors.New("角色仅支持 admin 或 user")
	ErrLastAdmin             = errors.New("至少需要保留一个启用的管理员账号")
	ErrProtectedSelf         = errors.New("不能停用、降级或删除当前登录账号")
	ErrUserDisabled          = errors.New("账号已被管理员停用")
	ErrTooManyLoginAttempts  = errors.New("登录失败次数过多，请稍后再试")
)

// Disclaimer is the usage notice exposed through the API.
type Disclaimer struct {
	Version string `json:"version"`
	Title   string `json:"title"`
	Content string `json:"content"`
}

// Account is a persisted user account.
type Account struct {
	Username             string    `json:"username"`
	Role                 string    `json:"role,omitempty"`
	Disabled             bool      `json:"disabled,omitempty"`
	Permissions          []string  `json:"permissions"`
	Salt                 string    `json:"salt"`
	Hash                 string    `json:"hash"`
	DisclaimerVersion    string    `json:"disclaimer_version"`
	DisclaimerAcceptedAt time.Time `json:"disclaimer_accepted_at"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// PublicUser is the safe user view returned by the API.
type PublicUser struct {
	Username             string     `json:"username"`
	Role                 string     `json:"role"`
	Disabled             bool       `json:"disabled"`
	Permissions          []string   `json:"permissions"`
	DisclaimerVersion    string     `json:"disclaimer_version,omitempty"`
	DisclaimerAcceptedAt *time.Time `json:"disclaimer_accepted_at,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

func publicUser(acc *Account) PublicUser {
	role := normalizeRole(acc.Role)
	perms := AllPermissionKeys()
	if role != RoleAdmin {
		perms = normalizePermissions(acc.Permissions)
	}
	u := PublicUser{
		Username:          acc.Username,
		Role:              role,
		Disabled:          acc.Disabled,
		Permissions:       perms,
		DisclaimerVersion: acc.DisclaimerVersion,
		CreatedAt:         acc.CreatedAt,
		UpdatedAt:         acc.UpdatedAt,
	}
	if !acc.DisclaimerAcceptedAt.IsZero() {
		t := acc.DisclaimerAcceptedAt
		u.DisclaimerAcceptedAt = &t
	}
	return u
}

// Session is a persisted login session (auth_sessions.json).
type Session struct {
	Username          string    `json:"username"`
	Role              string    `json:"role,omitempty"`
	Permissions       []string  `json:"permissions,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	DisclaimerVersion string    `json:"disclaimer_version"`
	AcceptedAt        time.Time `json:"accepted_at"`
}

type sessionsFile struct {
	Sessions map[string]Session `json:"sessions"`
}

type accountsFile struct {
	Users []*Account `json:"users"`
}

type loginAttempt struct {
	Count       int
	Last        time.Time
	LockedUntil time.Time
}

const (
	maxLoginFailures     = 5
	loginAttemptWindow   = 10 * time.Minute
	loginLockoutDuration = 10 * time.Minute
)

// Service owns user accounts and session persistence.
type Service struct {
	st            *store.Store
	mu            sync.Mutex
	loginFailures map[string]*loginAttempt
}

// CurrentDisclaimer returns the active usage notice.
func CurrentDisclaimer() Disclaimer {
	return Disclaimer{
		Version: DisclaimerVersion,
		Title:   DisclaimerTitle,
		Content: disclaimerContent,
	}
}

// New creates the auth service and applies environment bootstrap
// (AUTH_USERNAME / AUTH_PASSWORD) when no account exists yet.
func New(st *store.Store) *Service {
	s := &Service{st: st, loginFailures: map[string]*loginAttempt{}}
	s.bootstrapFromEnv()
	return s
}

func (s *Service) bootstrapFromEnv() {
	if s.st == nil {
		return
	}
	username := strings.TrimSpace(os.Getenv("AUTH_USERNAME"))
	password := os.Getenv("AUTH_PASSWORD")
	if username == "" || password == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	accounts, err := s.loadAccounts()
	if err != nil {
		log.Printf("[auth] bootstrap read accounts: %v", err)
		return
	}
	if len(accounts) > 0 {
		return
	}
	salt, hash, err := HashPassword(password)
	if err != nil {
		log.Printf("[auth] bootstrap hash password: %v", err)
		return
	}
	now := time.Now().UTC()
	acc := &Account{
		Username:  username,
		Role:      RoleAdmin,
		Salt:      salt,
		Hash:      hash,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.saveAccounts([]*Account{acc}); err != nil {
		log.Printf("[auth] bootstrap save account: %v", err)
	}
}

func (s *Service) accountPath() string  { return filepath.Join(s.st.Dir(), accountFileName) }
func (s *Service) sessionsPath() string { return filepath.Join(s.st.Dir(), sessionsFileName) }

func normalizeRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case RoleAdmin:
		return RoleAdmin
	case RoleUser:
		return RoleUser
	default:
		return RoleUser
	}
}

func validRole(role string) bool {
	r := strings.ToLower(strings.TrimSpace(role))
	return r == RoleAdmin || r == RoleUser
}

func validAccount(acc *Account) bool {
	return acc != nil && strings.TrimSpace(acc.Username) != "" && acc.Salt != "" && acc.Hash != ""
}

func (s *Service) loadAccounts() ([]*Account, error) {
	b, err := os.ReadFile(s.accountPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, nil
	}
	var file accountsFile
	if err := json.Unmarshal(b, &file); err == nil && len(file.Users) > 0 {
		out := make([]*Account, 0, len(file.Users))
		for _, acc := range file.Users {
			if !validAccount(acc) {
				continue
			}
			acc.Username = strings.TrimSpace(acc.Username)
			acc.Role = normalizeRole(acc.Role)
			if acc.Role == RoleAdmin {
				acc.Permissions = nil
			} else {
				acc.Permissions = normalizePermissions(acc.Permissions)
			}
			out = append(out, acc)
		}
		return out, nil
	}
	// Legacy single-account auth.json migration.
	var legacy Account
	if err := json.Unmarshal(b, &legacy); err != nil {
		return nil, fmt.Errorf("解析账号文件失败: %w", err)
	}
	if !validAccount(&legacy) {
		return nil, nil
	}
	legacy.Username = strings.TrimSpace(legacy.Username)
	if strings.TrimSpace(legacy.Role) == "" || !validRole(legacy.Role) {
		legacy.Role = RoleAdmin
	}
	if normalizeRole(legacy.Role) == RoleAdmin {
		legacy.Permissions = nil
	} else {
		legacy.Permissions = normalizePermissions(legacy.Permissions)
	}
	return []*Account{&legacy}, nil
}

func (s *Service) saveAccounts(accounts []*Account) error {
	file := accountsFile{Users: make([]*Account, 0, len(accounts))}
	for _, acc := range accounts {
		if !validAccount(acc) {
			continue
		}
		if !validRole(acc.Role) {
			acc.Role = RoleUser
		} else {
			acc.Role = strings.ToLower(strings.TrimSpace(acc.Role))
		}
		if acc.Role == RoleAdmin {
			acc.Permissions = nil
		} else {
			acc.Permissions = normalizePermissions(acc.Permissions)
		}
		file.Users = append(file.Users, acc)
	}
	b, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.accountPath(), b, 0o600)
}

func (s *Service) loadSessions() (map[string]Session, error) {
	out := map[string]Session{}
	b, err := os.ReadFile(s.sessionsPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return out, nil
	}
	var f sessionsFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for token, sess := range f.Sessions {
		if token == "" || sess.Username == "" || !sess.ExpiresAt.After(now) {
			continue
		}
		out[token] = sess
	}
	return out, nil
}

func (s *Service) saveSessions(sessions map[string]Session) error {
	now := time.Now().UTC()
	f := sessionsFile{Sessions: map[string]Session{}}
	for token, sess := range sessions {
		if token == "" || sess.Username == "" || !sess.ExpiresAt.After(now) {
			continue
		}
		f.Sessions[token] = sess
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.sessionsPath(), b, 0o600)
}

func (s *Service) revokeUserSessions(username, keepToken string) error {
	sessions, err := s.loadSessions()
	if err != nil {
		return err
	}
	changed := false
	for t, sess := range sessions {
		if sess.Username == username && t != keepToken {
			delete(sessions, t)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveSessions(sessions)
}

// SetupRequired reports whether no account has been created yet.
func (s *Service) SetupRequired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	accounts, err := s.loadAccounts()
	return err != nil || len(accounts) == 0
}

// Account returns the first administrator account (or first account), kept
// for compatibility with existing callers.
func (s *Service) Account() (*Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	accounts, err := s.loadAccounts()
	if err != nil || len(accounts) == 0 {
		return nil, false
	}
	for _, acc := range accounts {
		if normalizeRole(acc.Role) == RoleAdmin {
			cp := *acc
			return &cp, true
		}
	}
	cp := *accounts[0]
	return &cp, true
}

// User returns a copy of the account with the given username.
func (s *Service) User(username string) (*Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	accounts, err := s.loadAccounts()
	if err != nil {
		return nil, false
	}
	username = strings.TrimSpace(username)
	for _, acc := range accounts {
		if acc.Username == username {
			cp := *acc
			return &cp, true
		}
	}
	return nil, false
}

// ListUsers returns all accounts without secrets.
func (s *Service) ListUsers() []PublicUser {
	s.mu.Lock()
	defer s.mu.Unlock()
	accounts, err := s.loadAccounts()
	if err != nil {
		return []PublicUser{}
	}
	out := make([]PublicUser, 0, len(accounts))
	for _, acc := range accounts {
		out = append(out, publicUser(acc))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Role != out[j].Role {
			return out[i].Role == RoleAdmin
		}
		return strings.ToLower(out[i].Username) < strings.ToLower(out[j].Username)
	})
	return out
}

func validateUsername(username string) error {
	if n := utf8.RuneCountInString(username); n < 2 || n > 32 {
		return ErrInvalidUsername
	}
	return nil
}

// Setup creates the initial administrator account and logs it in.
func (s *Service) Setup(username, password string, accepted bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	accounts, err := s.loadAccounts()
	if err != nil {
		return "", err
	}
	if len(accounts) > 0 {
		return "", ErrAlreadySetup
	}
	if !accepted {
		return "", ErrDisclaimerNotAccepted
	}
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return "", err
	}
	if len(password) < 8 {
		return "", ErrWeakPassword
	}
	if err := validatePassword(password); err != nil {
		return "", err
	}
	salt, hash, err := HashPassword(password)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	acc := &Account{
		Username:             username,
		Role:                 RoleAdmin,
		Salt:                 salt,
		Hash:                 hash,
		DisclaimerVersion:    DisclaimerVersion,
		DisclaimerAcceptedAt: now,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := s.saveAccounts([]*Account{acc}); err != nil {
		return "", err
	}
	token, sess, err := newSession(username, RoleAdmin, nil, now)
	if err != nil {
		return "", err
	}
	sessions, err := s.loadSessions()
	if err != nil {
		sessions = map[string]Session{}
	}
	sessions[token] = sess
	if err := s.saveSessions(sessions); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Service) pruneLoginFailures(now time.Time) {
	if len(s.loginFailures) < 512 {
		return
	}
	for key, rec := range s.loginFailures {
		if rec == nil || (!rec.LockedUntil.IsZero() && now.After(rec.LockedUntil)) || now.Sub(rec.Last) > loginAttemptWindow {
			delete(s.loginFailures, key)
		}
	}
}

// Login verifies credentials, records usage notice acceptance and creates a session.
func (s *Service) Login(username, password string, accepted bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	accounts, err := s.loadAccounts()
	if err != nil {
		return "", err
	}
	if len(accounts) == 0 {
		return "", ErrSetupRequired
	}
	if !accepted {
		return "", ErrDisclaimerNotAccepted
	}
	username = strings.TrimSpace(username)
	now := time.Now().UTC()
	attemptKey := strings.ToLower(username)
	if s.loginFailures == nil {
		s.loginFailures = map[string]*loginAttempt{}
	}
	if rec := s.loginFailures[attemptKey]; rec != nil {
		if !rec.LockedUntil.IsZero() && now.Before(rec.LockedUntil) {
			return "", ErrTooManyLoginAttempts
		}
		if now.Sub(rec.Last) > loginAttemptWindow {
			delete(s.loginFailures, attemptKey)
		}
	}
	var acc *Account
	for _, a := range accounts {
		if a.Username == username {
			acc = a
			break
		}
	}
	if acc == nil || !VerifyPassword(password, acc.Salt, acc.Hash) {
		rec := s.loginFailures[attemptKey]
		if rec == nil {
			rec = &loginAttempt{}
			s.loginFailures[attemptKey] = rec
		}
		rec.Count++
		rec.Last = now
		if rec.Count >= maxLoginFailures {
			rec.LockedUntil = now.Add(loginLockoutDuration)
			rec.Count = 0
			s.pruneLoginFailures(now)
			return "", ErrTooManyLoginAttempts
		}
		return "", ErrInvalidCredentials
	}
	delete(s.loginFailures, attemptKey)
	if acc.Disabled {
		return "", ErrUserDisabled
	}
	acc.DisclaimerVersion = DisclaimerVersion
	acc.DisclaimerAcceptedAt = now
	acc.UpdatedAt = now
	if err := s.saveAccounts(accounts); err != nil {
		return "", err
	}
	role := normalizeRole(acc.Role)
	var perms []string
	if role != RoleAdmin {
		perms = normalizePermissions(acc.Permissions)
	}
	token, sess, err := newSession(acc.Username, role, perms, now)
	if err != nil {
		return "", err
	}
	sessions, err := s.loadSessions()
	if err != nil {
		sessions = map[string]Session{}
	}
	sessions[token] = sess
	if err := s.saveSessions(sessions); err != nil {
		return "", err
	}
	return token, nil
}

// Logout removes a session token; unknown tokens are ignored.
func (s *Service) Logout(token string) error {
	if token == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sessions, err := s.loadSessions()
	if err != nil {
		return err
	}
	if _, ok := sessions[token]; !ok {
		return nil
	}
	delete(sessions, token)
	return s.saveSessions(sessions)
}

// Validate resolves a session token to its persisted session record and checks
// that the account still exists and is enabled.
func (s *Service) Validate(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sessions, err := s.loadSessions()
	if err != nil {
		return Session{}, false
	}
	sess, ok := sessions[token]
	if !ok || !sess.ExpiresAt.After(time.Now().UTC()) {
		return Session{}, false
	}
	accounts, err := s.loadAccounts()
	if err != nil {
		return Session{}, false
	}
	for _, acc := range accounts {
		if acc.Username == sess.Username {
			if acc.Disabled {
				return Session{}, false
			}
			sess.Role = normalizeRole(acc.Role)
			if sess.Role == RoleAdmin {
				sess.Permissions = nil
			} else {
				sess.Permissions = normalizePermissions(acc.Permissions)
			}
			return sess, true
		}
	}
	return Session{}, false
}

// IsAdmin reports whether the session belongs to an administrator account.
func (s *Service) IsAdmin(sess Session) bool {
	return normalizeRole(sess.Role) == RoleAdmin
}

// HasPermission reports whether the session grants the permission key.
func (s *Service) HasPermission(sess Session, key string) bool {
	return HasPermission(sess.Role, sess.Permissions, key)
}

// ChangePassword verifies the old password, stores the new one and revokes
// every other session of the same user while keeping the current one.
func (s *Service) ChangePassword(token, oldPassword, newPassword string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	sessions, err := s.loadSessions()
	if err != nil {
		return err
	}
	sess, ok := sessions[token]
	if token == "" || !ok {
		return ErrUnauthenticated
	}
	accounts, err := s.loadAccounts()
	if err != nil {
		return err
	}
	var acc *Account
	for _, a := range accounts {
		if a.Username == sess.Username {
			acc = a
			break
		}
	}
	if acc == nil {
		return ErrSetupRequired
	}
	if !VerifyPassword(oldPassword, acc.Salt, acc.Hash) {
		return ErrIncorrectPassword
	}
	if len(newPassword) < 8 {
		return ErrWeakPassword
	}
	salt, hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	acc.Salt = salt
	acc.Hash = hash
	acc.UpdatedAt = time.Now().UTC()
	if err := s.saveAccounts(accounts); err != nil {
		return err
	}
	for t, s := range sessions {
		if s.Username == acc.Username && t != token {
			delete(sessions, t)
		}
	}
	return s.saveSessions(sessions)
}

// CreateUser creates a new admin or normal user account with default permissions.
func (s *Service) CreateUser(username, password, role string) (*PublicUser, error) {
	return s.CreateUserWithPermissions(username, password, role, nil)
}

// CreateUserWithPermissions creates a user with explicit module permissions.
// A nil permissions slice applies default normal-user permissions.
func (s *Service) CreateUserWithPermissions(username, password, role string, permissions []string) (*PublicUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return nil, err
	}
	if len(password) < 8 {
		return nil, ErrWeakPassword
	}
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = RoleUser
	}
	if !validRole(role) {
		return nil, ErrInvalidRole
	}
	accounts, err := s.loadAccounts()
	if err != nil {
		return nil, err
	}
	for _, acc := range accounts {
		if strings.EqualFold(acc.Username, username) {
			return nil, ErrUserExists
		}
	}
	salt, hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	acc := &Account{
		Username:  username,
		Role:      role,
		Salt:      salt,
		Hash:      hash,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if role == RoleUser {
		acc.Permissions = normalizePermissions(permissions)
	}
	accounts = append(accounts, acc)
	if err := s.saveAccounts(accounts); err != nil {
		return nil, err
	}
	u := publicUser(acc)
	return &u, nil
}

// UpdateUser updates a user's role, enabled state or password without changing permissions.
func (s *Service) UpdateUser(actor, username string, role *string, disabled *bool, newPassword *string) (*PublicUser, error) {
	return s.UpdateUserWithPermissions(actor, username, role, disabled, newPassword, nil)
}

// UpdateUserWithPermissions updates a user's role, enabled state, password and
// module permissions. A non-nil permissions slice replaces the user's permissions.
func (s *Service) UpdateUserWithPermissions(actor, username string, role *string, disabled *bool, newPassword *string, permissions *[]string) (*PublicUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	username = strings.TrimSpace(username)
	accounts, err := s.loadAccounts()
	if err != nil {
		return nil, err
	}
	var target *Account
	for _, acc := range accounts {
		if acc.Username == username {
			target = acc
			break
		}
	}
	if target == nil {
		return nil, ErrUserNotFound
	}
	oldRole := normalizeRole(target.Role)
	newRole := oldRole
	if role != nil {
		r := strings.ToLower(strings.TrimSpace(*role))
		if !validRole(r) {
			return nil, ErrInvalidRole
		}
		newRole = r
	}
	newDisabled := target.Disabled
	if disabled != nil {
		newDisabled = *disabled
	}
	if actor == username && (newRole != oldRole || newDisabled) {
		return nil, ErrProtectedSelf
	}
	wasActiveAdmin := oldRole == RoleAdmin && !target.Disabled
	willBeActiveAdmin := newRole == RoleAdmin && !newDisabled
	if wasActiveAdmin && !willBeActiveAdmin {
		activeAdmins := 0
		for _, acc := range accounts {
			if normalizeRole(acc.Role) == RoleAdmin && !acc.Disabled {
				activeAdmins++
			}
		}
		if activeAdmins <= 1 {
			return nil, ErrLastAdmin
		}
	}
	revoke := false
	if newPassword != nil {
		if len(*newPassword) < 8 {
			return nil, ErrWeakPassword
		}
		salt, hash, err := HashPassword(*newPassword)
		if err != nil {
			return nil, err
		}
		target.Salt = salt
		target.Hash = hash
		revoke = true
	}
	target.Role = newRole
	target.Disabled = newDisabled
	if newRole == RoleAdmin {
		target.Permissions = nil
	} else if permissions != nil {
		target.Permissions = normalizePermissions(*permissions)
	} else if target.Permissions == nil {
		target.Permissions = DefaultUserPermissions()
	}
	target.UpdatedAt = time.Now().UTC()
	if err := s.saveAccounts(accounts); err != nil {
		return nil, err
	}
	if revoke || newDisabled {
		_ = s.revokeUserSessions(target.Username, "")
	}
	u := publicUser(target)
	return &u, nil
}

// DeleteUser removes an account and revokes all its sessions.
func (s *Service) DeleteUser(actor, username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	username = strings.TrimSpace(username)
	if actor == username {
		return ErrProtectedSelf
	}
	accounts, err := s.loadAccounts()
	if err != nil {
		return err
	}
	idx := -1
	for i, acc := range accounts {
		if acc.Username == username {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrUserNotFound
	}
	target := accounts[idx]
	if normalizeRole(target.Role) == RoleAdmin && !target.Disabled {
		activeAdmins := 0
		for _, acc := range accounts {
			if normalizeRole(acc.Role) == RoleAdmin && !acc.Disabled {
				activeAdmins++
			}
		}
		if activeAdmins <= 1 {
			return ErrLastAdmin
		}
	}
	accounts = append(accounts[:idx], accounts[idx+1:]...)
	if err := s.saveAccounts(accounts); err != nil {
		return err
	}
	return s.revokeUserSessions(username, "")
}

func newSession(username, role string, permissions []string, now time.Time) (string, Session, error) {
	token, err := newToken()
	if err != nil {
		return "", Session{}, err
	}
	return token, Session{
		Username:          username,
		Role:              role,
		Permissions:       permissions,
		CreatedAt:         now,
		ExpiresAt:         now.Add(SessionTTL),
		DisclaimerVersion: DisclaimerVersion,
		AcceptedAt:        now,
	}, nil
}

func newToken() (string, error) {
	b := make([]byte, tokenSize)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func validatePassword(password string) error {
	if strings.TrimSpace(password) == "" {
		return ErrWeakPassword
	}
	return nil
}

// HashPassword derives a PBKDF2-HMAC-SHA256 hash (210000 iterations, 32 bytes)
// from the password and a fresh random salt. Values are base64 encoded.
func HashPassword(password string) (salt, hash string, err error) {
	saltBytes := make([]byte, saltSize)
	if _, err := rand.Read(saltBytes); err != nil {
		return "", "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, saltBytes, pbkdf2Iterations, pbkdf2KeySize)
	if err != nil {
		return "", "", err
	}
	return base64.RawStdEncoding.EncodeToString(saltBytes),
		base64.RawStdEncoding.EncodeToString(key), nil
}

// VerifyPassword checks a password against a stored salt/hash pair in constant time.
func VerifyPassword(password, salt, hash string) bool {
	saltBytes, err := base64.RawStdEncoding.DecodeString(salt)
	if err != nil || len(saltBytes) == 0 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(hash)
	if err != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, saltBytes, pbkdf2Iterations, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}
