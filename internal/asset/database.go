package asset

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	mysqlDriver "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	redis "github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
)

const dbConnectTimeout = 8 * time.Second

type dbUser struct {
	Name     string
	Host     string
	EmptyPwd bool
}

type dbFacts struct {
	DBType     string
	Version    string
	Vars       map[string]string
	Databases  []string
	Users      []dbUser
	PgHBA      []string
	PgRoles    []string
	RedisACL   []string
	MongoUsers []string
	Errors     map[string]string
}

func (f *dbFacts) varVal(key string) string {
	if f == nil || f.Vars == nil {
		return ""
	}
	return strings.TrimSpace(f.Vars[strings.ToLower(key)])
}

func (f *dbFacts) errOf(key string) string {
	if f == nil || f.Errors == nil {
		return ""
	}
	return f.Errors[key]
}

type dbCheckSpec struct {
	def  model.CheckDefinition
	eval func(*dbFacts) (string, string)
}

// NormalizeDBType maps database type aliases to the supported canonical set.
func NormalizeDBType(v string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "mysql", "mariadb":
		return "mysql", true
	case "postgresql", "postgres", "pgsql":
		return "postgresql", true
	case "redis":
		return "redis", true
	case "mongodb", "mongo":
		return "mongodb", true
	default:
		return "", false
	}
}

func DefaultDBPort(dbType string) int {
	switch dbType {
	case "mysql":
		return 3306
	case "postgresql":
		return 5432
	case "redis":
		return 6379
	case "mongodb":
		return 27017
	default:
		return 0
	}
}

func IsDatabaseAsset(a model.Asset) bool {
	return strings.EqualFold(strings.TrimSpace(a.AssetType), "database")
}

func databaseSpecsFor(dbType string) []dbCheckSpec {
	dbType, _ = NormalizeDBType(dbType)
	switch dbType {
	case "postgresql":
		return postgresCheckSpecs()
	case "redis":
		return redisCheckSpecs()
	case "mongodb":
		return mongoCheckSpecs()
	default:
		return mysqlCheckSpecs()
	}
}

// CatalogForAssetType returns the appropriate check catalog for an asset type.
func CatalogForAssetType(assetType, osName, dbType string) []model.CheckDefinition {
	if strings.EqualFold(strings.TrimSpace(assetType), "database") {
		norm, _ := NormalizeDBType(dbType)
		return databaseCatalog(norm)
	}
	return Catalog(osName)
}

func (s *Service) CatalogForAsset(a model.Asset) []model.CheckDefinition {
	return CatalogForAssetType(a.AssetType, a.OS, a.DBType)
}

func countChecksForAsset(a model.Asset, ids []string) int {
	if IsDatabaseAsset(a) {
		return len(resolveDBChecks(a.DBType, ids))
	}
	return len(resolveChecks(a.OS, ids))
}

func databaseCatalog(dbType string) []model.CheckDefinition {
	specs := databaseSpecsFor(dbType)
	out := make([]model.CheckDefinition, 0, len(specs))
	for _, s := range specs {
		out = append(out, s.def)
	}
	return out
}

func resolveDBChecks(dbType string, ids []string) []dbCheckSpec {
	specs := databaseSpecsFor(dbType)
	if len(ids) == 0 {
		return specs
	}
	want := map[string]bool{}
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			want[id] = true
		}
	}
	out := make([]dbCheckSpec, 0, len(want))
	for _, s := range specs {
		if want[s.def.ID] {
			out = append(out, s)
		}
	}
	return out
}

func mysqlCheckSpecs() []dbCheckSpec {
	return []dbCheckSpec{
		{
			def: model.CheckDefinition{
				ID: "mysql_version", Title: "MySQL/MariaDB 版本与实例信息", Category: "数据库安全",
				Description: "采集数据库版本与实例基础信息。", StandardHint: "等保2.0 安全计算环境-资产识别 / 入侵防范", RiskLevel: "info", OS: "database",
			},
			eval: evalDBVersion,
		},
		{
			def: model.CheckDefinition{
				ID: "mysql_accounts", Title: "MySQL 账号与口令策略", Category: "身份鉴别",
				Description: "检查空口令账号、root 远程账号、匿名账号及口令复杂度策略组件配置。", StandardHint: "等保2.0 安全计算环境-身份鉴别（账号唯一、口令复杂度、禁止空口令）", RiskLevel: "high", OS: "database",
			},
			eval: evalMySQLAccounts,
		},
		{
			def: model.CheckDefinition{
				ID: "mysql_network", Title: "MySQL 监听与远程访问控制", Category: "访问控制",
				Description: "检查 bind_address、skip-networking 与 root 远程访问配置。", StandardHint: "等保2.0 安全计算环境-访问控制 / 安全区域边界-访问控制", RiskLevel: "high", OS: "database",
			},
			eval: evalMySQLNetwork,
		},
		{
			def: model.CheckDefinition{
				ID: "mysql_file_privileges", Title: "MySQL 文件导入导出权限", Category: "访问控制",
				Description: "检查 local_infile、secure_file_priv 等文件访问配置。", StandardHint: "等保2.0 安全计算环境-访问控制 / 入侵防范", RiskLevel: "high", OS: "database",
			},
			eval: evalMySQLFilePrivileges,
		},
		{
			def: model.CheckDefinition{
				ID: "mysql_sql_mode", Title: "MySQL 严格 SQL 模式", Category: "入侵防范",
				Description: "检查 sql_mode 是否启用严格模式等安全配置。", StandardHint: "等保2.0 安全计算环境-入侵防范 / 数据完整性", RiskLevel: "medium", OS: "database",
			},
			eval: evalMySQLSQLMode,
		},
		{
			def: model.CheckDefinition{
				ID: "mysql_tls", Title: "MySQL 传输加密", Category: "数据保密性",
				Description: "检查数据库 TLS/SSL 支持、TLS 协议版本与 require_secure_transport 配置。", StandardHint: "等保2.0 安全计算环境-数据保密性（传输加密）", RiskLevel: "high", OS: "database",
			},
			eval: evalMySQLTLS,
		},
		{
			def: model.CheckDefinition{
				ID: "mysql_audit", Title: "MySQL 审计与日志", Category: "安全审计",
				Description: "检查 general_log、slow_query_log、binlog 与审计插件相关配置。", StandardHint: "等保2.0 安全计算环境-安全审计（审计记录、日志留存）", RiskLevel: "medium", OS: "database",
			},
			eval: evalMySQLAudit,
		},
	}
}

func postgresCheckSpecs() []dbCheckSpec {
	return []dbCheckSpec{
		{
			def: model.CheckDefinition{
				ID: "postgres_version", Title: "PostgreSQL 版本与实例信息", Category: "数据库安全",
				Description: "采集 PostgreSQL 版本与基础信息。", StandardHint: "等保2.0 安全计算环境-资产识别 / 入侵防范", RiskLevel: "info", OS: "database",
			},
			eval: evalDBVersion,
		},
		{
			def: model.CheckDefinition{
				ID: "postgres_network", Title: "PostgreSQL 监听地址与访问控制", Category: "访问控制",
				Description: "检查 listen_addresses 是否监听全网卡。", StandardHint: "等保2.0 安全计算环境-访问控制 / 安全区域边界-访问控制", RiskLevel: "high", OS: "database",
			},
			eval: evalPostgresNetwork,
		},
		{
			def: model.CheckDefinition{
				ID: "postgres_auth", Title: "PostgreSQL 认证方式与口令策略", Category: "身份鉴别",
				Description: "检查 pg_hba 规则中的 trust/任意地址认证及 password_encryption 算法。", StandardHint: "等保2.0 安全计算环境-身份鉴别 / 访问控制", RiskLevel: "high", OS: "database",
			},
			eval: evalPostgresAuth,
		},
		{
			def: model.CheckDefinition{
				ID: "postgres_tls", Title: "PostgreSQL 传输加密", Category: "数据保密性",
				Description: "检查 SSL 是否启用。", StandardHint: "等保2.0 安全计算环境-数据保密性（传输加密）", RiskLevel: "high", OS: "database",
			},
			eval: evalPostgresTLS,
		},
		{
			def: model.CheckDefinition{
				ID: "postgres_audit", Title: "PostgreSQL 审计与日志", Category: "安全审计",
				Description: "检查连接日志、语句日志与日志收集配置。", StandardHint: "等保2.0 安全计算环境-安全审计（审计记录、日志留存）", RiskLevel: "medium", OS: "database",
			},
			eval: evalPostgresAudit,
		},
		{
			def: model.CheckDefinition{
				ID: "postgres_roles", Title: "PostgreSQL 角色与特权账号", Category: "访问控制",
				Description: "检查可登录角色与超级用户数量，提示最小权限复核。", StandardHint: "等保2.0 安全计算环境-访问控制（特权账号、最小权限）", RiskLevel: "medium", OS: "database",
			},
			eval: evalPostgresRoles,
		},
	}
}

func redisCheckSpecs() []dbCheckSpec {
	return []dbCheckSpec{
		{
			def: model.CheckDefinition{
				ID: "redis_version", Title: "Redis 版本与实例信息", Category: "数据库安全",
				Description: "采集 Redis 版本与运行模式。", StandardHint: "等保2.0 安全计算环境-资产识别 / 入侵防范", RiskLevel: "info", OS: "database",
			},
			eval: evalDBVersion,
		},
		{
			def: model.CheckDefinition{
				ID: "redis_auth", Title: "Redis 认证配置（requirepass / ACL）", Category: "身份鉴别",
				Description: "检查 requirepass、默认用户及 ACL 认证配置。", StandardHint: "等保2.0 安全计算环境-身份鉴别（禁止未授权访问）", RiskLevel: "high", OS: "database",
			},
			eval: evalRedisAuth,
		},
		{
			def: model.CheckDefinition{
				ID: "redis_exposure", Title: "Redis 监听地址与保护模式", Category: "访问控制",
				Description: "检查 protected-mode 与 bind 配置。", StandardHint: "等保2.0 安全计算环境-访问控制 / 安全区域边界-访问控制", RiskLevel: "high", OS: "database",
			},
			eval: evalRedisExposure,
		},
		{
			def: model.CheckDefinition{
				ID: "redis_tls", Title: "Redis 传输加密（TLS）", Category: "数据保密性",
				Description: "检查 Redis TLS 端口与证书配置。", StandardHint: "等保2.0 安全计算环境-数据保密性（传输加密）", RiskLevel: "high", OS: "database",
			},
			eval: evalRedisTLS,
		},
		{
			def: model.CheckDefinition{
				ID: "redis_persistence", Title: "Redis 持久化与备份配置", Category: "数据备份恢复",
				Description: "检查 RDB/AOF 持久化配置。", StandardHint: "等保2.0 安全计算环境-数据备份恢复", RiskLevel: "medium", OS: "database",
			},
			eval: evalRedisPersistence,
		},
		{
			def: model.CheckDefinition{
				ID: "redis_resource", Title: "Redis 资源限制配置", Category: "入侵防范",
				Description: "检查 maxmemory 与 maxmemory-policy 资源配置。", StandardHint: "等保2.0 安全计算环境-入侵防范 / 资源控制", RiskLevel: "low", OS: "database",
			},
			eval: evalRedisResource,
		},
	}
}

func mongoCheckSpecs() []dbCheckSpec {
	return []dbCheckSpec{
		{
			def: model.CheckDefinition{
				ID: "mongodb_version", Title: "MongoDB 版本与实例信息", Category: "数据库安全",
				Description: "采集 MongoDB 版本与基础信息。", StandardHint: "等保2.0 安全计算环境-资产识别 / 入侵防范", RiskLevel: "info", OS: "database",
			},
			eval: evalDBVersion,
		},
		{
			def: model.CheckDefinition{
				ID: "mongodb_auth", Title: "MongoDB 身份认证与授权", Category: "身份鉴别",
				Description: "检查 security.authorization 与当前连接认证状态。", StandardHint: "等保2.0 安全计算环境-身份鉴别（禁止未授权访问）", RiskLevel: "high", OS: "database",
			},
			eval: evalMongoAuth,
		},
		{
			def: model.CheckDefinition{
				ID: "mongodb_network", Title: "MongoDB 监听地址", Category: "访问控制",
				Description: "检查 net.bindIp 是否监听全网卡。", StandardHint: "等保2.0 安全计算环境-访问控制 / 安全区域边界-访问控制", RiskLevel: "high", OS: "database",
			},
			eval: evalMongoNetwork,
		},
		{
			def: model.CheckDefinition{
				ID: "mongodb_tls", Title: "MongoDB 传输加密", Category: "数据保密性",
				Description: "检查 net.tls.mode 等传输加密配置。", StandardHint: "等保2.0 安全计算环境-数据保密性（传输加密）", RiskLevel: "high", OS: "database",
			},
			eval: evalMongoTLS,
		},
		{
			def: model.CheckDefinition{
				ID: "mongodb_audit", Title: "MongoDB 审计日志", Category: "安全审计",
				Description: "检查 auditLog 配置是否存在。", StandardHint: "等保2.0 安全计算环境-安全审计", RiskLevel: "medium", OS: "database",
			},
			eval: evalMongoAudit,
		},
		{
			def: model.CheckDefinition{
				ID: "mongodb_users", Title: "MongoDB 账号与高权限角色", Category: "访问控制",
				Description: "检查数据库用户及 root 等高风险角色。", StandardHint: "等保2.0 安全计算环境-访问控制（最小权限、特权账号管理）", RiskLevel: "medium", OS: "database",
			},
			eval: evalMongoUsers,
		},
	}
}

func evalDBVersion(f *dbFacts) (string, string) {
	if strings.TrimSpace(f.Version) == "" {
		return "warn", "未能读取数据库版本信息"
	}
	return "info", fmt.Sprintf("%s 实例版本：%s", strings.ToUpper(f.DBType), strings.TrimSpace(f.Version))
}

func evalMySQLAccounts(f *dbFacts) (string, string) {
	var emptyPwd, rootRemote, anon []string
	for _, u := range f.Users {
		if u.EmptyPwd {
			emptyPwd = append(emptyPwd, u.Name+"@"+u.Host)
		}
		if strings.EqualFold(u.Name, "root") && u.Host != "localhost" && u.Host != "127.0.0.1" && u.Host != "::1" {
			rootRemote = append(rootRemote, u.Name+"@"+u.Host)
		}
		if u.Name == "" {
			anon = append(anon, u.Name+"@"+u.Host)
		}
	}
	policy := strings.ToLower(f.varVal("validate_password.policy") + " " + f.varVal("validate_password_policy"))
	length, _ := strconv.Atoi(firstNonEmpty(f.varVal("validate_password.length"), f.varVal("validate_password_length")))
	var issues []string
	if len(emptyPwd) > 0 {
		issues = append(issues, "存在空口令账号："+strings.Join(emptyPwd, "、"))
	}
	if len(rootRemote) > 0 {
		issues = append(issues, "存在 root 远程账号："+strings.Join(rootRemote, "、"))
	}
	if len(anon) > 0 {
		issues = append(issues, "存在匿名账号")
	}
	if f.errOf("users") != "" && strings.TrimSpace(f.errOf("users")) != "" {
		issues = append(issues, "无法读取账号列表（需较高权限）："+f.errOf("users"))
	}
	if policy == "" {
		issues = append(issues, "未检测到 validate_password 口令复杂度组件配置")
	} else if length > 0 && length < 8 {
		issues = append(issues, fmt.Sprintf("validate_password 长度策略偏弱（%d）", length))
	}
	if len(issues) > 0 {
		return "warn", strings.Join(issues, "；")
	}
	summary := "未发现空口令、未知匿名或 root 远程账号"
	if len(f.Users) > 0 {
		summary += fmt.Sprintf("（已核查 %d 个账号）", len(f.Users))
	}
	if policy != "" {
		summary += "；已配置 validate_password：" + policy
		if length > 0 {
			summary += fmt.Sprintf("，最小长度 %d", length)
		}
	}
	return "pass", summary
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func evalMySQLNetwork(f *dbFacts) (string, string) {
	bind := strings.ToLower(f.varVal("bind_address"))
	skip := strings.ToLower(f.varVal("skip_networking"))
	rootRemote := ""
	for _, u := range f.Users {
		if strings.EqualFold(u.Name, "root") && u.Host != "localhost" && u.Host != "127.0.0.1" && u.Host != "::1" {
			rootRemote = "存在 root@" + u.Host
		}
	}
	var issues []string
	if skip != "on" && skip != "1" && (bind == "" || bind == "*" || bind == "0.0.0.0" || bind == "::") {
		issues = append(issues, "bind_address 未限制为本机/内网地址或未启用 skip_networking")
	}
	if rootRemote != "" {
		issues = append(issues, rootRemote)
	}
	summary := fmt.Sprintf("bind_address=%s，skip_networking=%s", valueOr(bind, "默认（通常为 *）"), valueOr(skip, "OFF"))
	if len(issues) > 0 {
		return "warn", summary + "；需关注：" + strings.Join(issues, "；")
	}
	return "pass", summary + "；网络监听范围受限"
}

func evalMySQLFilePrivileges(f *dbFacts) (string, string) {
	localInfile := strings.ToLower(f.varVal("local_infile"))
	secure := strings.TrimSpace(f.varVal("secure_file_priv"))
	var issues []string
	if localInfile == "on" || localInfile == "1" || localInfile == "true" {
		issues = append(issues, "local_infile 已启用")
	}
	if secure == "" && f.errOf("vars") == "" {
		// secure_file_priv may be missing on older versions; treat empty as unrestricted only when variable exists.
		if _, ok := f.Vars["secure_file_priv"]; ok {
			issues = append(issues, "secure_file_priv 为空（文件导入导出目录未限制）")
		}
	}
	summary := fmt.Sprintf("local_infile=%s，secure_file_priv=%s", valueOr(localInfile, "未读取"), valueOr(secure, "空/未限制"))
	if len(issues) > 0 {
		return "warn", summary + "；需关注：" + strings.Join(issues, "；")
	}
	return "pass", summary
}

func evalMySQLSQLMode(f *dbFacts) (string, string) {
	mode := strings.ToUpper(f.varVal("sql_mode"))
	if mode == "" {
		return "warn", "未读取到 sql_mode，无法确认严格模式配置"
	}
	var issues []string
	if !strings.Contains(mode, "STRICT_TRANS_TABLES") && !strings.Contains(mode, "STRICT_ALL_TABLES") {
		issues = append(issues, "未启用 STRICT_TRANS_TABLES/STRICT_ALL_TABLES 严格模式")
	}
	if strings.Contains(mode, "NO_ENGINE_SUBSTITUTION") == false {
		issues = append(issues, "未包含 NO_ENGINE_SUBSTITUTION")
	}
	if len(issues) > 0 {
		return "warn", "sql_mode=" + mode + "；" + strings.Join(issues, "、")
	}
	return "pass", "sql_mode 已启用严格模式：" + mode
}

func evalMySQLTLS(f *dbFacts) (string, string) {
	haveSSL := strings.ToLower(f.varVal("have_ssl"))
	tlsVer := f.varVal("tls_version")
	require := strings.ToLower(f.varVal("require_secure_transport"))
	var issues []string
	if haveSSL == "" || strings.Contains(haveSSL, "disabled") || strings.Contains(haveSSL, "no") {
		issues = append(issues, "数据库未启用 SSL/TLS（have_ssl="+valueOr(haveSSL, "未读取")+"）")
	}
	if tlsVer != "" {
		low := strings.ToLower(tlsVer)
		if strings.Contains(low, "tlsv1,") || strings.HasSuffix(strings.TrimSpace(low), "tlsv1") || strings.Contains(low, "tlsv1.0") || strings.Contains(low, "tlsv1.1") {
			issues = append(issues, "TLS 协议版本包含旧版本："+tlsVer)
		}
	}
	if require != "" && require != "on" && require != "1" {
		issues = append(issues, "require_secure_transport 未开启")
	}
	summary := fmt.Sprintf("have_ssl=%s，tls_version=%s，require_secure_transport=%s", valueOr(haveSSL, "未读取"), valueOr(tlsVer, "未读取"), valueOr(require, "未读取"))
	if len(issues) > 0 {
		return "warn", summary + "；" + strings.Join(issues, "；")
	}
	return "pass", summary
}

func evalMySQLAudit(f *dbFacts) (string, string) {
	general := strings.ToLower(f.varVal("general_log"))
	slow := strings.ToLower(f.varVal("slow_query_log"))
	binlog := strings.ToLower(f.varVal("log_bin"))
	audit := f.varVal("audit_log_policy") + " " + f.varVal("audit_log_file")
	if general != "on" && general != "1" && !strings.Contains(strings.ToLower(audit), "all") {
		if slow == "on" || slow == "1" || binlog == "on" || binlog == "1" {
			return "warn", fmt.Sprintf("未检测到数据库审计插件开启；general_log=%s，slow_query_log=%s，log_bin=%s", valueOr(general, "未读取"), valueOr(slow, "未读取"), valueOr(binlog, "未读取"))
		}
		return "warn", "未检测到数据库审计插件或通用/慢查询日志开启"
	}
	return "pass", fmt.Sprintf("已检测到数据库日志/审计配置（general_log=%s，slow_query_log=%s，log_bin=%s）", valueOr(general, "未读取"), valueOr(slow, "未读取"), valueOr(binlog, "未读取"))
}

func evalPostgresNetwork(f *dbFacts) (string, string) {
	listen := strings.TrimSpace(f.varVal("listen_addresses"))
	if listen == "" && f.errOf("listen_addresses") != "" {
		return "warn", "未能读取 listen_addresses：" + f.errOf("listen_addresses")
	}
	if listen == "" {
		listen = "localhost(default)"
	}
	if listen == "*" || strings.Contains(listen, "0.0.0.0") || strings.Contains(listen, "::") {
		return "warn", "listen_addresses=" + listen + "（监听全网卡），请确认防火墙/访问控制"
	}
	return "pass", "listen_addresses=" + listen
}

func evalPostgresAuth(f *dbFacts) (string, string) {
	enc := strings.ToLower(f.varVal("password_encryption"))
	var issues []string
	if enc != "" && enc != "scram-sha-256" && enc != "md5" {
		issues = append(issues, "password_encryption="+enc)
	} else if enc == "md5" {
		issues = append(issues, "password_encryption 使用 md5，建议升级为 scram-sha-256")
	}
	for _, line := range f.PgHBA {
		low := strings.ToLower(strings.TrimSpace(line))
		if low == "" || strings.HasPrefix(low, "#") {
			continue
		}
		if strings.Contains(low, "trust") {
			issues = append(issues, "pg_hba 存在 trust 认证："+line)
		}
		if strings.Contains(low, "0.0.0.0/0") || strings.Contains(low, "::/0") {
			issues = append(issues, "pg_hba 允许任意地址认证："+line)
		}
	}
	if f.errOf("hba") != "" {
		issues = append(issues, "未能读取 pg_hba_file_rules："+f.errOf("hba"))
	}
	if len(issues) > 0 {
		return "warn", "PostgreSQL 认证配置需关注：" + strings.Join(issues, "；")
	}
	return "pass", "pg_hba 未发现 trust 或 0.0.0.0/0 规则；password_encryption=" + valueOr(enc, "未读取")
}

func evalPostgresTLS(f *dbFacts) (string, string) {
	ssl := strings.ToLower(strings.TrimSpace(f.varVal("ssl")))
	if ssl == "on" || ssl == "true" || ssl == "1" {
		return "pass", "PostgreSQL SSL 已启用"
	}
	if f.errOf("ssl") != "" {
		return "warn", "未能读取 SSL 配置：" + f.errOf("ssl")
	}
	return "warn", "PostgreSQL SSL 未启用（ssl=" + valueOr(ssl, "off/未知") + "）"
}

func evalPostgresAudit(f *dbFacts) (string, string) {
	conn := strings.ToLower(f.varVal("log_connections"))
	disc := strings.ToLower(f.varVal("log_disconnections"))
	stmt := strings.ToLower(f.varVal("log_statement"))
	collector := strings.ToLower(f.varVal("logging_collector"))
	dest := strings.ToLower(f.varVal("log_destination"))
	var issues []string
	if conn != "on" && conn != "true" {
		issues = append(issues, "log_connections 未开启")
	}
	if stmt == "" || stmt == "none" {
		issues = append(issues, "log_statement=none/未配置")
	}
	summary := fmt.Sprintf("log_connections=%s，log_disconnections=%s，log_statement=%s，logging_collector=%s，log_destination=%s", valueOr(conn, "未读取"), valueOr(disc, "未读取"), valueOr(stmt, "未读取"), valueOr(collector, "未读取"), valueOr(dest, "未读取"))
	if len(issues) > 0 {
		return "warn", summary + "；" + strings.Join(issues, "、")
	}
	return "pass", summary
}

func evalPostgresRoles(f *dbFacts) (string, string) {
	if f.errOf("roles") != "" {
		return "warn", "未能读取角色信息：" + f.errOf("roles")
	}
	superCount := 0
	for _, r := range f.PgRoles {
		low := strings.ToLower(r)
		if strings.Contains(low, "super=true") || strings.Contains(low, "|true|") || strings.HasPrefix(low, "t|") {
			superCount++
		}
	}
	if superCount > 1 {
		return "warn", fmt.Sprintf("检测到 %d 个可登录超级用户角色，建议复核最小权限", superCount)
	}
	return "info", fmt.Sprintf("已读取 %d 个可登录角色（超级用户 %d 个），请结合账号权限清单复核", len(f.PgRoles), superCount)
}

func evalRedisAuth(f *dbFacts) (string, string) {
	if f.errOf("config") != "" {
		return "warn", "无法读取 Redis 认证配置（CONFIG 可能被禁用或权限不足）：" + f.errOf("config")
	}
	require := strings.TrimSpace(f.varVal("requirepass"))
	aclDefaultNoPass := false
	for _, line := range f.RedisACL {
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "user default ") && strings.Contains(low, "nopass") && !strings.Contains(low, "off") {
			aclDefaultNoPass = true
		}
	}
	var issues []string
	if require == "" && !hasRedisACLConfigured(f.RedisACL) {
		issues = append(issues, "requirepass 为空/未配置")
	}
	if aclDefaultNoPass {
		issues = append(issues, "ACL default 用户为 nopass")
	}
	if len(issues) > 0 {
		return "fail", "Redis 认证存在高风险：" + strings.Join(issues, "；")
	}
	return "pass", "Redis 已配置认证（requirepass 或 ACL 用户）"
}

func hasRedisACLConfigured(acl []string) bool {
	for _, line := range acl {
		low := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(low, "user ") && !strings.HasPrefix(low, "user default ") {
			return true
		}
	}
	return false
}

func evalRedisExposure(f *dbFacts) (string, string) {
	if f.errOf("config") != "" {
		return "warn", "无法读取 Redis 监听/保护模式配置：" + f.errOf("config")
	}
	protected := strings.ToLower(f.varVal("protected-mode"))
	bind := strings.TrimSpace(f.varVal("bind"))
	var issues []string
	if protected == "no" {
		issues = append(issues, "protected-mode=no")
	}
	if bind == "" || strings.Contains(bind, "0.0.0.0") || strings.Contains(bind, "*") {
		issues = append(issues, "bind 为全网卡或未显式限制")
	}
	summary := fmt.Sprintf("protected-mode=%s，bind=%s", valueOr(protected, "未读取"), valueOr(bind, "未读取"))
	if len(issues) > 0 {
		return "warn", summary + "；" + strings.Join(issues, "；")
	}
	return "pass", summary
}

func evalRedisTLS(f *dbFacts) (string, string) {
	if f.errOf("config") != "" {
		return "warn", "无法读取 Redis TLS 配置：" + f.errOf("config")
	}
	port := strings.TrimSpace(f.varVal("tls-port"))
	cert := strings.TrimSpace(f.varVal("tls-cert-file"))
	if port == "" || port == "0" || cert == "" {
		return "warn", fmt.Sprintf("未检测到 Redis TLS 配置（tls-port=%s，tls-cert-file=%s）", valueOr(port, "未设置"), valueOr(cert, "未设置"))
	}
	return "pass", fmt.Sprintf("Redis TLS 已配置（tls-port=%s）", port)
}

func evalRedisPersistence(f *dbFacts) (string, string) {
	if f.errOf("config") != "" {
		return "warn", "无法读取 Redis 持久化配置：" + f.errOf("config")
	}
	save := strings.TrimSpace(f.varVal("save"))
	appendonly := strings.TrimSpace(f.varVal("appendonly"))
	if save == "" && strings.ToLower(appendonly) != "yes" {
		return "warn", "未检测到 RDB save 或 AOF 持久化配置"
	}
	return "pass", fmt.Sprintf("Redis 持久化配置：save=%s，appendonly=%s", valueOr(save, "未设置"), valueOr(appendonly, "未读取"))
}

func evalRedisResource(f *dbFacts) (string, string) {
	if f.errOf("config") != "" {
		return "warn", "无法读取 Redis 资源配置：" + f.errOf("config")
	}
	maxmem := strings.TrimSpace(f.varVal("maxmemory"))
	policy := strings.TrimSpace(f.varVal("maxmemory-policy"))
	if maxmem == "" || maxmem == "0" {
		return "warn", "未配置 maxmemory 内存上限（maxmemory=0/unlimited）"
	}
	return "pass", fmt.Sprintf("maxmemory=%s，maxmemory-policy=%s", maxmem, valueOr(policy, "未读取"))
}

func evalMongoAuth(f *dbFacts) (string, string) {
	authz := strings.ToLower(strings.TrimSpace(f.varVal("security.authorization")))
	users := f.varVal("connection.authenticatedusers")
	if authz == "enabled" {
		return "pass", "MongoDB security.authorization 已启用"
	}
	if authz == "disabled" {
		return "fail", "MongoDB security.authorization 为 disabled，存在未授权访问风险"
	}
	if f.errOf("opts") != "" {
		return "warn", "未能读取 MongoDB 启动参数（需权限）：" + f.errOf("opts") + "；当前认证用户=" + valueOr(users, "无")
	}
	if users == "" {
		return "warn", "未能确认 security.authorization，当前连接未显示已认证用户"
	}
	return "pass", "当前连接已认证用户：" + users
}

func evalMongoNetwork(f *dbFacts) (string, string) {
	bind := strings.TrimSpace(f.varVal("net.bindip"))
	if bind == "" {
		if f.errOf("opts") != "" {
			return "warn", "未能读取 net.bindIp：" + f.errOf("opts")
		}
		return "pass", "未显式配置 net.bindIp（默认仅本机监听）"
	}
	if strings.Contains(bind, "0.0.0.0") || strings.Contains(bind, "*") {
		return "warn", "MongoDB bindIp 监听全网卡：" + bind
	}
	return "pass", "MongoDB bindIp=" + bind
}

func evalMongoTLS(f *dbFacts) (string, string) {
	mode := strings.ToLower(strings.TrimSpace(f.varVal("net.tls.mode")))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(f.varVal("net.ssl.mode")))
	}
	if mode == "requiretls" || mode == "prefertls" {
		return "pass", "MongoDB TLS 模式：" + mode
	}
	if mode == "" {
		if f.errOf("opts") != "" {
			return "warn", "未能读取 MongoDB TLS 配置：" + f.errOf("opts")
		}
		return "warn", "MongoDB 未显式配置 TLS（net.tls.mode 未设置）"
	}
	return "warn", "MongoDB TLS 模式为 " + mode + "，未强制 TLS"
}

func evalMongoAudit(f *dbFacts) (string, string) {
	dest := strings.TrimSpace(f.varVal("auditlog.destination"))
	path := strings.TrimSpace(f.varVal("auditlog.path"))
	if dest == "" || dest == "file" && path == "" {
		if f.errOf("opts") != "" {
			return "warn", "未能读取 MongoDB auditLog 配置：" + f.errOf("opts")
		}
		return "warn", "未检测到 MongoDB auditLog 配置"
	}
	return "pass", fmt.Sprintf("MongoDB auditLog 已配置（destination=%s，path=%s）", dest, valueOr(path, "未设置"))
}

func evalMongoUsers(f *dbFacts) (string, string) {
	if f.errOf("users") != "" {
		return "warn", "未能读取 MongoDB 用户列表：" + f.errOf("users")
	}
	if len(f.MongoUsers) == 0 {
		return "info", "未读取到显式数据库用户（请结合认证开启情况复核）"
	}
	var rootUsers []string
	for _, u := range f.MongoUsers {
		low := strings.ToLower(u)
		if strings.Contains(low, "root") || strings.Contains(low, "__system") {
			rootUsers = append(rootUsers, u)
		}
	}
	if len(rootUsers) > 0 {
		return "warn", fmt.Sprintf("检测到 %d 个数据库用户，其中存在 root/__system 类高权限角色：%s", len(f.MongoUsers), strings.Join(rootUsers, "；"))
	}
	return "info", fmt.Sprintf("读取到 %d 个数据库用户，请结合最小权限原则复核", len(f.MongoUsers))
}

// collectDatabaseFacts connects once to the database asset and gathers read-only facts.
func collectDatabaseFacts(ctx context.Context, asset model.Asset) (*dbFacts, error) {
	dbType, ok := NormalizeDBType(asset.DBType)
	if !ok {
		return nil, fmt.Errorf("不支持的数据库类型：%s", asset.DBType)
	}
	host := strings.TrimSpace(asset.Host)
	if host == "" {
		return nil, fmt.Errorf("资产未配置主机地址")
	}
	port := asset.Port
	if port <= 0 {
		port = DefaultDBPort(dbType)
	}
	if port > 65535 {
		return nil, fmt.Errorf("资产端口无效：%d", port)
	}
	ctx, cancel := context.WithTimeout(ctx, dbConnectTimeout)
	defer cancel()
	switch dbType {
	case "mysql":
		return collectMySQLFacts(ctx, asset, net.JoinHostPort(host, strconv.Itoa(port)))
	case "postgresql":
		return collectPostgresFacts(ctx, asset, net.JoinHostPort(host, strconv.Itoa(port)))
	case "redis":
		return collectRedisFacts(ctx, asset, net.JoinHostPort(host, strconv.Itoa(port)))
	case "mongodb":
		return collectMongoFacts(ctx, asset, net.JoinHostPort(host, strconv.Itoa(port)))
	default:
		return nil, fmt.Errorf("不支持的数据库类型：%s", dbType)
	}
}

func newDBFacts(dbType string) *dbFacts {
	return &dbFacts{DBType: dbType, Vars: map[string]string{}, Errors: map[string]string{}}
}

func collectMySQLFacts(ctx context.Context, asset model.Asset, addr string) (*dbFacts, error) {
	cfg := mysqlDriver.NewConfig()
	cfg.User = asset.Username
	cfg.Passwd = asset.Password
	cfg.Net = "tcp"
	cfg.Addr = addr
	cfg.Timeout = dbConnectTimeout
	cfg.ReadTimeout = dbConnectTimeout
	cfg.WriteTimeout = dbConnectTimeout
	cfg.AllowNativePasswords = true
	cfg.ParseTime = false
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, fmt.Errorf("MySQL 连接配置错误：%s", safeErr(err))
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("无法连接 MySQL（%s）：%s", addr, safeErr(err))
	}
	f := newDBFacts("mysql")
	if err := db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&f.Version); err != nil {
		f.Errors["version"] = safeErr(err)
	}
	rows, err := db.QueryContext(ctx, "SHOW VARIABLES WHERE Variable_name IN ('bind_address','skip_networking','local_infile','secure_file_priv','sql_mode','have_ssl','tls_version','require_secure_transport','general_log','slow_query_log','log_bin','validate_password.policy','validate_password.length','validate_password_policy','validate_password_length','audit_log_policy','audit_log_file')")
	if err != nil {
		f.Errors["vars"] = safeErr(err)
	} else {
		defer rows.Close()
		for rows.Next() {
			var name, val sql.NullString
			if err := rows.Scan(&name, &val); err == nil {
				f.Vars[strings.ToLower(name.String)] = val.String
			}
		}
	}
	if rows, err := db.QueryContext(ctx, "SHOW DATABASES"); err == nil {
		for rows.Next() {
			var name sql.NullString
			if err := rows.Scan(&name); err == nil && strings.TrimSpace(name.String) != "" && len(f.Databases) < 100 {
				f.Databases = append(f.Databases, name.String)
			}
		}
		_ = rows.Close()
	} else {
		f.Errors["databases"] = safeErr(err)
	}
	if rows, err := db.QueryContext(ctx, "SELECT user, host, IF(authentication_string IS NULL OR authentication_string = '', 'empty', 'set') FROM mysql.user"); err == nil {
		for rows.Next() {
			var u dbUser
			var pwd string
			if err := rows.Scan(&u.Name, &u.Host, &pwd); err == nil {
				u.EmptyPwd = pwd == "empty"
				f.Users = append(f.Users, u)
			}
		}
		_ = rows.Close()
	} else {
		f.Errors["users"] = safeErr(err)
		if rows2, err2 := db.QueryContext(ctx, "SELECT user, host FROM mysql.user"); err2 == nil {
			for rows2.Next() {
				var u dbUser
				if err := rows2.Scan(&u.Name, &u.Host); err == nil {
					f.Users = append(f.Users, u)
				}
			}
			_ = rows2.Close()
		}
	}
	return f, nil
}

func collectPostgresFacts(ctx context.Context, asset model.Asset, addr string) (*dbFacts, error) {
	u := &url.URL{Scheme: "postgres", Host: addr, Path: "/postgres"}
	if asset.Username != "" {
		u.User = url.UserPassword(asset.Username, asset.Password)
	}
	q := u.Query()
	q.Set("sslmode", "prefer")
	q.Set("connect_timeout", "8")
	u.RawQuery = q.Encode()
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		return nil, fmt.Errorf("PostgreSQL 连接配置错误：%s", safeErr(err))
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("无法连接 PostgreSQL（%s）：%s", addr, safeErr(err))
	}
	f := newDBFacts("postgresql")
	if err := db.QueryRowContext(ctx, "SELECT version()").Scan(&f.Version); err != nil {
		f.Errors["version"] = safeErr(err)
	}
	for _, name := range []string{"listen_addresses", "ssl", "password_encryption", "log_connections", "log_disconnections", "log_statement", "logging_collector", "log_destination"} {
		var val sql.NullString
		if err := db.QueryRowContext(ctx, "SHOW "+name).Scan(&val); err == nil {
			f.Vars[name] = val.String
		} else {
			f.Errors[name] = safeErr(err)
		}
	}
	if rows, err := db.QueryContext(ctx, "SELECT type, database, user_name, COALESCE(address,''), auth_method FROM pg_hba_file_rules"); err == nil {
		for rows.Next() {
			var typ, dbn, usr, addr, method sql.NullString
			if err := rows.Scan(&typ, &dbn, &usr, &addr, &method); err == nil {
				f.PgHBA = append(f.PgHBA, strings.Join([]string{typ.String, dbn.String, usr.String, addr.String, method.String}, " "))
			}
		}
		_ = rows.Close()
	} else {
		f.Errors["hba"] = safeErr(err)
	}
	if rows, err := db.QueryContext(ctx, "SELECT rolname || '|super=' || rolsuper::text || '|login=' || rolcanlogin::text FROM pg_roles WHERE rolcanlogin = true"); err == nil {
		for rows.Next() {
			var row string
			if err := rows.Scan(&row); err == nil {
				f.PgRoles = append(f.PgRoles, row)
			}
		}
		_ = rows.Close()
	} else {
		f.Errors["roles"] = safeErr(err)
	}
	if rows, err := db.QueryContext(ctx, "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname"); err == nil {
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err == nil && len(f.Databases) < 100 {
				f.Databases = append(f.Databases, name)
			}
		}
		_ = rows.Close()
	} else {
		f.Errors["databases"] = safeErr(err)
	}
	return f, nil
}

func collectRedisFacts(ctx context.Context, asset model.Asset, addr string) (*dbFacts, error) {
	client := redis.NewClient(&redis.Options{
		Addr:         addr,
		Username:     asset.Username,
		Password:     asset.Password,
		DialTimeout:  dbConnectTimeout,
		ReadTimeout:  dbConnectTimeout,
		WriteTimeout: dbConnectTimeout,
	})
	defer client.Close()
	if err := client.Ping(ctx).Err(); err != nil {
		if strings.Contains(strings.ToUpper(err.Error()), "NOAUTH") {
			return nil, fmt.Errorf("Redis 需要认证但未配置有效口令（%s）", addr)
		}
		return nil, fmt.Errorf("无法连接 Redis（%s）：%s", addr, safeErr(err))
	}
	f := newDBFacts("redis")
	if info, err := client.Info(ctx, "server").Result(); err == nil {
		for _, line := range strings.Split(info, "\n") {
			if strings.HasPrefix(line, "redis_version:") {
				f.Version = strings.TrimSpace(strings.TrimPrefix(line, "redis_version:"))
			}
		}
	} else {
		f.Errors["version"] = safeErr(err)
	}
	keys := []string{"requirepass", "protected-mode", "bind", "port", "tls-port", "tls-cert-file", "save", "appendonly", "maxmemory", "maxmemory-policy"}
	for _, key := range keys {
		vals, err := client.ConfigGet(ctx, key).Result()
		if err != nil {
			if f.Errors["config"] == "" {
				f.Errors["config"] = safeErr(err)
			}
			continue
		}
		for k, v := range vals {
			f.Vars[strings.ToLower(k)] = v
		}
	}
	if acl, err := client.ACLList(ctx).Result(); err == nil {
		f.RedisACL = acl
	} else {
		f.Errors["acl"] = safeErr(err)
	}
	if info, err := client.Info(ctx, "keyspace").Result(); err == nil {
		for _, line := range strings.Split(info, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "db") && strings.Contains(line, ":") {
				f.Databases = append(f.Databases, line[:strings.Index(line, ":")])
			}
		}
	}
	return f, nil
}

func collectMongoFacts(ctx context.Context, asset model.Asset, addr string) (*dbFacts, error) {
	u := &url.URL{Scheme: "mongodb", Host: addr, Path: "/"}
	if asset.Username != "" {
		u.User = url.UserPassword(asset.Username, asset.Password)
	}
	q := u.Query()
	q.Set("authSource", "admin")
	q.Set("directConnection", "true")
	u.RawQuery = q.Encode()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(u.String()).SetConnectTimeout(dbConnectTimeout).SetServerSelectionTimeout(dbConnectTimeout))
	if err != nil {
		return nil, fmt.Errorf("MongoDB 连接配置错误：%s", safeErr(err))
	}
	defer func() { _ = client.Disconnect(context.Background()) }()
	if err := client.Ping(ctx, nil); err != nil {
		return nil, fmt.Errorf("无法连接 MongoDB（%s）：%s", addr, safeErr(err))
	}
	f := newDBFacts("mongodb")
	db := client.Database("admin")
	var build bson.M
	if err := db.RunCommand(ctx, bson.D{{Key: "buildInfo", Value: 1}}).Decode(&build); err == nil {
		if v, ok := build["version"].(string); ok {
			f.Version = v
		}
	} else {
		f.Errors["version"] = safeErr(err)
	}
	var status bson.M
	if err := db.RunCommand(ctx, bson.D{{Key: "connectionStatus", Value: 1}}).Decode(&status); err == nil {
		if auth, ok := status["authInfo"].(bson.M); ok {
			if users, ok := auth["authenticatedUsers"].(bson.A); ok {
				var names []string
				for _, item := range users {
					if m, ok := item.(bson.M); ok {
						if user, ok := m["user"].(string); ok {
							names = append(names, user)
						}
					}
				}
				f.Vars["connection.authenticatedusers"] = strings.Join(names, ",")
			}
		}
	} else {
		f.Errors["connectionStatus"] = safeErr(err)
	}
	var opts bson.M
	if err := db.RunCommand(ctx, bson.D{{Key: "getCmdLineOpts", Value: 1}}).Decode(&opts); err == nil {
		flattenMongoOpts(f, opts)
	} else {
		f.Errors["opts"] = safeErr(err)
	}
	var users bson.M
	if err := db.RunCommand(ctx, bson.D{{Key: "usersInfo", Value: 1}}).Decode(&users); err == nil {
		if arr, ok := users["users"].(bson.A); ok {
			for _, item := range arr {
				if m, ok := item.(bson.M); ok {
					user, _ := m["user"].(string)
					roles := mongoRolesString(m["roles"])
					f.MongoUsers = append(f.MongoUsers, user+": "+roles)
				}
			}
		}
	} else {
		f.Errors["users"] = safeErr(err)
	}
	var dbs bson.M
	if err := db.RunCommand(ctx, bson.D{{Key: "listDatabases", Value: 1}}).Decode(&dbs); err == nil {
		if arr, ok := dbs["databases"].(bson.A); ok {
			for _, item := range arr {
				if m, ok := item.(bson.M); ok {
					if name, ok := m["name"].(string); ok && len(f.Databases) < 100 {
						f.Databases = append(f.Databases, name)
					}
				}
			}
		}
	} else {
		f.Errors["databases"] = safeErr(err)
	}
	return f, nil
}

func mongoRolesString(v any) string {
	if roles, ok := v.(bson.A); ok {
		var parts []string
		for _, r := range roles {
			if m, ok := r.(bson.M); ok {
				role, _ := m["role"].(string)
				parts = append(parts, role)
			} else {
				parts = append(parts, fmt.Sprint(r))
			}
		}
		return strings.Join(parts, ",")
	}
	return fmt.Sprint(v)
}

func flattenMongoOpts(f *dbFacts, opts bson.M) {
	parsed, ok := opts["parsed"].(bson.M)
	if !ok {
		if b, err := json.Marshal(opts); err == nil {
			f.Vars["raw.opts"] = string(b)
		}
		return
	}
	if sec, ok := parsed["security"].(bson.M); ok {
		if v, ok := sec["authorization"]; ok {
			f.Vars["security.authorization"] = fmt.Sprint(v)
		}
	}
	if netCfg, ok := parsed["net"].(bson.M); ok {
		if v, ok := netCfg["bindIp"]; ok {
			f.Vars["net.bindip"] = fmt.Sprint(v)
		}
		if tlsCfg, ok := netCfg["tls"].(bson.M); ok {
			if v, ok := tlsCfg["mode"]; ok {
				f.Vars["net.tls.mode"] = fmt.Sprint(v)
			}
		}
		if sslCfg, ok := netCfg["ssl"].(bson.M); ok {
			if v, ok := sslCfg["mode"]; ok {
				f.Vars["net.ssl.mode"] = fmt.Sprint(v)
			}
		}
	}
	if audit, ok := parsed["auditLog"].(bson.M); ok {
		if v, ok := audit["destination"]; ok {
			f.Vars["auditlog.destination"] = fmt.Sprint(v)
		}
		if v, ok := audit["path"]; ok {
			f.Vars["auditlog.path"] = fmt.Sprint(v)
		}
	}
}

type DBCheckOutcome struct {
	CheckID      string `json:"check_id"`
	Title        string `json:"title"`
	Category     string `json:"category"`
	StandardHint string `json:"standard_hint,omitempty"`
	RiskLevel    string `json:"risk_level"`
	Status       string `json:"status"`
	Summary      string `json:"summary"`
}

type DatabaseInspection struct {
	AssetID   string            `json:"asset_id"`
	AssetName string            `json:"asset_name"`
	DBType    string            `json:"db_type"`
	Version   string            `json:"version,omitempty"`
	Databases []string          `json:"databases,omitempty"`
	Settings  map[string]string `json:"settings,omitempty"`
	Checks    []DBCheckOutcome  `json:"checks,omitempty"`
	Errors    map[string]string `json:"errors,omitempty"`
}

// DatabaseCheckIDsForGroup returns the check IDs for a named inspection group.
// Groups: accounts, privileges, network, encryption, audit, all.
func DatabaseCheckIDsForGroup(dbType, group string) []string {
	norm, _ := NormalizeDBType(dbType)
	g := strings.ToLower(strings.TrimSpace(group))
	if g == "" || g == "all" {
		specs := databaseSpecsFor(norm)
		out := make([]string, 0, len(specs))
		for _, spec := range specs {
			out = append(out, spec.def.ID)
		}
		return out
	}
	groups := map[string]map[string][]string{
		"mysql": {
			"accounts":   {"mysql_accounts"},
			"privileges": {"mysql_accounts", "mysql_file_privileges"},
			"network":    {"mysql_network"},
			"encryption": {"mysql_tls"},
			"audit":      {"mysql_audit"},
		},
		"postgresql": {
			"accounts":   {"postgres_auth"},
			"privileges": {"postgres_auth", "postgres_roles"},
			"network":    {"postgres_network"},
			"encryption": {"postgres_tls"},
			"audit":      {"postgres_audit"},
		},
		"redis": {
			"accounts":   {"redis_auth"},
			"privileges": {"redis_auth"},
			"network":    {"redis_exposure"},
			"encryption": {"redis_tls"},
			"audit":      {"redis_persistence"},
		},
		"mongodb": {
			"accounts":   {"mongodb_auth"},
			"privileges": {"mongodb_auth", "mongodb_users"},
			"network":    {"mongodb_network"},
			"encryption": {"mongodb_tls"},
			"audit":      {"mongodb_audit"},
		},
	}
	if ids, ok := groups[norm][g]; ok {
		return append([]string{}, ids...)
	}
	return nil
}

func databaseSafeSettings(f *dbFacts) map[string]string {
	out := map[string]string{}
	if f == nil {
		return out
	}
	copyKeys := func(keys ...string) {
		for _, k := range keys {
			if v, ok := f.Vars[strings.ToLower(k)]; ok {
				out[k] = v
			}
		}
	}
	switch f.DBType {
	case "mysql":
		copyKeys("bind_address", "skip_networking", "local_infile", "secure_file_priv", "sql_mode", "have_ssl", "tls_version", "require_secure_transport", "general_log", "slow_query_log", "log_bin", "validate_password.policy", "validate_password.length", "validate_password_policy", "validate_password_length", "audit_log_policy", "audit_log_file")
	case "postgresql":
		copyKeys("listen_addresses", "ssl", "password_encryption", "log_connections", "log_disconnections", "log_statement", "logging_collector", "log_destination")
	case "redis":
		copyKeys("protected-mode", "bind", "port", "tls-port", "tls-cert-file", "appendonly", "save", "maxmemory", "maxmemory-policy")
		if v, ok := f.Vars["requirepass"]; ok {
			out["requirepass_configured"] = strconv.FormatBool(strings.TrimSpace(v) != "")
		} else {
			out["requirepass_configured"] = "unknown"
		}
		out["acl_entry_count"] = strconv.Itoa(len(f.RedisACL))
	case "mongodb":
		copyKeys("security.authorization", "net.bindip", "net.tls.mode", "net.ssl.mode", "auditlog.destination", "auditlog.path", "connection.authenticatedusers")
	}
	return out
}

// InspectDatabase connects read-only and returns version, databases, safe
// security settings, and selected check outcomes without persisting anything.
func (s *Service) InspectDatabase(ctx context.Context, asset model.Asset, checkIDs []string) (*DatabaseInspection, error) {
	return s.inspectDatabase(ctx, asset, checkIDs, len(checkIDs) == 0)
}

// DatabaseOverview returns connection/inventory information without running checks.
func (s *Service) DatabaseOverview(ctx context.Context, asset model.Asset) (*DatabaseInspection, error) {
	return s.inspectDatabase(ctx, asset, nil, false)
}

func (s *Service) inspectDatabase(ctx context.Context, asset model.Asset, checkIDs []string, includeAllChecks bool) (*DatabaseInspection, error) {
	if !IsDatabaseAsset(asset) {
		return nil, fmt.Errorf("资产不是数据库类型")
	}
	facts, err := collectDatabaseFacts(ctx, asset)
	if err != nil {
		return nil, err
	}
	policy := s.resolvePolicy(asset.ProjectID, nil)
	mask := func(text string) string {
		if text == "" {
			return ""
		}
		if s.gw != nil && policy.Enabled {
			out, _ := s.gw.MaskText(text, &asset, policy)
			return out
		}
		return sensitive.MaskText(text)
	}
	var specs []dbCheckSpec
	if includeAllChecks {
		specs = resolveDBChecks(asset.DBType, nil)
	} else if len(checkIDs) > 0 {
		specs = resolveDBChecks(asset.DBType, checkIDs)
	}
	out := &DatabaseInspection{
		AssetID:   asset.ID,
		AssetName: asset.Name,
		DBType:    facts.DBType,
		Version:   mask(facts.Version),
		Databases: append([]string{}, facts.Databases...),
		Settings:  databaseSafeSettings(facts),
		Errors:    map[string]string{},
	}
	for k, v := range facts.Errors {
		if strings.TrimSpace(v) != "" {
			out.Errors[k] = mask(v)
		}
	}
	for _, spec := range specs {
		status, summary := spec.eval(facts)
		out.Checks = append(out.Checks, DBCheckOutcome{
			CheckID:      spec.def.ID,
			Title:        spec.def.Title,
			Category:     spec.def.Category,
			StandardHint: spec.def.StandardHint,
			RiskLevel:    spec.def.RiskLevel,
			Status:       normalizeResultStatus(status),
			Summary:      mask(summary),
		})
	}
	return out, nil
}

func (s *Service) testDatabaseConnection(asset model.Asset) (string, time.Duration, error) {
	start := time.Now()
	ctx := context.Background()
	f, err := collectDatabaseFacts(ctx, asset)
	latency := time.Since(start)
	if err != nil {
		return "", latency, fmt.Errorf("%s", safeErr(err))
	}
	dbType := strings.ToUpper(f.DBType)
	port := asset.Port
	if port <= 0 {
		port = DefaultDBPort(f.DBType)
	}
	if strings.TrimSpace(f.Version) != "" {
		return fmt.Sprintf("%s 连接成功（%s:%d，版本 %s）", dbType, strings.TrimSpace(asset.Host), port, strings.TrimSpace(f.Version)), latency, nil
	}
	return fmt.Sprintf("%s 连接成功（%s:%d）", dbType, strings.TrimSpace(asset.Host), port), latency, nil
}

// runDatabaseAssessment performs a synchronous read-only direct assessment for
// a database asset using the configured credentials and driver.
func (s *Service) runDatabaseAssessment(ctx context.Context, asset model.Asset, checkIDs []string, maskOverride *bool, trigger string, onProgress func(*model.AssetCheckRun)) (*model.AssetCheckRun, error) {
	specs := resolveDBChecks(asset.DBType, checkIDs)
	if len(specs) == 0 {
		return nil, fmt.Errorf("没有匹配的数据库检查项（db_type=%s）", asset.DBType)
	}
	policy := s.resolvePolicy(asset.ProjectID, maskOverride)
	mask := policy.Enabled
	var stats sensitive.Stats
	defer func() {
		if s.audit != nil && stats.Total() > 0 {
			s.audit.RecordSanitize("remote_check", asset.ProjectID, "", stats)
		}
	}()
	maskText := func(text string) string {
		var out string
		var st sensitive.Stats
		if s.gw != nil {
			out, st = s.gw.MaskText(text, &asset, policy)
		} else {
			out, st = sensitive.MaskTextWithPolicy(text, policy)
		}
		stats = addStats(stats, st)
		return out
	}
	trigger = strings.TrimSpace(trigger)
	if trigger == "" {
		trigger = "manual"
	}
	now := time.Now()
	run := &model.AssetCheckRun{
		AssetID:   asset.ID,
		AssetName: asset.Name,
		AssetHost: asset.Host,
		ProjectID: asset.ProjectID,
		Status:    "running",
		Trigger:   trigger,
		Sanitized: mask,
		Total:     len(specs),
		Results:   []model.AssetCheckResult{},
		StartedAt: now,
		UpdatedAt: now,
	}
	if asset.ProjectID != "" {
		if p, err := s.store.GetProject(asset.ProjectID); err == nil {
			run.ProjectName = p.Name
		}
	}
	if err := s.store.SaveAssetCheckRun(run); err != nil {
		return nil, fmt.Errorf("保存数据库核查任务失败: %w", err)
	}
	failRun := func(cause error) (*model.AssetCheckRun, error) {
		fin := time.Now()
		run.Status = "failed"
		run.Conclusion = statusAbnormal
		run.RiskLevel = "high"
		errText := sanitizeErrorString(cause.Error())
		if mask {
			errText = truncateMasked(maskText(errText))
		}
		run.Error = errText
		run.FinishedAt = &fin
		run.UpdatedAt = fin
		if err := s.store.SaveAssetCheckRun(run); err != nil {
			return nil, fmt.Errorf("保存数据库核查结果失败: %w", err)
		}
		if onProgress != nil {
			onProgress(run)
		}
		return run, nil
	}
	facts, err := collectDatabaseFacts(ctx, asset)
	if err != nil {
		return failRun(err)
	}
	for _, spec := range specs {
		run.CurrentCheckID = spec.def.ID
		run.CurrentCheckTitle = spec.def.Title
		if onProgress != nil {
			onProgress(run)
		}
		status, summary := spec.eval(facts)
		res := model.AssetCheckResult{
			CheckID:      spec.def.ID,
			Title:        spec.def.Title,
			Category:     spec.def.Category,
			StandardHint: spec.def.StandardHint,
			Severity:     spec.def.RiskLevel,
			Status:       normalizeResultStatus(status),
			Summary:      summary,
		}
		if mask {
			res.Summary = maskText(res.Summary)
		}
		if res.Status == "error" && res.Summary == "" {
			res.Summary = "检查失败"
		}
		switch res.Status {
		case "pass":
			run.Passed++
		case "warn":
			run.Warnings++
		case "fail":
			run.Failed++
		case "error":
			run.Errors++
		}
		run.Completed++
		run.Results = append(run.Results, res)
		run.UpdatedAt = time.Now()
		if err := s.store.SaveAssetCheckRun(run); err != nil {
			return nil, fmt.Errorf("保存数据库核查结果失败: %w", err)
		}
		if onProgress != nil {
			onProgress(run)
		}
	}
	run.CurrentCheckID = ""
	run.CurrentCheckTitle = ""
	fin := time.Now()
	run.Status = "done"
	run.Conclusion = computeConclusion(run.Failed, run.Warnings, run.Errors)
	run.RiskLevel = computeRiskLevel(run.Failed, run.Warnings, run.Errors)
	run.FinishedAt = &fin
	run.UpdatedAt = fin
	if docID, err := s.ingestEvidenceWithPolicy(run, asset, policy); err == nil && docID != "" {
		run.EvidenceDocID = docID
	}
	if err := s.store.SaveAssetCheckRun(run); err != nil {
		return nil, fmt.Errorf("保存数据库核查结果失败: %w", err)
	}
	if onProgress != nil {
		onProgress(run)
	}
	return run, nil
}
