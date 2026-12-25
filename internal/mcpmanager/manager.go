package mcpmanager

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/mcp"
	"github.com/Autumn-27/norma/tool"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

const BuiltinDatabaseServerID = "builtin-database-tools"
const BuiltinSystemServerID = "builtin-system-tools"

// EnsureBuiltinDatabaseServer registers the container-local database MCP
// server (same binary, -mcp=database) while preserving the user's enabled state.
func EnsureBuiltinDatabaseServer(st *store.Store, executable, dataDir string) error {
	if st == nil {
		return nil
	}
	executable = strings.TrimSpace(executable)
	if executable == "" {
		return nil
	}
	configs, err := st.ListMCP()
	if err != nil {
		return err
	}
	argsDB := []string{"-mcp=database", "-data=" + dataDir}
	argsSys := []string{"-mcp=system", "-data=" + dataDir}
	var foundDB, foundSys bool
	for _, cfg := range configs {
		switch cfg.ID {
		case BuiltinDatabaseServerID:
			cfg.Name = "database"
			cfg.Description = "内置数据库直连 MCP 工具（容器本地服务端，只读检查 MySQL/MariaDB、PostgreSQL、Redis、MongoDB）"
			cfg.Command = executable
			cfg.Args = argsDB
			cfg.Builtin = true
			foundDB = true
			if err := st.SaveMCP(&cfg); err != nil {
				return err
			}
		case BuiltinSystemServerID:
			cfg.Name = "system"
			cfg.Description = "内置系统总览与资产台账 MCP 工具（容器本地服务端，只读）"
			cfg.Command = executable
			cfg.Args = argsSys
			cfg.Builtin = true
			foundSys = true
			if err := st.SaveMCP(&cfg); err != nil {
				return err
			}
		}
	}
	if !foundDB {
		cfgDB := &model.MCPServerConfig{
			ID:          BuiltinDatabaseServerID,
			Name:        "database",
			Description: "内置数据库直连 MCP 工具（容器本地服务端，只读检查 MySQL/MariaDB、PostgreSQL、Redis、MongoDB）",
			Command:     executable,
			Args:        argsDB,
			Env:         map[string]string{},
			Enabled:     true,
			Builtin:     true,
		}
		if err := st.SaveMCP(cfgDB); err != nil {
			return err
		}
	}
	if !foundSys {
		cfgSys := &model.MCPServerConfig{
			ID: BuiltinSystemServerID, Name: "system",
			Description: "内置系统总览与资产台账 MCP 工具（容器本地服务端，只读）",
			Command:     executable, Args: argsSys, Env: map[string]string{},
			Enabled: true, Builtin: true,
		}
		return st.SaveMCP(cfgSys)
	}
	return nil
}

type runningServer struct {
	client *mcp.Client
	tools  []tool.CoreTool
	infos  []model.MCPToolInfo
}

type Manager struct {
	store *store.Store

	mu      sync.RWMutex
	configs []model.MCPServerConfig
	running map[string]*runningServer
	errors  map[string]string
}

func New(st *store.Store) *Manager {
	return &Manager{store: st, running: map[string]*runningServer{}, errors: map[string]string{}}
}

func (m *Manager) Reload(ctx context.Context) error {
	configs, err := m.store.ListMCP()
	if err != nil {
		return err
	}
	m.mu.Lock()
	old := m.running
	m.running = map[string]*runningServer{}
	m.errors = map[string]string{}
	m.configs = configs
	m.mu.Unlock()
	for _, srv := range old {
		if srv.client != nil {
			_ = srv.client.Close()
		}
	}

	var wg sync.WaitGroup
	for _, cfg := range configs {
		if !cfg.Enabled {
			continue
		}
		cfg := cfg
		wg.Add(1)
		go func() {
			defer wg.Done()
			runCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
			defer cancel()
			serverName := cfg.Name
			if serverName == "" {
				serverName = cfg.ID
			}
			client, startErr := mcp.NewStdioClient(runCtx, serverName, cfg.Command, cfg.Env, cfg.Args...)
			if startErr != nil {
				m.mu.Lock()
				m.errors[cfg.ID] = startErr.Error()
				m.mu.Unlock()
				return
			}
			tools, listErr := client.Tools(runCtx)
			if listErr != nil {
				_ = client.Close()
				m.mu.Lock()
				m.errors[cfg.ID] = "tools/list 失败: " + listErr.Error()
				m.mu.Unlock()
				return
			}
			infos := make([]model.MCPToolInfo, 0, len(tools))
			for _, t := range tools {
				infos = append(infos, model.MCPToolInfo{Server: serverName, Name: t.Name(), Description: t.Description()})
			}
			m.mu.Lock()
			m.running[cfg.ID] = &runningServer{client: client, tools: tools, infos: infos}
			m.mu.Unlock()
		}()
	}
	wg.Wait()
	return nil
}

func (m *Manager) Configs() []model.MCPServerConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.MCPServerConfig, len(m.configs))
	copy(out, m.configs)
	return out
}

func (m *Manager) Status() []model.MCPServerStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.MCPServerStatus, 0, len(m.configs))
	for _, cfg := range m.configs {
		st := model.MCPServerStatus{MCPServerConfig: cfg, Tools: []model.MCPToolInfo{}}
		if rs, ok := m.running[cfg.ID]; ok {
			st.Running = true
			st.Tools = append(st.Tools, rs.infos...)
		} else if e, ok := m.errors[cfg.ID]; ok {
			st.Error = e
		}
		out = append(out, st)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (m *Manager) Tools() []tool.CoreTool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []tool.CoreTool
	for _, rs := range m.running {
		out = append(out, rs.tools...)
	}
	return out
}

func (m *Manager) ToolInfos() []model.MCPToolInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []model.MCPToolInfo
	for _, rs := range m.running {
		out = append(out, rs.infos...)
	}
	return out
}

func (m *Manager) Test(ctx context.Context, cfg model.MCPServerConfig) ([]model.MCPToolInfo, error) {
	serverName := cfg.Name
	if serverName == "" {
		serverName = cfg.ID
	}
	if serverName == "" {
		serverName = "test"
	}
	runCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	client, err := mcp.NewStdioClient(runCtx, serverName, cfg.Command, cfg.Env, cfg.Args...)
	if err != nil {
		return nil, fmt.Errorf("启动 MCP 服务失败: %w", err)
	}
	defer client.Close()
	tools, err := client.Tools(runCtx)
	if err != nil {
		return nil, fmt.Errorf("获取工具列表失败: %w", err)
	}
	infos := make([]model.MCPToolInfo, 0, len(tools))
	for _, t := range tools {
		infos = append(infos, model.MCPToolInfo{Server: serverName, Name: t.Name(), Description: t.Description()})
	}
	return infos, nil
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rs := range m.running {
		if rs.client != nil {
			_ = rs.client.Close()
		}
	}
	m.running = map[string]*runningServer{}
}
