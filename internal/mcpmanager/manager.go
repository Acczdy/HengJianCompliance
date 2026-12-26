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
const BuiltinHostServerID = "builtin-host-tools"

type builtinMCPSpec struct {
	ID, Name, Description, Mode string
}

var builtinMCPServers = []builtinMCPSpec{
	{
		ID: BuiltinDatabaseServerID, Name: "database", Mode: "database",
		Description: "内置数据库直连 MCP 工具（容器本地服务端，只读检查 MySQL/MariaDB、PostgreSQL、Redis、MongoDB）",
	},
	{
		ID: BuiltinSystemServerID, Name: "system", Mode: "system",
		Description: "内置系统总览与资产台账 MCP 工具（容器本地服务端，只读）",
	},
	{
		ID: BuiltinHostServerID, Name: "host", Mode: "host",
		Description: "内置 Linux 主机检查 MCP 工具（容器本地服务端，只读 SSH 基线检查）",
	},
}

// EnsureBuiltinDatabaseServer registers all container-local MCP servers
// (same binary with -mcp=<mode>) while preserving the user's enabled state.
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
	for _, spec := range builtinMCPServers {
		args := []string{"-mcp=" + spec.Mode, "-data=" + dataDir}
		found := false
		for _, cfg := range configs {
			if cfg.ID != spec.ID {
				continue
			}
			cfg.Name = spec.Name
			cfg.Description = spec.Description
			cfg.Command = executable
			cfg.Args = args
			cfg.Builtin = true
			found = true
			if err := st.SaveMCP(&cfg); err != nil {
				return err
			}
			break
		}
		if !found {
			cfg := &model.MCPServerConfig{
				ID: spec.ID, Name: spec.Name, Description: spec.Description,
				Command: executable, Args: args, Env: map[string]string{},
				Enabled: true, Builtin: true,
			}
			if err := st.SaveMCP(cfg); err != nil {
				return err
			}
		}
	}
	return nil
}

type runningServer struct {
	client  *mcp.Client
	tools   []tool.CoreTool
	infos   []model.MCPToolInfo
	server  string
	builtin bool
}

type AgentTool struct {
	Tool    tool.CoreTool
	Server  string
	Builtin bool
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
			m.running[cfg.ID] = &runningServer{client: client, tools: tools, infos: infos, server: serverName, builtin: cfg.Builtin}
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
	items := m.AgentTools()
	out := make([]tool.CoreTool, 0, len(items))
	for _, it := range items {
		out = append(out, it.Tool)
	}
	return out
}

// AgentTools returns running MCP tools together with server metadata so the
// agent can scope built-in server calls to the session caller.
func (m *Manager) AgentTools() []AgentTool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []AgentTool
	for _, rs := range m.running {
		for _, t := range rs.tools {
			out = append(out, AgentTool{Tool: t, Server: rs.server, Builtin: rs.builtin})
		}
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
