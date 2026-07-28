package ecology9

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	"enten/core"
)

const AppName = "ecology9"

// RCEModule is a skeleton Enten deep-exploit RCE module (AutoPoc example).
// Code-execution vulns must expose arbitrary code via custom base64 bytecode/payload,
// not only a fixed cmd string.
type RCEModule struct{}

func (m *RCEModule) Info() core.ModuleInfo {
	return core.ModuleInfo{
		Name:          "CVE-2024-XXXX",
		App:           AppName,
		Author:        "autopoc",
		Version:       "1.0.0",
		VulType:       "RCE",
		Severity:      "critical",
		VersionDetect: "ExampleApp v1.0",
		VulId:         "CVE-2024-XXXX",
		DefaultConfig: &core.Config{
			Timeout:   60 * time.Second,
			UserAgent: "ExampleApp-Client/1.0",
		},
	}
}

func (m *RCEModule) Attacks() []core.Attack {
	return []core.Attack{
		{
			Name:  "check",
			Alias: "漏洞检测",
		},
		{
			Name:  "bytecode",
			Alias: "加载字节码",
			Args: []core.Arg{
				{
					Key:          "bytecode_b64",
					Title:        "Base64 字节码",
					Type:         "textarea",
					Required:     true,
					Tips:         "自定义 Java 字节码或利用链载荷的 base64；解码后经漏洞路径加载执行",
				},
			},
			Config: &core.Config{
				Timeout: 300 * time.Second,
			},
		},
		{
			Name:  "cmd",
			Alias: "命令执行",
			Args: []core.Arg{
				{Key: "cmd", Title: "命令", Type: "string", DefaultValue: "whoami", Required: true},
			},
			Config: &core.Config{
				Timeout: 120 * time.Second,
			},
		},
	}
}

func (m *RCEModule) Execute(ctx context.Context, target core.Target, attackName string, params map[string]any, emitter core.EventEmitter) *core.ExpResult {
	var cfg core.Config
	if v, ok := params[core.ParamConfigKey]; ok {
		cfg = v.(core.Config)
		emitter.Emit(core.EventDebug, "merged config: timeout=%v, ua=%s", cfg.Timeout, cfg.UserAgent)
	}

	emitter.Emit(core.EventInfo, "开始执行 %s", attackName)

	switch attackName {
	case "check":
		emitter.Emit(core.EventSuccess, "目标存在 RCE 漏洞")
		return &core.ExpResult{
			Success: true,
			Summary: "目标存在 RCE 漏洞",
			Details: map[string]any{"vulnerable": true, "banner": "ExampleApp v1.0"},
			Result:  map[string]string{"target": target.Address, "os": "linux", "banner": "ExampleApp v1.0"},
		}
	case "bytecode":
		raw, _ := params["bytecode_b64"].(string)
		if raw == "" {
			return &core.ExpResult{Error: "bytecode_b64 is required"}
		}
		payload, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return &core.ExpResult{Error: fmt.Sprintf("invalid base64: %v", err)}
		}
		// TODO: deliver `payload` via the real exploit path (defineClass / gadget / SSTI / …)
		emitter.Emit(core.EventSuccess, "已提交自定义字节码，长度=%d", len(payload))
		return &core.ExpResult{
			Success: true,
			Summary: fmt.Sprintf("自定义字节码已加载，长度=%d", len(payload)),
			Details: map[string]any{"bytecode_len": len(payload)},
			Result:  map[string]string{"bytecode_len": fmt.Sprintf("%d", len(payload))},
		}
	case "cmd":
		cmd := "whoami"
		if v, ok := params["cmd"]; ok {
			cmd = fmt.Sprintf("%v", v)
		}
		output := "root"
		emitter.Emit(core.EventSuccess, "命令执行成功: %s", cmd)
		return &core.ExpResult{
			Success: true,
			Summary: fmt.Sprintf("命令执行结果: %s", output),
			Details: map[string]any{"output": output, "cmd": cmd},
			Result:  map[string]string{"output": output, "cmd": cmd},
		}
	}

	return &core.ExpResult{Error: "unknown attack: " + attackName}
}

func init() {
	module := &RCEModule{}
	if err := core.RegisterFuncs(AppName, module.Info, module.Attacks, module.Execute); err != nil {
		panic(err)
	}
}
