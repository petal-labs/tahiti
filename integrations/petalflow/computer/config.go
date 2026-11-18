package computer

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

// Actions the tool can expose, each mapped to one protocol operation.
var allActions = []string{"create_directory", "exec", "list_files", "read_file", "write_file"}

// interpreters run arbitrary code from their arguments, so allowing one is
// broad exec. They need an explicit interpreter: true.
var interpreters = []string{
	"ash", "bash", "busybox", "csh", "dash", "doas", "env", "expect", "fish", "ksh", "lua",
	"mksh", "nice", "node", "nodejs", "nohup", "perl", "php", "python", "python2", "python3",
	"ruby", "script", "setsid", "sh", "su", "sudo", "tcsh", "timeout", "xargs", "zsh",
}

// Command is one allowed program.
type Command struct {
	// Program is the exact absolute path the model must use as argv[0].
	Program string
	// MaxArgs bounds the arguments after the program, at most 127.
	MaxArgs int
	// Interpreter acknowledges that Program runs arbitrary code.
	Interpreter bool
}

// Config is the operator's configuration. None of it comes from the model:
// the sandbox, the enabled actions, the allowed commands, and the timeout
// ceiling bound every invocation, and scopes follow from the action alone.
type Config struct {
	SandboxID    string
	Actions      []string
	Commands     []Command
	MaxTimeoutMS uint32
}

// DefaultMaxTimeoutMS is the exec timeout ceiling when none is configured.
const DefaultMaxTimeoutMS = 60000

// ParseConfig reads registration config. Its keys are closed, so scopes,
// runtimes, tenants, and policy cannot be configured here at all; broad
// exec (no commands, wildcards, relative or unclean paths, or an
// unacknowledged interpreter) is refused.
func ParseConfig(raw map[string]any) (Config, error) {
	for key := range raw {
		if !slices.Contains([]string{"sandbox_id", "actions", "commands", "max_timeout_ms"}, key) {
			return Config{}, fmt.Errorf("unsupported computer config key %q", key)
		}
	}
	sandboxID, _ := raw["sandbox_id"].(string)
	if !validIdentifier(sandboxID) {
		return Config{}, errors.New("computer config needs a sandbox_id identifier")
	}
	config := Config{SandboxID: sandboxID, MaxTimeoutMS: DefaultMaxTimeoutMS}
	actions, ok := stringList(raw["actions"])
	if !ok || len(actions) == 0 {
		return Config{}, errors.New("computer config needs at least one action")
	}
	for _, action := range actions {
		if !slices.Contains(allActions, action) || slices.Contains(config.Actions, action) {
			return Config{}, fmt.Errorf("unsupported or repeated computer action %q", action)
		}
		config.Actions = append(config.Actions, action)
	}
	if value, present := raw["max_timeout_ms"]; present {
		timeout, ok := whole(value)
		if !ok || timeout < 1 || timeout > 300000 {
			return Config{}, errors.New("max_timeout_ms must be 1 to 300000")
		}
		config.MaxTimeoutMS = uint32(timeout)
	}
	commands, err := parseCommands(raw["commands"])
	if err != nil {
		return Config{}, err
	}
	if slices.Contains(config.Actions, "exec") && len(commands) == 0 {
		return Config{}, errors.New("exec needs at least one allowed command")
	}
	config.Commands = commands
	return config, nil
}

func parseCommands(raw any) ([]Command, error) {
	if raw == nil {
		return nil, nil
	}
	entries, ok := raw.([]any)
	if !ok || len(entries) > 64 {
		return nil, errors.New("commands must be a list of at most 64 entries")
	}
	commands := make([]Command, 0, len(entries))
	for _, entry := range entries {
		fields, ok := entry.(map[string]any)
		if !ok {
			return nil, errors.New("each command must be an object")
		}
		for key := range fields {
			if !slices.Contains([]string{"program", "max_args", "interpreter"}, key) {
				return nil, fmt.Errorf("unsupported command key %q", key)
			}
		}
		command := Command{}
		command.Program, _ = fields["program"].(string)
		if !validProgram(command.Program) {
			return nil, errors.New("a command program must be a clean absolute path")
		}
		if value, present := fields["max_args"]; present {
			count, ok := whole(value)
			if !ok || count < 0 || count > 127 {
				return nil, errors.New("max_args must be 0 to 127")
			}
			command.MaxArgs = int(count)
		}
		if value, present := fields["interpreter"]; present {
			if command.Interpreter, ok = value.(bool); !ok {
				return nil, errors.New("interpreter must be a boolean")
			}
		}
		if slices.Contains(interpreters, path.Base(command.Program)) && !command.Interpreter {
			return nil, fmt.Errorf("%s runs arbitrary code; allow it with interpreter: true", path.Base(command.Program))
		}
		commands = append(commands, command)
	}
	return commands, nil
}

func validProgram(program string) bool {
	return len(program) > 1 && len(program) <= 4096 && path.IsAbs(program) &&
		path.Clean(program) == program && !strings.ContainsAny(program, "*?[\x00")
}

func (c Config) enabled(action string) bool {
	return slices.Contains(c.Actions, action)
}

func (c Config) command(program string) (Command, bool) {
	for _, command := range c.Commands {
		if command.Program == program {
			return command, true
		}
	}
	return Command{}, false
}
