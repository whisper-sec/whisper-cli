// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package cli is the scriptable Cobra surface of whisper-cli v2. Every subcommand is a
// thin shell over internal/client (DRY): build a Cypher op, decode the {ok,status,
// result} envelope, and render EITHER a human table (default) OR the verbatim envelope
// (--json). A failing op (ok:false) exits non-zero so scripts can branch on it.
//
// The full-screen Bubble Tea TUI is a SEPARATE surface;
// running `whisper` with no subcommand on a TTY will launch it. This package is the
// automation layer: it never needs a TTY and never blocks on one.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
	"github.com/whisper-sec/whisper-cli/internal/tui"
	"github.com/whisper-sec/whisper-cli/internal/tui/theme"
)

// Version is stamped at build time via -ldflags "-X .../cli.Version=...". The release build
// stamps the real release version so a served binary's `whisper --version` matches the release
// tag exactly. It MUST stay a plain constant-string-initialised var so `-X` can override it.
//
// versionFallback is used only when no ldflag was applied. For a `go install <module>@vX` binary
// we then recover the real version from the embedded build info (the init below), so a
// go-installed CLI reports its module version, not this literal. A plain in-repo `go build` (build
// info version "(devel)") keeps the fallback. One version for the whole product.
//
// In a release's source tree the fallback is that release, so a plain build of a release tag
// reports it, and a tag whose source reports any other version names source that was never
// released under it.
const versionFallback = "0.302.0"

var Version = versionFallback

// init recovers the version for a `go install <module>@vX` binary: if no ldflag was applied
// (Version is still the fallback) and the build carries a real module version, adopt it. Runs
// before any command reads Version. No-op for the ldflag-stamped release builds.
func init() {
	defer func() { client.SetRelease(Version) }()
	if Version != versionFallback {
		return // ldflag-stamped (release build) - honour it verbatim
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if mv := strings.TrimPrefix(bi.Main.Version, "v"); mv != "" && mv != "(devel)" {
			Version = mv
		}
	}
}

// globalFlags are the root-level, inherited flags every subcommand honours.
type globalFlags struct {
	key        string
	bearer     string
	jsonOut    bool
	quiet      bool
	controlURL string
	monitorURL string
	rdapURL    string
	verifyURL  string
	echoURL    string
	consoleURL string
	keyFile    string
	timeout    time.Duration
	noColor    bool
	themeName  string
	// guided-flow selectors: drive bare `whisper` headlessly.
	name   string // --name: name for a created agent
	create bool   // --create: force-create a new agent (with --name)
	agent  string // --agent: select an existing agent (global selector)
}

var g globalFlags

// NewRootCommand builds the `whisper` command tree.
func NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "whisper",
		Short: "Connect your Whisper agent - one guided step",
		Long: "whisper - your agent's front door.\n\n" +
			"An agent IS a routable IPv6 /128: the address is the identity and the auth.\n" +
			"Run `whisper` with no subcommand and it walks you through the whole thing -\n" +
			"sign in, pick or name an agent, and connect. Run a subcommand to script any\n" +
			"single step. Open the full dashboard with `whisper dash`. Every command is\n" +
			"confined to YOUR tenant.",
		Version:       Version,
		SilenceUsage:  true, // a runtime error is ours to render cleanly, not a usage dump
		SilenceErrors: true, // we print errors ourselves (helpful detail, right exit code)
		Args:          cobra.NoArgs,
		// PersistentPreRunE runs for EVERY subcommand (nothing below defines one, and
		// cobra runs only the nearest), so this is the single place the MDM-managed
		// settings from `whisper whale syspolicy` reach the rest of the binary. It is
		// deliberately fail-open: a policy store that cannot be read leaves the built-in
		// defaults in place rather than taking the CLI down with it, and `whale syspolicy
		// list` is where that failure is reported in full.
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			p, _ := resolveSysPolicy(readSysPolicyStore())
			applySysPolicy(p)
			return refuseUnreadGlobalFlags(cmd)
		},
		// Bare `whisper` is THE guided front door: resolve a key (login if none on
		// a TTY), list the agents, branch 0/1/N, then connect+verify. The dashboard moved
		// to `whisper dash` / `whisper monitor` - bare `whisper` never dumps cobra help as
		// the "answer" (no-TTY with too few flags returns a friendly usage error instead).
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runGuided(guidedOptions{
				create: g.create,
				name:   g.name,
				agent:  g.agent,
				quiet:  g.quiet,
				// A run is interactive ONLY when it's a REAL terminal on BOTH ends
				// (mirror the dashboard gate at newDashCmd). `whisper </dev/null` has a
				// char-device stdin but is NOT a TTY pair, so it must take the headless
				// path - never the menu (which would EOF and silently pick agent #1).
				tty: isInteractive() && stdoutIsTTY(),
			}, stdGuidedIO())
		},
	}

	pf := root.PersistentFlags()
	pf.StringVar(&g.key, "key", "", "API key (owner key); overrides env and the key file")
	pf.StringVar(&g.bearer, "bearer", "", "an et_ monitor token (sent as Authorization: Bearer)")
	pf.BoolVar(&g.jsonOut, "json", false, "emit the raw control-plane envelope as JSON (scriptable)")
	pf.BoolVar(&g.quiet, "quiet", false, "print ONLY the load-bearing value (address / connection string); no chrome")
	pf.StringVar(&g.name, "name", "", "the agent of that name, or the name a created agent gets (whisper, run, claude, connect)")
	pf.BoolVar(&g.create, "create", false, "make a new agent called --name instead of using an existing one (whisper, run, claude, connect)")
	pf.StringVar(&g.agent, "agent", "", "select an existing agent by id or /128 (global selector)")
	pf.StringVar(&g.controlURL, "control-url", "", "override the control endpoint (default: the installation's, "+client.DefaultControlURL+" for the public one)")
	pf.StringVar(&g.monitorURL, "monitor-url", "", "override the monitor SSE endpoint")
	pf.StringVar(&g.rdapURL, "rdap-url", "", "override the RDAP endpoint (default: the installation's, "+client.DefaultRDAPURL+" for the public one)")
	pf.StringVar(&g.verifyURL, "verify-url", "", "override the verify-identity endpoint (default: the installation's RDAP host, "+client.DefaultVerifyURL+" for the public one)")
	pf.StringVar(&g.echoURL, "echo-url", "", "override the egress source-IP echo endpoint (default: the installation's, "+client.DefaultEchoURL+" for the public one)")
	pf.StringVar(&g.consoleURL, "console-url", "", "override the console endpoint for device login (default "+client.DefaultConsoleURL+")")
	pf.StringVar(&g.keyFile, "key-file", "", "override the key file (default ~/.config/whisper/key); set "+client.NoKeyFileEnv+"=1 to never read a key file or the keychain")
	pf.DurationVar(&g.timeout, "timeout", 30*time.Second, "per-call timeout")
	pf.BoolVar(&g.noColor, "no-color", false, "disable colour (NO_COLOR env also honoured)")
	pf.StringVar(&g.themeName, "theme", "", "TUI theme: whisper (default) | nord | gruvbox")

	root.AddCommand(
		newListCmd(),
		newAgentCmd(),
		newCreateCmd(),
		newEnrollCmd(),
		newDeviceCmd(),
		newKillCmd(),
		newConnectCmd(),
		newConnectDaemonCmd(),
		newInitCmd(),
		newMCPCmd(),
		newIPCmd(),
		newRunCmd(),
		newClaudeCmd(),
		newContainCmd(),
		newUseCmd(),
		newStatusCmd(),
		newWhoamiCmd(),
		newVersionCmd(),
		newLogsCmd(),
		newQueryCmd(),
		newGraphCmd(),
		newPolicyCmd(),
		newFirewallCmd(),
		newResolverCmd(),
		newDomainCmd(),
		newTokenCmd(),
		newMonitorCmd(),
		newDashCmd(),
		newExploreCmd(),
		newRDAPCmd(),
		newVerifyCmd(),
		newSignCmd(),
		newEncryptCmd(),
		newDecryptCmd(),
		newLedgerCmd(),
		newIdentityCmd(),
		newLoginCmd(),
		newLogoutCmd(),
		newConfigCmd(),
		newWhaleCmd(),
		newRelayCmd(),
		newAlertsCmd(),
		newRulePackCmd(),
		newPanelCmd(),
	)
	// The endpoint half of the surface registers itself through this hook rather than
	// being named here. A build that carries no endpoint half leaves the hook empty
	// and simply has no endpoint commands: nothing is stubbed, and nothing has to be
	// edited out of this file.
	for _, newCmd := range endpointCommands {
		root.AddCommand(newCmd())
	}
	return root
}

// endpointCommands is the endpoint half of the command surface. It is EMPTY unless a
// build supplies one, and ranging over an empty slice is the whole of that behaviour:
// the commands are absent, not stubbed. See the comment at the call site above.
var endpointCommands []func() *cobra.Command

// newDashCmd opens the full-screen dashboard explicitly. Bare `whisper` used to do this;
// it now runs the guided flow, so the dashboard is opt-in via `whisper dash` (alias
// `monitor`). On no TTY it returns a friendly note rather than a hung TUI.
func newDashCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "dash",
		Aliases: []string{"dashboard"},
		Short:   "Open the full-screen dashboard (operator view)",
		Long:    "Open the full-screen Bubble Tea dashboard - the operator view of your fleet.",
		Args:    cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !isInteractive() || !stdoutIsTTY() {
				return usageErr("the dashboard needs a terminal - run `whisper dash` in an interactive shell")
			}
			return runDashboard()
		},
	}
}

// newExploreCmd opens the full-screen dashboard on the EXPLORE tab: the graph-explorer
// DECK, optionally landed straight on a node (host / IPv4 / IPv6 / email / AS#, parsed
// liberally). Keyed runs walk the live whisper.security graph; keyless runs show the
// fixture demo and say so.
func newExploreCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "explore [node]",
		Short: "Explore the whisper.security graph from a node (TUI)",
		Long: "Open the graph explorer: stand on a node and walk the whisper.security graph\n" +
			"around it (TRAIL | FOCUS | EDGES | NEIGHBORS), with the intelligence catalog one\n" +
			"keystroke away. With an API key the deck is live; without one it is a demo.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractive() || !stdoutIsTTY() {
				return usageErr("the explorer needs a terminal: run `whisper explore` in an interactive shell")
			}
			c, _ := resolveClient(false, true)
			node := ""
			if len(args) == 1 {
				node = args[0]
			}
			opts := tui.Options{
				Client:         c,
				Tenant:         bestEffortTenant(c),
				Node:           "ns",
				ThemeName:      theme.ParseName(g.themeName),
				NoColor:        theme.ColorDisabled(g.noColor),
				Light:          theme.LightBackground(),
				StartOnExplore: true,
				StartNode:      node,
				Version:        Version,
			}
			return tui.Run(opts)
		},
	}
}

// Execute runs the root command and maps the result to a process exit code:
//
//	0 success
//	1 a control-plane / runtime failure (ok:false, transport, bad args we surfaced)
//	2 a usage error (unknown flag/subcommand - Cobra's own)
//	3+ a VERDICT a command was asked to gate on (see alertsExitGate): the command ran
//	   perfectly and the answer is the exit code. Kept distinct from 1 so a script can
//	   tell "the gate tripped" from "we could not tell", which are different decisions.
func Execute() int {
	migrateLegacyConfigDir()
	root := NewRootCommand()
	err := root.Execute()
	whaleFleetNames.end() // whatever the command held, its name routes end with it
	if err == nil {
		return 0
	}
	// A usage error (unknown command/flag) is exit 2; a command that asked for a specific
	// verdict code gets it; everything else is 1.
	code := 1
	if isUsageError(err) {
		code = 2
	}
	if want, ok := exitCodeOf(err); ok {
		code = want
	}
	fmt.Fprintf(os.Stderr, "whisper: %s\n", terminalSafe(friendly(err)))
	return code
}

// terminalSafe is the last thing every error line passes before it reaches a terminal. Much of
// it is the control plane's own sentence printed as it came, and JSON can carry a real ESC, so a
// reply could otherwise move the cursor, retitle the window, plant a hyperlink or reorder the
// text with a bidi override. Newlines and tabs stay (multi-line guidance is ours); every other
// control or format character becomes a space.
func terminalSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

// migrateLegacyConfigDir moves the pre-2026-08 state directory ~/.config/whisper-ns to its
// brand-correct home ~/.config/whisper, once, when the new path does not exist yet. This keeps
// existing identities, keys, agents and sessions working across the rename. Fail-soft: any
// error is ignored, and the resolvers simply create the new directory fresh.
func migrateLegacyConfigDir() {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return
	}
	newDir := filepath.Join(home, ".config", "whisper")
	if _, err := os.Lstat(newDir); err == nil {
		return // already migrated (or a fresh install); leave it be
	}
	oldDir := filepath.Join(home, ".config", "whisper-ns")
	if fi, err := os.Lstat(oldDir); err != nil || !fi.IsDir() {
		return // nothing to migrate (a link is not the old directory, and is left alone)
	}
	_ = secfile.Rename(oldDir, newDir) // best-effort atomic move; as root it follows no user link
}

// resolveClient resolves the credential via the key ladder and builds a Client. needKey
// controls whether a missing key is a hard error here (writes/reads) or tolerated
// (e.g. rdap, which is public). promptOK enables the interactive prompt as the last
// rung (only for an interactive run; the scriptable path passes false).
func resolveClient(needKey, promptOK bool) (*client.Client, error) {
	return resolveClientFrom(needKey, promptOK, g.keyFile)
}

// resolveClientFrom is resolveClient with the key file named, for the one caller that
// binds with a key file other than this account's own: a sudo enroll whose root context
// has no key yet, using the invoking user's.
func resolveClientFrom(needKey, promptOK bool, keyFile string) (*client.Client, error) {
	opts := client.KeyLadderOptions{
		FlagKey:       g.key,
		FlagBearer:    g.bearer,
		KeyFile:       keyFile,
		AllowEnv:      true,
		AllowFile:     true,
		AllowKeychain: true,
	}
	if keyLadderPromptAllowed(promptOK, isInteractive()) {
		opts.Prompt = promptForKey
	}
	cred, err := client.ResolveCredential(opts)
	var kcErr *client.KeychainError
	switch {
	case err == nil:
	case !needKey && errors.As(err, &kcErr):
		// A keyless command does not need the key, so a keychain it cannot read (locked over
		// SSH, say) is a note, never a failure: the keyless half always answers.
		fmt.Fprintf(os.Stderr, "whisper: %v; carrying on without a key\n", err)
		cred = client.Credential{Source: client.SourceNone}
	default:
		return nil, err
	}
	if needKey && cred.IsZero() {
		return nil, noKeyProblem()
	}
	return client.New(client.Config{
		ControlURL: g.controlURL,
		MonitorURL: g.monitorURL,
		RDAPURL:    g.rdapURL,
		VerifyURL:  g.verifyURL,
		EchoURL:    g.echoURL,
		Cred:       cred,
		Timeout:    g.timeout,
	}), nil
}

// noKeyProblem is the error a command that needs a key returns when the ladder found none.
// With WHISPER_NO_KEY_FILE set it says so in one line rather than suggesting a login whose
// key file would not be read.
func noKeyProblem() *client.ProblemError {
	if client.KeyFileDisabled() {
		return &client.ProblemError{Status: 401, Title: "no key", Detail: client.NoKeyFileDetail}
	}
	return &client.ProblemError{Status: 401, Title: "no key",
		Detail: "no API key - run 'whisper login', set WHISPER_API_KEY, or pass --key " +
			"(" + keyAdvice() + ")"}
}

// keyLadderPromptAllowed decides whether the last rung of the key ladder - asking the
// person at the keyboard - may run. It is a predicate rather than an inline condition so
// the policy half of it can be asserted directly: interactivity depends on the real
// stdin, which a test cannot forge.
//
// The prompt is an interactive sign-in, so it is one of the three places
// AllowInteractiveLogin is honoured (the others are `whisper login` and the guided front
// door). On a managed host whose key the administrator provisions, prompting for one
// would be asking the wrong question.
func keyLadderPromptAllowed(promptOK, interactive bool) bool {
	return promptOK && interactive && interactiveLoginAllowed()
}

// ctx returns a context bounded by the global timeout (for non-streaming calls). It reads
// the package globals, so a goroutine that outlives its command must not call it: read
// callTimeout() once when the goroutine starts instead.
func ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), callTimeout())
}

// runDashboard resolves the credential (prompting as the last rung, since this only
// runs on a terminal) and launches the full-screen TUI. A missing key is NOT a hard
// error here - the dashboard opens and shows a clear "no key" state with guidance,
// matching the motto (min resistance, never an opaque failure).
func runDashboard() error {
	c, _ := resolveClient(false, true) // promptOK: the last ladder rung on a TTY
	tenant := bestEffortTenant(c)
	opts := tui.Options{
		Client:    c,
		Tenant:    tenant,
		Node:      "ns",
		ThemeName: theme.ParseName(g.themeName),
		NoColor:   theme.ColorDisabled(g.noColor),
		Light:     theme.LightBackground(),
		Version:   Version,
	}
	return tui.Run(opts)
}

// runMonitorDashboard opens the full-screen TUI on the merged AGENTS dashboard,
// optionally with the live monitor already pinned to one agent's /128 (the SSE narrow
// is by address). Used by `whisper monitor` on a terminal with no --follow.
func runMonitorDashboard(agentAddr string) error {
	c, _ := resolveClient(false, true)
	opts := tui.Options{
		Client:     c,
		Tenant:     bestEffortTenant(c),
		Node:       "ns",
		ThemeName:  theme.ParseName(g.themeName),
		NoColor:    theme.ColorDisabled(g.noColor),
		Light:      theme.LightBackground(),
		StartAgent: agentAddr,
		StartOnMon: true,
		Version:    Version,
	}
	return tui.Run(opts)
}

// bestEffortTenant tries to surface the opaque tenant handle for the header via a quick
// op:list, asking the plane for the CALLER'S own handle by name rather than deriving one
// from a row. It is purely cosmetic: any error yields an empty handle and the header shows
// "-" (fail-open, never blocks the dashboard from opening).
func bestEffortTenant(c *client.Client) string {
	if c == nil || c.Credential().IsZero() {
		return ""
	}
	cx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	// The header says "tenant", so it shows the CALLER'S handle, asked for by name.
	// It used to show the first agent's, derived off that agent's fqdn, which is a different
	// handle whenever the caller holds registered agents, the same substitution whoami
	// made, in a place a reader is even less likely to question it.
	own, _, err := callerTenant(cx, c)
	if err != nil {
		return "" // cosmetic: the header shows "-", never a handle we could not confirm
	}
	return own
}

// globalFlagReaders names, by command path, the commands that read the global --create, --name
// and --agent; a subcommand inherits its parent's entry. Every other command refuses them
// (refuseUnreadGlobalFlags): a flag cobra accepts and the command never reads is a silent
// surprise, and `whisper run --create --name X` connecting an existing agent instead of making X
// was exactly that. A command whose OWN --agent or --name shadows the global one reads its own and
// needs no entry here. TestGlobalFlagReadersAreRealCommands keeps the paths honest.
var globalFlagReaders = map[string][]string{
	"whisper":         {"create", "name", "agent"}, // the guided front door
	"whisper run":     {"create", "name"},
	"whisper claude":  {"create", "name"},
	"whisper connect": {"create"},
	"whisper policy":  {"agent"}, // the per-device policy plane
	// The endpoint half adds its own readers where it registers its commands, so this map never
	// names a command the public client does not have.
}

// readsGlobalFlag reports whether cmd, or the nearest parent with an entry, reads the global flag.
// The root's entry belongs to bare `whisper` alone: every command descends from it.
func readsGlobalFlag(cmd *cobra.Command, flag string) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if c.HasParent() || c == cmd {
			if names, ok := globalFlagReaders[c.CommandPath()]; ok {
				for _, n := range names {
					if n == flag {
						return true
					}
				}
				return false
			}
		}
	}
	return false
}

// refuseUnreadGlobalFlags refuses --create, --name or --agent on a command that would ignore it.
// Only the root's own persistent flag is checked: a command that defines its own flag of the same
// name reads that one.
func refuseUnreadGlobalFlags(cmd *cobra.Command) error {
	root := cmd.Root()
	for _, flag := range []string{"create", "name", "agent"} {
		global := root.PersistentFlags().Lookup(flag)
		f := cmd.Flags().Lookup(flag)
		if global == nil || f != global || !f.Changed || readsGlobalFlag(cmd, flag) {
			continue
		}
		return usageErr("`%s` does not use --%s, so it was refused rather than ignored. "+
			"--create and --name choose or make the agent for `whisper`, `whisper run`, `whisper claude` and `whisper connect`; "+
			"--agent selects one wherever a command lists it in --help", cmd.CommandPath(), flag)
	}
	return nil
}
