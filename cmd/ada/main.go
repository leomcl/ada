package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/leomcl/ada/internal/sandbox"
	"github.com/leomcl/ada/internal/token"
)

const (
	tokenUsage = "usage: ada token <owner/repo> [--ttl 12h] [--jti <sandbox-name>]  (key from ADA_SIGNING_KEY)"
	upUsage    = "usage: ada up [owner/repo] [--name <name>] [--branch <branch>] [--no-wip] [--no-exit-prompt] [--access rex|tty|headless] [--harness opencode|claude|agy|\"\"] [--image <image>] [--namespace <ns>] [--system-namespace <ns>] [--gateway <url>] [--runtime-class <name>] [--cpu 2] [--memory 4Gi] [--ephemeral-storage 9Gi] [--spot] [--ttl 12h] [--tailscale-authkey <key>] [--wait=true] [--no-connect]"
	lsUsage    = "usage: ada ls [--namespace <ns>]"
	downUsage  = "usage: ada down <name> [--namespace <ns>]"
	sshUsage   = "usage: ada ssh <name> [--namespace <ns>] [-- command...]  (runs kubectl exec)"
	rexUsage   = "usage: ada rex <name> [--namespace <ns>]"
)

type usageError struct{ msg string }

func (e usageError) Error() string {
	return e.msg
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(os.Args) < 2 {
		printRootUsage(os.Stderr)
		os.Exit(2)
	}

	subcmd := os.Args[1]
	if subcmd == "-h" || subcmd == "--help" || subcmd == "help" {
		printRootUsage(os.Stdout)
		return
	}

	var err error
	switch subcmd {
	case "install":
		err = runInstall(ctx, os.Args[2:])
	case "uninstall":
		err = runUninstall(ctx, os.Args[2:])
	case "login":
		err = runLogin(ctx, os.Args[2:])
	case "doctor":
		err = runDoctor(ctx, os.Args[2:])
	case "version":
		err = runVersion(os.Args[2:])
	case "up":
		err = runUp(ctx, os.Args[2:])
	case "ls":
		err = runList(ctx, os.Args[2:])
	case "down":
		err = runDown(ctx, os.Args[2:])
	case "ssh":
		err = runSSH(ctx, os.Args[2:])
	case "rex":
		err = runRex(ctx, os.Args[2:])
	case "token":
		err = runToken(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", subcmd)
		printRootUsage(os.Stderr)
		os.Exit(2)
	}

	if err != nil {
		var uerr usageError
		if errors.As(err, &uerr) {
			if uerr.msg != "" {
				fmt.Fprintln(os.Stderr, uerr.msg)
			}
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "ada %s: %v\n", subcmd, err)
		os.Exit(1)
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: ada <command> [args]")
	fmt.Fprintln(w, "commands: install, uninstall, login, doctor, version, up, ls, down, ssh, rex, token")
}

type upOptions struct {
	Wait         bool
	NoConnect    bool
	NoWIP        bool
	NoExitPrompt bool
}

func newUpFlags(cfg *sandbox.Config) (*flag.FlagSet, *upOptions) {
	opts := &upOptions{}
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.StringVar(&cfg.SandboxName, "name", cfg.SandboxName, "sandbox name (default: generated)")
	fs.StringVar(&cfg.Branch, "branch", cfg.Branch, "git branch to check out in sandbox")
	fs.StringVar(&cfg.Access, "access", cfg.Access, "access mode: rex, tty, or headless")
	fs.StringVar(&cfg.Harness, "harness", cfg.Harness, "coding harness: opencode, claude, agy, or empty")
	fs.StringVar(&cfg.Image, "image", cfg.Image, "sandbox container image")
	fs.StringVar(&cfg.Namespace, "namespace", cfg.Namespace, "workload namespace")
	fs.StringVar(&cfg.SystemNamespace, "system-namespace", cfg.SystemNamespace, "ada-gateway deployment namespace (empty to skip waking)")
	fs.StringVar(&cfg.GatewayURL, "gateway", cfg.GatewayURL, "ada-gateway base URL")
	fs.StringVar(&cfg.RuntimeClass, "runtime-class", cfg.RuntimeClass, "Kubernetes RuntimeClassName (empty for none)")
	fs.StringVar(&cfg.CPU, "cpu", cfg.CPU, "container CPU request and limit")
	fs.StringVar(&cfg.Memory, "memory", cfg.Memory, "container memory request and limit")
	fs.StringVar(&cfg.EphemeralStorage, "ephemeral-storage", cfg.EphemeralStorage, "container ephemeral-storage request and limit")
	fs.BoolVar(&cfg.Spot, "spot", cfg.Spot, "schedule sandbox on GKE Spot capacity")
	fs.DurationVar(&cfg.TTL.Duration, "ttl", cfg.TTL.Duration, "sandbox and token lifetime")
	fs.StringVar(&cfg.TailscaleAuthKey, "tailscale-authkey", os.Getenv("TS_AUTHKEY"), "Tailscale auth key")
	fs.BoolVar(&opts.Wait, "wait", true, "wait for sandbox readiness")
	fs.BoolVar(&opts.NoConnect, "no-connect", false, "do not attach after creation")
	fs.BoolVar(&opts.NoWIP, "no-wip", false, "skip pushing uncommitted or unpushed local changes as a WIP snapshot")
	fs.BoolVar(&opts.NoExitPrompt, "no-exit-prompt", false, "do not prompt to tear down sandbox after interactive session exits")
	return fs, opts
}

func runUp(ctx context.Context, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	fs, opts := newUpFlags(&cfg)
	pos, err := parseFlags(fs, args, upUsage)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usageError{upUsage}
	}
	if len(pos) == 1 {
		cfg.Repo = pos[0]
	}

	localGit, err := detectLocalGitContext(ctx, ".")
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Repo) == "" && localGit != nil && localGit.Repo != "" {
		cfg.Repo = localGit.Repo
	}
	if strings.TrimSpace(cfg.Repo) == "" {
		return usageError{"ada up: repo is required via argument, ada.yaml, or local git origin\n" + upUsage}
	}

	explicitBranch := strings.TrimSpace(cfg.Branch)
	matchingLocalGit := localGit != nil && localGit.matchesRepo(cfg.Repo)
	var localWIP wipStatus
	if matchingLocalGit {
		if cfg.GitAuthorName == "" {
			cfg.GitAuthorName = localGit.AuthorName
		}
		if cfg.GitAuthorEmail == "" {
			cfg.GitAuthorEmail = localGit.AuthorEmail
		}
		if !opts.NoWIP && (explicitBranch == "" || explicitBranch == localGit.Branch) {
			localWIP, err = detectWIPStatus(ctx, localGit.TopLevel, localGit.Branch)
			if err != nil {
				return err
			}
		}
		if explicitBranch == "" && localGit.Branch != "" && (localWIP.needsSnapshot() || remoteBranchExists(ctx, localGit.TopLevel, localGit.Branch)) {
			cfg.Branch = localGit.Branch
		}
	}

	cfg.SandboxName = strings.TrimSpace(cfg.SandboxName)
	explicitSandboxName := cfg.SandboxName != ""
	if !explicitSandboxName {
		cfg.SandboxName, err = sandbox.GenerateName(cfg.Repo)
		if err != nil {
			return err
		}
	}

	if err := cfg.Validate(); err != nil {
		return err
	}

	client, err := sandbox.NewClient()
	if err != nil {
		return err
	}

	if explicitSandboxName {
		_, getErr := client.Get(ctx, cfg.Namespace, cfg.SandboxName)
		if getErr == nil {
			return sandboxAlreadyExistsError(cfg.Namespace, cfg.SandboxName)
		}
		if !apierrors.IsNotFound(getErr) {
			return fmt.Errorf("check existing sandbox %s/%s: %w", cfg.Namespace, cfg.SandboxName, getErr)
		}
	}

	if cfg.Access == "rex" && strings.TrimSpace(cfg.TailscaleAuthKey) == "" && strings.TrimSpace(cfg.SystemNamespace) != "" {
		hasOAuth, oauthErr := client.HasTailscaleOAuth(ctx, cfg.SystemNamespace)
		if oauthErr != nil && !apierrors.IsForbidden(oauthErr) {
			return fmt.Errorf("check tailscale OAuth credentials in %s: %w", cfg.SystemNamespace, oauthErr)
		}
		if oauthErr == nil && !hasOAuth {
			return fmt.Errorf("tailscale credentials required for --access rex: run `ada login --tailscale` or pass --tailscale-authkey / TS_AUTHKEY")
		}
	}

	initialSpinnerMsg := fmt.Sprintf("Starting cloud sandbox %s...", cfg.SandboxName)
	if localWIP.needsSnapshot() {
		if localWIP.Dirty {
			untracked, err := listUntrackedFiles(ctx, localGit.TopLevel)
			if err != nil {
				return err
			}
			if notice := formatUntrackedNotice(untracked); notice != "" {
				fmt.Fprintln(os.Stderr, notice)
			}
		}
		initialSpinnerMsg = fmt.Sprintf("Pushing local WIP snapshot for %s...", cfg.SandboxName)
	}

	sandboxCreated := false
	defer func() {
		if !sandboxCreated && cfg.WIPRef != "" && localGit != nil {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			_ = deleteRemoteRef(cleanupCtx, localGit.TopLevel, cfg.WIPRef)
		}
	}()

	sp := startSpinner(os.Stderr, initialSpinnerMsg)
	defer sp.Stop()

	if localWIP.needsSnapshot() {
		wipRef, err := pushWIPSnapshot(ctx, localGit.TopLevel, cfg.SandboxName, localWIP.Dirty)
		if err != nil {
			return err
		}
		cfg.WIPRef = wipRef
		sp.Update(fmt.Sprintf("Starting cloud sandbox %s...", cfg.SandboxName))
	}

	if err := client.EnsureGatewayRunning(ctx, cfg.SystemNamespace); err != nil {
		return err
	}

	sb, err := client.Create(ctx, cfg)
	if err != nil {
		if errors.Is(err, sandbox.ErrSandboxAlreadyExists) {
			return sandboxAlreadyExistsError(cfg.Namespace, cfg.SandboxName)
		}
		return err
	}
	sandboxCreated = true

	if !opts.Wait {
		sp.Stop()
		fmt.Printf("created sandbox %s in %s (repo=%s access=%s)\n", sb.Name, sb.Namespace, sandbox.Repo(sb), cfg.Access)
		return nil
	}

	sp.Update(fmt.Sprintf("Waiting for sandbox %s readiness...", sb.Name))
	waitCtx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	readySandbox, err := client.WaitReady(waitCtx, sb.Namespace, sb.Name)
	cancel()
	if err != nil {
		return err
	}
	sp.Stop()

	if opts.NoConnect {
		fmt.Printf("sandbox %s is ready in %s (repo=%s access=%s)\n", readySandbox.Name, readySandbox.Namespace, sandbox.Repo(readySandbox), cfg.Access)
		return nil
	}

	switch cfg.Access {
	case "tty":
		connectErr := connectTTY(ctx, readySandbox.Namespace, sandbox.PodName(readySandbox), cfg.Harness)
		if isTerminal(os.Stdin) && !opts.NoExitPrompt {
			return handleInteractiveExit(ctx, client, readySandbox.Namespace, readySandbox.Name, connectErr, os.Stdin, os.Stderr)
		}
		return connectErr
	case "rex":
		return connectRex(ctx, readySandbox.Namespace, sandbox.PodName(readySandbox), readySandbox.Name, cfg.Harness, opts.NoExitPrompt)
	default:
		fmt.Printf("sandbox %s is ready in %s (repo=%s access=%s)\n", readySandbox.Name, readySandbox.Namespace, sandbox.Repo(readySandbox), cfg.Access)
		return nil
	}
}

func runList(ctx context.Context, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	namespace := fs.String("namespace", cfg.Namespace, "workload namespace")
	pos, err := parseFlags(fs, args, lsUsage)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{lsUsage}
	}

	client, err := sandbox.NewClient()
	if err != nil {
		return err
	}

	items, err := client.List(ctx, *namespace)
	if err != nil {
		return err
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tREPO\tACCESS\tHARNESS\tSPOT\tREADY\tAGE")
	now := time.Now()
	for _, item := range items {
		harness := item.Harness
		if harness == "" {
			harness = "-"
		}
		ready := item.Ready
		if item.Ready == "False" && item.Reason != "" {
			ready = fmt.Sprintf("False (%s)", item.Reason)
		}
		age := "-"
		if !item.CreatedAt.IsZero() {
			age = formatAge(now.Sub(item.CreatedAt))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%t\t%s\t%s\n", item.Name, item.Repo, item.Access, harness, item.Spot, ready, age)
	}
	_ = tw.Flush()
	return nil
}

func resolveSandbox(ctx context.Context, cmdName string, args []string, usage string) (*sandbox.Client, *sandbox.Sandbox, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, nil, err
	}

	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	namespace := fs.String("namespace", cfg.Namespace, "workload namespace")
	pos, err := parseFlags(fs, args, usage)
	if err != nil {
		return nil, nil, err
	}
	if len(pos) != 1 {
		return nil, nil, usageError{usage}
	}
	client, err := sandbox.NewClient()
	if err != nil {
		return nil, nil, err
	}
	sb, err := client.Get(ctx, *namespace, pos[0])
	if err != nil {
		return nil, nil, err
	}
	return client, sb, nil
}

func runDown(ctx context.Context, args []string) error {
	client, sb, err := resolveSandbox(ctx, "down", args, downUsage)
	if err != nil {
		return err
	}
	if err := client.Delete(ctx, sb.Namespace, sb.Name); err != nil {
		return err
	}
	if sandbox.Access(sb) == "rex" {
		removeRexHost(ctx, sb.Name, os.Stderr)
	}
	fmt.Printf("deleted sandbox %s\n", sb.Name)
	return nil
}

func runSSH(ctx context.Context, args []string) error {
	beforeDash, command := splitDoubleDash(args)
	_, sb, err := resolveSandbox(ctx, "ssh", beforeDash, sshUsage)
	if err != nil {
		return err
	}
	return connectTTY(ctx, sb.Namespace, sandbox.PodName(sb), sandbox.Harness(sb), command...)
}

func runRex(ctx context.Context, args []string) error {
	_, sb, err := resolveSandbox(ctx, "rex", args, rexUsage)
	if err != nil {
		return err
	}
	return connectRex(ctx, sb.Namespace, sandbox.PodName(sb), sb.Name, sandbox.Harness(sb), false)
}

func sandboxAlreadyExistsError(namespace, sandboxName string) error {
	return fmt.Errorf("sandbox %q already exists in %s (run: ada rex %s, ada ssh %s, or ada down %s)", sandboxName, namespace, sandboxName, sandboxName, sandboxName)
}

func runToken(args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	jti := fs.String("jti", "", "sandbox name the token is bound to (default: random)")
	ttl := fs.Duration("ttl", sandbox.Defaults().TTL.Duration, "token lifetime")
	pos, err := parseFlags(fs, args, tokenUsage)
	if err != nil {
		return err
	}
	if len(pos) != 1 || !sandbox.ValidRepo(pos[0]) {
		return usageError{tokenUsage}
	}
	repo := pos[0]

	signingKey, err := token.ParseSigningKey([]byte(os.Getenv("ADA_SIGNING_KEY")))
	if err != nil {
		return fmt.Errorf("ADA_SIGNING_KEY: %w", err)
	}

	tokenID := *jti
	if tokenID == "" {
		tokenID, err = sandbox.GenerateName("local")
		if err != nil {
			return err
		}
	}

	now := time.Now()
	tok, err := token.MintSandboxToken(token.SandboxTokenClaims{
		JTI:       tokenID,
		Repo:      repo,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(*ttl).Unix(),
	}, signingKey)
	if err != nil {
		return fmt.Errorf("mint token: %w", err)
	}
	fmt.Println(tok)
	return nil
}

func parseFlags(fs *flag.FlagSet, args []string, usage string) ([]string, error) {
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}

	var pos []string
	rest := args
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return nil, usageError{}
		}
		if fs.NArg() == 0 {
			break
		}
		consumed := len(rest) - fs.NArg()
		if consumed > 0 && rest[consumed-1] == "--" {
			pos = append(pos, fs.Args()...)
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	return pos, nil
}

func splitDoubleDash(args []string) ([]string, []string) {
	for i, arg := range args {
		if arg == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func formatAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}
