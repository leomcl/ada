package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/leomcl/ada/internal/sandbox"
)

func defaultShellCommand(harness string, command ...string) []string {
	if len(command) > 0 {
		return command
	}
	if harness != "" {
		return []string{harness}
	}
	return []string{"bash"}
}

func kubectlExecArgs(namespace, podName, harness string, tty bool, command ...string) []string {
	execFlag := "-i"
	if tty {
		execFlag = "-it"
	}
	args := []string{"exec", execFlag}
	if namespace != "" {
		args = append(args, "-n", namespace)
	}
	args = append(args, podName, "-c", "sandbox", "--")
	return append(args, defaultShellCommand(harness, command...)...)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func connectTTY(ctx context.Context, namespace, podName, harness string, command ...string) error {
	args := kubectlExecArgs(namespace, podName, harness, isTerminal(os.Stdin), command...)
	cmd := exec.CommandContext(ctx, "kubectl", args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("kubectl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

const (
	rexConnectTimeout     = 45 * time.Second
	rexHostCommandTimeout = 5 * time.Second
	rexServePort          = "7297"
	macOSTailscaleAppBin  = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
	rexExitPromptScript   = `"$1"; printf '\nSession exited. Tear down cloud sandbox now? [Y/n]: '; if IFS= read -r ans; then case "$ans" in ""|y|Y|yes|YES) ada-down && exit 0 ;; esac; fi; exec bash`
)

func rexSessionCommand(harness string) []string {
	if harness == "" {
		return []string{"bash"}
	}
	return []string{"sh", "-c", rexExitPromptScript, "_", harness}
}

func findTailscaleBin() (string, bool) {
	if path, err := exec.LookPath("tailscale"); err == nil {
		return path, true
	}
	if runtime.GOOS == "darwin" {
		if path, err := exec.LookPath(macOSTailscaleAppBin); err == nil {
			return path, true
		}
	}
	return "", false
}

func detectTailscaleMagicDNSSuffix(ctx context.Context) string {
	bin, ok := findTailscaleBin()
	if !ok {
		return ""
	}
	return tailscaleMagicDNSSuffixWithBin(ctx, bin)
}

func trimMagicDNSSuffix(s string) string {
	return strings.Trim(s, ". \t\r\n")
}

func tailscaleMagicDNSSuffixWithBin(ctx context.Context, tailscaleBin string) string {
	cmdCtx, cancel := context.WithTimeout(ctx, rexHostCommandTimeout)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, tailscaleBin, "status", "--json").Output()
	if err != nil {
		return ""
	}
	var status struct {
		MagicDNSSuffix string `json:"MagicDNSSuffix"`
	}
	if err := json.Unmarshal(out, &status); err != nil {
		return ""
	}
	return trimMagicDNSSuffix(status.MagicDNSSuffix)
}

func rexHostEndpoint(sandboxName, magicDNSSuffix string) string {
	host := sandboxName
	if suffix := trimMagicDNSSuffix(magicDNSSuffix); suffix != "" {
		host = sandboxName + "." + suffix
	}
	return "http://" + host + ":" + rexServePort
}

func addRexHost(ctx context.Context, rexBin, sandboxName, endpoint string, stderr io.Writer) {
	shortEndpoint := rexHostEndpoint(sandboxName, "")
	if endpoint == "" {
		endpoint = shortEndpoint
	}
	cmdCtx, cancel := context.WithTimeout(ctx, rexHostCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, rexBin, "--autostart=false", "hosts", "add", sandboxName, endpoint, "--icon", "cloud")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return
	}
	msg := strings.TrimSpace(string(out))
	if strings.Contains(strings.ToLower(msg), "already") {
		if endpoint == shortEndpoint {
			return
		}
		editCtx, editCancel := context.WithTimeout(ctx, rexHostCommandTimeout)
		defer editCancel()
		editOut, editErr := exec.CommandContext(editCtx, rexBin, "--autostart=false", "hosts", "edit", sandboxName, "--endpoint", endpoint, "--icon", "cloud").CombinedOutput()
		if editErr == nil {
			return
		}
		if stderr != nil {
			editMsg := strings.TrimSpace(string(editOut))
			if editMsg != "" {
				fmt.Fprintf(stderr, "warning: rex hosts edit %s failed: %s\n", sandboxName, editMsg)
			} else {
				fmt.Fprintf(stderr, "warning: rex hosts edit %s failed: %v\n", sandboxName, editErr)
			}
		}
		return
	}
	if stderr != nil {
		if msg != "" {
			fmt.Fprintf(stderr, "warning: rex hosts add %s failed: %s\n", sandboxName, msg)
		} else {
			fmt.Fprintf(stderr, "warning: rex hosts add %s failed: %v\n", sandboxName, err)
		}
	}
}

func removeRexHost(ctx context.Context, sandboxName string, stderr io.Writer) {
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		return
	}
	removeRexHostWithBin(ctx, rexBin, sandboxName, stderr)
}

func removeRexHostWithBin(ctx context.Context, rexBin, sandboxName string, stderr io.Writer) {
	cmdCtx, cancel := context.WithTimeout(ctx, rexHostCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, rexBin, "--autostart=false", "hosts", "remove", sandboxName)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return
	}
	msg := strings.TrimSpace(string(out))
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "not found") ||
		strings.Contains(lower, "no such host") ||
		strings.Contains(lower, "unknown host") ||
		strings.Contains(lower, "no host has that label") {
		return
	}
	if stderr != nil {
		if msg != "" {
			fmt.Fprintf(stderr, "warning: rex hosts remove %s failed: %s\n", sandboxName, msg)
		} else {
			fmt.Fprintf(stderr, "warning: rex hosts remove %s failed: %v\n", sandboxName, err)
		}
	}
}

func connectRex(ctx context.Context, namespace, podName, sandboxName, harness string) error {
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		fmt.Fprintln(os.Stderr, "rex not found in PATH; falling back to kubectl exec")
		return connectTTY(ctx, namespace, podName, harness)
	}

	endpoint := rexHostEndpoint(sandboxName, detectTailscaleMagicDNSSuffix(ctx))
	addRexHost(ctx, rexBin, sandboxName, endpoint, os.Stderr)

	var (
		listOut []byte
		lastErr error
	)
	pollErr := wait.PollUntilContextTimeout(ctx, time.Second, rexConnectTimeout, true, func(ctx context.Context) (bool, error) {
		listCmd := exec.CommandContext(ctx, rexBin, "--autostart=false", "--timeout=3s", "-S", sandboxName, "ls", "--json")
		out, err := listCmd.Output()
		if err != nil {
			lastErr = err
			return false, nil
		}
		listOut = out
		return true, nil
	})
	if pollErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Fprintf(os.Stderr, "rex server on %s not reachable (%v); falling back to kubectl exec\n", sandboxName, lastErr)
		return connectTTY(ctx, namespace, podName, harness)
	}

	if rexSessionsEmpty(listOut) {
		newArgs := []string{"--autostart=false", "-S", sandboxName, "new", "ada", "-c", "/workspace", "--"}
		newArgs = append(newArgs, rexSessionCommand(harness)...)
		newCmd := exec.CommandContext(ctx, rexBin, newArgs...)
		newCmd.Stdout = os.Stdout
		newCmd.Stderr = os.Stderr
		if err := newCmd.Run(); err != nil {
			return fmt.Errorf("create rex session on %s: %w", sandboxName, err)
		}
	}

	fmt.Printf("rex ready on %s (%s, run: rex -S %s ls)\n", sandboxName, endpoint, sandboxName)
	return nil
}

func rexSessionsEmpty(raw []byte) bool {
	var resp struct {
		Sessions []any `json:"sessions"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return false
	}
	return resp.Sessions != nil && len(resp.Sessions) == 0
}

type sandboxTeardownClient interface {
	Get(ctx context.Context, namespace, name string) (*sandbox.Sandbox, error)
	Delete(ctx context.Context, namespace, name string) error
}

func handleInteractiveExit(
	ctx context.Context,
	client sandboxTeardownClient,
	namespace, sandboxName string,
	connectErr error,
	in io.Reader,
	out io.Writer,
) error {
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()

	sb, err := client.Get(checkCtx, namespace, sandboxName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			fmt.Fprintf(out, "Sandbox %s is already torn down.\n", sandboxName)
			return nil
		}
		if connectErr != nil {
			return connectErr
		}
		return err
	}
	if sb != nil && sb.DeletionTimestamp != nil {
		fmt.Fprintf(out, "Sandbox %s is already tearing down.\n", sandboxName)
		return nil
	}

	fmt.Fprintf(out, "Session exited on %s. Tear down cloud sandbox now? [Y/n]: ", sandboxName)
	reader := bufio.NewReader(in)
	line, readErr := reader.ReadString('\n')
	if readErr != nil && (!errors.Is(readErr, io.EOF) || line == "") {
		if errors.Is(readErr, io.EOF) {
			fmt.Fprintf(out, "\nSandbox %s left running. Run: ada down %s\n", sandboxName, sandboxName)
			return connectErr
		}
		if connectErr != nil {
			return connectErr
		}
		return fmt.Errorf("read teardown response: %w", readErr)
	}

	answer := strings.ToLower(strings.TrimSpace(line))
	if answer == "" || answer == "y" || answer == "yes" {
		delCtx, delCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer delCancel()
		if err := client.Delete(delCtx, namespace, sandboxName); err != nil {
			if apierrors.IsNotFound(err) {
				fmt.Fprintf(out, "Sandbox %s is already torn down.\n", sandboxName)
				return nil
			}
			if connectErr != nil {
				return connectErr
			}
			return err
		}
		fmt.Fprintf(out, "Deleted sandbox %s.\n", sandboxName)
		return connectErr
	}

	fmt.Fprintf(out, "Sandbox %s left running. Run: ada down %s\n", sandboxName, sandboxName)
	return connectErr
}
