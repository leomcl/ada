package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/leomcl/ada/internal/sandbox"
)

type localGitContext struct {
	TopLevel    string
	OriginURL   string
	Repo        string
	Branch      string
	AuthorName  string
	AuthorEmail string
}

type wipStatus struct {
	Dirty    bool
	Unpushed bool
}

func (s wipStatus) needsSnapshot() bool {
	return s.Dirty || s.Unpushed
}

func (c *localGitContext) matchesRepo(targetRepo string) bool {
	if c == nil || c.Repo == "" {
		return false
	}
	return strings.EqualFold(normalizeRepoName(c.Repo), normalizeRepoName(targetRepo))
}

func normalizeRepoName(raw string) string {
	return strings.TrimSuffix(strings.TrimSpace(raw), ".git")
}

func parseGitHubRepo(rawURL string) (string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", false
	}

	var host, path string
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", false
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "ssh":
		default:
			return "", false
		}
		host = u.Hostname()
		path = u.Path
	} else {
		beforeColon, afterColon, ok := strings.Cut(trimmed, ":")
		if !ok || strings.Contains(beforeColon, "/") {
			return "", false
		}
		if _, afterAt, hasAt := strings.Cut(beforeColon, "@"); hasAt {
			host = afterAt
		} else {
			host = beforeColon
		}
		path = afterColon
	}

	if !strings.EqualFold(host, "github.com") {
		return "", false
	}

	repo := strings.Trim(path, "/")
	repo = strings.TrimSuffix(repo, ".git")
	if !sandbox.ValidRepo(repo) {
		return "", false
	}
	return repo, true
}

func detectLocalGitContext(ctx context.Context, dir string) (*localGitContext, error) {
	topLevel, err := runGitOutput(ctx, dir, nil, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, nil
	}
	topLevel = strings.TrimSpace(topLevel)
	if topLevel == "" {
		return nil, nil
	}

	gctx := &localGitContext{TopLevel: topLevel}
	if originURL, err := runGitOutput(ctx, topLevel, nil, "remote", "get-url", "origin"); err == nil {
		gctx.OriginURL = strings.TrimSpace(originURL)
		if repo, ok := parseGitHubRepo(gctx.OriginURL); ok {
			gctx.Repo = repo
		}
	}
	if branch, err := runGitOutput(ctx, topLevel, nil, "symbolic-ref", "--quiet", "--short", "HEAD"); err == nil {
		gctx.Branch = strings.TrimSpace(branch)
	}
	if name, err := runGitOutput(ctx, topLevel, nil, "config", "user.name"); err == nil {
		gctx.AuthorName = strings.TrimSpace(name)
	}
	if email, err := runGitOutput(ctx, topLevel, nil, "config", "user.email"); err == nil {
		gctx.AuthorEmail = strings.TrimSpace(email)
	}
	return gctx, nil
}

const maxListedUntrackedFiles = 5

func remoteBranchExists(ctx context.Context, topLevel, branch string) bool {
	if branch == "" {
		return false
	}
	_, err := runGitOutput(ctx, topLevel, nil, "show-ref", "--verify", "--quiet", "refs/remotes/origin/"+branch)
	return err == nil
}

func deleteRemoteRef(ctx context.Context, topLevel, ref string) error {
	if ref == "" {
		return nil
	}
	if _, err := runGitOutput(ctx, topLevel, nil, "push", "origin", "--delete", ref); err != nil {
		return fmt.Errorf("delete remote ref %s: %w", ref, err)
	}
	return nil
}

func listUntrackedFiles(ctx context.Context, topLevel string) ([]string, error) {
	porcelain, err := runGitOutput(ctx, topLevel, nil, "status", "--porcelain")
	if err != nil {
		return nil, fmt.Errorf("list untracked files: %w", err)
	}
	return parseUntrackedFiles(porcelain), nil
}

func parseUntrackedFiles(porcelain string) []string {
	var untracked []string
	for _, line := range strings.Split(porcelain, "\n") {
		if path, ok := strings.CutPrefix(line, "?? "); ok && path != "" {
			untracked = append(untracked, path)
		}
	}
	return untracked
}

func formatUntrackedNotice(files []string) string {
	if len(files) == 0 {
		return ""
	}
	shown := files
	extra := 0
	if len(files) > maxListedUntrackedFiles {
		shown = files[:maxListedUntrackedFiles]
		extra = len(files) - maxListedUntrackedFiles
	}
	summary := strings.Join(shown, ", ")
	if extra > 0 {
		summary = fmt.Sprintf("%s (+%d more)", summary, extra)
	}
	return fmt.Sprintf("Including untracked files in WIP snapshot: %s", summary)
}

func detectWIPStatus(ctx context.Context, topLevel, branch string) (wipStatus, error) {
	porcelain, err := runGitOutput(ctx, topLevel, nil, "status", "--porcelain")
	if err != nil {
		return wipStatus{}, fmt.Errorf("check git status: %w", err)
	}
	status := wipStatus{
		Dirty: strings.TrimSpace(porcelain) != "",
	}

	if _, err := runGitOutput(ctx, topLevel, nil, "rev-parse", "--verify", "--quiet", "HEAD"); err != nil {
		return status, nil
	}

	if branch == "" || !remoteBranchExists(ctx, topLevel, branch) {
		status.Unpushed = true
		return status, nil
	}

	remoteRef := "refs/remotes/origin/" + branch
	aheadRaw, err := runGitOutput(ctx, topLevel, nil, "rev-list", "--count", remoteRef+"..HEAD")
	if err != nil {
		return wipStatus{}, fmt.Errorf("check commits ahead of %s: %w", remoteRef, err)
	}
	ahead, err := strconv.Atoi(strings.TrimSpace(aheadRaw))
	if err != nil {
		return wipStatus{}, fmt.Errorf("parse commits ahead %q: %w", aheadRaw, err)
	}
	status.Unpushed = ahead > 0
	return status, nil
}

func pushWIPSnapshot(ctx context.Context, topLevel, sandboxName string, dirty bool) (string, error) {
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generate WIP ref suffix: %w", err)
	}
	wipRef := "refs/heads/ada/wip-" + sandboxName + "-" + hex.EncodeToString(suffix[:])
	commitRef := "HEAD"

	if dirty {
		var err error
		commitRef, err = createWIPSnapshotCommit(ctx, topLevel)
		if err != nil {
			return "", err
		}
	}

	if _, err := runGitOutput(ctx, topLevel, nil, "push", "origin", commitRef+":"+wipRef); err != nil {
		return "", fmt.Errorf("push WIP snapshot to %s: %w", wipRef, err)
	}
	return wipRef, nil
}

func createWIPSnapshotCommit(ctx context.Context, topLevel string) (string, error) {
	indexRel, err := runGitOutput(ctx, topLevel, nil, "rev-parse", "--git-path", "index")
	if err != nil {
		return "", fmt.Errorf("resolve git index path: %w", err)
	}
	indexPath := strings.TrimSpace(indexRel)
	if !filepath.IsAbs(indexPath) {
		indexPath = filepath.Join(topLevel, indexPath)
	}

	tmpFile, err := os.CreateTemp("", "ada-git-index-*")
	if err != nil {
		return "", fmt.Errorf("create temp git index: %w", err)
	}
	tmpIndexPath := tmpFile.Name()
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpIndexPath)
		return "", fmt.Errorf("close temp git index: %w", err)
	}
	defer os.Remove(tmpIndexPath)

	if err := copyFileIfExists(indexPath, tmpIndexPath); err != nil {
		return "", err
	}

	indexEnv := []string{"GIT_INDEX_FILE=" + tmpIndexPath}
	if _, err := runGitOutput(ctx, topLevel, indexEnv, "add", "-A"); err != nil {
		return "", fmt.Errorf("stage WIP snapshot: %w", err)
	}

	treeRaw, err := runGitOutput(ctx, topLevel, indexEnv, "write-tree")
	if err != nil {
		return "", fmt.Errorf("write WIP snapshot tree: %w", err)
	}
	treeSHA := strings.TrimSpace(treeRaw)

	commitArgs := []string{"commit-tree", treeSHA}
	if _, err := runGitOutput(ctx, topLevel, nil, "rev-parse", "--verify", "--quiet", "HEAD"); err == nil {
		commitArgs = append(commitArgs, "-p", "HEAD")
	}
	commitArgs = append(commitArgs, "-m", "ada: wip snapshot")

	commitEnv := gitCommitIdentityFallbackEnv(ctx, topLevel)
	commitRaw, err := runGitOutput(ctx, topLevel, commitEnv, commitArgs...)
	if err != nil {
		return "", fmt.Errorf("create WIP snapshot commit: %w", err)
	}
	return strings.TrimSpace(commitRaw), nil
}

func copyFileIfExists(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.Remove(dstPath)
		}
		return fmt.Errorf("open git index %s: %w", srcPath, err)
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp git index %s: %w", dstPath, err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return fmt.Errorf("copy git index: %w", err)
	}
	return dst.Close()
}

func gitCommitIdentityFallbackEnv(ctx context.Context, topLevel string) []string {
	var extra []string
	if name, err := runGitOutput(ctx, topLevel, nil, "config", "user.name"); err != nil || strings.TrimSpace(name) == "" {
		extra = append(extra, "GIT_AUTHOR_NAME=Ada", "GIT_COMMITTER_NAME=Ada")
	}
	if email, err := runGitOutput(ctx, topLevel, nil, "config", "user.email"); err != nil || strings.TrimSpace(email) == "" {
		extra = append(extra, "GIT_AUTHOR_EMAIL=ada@localhost", "GIT_COMMITTER_EMAIL=ada@localhost")
	}
	return extra
}

func runGitOutput(ctx context.Context, dir string, extraEnv []string, args ...string) (string, error) {
	fullArgs := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, errMsg)
		}
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return stdout.String(), nil
}
