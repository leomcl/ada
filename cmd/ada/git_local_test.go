package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseGitHubRepo(t *testing.T) {
	cases := []struct {
		raw    string
		want   string
		wantOK bool
	}{
		{raw: "git@github.com:leomcl/ada.git", want: "leomcl/ada", wantOK: true},
		{raw: "git@github.com:leomcl/ada", want: "leomcl/ada", wantOK: true},
		{raw: "ssh://git@github.com/leomcl/ada.git", want: "leomcl/ada", wantOK: true},
		{raw: "ssh://git@github.com/leomcl/ada", want: "leomcl/ada", wantOK: true},
		{raw: "https://github.com/leomcl/ada.git", want: "leomcl/ada", wantOK: true},
		{raw: "https://github.com/leomcl/ada", want: "leomcl/ada", wantOK: true},
		{raw: "https://github.com/leomcl/ada/", want: "leomcl/ada", wantOK: true},
		{raw: "https://x-access-token@github.com/Org/Repo.git", want: "Org/Repo", wantOK: true},
		{raw: "git@GITHUB.COM:leomcl/ada.git", want: "leomcl/ada", wantOK: true},
		{raw: "git@gitlab.com:leomcl/ada.git", wantOK: false},
		{raw: "https://example.com/leomcl/ada.git", wantOK: false},
		{raw: "/tmp/local-bare.git", wantOK: false},
		{raw: "https://github.com/leomcl", wantOK: false},
		{raw: "https://github.com/leomcl/ada/extra", wantOK: false},
		{raw: "", wantOK: false},
	}

	for _, tc := range cases {
		got, ok := parseGitHubRepo(tc.raw)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("parseGitHubRepo(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}

func setupOriginAndClone(t *testing.T) (bareDir, workDir string) {
	t.Helper()
	root := t.TempDir()
	bareDir = filepath.Join(root, "origin.git")
	workDir = filepath.Join(root, "work")

	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatalf("mkdir bare: %v", err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("mkdir work: %v", err)
	}

	runTestGit(t, bareDir, "init", "--bare", "-b", "main")
	runTestGit(t, workDir, "init", "-b", "main")
	runTestGit(t, workDir, "config", "user.name", "Local Dev")
	runTestGit(t, workDir, "config", "user.email", "dev@example.com")
	runTestGit(t, workDir, "remote", "add", "origin", bareDir)

	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("initial\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runTestGit(t, workDir, "add", "README.md")
	runTestGit(t, workDir, "commit", "-m", "initial commit")
	runTestGit(t, workDir, "push", "-u", "origin", "main")
	return bareDir, workDir
}

func TestDetectLocalGitContext(t *testing.T) {
	ctx := context.Background()

	nonRepo := t.TempDir()
	gotNonRepo, err := detectLocalGitContext(ctx, nonRepo)
	if err != nil {
		t.Fatalf("detectLocalGitContext(non-repo): %v", err)
	}
	if gotNonRepo != nil {
		t.Fatalf("expected nil context outside git repo, got %+v", gotNonRepo)
	}

	_, workDir := setupOriginAndClone(t)
	runTestGit(t, workDir, "remote", "set-url", "origin", "git@github.com:leomcl/ada.git")
	runTestGit(t, workDir, "checkout", "-b", "feat/ux")

	subDir := filepath.Join(workDir, "nested", "dir")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}

	gctx, err := detectLocalGitContext(ctx, subDir)
	if err != nil {
		t.Fatalf("detectLocalGitContext: %v", err)
	}
	if gctx == nil {
		t.Fatal("expected localGitContext, got nil")
	}
	if gctx.Repo != "leomcl/ada" {
		t.Fatalf("Repo: got %q, want leomcl/ada", gctx.Repo)
	}
	if !gctx.matchesRepo("LeoMcl/Ada.git") {
		t.Fatal("expected case-insensitive .git-normalized repo match")
	}
	if gctx.Branch != "feat/ux" {
		t.Fatalf("Branch: got %q, want feat/ux", gctx.Branch)
	}
	if gctx.AuthorName != "Local Dev" || gctx.AuthorEmail != "dev@example.com" {
		t.Fatalf("Author: got %q <%s>", gctx.AuthorName, gctx.AuthorEmail)
	}
}

func TestDetectWIPStatusAndNonDestructivePush(t *testing.T) {
	ctx := context.Background()
	bareDir, workDir := setupOriginAndClone(t)

	// Clean and synced with origin/main: no WIP needed.
	status, err := detectWIPStatus(ctx, workDir, "main")
	if err != nil {
		t.Fatalf("detectWIPStatus(clean): %v", err)
	}
	if status.Dirty || status.Unpushed || status.needsSnapshot() {
		t.Fatalf("expected clean synced status, got %+v", status)
	}

	// Branch not yet pushed to origin: dirty=false, unpushed=true.
	runTestGit(t, workDir, "checkout", "-b", "local-only-branch")
	status, err = detectWIPStatus(ctx, workDir, "local-only-branch")
	if err != nil {
		t.Fatalf("detectWIPStatus(local-only-branch): %v", err)
	}
	if status.Dirty || !status.Unpushed {
		t.Fatalf("expected dirty=false unpushed=true for branch not on origin, got %+v", status)
	}
	runTestGit(t, workDir, "checkout", "main")

	// Clean local unpushed commit on main: unpushed=true, dirty=false.
	if err := os.WriteFile(filepath.Join(workDir, "committed.txt"), []byte("committed change\n"), 0o644); err != nil {
		t.Fatalf("write committed.txt: %v", err)
	}
	runTestGit(t, workDir, "add", "committed.txt")
	runTestGit(t, workDir, "commit", "-m", "local unpushed commit")

	status, err = detectWIPStatus(ctx, workDir, "main")
	if err != nil {
		t.Fatalf("detectWIPStatus(unpushed): %v", err)
	}
	if status.Dirty || !status.Unpushed {
		t.Fatalf("expected dirty=false unpushed=true, got %+v", status)
	}

	unpushedRef, err := pushWIPSnapshot(ctx, workDir, "sb-unpushed", status.Dirty)
	if err != nil {
		t.Fatalf("pushWIPSnapshot(unpushed): %v", err)
	}
	if !strings.HasPrefix(unpushedRef, "refs/heads/ada/wip-sb-unpushed-") || len(unpushedRef) != len("refs/heads/ada/wip-sb-unpushed-")+8 {
		t.Fatalf("unpushedRef: got %q", unpushedRef)
	}
	localHEAD := strings.TrimSpace(runTestGit(t, workDir, "rev-parse", "HEAD"))
	remoteUnpushedSHA := strings.TrimSpace(runTestGit(t, bareDir, "rev-parse", unpushedRef))
	if remoteUnpushedSHA != localHEAD {
		t.Fatalf("clean unpushed snapshot should push HEAD directly: remote=%s local=%s", remoteUnpushedSHA, localHEAD)
	}

	// Now create staged, unstaged, and untracked changes + ignored file.
	if err := os.WriteFile(filepath.Join(workDir, ".gitignore"), []byte("ignored.log\n"), 0o644); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	runTestGit(t, workDir, "add", ".gitignore")
	runTestGit(t, workDir, "commit", "-m", "add gitignore")
	runTestGit(t, workDir, "push", "origin", "main")

	if err := os.WriteFile(filepath.Join(workDir, "staged.txt"), []byte("staged\n"), 0o644); err != nil {
		t.Fatalf("write staged.txt: %v", err)
	}
	runTestGit(t, workDir, "add", "staged.txt")

	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("modified unstaged\n"), 0o644); err != nil {
		t.Fatalf("write README.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "untracked.txt"), []byte("brand new\n"), 0o644); err != nil {
		t.Fatalf("write untracked.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "ignored.log"), []byte("should not be tracked\n"), 0o644); err != nil {
		t.Fatalf("write ignored.log: %v", err)
	}

	headBefore := strings.TrimSpace(runTestGit(t, workDir, "rev-parse", "HEAD"))
	statusBefore := runTestGit(t, workDir, "status", "--porcelain")
	stashBefore := runTestGit(t, workDir, "stash", "list")

	status, err = detectWIPStatus(ctx, workDir, "main")
	if err != nil {
		t.Fatalf("detectWIPStatus(dirty): %v", err)
	}
	if !status.Dirty {
		t.Fatalf("expected dirty=true, got %+v", status)
	}

	wipRef, err := pushWIPSnapshot(ctx, workDir, "sb-dirty-1", status.Dirty)
	if err != nil {
		t.Fatalf("pushWIPSnapshot(dirty): %v", err)
	}
	if !strings.HasPrefix(wipRef, "refs/heads/ada/wip-sb-dirty-1-") || len(wipRef) != len("refs/heads/ada/wip-sb-dirty-1-")+8 {
		t.Fatalf("wipRef: got %q", wipRef)
	}

	// Reusing the same sandbox name with a different dirty snapshot must push to a distinct WIP ref.
	if err := os.WriteFile(filepath.Join(workDir, "untracked.txt"), []byte("second snapshot\n"), 0o644); err != nil {
		t.Fatalf("update untracked.txt: %v", err)
	}
	wipRef2, err := pushWIPSnapshot(ctx, workDir, "sb-dirty-1", true)
	if err != nil {
		t.Fatalf("pushWIPSnapshot(reused sandbox name): %v", err)
	}
	if wipRef2 == wipRef || !strings.HasPrefix(wipRef2, "refs/heads/ada/wip-sb-dirty-1-") {
		t.Fatalf("expected distinct WIP ref for reused sandbox name, got %q vs %q", wipRef2, wipRef)
	}
	if err := os.WriteFile(filepath.Join(workDir, "untracked.txt"), []byte("brand new\n"), 0o644); err != nil {
		t.Fatalf("restore untracked.txt: %v", err)
	}

	// Verify local git state is completely untouched.
	headAfter := strings.TrimSpace(runTestGit(t, workDir, "rev-parse", "HEAD"))
	statusAfter := runTestGit(t, workDir, "status", "--porcelain")
	stashAfter := runTestGit(t, workDir, "stash", "list")
	if headAfter != headBefore {
		t.Fatalf("HEAD changed: before=%s after=%s", headBefore, headAfter)
	}
	if statusAfter != statusBefore {
		t.Fatalf("git status changed:\nbefore:\n%s\nafter:\n%s", statusBefore, statusAfter)
	}
	if stashAfter != stashBefore {
		t.Fatalf("git stash changed: before=%q after=%q", stashBefore, stashAfter)
	}

	// Verify pushed WIP snapshot contains staged, unstaged, and untracked files, omits ignored, and has HEAD as parent.
	parentSHA := strings.TrimSpace(runTestGit(t, bareDir, "rev-parse", wipRef+"^1"))
	if parentSHA != headBefore {
		t.Fatalf("WIP commit parent: got %s, want %s", parentSHA, headBefore)
	}
	commitMsg := strings.TrimSpace(runTestGit(t, bareDir, "log", "-1", "--format=%s", wipRef))
	if commitMsg != "ada: wip snapshot" {
		t.Fatalf("WIP commit message: got %q", commitMsg)
	}
	if got := runTestGit(t, bareDir, "show", wipRef+":staged.txt"); got != "staged\n" {
		t.Fatalf("staged.txt in WIP snapshot: got %q", got)
	}
	if got := runTestGit(t, bareDir, "show", wipRef+":README.md"); got != "modified unstaged\n" {
		t.Fatalf("README.md in WIP snapshot: got %q", got)
	}
	if got := runTestGit(t, bareDir, "show", wipRef+":untracked.txt"); got != "brand new\n" {
		t.Fatalf("untracked.txt in WIP snapshot: got %q", got)
	}
	treeListing := runTestGit(t, bareDir, "ls-tree", "-r", "--name-only", wipRef)
	if strings.Contains(treeListing, "ignored.log") {
		t.Fatalf("ignored.log should not be included in WIP snapshot: %s", treeListing)
	}
}

func TestPushWIPSnapshotUnbornHEAD(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	bareDir := filepath.Join(root, "origin.git")
	workDir := filepath.Join(root, "work")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatalf("mkdir bare: %v", err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("mkdir work: %v", err)
	}

	runTestGit(t, bareDir, "init", "--bare", "-b", "main")
	runTestGit(t, workDir, "init", "-b", "main")
	runTestGit(t, workDir, "remote", "add", "origin", bareDir)

	if err := os.WriteFile(filepath.Join(workDir, "hello.txt"), []byte("hello unborn\n"), 0o644); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}

	status, err := detectWIPStatus(ctx, workDir, "main")
	if err != nil {
		t.Fatalf("detectWIPStatus(unborn): %v", err)
	}
	if !status.Dirty {
		t.Fatalf("expected dirty=true for unborn repo with untracked file, got %+v", status)
	}

	wipRef, err := pushWIPSnapshot(ctx, workDir, "sb-unborn", true)
	if err != nil {
		t.Fatalf("pushWIPSnapshot(unborn): %v", err)
	}
	if got := runTestGit(t, bareDir, "show", wipRef+":hello.txt"); got != "hello unborn\n" {
		t.Fatalf("hello.txt in unborn WIP snapshot: got %q", got)
	}
	if got := runTestGit(t, workDir, "status", "--porcelain"); !strings.Contains(got, "?? hello.txt") {
		t.Fatalf("expected hello.txt to remain untracked locally, got %q", got)
	}
}

func TestRemoteBranchExists(t *testing.T) {
	ctx := context.Background()
	_, workDir := setupOriginAndClone(t)

	if !remoteBranchExists(ctx, workDir, "main") {
		t.Fatal("expected origin/main to exist")
	}
	if remoteBranchExists(ctx, workDir, "") {
		t.Fatal("expected empty branch to return false")
	}

	runTestGit(t, workDir, "checkout", "-b", "local-unpushed")
	if remoteBranchExists(ctx, workDir, "local-unpushed") {
		t.Fatal("expected unpushed local branch not to exist on origin")
	}

	runTestGit(t, workDir, "push", "-u", "origin", "local-unpushed")
	if !remoteBranchExists(ctx, workDir, "local-unpushed") {
		t.Fatal("expected pushed branch to exist on origin")
	}
}

func TestDeleteRemoteRef(t *testing.T) {
	ctx := context.Background()
	bareDir, workDir := setupOriginAndClone(t)

	wipRef, err := pushWIPSnapshot(ctx, workDir, "sb-cleanup", false)
	if err != nil {
		t.Fatalf("pushWIPSnapshot: %v", err)
	}
	if got := strings.TrimSpace(runTestGit(t, bareDir, "rev-parse", "--verify", wipRef)); got == "" {
		t.Fatalf("expected %s to exist on origin", wipRef)
	}

	if err := deleteRemoteRef(ctx, workDir, wipRef); err != nil {
		t.Fatalf("deleteRemoteRef: %v", err)
	}
	if err := deleteRemoteRef(ctx, workDir, ""); err != nil {
		t.Fatalf("deleteRemoteRef(empty): %v", err)
	}

	check := exec.Command("git", "-C", bareDir, "show-ref", "--verify", "--quiet", wipRef)
	if err := check.Run(); err == nil {
		t.Fatalf("expected %s to be deleted from origin", wipRef)
	}
}

func TestListUntrackedFilesAndNotice(t *testing.T) {
	ctx := context.Background()
	_, workDir := setupOriginAndClone(t)

	if err := os.WriteFile(filepath.Join(workDir, ".gitignore"), []byte("ignored.log\n"), 0o644); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	runTestGit(t, workDir, "add", ".gitignore")
	runTestGit(t, workDir, "commit", "-m", "add gitignore")

	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("modified\n"), 0o644); err != nil {
		t.Fatalf("modify README.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "staged.txt"), []byte("staged\n"), 0o644); err != nil {
		t.Fatalf("write staged.txt: %v", err)
	}
	runTestGit(t, workDir, "add", "staged.txt")
	if err := os.WriteFile(filepath.Join(workDir, "ignored.log"), []byte("ignored\n"), 0o644); err != nil {
		t.Fatalf("write ignored.log: %v", err)
	}

	emptyUntracked, err := listUntrackedFiles(ctx, workDir)
	if err != nil {
		t.Fatalf("listUntrackedFiles(none): %v", err)
	}
	if len(emptyUntracked) != 0 {
		t.Fatalf("expected 0 untracked files, got %v", emptyUntracked)
	}
	if notice := formatUntrackedNotice(emptyUntracked); notice != "" {
		t.Fatalf("expected empty notice, got %q", notice)
	}

	wantFiles := []string{"a.txt", "b.txt", "c.txt", "d.txt", "e.txt", "f.txt", "g.txt"}
	for _, name := range wantFiles {
		if err := os.WriteFile(filepath.Join(workDir, name), []byte(name+"\n"), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	gotUntracked, err := listUntrackedFiles(ctx, workDir)
	if err != nil {
		t.Fatalf("listUntrackedFiles: %v", err)
	}
	if len(gotUntracked) != len(wantFiles) {
		t.Fatalf("untracked files: got %v, want %v", gotUntracked, wantFiles)
	}
	for i, want := range wantFiles {
		if gotUntracked[i] != want {
			t.Fatalf("untracked[%d]: got %q, want %q", i, gotUntracked[i], want)
		}
	}

	notice := formatUntrackedNotice(gotUntracked)
	wantNotice := "Including untracked files in WIP snapshot: a.txt, b.txt, c.txt, d.txt, e.txt (+2 more)"
	if notice != wantNotice {
		t.Fatalf("notice:\ngot:  %q\nwant: %q", notice, wantNotice)
	}

	shortNotice := formatUntrackedNotice(gotUntracked[:2])
	wantShort := "Including untracked files in WIP snapshot: a.txt, b.txt"
	if shortNotice != wantShort {
		t.Fatalf("short notice:\ngot:  %q\nwant: %q", shortNotice, wantShort)
	}
}
