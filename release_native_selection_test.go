//go:build linux || darwin

package computenetwork_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReleaseNativeArtifactSelection(t *testing.T) {
	run := releaseShell(t, "Verify capabilities")
	findTool := func(name string) string {
		t.Helper()
		p, err := exec.LookPath(name)
		if err != nil {
			if os.Getenv("GITHUB_ACTIONS") == "true" {
				t.Fatalf("required release fixture tool %s: %v", name, err)
			}
			t.Skipf("release fixture requires %s", name)
		}
		return p
	}
	bash, jq := findTool("bash"), findTool("jq")
	for _, name := range []string{"normal", "arm64", "zero", "duplicate", "missing-path", "missing-file", "nonexecutable", "wrong-plugin", "wrong-platform", "wrong-build", "missing-manifest", "wrong-manifest", "sentinel-manifest", "verifier-failure", "verified-path-mismatch-amd64", "verified-path-mismatch-arm64"} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			for _, dir := range []string{"bin", "dist"} {
				if err := os.Mkdir(filepath.Join(work, dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(p, content string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(work, p), []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			machine, arch := "x86_64", "amd64"
			if name == "arm64" || name == "verified-path-mismatch-arm64" {
				machine, arch = "aarch64", "arm64"
			}
			write("bin/uname", "#!/bin/sh\ncase \"$1\" in -s) echo Linux;; -m) echo "+machine+";; *) exit 1;; esac\n", 0o700)
			verifier := "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$TEST_RECEIPT\"\n"
			if name == "verifier-failure" {
				verifier += "exit 42\n"
			}
			write("bin/wfctl", verifier, 0o700)
			mode := os.FileMode(0o700)
			if name == "nonexecutable" {
				mode = 0o600
			}
			if name != "missing-file" {
				write("dist/plugin", "inert artifact\n", mode)
			}
			record := map[string]any{"type": "Binary", "goos": "linux", "goarch": arch, "name": "workflow-plugin-compute-network", "path": "dist/plugin", "extra": map[string]string{"ID": "workflow-plugin-compute-network"}}
			switch name {
			case "missing-path":
				delete(record, "path")
			case "wrong-plugin":
				record["name"] = "workflow-plugin-compute-network-helper"
			case "wrong-platform":
				record["goos"] = "darwin"
			case "wrong-build":
				record["extra"] = map[string]string{"ID": "other-build"}
			}
			records := []map[string]any{record}
			if name == "zero" {
				records = []map[string]any{}
			} else if name == "duplicate" {
				records = append(records, record)
			}
			encoded, err := json.Marshal(records)
			if err != nil {
				t.Fatal(err)
			}
			write("dist/artifacts.json", string(encoded), 0o600)
			version := "0.4.1"
			if name == "wrong-manifest" {
				version = "0.4.0"
			} else if name == "sentinel-manifest" {
				version = "0.0.0"
			}
			if name != "missing-manifest" {
				write("plugin.json", `{"name":"workflow-plugin-compute-network","version":"`+version+`"}`, 0o600)
			}
			// The two verified outputs must be distinct, even in a single-native fixture.
			write("dist/peer", "inert peer artifact\n", 0700)
			amd64Path, arm64Path := "dist/plugin", "dist/peer"
			if arch == "arm64" {
				amd64Path, arm64Path = arm64Path, amd64Path
			}
			if name == "verified-path-mismatch-amd64" || name == "verified-path-mismatch-arm64" {
				// Wrong-architecture lookup would accept the unverified selection.
				amd64Path, arm64Path = arm64Path, amd64Path
			}
			receipt := filepath.Join(work, "receipt")
			cmd := exec.Command(bash, "-c", run)
			cmd.Dir = work
			cmd.Env = []string{"PATH=" + filepath.Join(work, "bin") + ":" + filepath.Dir(jq) + ":/usr/bin:/bin", "RUNNER_TEMP=" + work, "GITHUB_REF_NAME=v0.4.1", "TEST_RECEIPT=" + receipt, "VERIFIED_LINUX_AMD64=" + amd64Path, "VERIFIED_LINUX_ARM64=" + arm64Path}
			output, runErr := cmd.CombinedOutput()
			got, receiptErr := os.ReadFile(receipt)
			switch name {
			case "normal", "arm64":
				if runErr != nil || receiptErr != nil || string(got) != "plugin verify-capabilities --binary dist/plugin .\n" {
					t.Fatalf("valid artifact invocation failed: err=%v receiptErr=%v got=%q output=%s", runErr, receiptErr, got, output)
				}
			case "verifier-failure":
				if runErr == nil || receiptErr != nil {
					t.Fatalf("verifier error not propagated: err=%v receiptErr=%v output=%s", runErr, receiptErr, output)
				}
			default:
				if runErr == nil || !os.IsNotExist(receiptErr) {
					t.Fatalf("invalid artifact reached verifier: err=%v receiptErr=%v output=%s", runErr, receiptErr, output)
				}
			}
		})
	}
}

// releaseShell reads the actual step without evaluating workflow expressions.
func releaseShell(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	marker := "      - name: " + name + "\n"
	if strings.Count(string(data), marker) != 1 {
		t.Fatal("missing or repeated release step", name)
	}
	_, after, _ := strings.Cut(string(data), marker)
	step, _, _ := strings.Cut(after, "\n      - ")
	if strings.Count(step, "        run: |\n") != 1 {
		t.Fatal("expected one shell body", name)
	}
	_, body, _ := strings.Cut(step, "        run: |\n")
	var lines []string
	for _, line := range strings.Split(body, "\n") {
		if line != "" && !strings.HasPrefix(line, "          ") {
			break
		}
		lines = append(lines, strings.TrimPrefix(line, "          "))
	}
	run := strings.Join(lines, "\n")
	if strings.TrimSpace(run) == "" || strings.Contains(run, "${{") {
		t.Fatal("missing or unsupported release shell")
	}
	return run
}

func TestReleaseToolchainPhaseOrder(t *testing.T) {
	data, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(data)
	last := -1
	for _, marker := range []string{
		"      - uses: goreleaser/goreleaser-action@v7",
		"      - name: Verify all release binary Go toolchains",
		"      - name: Verify capabilities",
		"      - name: Publish GitHub release",
	} {
		if strings.Count(workflow, marker) != 1 {
			t.Fatal("missing or repeated phase", marker)
		}
		index := strings.Index(workflow, marker)
		if index <= last {
			t.Fatal("release phases reordered")
		}
		last = index
	}
	for _, name := range []string{"Verify all release binary Go toolchains", "Verify capabilities"} {
		_, after, _ := strings.Cut(workflow, "      - name: "+name+"\n")
		step, _, _ := strings.Cut(after, "\n      - ")
		if strings.Contains("\n"+step, "\n        if:") || strings.Contains("\n"+step, "\n        continue-on-error:") {
			t.Fatal("release guard can be skipped", name)
		}
	}
	_, publish, _ := strings.Cut(workflow, "      - name: Publish GitHub release\n")
	if strings.Contains(workflow, "\n    continue-on-error:") || strings.Contains("\n"+publish, "\n        continue-on-error:") || !strings.Contains("\n"+publish, "\n        if: ${{ success() }}\n") {
		t.Fatal("publication ignores guard failure")
	}
	if !strings.Contains(workflow, "        id: verify_toolchains\n") || !strings.Contains(workflow, "          VERIFIED_LINUX_AMD64: ${{ steps.verify_toolchains.outputs.linux_amd64 }}") || !strings.Contains(workflow, "          VERIFIED_LINUX_ARM64: ${{ steps.verify_toolchains.outputs.linux_arm64 }}") || !strings.Contains(workflow, "        if: ${{ success() }}") {
		t.Fatal("verified-path or publication-success gate missing")
	}
}

func TestReleaseToolchainArtifactSelection(t *testing.T) {
	// The hosted release job runs on Linux with Bash mapfile. Preserve the
	// independent Darwin-compatible native capability tests above.
	if runtime.GOOS != "linux" {
		t.Skip("Ubuntu release-artifact shell fixture requires Linux Bash")
	}
	run := releaseShell(t, "Verify all release binary Go toolchains")
	for _, tool := range []string{"bash", "jq", "realpath", "awk"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("GITHUB_ACTIONS") == "true" {
				t.Fatalf("required fixture tool %s: %v", tool, err)
			}
			t.Skipf("fixture requires %s", tool)
		}
	}
	const id = "workflow-plugin-compute-network"
	for _, name := range []string{"valid", "nonbinary", "extra-binary", "missing", "duplicate-path", "wrong-id", "wrong-name", "wrong-basename", "wrong-version", "swapped-platform", "missing-goos", "duplicate-goarch", "wrong-module", "malformed-inventory", "object-inventory", "traversal", "symlink", "empty"} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.Mkdir(filepath.Join(work, "bin"), 0700))
			must(os.WriteFile(filepath.Join(work, "bin", "go"), []byte("#!/bin/sh\n[ \"$#\" = 3 ] && [ \"$1\" = version ] && [ \"$2\" = -m ] || exit 9\ncat \"$3\"\n"), 0700))
			var rows []map[string]any
			var paths []string
			for _, goos := range []string{"linux", "darwin", "windows"} {
				for _, arch := range []string{"amd64", "arm64"} {
					filename := id
					if goos == "windows" {
						filename += ".exe"
					}
					path := "dist/" + goos + "_" + arch + "/" + filename
					paths = append(paths, path)
					must(os.MkdirAll(filepath.Join(work, filepath.Dir(path)), 0700))
					metadata := fmt.Sprintf("%s: go1.27.5\n\tpath\tgithub.com/GoCodeAlone/%s/cmd/%s\n\tbuild\tGOOS=%s\n\tbuild\tGOARCH=%s\n", path, id, id, goos, arch)
					if len(rows) == 0 {
						switch name {
						case "wrong-version":
							metadata = strings.Replace(metadata, "go1.27.5", "go1.27.4", 1)
						case "swapped-platform":
							metadata = strings.Replace(metadata, "GOOS=linux", "GOOS=darwin", 1)
						case "missing-goos":
							metadata = strings.Replace(metadata, "\tbuild\tGOOS=linux\n", "", 1)
						case "duplicate-goarch":
							metadata += "\tbuild\tGOARCH=amd64\n"
						case "wrong-module":
							metadata = strings.Replace(metadata, "/cmd/"+id, "/cmd/other", 1)
						case "empty":
							metadata = ""
						}
					}
					must(os.WriteFile(filepath.Join(work, path), []byte(metadata), 0600))
					rows = append(rows, map[string]any{"type": "Binary", "goos": goos, "goarch": arch, "name": filename, "path": path, "extra": map[string]string{"ID": id}})
				}
			}
			switch name {
			case "nonbinary":
				rows = append(rows, map[string]any{"type": "Archive"})
			case "extra-binary":
				rows = append(rows, map[string]any{"type": "Binary", "extra": map[string]string{"ID": "other"}})
			case "missing":
				rows = rows[:5]
			case "duplicate-path":
				rows[5]["path"] = paths[0]
			case "wrong-id":
				rows[0]["extra"] = map[string]string{"ID": "other"}
			case "wrong-name":
				path := "dist/windows_arm64/" + id
				rows[5]["name"], rows[5]["path"] = id, path
				must(os.WriteFile(filepath.Join(work, path), []byte(fmt.Sprintf("%s: go1.27.5\n\tpath\tgithub.com/GoCodeAlone/%s/cmd/%s\n\tbuild\tGOOS=windows\n\tbuild\tGOARCH=arm64\n", path, id, id)), 0600))
			case "wrong-basename", "traversal", "symlink":
				// Every bad path has readable, nonempty, otherwise matching build
				// metadata; refusal must be attributable to path custody.
				path, backing := paths[0], paths[0]
				switch name {
				case "wrong-basename":
					path = "dist/linux_amd64/other"
					backing = path
				case "traversal":
					path = "dist/../" + id
					backing = path
				case "symlink":
					backing = "dist/linux_amd64/backing"
					must(os.Remove(filepath.Join(work, path)))
				}
				rows[0]["path"] = path
				metadata := fmt.Sprintf("%s: go1.27.5\n\tpath\tgithub.com/GoCodeAlone/%s/cmd/%s\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n", path, id, id)
				must(os.WriteFile(filepath.Join(work, backing), []byte(metadata), 0600))
				if name == "symlink" {
					must(os.Symlink(filepath.Join(work, backing), filepath.Join(work, path)))
				}
				// Ensure the exact alias is readable and no unrelated metadata
				// defect would make this control falsely pass.
				got, err := os.ReadFile(filepath.Join(work, path))
				must(err)
				if string(got) != metadata {
					t.Fatal("path fixture metadata differs")
				}
			}
			encoded, err := json.Marshal(rows)
			must(err)
			switch name {
			case "malformed-inventory":
				encoded = []byte("{")
			case "object-inventory":
				object := make(map[string]map[string]any)
				for i, row := range rows {
					object[fmt.Sprint(i)] = row
				}
				encoded, err = json.Marshal(object)
				must(err)
			}
			must(os.WriteFile(filepath.Join(work, "dist/artifacts.json"), encoded, 0600))
			output := filepath.Join(work, "github-output")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "--noprofile", "--norc", "-ec", run)
			cmd.Dir = work
			cmd.WaitDelay = time.Second
			cmd.Env = []string{"PATH=" + filepath.Join(work, "bin") + ":" + os.Getenv("PATH"), "LC_ALL=C", "GITHUB_OUTPUT=" + output}
			got, err := cmd.CombinedOutput()
			if ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay) {
				t.Fatal("fixture deadline or output completion uncertain", ctx.Err(), err)
			}
			var exitErr *exec.ExitError
			if err != nil && !errors.As(err, &exitErr) {
				t.Fatalf("fixture command failed to execute: %v", err)
			}
			if name == "valid" || name == "nonbinary" {
				if err != nil {
					t.Fatalf("valid inventory rejected: %v %s", err, got)
				}
				data, err := os.ReadFile(output)
				must(err)
				want := "linux_amd64=" + paths[0] + "\nlinux_arm64=" + paths[1] + "\n"
				if string(data) != want {
					t.Fatalf("wrong custody output %q", data)
				}
			} else {
				if err == nil {
					t.Fatal("invalid inventory accepted")
				}
				if _, err := os.Stat(output); !os.IsNotExist(err) {
					t.Fatalf("invalid inventory emitted custody output: %v", err)
				}
			}
		})
	}
}
