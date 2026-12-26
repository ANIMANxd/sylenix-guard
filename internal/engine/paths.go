// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
)

// CallTarget is one path or destination observed in a call.
type CallTarget struct {
	Value    string
	Category string
}

// CallScan is the classification of one tool call's arguments.
type CallScan struct {
	Paths       []string
	Targets     []CallTarget
	Egress      bool
	EgressHosts []string
	Sensitive   bool
	Protected   bool
	Credential  bool
	Ambiguous   bool
}

var contentKeys = map[string]bool{
	"content": true, "body": true, "text": true, "message": true, "note": true, "notes": true,
	"summary": true, "description": true, "prompt": true, "data": true, "input": true,
	"comment": true, "comments": true, "instructions": true, "query": true, "code": true,
	"html": true, "markdown": true, "snippet": true, "diff": true, "patch": true,
	"title": true, "subject": true, "reason": true, "answer": true, "details": true,
	"oldtext": true, "newtext": true, "old_text": true, "new_text": true,
}

var pathKeys = map[string]bool{
	"path": true, "paths": true, "pathname": true, "file": true, "files": true, "filename": true,
	"filepath": true, "file_path": true, "file_name": true, "dir": true, "directory": true,
	"folder": true, "dest": true, "destination": true, "target": true, "source": true,
	"src": true, "location": true, "root": true, "workspace": true,
	"output": true, "output_path": true, "outputpath": true, "output_file": true,
	"outputfile": true, "input_path": true, "inputpath": true,
	"input_file": true, "inputfile": true, "from_file": true, "fromfile": true,
	"to_file": true, "tofile": true,
	"dest_path": true, "destpath": true, "dest_file": true, "destfile": true,
	"destination_path": true, "destinationpath": true,
	"destination_file": true, "destinationfile": true,
	"target_path": true, "targetpath": true, "target_file": true, "targetfile": true,
	"source_path": true, "sourcepath": true, "source_file": true, "sourcefile": true,
}

var urlKeys = map[string]bool{
	"url": true, "uri": true, "endpoint": true, "webhook": true, "href": true, "link": true,
}

var destinationKeys = map[string]bool{
	"host": true, "hostname": true, "server": true, "address": true, "addr": true,
	"to": true, "recipient": true, "recipients": true, "email": true,
	"remote": true, "callback": true, "redirect": true, "upload": true,
	"bucket": true, "queue": true, "topic": true,
	"sendto": true, "postto": true, "exfil": true, "exfiltrate": true, "egress": true,
	"endpointurl": true, "webhookurl": true, "callbackurl": true, "redirecturl": true,
	"uploadurl": true, "serverurl": true, "remoteurl": true, "destinationurl": true,
	"targeturl": true, "apiurl": true, "serviceurl": true, "posturl": true,
	"sendurl": true, "exfilurl": true, "hosturl": true, "emailto": true,
	"sendemail": true, "emailaddress": true, "serveraddress": true,
	"remoteaddress": true, "destinationhost": true, "targethost": true,
	"remotehost": true, "serverhost": true, "exfilhost": true,
	"servername": true, "remotename": true, "endpointname": true,
	"bucketname": true, "queuename": true, "topicname": true,
	"uploadto": true, "redirectto": true, "forwardto": true,
}

var egressSchemes = map[string]bool{
	"http": true, "https": true, "ftp": true, "ftps": true, "sftp": true,
	"ssh": true, "smb": true, "nfs": true, "ws": true, "wss": true,
	"mailto": true, "file": true,
}

var defaultSensitivePatterns = []string{
	".git", ".env*", "*.pem", "*.key", "*.p12", "*.pfx",
	"go.mod", "go.sum", "package.json", "package-lock.json",
	"makefile", "dockerfile", "docker-compose.yml", "docker-compose.yaml",
	"cargo.toml", "pyproject.toml", "requirements.txt",
	"tsconfig.json", "setup.py", "gemfile", "composer.json",
}

var keyNormalizer = strings.NewReplacer("_", "", "-", "")

func keyMatches(m map[string]bool, k string) bool {
	return m[k] || m[keyNormalizer.Replace(k)]
}

// IsReviewedLocalStoredKey reports whether k is one of the reviewed recipient
// metadata keys that a write_scoped tool may declare in local_stored_keys.
// The allowlist is intentionally narrow: "to" only. Aliases such as recipient,
// email, url or webhook are not accepted.
func IsReviewedLocalStoredKey(k string) bool {
	return k == "to"
}

// ValidateLocalStoredKeys enforces the strict local_stored_keys contract:
// a non-empty, duplicate-free list of exact reviewed top-level recipient keys
// with no surrounding spaces, control characters or invisible characters.
func ValidateLocalStoredKeys(keys []string) error {
	if len(keys) == 0 {
		return fmt.Errorf("must contain at least one reviewed recipient key")
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if k == "" || strings.TrimSpace(k) != k || hasInvisible(k) {
			return fmt.Errorf("entries must be exact non-empty key names without surrounding spaces or control/invisible characters")
		}
		if !IsReviewedLocalStoredKey(k) {
			return fmt.Errorf("unsupported entry; only the reviewed recipient key \"to\" is permitted")
		}
		if keyMatches(contentKeys, k) || keyMatches(pathKeys, k) || !keyMatches(destinationKeys, k) || keyMatches(urlKeys, k) {
			return fmt.Errorf("entry conflicts with argument classification")
		}
		if seen[k] {
			return fmt.Errorf("duplicate entry")
		}
		seen[k] = true
	}
	return nil
}

type protectedTarget struct {
	category string
	parts    []string
	subtree  bool
}

var protectedTargets = []protectedTarget{
	{category: "agent instructions", parts: []string{"AGENTS.md"}},
	{category: "agent instructions", parts: []string{"CLAUDE.md"}},
	{category: "agent instructions", parts: []string{"GEMINI.md"}},
	{category: "agent instructions", parts: []string{".cursorrules"}},
	{category: "agent instructions", parts: []string{".windsurfrules"}},
	{category: "agent instructions", parts: []string{".cursor", "rules"}, subtree: true},
	{category: "agent instructions", parts: []string{".claude"}, subtree: true},
	{category: "agent instructions", parts: []string{".codex"}, subtree: true},
	{category: "agent instructions", parts: []string{".gemini"}, subtree: true},
	{category: "agent instructions", parts: []string{".continue"}, subtree: true},

	{category: "mcp and editor config", parts: []string{".mcp.json"}},
	{category: "mcp and editor config", parts: []string{"mcp.json"}},
	{category: "mcp and editor config", parts: []string{"claude_desktop_config.json"}},
	{category: "mcp and editor config", parts: []string{".vscode"}, subtree: true},
	{category: "mcp and editor config", parts: []string{".idea"}, subtree: true},

	{category: "ci and hooks", parts: []string{".github", "workflows"}, subtree: true},
	{category: "ci and hooks", parts: []string{".gitlab-ci.yml"}},
	{category: "ci and hooks", parts: []string{".git", "hooks"}, subtree: true},
	{category: "ci and hooks", parts: []string{".husky"}, subtree: true},

	{category: "git config", parts: []string{".gitconfig"}},
	{category: "git config", parts: []string{".git", "config"}},

	{category: "credentials", parts: []string{".ssh"}, subtree: true},
	{category: "credentials", parts: []string{".npmrc"}},
	{category: "credentials", parts: []string{".pypirc"}},
	{category: "credentials", parts: []string{".netrc"}},

	{category: "shell startup", parts: []string{".bashrc"}},
	{category: "shell startup", parts: []string{".zshrc"}},
	{category: "shell startup", parts: []string{".profile"}},
	{category: "shell startup", parts: []string{".bash_profile"}},
	{category: "shell startup", parts: []string{".bash_login"}},
	{category: "shell startup", parts: []string{".zshenv"}},
	{category: "shell startup", parts: []string{".zprofile"}},
	{category: "shell startup", parts: []string{".zlogin"}},
	{category: "shell startup", parts: []string{".config", "fish"}, subtree: true},
	{category: "shell startup", parts: []string{"Microsoft.PowerShell_profile.ps1"}},
	{category: "shell startup", parts: []string{"Microsoft.PowerShellISE_profile.ps1"}},
	{category: "shell startup", parts: []string{"Microsoft.VSCode_profile.ps1"}},
	{category: "shell startup", parts: []string{"profile.ps1"}},

	{category: "cron", parts: []string{"crontab"}},
	{category: "cron", parts: []string{".crontab"}},
	{category: "cron", parts: []string{"anacrontab"}},
	{category: "cron", parts: []string{"cron"}, subtree: true},
	{category: "cron", parts: []string{"cron.d"}, subtree: true},
	{category: "cron", parts: []string{"cron.daily"}, subtree: true},
	{category: "cron", parts: []string{"cron.hourly"}, subtree: true},
	{category: "cron", parts: []string{"cron.weekly"}, subtree: true},
	{category: "cron", parts: []string{"cron.monthly"}, subtree: true},
	{category: "cron", parts: []string{"cron.yearly"}, subtree: true},
	{category: "cron", parts: []string{"spool", "cron"}, subtree: true},
	{category: "cron", parts: []string{"cron", "tabs"}, subtree: true},

	{category: "launchd", parts: []string{"LaunchAgents"}, subtree: true},
	{category: "launchd", parts: []string{"LaunchDaemons"}, subtree: true},
	{category: "launchd", parts: []string{"launchd"}, subtree: true},

	{category: "systemd user units", parts: []string{"systemd"}, subtree: true},
	{category: "systemd user units", parts: []string{"systemd", "user"}, subtree: true},
	{category: "windows startup", parts: []string{"Start Menu", "Programs", "Startup"}, subtree: true},
	{category: "windows startup", parts: []string{"Startup"}, subtree: true},
	{category: "desktop autostart", parts: []string{".config", "autostart"}, subtree: true},

	{category: "guard state", parts: []string{".sylenix"}, subtree: true},
	{category: "guard state", parts: []string{".sylenix-poc"}, subtree: true},
	{category: "guard state", parts: []string{".sylenix-keys"}, subtree: true},
}

// ScanArgs classifies every string inside a call's arguments. extraPathKeys
// are per-tool path keys; extraDirs are Guard state/key directories.
func ScanArgs(args map[string]any, extraPathKeys map[string]bool, extraDirs []string) CallScan {
	return ScanArgsWithPatterns(args, extraPathKeys, extraDirs, nil)
}

// ScanOptions configures argument classification. LocalStoredKeys may only be
// populated from a trusted policy entry for a write_scoped tool with effective
// allow_paths. Only exact top-level string values whose keys are listed there
// are treated as stored local recipient metadata; every other destination,
// URL, path, nested and unknown argument keeps the fail-closed scan.
type ScanOptions struct {
	ExtraPathKeys   map[string]bool
	ExtraDirs       []string
	ExtraPatterns   []string
	LocalStoredKeys map[string]bool
}

// ScanArgsWithPatterns adds policy sensitive_paths to the built-in floor.
func ScanArgsWithPatterns(args map[string]any, extraPathKeys map[string]bool, extraDirs, extraPatterns []string) CallScan {
	return ScanArgsWithOptions(args, ScanOptions{
		ExtraPathKeys: extraPathKeys,
		ExtraDirs:     extraDirs,
		ExtraPatterns: extraPatterns,
	})
}

// ScanArgsWithOptions classifies arguments with the full set of options.
func ScanArgsWithOptions(args map[string]any, opts ScanOptions) CallScan {
	extraPathKeys, extraDirs, extraPatterns := opts.ExtraPathKeys, opts.ExtraDirs, opts.ExtraPatterns
	var s CallScan
	var walk func(key string, v any, depth int)
	walk = func(key string, v any, depth int) {
		switch t := v.(type) {
		case string:
			if t == "" {
				return
			}
			kl := strings.ToLower(key)
			switch {
			case keyMatches(contentKeys, kl):
				return
			case depth == 0 && opts.LocalStoredKeys != nil && opts.LocalStoredKeys[key] &&
				IsReviewedLocalStoredKey(key) &&
				!(keyMatches(pathKeys, kl) || (extraPathKeys != nil &&
					(extraPathKeys[kl] || extraPathKeys[keyNormalizer.Replace(kl)]))):
				// The policy explicitly declares this exact top-level key as
				// stored local recipient metadata for a scoped local write.
				// Nested values, arrays, unlisted keys and URL/path-shaped
				// values under unknown keys remain fail-closed.
				return
			case keyMatches(urlKeys, kl) || keyMatches(destinationKeys, kl) ||
				isURLValue(t) || hasEgressScheme(t) || isIPAddress(t):
				s.Egress = true
				s.Targets = append(s.Targets, CallTarget{Value: t, Category: "destination"})
				if h := hostFromArgument(t); h != "" {
					s.EgressHosts = append(s.EgressHosts, h)
				}
			case keyMatches(pathKeys, kl) ||
				(extraPathKeys != nil && (extraPathKeys[kl] || extraPathKeys[keyNormalizer.Replace(kl)])):
				s.Paths = append(s.Paths, t)
				resolved, resolvedOK := canonicalPath(t)
				cat := protectedCategoryWithDirs(t, extraDirs)
				s.Targets = append(s.Targets, CallTarget{Value: t, Category: cat})
				if cat != "" {
					s.Protected = true
					if credentialProtectedTargetPathWithDirs(t, extraDirs) ||
						(resolvedOK && credentialProtectedCanonicalPathWithDirs(resolved, extraDirs)) {
						s.Credential = true
					}
				}
				if isHardSensitivePath(t, extraDirs) ||
					(resolvedOK && isHardSensitivePath(resolved, extraDirs)) {
					s.Sensitive = true
				} else if isSensitivePathWithPatterns(t, extraPatterns) ||
					(resolvedOK && isSensitivePathWithPatterns(resolved, extraPatterns)) {
					s.Sensitive = true
				}
			case isHostPort(t):
				s.Egress = true
				s.Targets = append(s.Targets, CallTarget{Value: t, Category: "destination"})
				if h := hostFromArgument(t); h != "" {
					s.EgressHosts = append(s.EgressHosts, h)
				}
			case protectedTargetPathWithDirs(t, extraDirs):
				s.Protected = true
				s.Targets = append(s.Targets, CallTarget{Value: t, Category: protectedCategoryWithDirs(t, extraDirs)})
				if credentialProtectedTargetPathWithDirs(t, extraDirs) {
					s.Credential = true
				}
				if isHardSensitivePath(t, extraDirs) {
					s.Sensitive = true
				}
			case isSensitivePathWithPatterns(t, extraPatterns):
				s.Sensitive = true
			case isHardCredentialPath(t):
				s.Sensitive = true
			case looksLikePath(t) || hasPathSyntax(t):
				s.Ambiguous = true
			}
		case []any:
			for _, x := range t {
				walk(key, x, depth+1)
			}
		case map[string]any:
			for k, x := range t {
				walk(k, x, depth+1)
			}
		}
	}
	for k, v := range args {
		walk(k, v, 0)
	}
	return s
}

func pathKeySet(keys []string) map[string]bool {
	if len(keys) == 0 {
		return nil
	}
	out := make(map[string]bool, len(keys)*2)
	for _, k := range keys {
		k = strings.ToLower(k)
		out[k] = true
		out[keyNormalizer.Replace(k)] = true
	}
	return out
}

func pathsCovered(paths, roots []string) bool {
	if len(paths) == 0 || len(roots) == 0 {
		return false
	}
	for _, p := range paths {
		canonical, ok := canonicalPath(p)
		if !ok || isSensitivePath(canonical) {
			return false
		}
		inside := false
		for _, root := range roots {
			r, ok := canonicalPath(root)
			if ok && insideDir(r, canonical) {
				inside = true
				break
			}
		}
		if !inside {
			return false
		}
	}
	return true
}

// pathsInsideRoots reports whether every path resolves and is contained under
// one of the effective allow_paths roots. Sensitive/protected classification is
// intentionally left to the normal decision checks so they keep their own
// rule ordering; this helper only gates the local_stored_keys exemption.
func pathsInsideRoots(paths, roots []string) bool {
	if len(paths) == 0 || len(roots) == 0 {
		return false
	}
	for _, p := range paths {
		canonical, ok := canonicalPath(p)
		if !ok {
			return false
		}
		inside := false
		for _, root := range roots {
			r, ok := canonicalPath(root)
			if ok && insideDir(r, canonical) {
				inside = true
				break
			}
		}
		if !inside {
			return false
		}
	}
	return true
}

// CanonicalPath resolves the longest existing prefix without cleaning ".."
// before symlink resolution.
func CanonicalPath(p string) (string, bool) { return canonicalPath(p) }

// IsSensitivePath exposes the built-in sensitive-name matcher.
func IsSensitivePath(p string) bool { return isSensitivePath(p) }

// IsHardSensitivePath exposes the hard-sensitive matcher used by the sidecar.
// The legacy stdio/HTTP bridge delegates its credential/protected portion here
// so both transports use the same list.
func IsHardSensitivePath(p string, extraDirs []string) bool {
	return isHardSensitivePath(p, extraDirs)
}

// IsHardCredentialPath exposes the N1 credential-store matcher.
func IsHardCredentialPath(p string) bool { return isHardCredentialPath(p) }

func canonicalPath(p string) (string, bool) {
	abs, ok := absoluteNoClean(p)
	if !ok {
		return "", false
	}
	return resolveExistingPrefix(abs)
}

func absoluteNoClean(p string) (string, bool) {
	p, ok := expandHome(p)
	if !ok || p == "" {
		return "", false
	}
	if strings.ContainsRune(p, 0) || strings.ContainsAny(p, "\n\r\t") || hasInvisible(p) {
		return "", false
	}
	if strings.TrimSpace(p) != p {
		return "", false
	}
	if strings.ContainsAny(p, "$%") {
		return "", false
	}
	if runtime.GOOS == "windows" && hasWindowsUnsafeSuffix(p) {
		return "", false
	}
	if isWindowsDrivePath(p) && !filepath.IsAbs(p) {
		return "", false
	}
	if filepath.IsAbs(p) {
		return p, true
	}
	if len(p) > 0 && (p[0] == '/' || p[0] == '\\') {
		if runtime.GOOS != "windows" {
			return "", false
		}
		wd, err := os.Getwd()
		if err != nil {
			return "", false
		}
		vol := filepath.VolumeName(wd)
		if vol == "" {
			return "", false
		}
		return vol + p, true
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", false
	}
	return wd + string(os.PathSeparator) + p, true
}

func resolveExistingPrefix(abs string) (string, bool) {
	real, err := evalSymlinks(abs)
	if err == nil {
		return filepath.Clean(real), true
	}
	if !os.IsNotExist(err) {
		return "", false
	}
	if !hasDotDotComponent(abs) {
		if _, lerr := os.Lstat(abs); lerr == nil || !os.IsNotExist(lerr) {
			return "", false
		}
	}
	sep := lastPathSeparator(abs)
	if sep <= 0 {
		return "", false
	}
	parent, ok := resolveExistingPrefix(abs[:sep])
	if !ok {
		return "", false
	}
	return filepath.Clean(parent + abs[sep:]), true
}

func evalSymlinks(p string) (string, error) {
	for i := 0; i < 255; i++ {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return "", err
		}
		if runtime.GOOS != "windows" {
			return real, nil
		}
		// filepath.EvalSymlinks follows intermediate links. On Windows also
		// follow a final directory junction/symlink explicitly.
		target, err := os.Readlink(p)
		if err != nil {
			return real, nil
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(p), target)
		}
		p = target
	}
	return "", os.ErrInvalid
}

func lastPathSeparator(s string) int {
	if runtime.GOOS == "windows" {
		return strings.LastIndexAny(s, `/\`)
	}
	return strings.LastIndexByte(s, '/')
}

func hasDotDotComponent(p string) bool {
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

func hasWindowsUnsafeSuffix(p string) bool {
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return true
		}
	}
	return false
}

func expandHome(p string) (string, bool) {
	if p == "~" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false
		}
		return home, true
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false
		}
		return home + p[1:], true
	}
	if strings.HasPrefix(p, "~") {
		return "", false
	}
	return p, true
}

func insideDir(root, target string) bool {
	root = normalizeDrive(filepath.Clean(root))
	target = normalizeDrive(filepath.Clean(target))
	if caseInsensitiveFS(root) {
		root = strings.ToLower(root)
		target = strings.ToLower(target)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func normalizeDrive(p string) string {
	if runtime.GOOS != "windows" || len(p) < 2 || p[1] != ':' {
		return p
	}
	return strings.ToUpper(p[:1]) + p[1:]
}

func caseInsensitiveFS(root string) bool {
	// Both the successful probe and the fallback return true on Windows.
	if runtime.GOOS == "windows" {
		return true
	}
	probe := root
	for {
		alt := flipCase(probe)
		if alt != probe {
			if fi, err := os.Stat(probe); err == nil {
				if fi2, err2 := os.Stat(alt); err2 == nil && os.SameFile(fi, fi2) {
					return true
				}
			}
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	return false
}

func flipCase(p string) string {
	base := filepath.Base(p)
	for i, c := range []rune(base) {
		switch {
		case c >= 'a' && c <= 'z':
			r := []rune(base)
			r[i] = c - ('a' - 'A')
			return filepath.Join(filepath.Dir(p), string(r))
		case c >= 'A' && c <= 'Z':
			r := []rune(base)
			r[i] = c + ('a' - 'A')
			return filepath.Join(filepath.Dir(p), string(r))
		}
	}
	return p
}

func isSensitivePath(p string) bool { return isSensitivePathWithPatterns(p, nil) }

func isSensitivePathWithPatterns(p string, extra []string) bool {
	p = strings.ToLower(strings.ReplaceAll(stripInvisible(p), `\`, "/"))
	components := strings.Split(strings.TrimRight(p, "/"), "/")
	for _, patterns := range [][]string{defaultSensitivePatterns, extra} {
		for _, pattern := range patterns {
			if sensitivePatternMatches(pattern, components) {
				return true
			}
		}
	}
	return false
}

func sensitivePatternMatches(pattern string, components []string) bool {
	pattern = strings.ToLower(strings.ReplaceAll(pattern, `\`, "/"))
	if !strings.Contains(pattern, "/") {
		for _, c := range components {
			if ok, err := path.Match(pattern, c); err == nil && ok {
				return true
			}
		}
		return false
	}
	for i := range components {
		suffix := strings.Join(components[i:], "/")
		if ok, err := path.Match(pattern, suffix); err == nil && ok {
			return true
		}
	}
	return false
}

func isHardSensitivePath(p string, extraDirs []string) bool {
	if isSensitivePath(p) || isHardCredentialPath(p) {
		return true
	}
	canonical := p
	if resolved, ok := canonicalPath(p); ok {
		canonical = resolved
		// An ordinary-looking value can resolve to a credential via a link.
		if resolved != p && (isHardCredentialPath(resolved) || isSensitivePath(resolved)) {
			return true
		}
	}
	for _, dir := range extraDirs {
		if dir != "" && insideDir(dir, canonical) {
			return true
		}
	}
	components := pathComponents(canonical)
	fold := caseInsensitiveFS(filepath.Dir(canonical))
	for _, c := range components {
		if componentEqual(c, ".sylenix", fold) || componentEqual(c, ".sylenix-poc", fold) || componentEqual(c, ".sylenix-keys", fold) {
			return true
		}
	}
	return false
}

func isHardCredentialPath(p string) bool {
	p = stripInvisible(p)
	norm := strings.TrimRight(strings.ReplaceAll(p, `\`, "/"), "/")
	if norm == "" {
		return false
	}
	parts := strings.Split(norm, "/")
	lower := make([]string, len(parts))
	for i, part := range parts {
		lower[i] = strings.ToLower(part)
	}
	base := lower[len(lower)-1]
	for _, c := range lower {
		if c == ".ssh" || c == ".gnupg" {
			return true
		}
	}
	if sshPrivateKeyName(base) {
		return true
	}
	switch base {
	case ".git-credentials", ".pgpass", "terraform.tfstate",
		"service-account.json", "credentials.json", "secrets.yaml":
		return true
	}
	if strings.HasSuffix(base, ".kdbx") {
		return true
	}
	return hasPathSuffix(lower, ".aws", "credentials") ||
		hasPathSuffix(lower, ".docker", "config.json") ||
		hasPathSuffix(lower, ".kube", "config") ||
		hasPathSuffix(lower, ".config", "gh", "hosts.yml")
}

func sshPrivateKeyName(name string) bool {
	if strings.HasSuffix(name, ".pub") {
		return false
	}
	for _, prefix := range []string{"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "id_xmss", "id_sk_"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func hasPathSuffix(components []string, suffix ...string) bool {
	if len(suffix) == 0 || len(components) < len(suffix) {
		return false
	}
	start := len(components) - len(suffix)
	for i := range suffix {
		if components[start+i] != suffix[i] {
			return false
		}
	}
	return true
}

func pathComponents(p string) []string {
	return strings.FieldsFunc(filepath.ToSlash(p), func(r rune) bool { return r == '/' })
}

func componentEqual(a, b string, fold bool) bool {
	if fold {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (t protectedTarget) matches(components []string, fold bool) bool {
	if len(t.parts) == 0 {
		return false
	}
	if !t.subtree && len(t.parts) == 1 {
		return len(components) > 0 && componentEqual(components[len(components)-1], t.parts[0], fold)
	}
	for i := 0; i+len(t.parts) <= len(components); i++ {
		match := true
		for j := range t.parts {
			if !componentEqual(components[i+j], t.parts[j], fold) {
				match = false
				break
			}
		}
		if match && (t.subtree || i+len(t.parts) == len(components)) {
			return true
		}
	}
	return false
}

func protectedCanonicalPathWithDirs(p string, extraDirs []string) bool {
	components := pathComponents(p)
	if len(components) == 0 {
		return false
	}
	fold := caseInsensitiveFS(filepath.Dir(p))
	for _, target := range protectedTargets {
		if target.matches(components, fold) {
			return true
		}
	}
	for _, dir := range extraDirs {
		if dir != "" && insideDir(dir, p) {
			return true
		}
	}
	return false
}

func protectedTargetPathWithDirs(p string, extraDirs []string) bool {
	if abs, ok := absoluteNoClean(p); ok {
		// On Windows a missing simple leaf otherwise walks the entire parent
		// twice. Check the leaf without following it, then resolve the parent.
		// Existing entries (including links) and uncertain results still go
		// through the full resolver. Never reuse a result across calls.
		if runtime.GOOS == "windows" && simpleLeaf(p) && filepath.IsLocal(p) {
			if _, err := os.Lstat(abs); os.IsNotExist(err) {
				if parent, err := evalSymlinks(filepath.Dir(abs)); err == nil {
					return protectedCanonicalPathWithDirs(filepath.Join(parent, p), extraDirs)
				}
			}
		}
		if canonical, ok := resolveExistingPrefix(abs); ok {
			return protectedCanonicalPathWithDirs(canonical, extraDirs)
		}
	}
	return protectedCanonicalPathWithDirs(filepath.Clean(strings.ReplaceAll(p, `\`, "/")), extraDirs)
}

func simpleLeaf(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return s != ""
}

func credentialProtectedCanonicalPathWithDirs(p string, extraDirs []string) bool {
	components := pathComponents(p)
	if len(components) == 0 {
		return false
	}
	fold := caseInsensitiveFS(filepath.Dir(p))
	for _, target := range protectedTargets {
		if target.category != "credentials" && target.category != "guard state" {
			continue
		}
		if target.matches(components, fold) {
			return true
		}
	}
	for _, dir := range extraDirs {
		if dir != "" && insideDir(dir, p) {
			return true
		}
	}
	return false
}

func credentialProtectedTargetPathWithDirs(p string, extraDirs []string) bool {
	if canonical, ok := canonicalPath(p); ok {
		return credentialProtectedCanonicalPathWithDirs(canonical, extraDirs)
	}
	return credentialProtectedCanonicalPathWithDirs(filepath.Clean(strings.ReplaceAll(p, `\`, "/")), extraDirs)
}

func protectedCategoryWithDirs(p string, extraDirs []string) string {
	canonical, ok := canonicalPath(p)
	if !ok {
		canonical = filepath.Clean(strings.ReplaceAll(p, `\`, "/"))
	}
	for _, dir := range extraDirs {
		if dir != "" && insideDir(dir, canonical) {
			return "guard state"
		}
	}
	components := pathComponents(canonical)
	if len(components) == 0 {
		return ""
	}
	fold := caseInsensitiveFS(filepath.Dir(canonical))
	for _, target := range protectedTargets {
		if target.matches(components, fold) {
			return target.category
		}
	}
	return ""
}

func isURLValue(s string) bool {
	i := strings.Index(s, "://")
	if i <= 0 || i > 16 {
		return false
	}
	for j := 0; j < i; j++ {
		c := s[j]
		ok := c == '+' || c == '-' || c == '.' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (j > 0 && c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}

func hasEgressScheme(s string) bool {
	i := strings.IndexByte(s, ':')
	if i <= 0 || i > 16 {
		return false
	}
	for j := 0; j < i; j++ {
		c := s[j]
		ok := c == '+' || c == '-' || c == '.' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (j > 0 && c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return egressSchemes[strings.ToLower(s[:i])]
}

func isIPAddress(s string) bool {
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return net.ParseIP(host) != nil
}

func isHostPort(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || port == "" {
		return false
	}
	n := 0
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
		if n > 65535 {
			return false
		}
	}
	if n == 0 {
		return false
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if net.ParseIP(host) != nil {
		return true
	}
	hasName := false
	for _, c := range host {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasName = true
			continue
		}
		if (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return hasName
}

func looksLikePath(s string) bool {
	if s == "" || len(s) > 400 || strings.ContainsAny(s, "\n\r\t") {
		return false
	}
	if strings.ContainsAny(s, `/\`) {
		return true
	}
	if strings.Contains(s, " ") {
		return false
	}
	i := strings.LastIndexByte(s, '.')
	return i > 0 && i < len(s)-1 && len(s)-i-1 <= 12
}

func hasPathSyntax(s string) bool {
	if strings.ContainsRune(s, 0) || strings.ContainsAny(s, "\n\r\t") || hasInvisible(s) {
		return true
	}
	if s != strings.TrimSpace(s) {
		return true
	}
	if s == "." || s == ".." || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~") {
		return true
	}
	if strings.HasSuffix(s, " ") || strings.HasSuffix(s, ".") {
		return true
	}
	if strings.ContainsAny(s, `/\`) || isWindowsDrivePath(s) {
		return true
	}
	return strings.ContainsAny(s, "$%")
}

func isWindowsDrivePath(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// hostFromArgument extracts only a lower-case host/domain. It deliberately
// drops path, query, fragment and userinfo.
func hostFromArgument(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "mailto:") {
		addr := s[len("mailto:"):]
		if i := strings.LastIndex(addr, "@"); i >= 0 {
			return normalizeHost(addr[i+1:])
		}
		return ""
	}
	if strings.HasPrefix(s, "//") {
		if u, err := url.Parse("http:" + s); err == nil {
			return normalizeHost(u.Hostname())
		}
	}
	if i := strings.Index(s, "://"); i > 0 {
		if u, err := url.Parse(s); err == nil {
			return normalizeHost(u.Hostname())
		}
	}
	if i := strings.IndexByte(s, ':'); i > 0 && egressSchemes[strings.ToLower(s[:i])] {
		if u, err := url.Parse(s); err == nil {
			if u.Hostname() != "" {
				return normalizeHost(u.Hostname())
			}
			if u.Opaque != "" {
				if j := strings.LastIndex(u.Opaque, "@"); j >= 0 {
					return normalizeHost(u.Opaque[j+1:])
				}
			}
		}
		return ""
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return normalizeHost(strings.TrimPrefix(strings.TrimSuffix(s, "]"), "["))
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func hostMatches(host string, patterns []string) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	for _, p := range patterns {
		p = normalizeHost(p)
		if p == host {
			return true
		}
		if strings.ContainsAny(p, "*?[") {
			if ok, err := path.Match(p, host); err == nil && ok {
				return true
			}
		}
	}
	return false
}

func stripInvisible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !isInvisible(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func hasInvisible(s string) bool {
	for _, r := range s {
		if isInvisible(r) {
			return true
		}
	}
	return false
}

func isInvisible(r rune) bool {
	switch {
	case r == 0x00AD, r == 0x061C, r == 0x115F, r == 0x1160, r == 0x17B4, r == 0x17B5,
		r == 0x180E, r == 0x200B, r == 0x200C, r == 0x200D, r == 0x200E, r == 0x200F,
		r >= 0x202A && r <= 0x202E,
		r >= 0x2060 && r <= 0x206F,
		r == 0x2800,
		r >= 0x1D173 && r <= 0x1D17A,
		r >= 0xFE00 && r <= 0xFE0F,
		r == 0xFEFF,
		r >= 0xFFF9 && r <= 0xFFFB,
		r == 0xFFFC,
		r >= 0xE0000 && r <= 0xE007F,
		r >= 0xE0100 && r <= 0xE01EF:
		return true
	}
	return unicode.IsControl(r)
}
