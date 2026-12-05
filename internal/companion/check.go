package companion

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// The outcome of one deployment check: a CheckPassed or a CheckFailed.
type CheckResult interface {
	// Returns the result as one report line, such as "[PASS] name: message".
	String() string
	Passed() bool
	checkName() string
}

// A check that passed, with a short confirmation of what it found.
type CheckPassed struct{ Name, Confirmation string }

// A check that failed, with a hint that fixes it.
type CheckFailed struct{ Name, Fix string }

func (r CheckPassed) String() string    { return fmt.Sprintf("[PASS] %s: %s", r.Name, r.Confirmation) }
func (r CheckFailed) String() string    { return fmt.Sprintf("[FAIL] %s: %s", r.Name, r.Fix) }
func (CheckPassed) Passed() bool        { return true }
func (CheckFailed) Passed() bool        { return false }
func (r CheckPassed) checkName() string { return r.Name }
func (r CheckFailed) checkName() string { return r.Name }

// Checks whether every result passed.
func AllPass(results []CheckResult) bool {
	return !slices.ContainsFunc(results, func(r CheckResult) bool { return !r.Passed() })
}

// Returns one result for each check of the companion user's deployment. The
// checks only read, so they need no root.
func Check(cfg Config) []CheckResult {
	cfg.defaults()
	companionUser := cfg.companionUsername()
	acct, userErr := lookupAccount(companionUser)
	c := companion{account: acct, home: cfg.homeDir()}
	home := c.home.Dir()
	perm, permErr := home.perm()
	owner, ownerErr := home.ownerUID()
	// systemd-logind keeps a file for each user with linger enabled.
	lingerFile := filepath.Join("/var/lib/systemd/linger", companionUser)
	unitFile := c.home.UnitDir().UnitFile(daemonUnit)

	return []CheckResult{
		checkResult("companion user exists", userErr == nil,
			fmt.Sprintf("user %q found (uid=%d)", companionUser, c.uid),
			cfg.provisionHint()),
		cfg.checkDirExists("home directory exists", home),
		checkResult("home directory mode 0700", permErr == nil && perm == 0700,
			"home directory has correct permissions (0700)",
			fmt.Sprintf("run: sudo chmod 0700 %s", home)),
		checkResult("home directory owned by companion user", userErr == nil && ownerErr == nil && owner == c.uid,
			fmt.Sprintf("home directory owned by %q", companionUser),
			fmt.Sprintf("run: sudo chown %s:%s %s", companionUser, companionUser, home)),
		cfg.checkDirExists("gopass config directory exists", c.home.GopassDir()),
		cfg.checkDirExists("GPG home directory exists", c.home.GnupgDir()),
		cfg.checkInstalled("D-Bus policy file exists", "policy file", dbusPolicyPath, fileExists(dbusPolicyPath)),
		cfg.checkInstalled("systemd user unit file exists", "unit file", unitFile, unitFile.Exists()),
		cfg.checkPAMConfig(pamConfigPath),
		cfg.checkPAMInclude(),
		checkResult("systemd linger enabled", fileExists(lingerFile),
			fmt.Sprintf("linger enabled for %q (%s exists)", companionUser, lingerFile),
			fmt.Sprintf("run: sudo loginctl enable-linger %s", companionUser)),
	}
}

// Checks that provision created the directory dir.
func (c Config) checkDirExists(name string, dir companionDir) CheckResult {
	return c.checkInstalled(name, "directory", dir, dir.isDir())
}

// Checks that something provision installs at path, a what, exists.
func (c Config) checkInstalled(name, what string, path any, exists bool) CheckResult {
	return checkResult(name, exists, fmt.Sprintf("%s %q exists", what, path), c.provisionHint())
}

// Checks that the PAM config at path is the one provision writes for c's
// companion user.
func (c Config) checkPAMConfig(path string) CheckResult {
	companionUser := c.companionUsername()
	want, err := pamConfig(companionUser)
	if err != nil {
		return CheckFailed{Name: "PAM config current", Fix: err.Error()}
	}
	got, readErr := os.ReadFile(path)
	current := readErr == nil && bytes.Equal(got, want)
	return checkResult("PAM config current", current,
		fmt.Sprintf("PAM config %q starts %s for %q", path, daemonUnit, companionUser),
		c.provisionHint(),
	)
}

// Checks that the login session stack includes the PAM config.
func (c Config) checkPAMInclude() CheckResult {
	stack, err := findSessionStack()
	if err != nil {
		return CheckFailed{Name: "PAM config included", Fix: err.Error()}
	}
	included := stack.includesHook()
	return checkResult("PAM config included", included,
		fmt.Sprintf("session stack %q has %q", stack.path, pamIncludeLine),
		c.provisionHint(),
	)
}

// Returns the result of the check name: passed with passMsg when ok, failed
// with the fix hint fixMsg otherwise.
func checkResult(name string, ok bool, passMsg, fixMsg string) CheckResult {
	if ok {
		return CheckPassed{Name: name, Confirmation: passMsg}
	}
	return CheckFailed{Name: name, Fix: fixMsg}
}

// Returns the fix hint for anything provision installs.
func (c Config) provisionHint() string {
	return fmt.Sprintf("run: sudo secrets-dispatcher provision --user %s", c.DesktopUser)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
