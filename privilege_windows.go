//go:build windows

package main

import "golang.org/x/sys/windows"

// privileged reports whether yamn runs as an administrator: elevated (run as
// administrator, or as SYSTEM), or with the Administrators group active in
// its token, as when UAC is off.  An administrator's ordinary process under
// UAC has the group only for deny, and may run.  Under Wine every user looks
// like an administrator, whatever they are on the host.
func privileged() (string, bool) {
	if windows.NewLazySystemDLL("ntdll.dll").NewProc("wine_get_version").Find() == nil {
		return "", false
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		return "an administrator", true
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return "", false
	}
	// Token 0 checks the token of the calling thread.
	member, err := windows.Token(0).IsMember(admins)
	return "an administrator", err == nil && member
}
