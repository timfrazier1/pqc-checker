//go:build windows

package platform

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Env returns the current user's folders. AppData locations come from the
// Known Folder API (the user's profile settings), not from environment
// variables, so they cannot be pointed elsewhere by a modified environment.
func Env(home string) UserEnv {
	e := UserEnv{Home: home}
	if p, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0); err == nil {
		e.LocalAppData = p
	} else {
		e.LocalAppData = filepath.Join(home, "AppData", "Local")
	}
	if p, err := windows.KnownFolderPath(windows.FOLDERID_RoamingAppData, 0); err == nil {
		e.RoamingAppData = p
	} else {
		e.RoamingAppData = filepath.Join(home, "AppData", "Roaming")
	}
	return e
}

// DefaultReportDir is the user's Documents folder (following OneDrive or
// folder redirection) + "PQC Checker Reports"; falls back to the home folder.
func DefaultReportDir(home string) string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_Documents, 0); err == nil && p != "" {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			return filepath.Join(p, ReportFolderName)
		}
	}
	return filepath.Join(home, ReportFolderName)
}

// systemDNSSuffixes reads the DNS suffix search list (policy and local
// settings, read-only) and each network adapter's connection suffix.
func systemDNSSuffixes() []string {
	var out []string
	for _, k := range []struct{ path, value string }{
		{`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "SearchList"},
		{`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "PrimaryDnsSuffix"},
		{`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, "SearchList"},
		{`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, "Domain"},
		{`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, "NV Domain"},
	} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, k.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		if v, _, err := key.GetStringValue(k.value); err == nil {
			out = append(out, SplitSuffixList(v)...)
		}
		key.Close()
	}
	return append(out, adapterSuffixes()...)
}

func adapterSuffixes() []string {
	size := uint32(15000)
	for range 3 {
		buf := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER, 0, aa, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil
		}
		var out []string
		for a := aa; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp || a.DnsSuffix == nil {
				continue
			}
			if s := windows.UTF16PtrToString(a.DnsSuffix); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

var procGetConsoleProcessList = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleProcessList")

// OwnsConsole reports whether this process is the only one attached to its
// console - i.e. it was started by double-clicking in Explorer, so Windows
// will close the window the moment the program exits.
func OwnsConsole() bool {
	var pids [4]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return n == 1
}
