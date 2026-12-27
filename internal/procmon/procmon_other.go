//go:build !windows

package procmon

// GetExeByPID returns "" on non-Windows platforms where Windows Toolhelp32 inspection is unavailable.
func GetExeByPID(_ uint32) string {
	return ""
}

// GetProcessDetailsByPID returns empty metadata on non-Windows platforms.
func GetProcessDetailsByPID(_ uint32) (exe, fullPath string) {
	return "", ""
}

// GetProcessInfoByPort returns (0, "") on non-Windows platforms.
func GetProcessInfoByPort(_ string, _ uint16) (uint32, string) {
	return 0, ""
}

// GetProcessDetailsByPort returns empty metadata on non-Windows platforms.
func GetProcessDetailsByPort(_ string, _ uint16) (uint32, string, string) {
	return 0, "", ""
}

// GetProcessInfoByAddr returns (0, "") on non-Windows platforms.
func GetProcessInfoByAddr(_, _ string, _ uint16) (uint32, string) {
	return 0, ""
}

// GetProcessDetailsByAddr returns empty metadata on non-Windows platforms.
func GetProcessDetailsByAddr(_, _ string, _ uint16) (uint32, string, string) {
	return 0, "", ""
}
