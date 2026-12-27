using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace EwwoNet
{
    internal static partial class Program
    {
        [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
        internal static extern int DnsFlushResolverCacheNative();

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        private static extern bool DestroyIcon(IntPtr handle);

        [DllImport("wininet.dll", CharSet = CharSet.Auto, SetLastError = true)]
        private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        private static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        private static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

        [DllImport("shell32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        public static extern void SHChangeNotify(uint wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr FindWindow(string lpClassName, string lpWindowName);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr FindWindowEx(IntPtr parentHandle, IntPtr childAfter, string className, string windowTitle);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetClientRect(IntPtr hWnd, out RECT lpRect);

        public static bool IsProtectedVpnText(string lowerText)
        {
            if (string.IsNullOrEmpty(lowerText)) return false;
            for (int i = 0; i < ProtectedVpnKeywords.Length; i++)
            {
                if (lowerText.Contains(ProtectedVpnKeywords[i]))
                {
                    return true;
                }
            }
            return false;
        }

        public static bool IsEwwoAdapterOnly(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            string lower = text.ToLowerInvariant();
            if (!lower.Contains("ewwo")) return false;
            return !IsProtectedVpnText(lower);
        }

        public static void RefreshNotificationArea()
        {
            try
            {
                IntPtr hTray = FindWindow("Shell_TrayWnd", null);
                if (hTray != IntPtr.Zero)
                {
                    IntPtr hNotify = FindWindowEx(hTray, IntPtr.Zero, "TrayNotifyWnd", null);
                    if (hNotify != IntPtr.Zero)
                    {
                        IntPtr hPager = FindWindowEx(hNotify, IntPtr.Zero, "SysPager", null);
                        IntPtr hToolbar = FindWindowEx((hPager != IntPtr.Zero) ? hPager : hNotify, IntPtr.Zero, "ToolbarWindow32", null);
                        if (hToolbar != IntPtr.Zero)
                        {
                            RefreshToolbarWindow(hToolbar);
                        }
                    }
                }
                IntPtr hOverflow = FindWindow("NotifyIconOverflowWindow", null);
                if (hOverflow != IntPtr.Zero)
                {
                    IntPtr hToolbar = FindWindowEx(hOverflow, IntPtr.Zero, "ToolbarWindow32", null);
                    if (hToolbar != IntPtr.Zero)
                    {
                        RefreshToolbarWindow(hToolbar);
                    }
                }
            }
            catch
            {
            }
        }

        private static void RefreshToolbarWindow(IntPtr hToolbar)
        {
            try
            {
                RECT rect;
                if (!GetClientRect(hToolbar, out rect))
                {
                    return;
                }
                for (int i = 0; i < rect.Right; i += 6)
                {
                    for (int j = 0; j < rect.Bottom; j += 6)
                    {
                        IntPtr lParam = (IntPtr)((j << 16) | (i & 0xFFFF));
                        SendMessage(hToolbar, 512u, IntPtr.Zero, lParam);
                    }
                }
            }
            catch
            {
            }
        }

        public static void ResetWinINetProxyNative()
        {
            try
            {
                INTERNET_PER_CONN_OPTION[] opts = new INTERNET_PER_CONN_OPTION[1];
                opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
                opts[0].dwValue = (IntPtr)PROXY_TYPE_DIRECT;
                int cbOpt = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION));
                IntPtr pOpt = Marshal.AllocCoTaskMem(cbOpt);
                Marshal.StructureToPtr(opts[0], pOpt, false);
                INTERNET_PER_CONN_OPTION_LIST list = new INTERNET_PER_CONN_OPTION_LIST();
                list.dwSize = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION_LIST));
                list.pszConnection = IntPtr.Zero;
                list.dwOptionCount = 1;
                list.dwOptionError = 0;
                list.pOptions = pOpt;
                IntPtr pList = Marshal.AllocCoTaskMem(list.dwSize);
                Marshal.StructureToPtr(list, pList, false);
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, pList, list.dwSize);
                Marshal.FreeCoTaskMem(pOpt);
                Marshal.FreeCoTaskMem(pList);
            }
            catch
            {
            }
            bool hadOwnedProxy = false;
            int ownedPort = LoadProxyPortFromConfig(AppDomain.CurrentDomain.BaseDirectory);
            if (ownedPort <= 0 || ownedPort > 65535) ownedPort = 9090;
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", true))
                {
                    if (key != null)
                    {
                        bool extAg = IsExternalAgProcessRunning();
                        string curServer = key.GetValue("ProxyServer") as string;
                        int curPort = 0;
                        bool serverIsEwwo = !string.IsNullOrEmpty(curServer) &&
                            TryParseLoopbackProxyPort(curServer, out curPort) &&
                            (curPort == ownedPort || curPort == 9090 || (curPort == 53129 && !extAg));
                        string ovr = key.GetValue("ProxyOverride") as string;
                        bool ovrIsEwwo = !string.IsNullOrEmpty(ovr) &&
                            (ovr.IndexOf("127.65.71.", StringComparison.OrdinalIgnoreCase) >= 0 ||
                             (ovr.IndexOf("gosuslugi.ru", StringComparison.OrdinalIgnoreCase) >= 0 &&
                              ovr.IndexOf("xn--p1ai", StringComparison.OrdinalIgnoreCase) >= 0));

                        if (serverIsEwwo || ovrIsEwwo || string.IsNullOrEmpty(curServer))
                        {
                            hadOwnedProxy = serverIsEwwo;
                            if (serverIsEwwo || string.IsNullOrEmpty(curServer))
                            {
                                key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                                try { key.DeleteValue("ProxyServer", false); } catch { }
                            }
                            if (ovrIsEwwo)
                            {
                                try { key.DeleteValue("ProxyOverride", false); } catch { }
                            }
                        }
                        try
                        {
                            string pac = key.GetValue("AutoConfigURL") as string;
                            int pacPort = 0;
                            if (!string.IsNullOrEmpty(pac) && TryParseLoopbackProxyPort(pac, out pacPort) &&
                                (pacPort == ownedPort || pacPort == 9090 || (pacPort == 53129 && !extAg)))
                            {
                                key.DeleteValue("AutoConfigURL", false);
                            }
                        }
                        catch { }
                        try { key.DeleteSubKeyTree("EwwoNetBackup", false); } catch { }
                    }
                }
                if (hadOwnedProxy)
                {
                    using (RegistryKey connKey = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections", true))
                    {
                        if (connKey != null)
                        {
                            using (MemoryStream ms = new MemoryStream())
                            using (BinaryWriter bw = new BinaryWriter(ms))
                            {
                                bw.Write(70u);
                                bw.Write(5u);
                                bw.Write(1u);
                                bw.Write(0u);
                                bw.Write(0u);
                                bw.Write(0u);
                                bw.Write(new byte[32]);
                                byte[] value = ms.ToArray();
                                connKey.SetValue("DefaultConnectionSettings", value, RegistryValueKind.Binary);
                                connKey.SetValue("SavedLegacySettings", value, RegistryValueKind.Binary);
                            }
                        }
                    }
                }
            }
            catch
            {
            }
            NotifyWindowsNetworkSettings();
        }

        public static void NotifyWindowsNetworkSettings()
        {
            try
            {
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
            }
            catch
            {
            }
        }

        public static void BroadcastEnvironmentChange()
        {
            try
            {
                UIntPtr res;
                SendMessageTimeout(HWND_BROADCAST, WM_SETTINGCHANGE, UIntPtr.Zero, "Environment", SMTO_ABORTIFHUNG, 2000u, out res);
            }
            catch
            {
            }
        }

        private static void CleanupStaleAllProxyEnv()
        {
            CleanupStaleAllProxyEnv(LoadProxyPortFromConfig(AppDomain.CurrentDomain.BaseDirectory));
        }

        private static void CleanupStaleAllProxyEnv(int ownedProxyPort)
        {
            // Clean stale ALL_PROXY/all_proxy and leftover EwwoNet loopback HTTP_PROXY/HTTPS_PROXY/AG_LS_PROXY
            // (e.g. http://127.0.0.1:9090); preserve external proxies and external AG_LS_PROXY (:53129).
            if (ownedProxyPort <= 0 || ownedProxyPort > 65535) ownedProxyPort = 9090;
            bool changed = false;
            try
            {
                using (RegistryKey envKey = Registry.CurrentUser.OpenSubKey("Environment", true))
                {
                    if (envKey != null)
                    {
                        string[] staleKeys = new string[] { "ALL_PROXY", "all_proxy" };
                        foreach (string name in staleKeys)
                        {
                            try
                            {
                                if (envKey.GetValue(name) != null)
                                {
                                    envKey.DeleteValue(name, false);
                                    changed = true;
                                }
                            }
                            catch { }
                        }

                        string[] httpProxyKeys = new string[] { "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "AG_LS_PROXY", "ag_ls_proxy" };
                        foreach (string name in httpProxyKeys)
                        {
                            try
                            {
                                object rawVal = envKey.GetValue(name);
                                string val = rawVal == null ? string.Empty : rawVal.ToString().Trim();
                                int lp = 0;
                                if (TryParseLoopbackProxyPort(val, out lp) && (lp == ownedProxyPort || lp == 9090))
                                {
                                    envKey.DeleteValue(name, false);
                                    changed = true;
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }

            try
            {
                if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ALL_PROXY")))
                {
                    Environment.SetEnvironmentVariable("ALL_PROXY", null, EnvironmentVariableTarget.Process);
                }
                if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("all_proxy")))
                {
                    Environment.SetEnvironmentVariable("all_proxy", null, EnvironmentVariableTarget.Process);
                }
            }
            catch { }

            if (changed)
            {
                BroadcastEnvironmentChange();
                Log("CleanupStaleAllProxyEnv: Removed stale proxy env vars from HKCU\\Environment (external AG_LS_PROXY preserved).");
            }
        }

        internal static int RunCoreCleanupOneShot(string baseDir)
        {
            try
            {
                if (string.IsNullOrEmpty(baseDir))
                {
                    baseDir = AppDomain.CurrentDomain.BaseDirectory;
                }
                string coreExe = Path.Combine(baseDir, "ewwonet_core.exe");
                if (!File.Exists(coreExe))
                {
                    return -1;
                }
                ProcessStartInfo psi = new ProcessStartInfo(coreExe, "--cleanup");
                psi.WorkingDirectory = baseDir;
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return -1;
                    if (!p.WaitForExit(13000))
                    {
                        Log("RunCoreCleanupOneShot: ewwonet_core --cleanup timed out (13000ms), killing hung cleanup process...");
                        try
                        {
                            p.Kill();
                            p.WaitForExit(1500);
                        }
                        catch { }
                        return -1;
                    }
                    Log("RunCoreCleanupOneShot: ewwonet_core --cleanup exited with code " + p.ExitCode);
                    return p.ExitCode;
                }
            }
            catch (Exception ex)
            {
                Log("RunCoreCleanupOneShot warning: " + ex.Message);
                return -1;
            }
        }

        internal static void RemoveBrowserQuicPolicies()
        {
            string[] browserPolicyKeys = new string[]
            {
                "Software\\Policies\\Google\\Chrome",
                "Software\\Policies\\Microsoft\\Edge",
                "Software\\Policies\\BraveSoftware\\Brave",
                "Software\\Policies\\Vivaldi",
                "Software\\Policies\\Opera Software",
                "Software\\Policies\\YandexBrowser"
            };
            bool restoredFromBackup = false;
            bool allRestored = true;
            try
            {
                using (RegistryKey backupRoot = Registry.CurrentUser.OpenSubKey("Software\\Ewwo\\EwwoNet\\BrowserPolicyBackup", true))
                {
                    if (backupRoot != null)
                    {
                        string[] snapNames = backupRoot.GetSubKeyNames();
                        if (snapNames.Length > 0)
                        {
                            restoredFromBackup = true;
                            foreach (string safeName in snapNames)
                            {
                                try
                                {
                                    using (RegistryKey snap = backupRoot.OpenSubKey(safeName, false))
                                    {
                                        if (snap == null) continue;
                                        string subKey = snap.GetValue("SubKey") as string;
                                        if (string.IsNullOrEmpty(subKey)) continue;
                                        using (RegistryKey target = Registry.CurrentUser.OpenSubKey(subKey, true))
                                        {
                                            if (target != null)
                                            {
                                                object hadQuic = snap.GetValue("HadQuic");
                                                if (hadQuic != null && Convert.ToInt32(hadQuic) == 1)
                                                {
                                                    object prevQuic = snap.GetValue("PrevQuic");
                                                    if (prevQuic != null) target.SetValue("QuicAllowed", prevQuic, snap.GetValueKind("PrevQuic"));
                                                }
                                                else
                                                {
                                                    target.DeleteValue("QuicAllowed", false);
                                                }
                                                object hadDoh = snap.GetValue("HadDoh");
                                                if (hadDoh != null && Convert.ToInt32(hadDoh) == 1)
                                                {
                                                    object prevDoh = snap.GetValue("PrevDoh");
                                                    if (prevDoh != null) target.SetValue("DnsOverHttpsMode", prevDoh, snap.GetValueKind("PrevDoh"));
                                                }
                                                else
                                                {
                                                    target.DeleteValue("DnsOverHttpsMode", false);
                                                }
                                            }
                                        }
                                    }
                                    backupRoot.DeleteSubKeyTree(safeName, false);
                                }
                                catch { allRestored = false; }
                            }
                        }
                    }
                }
                if (allRestored)
                {
                    try { Registry.CurrentUser.DeleteSubKeyTree("Software\\Ewwo\\EwwoNet\\BrowserPolicyBackup", false); } catch { }
                }
            }
            catch { allRestored = false; }

            if (!restoredFromBackup)
            {
                // Fallback for legacy installs that wrote HKCU QuicAllowed=0 / DnsOverHttpsMode=off without a backup.
                foreach (string bpk in browserPolicyKeys)
                {
                    try
                    {
                        using (RegistryKey key = Registry.CurrentUser.OpenSubKey(bpk, true))
                        {
                            if (key != null)
                            {
                                object qv = key.GetValue("QuicAllowed");
                                if (qv != null && qv is int && (int)qv == 0)
                                    key.DeleteValue("QuicAllowed", false);
                                string dv = key.GetValue("DnsOverHttpsMode") as string;
                                if (string.Equals(dv, "off", StringComparison.OrdinalIgnoreCase))
                                    key.DeleteValue("DnsOverHttpsMode", false);
                            }
                        }
                    }
                    catch { }
                }
            }

            // Also clean stranded legacy HKLM values written by <= v2.10.237 (exact 0 / "off" only).
            RegistryView[] views = Environment.Is64BitOperatingSystem
                ? new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 }
                : new RegistryView[] { RegistryView.Default };
            foreach (string bpk in browserPolicyKeys)
            {
                foreach (RegistryView rv in views)
                {
                    try
                    {
                        using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, rv))
                        using (RegistryKey key = hklm.OpenSubKey(bpk, true))
                        {
                            if (key != null)
                            {
                                object qv = key.GetValue("QuicAllowed");
                                if (qv != null && qv is int && (int)qv == 0)
                                    key.DeleteValue("QuicAllowed", false);
                                string dv = key.GetValue("DnsOverHttpsMode") as string;
                                if (string.Equals(dv, "off", StringComparison.OrdinalIgnoreCase))
                                    key.DeleteValue("DnsOverHttpsMode", false);
                            }
                        }
                    }
                    catch { }
                }
            }
        }

        internal static bool IsExternalAgProcessRunning()
        {
            Process[] procs = null;
            try
            {
                procs = Process.GetProcesses();
                for (int i = 0; i < procs.Length; i++)
                {
                    Process p = procs[i];
                    if (p == null) continue;
                    try
                    {
                        string name = (p.ProcessName ?? "").Trim();
                        if (name.Equals("ag_dns", StringComparison.OrdinalIgnoreCase) ||
                            name.StartsWith("ag_", StringComparison.OrdinalIgnoreCase))
                        {
                            return true;
                        }
                    }
                    catch { }
                }
            }
            catch { }
            finally
            {
                if (procs != null)
                {
                    for (int i = 0; i < procs.Length; i++)
                    {
                        try { if (procs[i] != null) procs[i].Dispose(); } catch { }
                    }
                }
            }
            return false;
        }

        internal static bool TryParseLoopbackProxyPort(string rawVal, out int port)
        {
            port = 0;
            if (string.IsNullOrEmpty(rawVal)) return false;
            string[] parts = rawVal.Split(new char[] { ';', ' ', '	' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                string token = parts[i].Trim();
                int eq = token.IndexOf('=');
                if (eq >= 0 && eq + 1 < token.Length)
                {
                    token = token.Substring(eq + 1).Trim();
                }
                try
                {
                    Uri uri;
                    string candidate = (token.IndexOf("://", StringComparison.Ordinal) >= 0) ? token : ("http://" + token);
                    if (Uri.TryCreate(candidate, UriKind.Absolute, out uri))
                    {
                        string host = (uri.Host ?? "").Trim().Trim('[', ']').ToLowerInvariant();
                        if ((host == "127.0.0.1" || host == "localhost" || host == "::1") && uri.Port > 0 && uri.Port <= 65535)
                        {
                            port = uri.Port;
                            return true;
                        }
                    }
                }
                catch { }
            }
            return false;
        }

        internal static bool IsLocalTcpPortListening(int port)
        {
            if (port <= 0 || port > 65535) return false;
            try
            {
                using (TcpClient client = new TcpClient())
                {
                    IAsyncResult ar = client.BeginConnect(IPAddress.Loopback, port, null, null);
                    using (WaitHandle wh = ar.AsyncWaitHandle)
                    {
                        if (!wh.WaitOne(80, false)) return false;
                        client.EndConnect(ar);
                        return true;
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        internal static bool IsEwwoLoopbackAgProxyValue(string rawVal)
        {
            return IsEwwoLoopbackAgProxyValue(rawVal, 9090);
        }

        internal static bool IsEwwoLoopbackAgProxyValue(string rawVal, int ownedProxyPort)
        {
            int port;
            if (!TryParseLoopbackProxyPort(rawVal, out port))
            {
                return false;
            }
            return port == 53129 || port == 9090 || (ownedProxyPort > 0 && port == ownedProxyPort);
        }

        internal static void CleanupProxyEnvVarsWithSafeAgCheck()
        {
            CleanupProxyEnvVarsWithSafeAgCheck(LoadProxyPortFromConfig(AppDomain.CurrentDomain.BaseDirectory));
        }

        internal static void CleanupProxyEnvVarsWithSafeAgCheck(int ownedProxyPort)
        {
            if (ownedProxyPort <= 0 || ownedProxyPort > 65535) ownedProxyPort = 9090;
            bool envChanged = false;
            bool removedOwnAgProxy = false;
            try
            {
                using (RegistryKey envKey = Registry.CurrentUser.OpenSubKey("Environment", true))
                {
                    if (envKey != null)
                    {
                        try { envKey.DeleteSubKeyTree("EwwoNetBackup", false); } catch { }

                        string[] envVars = new string[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy" };
                        foreach (string name in envVars)
                        {
                            try
                            {
                                string valStr = envKey.GetValue(name) as string;
                                if (string.IsNullOrEmpty(valStr)) continue;
                                bool isOwned = false;
                                if (name.Equals("NO_PROXY", StringComparison.OrdinalIgnoreCase))
                                {
                                    isOwned = valStr.IndexOf(".gosuslugi.ru", StringComparison.OrdinalIgnoreCase) >= 0 &&
                                              valStr.IndexOf(".xn--p1ai", StringComparison.OrdinalIgnoreCase) >= 0;
                                }
                                else
                                {
                                    int pPort = 0;
                                    isOwned = TryParseLoopbackProxyPort(valStr, out pPort) &&
                                              (pPort == ownedProxyPort || pPort == 9090 || (pPort == 53129 && !IsExternalAgProcessRunning()));
                                }
                                if (isOwned)
                                {
                                    envKey.DeleteValue(name, false);
                                    envChanged = true;
                                }
                            }
                            catch { }
                        }

                        bool externalAgRunning = IsExternalAgProcessRunning();
                        string[] agVars = new string[] { "AG_LS_PROXY", "ag_ls_proxy" };
                        foreach (string agName in agVars)
                        {
                            try
                            {
                                string rawStr = envKey.GetValue(agName) as string;
                                int agPort = 0;
                                if (rawStr != null && TryParseLoopbackProxyPort(rawStr, out agPort))
                                {
                                    bool isOwnedMainPort = (agPort == ownedProxyPort || agPort == 9090);
                                    bool isDeadCompatOrLoopback = (agPort == 53129 || !IsLocalTcpPortListening(agPort)) && !externalAgRunning;
                                    if (isOwnedMainPort || isDeadCompatOrLoopback)
                                    {
                                        envKey.DeleteValue(agName, false);
                                        envChanged = true;
                                        removedOwnAgProxy = true;
                                        Log("Cleanup: removed loopback " + agName + " (" + rawStr + ").");
                                    }
                                    else
                                    {
                                        Log("Cleanup: preserved " + agName + " (" + rawStr + ") because external ag_dns/ag_* process is running.");
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }

            try
            {
                string[] procClear = new string[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy" };
                foreach (string name in procClear)
                {
                    if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable(name)))
                    {
                        Environment.SetEnvironmentVariable(name, null, EnvironmentVariableTarget.Process);
                    }
                }
                if (removedOwnAgProxy)
                {
                    string procAg = Environment.GetEnvironmentVariable("AG_LS_PROXY", EnvironmentVariableTarget.Process);
                    if (!string.IsNullOrEmpty(procAg) && IsEwwoLoopbackAgProxyValue(procAg, ownedProxyPort))
                    {
                        Environment.SetEnvironmentVariable("AG_LS_PROXY", null, EnvironmentVariableTarget.Process);
                    }
                }
            }
            catch { }

            if (envChanged)
            {
                BroadcastEnvironmentChange();
            }
        }
    }
}
