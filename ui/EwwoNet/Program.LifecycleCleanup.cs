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
        private static void EnsureQUICGuardAndPolicies()
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    if (isExiting) return;
                    RunHiddenProcess("netsh", "advfirewall firewall delete rule name=\"EwwoNet_QUIC_Guard\"", 1500);
                    Log("EnsureQUICGuardAndPolicies: Legacy firewall rule EwwoNet_QUIC_Guard removed.");

                    string[] allPolicies = new string[]
                    {
                        "Software\\Policies\\Google\\Chrome",
                        "Software\\Policies\\Microsoft\\Edge",
                        "Software\\Policies\\BraveSoftware\\Brave",
                        "Software\\Policies\\Vivaldi",
                        "Software\\Policies\\Opera Software",
                        "Software\\Policies\\YandexBrowser"
                    };
                    using (RegistryKey backupRoot = Registry.CurrentUser.CreateSubKey("Software\\Ewwo\\EwwoNet\\BrowserPolicyBackup"))
                    {
                        foreach (string subKey in allPolicies)
                        {
                            if (isExiting) return;
                            try
                            {
                                using (RegistryKey key = Registry.CurrentUser.CreateSubKey(subKey))
                                {
                                    if (key == null) continue;
                                    if (backupRoot != null)
                                    {
                                        string safeName = subKey.Replace("\\", "_");
                                        bool hasSnap;
                                        using (RegistryKey existingSnap = backupRoot.OpenSubKey(safeName, false))
                                        {
                                            hasSnap = (existingSnap != null);
                                        }
                                        if (!hasSnap)
                                        {
                                            using (RegistryKey snap = backupRoot.CreateSubKey(safeName))
                                            {
                                                if (snap != null)
                                                {
                                                    snap.SetValue("SubKey", subKey, RegistryValueKind.String);
                                                    object prevQuic = key.GetValue("QuicAllowed");
                                                    if (prevQuic != null)
                                                    {
                                                        snap.SetValue("HadQuic", 1, RegistryValueKind.DWord);
                                                        snap.SetValue("PrevQuic", prevQuic, key.GetValueKind("QuicAllowed"));
                                                    }
                                                    object prevDoh = key.GetValue("DnsOverHttpsMode");
                                                    if (prevDoh != null)
                                                    {
                                                        snap.SetValue("HadDoh", 1, RegistryValueKind.DWord);
                                                        snap.SetValue("PrevDoh", prevDoh, key.GetValueKind("DnsOverHttpsMode"));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    key.SetValue("QuicAllowed", 0, RegistryValueKind.DWord);
                                    key.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                                    if (!subKey.EndsWith("YandexBrowser", StringComparison.OrdinalIgnoreCase))
                                    {
                                        key.DeleteValue("PostQuantumKeyAgreementEnabled", false);
                                    }
                                }
                            }
                            catch { }
                        }
                    }

                    Log("EnsureQUICGuardAndPolicies: Chromium policies synced (QuicAllowed=0, DnsOverHttpsMode=off, stale PostQuantumKeyAgreementEnabled removed).");
                }
                catch (Exception ex)
                {
                    Log("EnsureQUICGuardAndPolicies error: " + ex.Message);
                }
            });
        }

        internal static void CleanupEwwoNrptAndNetworkProfiles()
        {
            bool externalAgActive = IsExternalAgProcessRunning();
            RegistryView[] views = Environment.Is64BitOperatingSystem
                ? new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 }
                : new RegistryView[] { RegistryView.Default };

            foreach (RegistryView view in views)
            {
                try
                {
                    using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                    {
                        try
                        {
                            using (RegistryKey nrptParent = hklm.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig", true))
                            {
                                if (nrptParent != null)
                                {
                                    try { nrptParent.DeleteSubKeyTree("{E7700001-4E57-4F4E-9090-000000000001}", false); } catch { }
                                    try { nrptParent.DeleteSubKeyTree("{E7700002-4E57-4F4E-9090-000000000002}", false); } catch { }
                                    foreach (string sk in nrptParent.GetSubKeyNames())
                                    {
                                        bool isEwwoRule = false;
                                        try
                                        {
                                            using (RegistryKey sub = nrptParent.OpenSubKey(sk, false))
                                            {
                                                if (sub != null)
                                                {
                                                    string disp = sub.GetValue("DisplayName") as string;
                                                    string comment = sub.GetValue("Comment") as string;
                                                    string ns = (sub.GetValue("GenericDNSServers") as string) ?? (sub.GetValue("NameServers") as string) ?? "";
                                                    if (IsEwwoNrptCommentOrName(disp, comment))
                                                    {
                                                        isEwwoRule = true;
                                                    }
                                                    else if (!externalAgActive &&
                                                        ((!string.IsNullOrEmpty(comment) && comment.IndexOf("AG_UNLOCKER", StringComparison.OrdinalIgnoreCase) >= 0) ||
                                                         (!string.IsNullOrEmpty(disp) && disp.IndexOf("AG Unlocker", StringComparison.OrdinalIgnoreCase) >= 0) ||
                                                         ns.IndexOf("127.0.0.53", StringComparison.OrdinalIgnoreCase) >= 0))
                                                    {
                                                        isEwwoRule = true;
                                                    }
                                                }
                                            }
                                        }
                                        catch { }
                                        if (isEwwoRule)
                                        {
                                            try { nrptParent.DeleteSubKeyTree(sk, false); } catch { }
                                        }
                                    }
                                }
                            }
                        }
                        catch { }

                        try
                        {
                            using (RegistryKey profilesKey = hklm.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles", true))
                            {
                                if (profilesKey != null)
                                {
                                    foreach (string sk in profilesKey.GetSubKeyNames())
                                    {
                                        bool match = false;
                                        try
                                        {
                                            using (RegistryKey sub = profilesKey.OpenSubKey(sk, false))
                                            {
                                                if (sub != null)
                                                {
                                                    string profName = sub.GetValue("ProfileName") as string;
                                                    if (profName != null && (profName.StartsWith("ewwo-tun", StringComparison.OrdinalIgnoreCase) || profName.StartsWith("EwwoNet", StringComparison.OrdinalIgnoreCase)))
                                                    {
                                                        match = true;
                                                    }
                                                }
                                            }
                                        }
                                        catch { }
                                        if (match)
                                        {
                                            try { profilesKey.DeleteSubKeyTree(sk, false); } catch { }
                                        }
                                    }
                                }
                            }
                        }
                        catch { }

                        try
                        {
                            using (RegistryKey sigKey = hklm.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged", true))
                            {
                                if (sigKey != null)
                                {
                                    foreach (string sk in sigKey.GetSubKeyNames())
                                    {
                                        bool match = false;
                                        try
                                        {
                                            using (RegistryKey sub = sigKey.OpenSubKey(sk, false))
                                            {
                                                if (sub != null)
                                                {
                                                    string desc = sub.GetValue("Description") as string;
                                                    if (desc != null && (desc.StartsWith("ewwo-tun", StringComparison.OrdinalIgnoreCase) || desc.StartsWith("EwwoNet", StringComparison.OrdinalIgnoreCase)))
                                                    {
                                                        match = true;
                                                    }
                                                }
                                            }
                                        }
                                        catch { }
                                        if (match)
                                        {
                                            try { sigKey.DeleteSubKeyTree(sk, false); } catch { }
                                        }
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
                catch { }
            }
        }

        internal static void ResetSmartNameResolutionPolicy()
        {
            try
            {
                RegistryView[] views = Environment.Is64BitOperatingSystem
                    ? new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 }
                    : new RegistryView[] { RegistryView.Default };
                foreach (RegistryView view in views)
                {
                    try
                    {
                        using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                        using (RegistryKey dnsPol = hklm.OpenSubKey("SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", true))
                        {
                            if (dnsPol != null)
                            {
                                object val = dnsPol.GetValue("DisableSmartNameResolution");
                                if (val != null && Convert.ToInt32(val) != 0)
                                {
                                    dnsPol.SetValue("DisableSmartNameResolution", 0, RegistryValueKind.DWord);
                                }
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        private static void ExitApplication()
        {
            Log("ExitApplication called");
            isExiting = true;
            if (watchdogTimer != null)
            {
                watchdogTimer.Stop();
                watchdogTimer.Dispose();
            }
            if (trayIcon != null)
            {
                trayIcon.Visible = false;
                trayIcon.Dispose();
                trayIcon = null;
            }
            if (mainWindowInstance != null && !mainWindowInstance.IsDisposed)
            {
                try
                {
                    mainWindowInstance.SaveWindowState();
                    mainWindowInstance.Dispose();
                }
                catch { }
            }
            Cleanup();
            Application.Exit();
        }

        private static void Cleanup()
        {
            Cleanup(false);
        }

        private static void Cleanup(bool forceUninstall)
        {
            if (!ownsTrayMutex && !forceUninstall)
            {
                return;
            }
            isExiting = true;
            if (Interlocked.Exchange(ref cleanupExecuted, 1) != 0)
            {
                return;
            }
            Log("Cleanup called");
            if (sessionEndingHandler != null)
            {
                try { SystemEvents.SessionEnding -= sessionEndingHandler; } catch { }
                sessionEndingHandler = null;
            }
            if (showWindowWaitHandle != null)
            {
                try { showWindowWaitHandle.Unregister(null); } catch { }
                showWindowWaitHandle = null;
            }
            if (showWindowEvent != null)
            {
                try { showWindowEvent.Dispose(); } catch { }
                showWindowEvent = null;
            }
            if (trayIcon != null)
            {
                try
                {
                    trayIcon.Visible = false;
                    trayIcon.Dispose();
                    trayIcon = null;
                }
                catch { }
            }

            // 1) Request graceful core shutdown before stopping coreProcess
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + "/api/shutdown");
                req.Proxy = null;
                req.Method = "POST";
                req.ContentType = "application/json";
                req.ContentLength = 0L;
                req.Timeout = 1500;
                using (req.GetResponse())
                {
                }
                if (coreProcess != null && !coreProcess.HasExited)
                {
                    coreProcess.WaitForExit(13000);
                }
                else
                {
                    for (int w = 0; w < 87 && IsCoreProcessRunning(); w++)
                    {
                        Thread.Sleep(150);
                    }
                }
            }
            catch { }

            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            lock (coreLifecycleLock)
            {
                try
                {
                    if (coreProcess != null)
                    {
                        if (!coreProcess.HasExited)
                        {
                            coreProcess.Kill();
                            coreProcess.WaitForExit(2000);
                        }
                        coreProcess.Dispose();
                        coreProcess = null;
                    }
                }
                catch { }
            }
            SafeKillProcessesInDir(baseDir);

            // Run Go's native one-shot --cleanup (WinDivert/Wintun/Route/DNS/AG cleaner) with bounded 6s timeout
            RunCoreCleanupOneShot(baseDir);
            StopWinDivertDrivers();

            // 2) Reset WinINet proxy & remove browser QuicAllowed policies (HKCU + HKLM)
            try
            {
                ResetWinINetProxyNative();
            }
            catch { }
            RemoveBrowserQuicPolicies();

            // 3) Clean proxy env vars & safely check AG_LS_PROXY (:9090 owned port + dead :53129 when no external ag_dns/ag_* runs)
            int ownedProxyPort = LoadProxyPortFromConfig(baseDir);
            CleanupProxyEnvVarsWithSafeAgCheck(ownedProxyPort);

            // 4) Restore DNS backup, clean EwwoNet NRPT rules, strip leftover 127.0.0.1 DNS, and flush resolver cache
            bool backupOk = RestoreFromDnsBackup();
            RemoveOrphanedEwwoNrptRules();
            RunHiddenProcess("powershell", "-NoProfile -Command \"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'EWWONET_NRPT' -or $_.Comment -eq 'EWWONET_AG_NRPT' -or $_.DisplayName -like '*EwwoNet*' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Clear-DnsClientCache -ErrorAction SilentlyContinue\"", 3000);
            StripLeftoverEwwoDnsFromNonProtectedAdapters();
            if (backupOk)
            {
                ClearDnsDirty();
            }
            try { DnsFlushResolverCacheNative(); } catch { }
            RunHiddenProcess("ipconfig.exe", "/flushdns", 1200);

            RunHiddenProcess("netsh", "advfirewall firewall delete rule name=\"EwwoNet_QUIC_Guard\"", 3000);

            string[] staleRoutes = new string[]
            {
                "delete 0.0.0.0 198.18.0.1",
                "delete 0.0.0.0 198.18.0.2",
                "delete 0.0.0.0 mask 128.0.0.0 198.18.0.1",
                "delete 128.0.0.0 mask 128.0.0.0 198.18.0.1",
                "delete 198.18.0.0 mask 255.255.0.0",
                "delete 198.18.0.0 mask 255.255.255.0",
                "delete 127.65.71.0 mask 255.255.255.0",
                "delete 127.65.0.0 mask 255.255.0.0",
                "delete 127.65.0.53 mask 255.255.255.255",
                "delete 127.0.0.53 mask 255.255.255.255"
            };
            foreach (string routeArgs in staleRoutes)
            {
                RunHiddenProcess("route", routeArgs, 800);
            }

            // 5) Clean ewwo-tun adapters ONLY, strictly preserving ProtectedVpnKeywords (neko, sing, wireguard, tailscale, amnezia, clash, proton)
            List<string> ewwoAdapterNames = new List<string>();
            ewwoAdapterNames.Add("ewwo-tun");
            ewwoAdapterNames.Add("ewwo-tun 2");
            ewwoAdapterNames.Add("EwwoNet Tunnel");
            try
            {
                foreach (NetworkInterface iface in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if ((IsEwwoAdapterOnly(iface.Name) || IsEwwoAdapterOnly(iface.Description)) && !ewwoAdapterNames.Contains(iface.Name))
                    {
                        ewwoAdapterNames.Add(iface.Name);
                    }
                }
            }
            catch { }
            foreach (string adapterName in ewwoAdapterNames)
            {
                RunHiddenProcess("netsh", "interface set interface name=\"" + adapterName + "\" admin=disabled", 1000);
                RunHiddenProcess("netsh", "interface delete interface name=\"" + adapterName + "\"", 1500);
            }

            try
            {
                ProcessStartInfo psi = new ProcessStartInfo("pnputil.exe", "/enum-devices /class Net");
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process proc = Process.Start(psi))
                {
                    if (proc != null)
                    {
                        string output = proc.StandardOutput.ReadToEnd();
                        proc.WaitForExit(2000);
                        string[] blocks = output.Split(new string[] { "\r\n\r\n", "\n\n" }, StringSplitOptions.RemoveEmptyEntries);
                        foreach (string block in blocks)
                        {
                            if (!IsEwwoAdapterOnly(block)) continue;
                            bool removed = false;
                            string[] lines = block.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                            foreach (string line in lines)
                            {
                                int colonIdx = line.IndexOf(':');
                                if (colonIdx <= 0) continue;
                                string keyLower = line.Substring(0, colonIdx).ToLowerInvariant();
                                if (keyLower.Contains("class") || keyLower.Contains("класс") || keyLower.Contains("driver") || keyLower.Contains("драйвер"))
                                {
                                    continue;
                                }
                                if (keyLower.Contains("instance") || keyLower.Contains("экземпляр") || keyLower.Contains("ид") || keyLower.Contains("id"))
                                {
                                    string devId = line.Substring(colonIdx + 1).Trim();
                                    if (!string.IsNullOrEmpty(devId))
                                    {
                                        RunHiddenProcess("pnputil.exe", "/remove-device \"" + devId + "\" /force", 1500);
                                        removed = true;
                                    }
                                    break;
                                }
                            }
                            if (!removed)
                            {
                                System.Text.RegularExpressions.Match match = System.Text.RegularExpressions.Regex.Match(block, "SWD\\\\Wintun\\\\[^\\r\\n\\t \\\"']+", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                                if (match.Success)
                                {
                                    string devId = match.Value.Trim();
                                    if (!string.IsNullOrEmpty(devId))
                                    {
                                        RunHiddenProcess("pnputil.exe", "/remove-device \"" + devId + "\" /force", 1500);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch { }

            RefreshNotificationArea();
        }
    }
}
