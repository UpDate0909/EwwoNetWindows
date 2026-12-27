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
        private static RegistryKey OpenHklm64(string subKey, bool writable, bool create)
        {
            try
            {
                RegistryView view = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default;
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                {
                    return create ? hklm.CreateSubKey(subKey) : hklm.OpenSubKey(subKey, writable);
                }
            }
            catch
            {
                return null;
            }
        }

        internal static void StopWinDivertDrivers()
        {
            Process[] procs = null;
            bool externalDpiRunning = false;
            try
            {
                procs = Process.GetProcesses();
                for (int i = 0; i < procs.Length; i++)
                {
                    Process p = procs[i];
                    if (p == null) continue;
                    try
                    {
                        string lower = (p.ProcessName ?? "").Trim().ToLowerInvariant();
                        if (lower == "winws" || lower == "goodbyedpi" || lower == "zapret")
                        {
                            externalDpiRunning = true;
                            break;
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
            if (externalDpiRunning) return;

            string[] drvNames = new string[] { "WinDivert", "WinDivert1.4" };
            for (int i = 0; i < drvNames.Length; i++)
            {
                string drv = drvNames[i];
                RunHiddenProcess("sc.exe", "stop \"" + drv + "\"", 2000);
                RunHiddenProcess("sc.exe", "delete \"" + drv + "\"", 1500);
            }
        }

        private static bool IsDnsDirty()
        {
            try
            {
                foreach (string keyPath in new string[] { EwwoStateKey, LegacyStateKey })
                {
                    using (RegistryKey k = Registry.CurrentUser.OpenSubKey(keyPath, false))
                    {
                        object v = (k != null) ? k.GetValue("DnsDirty") : null;
                        if (v != null && Convert.ToInt32(v) == 1) return true;
                    }
                }
                return false;
            }
            catch
            {
                return false;
            }
        }

        internal static void ClearDnsDirty()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(EwwoStateKey))
                {
                    if (k != null) k.SetValue("DnsDirty", 0, RegistryValueKind.DWord);
                }
            }
            catch
            {
            }
            try
            {
                Registry.CurrentUser.DeleteSubKeyTree(LegacyStateKey, false);
            }
            catch
            {
            }
        }

        private static bool IsEwwoNetDnsToken(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return false;
            string s = ip.Trim();
            int pct = s.IndexOf('%');
            if (pct > 0) s = s.Substring(0, pct);
            return s == "127.0.0.1" || s == "198.18.0.2" || s == "127.65.0.53" || s == "::1";
        }

        private static bool IsProtectedOrVirtualAdapter(NetworkInterface ni)
        {
            if (ni == null || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
            {
                return true;
            }
            string combined = ((ni.Name ?? "") + " " + (ni.Description ?? "")).ToLowerInvariant();
            if (IsProtectedVpnText(combined)) return true;
            for (int i = 0; i < VirtualOrForeignAdapterKeywords.Length; i++)
            {
                if (combined.Contains(VirtualOrForeignAdapterKeywords[i])) return true;
            }
            return false;
        }

        private static List<string> ReadRegistryNameServers(string tcpipBase, string guid)
        {
            List<string> res = new List<string>();
            if (string.IsNullOrEmpty(guid)) return res;
            try
            {
                using (RegistryKey k = OpenHklm64(tcpipBase + "\\" + guid, false, false))
                {
                    string raw = (k != null) ? (k.GetValue("NameServer") as string ?? "") : "";
                    string[] parts = raw.Split(new char[] { ',', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    for (int i = 0; i < parts.Length; i++)
                    {
                        string t = parts[i].Trim();
                        if (!string.IsNullOrEmpty(t)) res.Add(t);
                    }
                }
            }
            catch
            {
            }
            return res;
        }

        private static string GetNetshTarget(NetworkInterface ni, bool ipv6)
        {
            try
            {
                IPInterfaceProperties props = ni.GetIPProperties();
                int idx = ipv6 ? props.GetIPv6Properties().Index : props.GetIPv4Properties().Index;
                if (idx > 0) return idx.ToString();
            }
            catch
            {
            }
            return "\"" + (ni.Name ?? "") + "\"";
        }

        private static bool ApplyNetshDns(string family, string target, List<string> servers)
        {
            if (string.IsNullOrEmpty(target)) return false;
            if (servers == null || servers.Count == 0)
            {
                return RunHiddenProcessWithExitCode("netsh", string.Format("interface {0} set dnsservers name={1} source=dhcp", family, target), 2000) == 0;
            }
            int rc = RunHiddenProcessWithExitCode("netsh",
                string.Format("interface {0} set dnsservers name={1} source=static address={2} register=none validate=no", family, target, servers[0]), 2000);
            for (int i = 1; i < servers.Count; i++)
            {
                RunHiddenProcessWithExitCode("netsh",
                    string.Format("interface {0} add dnsservers name={1} address={2} index={3} validate=no", family, target, servers[i], i + 1), 1500);
            }
            return rc == 0;
        }

        private static void RestoreDoHFlagsDirect(string guid, Dictionary<string, object> origDoh)
        {
            if (string.IsNullOrEmpty(guid)) return;
            for (int i = 0; i < DohTrackedIPs.Length; i++)
            {
                string ip = DohTrackedIPs[i];
                string subPath = DnscacheIfBase + "\\" + guid + @"\DohInterfaceSettings\Doh\" + ip;
                bool existed = false;
                long val = 0;
                if (origDoh != null && origDoh.ContainsKey(ip) && origDoh[ip] is Dictionary<string, object>)
                {
                    Dictionary<string, object> entry = (Dictionary<string, object>)origDoh[ip];
                    if (entry.ContainsKey("existed") && entry["existed"] != null) existed = Convert.ToBoolean(entry["existed"]);
                    if (entry.ContainsKey("value") && entry["value"] != null) val = Convert.ToInt64(entry["value"]);
                }
                if (existed)
                {
                    using (RegistryKey k = OpenHklm64(subPath, true, true))
                    {
                        if (k != null) k.SetValue("DohFlags", val, RegistryValueKind.QWord);
                    }
                }
                else
                {
                    using (RegistryKey k = OpenHklm64(subPath, true, false))
                    {
                        if (k != null)
                        {
                            try { k.DeleteValue("DohFlags", false); } catch { }
                        }
                    }
                }
            }
        }

        private static bool RestoreSingleBackupValue(string keyName, string rawVal)
        {
            string trimmed = (rawVal ?? "").Trim();
            if (string.IsNullOrEmpty(trimmed)) return true;

            string mode = "dhcp";
            string guid = "";
            string adapterName = keyName;
            int ifIndex = 0;
            List<string> servers = new List<string>();
            Dictionary<string, object> origDoh = null;

            if (trimmed.StartsWith("{", StringComparison.Ordinal))
            {
                Dictionary<string, object> d = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(trimmed);
                if (d == null) return false;
                if (d.ContainsKey("if_index") && d["if_index"] != null) ifIndex = Convert.ToInt32(d["if_index"]);
                if (d.ContainsKey("interface_guid") && d["interface_guid"] != null) guid = d["interface_guid"].ToString();
                if (d.ContainsKey("adapter_name") && d["adapter_name"] != null) adapterName = d["adapter_name"].ToString();
                if (d.ContainsKey("original_mode") && d["original_mode"] != null) mode = d["original_mode"].ToString();
                if (d.ContainsKey("original_servers") && d["original_servers"] is IList)
                {
                    foreach (object item in (IList)d["original_servers"])
                    {
                        if (item != null)
                        {
                            string s = item.ToString().Trim();
                            if (!string.IsNullOrEmpty(s)) servers.Add(s);
                        }
                    }
                }
                if (d.ContainsKey("original_doh") && d["original_doh"] is Dictionary<string, object>)
                {
                    origDoh = (Dictionary<string, object>)d["original_doh"];
                }
            }
            else if (!string.Equals(trimmed, "dhcp", StringComparison.OrdinalIgnoreCase) && !IsEwwoNetDnsToken(trimmed))
            {
                mode = "static";
                string[] parts = trimmed.Split(',');
                for (int i = 0; i < parts.Length; i++)
                {
                    string s = parts[i].Trim();
                    if (!string.IsNullOrEmpty(s) && !IsEwwoNetDnsToken(s)) servers.Add(s);
                }
                if (servers.Count == 0) mode = "dhcp";
            }

            if (IsProtectedVpnText((adapterName ?? "").ToLowerInvariant()))
            {
                return true;
            }

            string target = (ifIndex > 0) ? ifIndex.ToString() : ("\"" + adapterName + "\"");
            bool ok = ApplyNetshDns("ipv4", target, string.Equals(mode, "dhcp", StringComparison.OrdinalIgnoreCase) ? null : servers);
            RestoreDoHFlagsDirect(guid, origDoh);
            if (ok) Log("DNSBackup restored for " + adapterName + " (" + mode + ")");
            return ok;
        }

        internal static bool RestoreFromDnsBackup()
        {
            bool allOk = true;
            foreach (string backupKeyPath in new string[] { EwwoBackupKey, LegacyBackupKey })
            {
                try
                {
                    bool keyOk = true;
                    using (RegistryKey bk = Registry.CurrentUser.OpenSubKey(backupKeyPath, true))
                    {
                        if (bk == null) continue;
                        string[] valueNames = bk.GetValueNames();
                        for (int i = 0; i < valueNames.Length; i++)
                        {
                            string name = valueNames[i];
                            bool restored = false;
                            try
                            {
                                restored = RestoreSingleBackupValue(name, bk.GetValue(name) as string ?? "");
                            }
                            catch
                            {
                                restored = false;
                            }
                            if (restored)
                            {
                                try { bk.DeleteValue(name, false); } catch { }
                            }
                            else
                            {
                                keyOk = false;
                                allOk = false;
                            }
                        }
                    }
                    if (keyOk)
                    {
                        try { Registry.CurrentUser.DeleteSubKeyTree(backupKeyPath, false); } catch { }
                    }
                }
                catch
                {
                    allOk = false;
                }
            }
            return allOk;
        }

        private static bool IsEwwoNrptCommentOrName(string displayName, string comment)
        {
            if (!string.IsNullOrEmpty(displayName) && displayName.IndexOf("EwwoNet", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
            if (!string.IsNullOrEmpty(comment) &&
                (comment.Equals("EWWONET_NRPT", StringComparison.OrdinalIgnoreCase) ||
                 comment.Equals("EWWONET_AG_NRPT", StringComparison.OrdinalIgnoreCase) ||
                 comment.IndexOf("EWWONET_NRPT", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 comment.IndexOf("EWWONET_AG_NRPT", StringComparison.OrdinalIgnoreCase) >= 0))
            {
                return true;
            }
            return false;
        }

        internal static void RemoveOrphanedEwwoNrptRules()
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
                    using (RegistryKey nrptParent = hklm.OpenSubKey(NrptPolicyBase, true))
                    {
                        if (nrptParent == null) continue;
                        try { nrptParent.DeleteSubKeyTree("{E7700001-4E57-4F4E-9090-000000000001}", false); } catch { }
                        try { nrptParent.DeleteSubKeyTree("{E7700002-4E57-4F4E-9090-000000000002}", false); } catch { }
                        string[] subKeys = nrptParent.GetSubKeyNames();
                        for (int i = 0; i < subKeys.Length; i++)
                        {
                            string sk = subKeys[i];
                            bool shouldDelete = false;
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
                                            shouldDelete = true;
                                        }
                                        else if (!externalAgActive &&
                                            ((!string.IsNullOrEmpty(comment) && comment.IndexOf("AG_UNLOCKER", StringComparison.OrdinalIgnoreCase) >= 0) ||
                                             (!string.IsNullOrEmpty(disp) && disp.IndexOf("AG Unlocker", StringComparison.OrdinalIgnoreCase) >= 0) ||
                                             ns.IndexOf("127.0.0.53", StringComparison.OrdinalIgnoreCase) >= 0))
                                        {
                                            shouldDelete = true;
                                        }
                                    }
                                }
                            }
                            catch { }
                            if (shouldDelete)
                            {
                                try { nrptParent.DeleteSubKeyTree(sk, false); } catch { }
                            }
                        }
                    }
                }
                catch
                {
                }
            }
        }

        internal static void StripLeftoverEwwoDnsFromNonProtectedAdapters()
        {
            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                for (int i = 0; i < nics.Length; i++)
                {
                    NetworkInterface ni = nics[i];
                    if (IsProtectedOrVirtualAdapter(ni)) continue;

                    List<string> v4Static = ReadRegistryNameServers(Tcpip4Base, ni.Id);
                    List<string> v6Static = ReadRegistryNameServers(Tcpip6Base, ni.Id);
                    bool v4Stale = false;
                    bool v6Stale = false;

                    for (int j = 0; j < v4Static.Count; j++)
                    {
                        if (IsEwwoNetDnsToken(v4Static[j])) v4Stale = true;
                    }
                    for (int j = 0; j < v6Static.Count; j++)
                    {
                        if (IsEwwoNetDnsToken(v6Static[j])) v6Stale = true;
                    }

                    try
                    {
                        foreach (IPAddress ip in ni.GetIPProperties().DnsAddresses)
                        {
                            string ipStr = ip.ToString();
                            if (ip.AddressFamily == AddressFamily.InterNetwork && IsEwwoNetDnsToken(ipStr)) v4Stale = true;
                            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && (ip.Equals(IPAddress.IPv6Loopback) || IsEwwoNetDnsToken(ipStr))) v6Stale = true;
                        }
                    }
                    catch { }

                    if (v4Stale)
                    {
                        List<string> kept4 = new List<string>();
                        for (int j = 0; j < v4Static.Count; j++)
                        {
                            if (!IsEwwoNetDnsToken(v4Static[j])) kept4.Add(v4Static[j]);
                        }
                        ApplyNetshDns("ipv4", GetNetshTarget(ni, false), kept4.Count > 0 ? kept4 : null);
                        RestoreDoHFlagsDirect(ni.Id, null);
                        Log("Startup DNS recovery: stripped stale IPv4 DNS tokens on " + ni.Name);
                    }

                    if (v6Stale)
                    {
                        List<string> kept6 = new List<string>();
                        for (int j = 0; j < v6Static.Count; j++)
                        {
                            if (!IsEwwoNetDnsToken(v6Static[j])) kept6.Add(v6Static[j]);
                        }
                        ApplyNetshDns("ipv6", GetNetshTarget(ni, true), kept6.Count > 0 ? kept6 : null);
                        Log("Startup DNS recovery: stripped stale IPv6 DNS tokens on " + ni.Name);
                    }
                }
            }
            catch
            {
            }
        }

        private static void RecoverDirtyDnsStateOnStartup()
        {
            if (!IsDnsDirty()) return;
            Log("Startup DNS recovery: DnsDirty=1 detected, restoring clean DNS state...");
            bool backupOk = RestoreFromDnsBackup();
            RemoveOrphanedEwwoNrptRules();
            StripLeftoverEwwoDnsFromNonProtectedAdapters();
            try { DnsFlushResolverCacheNative(); } catch { }
            RunHiddenProcess("ipconfig.exe", "/flushdns", 1200);
            if (backupOk)
            {
                ClearDnsDirty();
            }
            Log("Startup DNS recovery: finished (backupOk=" + backupOk + ").");
        }
    }
}
