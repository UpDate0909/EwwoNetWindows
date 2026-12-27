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
        private static void Log(string msg)
        {
            try
            {
                lock (logLock)
                {
                    if (!string.IsNullOrEmpty(logPath))
                    {
                        File.AppendAllText(logPath, "[" + DateTime.Now.ToString("HH:mm:ss.fff") + "] " + msg + Environment.NewLine);
                    }
                }
            }
            catch
            {
            }
        }

        internal static string ReadStderrCrashTail(string appDir, int maxLines)
        {
            if (maxLines <= 0 || string.IsNullOrEmpty(appDir))
            {
                return string.Empty;
            }
            try
            {
                string stderrPath = Path.Combine(appDir, "ewwonet_core_stderr.log");
                if (!File.Exists(stderrPath))
                {
                    return string.Empty;
                }
                const long maxTailBytes = 32768L;
                List<string> tail = new List<string>();
                using (FileStream fs = new FileStream(stderrPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (fs.Length <= 0L)
                    {
                        return string.Empty;
                    }
                    bool truncatedStart = false;
                    if (fs.Length > maxTailBytes)
                    {
                        fs.Seek(-maxTailBytes, SeekOrigin.End);
                        truncatedStart = true;
                    }
                    using (StreamReader sr = new StreamReader(fs, Encoding.UTF8, true))
                    {
                        if (truncatedStart)
                        {
                            sr.ReadLine();
                        }
                        string line;
                        while ((line = sr.ReadLine()) != null)
                        {
                            string trimmed = line.Trim();
                            if (trimmed.Length == 0)
                            {
                                continue;
                            }
                            if (trimmed.Length > 512)
                            {
                                trimmed = trimmed.Substring(0, 512) + "...";
                            }
                            tail.Add(trimmed);
                            if (tail.Count > maxLines)
                            {
                                tail.RemoveAt(0);
                            }
                        }
                    }
                }
                if (tail.Count == 0)
                {
                    return string.Empty;
                }
                return "  " + string.Join(Environment.NewLine + "  ", tail.ToArray());
            }
            catch
            {
                return string.Empty;
            }
        }

        private static void SafeSetTrayText(string text)
        {
            try
            {
                if (trayIcon != null)
                {
                    if (string.IsNullOrEmpty(text))
                    {
                        text = "EwwoNet v" + VersionName + " (" + PublisherName + ")";
                    }
                    if (text.Length > 63)
                    {
                        text = text.Substring(0, 63);
                    }
                    trayIcon.Text = text;
                }
            }
            catch (Exception ex)
            {
                Log("SafeSetTrayText error: " + ex.Message);
            }
        }

        private static void RunHiddenProcess(string exe, string args, int timeoutMs)
        {
            RunHiddenProcessWithExitCode(exe, args, timeoutMs);
        }

        private static int RunHiddenProcessWithExitCode(string exe, string args, int timeoutMs)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(exe, args);
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    if (p != null)
                    {
                        p.WaitForExit(timeoutMs);
                        return p.HasExited ? p.ExitCode : -1;
                    }
                }
            }
            catch
            {
            }
            return -1;
        }

        public static int LoadIntSettingFromConfig(string dir, string key, int fallback)
        {
            try
            {
                if (string.IsNullOrEmpty(dir)) dir = AppDomain.CurrentDomain.BaseDirectory;
                string cfgPath = Path.Combine(dir, "ewwonet_config.json");
                if (File.Exists(cfgPath))
                {
                    string raw = File.ReadAllText(cfgPath, Encoding.UTF8);
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> cfg = js.Deserialize<Dictionary<string, object>>(raw);
                    if (cfg != null && cfg.ContainsKey(key) && cfg[key] != null)
                    {
                        int parsed;
                        if (int.TryParse(cfg[key].ToString(), out parsed) && parsed > 0 && parsed < 65536)
                        {
                            return parsed;
                        }
                    }
                }
            }
            catch
            {
            }
            return fallback;
        }

        public static int LoadDashboardPortFromConfig(string dir)
        {
            return LoadIntSettingFromConfig(dir, "dashboard_port", 9099);
        }

        public static int LoadProxyPortFromConfig(string dir)
        {
            return LoadIntSettingFromConfig(dir, "proxy_port", 9090);
        }

        public static void BeginCalibration()
        {
            Interlocked.Increment(ref calibrationDepth);
            calibrationInProgress = true;
            try
            {
                if (watchdogTimer != null) watchdogTimer.Stop();
            }
            catch { }
        }

        public static void EndCalibration()
        {
            int remaining = Interlocked.Decrement(ref calibrationDepth);
            if (remaining > 0)
            {
                return;
            }
            if (remaining < 0)
            {
                Interlocked.Exchange(ref calibrationDepth, 0);
            }
            calibrationInProgress = false;
            apiFailCount = 0;
            try
            {
                if (watchdogTimer != null) watchdogTimer.Start();
            }
            catch { }
        }

        private static bool IsCoreProcessRunning()
        {
            Process[] procs = null;
            try
            {
                procs = Process.GetProcessesByName("ewwonet_core");
                return procs != null && procs.Length > 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (procs != null)
                {
                    foreach (Process p in procs)
                    {
                        try { if (p != null) p.Dispose(); } catch { }
                    }
                }
            }
        }

        private static string QuoteCommandLineArgs(string[] args)
        {
            if (args == null || args.Length == 0) return "";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < args.Length; i++)
            {
                if (i > 0) sb.Append(' ');
                string a = args[i] ?? "";
                if (a.Length == 0 || a.IndexOfAny(new char[] { ' ', '\t', '"' }) >= 0)
                {
                    sb.Append('"');
                    sb.Append(a.Replace("\"", "\\\""));
                    sb.Append('"');
                }
                else
                {
                    sb.Append(a);
                }
            }
            return sb.ToString();
        }

        private static bool GetBool(Dictionary<string, object> dict, string key)
        {
            object val;
            if (dict != null && dict.TryGetValue(key, out val) && val is bool)
            {
                return (bool)val;
            }
            return false;
        }

        private static string GetString(Dictionary<string, object> dict, string key)
        {
            object val;
            if (dict != null && dict.TryGetValue(key, out val) && val != null)
            {
                return val.ToString();
            }
            return "";
        }

        internal static string ExtractHostShort(string url)
        {
            if (string.IsNullOrEmpty(url)) return "";
            string trimmed = url.Trim();
            try
            {
                Uri uri;
                if (Uri.TryCreate(trimmed, UriKind.Absolute, out uri) && !string.IsNullOrEmpty(uri.Host))
                {
                    return uri.Host;
                }
            }
            catch
            {
            }
            string s = trimmed;
            if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) s = s.Substring(8);
            else if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) s = s.Substring(7);
            int slash = s.IndexOf('/');
            if (slash > 0) s = s.Substring(0, slash);
            return s;
        }

        private static int GetInt(Dictionary<string, object> dict, string key)
        {
            object val;
            if (dict != null && dict.TryGetValue(key, out val) && val != null)
            {
                try
                {
                    return Convert.ToInt32(val);
                }
                catch
                {
                }
            }
            return 0;
        }
    }
}
