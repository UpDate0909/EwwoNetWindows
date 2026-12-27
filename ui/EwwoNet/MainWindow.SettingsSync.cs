using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace EwwoNet
{
    public partial class MainWindow : Form
    {
        private void ToggleAutoStart(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            try
            {
                Program.SetAutoStart(enabled);
                Program.RefreshAutoStartMenuItem();
                SendServiceToggle("autostart", enabled, "auto_start");
            }
            catch
            {
            }
        }

        private void ToggleYouTubeDesync(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            SendServiceToggle("youtube", enabled, "youtube_desync");
        }

        private void ToggleDiscordDesync(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            SendServiceToggle("discord", enabled, "discord_desync");
        }

        private void ToggleAIRouting(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            SendServiceToggle("ai", enabled, "ai_routing");
        }

        private void ToggleStrictOverseas(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            SendServiceToggle("overseas", enabled, "overseas_enabled");
        }

        private void ToggleTunMode(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            SendServiceToggle("tun", enabled, "tun_mode");
        }

        private void ToggleProxyBrowsers(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            SendServiceToggle("browsers", enabled, "proxy_browsers");
        }

        private void ToggleProxyApps(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            SendServiceToggle("apps", enabled, "proxy_apps");
        }

        private void ToggleSmartAutoDetect(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            SendServiceToggle("autodetect", enabled, "smart_auto_detect");
        }

        private void ToggleAutoSmartDNS(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            SendServiceToggle("autosmartdns", enabled, "auto_smart_dns");
        }

        private void ToggleAutoTakeover(bool enabled)
        {
            lastSettingsToggleTime = DateTime.UtcNow;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> body = new Dictionary<string, object>();
                    body["enabled"] = enabled;
                    byte[] bytes = Encoding.UTF8.GetBytes(js.Serialize(body));

                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/toggle-takeover");
                    req.Method = "POST";
                    req.Proxy = null;
                    req.Timeout = 2500;
                    req.ContentType = "application/json";
                    req.ContentLength = bytes.Length;
                    using (Stream stream = req.GetRequestStream())
                    {
                        stream.Write(bytes, 0, bytes.Length);
                    }
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (StreamReader reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    {
                        string raw = reader.ReadToEnd();
                        Dictionary<string, object> res = js.Deserialize<Dictionary<string, object>>(raw);
                        if (res != null)
                        {
                            bool restartReq = DictBool(res, "antigravity_restart_required", false);
                            string summary = DictStr(res, "last_cleanup_summary");
                            SafeBeginInvoke(delegate
                            {
                                isAntigravityRestartRequired = restartReq;
                                if (lblAntigravityStatus != null)
                                {
                                    if (restartReq)
                                    {
                                        lblAntigravityStatus.Text = "🔄 Требуется перезапуск Antigravity IDE!";
                                        lblAntigravityStatus.ForeColor = clrGold;
                                    }
                                    else if (!string.IsNullOrEmpty(summary))
                                    {
                                        lblAntigravityStatus.Text = "✓ " + summary;
                                        lblAntigravityStatus.ForeColor = clrGreen;
                                    }
                                }
                            });
                        }
                    }
                    PollTelemetryAsync();
                }
                catch
                {
                    UpdateLocalConfigParamAtomic("auto_takeover_conflicts", enabled);
                }
            });
        }

        private void CleanConflictsClicked()
        {
            if (btnCleanConflicts != null)
            {
                btnCleanConflicts.Enabled = false;
                btnCleanConflicts.Text = "⏳ Очистка AG / NekoBox...";
            }
            ThreadPool.QueueUserWorkItem(delegate
            {
                bool ok = false;
                bool restartReq = false;
                string summary = "";
                string errMsg = "";
                try
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> body = new Dictionary<string, object>();
                    body["force"] = true;
                    byte[] bytes = Encoding.UTF8.GetBytes(js.Serialize(body));

                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/conflicts/cleanup");
                    req.Method = "POST";
                    req.Proxy = null;
                    req.Timeout = 4000;
                    req.ContentType = "application/json";
                    req.ContentLength = bytes.Length;
                    using (Stream stream = req.GetRequestStream())
                    {
                        stream.Write(bytes, 0, bytes.Length);
                    }
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (StreamReader reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    {
                        string raw = reader.ReadToEnd();
                        Dictionary<string, object> res = js.Deserialize<Dictionary<string, object>>(raw);
                        ok = true;
                        if (res != null)
                        {
                            restartReq = DictBool(res, "antigravity_restart_required", false);
                            summary = DictStr(res, "last_cleanup_summary");
                        }
                    }
                }
                catch (Exception ex)
                {
                    errMsg = ex.Message;
                }

                SafeBeginInvoke(delegate
                {
                    isAntigravityRestartRequired = restartReq;
                    if (btnCleanConflicts != null)
                    {
                        btnCleanConflicts.Enabled = true;
                        btnCleanConflicts.Text = "🧹 Убрать AG / NekoBox";
                    }
                    if (lblAntigravityStatus != null)
                    {
                        if (!ok)
                        {
                            lblAntigravityStatus.Text = "⚠ Ошибка очистки: " + (string.IsNullOrEmpty(errMsg) ? "ядро недоступно" : errMsg);
                            lblAntigravityStatus.ForeColor = clrGold;
                        }
                        else if (restartReq)
                        {
                            lblAntigravityStatus.Text = "🔄 Перезапустите Antigravity IDE / Language Server!";
                            lblAntigravityStatus.ForeColor = clrGold;
                        }
                        else
                        {
                            lblAntigravityStatus.Text = !string.IsNullOrEmpty(summary)
                                ? ("✓ " + summary)
                                : "✓ Хвосты AG Tool / NekoBox очищены";
                            lblAntigravityStatus.ForeColor = clrGreen;
                        }
                    }
                });
                if (ok)
                {
                    PollTelemetryAsync();
                }
            });
        }

        private static void RunHidden(string exe, string args, int timeoutMs)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(exe, args);
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    if (p != null) p.WaitForExit(timeoutMs);
                }
            }
            catch
            {
            }
        }

        private void RunCalibration()
        {
            if (btnCalibrateInSettings != null)
            {
                btnCalibrateInSettings.Enabled = false;
                btnCalibrateInSettings.Text = "⏳ Калибровка...";
            }

            ThreadPool.QueueUserWorkItem(delegate
            {
                bool calibratedViaApi = false;
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/calibrate");
                    req.Proxy = null;
                    req.Method = "POST";
                    req.ContentLength = 0L;
                    req.Timeout = 2500;
                    using (req.GetResponse())
                    {
                        calibratedViaApi = true;
                    }
                }
                catch
                {
                    calibratedViaApi = false;
                }

                if (!calibratedViaApi)
                {
                    // Fallback ONLY when Go core HTTP API is unreachable
                    try
                    {
                        DnsFlushResolverCache();
                        string[] adapters = new string[] { "ewwo-tun", "ewwo-tun 2", "EwwoNet Tunnel" };
                        foreach (string name in adapters)
                        {
                            RunHidden("netsh", "interface set interface name=\"" + name + "\" admin=disabled", 1000);
                            RunHidden("netsh", "interface delete interface name=\"" + name + "\"", 1000);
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
                                    proc.WaitForExit(3000);
                                    string[] blocks = output.Split(new string[] { "\r\n\r\n", "\n\n" }, StringSplitOptions.RemoveEmptyEntries);
                                    foreach (string block in blocks)
                                    {
                                        if (!Program.IsEwwoAdapterOnly(block)) continue;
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
                                                    RunHidden("pnputil.exe", "/remove-device \"" + devId + "\" /force", 2000);
                                                }
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        catch { }

                        string[] ewwoRoutes = new string[]
                        {
                            "delete 0.0.0.0 198.18.0.1",
                            "delete 0.0.0.0 198.18.0.2",
                            "delete 0.0.0.0 mask 128.0.0.0 198.18.0.1",
                            "delete 128.0.0.0 mask 128.0.0.0 198.18.0.1",
                            "delete 198.18.0.0 mask 255.255.0.0",
                            "delete 198.18.0.0 mask 255.255.255.0",
                            "delete 127.65.71.0 mask 255.255.255.0",
                            "delete 127.65.0.0 mask 255.255.0.0",
                            "delete 127.65.0.53",
                            "delete 127.0.0.53"
                        };
                        foreach (string routeArgs in ewwoRoutes)
                        {
                            RunHidden("route", routeArgs, 800);
                        }
                    }
                    catch { }
                }

                SafeBeginInvoke(delegate
                {
                    if (btnCalibrateInSettings != null)
                    {
                        btnCalibrateInSettings.Enabled = true;
                        btnCalibrateInSettings.Text = calibratedViaApi
                            ? "✅ Калибровка запущена"
                            : "⚡ Выполнить сброс DNS и калибровку";
                    }
                });
                if (calibratedViaApi)
                {
                    Thread.Sleep(2000);
                    SafeBeginInvoke(delegate
                    {
                        if (btnCalibrateInSettings != null)
                        {
                            btnCalibrateInSettings.Text = "⚡ Выполнить сброс DNS и калибровку";
                        }
                    });
                }
            });
        }

        private void SendServiceToggle(string service, bool enabled, string fallbackConfigKey)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> body = new Dictionary<string, object>();
                    body["service"] = service;
                    body["enabled"] = enabled;
                    byte[] bytes = Encoding.UTF8.GetBytes(js.Serialize(body));

                    string url = "http://127.0.0.1:" + apiPort + "/api/toggle-service";
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                    req.Method = "POST";
                    req.Proxy = null;
                    req.Timeout = 2000;
                    req.ContentType = "application/json";
                    req.ContentLength = bytes.Length;
                    using (Stream stream = req.GetRequestStream())
                    {
                        stream.Write(bytes, 0, bytes.Length);
                    }
                    using (req.GetResponse())
                    {
                    }
                }
                catch
                {
                    // Fallback to atomic config write ONLY when Go HTTP API is unreachable
                    if (!string.IsNullOrEmpty(fallbackConfigKey))
                    {
                        UpdateLocalConfigParamAtomic(fallbackConfigKey, enabled);
                    }
                }
            });
        }

        private void LoadSettingsAsync()
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                bool autoStartEnabled = Program.IsAutoStartEnabled();
                bool ytEnabled = true;
                bool discordEnabled = true;
                bool aiEnabled = true;
                bool osEnabled = true;
                bool tunEnabled = true;
                bool browsersEnabled = true;
                bool appsEnabled = true;
                bool autoDetectEnabled = true;
                bool autoSmartDnsEnabled = true;
                bool autoTakeoverEnabled = true;
                try
                {
                    Dictionary<string, object> cfg = ReadLocalConfig();
                    if (cfg != null)
                    {
                        object v;
                        if (cfg.TryGetValue("youtube_desync", out v) && v is bool) ytEnabled = (bool)v;
                        if (cfg.TryGetValue("discord_desync", out v) && v is bool) discordEnabled = (bool)v;
                        if (cfg.TryGetValue("ai_routing", out v) && v is bool) aiEnabled = (bool)v;
                        if (cfg.TryGetValue("overseas_enabled", out v) && v is bool) osEnabled = (bool)v;
                        if (cfg.TryGetValue("tun_mode", out v) && v is bool) tunEnabled = (bool)v;
                        if (cfg.TryGetValue("proxy_browsers", out v) && v is bool) browsersEnabled = (bool)v;
                        if (cfg.TryGetValue("proxy_apps", out v) && v is bool) appsEnabled = (bool)v;
                        if (cfg.TryGetValue("smart_auto_detect", out v) && v is bool) autoDetectEnabled = (bool)v;
                        if (cfg.TryGetValue("auto_smart_dns", out v) && v is bool) autoSmartDnsEnabled = (bool)v;
                        if (cfg.TryGetValue("auto_takeover_conflicts", out v) && v is bool) autoTakeoverEnabled = (bool)v;
                    }
                }
                catch { }

                SafeBeginInvoke(delegate
                {
                    isUpdatingSettingsUI = true;
                    try
                    {
                        if (chkAutoStart != null) chkAutoStart.Checked = autoStartEnabled;
                        if (chkYouTubeDesync != null) chkYouTubeDesync.Checked = ytEnabled;
                        if (chkDiscordDesync != null) chkDiscordDesync.Checked = discordEnabled;
                        if (chkAIRouting != null) chkAIRouting.Checked = aiEnabled;
                        if (chkStrictOverseas != null) chkStrictOverseas.Checked = osEnabled;
                        if (chkTunMode != null) chkTunMode.Checked = tunEnabled;
                        if (chkProxyBrowsers != null) chkProxyBrowsers.Checked = browsersEnabled;
                        if (chkProxyApps != null) chkProxyApps.Checked = appsEnabled;
                        if (chkSmartAutoDetect != null) chkSmartAutoDetect.Checked = autoDetectEnabled;
                        if (chkAutoSmartDNS != null) chkAutoSmartDNS.Checked = autoSmartDnsEnabled;
                        if (chkAutoTakeover != null) chkAutoTakeover.Checked = autoTakeoverEnabled;
                    }
                    finally
                    {
                        isUpdatingSettingsUI = false;
                    }
                });
            });
        }

        private sealed class CustomProxyTag
        {
            public string Key { get; set; }
            public string Url { get; set; }
        }

        private sealed class CountryComboItem
        {
            public string Code { get; private set; }
            public string Text { get; private set; }
            public int PingMs { get; private set; }

            public CountryComboItem(string code, string text)
                : this(code, text, 0)
            {
            }

            public CountryComboItem(string code, string text, int pingMs)
            {
                Code = string.IsNullOrEmpty(code) ? "AUTO" : code.Trim().ToUpperInvariant();
                Text = string.IsNullOrEmpty(text) ? "Автовыбор (лучшие шлюзы)" : text.Trim();
                PingMs = pingMs;
            }

            public override string ToString()
            {
                return Text;
            }
        }
    }
}
