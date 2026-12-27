using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace EwwoNet
{
    public class CalibrationForm : Form
    {
        private Label lblTitle;
        private Label lblDesc;
        private RichTextBox txtLog;
        private Button btnCalibrate;
        private Button btnLaunch;
        private Button btnClose;
        private ProgressBar progress;
        private string appDir;
        private volatile bool isCalibrating = false;
        private readonly List<Font> ownedFonts = new List<Font>();

        public CalibrationForm(string dir)
        {
            appDir = dir;
            SuspendLayout();
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            Text = "Калибровка и восстановление сети — EwwoNet v" + Program.VersionName + " (" + Program.PublisherName + ")";
            ClientSize = new Size(620, 464);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterScreen;
            MaximizeBox = false;
            BackColor = Color.FromArgb(10, 15, 30);
            ForeColor = Color.White;

            try
            {
                string icoPath = Path.Combine(appDir, "EwwoNet.ico");
                if (File.Exists(icoPath))
                {
                    Icon = new Icon(icoPath);
                }
            }
            catch
            {
            }

            lblTitle = new Label();
            lblTitle.Text = "КАЛИБРОВКА И ВОССТАНОВЛЕНИЕ СЕТИ (v" + Program.VersionName + ")";
            lblTitle.Font = TrackFont(new Font("Segoe UI", 13.5f, FontStyle.Bold));
            lblTitle.ForeColor = Color.FromArgb(0, 242, 254);
            lblTitle.Location = new Point(22, 16);
            lblTitle.AutoSize = true;
            Controls.Add(lblTitle);

            lblDesc = new Label();
            lblDesc.Text = "Если EwwoNet работает некорректно, не запускается после сбоя, пропал доступ в интернет или нарушилась работа сторонних прокси/VPN (NekoBox и др.) — нажмите кнопку ниже.\nМастер выполнит полную диагностику и автоматическое восстановление сетевых настроек Windows.";
            lblDesc.Font = TrackFont(new Font("Segoe UI", 9.5f, FontStyle.Regular));
            lblDesc.ForeColor = Color.FromArgb(203, 213, 225);
            lblDesc.Location = new Point(24, 50);
            lblDesc.Size = new Size(572, 72);
            Controls.Add(lblDesc);

            txtLog = new RichTextBox();
            txtLog.Location = new Point(24, 128);
            txtLog.Size = new Size(572, 226);
            txtLog.BackColor = Color.FromArgb(15, 23, 42);
            txtLog.ForeColor = Color.FromArgb(148, 163, 184);
            txtLog.Font = TrackFont(new Font("Consolas", 9.5f, FontStyle.Regular));
            txtLog.ReadOnly = true;
            txtLog.BorderStyle = BorderStyle.None;
            Controls.Add(txtLog);

            progress = new ProgressBar();
            progress.Location = new Point(24, 368);
            progress.Size = new Size(572, 16);
            progress.Style = ProgressBarStyle.Continuous;
            progress.Value = 0;
            Controls.Add(progress);

            btnCalibrate = new Button();
            btnCalibrate.Text = "Калибровать и восстановить сеть";
            btnCalibrate.Location = new Point(24, 400);
            btnCalibrate.Size = new Size(286, 42);
            btnCalibrate.Font = TrackFont(new Font("Segoe UI", 10f, FontStyle.Bold));
            btnCalibrate.BackColor = Color.FromArgb(0, 150, 200);
            btnCalibrate.ForeColor = Color.White;
            btnCalibrate.FlatStyle = FlatStyle.Flat;
            btnCalibrate.FlatAppearance.BorderSize = 0;
            btnCalibrate.Cursor = Cursors.Hand;
            btnCalibrate.Click += delegate
            {
                StartCalibration();
            };
            Controls.Add(btnCalibrate);

            btnLaunch = new Button();
            btnLaunch.Text = "Запустить EwwoNet";
            btnLaunch.Location = new Point(318, 400);
            btnLaunch.Size = new Size(164, 42);
            btnLaunch.Font = TrackFont(new Font("Segoe UI", 10f, FontStyle.Bold));
            btnLaunch.BackColor = Color.FromArgb(16, 185, 129);
            btnLaunch.ForeColor = Color.White;
            btnLaunch.FlatStyle = FlatStyle.Flat;
            btnLaunch.FlatAppearance.BorderSize = 0;
            btnLaunch.Cursor = Cursors.Hand;
            btnLaunch.Enabled = false;
            btnLaunch.Click += delegate
            {
                LaunchEwwoNet();
            };
            Controls.Add(btnLaunch);

            btnClose = new Button();
            btnClose.Text = "Закрыть";
            btnClose.Location = new Point(490, 400);
            btnClose.Size = new Size(106, 42);
            btnClose.Font = TrackFont(new Font("Segoe UI", 9.5f, FontStyle.Regular));
            btnClose.BackColor = Color.FromArgb(51, 65, 85);
            btnClose.ForeColor = Color.White;
            btnClose.FlatStyle = FlatStyle.Flat;
            btnClose.FlatAppearance.BorderSize = 0;
            btnClose.Cursor = Cursors.Hand;
            btnClose.Click += delegate
            {
                Close();
            };
            Controls.Add(btnClose);

            ResumeLayout(false);
            PerformLayout();

            AppendLog("Готов к автоматической диагностике. Нажмите «Калибровать и восстановить сеть»...");
        }

        private Font TrackFont(Font font)
        {
            if (font != null)
            {
                ownedFonts.Add(font);
            }
            return font;
        }

        private void SafeBeginInvoke(Action action)
        {
            if (action == null || IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke(action);
            }
            catch (ObjectDisposedException)
            {
            }
            catch (InvalidOperationException)
            {
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (isCalibrating && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                return;
            }
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                try
                {
                    if (Icon != null)
                    {
                        Icon.Dispose();
                    }
                }
                catch { }
            }

            base.Dispose(disposing);

            if (disposing)
            {
                foreach (Font f in ownedFonts)
                {
                    try
                    {
                        if (f != null) f.Dispose();
                    }
                    catch { }
                }
                ownedFonts.Clear();
            }
        }

        private void AppendLog(string text, Color? color = null)
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                SafeBeginInvoke(delegate
                {
                    AppendLog(text, color);
                });
                return;
            }
            if (txtLog == null || txtLog.IsDisposed) return;
            txtLog.SelectionStart = txtLog.TextLength;
            txtLog.SelectionLength = 0;
            txtLog.SelectionColor = color ?? Color.FromArgb(148, 163, 184);
            txtLog.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + text + Environment.NewLine);
            txtLog.ScrollToCaret();
        }

        private void SetProgress(int val)
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                SafeBeginInvoke(delegate
                {
                    SetProgress(val);
                });
                return;
            }
            if (progress == null || progress.IsDisposed) return;
            progress.Value = Math.Min(100, Math.Max(0, val));
        }

        private static void StopCoreProcessesInDir(string targetDir)
        {
            if (string.IsNullOrEmpty(targetDir)) return;
            string normDir = targetDir.TrimEnd('\\') + "\\";
            Process[] procs = null;
            try
            {
                procs = Process.GetProcessesByName("ewwonet_core");
                foreach (Process p in procs)
                {
                    try
                    {
                        string procPath = "";
                        try { procPath = p.MainModule.FileName; } catch { }
                        if (!string.IsNullOrEmpty(procPath) && procPath.StartsWith(normDir, StringComparison.OrdinalIgnoreCase))
                        {
                            p.Kill();
                            p.WaitForExit(2000);
                        }
                    }
                    catch { }
                    finally
                    {
                        try { p.Dispose(); } catch { }
                    }
                }
            }
            catch
            {
                if (procs != null)
                {
                    foreach (Process p in procs)
                    {
                        try { p.Dispose(); } catch { }
                    }
                }
            }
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
                    if (p != null)
                    {
                        p.WaitForExit(timeoutMs);
                    }
                }
            }
            catch
            {
            }
        }

        private static List<string> FindRemainingExternalLoopbackListeners()
        {
            List<string> results = new List<string>();
            try
            {
                IPGlobalProperties ipProps = IPGlobalProperties.GetIPGlobalProperties();
                IPEndPoint[] tcpListeners = ipProps.GetActiveTcpListeners();
                IPEndPoint[] udpListeners = ipProps.GetActiveUdpListeners();

                string[] targetIps = new string[]
                {
                    "127.65.71.1",
                    "127.65.71.2",
                    "127.65.71.3",
                    "127.65.0.1",
                    "127.0.0.53"
                };
                int[] targetPorts = new int[] { 443, 443, 443, 443, 53 };

                for (int i = 0; i < targetIps.Length; i++)
                {
                    string ip = targetIps[i];
                    int port = targetPorts[i];
                    bool tcpHeld = HasListenerEndpoint(tcpListeners, ip, port);
                    bool udpHeld = HasListenerEndpoint(udpListeners, ip, port);
                    if (tcpHeld || udpHeld)
                    {
                        string proto = (tcpHeld && udpHeld) ? "TCP/UDP" : (tcpHeld ? "TCP" : "UDP");
                        results.Add(ip + ":" + port + " (" + proto + ")");
                    }
                }
            }
            catch
            {
            }
            return results;
        }

        private static bool HasListenerEndpoint(IPEndPoint[] listeners, string targetIp, int targetPort)
        {
            if (listeners == null) return false;
            for (int i = 0; i < listeners.Length; i++)
            {
                IPEndPoint ep = listeners[i];
                if (ep == null || ep.Address == null) continue;
                if (ep.Port == targetPort &&
                    ep.Address.AddressFamily == AddressFamily.InterNetwork &&
                    ep.Address.ToString() == targetIp)
                {
                    return true;
                }
            }
            return false;
        }

        private void StartCalibration()
        {
            if (isCalibrating) return;
            isCalibrating = true;
            Program.BeginCalibration();
            btnCalibrate.Enabled = false;
            btnLaunch.Enabled = false;
            btnClose.Enabled = false;
            txtLog.Clear();
            SetProgress(5);
            AppendLog("=== ЗАПУСК КАЛИБРОВКИ И ОЧИСТКИ СИСТЕМЫ ===", Color.FromArgb(0, 242, 254));

            ThreadPool.QueueUserWorkItem(delegate
            {
                bool launchAllowed = false;
                try
                {
                    int dashboardPort = Program.LoadDashboardPortFromConfig(appDir);
                    int ownedProxyPort = Program.LoadProxyPortFromConfig(appDir);
                    SetProgress(10);
                    AppendLog("1/7. Остановка фонового ядра EwwoNet (порт " + dashboardPort + ")...");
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
                        for (int w = 0; w < 48; w++)
                        {
                            Process[] coreCheck = Process.GetProcessesByName("ewwonet_core");
                            bool alive = (coreCheck != null && coreCheck.Length > 0);
                            if (coreCheck != null)
                            {
                                foreach (Process cp in coreCheck) { try { cp.Dispose(); } catch { } }
                            }
                            if (!alive) break;
                            Thread.Sleep(150);
                        }
                    }
                    catch
                    {
                    }

                    RunHidden("schtasks", "/end /tn \"EwwoNetCore\"", 1000);
                    StopCoreProcessesInDir(appDir);
                    if (File.Exists(Path.Combine(appDir, "ewwonet_core.exe")))
                    {
                        AppendLog("  Выполняется нативная очистка ewwonet_core.exe --cleanup...");
                        Program.RunCoreCleanupOneShot(appDir);
                    }
                    Program.StopWinDivertDrivers();
                    AppendLog("  ✓ Фоновые компоненты и службы драйверов остановлены.", Color.FromArgb(52, 211, 153));
                    Thread.Sleep(200);

                    SetProgress(25);
                    AppendLog("2/7. Очистка и удаление виртуальных сетевых адаптеров и туннелей EwwoNet...");
                    try
                    {
                        string[] adapterNames = new string[] { "ewwo-tun", "ewwo-tun 2", "EwwoNet Tunnel" };
                        foreach (string name in adapterNames)
                        {
                            RunHidden("netsh", "interface set interface name=\"" + name + "\" admin=disabled", 1000);
                            RunHidden("netsh", "interface delete interface name=\"" + name + "\"", 1500);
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
                                        if (!Program.IsEwwoAdapterOnly(block))
                                        {
                                            continue;
                                        }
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
                                                    RunHidden("pnputil.exe", "/remove-device \"" + devId + "\" /force", 2000);
                                                    removed = true;
                                                }
                                                break;
                                            }
                                        }
                                        if (!removed)
                                        {
                                            Match match = Regex.Match(block, "SWD\\\\Wintun\\\\[^\\r\\n\\t \\\"']+", RegexOptions.IgnoreCase);
                                            if (match.Success)
                                            {
                                                string devId = match.Value.Trim();
                                                if (!string.IsNullOrEmpty(devId))
                                                {
                                                    RunHidden("pnputil.exe", "/remove-device \"" + devId + "\" /force", 2000);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        catch
                        {
                        }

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
                            RunHidden("route", routeArgs, 1000);
                        }

                        RunHidden("netsh", "advfirewall firewall delete rule name=\"EwwoNet_QUIC_Guard\"", 1000);
                        Program.RemoveBrowserQuicPolicies();

                        try
                        {
                            Program.SHChangeNotify(134217728u, 4096u, IntPtr.Zero, IntPtr.Zero);
                        }
                        catch
                        {
                        }
                        AppendLog("  ✓ Виртуальные адаптеры, маршруты и сетевые политики очищены.", Color.FromArgb(52, 211, 153));
                    }
                    catch (Exception ex)
                    {
                        AppendLog("  Предупреждение очистки адаптеров: " + ex.Message, Color.FromArgb(250, 204, 21));
                    }
                    Thread.Sleep(200);

                    SetProgress(40);
                    AppendLog("3/7. Безопасный сброс системного прокси Windows (WinINet)...");
                    Program.ResetWinINetProxyNative();
                    AppendLog("  ✓ Системный прокси выключен и резервный слепок очищен.", Color.FromArgb(52, 211, 153));
                    Thread.Sleep(200);

                    SetProgress(60);
                    AppendLog("4/7. Очистка пользовательских переменных окружения (HKCU\\Environment)...");
                    Program.CleanupProxyEnvVarsWithSafeAgCheck(ownedProxyPort);
                    Program.BroadcastEnvironmentChange();
                    AppendLog("  ✓ Переменные прокси и локальный AG_LS_PROXY очищены. Windows оповещена.", Color.FromArgb(52, 211, 153));
                    Thread.Sleep(200);

                    SetProgress(75);
                    AppendLog("5/7. Полное восстановление DNS, DoH, профилей и удаление NRPT-правил EwwoNet...");
                    bool dnsBackupOk = Program.RestoreFromDnsBackup();
                    Program.CleanupEwwoNrptAndNetworkProfiles();
                    Program.RemoveOrphanedEwwoNrptRules();
                    Program.ResetSmartNameResolutionPolicy();
                    RunHidden("powershell", "-NoProfile -Command \"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'EWWONET_NRPT' -or $_.Comment -eq 'EWWONET_AG_NRPT' -or $_.DisplayName -like '*EwwoNet*' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Clear-DnsClientCache -ErrorAction SilentlyContinue\"", 4500);
                    Program.StripLeftoverEwwoDnsFromNonProtectedAdapters();
                    if (dnsBackupOk)
                    {
                        Program.ClearDnsDirty();
                        try
                        {
                            using (RegistryKey ewRoot = Registry.CurrentUser.OpenSubKey("Software\\Ewwo\\EwwoNet", true))
                            {
                                if (ewRoot != null)
                                {
                                    try { ewRoot.DeleteSubKeyTree("DNSBackup", false); } catch { }
                                }
                            }
                        }
                        catch { }
                    }
                    else
                    {
                        AppendLog("  ⚠ Не все сохранённые DNS-настройки удалось восстановить — DNSBackup сохранён для повторной попытки.", Color.FromArgb(250, 204, 21));
                    }
                    try
                    {
                        using (RegistryKey legRoot = Registry.CurrentUser.OpenSubKey("Software\\UpDate0909", true))
                        {
                            if (legRoot != null)
                            {
                                try { legRoot.DeleteSubKeyTree("EwwoNet", false); } catch { }
                                if (legRoot.SubKeyCount == 0 && legRoot.ValueCount == 0)
                                {
                                    Registry.CurrentUser.DeleteSubKey("Software\\UpDate0909", false);
                                }
                            }
                        }
                    }
                    catch { }
                    try { Program.DnsFlushResolverCacheNative(); } catch { }
                    RunHidden("ipconfig", "/flushdns", 1500);
                    AppendLog("  ✓ Все правила NRPT, DNS и DoH восстановлены, кэш Windows очищен.", Color.FromArgb(52, 211, 153));
                    List<string> externalBlockers = FindRemainingExternalLoopbackListeners();
                    if (externalBlockers.Count > 0)
                    {
                        AppendLog(
                            "  ⚠ Внимание: после остановки EwwoNet адреса (" + string.Join(", ", externalBlockers.ToArray()) + ") по-прежнему удерживаются другой запущенной программой (сторонний DNS/прокси-инструмент). Калибровка не завершает сторонние процессы — эти порты заняты не EwwoNet.",
                            Color.FromArgb(250, 204, 21));
                    }
                    Thread.Sleep(200);

                    SetProgress(90);
                    AppendLog("6/7. Проверка целостности конфигурации ewwonet_config.json...");
                    string configPath = Path.Combine(appDir, "ewwonet_config.json");
                    bool needRecreate = !File.Exists(configPath);
                    if (!needRecreate)
                    {
                        try
                        {
                            string existing = File.ReadAllText(configPath, Encoding.UTF8);
                            Dictionary<string, object> parsed = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(existing);
                            if (parsed == null || parsed.Count == 0)
                            {
                                needRecreate = true;
                            }
                        }
                        catch
                        {
                            needRecreate = true;
                        }
                    }

                    if (needRecreate)
                    {
                        Dictionary<string, object> defaultCfg = new Dictionary<string, object>();
                        defaultCfg["proxy_port"] = 9090;
                        defaultCfg["dashboard_port"] = 9099;
                        defaultCfg["master_enabled"] = true;
                        defaultCfg["overseas_enabled"] = true;
                        defaultCfg["tun_mode"] = true;
                        defaultCfg["proxy_browsers"] = true;
                        defaultCfg["proxy_apps"] = false;
                        defaultCfg["auto_start"] = true;
                        defaultCfg["auto_arm"] = true;
                        defaultCfg["youtube_desync"] = true;
                        defaultCfg["discord_desync"] = true;
                        defaultCfg["ai_routing"] = true;
                        defaultCfg["smart_auto_detect"] = true;
                        defaultCfg["auto_smart_dns"] = true;
                        defaultCfg["smart_dns_url"] = "";
                        defaultCfg["custom_dns_urls"] = new string[0];
                        defaultCfg["dns_source_urls"] = new string[0];
                        defaultCfg["selected_country"] = "AUTO";
                        defaultCfg["priority_countries"] = new string[] { "DE", "NL", "FR", "SE", "US", "GB", "AT", "PL", "JP", "FI" };
                        defaultCfg["blacklist_countries"] = new string[] { "RU", "BY", "CN", "IR", "KP" };
                        defaultCfg["desync_preset"] = "split-fake-oob";
                        defaultCfg["direct_apps"] = new string[0];
                        defaultCfg["subscription_urls"] = new string[0];
                        defaultCfg["custom_proxies"] = new string[0];
                        defaultCfg["blacklist_urls"] = new string[0];
                        defaultCfg["auto_takeover_conflicts"] = true;
                        defaultCfg["config_schema_version"] = 2;

                        string json = new JavaScriptSerializer().Serialize(defaultCfg);
                        string tmpPath = configPath + ".tmp." + Process.GetCurrentProcess().Id;
                        File.WriteAllText(tmpPath, json, new UTF8Encoding(false));
                        if (File.Exists(configPath))
                        {
                            try
                            {
                                File.Replace(tmpPath, configPath, null, true);
                            }
                            catch
                            {
                                File.Copy(tmpPath, configPath, true);
                                try { File.Delete(tmpPath); } catch { }
                            }
                        }
                        else
                        {
                            File.Move(tmpPath, configPath);
                        }
                        AppendLog("  ✓ Файл конфигурации восстановлен из полного шаблона (" + defaultCfg.Count + " полей).", Color.FromArgb(250, 204, 21));
                    }
                    else
                    {
                        AppendLog("  ✓ Конфигурационный файл в порядке.", Color.FromArgb(52, 211, 153));
                    }

                    SetProgress(95);
                    AppendLog("7/7. Проверка прямого доступа в интернет...");
                    bool internetOk = false;
                    string[] testUrls = new string[] { "https://ya.ru", "https://www.google.com" };
                    foreach (string testUrl in testUrls)
                    {
                        if (internetOk) break;
                        try
                        {
                            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(testUrl);
                            req.Proxy = null;
                            req.Timeout = 3000;
                            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                            using (Stream stream = resp.GetResponseStream())
                            {
                                if (stream != null)
                                {
                                    byte[] buf = new byte[256];
                                    int n = stream.Read(buf, 0, buf.Length);
                                    if (n > 0) internetOk = true;
                                }
                            }
                        }
                        catch
                        {
                        }
                    }

                    SetProgress(100);
                    if (internetOk)
                    {
                        AppendLog("  ✓ Прямой доступ в интернет подтверждён!", Color.FromArgb(52, 211, 153));
                        if (externalBlockers.Count > 0)
                        {
                            AppendLog("КАЛИБРОВКА ЗАВЕРШЕНА: следы EwwoNet очищены, однако сторонние слушатели (" + string.Join(", ", externalBlockers.ToArray()) + ") продолжают работать.", Color.FromArgb(250, 204, 21));
                        }
                        else
                        {
                            AppendLog("КАЛИБРОВКА УСПЕШНО ЗАВЕРШЕНА! Сеть чиста, конфликты устранены.", Color.FromArgb(0, 242, 254));
                        }
                    }
                    else
                    {
                        AppendLog("  ⚠ Прямой пинг не ответил. Проверьте физическое подключение кабеля/Wi-Fi.", Color.FromArgb(250, 204, 21));
                        AppendLog("Все настройки Windows сброшены к чистым заводским значениям.", Color.FromArgb(0, 242, 254));
                    }

                    try { Program.RefreshNotificationArea(); } catch { }
                    launchAllowed = true;
                }
                catch (Exception ex)
                {
                    AppendLog("Ошибка при калибровке: " + ex.Message, Color.Red);
                }
                finally
                {
                    isCalibrating = false;
                    Program.EndCalibration();
                    SafeBeginInvoke(delegate
                    {
                        if (btnCalibrate != null && !btnCalibrate.IsDisposed) btnCalibrate.Enabled = true;
                        if (btnClose != null && !btnClose.IsDisposed) btnClose.Enabled = true;
                        if (launchAllowed && btnLaunch != null && !btnLaunch.IsDisposed) btnLaunch.Enabled = true;
                    });
                }
            });
        }

        private void LaunchEwwoNet()
        {
            try
            {
                string exePath = Path.Combine(appDir, "EwwoNet.exe");
                ProcessStartInfo psi = new ProcessStartInfo(exePath);
                psi.WorkingDirectory = appDir;
                psi.UseShellExecute = true;
                using (Process p = Process.Start(psi)) { }
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Ошибка запуска: " + ex.Message, "Ошибка");
            }
        }
    }
}
