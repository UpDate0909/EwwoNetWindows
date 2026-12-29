using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace EwwoNetSetup
{
    public class SetupForm : Form
    {
        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        private struct RECT
        {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct INTERNET_PER_CONN_OPTION
        {
            public int dwOption;
            public IntPtr dwValue;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct INTERNET_PER_CONN_OPTION_LIST
        {
            public int dwSize;
            public IntPtr pszConnection;
            public int dwOptionCount;
            public int dwOptionError;
            public IntPtr pOptions;
        }

        public const string VersionName = "2.10.271";
        public const string PublisherName = "Ewwo";
        public const string SiteUrl = "https://ewwonet.ewwo.workers.dev";

        private const uint WM_SETTINGCHANGE = 26u;
        private const uint SMTO_ABORTIFHUNG = 2u;
        private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        private const int INTERNET_OPTION_REFRESH = 37;
        private const int INTERNET_OPTION_PER_CONNECTION_OPTION = 75;
        private const int INTERNET_PER_CONN_FLAGS = 1;
        private const int PROXY_TYPE_DIRECT = 1;
        private const uint SHCNE_ASSOCCHANGED = 134217728u;
        private const uint SHCNE_UPDATEDIR = 4096u;
        private const uint SHCNE_CREATE = 2u;
        private const uint SHCNE_RMDIR = 16u;
        private const uint SHCNF_PATHW = 5u;
        private const uint SHCNF_FLUSH = 4096u;
        private const uint MOVEFILE_DELAY_UNTIL_REBOOT = 4u;

        private ProgressBar progressBar;
        private Label lblStatus;
        private Label lblTitle;
        private Label lblSub;
        private Button btnContinue;
        private Button btnCancel;
        private Label lblAdminNotice;
        private bool isUninstallMode;
        private volatile bool isOperationRunning = false;
        private readonly List<Font> ownedFonts = new List<Font>();

        private static readonly IntPtr HWND_BROADCAST = new IntPtr(65535);
        private static readonly string[] ProtectedVpnKeywords = new string[]
        {
            "neko", "sing", "wireguard", "tailscale", "amnezia", "clash", "proton"
        };

        public SetupForm(bool autoStart)
            : this(autoStart, false)
        {
        }

        public SetupForm(bool autoStart, bool uninstallMode)
        {
            isUninstallMode = uninstallMode;
            string targetInstallDir = GetInstallDir();
            Text = (isUninstallMode ? "Удаление EwwoNet v" : "Установка EwwoNet v") + VersionName + " — " + PublisherName;
            ClientSize = new Size(520, 224);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterScreen;
            MaximizeBox = false;
            MinimizeBox = false;
            BackColor = Color.FromArgb(10, 15, 30);
            ForeColor = Color.White;

            try
            {
                string icoPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "EwwoNet.ico");
                if (File.Exists(icoPath))
                {
                    Icon = new Icon(icoPath);
                }
                else
                {
                    Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
                }
            }
            catch
            {
            }

            lblTitle = new Label();
            lblTitle.Text = "EWWONET v" + VersionName;
            lblTitle.Font = TrackFont(new Font("Segoe UI", 16f, FontStyle.Bold));
            lblTitle.ForeColor = Color.FromArgb(0, 242, 254);
            lblTitle.Location = new Point(0, 20);
            lblTitle.Size = new Size(520, 32);
            lblTitle.TextAlign = ContentAlignment.MiddleCenter;
            Controls.Add(lblTitle);

            lblSub = new Label();
            lblSub.Text = isUninstallMode
                ? "Полное удаление EwwoNet и восстановление сетевых настроек Windows"
                : ("Установка сетевого ускорителя в " + targetInstallDir);
            lblSub.Font = TrackFont(new Font("Segoe UI", 9.5f, FontStyle.Regular));
            lblSub.ForeColor = Color.FromArgb(148, 163, 184);
            lblSub.Location = new Point(0, 54);
            lblSub.Size = new Size(520, 22);
            lblSub.TextAlign = ContentAlignment.MiddleCenter;
            Controls.Add(lblSub);

            btnContinue = new Button();
            btnContinue.Text = isUninstallMode ? "Удалить EwwoNet" : "Установить";
            btnContinue.Font = TrackFont(new Font("Segoe UI", 12f, FontStyle.Bold));
            if (isUninstallMode)
            {
                btnContinue.Size = new Size(210, 44);
                btnContinue.Location = new Point(98, 94);
                btnContinue.BackColor = Color.FromArgb(220, 38, 38);
                btnContinue.ForeColor = Color.White;
            }
            else
            {
                btnContinue.Size = new Size(240, 44);
                btnContinue.Location = new Point(140, 94);
                btnContinue.BackColor = Color.FromArgb(0, 242, 254);
                btnContinue.ForeColor = Color.FromArgb(10, 15, 30);
            }
            btnContinue.FlatStyle = FlatStyle.Flat;
            btnContinue.FlatAppearance.BorderSize = 0;
            btnContinue.Cursor = Cursors.Hand;
            btnContinue.Click += delegate
            {
                OnContinueClick();
            };
            Controls.Add(btnContinue);

            if (isUninstallMode)
            {
                btnCancel = new Button();
                btnCancel.Text = "Отмена";
                btnCancel.Font = TrackFont(new Font("Segoe UI", 10.5f, FontStyle.Regular));
                btnCancel.Size = new Size(102, 44);
                btnCancel.Location = new Point(320, 94);
                btnCancel.BackColor = Color.FromArgb(51, 65, 85);
                btnCancel.ForeColor = Color.White;
                btnCancel.FlatStyle = FlatStyle.Flat;
                btnCancel.FlatAppearance.BorderSize = 0;
                btnCancel.Cursor = Cursors.Hand;
                btnCancel.Click += delegate
                {
                    Close();
                };
                Controls.Add(btnCancel);
            }

            lblAdminNotice = new Label();
            lblAdminNotice.Text = "Готово к быстрой установке в один клик";
            lblAdminNotice.Visible = !isUninstallMode;
            lblAdminNotice.Font = TrackFont(new Font("Segoe UI", 9f, FontStyle.Regular));
            lblAdminNotice.ForeColor = Color.FromArgb(148, 163, 184);
            lblAdminNotice.Location = new Point(0, 146);
            lblAdminNotice.Size = new Size(520, 22);
            lblAdminNotice.TextAlign = ContentAlignment.MiddleCenter;
            Controls.Add(lblAdminNotice);

            progressBar = new ProgressBar();
            progressBar.Location = new Point(40, isUninstallMode ? 96 : 112);
            progressBar.Size = new Size(440, 26);
            progressBar.Style = ProgressBarStyle.Continuous;
            progressBar.Value = 10;
            progressBar.Visible = false;
            Controls.Add(progressBar);

            lblStatus = new Label();
            lblStatus.Text = isUninstallMode ? "Удаление компонентов EwwoNet..." : "";
            lblStatus.Font = TrackFont(new Font("Segoe UI", 10f, FontStyle.Regular));
            lblStatus.ForeColor = Color.FromArgb(248, 250, 252);
            lblStatus.Location = new Point(0, 136);
            lblStatus.Size = new Size(520, 36);
            lblStatus.TextAlign = ContentAlignment.MiddleCenter;
            lblStatus.Visible = false;
            Controls.Add(lblStatus);

            if (!isUninstallMode && autoStart)
            {
                Shown += delegate
                {
                    StartInstallation();
                };
            }
        }

        private Font TrackFont(Font font)
        {
            if (font != null)
            {
                ownedFonts.Add(font);
            }
            return font;
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (isOperationRunning && e.CloseReason == CloseReason.UserClosing)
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

        private void OnContinueClick()
        {
            if (isUninstallMode)
            {
                StartUninstallation();
            }
            else
            {
                StartInstallation();
            }
        }

        private void StartInstallation()
        {
            if (isOperationRunning) return;
            isOperationRunning = true;
            ControlBox = false;
            btnContinue.Visible = false;
            if (btnCancel != null) btnCancel.Visible = false;
            lblAdminNotice.Visible = false;
            progressBar.Visible = true;
            lblStatus.Visible = false;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    RunInstall();
                }
                finally
                {
                    isOperationRunning = false;
                }
            });
        }

        private void StartUninstallation()
        {
            if (isOperationRunning) return;
            isOperationRunning = true;
            ControlBox = false;
            btnContinue.Visible = false;
            if (btnCancel != null) btnCancel.Visible = false;
            lblAdminNotice.Visible = false;
            progressBar.Visible = true;
            lblStatus.Visible = true;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    RunUninstallInternal(false, SetStatus);
                    SetStatus(100, "Удаление завершено! Сетевые настройки полностью восстановлены.");
                    Thread.Sleep(500);
                }
                catch (Exception ex)
                {
                    SetStatus(100, "Удаление завершено с предупреждением: " + ex.Message);
                    Thread.Sleep(700);
                }
                finally
                {
                    isOperationRunning = false;
                }
                FinishAndExitUiThread();
            });
        }

        private void FinishAndExitUiThread()
        {
            Action finishAction = delegate
            {
                isOperationRunning = false;
                try { Hide(); } catch { }
                try { Close(); } catch { }
                try { Application.Exit(); } catch { }
            };
            try
            {
                if (InvokeRequired)
                {
                    if (IsHandleCreated && !IsDisposed)
                    {
                        Invoke(finishAction);
                    }
                    else
                    {
                        Application.Exit();
                    }
                }
                else
                {
                    finishAction();
                }
            }
            catch
            {
                try { Application.Exit(); } catch { }
            }
        }

        private void SetStatus(int percent, string text)
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                if (IsHandleCreated && !IsDisposed)
                {
                    try
                    {
                        BeginInvoke((Action)delegate
                        {
                            SetStatus(percent, text);
                        });
                    }
                    catch { }
                }
            }
            else
            {
                if (progressBar != null && !progressBar.IsDisposed)
                {
                    progressBar.Value = Math.Min(100, Math.Max(0, percent));
                }
                if (isUninstallMode && lblStatus != null && !lblStatus.IsDisposed)
                {
                    lblStatus.Text = text;
                }
            }
        }

        [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        private static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

        [DllImport("wininet.dll", CharSet = CharSet.Auto, SetLastError = true)]
        private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr FindWindow(string lpClassName, string lpWindowName);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr FindWindowEx(IntPtr parentHandle, IntPtr childAfter, string className, string windowTitle);

        [DllImport("user32.dll")]
        private static extern bool GetClientRect(IntPtr hWnd, out RECT lpRect);

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("shell32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        private static extern void SHChangeNotify(uint wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);

        [DllImport("dnsapi.dll")]
        private static extern int DnsFlushResolverCache();

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, uint dwFlags);

        private static string GetInstallDir()
        {
            string pf = Environment.GetEnvironmentVariable("ProgramW6432");
            if (string.IsNullOrEmpty(pf))
            {
                pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            }
            return Path.Combine(pf, "EwwoNet");
        }

        private static string GetLegacyX86InstallDir()
        {
            try
            {
                string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                if (!string.IsNullOrEmpty(pf86))
                {
                    return Path.Combine(pf86, "EwwoNet");
                }
            }
            catch
            {
            }
            return "";
        }

        private static void BroadcastEnvironmentChange()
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

        private static void ResetWinINetProxyNative()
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
            int ownedPort = 9090;
            try
            {
                ownedPort = LoadPortFromConfig(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "EwwoNet"), "proxy_port", 9090);
            }
            catch { }
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", true))
                {
                    if (key != null)
                    {
                        bool extAg = IsExternalAgProcessRunning();
                        string curServer = key.GetValue("ProxyServer") as string;
                        int curPort = ParseLoopbackProxyPort(curServer);
                        bool serverIsEwwo = curPort == ownedPort || curPort == 9090 || (curPort == 53129 && !extAg);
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
                            int pacPort = ParseLoopbackProxyPort(pac);
                            if (pacPort == ownedPort || pacPort == 9090 || (pacPort == 53129 && !extAg))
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

            try
            {
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
                UIntPtr smResult;
                SendMessageTimeout(HWND_BROADCAST, WM_SETTINGCHANGE, UIntPtr.Zero, "Internet Settings", SMTO_ABORTIFHUNG, 1000u, out smResult);
            }
            catch
            {
            }
        }

        private static bool IsExternalAgProcessRunning()
        {
            Process[] procs = null;
            try
            {
                procs = Process.GetProcesses();
                foreach (Process p in procs)
                {
                    if (p == null) continue;
                    try
                    {
                        string lower = (p.ProcessName ?? "").Trim().ToLowerInvariant();
                        if (lower == "ag_dns" || lower.IndexOf("ag_dns", StringComparison.Ordinal) >= 0 ||
                            lower.StartsWith("ag_", StringComparison.Ordinal) ||
                            lower.StartsWith("antigravity_unlocker", StringComparison.Ordinal))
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
                    foreach (Process p in procs)
                    {
                        try { if (p != null) p.Dispose(); } catch { }
                    }
                }
            }
            return false;
        }

        private static void CleanupEwwoEnvVars()
        {
            CleanupEwwoEnvVars(9090);
        }

        private static void CleanupEwwoEnvVars(int ownedProxyPort)
        {
            if (ownedProxyPort <= 0 || ownedProxyPort > 65535) ownedProxyPort = 9090;
            try
            {
                bool protectedVpn = IsAnyProtectedVpnActive();
                bool externalAgRunning = IsExternalAgProcessRunning();
                bool changed = false;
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
                                object raw = envKey.GetValue(name);
                                if (raw == null) continue;
                                string valStr = raw.ToString();
                                bool isOwned = false;
                                if (name.Equals("NO_PROXY", StringComparison.OrdinalIgnoreCase))
                                {
                                    isOwned = valStr.IndexOf(".gosuslugi.ru", StringComparison.OrdinalIgnoreCase) >= 0 &&
                                              valStr.IndexOf(".xn--p1ai", StringComparison.OrdinalIgnoreCase) >= 0;
                                }
                                else
                                {
                                    int pPort = ParseLoopbackProxyPort(valStr);
                                    isOwned = pPort == ownedProxyPort || pPort == 9090 || (pPort == 53129 && !externalAgRunning);
                                }
                                if (isOwned)
                                {
                                    envKey.DeleteValue(name, false);
                                    changed = true;
                                }
                            }
                            catch { }
                        }

                        string[] agVars = new string[] { "AG_LS_PROXY", "ag_ls_proxy" };
                        foreach (string agName in agVars)
                        {
                            try
                            {
                                string val = envKey.GetValue(agName) as string;
                                if (val != null)
                                {
                                    int agPort = ParseLoopbackProxyPort(val);
                                    bool isOwnedMainPort = (agPort == ownedProxyPort || agPort == 9090);
                                    bool isDeadCompatOrLoopback = (agPort == 53129 || (agPort > 0 && !IsLocalTcpPortOpen(agPort))) && !externalAgRunning;
                                    if (isOwnedMainPort || isDeadCompatOrLoopback)
                                    {
                                        envKey.DeleteValue(agName, false);
                                        changed = true;
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                }
                if (changed)
                {
                    BroadcastEnvironmentChange();
                }
            }
            catch
            {
            }
        }

        private static void CleanupEwwoNrptRules()
        {
            bool externalAgRunning = IsExternalAgProcessRunning();
            RegistryView[] views = Environment.Is64BitOperatingSystem
                ? new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 }
                : new RegistryView[] { RegistryView.Default };

            foreach (RegistryView view in views)
            {
                try
                {
                    using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                    using (RegistryKey nrptParent = hklm.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig", true))
                    {
                        if (nrptParent != null)
                        {
                            try { nrptParent.DeleteSubKeyTree("{E7700001-4E57-4F4E-9090-000000000001}", false); } catch { }
                            try { nrptParent.DeleteSubKeyTree("{E7700002-4E57-4F4E-9090-000000000002}", false); } catch { }
                            string[] subKeys = nrptParent.GetSubKeyNames();
                            foreach (string sk in subKeys)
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
                                            if ((!string.IsNullOrEmpty(disp) && disp.IndexOf("EwwoNet", StringComparison.OrdinalIgnoreCase) >= 0) ||
                                                (!string.IsNullOrEmpty(comment) && (comment.Equals("EWWONET_NRPT", StringComparison.OrdinalIgnoreCase) ||
                                                 comment.Equals("EWWONET_AG_NRPT", StringComparison.OrdinalIgnoreCase))))
                                            {
                                                isEwwoRule = true;
                                            }
                                            else if (!externalAgRunning &&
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
            }

            RunHiddenProcess("powershell.exe", "-NoProfile -Command \"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'EWWONET_NRPT' -or $_.Comment -eq 'EWWONET_AG_NRPT' -or $_.DisplayName -like '*EwwoNet*' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Clear-DnsClientCache -ErrorAction SilentlyContinue\"", 4000);
            try { DnsFlushResolverCache(); } catch { }
            RunHiddenProcess("ipconfig.exe", "/flushdns", 1200);
        }

        private static bool IsLocalTcpPortOpen(int port)
        {
            if (port <= 0 || port > 65535) return false;
            try
            {
                using (System.Net.Sockets.TcpClient client = new System.Net.Sockets.TcpClient())
                {
                    IAsyncResult ar = client.BeginConnect(IPAddress.Loopback, port, null, null);
                    using (WaitHandle wh = ar.AsyncWaitHandle)
                    {
                        bool ok = wh.WaitOne(80, false);
                        if (!ok) return false;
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

        private static int ParseLoopbackProxyPort(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return 0;
            string[] parts = raw.Split(new char[] { ';', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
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
                            return uri.Port;
                        }
                    }
                }
                catch { }
            }
            return 0;
        }

        private static string RunHiddenProcessOutput(string fileName, string arguments, int timeoutMs)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(fileName, arguments);
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    if (p != null)
                    {
                        string output = p.StandardOutput.ReadToEnd();
                        if (!p.WaitForExit(timeoutMs))
                        {
                            try { p.Kill(); } catch { }
                        }
                        return output ?? "";
                    }
                }
            }
            catch { }
            return "";
        }

        private static bool IsAnyProtectedVpnActive()
        {
            Process[] procs = null;
            try
            {
                procs = Process.GetProcesses();
                foreach (Process p in procs)
                {
                    if (p == null) continue;
                    try
                    {
                        string lower = (p.ProcessName ?? "").Trim().ToLowerInvariant();
                        if (IsProtectedVpnText(lower) || lower == "mihomo")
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
                    foreach (Process p in procs)
                    {
                        try { if (p != null) p.Dispose(); } catch { }
                    }
                }
            }

            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus == OperationalStatus.Up)
                    {
                        string combined = ((ni.Name ?? "") + " " + (ni.Description ?? "")).ToLowerInvariant();
                        if (IsProtectedVpnText(combined))
                        {
                            return true;
                        }
                    }
                }
            }
            catch { }
            return false;
        }

        private static void CleanupDeadConflictLeftovers()
        {
            // Inspect running conflict/VPN processes safely; NEVER terminate or touch live protected VPNs.
            bool agRunning = false;
            bool protectedVpnRunning = false;
            bool nonProtectedProxyRunning = false;
            bool dpiToolRunning = false;

            Process[] procs = null;
            try
            {
                procs = Process.GetProcesses();
                foreach (Process p in procs)
                {
                    if (p == null) continue;
                    try
                    {
                        string lower = (p.ProcessName ?? "").Trim().ToLowerInvariant();
                        if (string.IsNullOrEmpty(lower)) continue;

                        if (lower == "ag_dns" || lower.IndexOf("ag_dns", StringComparison.Ordinal) >= 0 || lower.StartsWith("ag_", StringComparison.Ordinal))
                        {
                            agRunning = true;
                        }
                        if (IsProtectedVpnText(lower) || lower == "mihomo")
                        {
                            protectedVpnRunning = true;
                        }
                        if (lower == "v2rayn" || lower == "v2ray" || lower == "xray" ||
                            lower == "hiddify" || lower == "hiddifynext" || lower == "hiddify-cli")
                        {
                            nonProtectedProxyRunning = true;
                        }
                        if (lower == "winws" || lower == "goodbyedpi" || lower == "zapret")
                        {
                            dpiToolRunning = true;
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
                    foreach (Process p in procs)
                    {
                        try { if (p != null) p.Dispose(); } catch { }
                    }
                }
            }

            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus == OperationalStatus.Up)
                    {
                        string combined = ((ni.Name ?? "") + " " + (ni.Description ?? "")).ToLowerInvariant();
                        if (IsProtectedVpnText(combined))
                        {
                            protectedVpnRunning = true;
                            break;
                        }
                    }
                }
            }
            catch { }

            // 1. Clean dead AG Tool leftovers (AG_LS_PROXY / AG_UNLOCKER_NRPT_V2) ONLY when ag_dns / ag_* is NOT running.
            if (!agRunning)
            {
                try
                {
                    bool envChanged = false;
                    using (RegistryKey envKey = Registry.CurrentUser.OpenSubKey("Environment", true))
                    {
                        if (envKey != null)
                        {
                            string[] agVars = new string[] { "AG_LS_PROXY", "ag_ls_proxy" };
                            foreach (string name in agVars)
                            {
                                try
                                {
                                    string val = envKey.GetValue(name) as string;
                                    if (val != null)
                                    {
                                        int agPort = ParseLoopbackProxyPort(val);
                                        if (agPort <= 0 || !IsLocalTcpPortOpen(agPort))
                                        {
                                            envKey.DeleteValue(name, false);
                                            envChanged = true;
                                        }
                                    }
                                }
                                catch { }
                            }
                        }
                    }
                    if (envChanged)
                    {
                        BroadcastEnvironmentChange();
                    }
                }
                catch { }

                RegistryView[] views = Environment.Is64BitOperatingSystem
                    ? new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 }
                    : new RegistryView[] { RegistryView.Default };

                foreach (RegistryView view in views)
                {
                    try
                    {
                        using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                        using (RegistryKey nrptParent = hklm.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig", true))
                        {
                            if (nrptParent != null)
                            {
                                string[] subKeys = nrptParent.GetSubKeyNames();
                                foreach (string sk in subKeys)
                                {
                                    bool match = sk.IndexOf("AG_UNLOCKER_NRPT_V2", StringComparison.OrdinalIgnoreCase) >= 0;
                                    if (!match)
                                    {
                                        try
                                        {
                                            using (RegistryKey sub = nrptParent.OpenSubKey(sk, false))
                                            {
                                                if (sub != null)
                                                {
                                                    string disp = sub.GetValue("DisplayName") as string;
                                                    string comment = sub.GetValue("Comment") as string;
                                                    string ruleName = sub.GetValue("Name") as string;
                                                    if ((!string.IsNullOrEmpty(disp) && disp.IndexOf("AG_UNLOCKER_NRPT_V2", StringComparison.OrdinalIgnoreCase) >= 0) ||
                                                        (!string.IsNullOrEmpty(comment) && comment.IndexOf("AG_UNLOCKER_NRPT_V2", StringComparison.OrdinalIgnoreCase) >= 0) ||
                                                        (!string.IsNullOrEmpty(ruleName) && ruleName.IndexOf("AG_UNLOCKER_NRPT_V2", StringComparison.OrdinalIgnoreCase) >= 0))
                                                    {
                                                        match = true;
                                                    }
                                                }
                                            }
                                        }
                                        catch { }
                                    }
                                    if (match)
                                    {
                                        try { nrptParent.DeleteSubKeyTree(sk, false); } catch { }
                                    }
                                }
                            }
                        }
                    }
                    catch { }
                }

                RunHiddenProcess("powershell.exe", "-NoProfile -Command \"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*AG_UNLOCKER_NRPT_V2*' -or $_.Comment -like '*AG_UNLOCKER_NRPT_V2*' -or $_.Name -like '*AG_UNLOCKER_NRPT_V2*' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Clear-DnsClientCache -ErrorAction SilentlyContinue\"", 4000);
                try { DnsFlushResolverCache(); } catch { }
            }

            // 2. Clean dead WinINet proxy / env leftovers from dead proxy tools (nekobox/sing-box/v2rayN/hiddify/clash/mihomo/ag_dns)
            if (!protectedVpnRunning && !nonProtectedProxyRunning && !agRunning)
            {
                try
                {
                    using (RegistryKey inetKey = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", true))
                    {
                        if (inetKey != null)
                        {
                            object peObj = inetKey.GetValue("ProxyEnable");
                            int proxyEnable = (peObj != null) ? Convert.ToInt32(peObj) : 0;
                            string proxyServer = inetKey.GetValue("ProxyServer") as string ?? "";
                            int port = ParseLoopbackProxyPort(proxyServer);
                            if (proxyEnable == 1 && port > 0 && !IsLocalTcpPortOpen(port))
                            {
                                ResetWinINetProxyNative();
                            }
                            try
                            {
                                if (inetKey.GetValue("EwwoNetBackup") != null)
                                {
                                    inetKey.DeleteValue("EwwoNetBackup", false);
                                }
                            }
                            catch { }
                            try { inetKey.DeleteSubKeyTree("EwwoNetBackup", false); } catch { }
                        }
                    }
                }
                catch { }

                try
                {
                    bool envChanged = false;
                    using (RegistryKey envKey = Registry.CurrentUser.OpenSubKey("Environment", true))
                    {
                        if (envKey != null)
                        {
                            string[] proxyVars = new string[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy" };
                            foreach (string name in proxyVars)
                            {
                                try
                                {
                                    string val = envKey.GetValue(name) as string;
                                    if (val != null)
                                    {
                                        int pPort = ParseLoopbackProxyPort(val);
                                        if (pPort <= 0 || !IsLocalTcpPortOpen(pPort))
                                        {
                                            envKey.DeleteValue(name, false);
                                            envChanged = true;
                                        }
                                    }
                                }
                                catch { }
                            }
                        }
                    }
                    if (envChanged)
                    {
                        BroadcastEnvironmentChange();
                    }
                }
                catch { }
            }

            // 3. Clean orphaned WinDivert driver left by dead winws / goodbyedpi when NO protected VPN or DPI tool is running.
            if (!dpiToolRunning && !protectedVpnRunning && !nonProtectedProxyRunning)
            {
                StopEwwoWinDivertDrivers(false);
            }
        }

        private static void StopEwwoWinDivertDrivers(bool deleteService)
        {
            bool externalDpiRunning = false;
            Process[] procs = null;
            try
            {
                procs = Process.GetProcesses();
                foreach (Process p in procs)
                {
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
                    foreach (Process p in procs)
                    {
                        try { if (p != null) p.Dispose(); } catch { }
                    }
                }
            }
            if (externalDpiRunning) return;

            string[] drvNames = new string[] { "WinDivert", "WinDivert1.4" };
            foreach (string drv in drvNames)
            {
                string qOut = RunHiddenProcessOutput("sc.exe", "query \"" + drv + "\"", 1500);
                if (!string.IsNullOrEmpty(qOut) && qOut.IndexOf("RUNNING", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    RunHiddenProcess("sc.exe", "stop \"" + drv + "\"", 2000);
                }
                if (deleteService)
                {
                    RunHiddenProcess("sc.exe", "delete \"" + drv + "\"", 1500);
                }
            }
        }

        private static void CleanupEwwoNetworkListProfiles()
        {
            RegistryView[] views = Environment.Is64BitOperatingSystem
                ? new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 }
                : new RegistryView[] { RegistryView.Default };

            foreach (RegistryView view in views)
            {
                try
                {
                    using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                    {
                        using (RegistryKey profilesKey = hklm.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles", true))
                        {
                            if (profilesKey != null)
                            {
                                string[] subKeys = profilesKey.GetSubKeyNames();
                                foreach (string sk in subKeys)
                                {
                                    bool match = false;
                                    try
                                    {
                                        using (RegistryKey sub = profilesKey.OpenSubKey(sk, false))
                                        {
                                            if (sub != null)
                                            {
                                                string profName = sub.GetValue("ProfileName") as string;
                                                string desc = sub.GetValue("Description") as string;
                                                if ((profName != null && (profName.StartsWith("ewwo-tun", StringComparison.OrdinalIgnoreCase) || profName.StartsWith("EwwoNet", StringComparison.OrdinalIgnoreCase))) ||
                                                    (desc != null && (desc.StartsWith("ewwo-tun", StringComparison.OrdinalIgnoreCase) || desc.StartsWith("EwwoNet", StringComparison.OrdinalIgnoreCase))))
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

                        using (RegistryKey sigKey = hklm.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged", true))
                        {
                            if (sigKey != null)
                            {
                                string[] subKeys = sigKey.GetSubKeyNames();
                                foreach (string sk in subKeys)
                                {
                                    bool match = false;
                                    try
                                    {
                                        using (RegistryKey sub = sigKey.OpenSubKey(sk, false))
                                        {
                                            if (sub != null)
                                            {
                                                string desc = sub.GetValue("Description") as string;
                                                string firstNet = sub.GetValue("FirstNetwork") as string;
                                                if ((desc != null && (desc.StartsWith("ewwo-tun", StringComparison.OrdinalIgnoreCase) || desc.StartsWith("EwwoNet", StringComparison.OrdinalIgnoreCase))) ||
                                                    (firstNet != null && (firstNet.StartsWith("ewwo-tun", StringComparison.OrdinalIgnoreCase) || firstNet.StartsWith("EwwoNet", StringComparison.OrdinalIgnoreCase))))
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
                }
                catch { }
            }
        }

        private static void CleanupEwwoRegistryEntries()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                {
                    if (key != null) key.DeleteValue("EwwoNet", false);
                }
            }
            catch { }

            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", true))
                {
                    if (key != null) key.DeleteSubKeyTree("EwwoNet", false);
                }
            }
            catch { }

            foreach (string parentKey in new string[] { "Software\\Ewwo", "Software\\UpDate0909" })
            {
                try
                {
                    using (RegistryKey ewParent = Registry.CurrentUser.OpenSubKey(parentKey, true))
                    {
                        if (ewParent != null)
                        {
                            ewParent.DeleteSubKeyTree("EwwoNet", false);
                            if (ewParent.SubKeyCount == 0 && ewParent.ValueCount == 0)
                            {
                                Registry.CurrentUser.DeleteSubKey(parentKey, false);
                            }
                        }
                    }
                }
                catch { }
            }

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
                            using (RegistryKey runKey = hklm.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                            {
                                if (runKey != null) runKey.DeleteValue("EwwoNet", false);
                            }
                        }
                        catch { }

                        try
                        {
                            using (RegistryKey uninstKey = hklm.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", true))
                            {
                                if (uninstKey != null) uninstKey.DeleteSubKeyTree("EwwoNet", false);
                            }
                        }
                        catch { }
                    }
                }
                catch { }
            }

            RunHiddenProcess("schtasks.exe", "/delete /tn \"EwwoNet\" /f", 2500);
            RunHiddenProcess("schtasks.exe", "/delete /tn \"EwwoNetCore\" /f", 2500);
            RunHiddenProcess("netsh.exe", "advfirewall firewall delete rule name=\"EwwoNet_QUIC_Guard\"", 2000);

            string[] browserPolicies = new string[]
            {
                "Software\\Policies\\Google\\Chrome",
                "Software\\Policies\\Microsoft\\Edge",
                "Software\\Policies\\BraveSoftware\\Brave",
                "Software\\Policies\\Vivaldi",
                "Software\\Policies\\Opera Software",
                "Software\\Policies\\YandexBrowser"
            };
            foreach (string policyPath in browserPolicies)
            {
                try
                {
                    using (RegistryKey kCu = Registry.CurrentUser.OpenSubKey(policyPath, true))
                    {
                        if (kCu != null)
                        {
                            kCu.DeleteValue("QuicAllowed", false);
                            kCu.DeleteValue("DnsOverHttpsMode", false);
                        }
                    }
                }
                catch { }
                foreach (RegistryView view in views)
                {
                    try
                    {
                        using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                        using (RegistryKey kLm = hklm.OpenSubKey(policyPath, true))
                        {
                            if (kLm != null)
                            {
                                kLm.DeleteValue("QuicAllowed", false);
                                kLm.DeleteValue("DnsOverHttpsMode", false);
                            }
                        }
                    }
                    catch { }
                }
            }
        }

        private static int LoadPortFromConfig(string dir, string key, int fallback)
        {
            try
            {
                if (string.IsNullOrEmpty(dir)) return fallback;
                string cfgPath = Path.Combine(dir, "ewwonet_config.json");
                if (!File.Exists(cfgPath)) return fallback;
                string raw = File.ReadAllText(cfgPath, Encoding.UTF8);
                Dictionary<string, object> cfg = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(raw);
                object val;
                int parsed;
                if (cfg != null && cfg.TryGetValue(key, out val) && val != null && int.TryParse(val.ToString(), out parsed) && parsed > 0 && parsed < 65536)
                {
                    return parsed;
                }
            }
            catch { }
            return fallback;
        }

        private static bool IsProtectedVpnText(string lowerText)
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

        private static bool IsEwwoAdapterOnly(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            string lower = text.ToLowerInvariant();
            if (!lower.Contains("ewwo")) return false;
            return !IsProtectedVpnText(lower);
        }

        private static void RunHiddenProcess(string fileName, string arguments, int timeoutMs)
        {
            RunHiddenProcessExitCode(fileName, arguments, timeoutMs);
        }

        private static int RunHiddenProcessExitCode(string fileName, string arguments, int timeoutMs)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(fileName, arguments);
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    if (p != null)
                    {
                        if (!p.WaitForExit(timeoutMs))
                        {
                            try { p.Kill(); p.WaitForExit(1000); } catch { }
                            return -2;
                        }
                        return p.ExitCode;
                    }
                }
            }
            catch
            {
            }
            return -1;
        }

        private static void RefreshNotificationArea()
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
                for (int x = 0; x < rect.Right; x += 6)
                {
                    for (int y = 0; y < rect.Bottom; y += 6)
                    {
                        IntPtr lParam = (IntPtr)((y << 16) | (x & 0xFFFF));
                        SendMessage(hToolbar, 512u, IntPtr.Zero, lParam);
                    }
                }
            }
            catch
            {
            }
        }

        private static void GrantFolderPermissions(string folderPath)
        {
            try
            {
                if (Directory.Exists(folderPath))
                {
                    DirectoryInfo dirInfo = new DirectoryInfo(folderPath);
                    DirectorySecurity security = dirInfo.GetAccessControl();
                    SecurityIdentifier usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                    security.AddAccessRule(new FileSystemAccessRule(
                        usersSid,
                        FileSystemRights.Modify | FileSystemRights.Synchronize,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                    dirInfo.SetAccessControl(security);
                }
            }
            catch
            {
            }
        }

        private static void SafeKillProcessesInDir(string targetDir)
        {
            if (string.IsNullOrEmpty(targetDir)) return;
            string normDir = targetDir.TrimEnd('\\', '/') + "\\";
            int currentId = Process.GetCurrentProcess().Id;
            string[] procNames = new string[] { "EwwoNet", "ewwonet", "ewwonet_core", "wireproxy-awg" };
            foreach (string procName in procNames)
            {
                Process[] procs = null;
                try
                {
                    procs = Process.GetProcessesByName(procName);
                    foreach (Process process in procs)
                    {
                        try
                        {
                            if (process.Id == currentId) continue;
                            string filePath = "";
                            try
                            {
                                filePath = (process.MainModule != null) ? process.MainModule.FileName : "";
                            }
                            catch
                            {
                            }
                            if ((!string.IsNullOrEmpty(filePath) && filePath.StartsWith(normDir, StringComparison.OrdinalIgnoreCase)) ||
                                (string.IsNullOrEmpty(filePath) && (procName.Equals("ewwonet_core", StringComparison.OrdinalIgnoreCase) || procName.Equals("wireproxy-awg", StringComparison.OrdinalIgnoreCase))))
                            {
                                process.Kill();
                                process.WaitForExit(3000);
                            }
                        }
                        catch
                        {
                        }
                        finally
                        {
                            try { process.Dispose(); } catch { }
                        }
                    }
                }
                catch
                {
                    if (procs != null)
                    {
                        foreach (Process process in procs)
                        {
                            try { process.Dispose(); } catch { }
                        }
                    }
                }
            }

            RefreshNotificationArea();
        }

        private static bool IsEwwoNetShortcut(string fullPath, string fileName)
        {
            string lower = fileName.ToLowerInvariant();
            if (lower.Contains("ewwonet") ||
                (lower.Contains("ewwo") && (lower.Contains("калибровк") || lower.Contains("calibrat") || lower.Contains("удалит"))))
            {
                return true;
            }
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType != null)
                {
                    dynamic shell = Activator.CreateInstance(shellType);
                    dynamic lnk = shell.CreateShortcut(fullPath);
                    string target = (string)lnk.TargetPath;
                    if (!string.IsNullOrEmpty(target) &&
                        (target.IndexOf("EwwoNet.exe", StringComparison.OrdinalIgnoreCase) >= 0 ||
                         target.IndexOf("ewwonet_core.exe", StringComparison.OrdinalIgnoreCase) >= 0 ||
                         (target.IndexOf("EwwoNet", StringComparison.OrdinalIgnoreCase) >= 0 &&
                          target.IndexOf("Uninstall.exe", StringComparison.OrdinalIgnoreCase) >= 0)))
                    {
                        return true;
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private static void CleanupEwwoAdaptersAndRoutes()
        {
            // Strictly target ONLY EwwoNet adapters ('ewwo', 'ewwo-tun', 'EwwoNet Tunnel').
            // NEVER query or remove generic '*wintun*' adapters belonging to NekoBox, Sing-box, WireGuard, Tailscale, AmneziaWG, Clash, Proton.
            List<string> ewwoAdapterNames = new List<string>();
            ewwoAdapterNames.Add("ewwo-tun");
            ewwoAdapterNames.Add("ewwo-tun 2");
            ewwoAdapterNames.Add("EwwoNet Tunnel");

            try
            {
                NetworkInterface[] ifaces = NetworkInterface.GetAllNetworkInterfaces();
                foreach (NetworkInterface iface in ifaces)
                {
                    if ((IsEwwoAdapterOnly(iface.Name) || IsEwwoAdapterOnly(iface.Description)) &&
                        !ewwoAdapterNames.Contains(iface.Name))
                    {
                        ewwoAdapterNames.Add(iface.Name);
                    }
                }
            }
            catch
            {
            }

            foreach (string adapterName in ewwoAdapterNames)
            {
                RunHiddenProcess("netsh.exe", "interface set interface name=\"" + adapterName + "\" admin=disabled", 1000);
                RunHiddenProcess("netsh.exe", "interface delete interface name=\"" + adapterName + "\"", 1200);
            }

            try
            {
                ProcessStartInfo psi = new ProcessStartInfo("pnputil.exe", "/enum-devices /class Net");
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    if (p != null)
                    {
                        string output = p.StandardOutput.ReadToEnd();
                        p.WaitForExit(3000);
                        string[] blocks = output.Split(new string[] { "\r\n\r\n", "\n\n" }, StringSplitOptions.RemoveEmptyEntries);
                        foreach (string block in blocks)
                        {
                            if (!IsEwwoAdapterOnly(block))
                            {
                                continue;
                            }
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
                                    string instanceId = line.Substring(colonIdx + 1).Trim();
                                    if (!string.IsNullOrEmpty(instanceId))
                                    {
                                        RunHiddenProcess("pnputil.exe", "/remove-device \"" + instanceId + "\" /force", 2000);
                                    }
                                    break;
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
                RunHiddenProcess("route.exe", routeArgs, 500);
            }
        }

        private static void CleanAllShortcuts(bool removeAllStartMenuSubdirs)
        {
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            List<string> desktopDirs = new List<string>();
            desktopDirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            desktopDirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory));
            desktopDirs.Add("C:\\Users\\Public\\Desktop");
            desktopDirs.Add(Path.Combine(userProfile, "Desktop"));
            desktopDirs.Add(Path.Combine(userProfile, "Рабочий стол"));
            desktopDirs.Add(Path.Combine(userProfile, "OneDrive", "Desktop"));
            desktopDirs.Add(Path.Combine(userProfile, "OneDrive", "Рабочий стол"));

            foreach (string dir in desktopDirs)
            {
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                try
                {
                    string[] files = Directory.GetFiles(dir, "*.lnk");
                    foreach (string file in files)
                    {
                        if (IsEwwoNetShortcut(file, Path.GetFileName(file)))
                        {
                            try { File.Delete(file); } catch { }
                        }
                    }
                }
                catch { }
            }

            List<string> startMenuDirs = new List<string>();
            startMenuDirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.Programs));
            startMenuDirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms));
            startMenuDirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu));
            startMenuDirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu));
            startMenuDirs.Add("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs");
            startMenuDirs.Add("C:\\ProgramData\\Microsoft\\Windows\\Start Menu");
            startMenuDirs.Add(Path.Combine(userProfile, "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"));
            startMenuDirs.Add(Path.Combine(userProfile, "AppData\\Roaming\\Microsoft\\Windows\\Start Menu"));

            foreach (string dir in startMenuDirs)
            {
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                try
                {
                    string[] files = Directory.GetFiles(dir, "*.lnk");
                    foreach (string file in files)
                    {
                        if (IsEwwoNetShortcut(file, Path.GetFileName(file)))
                        {
                            try { File.Delete(file); } catch { }
                        }
                    }
                    string subDir = Path.Combine(dir, "EwwoNet");
                    if (Directory.Exists(subDir))
                    {
                        if (removeAllStartMenuSubdirs)
                        {
                            try { Directory.Delete(subDir, true); } catch { }
                        }
                        else
                        {
                            string[] subFiles = Directory.GetFiles(subDir, "*.lnk");
                            foreach (string subFile in subFiles)
                            {
                                try { File.Delete(subFile); } catch { }
                            }
                        }
                    }
                }
                catch { }
            }

            if (!removeAllStartMenuSubdirs)
            {
                try
                {
                    string userPrograms = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "EwwoNet");
                    string commonPrograms = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "EwwoNet");
                    if (Directory.Exists(userPrograms) && !userPrograms.Equals(commonPrograms, StringComparison.OrdinalIgnoreCase))
                    {
                        try { Directory.Delete(userPrograms, true); } catch { }
                    }
                }
                catch { }
            }

            try { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_FLUSH, IntPtr.Zero, IntPtr.Zero); } catch { }
        }

        private static void CleanOldShortcutsAndTraces(string installDir, string oldLocalDir)
        {
            CleanAllShortcuts(false);

            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                {
                    if (key != null) key.DeleteValue("EwwoNet", false);
                }
            }
            catch { }

            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", true))
                {
                    if (key != null) key.DeleteSubKeyTree("EwwoNet", false);
                }
            }
            catch { }

            foreach (string parentKey in new string[] { "Software\\Ewwo", "Software\\UpDate0909" })
            {
                try
                {
                    using (RegistryKey ewParent = Registry.CurrentUser.OpenSubKey(parentKey, true))
                    {
                        if (ewParent != null)
                        {
                            ewParent.DeleteSubKeyTree("EwwoNet", false);
                            if (ewParent.SubKeyCount == 0 && ewParent.ValueCount == 0)
                            {
                                Registry.CurrentUser.DeleteSubKey(parentKey, false);
                            }
                        }
                    }
                }
                catch { }
            }

            try
            {
                if (!string.IsNullOrEmpty(oldLocalDir) && Directory.Exists(oldLocalDir) && !oldLocalDir.Equals(installDir, StringComparison.OrdinalIgnoreCase))
                {
                    Directory.Delete(oldLocalDir, true);
                }
            }
            catch { }

            CleanupEwwoAdaptersAndRoutes();
            CleanupEwwoNetworkListProfiles();
            CleanupEwwoEnvVars();
            CleanupPhysicalDns127AndSmartNamePolicy();

            try { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_FLUSH, IntPtr.Zero, IntPtr.Zero); } catch { }
        }

        private static void CleanupPhysicalDns127AndSmartNamePolicy()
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

            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        IsEwwoAdapterOnly(ni.Name) ||
                        IsEwwoAdapterOnly(ni.Description) ||
                        IsProtectedVpnText(ni.Name.ToLowerInvariant()) ||
                        IsProtectedVpnText(ni.Description.ToLowerInvariant()))
                    {
                        continue;
                    }
                    try
                    {
                        IPInterfaceProperties ipProps = ni.GetIPProperties();
                        if (ipProps == null || ipProps.DnsAddresses == null || ipProps.DnsAddresses.Count == 0)
                        {
                            continue;
                        }
                        bool has127 = false;
                        List<string> keptV4 = new List<string>();
                        foreach (IPAddress addr in ipProps.DnsAddresses)
                        {
                            if (addr.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                            string sAddr = addr.ToString();
                            if (IPAddress.IsLoopback(addr) || sAddr == "198.18.0.2" || sAddr == "127.65.0.53")
                            {
                                has127 = true;
                            }
                            else
                            {
                                if (!keptV4.Contains(sAddr)) keptV4.Add(sAddr);
                            }
                        }
                        if (has127)
                        {
                            string safeName = ni.Name.Replace("'", "''");
                            if (keptV4.Count > 0)
                            {
                                string addrList = "'" + string.Join("','", keptV4.ToArray()) + "'";
                                RunHiddenProcess("powershell.exe", "-NoProfile -Command \"Set-DnsClientServerAddress -InterfaceAlias '" + safeName + "' -ServerAddresses @(" + addrList + ") -ErrorAction SilentlyContinue\"", 2500);
                            }
                            else
                            {
                                RunHiddenProcess("powershell.exe", "-NoProfile -Command \"Set-DnsClientServerAddress -InterfaceAlias '" + safeName + "' -ResetServerAddresses -ErrorAction SilentlyContinue\"", 2500);
                            }
                            RestoreDoHFlagsForGuid(ni.Id, null);
                        }
                    }
                    catch { }
                }
                try { DnsFlushResolverCache(); } catch { }
            }
            catch { }
        }

        private static void RecoverDirtyDnsStateIfNeeded()
        {
            string[][] keyPairs = new string[][]
            {
                new string[] { "Software\\Ewwo\\EwwoNet\\State", "Software\\Ewwo\\EwwoNet\\DNSBackup" },
                new string[] { "Software\\UpDate0909\\EwwoNet\\State", "Software\\UpDate0909\\EwwoNet\\DNSBackup" }
            };
            bool dirty = false;
            for (int kp = 0; kp < keyPairs.Length; kp++)
            {
                string stateKey = keyPairs[kp][0];
                string backupKey = keyPairs[kp][1];
                try
                {
                    using (RegistryKey k = Registry.CurrentUser.OpenSubKey(stateKey, false))
                    {
                        object v = (k != null) ? k.GetValue("DnsDirty") : null;
                        if (v != null && Convert.ToInt32(v) == 1) dirty = true;
                    }
                }
                catch { }

                try
                {
                    bool backupFailed = false;
                    using (RegistryKey bk = Registry.CurrentUser.OpenSubKey(backupKey, true))
                    {
                        if (bk != null)
                        {
                            JavaScriptSerializer js = new JavaScriptSerializer();
                            string[] names = bk.GetValueNames();
                            foreach (string valName in names)
                            {
                                string raw = bk.GetValue(valName) as string;
                                if (string.IsNullOrEmpty(raw)) continue;
                                try
                                {
                                    Dictionary<string, object> d = js.Deserialize<Dictionary<string, object>>(raw);
                                    if (d == null) continue;
                                    int ifIndex = (d.ContainsKey("if_index") && d["if_index"] != null) ? Convert.ToInt32(d["if_index"]) : 0;
                                    string adapterName = (d.ContainsKey("adapter_name") && d["adapter_name"] != null) ? d["adapter_name"].ToString() : valName;
                                    string mode = (d.ContainsKey("original_mode") && d["original_mode"] != null) ? d["original_mode"].ToString() : "dhcp";
                                    string target = (ifIndex > 0) ? ifIndex.ToString() : ("\"" + adapterName + "\"");
                                    List<string> servers = new List<string>();
                                    if (d.ContainsKey("original_servers") && d["original_servers"] is System.Collections.IList)
                                    {
                                        foreach (object item in (System.Collections.IList)d["original_servers"])
                                        {
                                            if (item != null && !string.IsNullOrEmpty(item.ToString().Trim()))
                                                servers.Add(item.ToString().Trim());
                                        }
                                    }
                                    bool restoreOk = true;
                                    if (mode == "static" && servers.Count > 0)
                                    {
                                        if (RunHiddenProcessExitCode("netsh", string.Format("interface ipv4 set dnsservers name={0} source=static address={1} register=none validate=no", target, servers[0]), 3000) != 0)
                                        {
                                            restoreOk = false;
                                        }
                                        for (int i = 1; i < servers.Count; i++)
                                        {
                                            if (RunHiddenProcessExitCode("netsh", string.Format("interface ipv4 add dnsservers name={0} address={1} index={2} validate=no", target, servers[i], i + 1), 2000) != 0)
                                            {
                                                restoreOk = false;
                                            }
                                        }
                                    }
                                    else
                                    {
                                        if (RunHiddenProcessExitCode("netsh", string.Format("interface ipv4 set dnsservers name={0} source=dhcp", target), 3000) != 0)
                                        {
                                            restoreOk = false;
                                        }
                                    }
                                    string guid = (d.ContainsKey("interface_guid") && d["interface_guid"] != null) ? d["interface_guid"].ToString() : "";
                                    Dictionary<string, object> origDoh = (d.ContainsKey("original_doh") && d["original_doh"] is Dictionary<string, object>) ? (Dictionary<string, object>)d["original_doh"] : null;
                                    if (!string.IsNullOrEmpty(guid))
                                    {
                                        RestoreDoHFlagsForGuid(guid, origDoh);
                                    }
                                    if (restoreOk)
                                    {
                                        bk.DeleteValue(valName, false);
                                        dirty = true;
                                    }
                                    else
                                    {
                                        backupFailed = true;
                                    }
                                }
                                catch { backupFailed = true; }
                            }
                        }
                    }
                    if (!backupFailed)
                    {
                        try { Registry.CurrentUser.DeleteSubKeyTree(backupKey, false); } catch { }
                    }
                }
                catch { }
            }

            if (dirty)
            {
                CleanupEwwoNrptRules();
                CleanupPhysicalDns127AndSmartNamePolicy();
                try
                {
                    using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Ewwo\\EwwoNet\\State", true))
                    {
                        if (k != null) k.SetValue("DnsDirty", 0, RegistryValueKind.DWord);
                    }
                }
                catch { }
            }
            try
            {
                using (RegistryKey legParent = Registry.CurrentUser.OpenSubKey("Software\\UpDate0909", true))
                {
                    if (legParent != null)
                    {
                        legParent.DeleteSubKeyTree("EwwoNet", false);
                        if (legParent.SubKeyCount == 0 && legParent.ValueCount == 0)
                        {
                            Registry.CurrentUser.DeleteSubKey("Software\\UpDate0909", false);
                        }
                    }
                }
            }
            catch { }
        }

        private static void RestoreDoHFlagsForGuid(string guid, Dictionary<string, object> origDoh)
        {
            if (string.IsNullOrEmpty(guid)) return;
            string[] dohIPs = new string[] { "1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "1.0.0.1" };
            RegistryView view = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default;
            try
            {
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                {
                    foreach (string ip in dohIPs)
                    {
                        string subPath = "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\" + guid + "\\DohInterfaceSettings\\Doh\\" + ip;
                        bool existed = false;
                        long val = 0;
                        if (origDoh != null && origDoh.ContainsKey(ip) && origDoh[ip] is Dictionary<string, object>)
                        {
                            Dictionary<string, object> entry = (Dictionary<string, object>)origDoh[ip];
                            if (entry.ContainsKey("existed") && entry["existed"] != null) existed = Convert.ToBoolean(entry["existed"]);
                            if (entry.ContainsKey("value") && entry["value"] != null) val = Convert.ToInt64(entry["value"]);
                        }
                        try
                        {
                            if (existed)
                            {
                                using (RegistryKey dk = hklm.CreateSubKey(subPath))
                                {
                                    if (dk != null) dk.SetValue("DohFlags", val, RegistryValueKind.QWord);
                                }
                            }
                            else
                            {
                                using (RegistryKey dk = hklm.OpenSubKey(subPath, true))
                                {
                                    if (dk != null) dk.DeleteValue("DohFlags", false);
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        public static void RunSilentUninstall()
        {
            RunUninstallInternal(true, null);
        }

        private static void RunUninstallInternal(bool silent, Action<int, string> progressCb)
        {
            Action<int, string> report = delegate(int pct, string msg)
            {
                if (progressCb != null)
                {
                    try { progressCb(pct, msg); } catch { }
                }
            };

            string installDir = GetInstallDir();
            string oldLocalDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "EwwoNet");
            string oldX86Dir = GetLegacyX86InstallDir();
            int dashboardPort = LoadPortFromConfig(installDir, "dashboard_port", 9099);
            int proxyPort = LoadPortFromConfig(installDir, "proxy_port", 9090);

            report(10, "Остановка процессов и служб EwwoNet...");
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
                for (int w = 0; w < 54; w++)
                {
                    Process[] coreCheck = Process.GetProcessesByName("ewwonet_core");
                    bool coreAlive = (coreCheck != null && coreCheck.Length > 0);
                    if (coreCheck != null)
                    {
                        foreach (Process cp in coreCheck) { try { cp.Dispose(); } catch { } }
                    }
                    if (!coreAlive) break;
                    Thread.Sleep(150);
                }
            }
            catch
            {
            }

            RunHiddenProcess("schtasks.exe", "/end /tn \"EwwoNet\"", 1000);
            RunHiddenProcess("schtasks.exe", "/end /tn \"EwwoNetCore\"", 1000);
            SafeKillProcessesInDir(installDir);
            SafeKillProcessesInDir(oldLocalDir);
            if (!string.IsNullOrEmpty(oldX86Dir) && !oldX86Dir.Equals(installDir, StringComparison.OrdinalIgnoreCase))
            {
                SafeKillProcessesInDir(oldX86Dir);
            }
            Thread.Sleep(250);

            foreach (string candDir in new string[] { installDir, oldLocalDir, oldX86Dir })
            {
                if (string.IsNullOrEmpty(candDir)) continue;
                string coreExe = Path.Combine(candDir, "ewwonet_core.exe");
                if (File.Exists(coreExe))
                {
                    RunHiddenProcess(coreExe, "--cleanup --proxy-port " + proxyPort, 13000);
                    break;
                }
            }
            StopEwwoWinDivertDrivers(true);

            report(30, "Восстановление сетевых параметров Windows...");
            ResetWinINetProxyNative();
            RecoverDirtyDnsStateIfNeeded();
            CleanupEwwoNrptRules();
            CleanupPhysicalDns127AndSmartNamePolicy();
            CleanupEwwoEnvVars(proxyPort);

            report(55, "Очистка виртуального адаптера и сетевых профилей...");
            CleanupEwwoAdaptersAndRoutes();
            CleanupEwwoNetworkListProfiles();

            report(75, "Удаление ярлыков и записей реестра Windows...");
            CleanAllShortcuts(true);
            CleanupEwwoRegistryEntries();
            try { DnsFlushResolverCache(); } catch { }
            RunHiddenProcess("ipconfig.exe", "/flushdns", 1200);

            report(90, "Удаление файлов EwwoNet...");
            string currentExeDir = Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory).TrimEnd('\\', '/');
            string installFull = Path.GetFullPath(installDir).TrimEnd('\\', '/');

            if (!string.IsNullOrEmpty(oldLocalDir) && Directory.Exists(oldLocalDir))
            {
                string oldLocalFull = Path.GetFullPath(oldLocalDir).TrimEnd('\\', '/');
                if (!currentExeDir.StartsWith(oldLocalFull, StringComparison.OrdinalIgnoreCase))
                {
                    try { Directory.Delete(oldLocalDir, true); } catch { }
                }
            }

            if (!string.IsNullOrEmpty(oldX86Dir) && !oldX86Dir.Equals(installDir, StringComparison.OrdinalIgnoreCase) && Directory.Exists(oldX86Dir))
            {
                string oldX86Full = Path.GetFullPath(oldX86Dir).TrimEnd('\\', '/');
                if (!currentExeDir.StartsWith(oldX86Full, StringComparison.OrdinalIgnoreCase))
                {
                    try { Directory.Delete(oldX86Dir, true); } catch { }
                }
            }

            bool runningInsideInstallDir = currentExeDir.Equals(installFull, StringComparison.OrdinalIgnoreCase) ||
                (Path.GetFileName(Application.ExecutablePath).Equals("Uninstall.exe", StringComparison.OrdinalIgnoreCase) &&
                 currentExeDir.StartsWith(installFull + "\\", StringComparison.OrdinalIgnoreCase));

            if (runningInsideInstallDir)
            {
                string dirToDelete = installFull;
                try
                {
                    ProcessStartInfo psiDel = new ProcessStartInfo("cmd.exe", "/c ping -n 3 127.0.0.1 >nul & rmdir /s /q \"" + dirToDelete + "\"");
                    psiDel.WorkingDirectory = Path.GetTempPath();
                    psiDel.CreateNoWindow = true;
                    psiDel.UseShellExecute = false;
                    psiDel.WindowStyle = ProcessWindowStyle.Hidden;
                    using (Process pDel = Process.Start(psiDel)) { }
                }
                catch { }
            }
            else if (Directory.Exists(installDir))
            {
                bool deletedDirectly = false;
                try
                {
                    Directory.Delete(installDir, true);
                    deletedDirectly = true;
                }
                catch { }
                if (!deletedDirectly)
                {
                    try
                    {
                        ProcessStartInfo psiDel = new ProcessStartInfo("cmd.exe", "/c ping -n 2 127.0.0.1 >nul & rmdir /s /q \"" + installFull + "\"");
                        psiDel.WorkingDirectory = Path.GetTempPath();
                        psiDel.CreateNoWindow = true;
                        psiDel.UseShellExecute = false;
                        psiDel.WindowStyle = ProcessWindowStyle.Hidden;
                        using (Process pDel = Process.Start(psiDel)) { }
                    }
                    catch { }
                }
            }

            RefreshNotificationArea();
            try { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_FLUSH, IntPtr.Zero, IntPtr.Zero); } catch { }
            if (silent)
            {
                Thread.Sleep(150);
            }
        }

        private static bool ReadBoolFromConfig(string configPath, string key, bool fallback)
        {
            try
            {
                if (!File.Exists(configPath)) return fallback;
                string raw = File.ReadAllText(configPath, Encoding.UTF8);
                Dictionary<string, object> cfg = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(raw);
                object val;
                if (cfg != null && cfg.TryGetValue(key, out val) && val != null)
                {
                    if (val is bool) return (bool)val;
                    bool parsed;
                    if (bool.TryParse(val.ToString(), out parsed)) return parsed;
                }
            }
            catch { }
            return fallback;
        }

        private static void MigrateLegacyInstallData(string srcDir, string dstDir)
        {
            if (string.IsNullOrEmpty(srcDir) || string.IsNullOrEmpty(dstDir)) return;
            try
            {
                string srcFull = Path.GetFullPath(srcDir).TrimEnd('\\', '/');
                string dstFull = Path.GetFullPath(dstDir).TrimEnd('\\', '/');
                if (srcFull.Equals(dstFull, StringComparison.OrdinalIgnoreCase) || !Directory.Exists(srcFull))
                {
                    return;
                }
                if (!Directory.Exists(dstFull))
                {
                    Directory.CreateDirectory(dstFull);
                }

                string[] relFiles = new string[]
                {
                    "ewwonet_config.json",
                    "data\\knowledge_base.json",
                    "data\\direct_apps.json",
                    "data\\verified_overseas_pool.json",
                    "data\\working_dns_pool.json",
                    "data\\working_desync_strategies.json",
                    "data\\working_desync_strategy.json",
                    "data\\working_sources.json"
                };
                foreach (string rel in relFiles)
                {
                    try
                    {
                        string srcFile = Path.Combine(srcFull, rel);
                        string dstFile = Path.Combine(dstFull, rel);
                        if (File.Exists(srcFile) && new FileInfo(srcFile).Length > 2 && !File.Exists(dstFile))
                        {
                            string dstParent = Path.GetDirectoryName(dstFile);
                            if (!string.IsNullOrEmpty(dstParent) && !Directory.Exists(dstParent))
                            {
                                Directory.CreateDirectory(dstParent);
                            }
                            File.Copy(srcFile, dstFile, false);
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        private static void MergeConfigSafely(string configPath)
        {
            JavaScriptSerializer serializer = new JavaScriptSerializer();
            Dictionary<string, object> cfg = null;

            if (File.Exists(configPath))
            {
                try
                {
                    string raw = File.ReadAllText(configPath, Encoding.UTF8);
                    Dictionary<string, object> parsed = serializer.Deserialize<Dictionary<string, object>>(raw);
                    if (parsed != null)
                    {
                        cfg = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                        foreach (KeyValuePair<string, object> kv in parsed)
                        {
                            cfg[kv.Key] = kv.Value;
                        }
                    }
                }
                catch
                {
                    cfg = null;
                }
            }

            if (cfg == null)
            {
                cfg = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            }

            if (!cfg.ContainsKey("proxy_port")) cfg["proxy_port"] = 9090;
            if (!cfg.ContainsKey("dashboard_port")) cfg["dashboard_port"] = 9099;
            if (!cfg.ContainsKey("master_enabled")) cfg["master_enabled"] = true;
            if (!cfg.ContainsKey("tun_mode")) cfg["tun_mode"] = true;
            if (!cfg.ContainsKey("overseas_enabled")) cfg["overseas_enabled"] = true;
            if (!cfg.ContainsKey("proxy_browsers")) cfg["proxy_browsers"] = true;
            if (!cfg.ContainsKey("proxy_apps")) cfg["proxy_apps"] = false;
            if (!cfg.ContainsKey("auto_start")) cfg["auto_start"] = true;
            if (!cfg.ContainsKey("auto_arm")) cfg["auto_arm"] = true;
            if (!cfg.ContainsKey("youtube_desync")) cfg["youtube_desync"] = true;
            if (!cfg.ContainsKey("discord_desync")) cfg["discord_desync"] = true;
            if (!cfg.ContainsKey("ai_routing")) cfg["ai_routing"] = true;
            if (!cfg.ContainsKey("smart_auto_detect")) cfg["smart_auto_detect"] = true;
            if (!cfg.ContainsKey("auto_smart_dns")) cfg["auto_smart_dns"] = true;
            if (!cfg.ContainsKey("smart_dns_url")) cfg["smart_dns_url"] = "";
            if (!cfg.ContainsKey("custom_dns_urls")) cfg["custom_dns_urls"] = new string[0];
            if (!cfg.ContainsKey("dns_source_urls")) cfg["dns_source_urls"] = new string[0];
            if (!cfg.ContainsKey("selected_country")) cfg["selected_country"] = "AUTO";
            if (!cfg.ContainsKey("desync_preset")) cfg["desync_preset"] = "split-fake-oob";
            if (!cfg.ContainsKey("direct_apps")) cfg["direct_apps"] = new string[0];
            if (!cfg.ContainsKey("subscription_urls")) cfg["subscription_urls"] = new string[0];
            if (!cfg.ContainsKey("custom_proxies")) cfg["custom_proxies"] = new string[0];
            if (!cfg.ContainsKey("blacklist_urls")) cfg["blacklist_urls"] = new string[0];
            // Upgrade schema v1 -> v2: enable auto_takeover_conflicts=true once; preserve user choice on schema >= 2.
            int schemaVersion = 0;
            object rawSchema;
            if (cfg.TryGetValue("config_schema_version", out rawSchema) && rawSchema != null)
            {
                int.TryParse(rawSchema.ToString(), out schemaVersion);
            }
            if (schemaVersion < 2)
            {
                cfg["auto_takeover_conflicts"] = true;
                cfg["config_schema_version"] = 2;
            }
            else if (!cfg.ContainsKey("auto_takeover_conflicts"))
            {
                cfg["auto_takeover_conflicts"] = true;
            }

            // Remove any obsolete whitelist key if present from legacy configs (do NOT remove antigravity_allowed_countries)
            if (cfg.ContainsKey("allowed_countries"))
            {
                cfg.Remove("allowed_countries");
            }

            if (!cfg.ContainsKey("priority_countries"))
            {
                cfg["priority_countries"] = new string[] { "DE", "NL", "FR", "SE", "US", "GB", "AT", "PL", "JP", "FI" };
            }

            // Ensure core blacklist countries are always retained
            List<string> blacklist = new List<string>();
            object existingBl;
            if (cfg.TryGetValue("blacklist_countries", out existingBl) && existingBl is System.Collections.IEnumerable && !(existingBl is string))
            {
                foreach (object item in (System.Collections.IEnumerable)existingBl)
                {
                    if (item == null) continue;
                    string cc = item.ToString().Trim().ToUpperInvariant();
                    if (!string.IsNullOrEmpty(cc) && !blacklist.Contains(cc))
                    {
                        blacklist.Add(cc);
                    }
                }
            }
            string[] mandatoryBlacklist = new string[] { "RU", "BY", "CN", "IR", "KP" };
            foreach (string cc in mandatoryBlacklist)
            {
                if (!blacklist.Contains(cc))
                {
                    blacklist.Add(cc);
                }
            }
            cfg["blacklist_countries"] = blacklist.ToArray();

            string jsonOut = serializer.Serialize(cfg);
            string tmpPath = configPath + ".tmp." + Process.GetCurrentProcess().Id;
            File.WriteAllText(tmpPath, jsonOut, new UTF8Encoding(false));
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
        }

        public static void RunSilentInstall()
        {
            RunInstallInternal(true, null);
        }

        private void RunInstall()
        {
            try
            {
                RunInstallInternal(false, SetStatus);
                SetStatus(100, "Установка завершена! EwwoNet v" + VersionName + " запущен в системном трее.");
                Thread.Sleep(250);
                FinishAndExitUiThread();
            }
            catch (Exception ex)
            {
                Exception captured = ex;
                Action errAction = delegate
                {
                    isOperationRunning = false;
                    MessageBox.Show(this, "Ошибка установки: " + captured.Message, "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Hand);
                    try { Hide(); } catch { }
                    try { Close(); } catch { }
                    try { Application.Exit(); } catch { }
                };
                if (InvokeRequired && IsHandleCreated && !IsDisposed)
                {
                    try { Invoke(errAction); } catch { FinishAndExitUiThread(); }
                }
                else
                {
                    errAction();
                }
            }
        }

        private static void RunInstallInternal(bool silent, Action<int, string> progressCb)
        {
            Action<int, string> report = delegate(int pct, string msg)
            {
                if (progressCb != null)
                {
                    try { progressCb(pct, msg); } catch { }
                }
            };

            Thread.Sleep(150);
            string installDir = GetInstallDir();
            string oldLocalDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "EwwoNet");
            string oldX86Dir = GetLegacyX86InstallDir();
            int dashboardPort = LoadPortFromConfig(installDir, "dashboard_port", 9099);

            report(15, "Остановка предыдущих экземпляров EwwoNet...");
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + "/api/shutdown");
                req.Proxy = null;
                req.Method = "POST";
                req.ContentLength = 0L;
                req.Timeout = 800;
                using (req.GetResponse())
                {
                }
                for (int w = 0; w < 14; w++)
                {
                    Process[] alive = null;
                    try { alive = Process.GetProcessesByName("ewwonet_core"); } catch { alive = null; }
                    bool anyAlive = alive != null && alive.Length > 0;
                    if (alive != null)
                    {
                        foreach (Process p in alive) { try { p.Dispose(); } catch { } }
                    }
                    if (!anyAlive) break;
                    Thread.Sleep(150);
                }
            }
            catch
            {
            }

            RunHiddenProcess("schtasks.exe", "/end /tn \"EwwoNet\"", 1000);
            RunHiddenProcess("schtasks.exe", "/end /tn \"EwwoNetCore\"", 1000);
            SafeKillProcessesInDir(installDir);
            SafeKillProcessesInDir(oldLocalDir);
            if (!string.IsNullOrEmpty(oldX86Dir) && !oldX86Dir.Equals(installDir, StringComparison.OrdinalIgnoreCase))
            {
                SafeKillProcessesInDir(oldX86Dir);
            }
            Thread.Sleep(250);

            if (!Directory.Exists(installDir))
            {
                Directory.CreateDirectory(installDir);
            }
            GrantFolderPermissions(installDir);

            // Migrate user config & knowledge_base / direct_apps BEFORE deleting old dirs!
            MigrateLegacyInstallData(oldLocalDir, installDir);
            if (!string.IsNullOrEmpty(oldX86Dir) && !oldX86Dir.Equals(installDir, StringComparison.OrdinalIgnoreCase))
            {
                MigrateLegacyInstallData(oldX86Dir, installDir);
            }

            report(25, "Очистка устаревших ярлыков, NRPT-правил и мёртвых конфликтов...");
            int prevProxyPort = LoadPortFromConfig(installDir, "proxy_port", 9090);
            foreach (string candDir in new string[] { installDir, oldLocalDir, oldX86Dir })
            {
                if (string.IsNullOrEmpty(candDir)) continue;
                string coreExe = Path.Combine(candDir, "ewwonet_core.exe");
                if (File.Exists(coreExe))
                {
                    RunHiddenProcess(coreExe, "--cleanup --proxy-port " + prevProxyPort, 13000);
                    break;
                }
            }
            StopEwwoWinDivertDrivers(false);
            RecoverDirtyDnsStateIfNeeded();
            CleanOldShortcutsAndTraces(installDir, oldLocalDir);
            CleanupEwwoNrptRules();
            CleanupDeadConflictLeftovers();
            Thread.Sleep(150);

            if (!string.IsNullOrEmpty(oldX86Dir) && !oldX86Dir.Equals(installDir, StringComparison.OrdinalIgnoreCase) && Directory.Exists(oldX86Dir))
            {
                try
                {
                    string curExeDir = Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory).TrimEnd('\\', '/');
                    string oldX86Full = Path.GetFullPath(oldX86Dir).TrimEnd('\\', '/');
                    if (!curExeDir.StartsWith(oldX86Full, StringComparison.OrdinalIgnoreCase))
                    {
                        Directory.Delete(oldX86Dir, true);
                    }
                }
                catch { }
            }

            try
            {
                string[] legacyCandidates = new string[]
                {
                    Path.Combine(installDir, "candidates_vless.txt"),
                    Path.Combine(installDir, "data", "candidates_vless.txt"),
                    Path.Combine(installDir, "bin", "candidates_vless.txt")
                };
                foreach (string p in legacyCandidates)
                {
                    if (File.Exists(p)) File.Delete(p);
                }
            }
            catch { }

            RunHiddenProcess("schtasks.exe", "/delete /tn \"EwwoNetCore\" /f", 3000);

            report(40, "Извлечение ядра и компонентов программы...");
            string configPath = Path.Combine(installDir, "ewwonet_config.json");
            string cfgBakPath = Path.Combine(installDir, "ewwonet_config.json.bak");
            if (File.Exists(configPath))
            {
                try { File.Copy(configPath, cfgBakPath, true); } catch { }
            }

            Assembly executingAssembly = Assembly.GetExecutingAssembly();
            using (Stream stream = executingAssembly.GetManifestResourceStream("payload.zip"))
            {
                if (stream == null)
                {
                    throw new Exception("Встроенный архив программы не найден в установщике!");
                }
                using (ZipArchive zipArchive = new ZipArchive(stream))
                {
                    int count = zipArchive.Entries.Count;
                    int idx = 0;

                    string fullInstallRoot = Path.GetFullPath(installDir);
                    if (!fullInstallRoot.EndsWith(Path.DirectorySeparatorChar.ToString()))
                    {
                        fullInstallRoot += Path.DirectorySeparatorChar;
                    }

                    foreach (ZipArchiveEntry entry in zipArchive.Entries)
                    {
                        idx++;
                        string destPath = Path.GetFullPath(Path.Combine(installDir, entry.FullName));
                        if (!destPath.StartsWith(fullInstallRoot, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                        if (entry.FullName.EndsWith("/") || entry.FullName.EndsWith("\\"))
                        {
                            Directory.CreateDirectory(destPath);
                            continue;
                        }

                        string entryNorm = entry.FullName.Replace('\\', '/').TrimStart('/');
                        bool isPreservedUserData =
                            entryNorm.Equals("ewwonet_config.json", StringComparison.OrdinalIgnoreCase) ||
                            entryNorm.Equals("data/knowledge_base.json", StringComparison.OrdinalIgnoreCase) ||
                            entryNorm.Equals("data/direct_apps.json", StringComparison.OrdinalIgnoreCase) ||
                            entryNorm.Equals("data/verified_overseas_pool.json", StringComparison.OrdinalIgnoreCase) ||
                            entryNorm.Equals("data/working_sources.json", StringComparison.OrdinalIgnoreCase) ||
                            entryNorm.Equals("data/working_desync_strategies.json", StringComparison.OrdinalIgnoreCase) ||
                            entryNorm.Equals("data/working_desync_strategy.json", StringComparison.OrdinalIgnoreCase) ||
                            entryNorm.Equals("data/working_dns_pool.json", StringComparison.OrdinalIgnoreCase);
                        if (isPreservedUserData && File.Exists(destPath))
                        {
                            try
                            {
                                if (new FileInfo(destPath).Length > 2)
                                {
                                    continue;
                                }
                            }
                            catch { }
                        }

                        string entryDir = Path.GetDirectoryName(destPath);
                        if (!string.IsNullOrEmpty(entryDir) && !Directory.Exists(entryDir))
                        {
                            Directory.CreateDirectory(entryDir);
                        }

                        int retries = 0;
                        while (true)
                        {
                            try
                            {
                                entry.ExtractToFile(destPath, true);
                                break;
                            }
                            catch (IOException)
                            {
                                if (retries < 6)
                                {
                                    retries++;
                                    Thread.Sleep(300);
                                    continue;
                                }
                                throw;
                            }
                        }
                        int percent = 40 + idx * 30 / Math.Max(1, count);
                        report(percent, "Распаковка: " + Path.GetFileName(entry.FullName) + "...");
                    }
                }
            }

            GrantFolderPermissions(installDir);

            try
            {
                MergeConfigSafely(configPath);
                if (File.Exists(cfgBakPath))
                {
                    try { File.Delete(cfgBakPath); } catch { }
                }
            }
            catch
            {
            }

            string uninstallerPath = Path.Combine(installDir, "Uninstall.exe");
            string currentExeFull = Path.GetFullPath(Application.ExecutablePath);
            string uninstallerFull = Path.GetFullPath(uninstallerPath);
            string uninstCopyError;
            bool uninstallerInstalled = InstallUninstallerExecutable(currentExeFull, uninstallerFull, out uninstCopyError);
            if (!uninstallerInstalled)
            {
                AppendSetupDiagnosticLog("Failed to install Uninstall.exe to '" + uninstallerFull + "': " + uninstCopyError);
                report(72, "Предупреждение: не удалось создать Uninstall.exe (" + uninstCopyError + ")");
            }

            int proxyPort = LoadPortFromConfig(installDir, "proxy_port", 9090);
            dashboardPort = LoadPortFromConfig(installDir, "dashboard_port", 9099);

            report(73, "Настройка системного прокси Windows (127.0.0.1:" + proxyPort + ")...");
            try
            {
                string proxyServer = "127.0.0.1:" + proxyPort;
                string proxyOverride = "<local>;localhost;*.localhost;127.0.0.1;127.*;[::1];0.0.0.0;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;*.local;*.ru;*.su;*.xn--p1ai;*.gosuslugi.ru;*.sberbank.ru;*.tbank.ru;ya.ru;*.ya.ru;vk.com;*.vk.com;mail.ru;*.mail.ru;dzen.ru;*.dzen.ru;zennolab.com;*.zennolab.com;zenno.services;*.zenno.services;zenno.club;*.zenno.club";
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", true))
                {
                    if (key != null)
                    {
                        key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                        key.SetValue("ProxyServer", proxyServer, RegistryValueKind.String);
                        key.SetValue("ProxyOverride", proxyOverride, RegistryValueKind.String);
                        string pac = key.GetValue("AutoConfigURL") as string;
                        int pacPort = ParseLoopbackProxyPort(pac);
                        if (pacPort == proxyPort || pacPort == 9090 || (pacPort == 53129 && !IsExternalAgProcessRunning()))
                        {
                            try { key.DeleteValue("AutoConfigURL", false); } catch { }
                        }
                    }
                }

                byte[] serverBytes = Encoding.ASCII.GetBytes(proxyServer);
                byte[] overrideBytes = Encoding.ASCII.GetBytes(proxyOverride);
                using (MemoryStream ms = new MemoryStream())
                using (BinaryWriter bw = new BinaryWriter(ms))
                {
                    bw.Write(70u);
                    bw.Write(5u);
                    bw.Write(1u);
                    bw.Write((uint)serverBytes.Length);
                    bw.Write(serverBytes);
                    bw.Write((uint)overrideBytes.Length);
                    bw.Write(overrideBytes);
                    bw.Write(0u);
                    bw.Write(new byte[32]);
                    byte[] connSettings = ms.ToArray();
                    using (RegistryKey connKey = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections", true))
                    {
                        if (connKey != null)
                        {
                            connKey.SetValue("DefaultConnectionSettings", connSettings, RegistryValueKind.Binary);
                            connKey.SetValue("SavedLegacySettings", connSettings, RegistryValueKind.Binary);
                        }
                    }
                }

                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
                UIntPtr smResult;
                SendMessageTimeout(HWND_BROADCAST, WM_SETTINGCHANGE, UIntPtr.Zero, "Internet Settings", SMTO_ABORTIFHUNG, 1000u, out smResult);
            }
            catch
            {
            }

            report(75, "Создание папки EwwoNet и ярлыков в меню Пуск...");
            string exePath = Path.Combine(installDir, "EwwoNet.exe");
            string icoPath = Path.Combine(installDir, "EwwoNet.ico");

            try
            {
                string commonDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
                string userDesktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                if (!string.IsNullOrEmpty(userDesktop) && Directory.Exists(userDesktop))
                {
                    string userLnk = Path.Combine(userDesktop, "EwwoNet.lnk");
                    if (File.Exists(userLnk))
                    {
                        try { File.Delete(userLnk); } catch { }
                    }
                }
                if (!string.IsNullOrEmpty(commonDesktop) && Directory.Exists(commonDesktop))
                {
                    CreateShortcut(Path.Combine(commonDesktop, "EwwoNet.lnk"), exePath, installDir, icoPath, "EwwoNet v" + VersionName + " (" + PublisherName + ")");
                }
                else if (!string.IsNullOrEmpty(userDesktop) && Directory.Exists(userDesktop))
                {
                    CreateShortcut(Path.Combine(userDesktop, "EwwoNet.lnk"), exePath, installDir, icoPath, "EwwoNet v" + VersionName + " (" + PublisherName + ")");
                }
            }
            catch
            {
            }

            string commonProgramsDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
            string userProgramsDir = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
            string programsDir = commonProgramsDir;
            string otherProgramsDir = userProgramsDir;
            if (string.IsNullOrEmpty(programsDir) || !Directory.Exists(programsDir))
            {
                programsDir = userProgramsDir;
                otherProgramsDir = commonProgramsDir;
            }

            if (!string.IsNullOrEmpty(otherProgramsDir) &&
                !otherProgramsDir.Equals(programsDir, StringComparison.OrdinalIgnoreCase))
            {
                string staleOtherFolder = Path.Combine(otherProgramsDir, "EwwoNet");
                if (Directory.Exists(staleOtherFolder))
                {
                    try
                    {
                        foreach (string staleFile in Directory.GetFiles(staleOtherFolder))
                        {
                            try
                            {
                                ClearBlockingFileAttributes(staleFile);
                                File.Delete(staleFile);
                            }
                            catch (Exception delEx)
                            {
                                AppendSetupDiagnosticLog("Warning removing stale Start Menu file '" + staleFile + "': " + delEx.Message);
                            }
                        }
                        Directory.Delete(staleOtherFolder, true);
                        NotifyShellPath(SHCNE_RMDIR, staleOtherFolder);
                        NotifyShellPath(SHCNE_UPDATEDIR, otherProgramsDir);
                    }
                    catch (Exception otherDirEx)
                    {
                        AppendSetupDiagnosticLog("Warning removing stale Start Menu folder '" + staleOtherFolder + "': " + otherDirEx.Message);
                    }
                }
            }

            string startMenuFolder = Path.Combine(programsDir, "EwwoNet");
            if (!Directory.Exists(startMenuFolder))
            {
                Directory.CreateDirectory(startMenuFolder);
            }

            try
            {
                string[] existingFiles = Directory.GetFiles(startMenuFolder);
                foreach (string f in existingFiles)
                {
                    try
                    {
                        ClearBlockingFileAttributes(f);
                        File.Delete(f);
                    }
                    catch (Exception delEx)
                    {
                        AppendSetupDiagnosticLog("Warning deleting old Start Menu item '" + f + "': " + delEx.Message);
                    }
                }
            }
            catch (Exception enumEx)
            {
                AppendSetupDiagnosticLog("Warning enumerating Start Menu folder '" + startMenuFolder + "': " + enumEx.Message);
            }

            string mainShortcut = Path.Combine(startMenuFolder, "EwwoNet.lnk");
            string calShortcut = Path.Combine(startMenuFolder, "Калибровка и исправление сети.lnk");
            string uninstShortcut = Path.Combine(startMenuFolder, "Удалить EwwoNet.lnk");

            CreateShortcut(mainShortcut, exePath, installDir, icoPath, "EwwoNet v" + VersionName + " — Сетевой ускоритель (" + PublisherName + ")");
            CreateShortcut(calShortcut, exePath, installDir, icoPath, "Калибровка и автоматическое исправление сетевых настроек EwwoNet", "/calibrate");

            bool createdUninstShortcut = false;
            if (IsValidNonEmptyFile(uninstallerPath))
            {
                string systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
                string shell32Path = string.IsNullOrEmpty(systemDir) ? "" : Path.Combine(systemDir, "shell32.dll");
                string uninstallIcon = (!string.IsNullOrEmpty(shell32Path) && File.Exists(shell32Path))
                    ? (shell32Path + ",131")
                    : icoPath;
                CreateShortcut(uninstShortcut, uninstallerPath, installDir, uninstallIcon, "Деинсталляция программы EwwoNet", "/uninstall");
                createdUninstShortcut = File.Exists(uninstShortcut);
                if (!createdUninstShortcut)
                {
                    AppendSetupDiagnosticLog("Warning: Start Menu uninstall shortcut was not created at '" + uninstShortcut + "'.");
                }
            }
            else
            {
                AppendSetupDiagnosticLog("Skipped Start Menu uninstall shortcut because Uninstall.exe is missing or empty at '" + uninstallerPath + "'.");
            }

            NotifyShellPath(SHCNE_CREATE, startMenuFolder);
            if (File.Exists(mainShortcut)) NotifyShellPath(SHCNE_CREATE, mainShortcut);
            if (File.Exists(calShortcut)) NotifyShellPath(SHCNE_CREATE, calShortcut);
            if (createdUninstShortcut) NotifyShellPath(SHCNE_CREATE, uninstShortcut);
            NotifyShellPath(SHCNE_UPDATEDIR, startMenuFolder);
            NotifyShellPath(SHCNE_UPDATEDIR, programsDir);
            try
            {
                SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_FLUSH, IntPtr.Zero, IntPtr.Zero);
            }
            catch
            {
            }

            RegistryView nativeView = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default;
            bool autoStartEnabled = ReadBoolFromConfig(configPath, "auto_start", true);

            report(85, "Настройка автозапуска с Windows...");
            try
            {
                if (autoStartEnabled)
                {
                    using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, nativeView))
                    using (RegistryKey runKey = hklm.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                    {
                        if (runKey != null)
                        {
                            runKey.SetValue("EwwoNet", "\"" + exePath + "\" /autostart", RegistryValueKind.String);
                        }
                    }
                    if (Environment.Is64BitOperatingSystem)
                    {
                        using (RegistryKey hklm32 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32))
                        using (RegistryKey runKey32 = hklm32.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                        {
                            if (runKey32 != null) runKey32.DeleteValue("EwwoNet", false);
                        }
                    }
                }
                else
                {
                    using (RegistryKey cuRun = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                    {
                        if (cuRun != null) cuRun.DeleteValue("EwwoNet", false);
                    }
                    using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, nativeView))
                    using (RegistryKey runKey = hklm.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                    {
                        if (runKey != null) runKey.DeleteValue("EwwoNet", false);
                    }
                    if (Environment.Is64BitOperatingSystem)
                    {
                        using (RegistryKey hklm32 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32))
                        using (RegistryKey runKey32 = hklm32.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                        {
                            if (runKey32 != null) runKey32.DeleteValue("EwwoNet", false);
                        }
                    }
                }
            }
            catch { }

            if (autoStartEnabled)
            {
                RunHiddenProcess("schtasks.exe", "/create /tn \"EwwoNet\" /tr \"\\\"" + exePath + "\\\" /autostart\" /sc ONLOGON /rl HIGHEST /f", 3000);
            }
            else
            {
                RunHiddenProcess("schtasks.exe", "/delete /tn \"EwwoNet\" /f", 2000);
            }

            CleanupEwwoNetworkListProfiles();

            report(88, "Регистрация в программах Windows (Установка и удаление)...");
            try
            {
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, nativeView))
                using (RegistryKey uninstKey = hklm.CreateSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\EwwoNet"))
                {
                    if (uninstKey != null)
                    {
                        uninstKey.SetValue("DisplayName", "EwwoNet", RegistryValueKind.String);
                        uninstKey.SetValue("DisplayVersion", VersionName, RegistryValueKind.String);
                        uninstKey.SetValue("Publisher", PublisherName, RegistryValueKind.String);
                        uninstKey.SetValue("DisplayIcon", icoPath + ",0", RegistryValueKind.String);
                        uninstKey.SetValue("InstallLocation", installDir, RegistryValueKind.String);
                        string uninstallCmdTarget = IsValidNonEmptyFile(uninstallerPath) ? uninstallerPath : exePath;
                        uninstKey.SetValue("UninstallString", "\"" + uninstallCmdTarget + "\" /uninstall", RegistryValueKind.String);
                        uninstKey.SetValue("QuietUninstallString", "\"" + uninstallCmdTarget + "\" /uninstall /silent", RegistryValueKind.String);
                        uninstKey.SetValue("NoModify", 1, RegistryValueKind.DWord);
                        uninstKey.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                        uninstKey.SetValue("EstimatedSize", 26500, RegistryValueKind.DWord);
                        uninstKey.SetValue("URLInfoAbout", SiteUrl, RegistryValueKind.String);
                        uninstKey.SetValue("HelpLink", SiteUrl, RegistryValueKind.String);
                        uninstKey.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"), RegistryValueKind.String);
                    }
                }
                if (Environment.Is64BitOperatingSystem)
                {
                    using (RegistryKey hklm32 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32))
                    using (RegistryKey parent32 = hklm32.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", true))
                    {
                        if (parent32 != null) parent32.DeleteSubKeyTree("EwwoNet", false);
                    }
                }
            }
            catch { }

            report(90, "Настройка сетевых политик (QUIC Guard без ослабления PQ TLS)...");
            try
            {
                RunHiddenProcess("netsh.exe", "advfirewall firewall delete rule name=\"EwwoNet_QUIC_Guard\"", 2000);

                string[] policyPaths = new string[]
                {
                    "Software\\Policies\\Google\\Chrome",
                    "Software\\Policies\\Microsoft\\Edge",
                    "Software\\Policies\\BraveSoftware\\Brave",
                    "Software\\Policies\\Vivaldi",
                    "Software\\Policies\\Opera Software"
                };
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, nativeView))
                {
                    // Remove only legacy PostQuantumKeyAgreementEnabled; runtime HKCU QuicAllowed/DnsOverHttpsMode
                    // are managed dynamically with backup/restore by EwwoNet.exe so crashes/uninstalls never break browsers.
                    string[] allLegacyPolicies = new string[]
                    {
                        "Software\\Policies\\Google\\Chrome",
                        "Software\\Policies\\Microsoft\\Edge",
                        "Software\\Policies\\BraveSoftware\\Brave",
                        "Software\\Policies\\Vivaldi",
                        "Software\\Policies\\Opera Software",
                        "Software\\Policies\\YandexBrowser"
                    };
                    foreach (string policyPath in allLegacyPolicies)
                    {
                        try
                        {
                            using (RegistryKey kCu = Registry.CurrentUser.OpenSubKey(policyPath, true))
                            {
                                if (kCu != null) kCu.DeleteValue("PostQuantumKeyAgreementEnabled", false);
                            }
                            using (RegistryKey kLm = hklm.OpenSubKey(policyPath, true))
                            {
                                if (kLm != null)
                                {
                                    kLm.DeleteValue("PostQuantumKeyAgreementEnabled", false);
                                    object qv = kLm.GetValue("QuicAllowed");
                                    if (qv != null && qv is int && (int)qv == 0) kLm.DeleteValue("QuicAllowed", false);
                                    string dv = kLm.GetValue("DnsOverHttpsMode") as string;
                                    if (string.Equals(dv, "off", StringComparison.OrdinalIgnoreCase)) kLm.DeleteValue("DnsOverHttpsMode", false);
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }

            string launchArgs = (silent && !Program.LaunchGuiAfterSilent) ? "/autostart" : "";
            try
            {
                string updatesDir = Path.Combine(installDir, "updates");
                if (Directory.Exists(updatesDir))
                {
                    string selfFull = "";
                    try { selfFull = Path.GetFullPath(Application.ExecutablePath); } catch { }
                    string[] staleFiles = Directory.GetFiles(updatesDir);
                    foreach (string stalePath in staleFiles)
                    {
                        try
                        {
                            string candidateFull = Path.GetFullPath(stalePath);
                            if (!string.IsNullOrEmpty(selfFull) && string.Equals(candidateFull, selfFull, StringComparison.OrdinalIgnoreCase))
                            {
                                continue;
                            }
                            File.Delete(stalePath);
                        }
                        catch { }
                    }
                }
            }
            catch { }

            report(92, "Запуск служб EwwoNet v" + VersionName + "...");
            try
            {
                ProcessStartInfo psiLaunch = new ProcessStartInfo(exePath);
                psiLaunch.WorkingDirectory = installDir;
                psiLaunch.Arguments = launchArgs;
                psiLaunch.UseShellExecute = true;
                using (Process pLaunch = Process.Start(psiLaunch)) { }
            }
            catch
            {
                try
                {
                    ProcessStartInfo psiFallback = new ProcessStartInfo(exePath);
                    psiFallback.WorkingDirectory = installDir;
                    psiFallback.Arguments = launchArgs;
                    psiFallback.UseShellExecute = false;
                    using (Process pFallback = Process.Start(psiFallback)) { }
                }
                catch { }
            }

            report(96, "Ожидание готовности ядра EwwoNet...");
            Thread.Sleep(250);
            RefreshNotificationArea();

            for (int attempt = 0; attempt < 5; attempt++)
            {
                Thread.Sleep(400);
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + "/api/status");
                    req.Proxy = null;
                    req.Timeout = 400;
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        if (resp.StatusCode == HttpStatusCode.OK)
                        {
                            break;
                        }
                    }
                }
                catch { }
            }
        }

        private static void AppendSetupDiagnosticLog(string message)
        {
            if (string.IsNullOrEmpty(message)) return;
            try
            {
                Trace.WriteLine("[EwwoNetSetup] " + message);
                string logFile = Path.Combine(Path.GetTempPath(), "EwwoNetSetup.log");
                File.AppendAllText(
                    logFile,
                    "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + message + Environment.NewLine,
                    Encoding.UTF8);
            }
            catch
            {
            }
        }

        private static void ClearBlockingFileAttributes(string filePath)
        {
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return;
            try
            {
                FileAttributes attrs = File.GetAttributes(filePath);
                FileAttributes cleared = attrs & ~(FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System);
                if (cleared != attrs)
                {
                    File.SetAttributes(filePath, cleared == 0 ? FileAttributes.Normal : cleared);
                }
            }
            catch
            {
            }
        }

        private static bool IsValidNonEmptyFile(string filePath)
        {
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return false;
            try
            {
                return new FileInfo(filePath).Length > 0;
            }
            catch
            {
                return false;
            }
        }

        private static void NotifyShellPath(uint eventId, string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            IntPtr pPath = IntPtr.Zero;
            try
            {
                pPath = Marshal.StringToHGlobalUni(path);
                SHChangeNotify(eventId, SHCNF_PATHW | SHCNF_FLUSH, pPath, IntPtr.Zero);
            }
            catch
            {
            }
            finally
            {
                if (pPath != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(pPath);
                }
            }
        }

        private static bool InstallUninstallerExecutable(string currentExeFull, string uninstallerFull, out string errorDetail)
        {
            errorDetail = "";
            try
            {
                string targetDir = Path.GetDirectoryName(uninstallerFull);
                if (!string.IsNullOrEmpty(targetDir) && !Directory.Exists(targetDir))
                {
                    Directory.CreateDirectory(targetDir);
                }

                if (!string.IsNullOrEmpty(targetDir) && Directory.Exists(targetDir))
                {
                    try
                    {
                        string[] staleOldFiles = Directory.GetFiles(targetDir, "Uninstall.exe.old.*");
                        foreach (string oldFile in staleOldFiles)
                        {
                            try
                            {
                                ClearBlockingFileAttributes(oldFile);
                                File.Delete(oldFile);
                            }
                            catch
                            {
                            }
                        }
                    }
                    catch
                    {
                    }
                }

                if (currentExeFull.Equals(uninstallerFull, StringComparison.OrdinalIgnoreCase))
                {
                    if (IsValidNonEmptyFile(uninstallerFull))
                    {
                        return true;
                    }
                    errorDetail = "Текущий исполняемый файл недоступен или пуст.";
                    return false;
                }

                int pid = Process.GetCurrentProcess().Id;
                for (int copyTry = 0; copyTry < 5; copyTry++)
                {
                    ClearBlockingFileAttributes(uninstallerFull);
                    try
                    {
                        File.Copy(currentExeFull, uninstallerFull, true);
                        if (IsValidNonEmptyFile(uninstallerFull))
                        {
                            return true;
                        }
                        errorDetail = "Скопированный Uninstall.exe отсутствует или имеет нулевой размер.";
                    }
                    catch (IOException ioEx)
                    {
                        errorDetail = ioEx.Message;
                        if (TryMoveLockedUninstallerAside(currentExeFull, uninstallerFull, pid, copyTry, ref errorDetail))
                        {
                            return true;
                        }
                    }
                    catch (UnauthorizedAccessException uaEx)
                    {
                        errorDetail = uaEx.Message;
                        if (TryMoveLockedUninstallerAside(currentExeFull, uninstallerFull, pid, copyTry, ref errorDetail))
                        {
                            return true;
                        }
                    }

                    if (copyTry < 4)
                    {
                        Thread.Sleep(200);
                    }
                }
            }
            catch (Exception ex)
            {
                errorDetail = ex.Message;
            }

            if (string.IsNullOrEmpty(errorDetail))
            {
                errorDetail = "Не удалось скопировать Uninstall.exe.";
            }
            return false;
        }

        private static bool TryMoveLockedUninstallerAside(string currentExeFull, string uninstallerFull, int pid, int attempt, ref string errorDetail)
        {
            if (!File.Exists(uninstallerFull))
            {
                return false;
            }

            string stalePath = uninstallerFull + ".old." + pid + (attempt > 0 ? ("." + attempt) : "");
            try
            {
                ClearBlockingFileAttributes(uninstallerFull);
                if (File.Exists(stalePath))
                {
                    ClearBlockingFileAttributes(stalePath);
                    File.Delete(stalePath);
                }
                File.Move(uninstallerFull, stalePath);
                if (!MoveFileEx(stalePath, null, MOVEFILE_DELAY_UNTIL_REBOOT))
                {
                    int winErr = Marshal.GetLastWin32Error();
                    AppendSetupDiagnosticLog("MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT) failed for '" + stalePath + "' with Win32 error " + winErr);
                }
                File.Copy(currentExeFull, uninstallerFull, true);
                if (IsValidNonEmptyFile(uninstallerFull))
                {
                    AppendSetupDiagnosticLog("Locked old Uninstall.exe moved aside to '" + stalePath + "' and scheduled for deletion on reboot.");
                    return true;
                }
            }
            catch (Exception moveEx)
            {
                errorDetail = errorDetail + " (rename fallback: " + moveEx.Message + ")";
            }
            return false;
        }

        private static void CreateShortcut(string shortcutPath, string targetPath, string workingDir, string iconPath, string description, string arguments = "")
        {
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType != null)
                {
                    dynamic shell = Activator.CreateInstance(shellType);
                    dynamic lnk = shell.CreateShortcut(shortcutPath);
                    lnk.TargetPath = targetPath;
                    lnk.WorkingDirectory = workingDir;
                    lnk.Description = description;
                    if (!string.IsNullOrEmpty(arguments))
                    {
                        lnk.Arguments = arguments;
                    }
                    if (!string.IsNullOrEmpty(iconPath))
                    {
                        string iconFile = iconPath;
                        string iconIndex = "0";
                        int commaIdx = iconPath.LastIndexOf(',');
                        if (commaIdx > 0 && commaIdx < iconPath.Length - 1)
                        {
                            string maybeIndex = iconPath.Substring(commaIdx + 1).Trim();
                            int parsedIndex;
                            if (int.TryParse(maybeIndex, out parsedIndex))
                            {
                                iconFile = iconPath.Substring(0, commaIdx).Trim();
                                iconIndex = parsedIndex.ToString();
                            }
                        }
                        if (File.Exists(iconFile))
                        {
                            lnk.IconLocation = iconFile + "," + iconIndex;
                        }
                    }
                    lnk.Save();
                }
            }
            catch (Exception ex)
            {
                AppendSetupDiagnosticLog("CreateShortcut failed for '" + shortcutPath + "': " + ex.Message);
            }
        }
    }
}
