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
using System.Security.AccessControl;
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

        public const string VersionName = "2.10.270";
        public const string PublisherName = "Ewwo";
        public const string SiteUrl = "https://ewwonet.ewwo.workers.dev";
        public const string DonateUrl = "https://ewwonet.ewwo.workers.dev/donate/";

        private const string EwwoParentKey = @"Software\Ewwo";
        private const string EwwoStateKey = @"Software\Ewwo\EwwoNet\State";
        private const string EwwoBackupKey = @"Software\Ewwo\EwwoNet\DNSBackup";
        private const string LegacyParentKey = @"Software\UpDate0909";
        private const string LegacyStateKey = @"Software\UpDate0909\EwwoNet\State";
        private const string LegacyBackupKey = @"Software\UpDate0909\EwwoNet\DNSBackup";
        private const string Tcpip4Base = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
        private const string Tcpip6Base = @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";
        private const string DnscacheIfBase = @"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters";
        private const string NrptPolicyBase = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

        private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        private const int INTERNET_OPTION_REFRESH = 37;
        private const int SW_RESTORE = 9;
        private const uint WM_SETTINGCHANGE = 26u;
        private const uint SMTO_ABORTIFHUNG = 2u;
        private const uint SHCNE_ASSOCCHANGED = 134217728u;
        private const uint SHCNF_FLUSH = 4096u;
        private const int INTERNET_OPTION_PER_CONNECTION_OPTION = 75;
        private const int INTERNET_PER_CONN_FLAGS = 1;
        private const int PROXY_TYPE_DIRECT = 1;

        private const string ShowWindowEventName = "Global\\EwwoNet_ShowWindow_Event_v1";
        private const string TrayMutexName = "Global\\EwwoNet_Tray_Mutex_GUI_v1";

        private static readonly IntPtr HWND_BROADCAST = new IntPtr(65535);
        private static readonly string[] ProtectedVpnKeywords = new string[]
        {
            "neko", "sing", "wireguard", "tailscale", "amnezia", "clash", "proton"
        };
        private static readonly string[] DohTrackedIPs = new string[] { "1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "1.0.0.1" };
        private static readonly string[] VirtualOrForeignAdapterKeywords = new string[]
        {
            "zerotier", "openvpn", "hyper-v", "vethernet", "vmware", "virtualbox", "wsl",
            "loopback", "teredo", "isatap", "6to4", "wintun", "ewwo-tun", "ewwonet"
        };

        private static NotifyIcon trayIcon;
        private static ContextMenuStrip contextMenu;
        private static ToolStripMenuItem itemMaster;
        private static ToolStripMenuItem itemAutoStart;
        private static ToolStripMenuItem itemUpdate;
        private static volatile bool trayUpdateCanInstall = false;
        private static volatile bool trayUpdateCheckInFlight = false;
        private static readonly object trayUpdateCheckLock = new object();
        private static Process coreProcess;
        private static System.Windows.Forms.Timer watchdogTimer;
        private static int dashboardPort = 9099;
        private static bool warmupNotified = false;
        private static volatile bool calibrationInProgress = false;
        private static int calibrationDepth = 0;
        private static volatile bool startupWorkerActive = false;
        private static volatile bool isExiting = false;
        public static volatile bool isUpdating = false;
        private static volatile bool coreStartedOnce = false;
        private static volatile bool ownsTrayMutex = false;
        private static int apiFailCount = 0;
        private static int cleanupExecuted = 0;
        private static int watchdogRecoveryRunning = 0;
        private static int consecutiveRestartFailures = 0;
        private static DateTime nextRecoveryAllowedUtc = DateTime.MinValue;
        private static readonly object coreLifecycleLock = new object();
        private static readonly object autoStartTaskLock = new object();
        private static volatile bool desiredAutoStartTaskEnabled = false;
        private static int watchdogProxyResetRunning = 0;
        private static SessionEndingEventHandler sessionEndingHandler = null;
        private static SynchronizationContext uiContext;
        private static int uiThreadId = 0;
        private static MainWindow mainWindowInstance = null;
        private static EventWaitHandle showWindowEvent = null;
        private static RegisteredWaitHandle showWindowWaitHandle = null;
        private static string logPath;
        private static readonly object logLock = new object();

        public static bool CheckIsAdministrator()
        {
            try
            {
                using (WindowsIdentity ntIdentity = WindowsIdentity.GetCurrent())
                {
                    WindowsPrincipal windowsPrincipal = new WindowsPrincipal(ntIdentity);
                    return windowsPrincipal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        private static MutexSecurity CreateGlobalMutexSecurity()
        {
            MutexSecurity security = new MutexSecurity();
            SecurityIdentifier everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            security.AddAccessRule(new MutexAccessRule(everyone, MutexRights.FullControl, AccessControlType.Allow));
            return security;
        }

        private static EventWaitHandleSecurity CreateGlobalEventSecurity()
        {
            EventWaitHandleSecurity security = new EventWaitHandleSecurity();
            SecurityIdentifier everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            security.AddAccessRule(new EventWaitHandleAccessRule(everyone, EventWaitHandleRights.FullControl, AccessControlType.Allow));
            return security;
        }

        private static bool HasEwwoNetProcessInSession(int sessionId, bool excludeCurrent)
        {
            int currentPid = 0;
            try { currentPid = Process.GetCurrentProcess().Id; } catch { }
            Process[] procs = null;
            try
            {
                procs = Process.GetProcessesByName("EwwoNet");
                if (procs == null) return false;
                foreach (Process p in procs)
                {
                    try
                    {
                        if (excludeCurrent && p.Id == currentPid) continue;
                        if (p.SessionId == sessionId) return true;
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

        private static bool TryAcquireGlobalTrayMutex(Mutex trayMutex, out bool acquiredNewOrAbandoned)
        {
            acquiredNewOrAbandoned = false;
            try
            {
                if (trayMutex.WaitOne(0, false))
                {
                    acquiredNewOrAbandoned = true;
                    return true;
                }
            }
            catch (AbandonedMutexException)
            {
                acquiredNewOrAbandoned = true;
                return true;
            }
            catch
            {
            }
            return false;
        }

        private static void ShutdownHeadlessSession0Instance(string appDir)
        {
            Log("Interactive session takeover: stopping headless Session 0 EwwoNet instance...");
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + "/api/shutdown");
                req.Method = "POST";
                req.Timeout = 1500;
                req.ContentLength = 0;
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse()) { }
            }
            catch { }

            DateTime deadline = DateTime.UtcNow.AddMilliseconds(2500);
            while (HasEwwoNetProcessInSession(0, true) && DateTime.UtcNow < deadline)
            {
                Thread.Sleep(150);
            }

            Process[] procs = null;
            try
            {
                procs = Process.GetProcessesByName("EwwoNet");
                if (procs != null)
                {
                    int currentPid = Process.GetCurrentProcess().Id;
                    foreach (Process p in procs)
                    {
                        try
                        {
                            if (p.Id != currentPid && p.SessionId == 0)
                            {
                                Log("Stopping Session 0 EwwoNet PID " + p.Id);
                                p.Kill();
                                p.WaitForExit(1500);
                            }
                        }
                        catch { }
                    }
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

            Process[] coreProcs = null;
            try
            {
                coreProcs = Process.GetProcessesByName("ewwonet_core");
                if (coreProcs != null)
                {
                    foreach (Process p in coreProcs)
                    {
                        try
                        {
                            if (p.SessionId == 0)
                            {
                                Log("Stopping Session 0 ewwonet_core PID " + p.Id);
                                p.Kill();
                                p.WaitForExit(1500);
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
            finally
            {
                if (coreProcs != null)
                {
                    foreach (Process p in coreProcs)
                    {
                        try { if (p != null) p.Dispose(); } catch { }
                    }
                }
            }

            Thread.Sleep(250);
        }

        private static bool SignalExistingInstanceToShow()
        {
            bool signaled = false;
            try
            {
                EventWaitHandle existingEvent;
                if (EventWaitHandle.TryOpenExisting(ShowWindowEventName, out existingEvent))
                {
                    using (existingEvent)
                    {
                        existingEvent.Set();
                        signaled = true;
                    }
                }
            }
            catch
            {
            }

            try
            {
                int currentPid = Process.GetCurrentProcess().Id;
                Process[] procs = Process.GetProcessesByName("EwwoNet");
                if (procs != null)
                {
                    foreach (Process p in procs)
                    {
                        try
                        {
                            if (p.Id != currentPid && p.MainWindowHandle != IntPtr.Zero)
                            {
                                ShowWindow(p.MainWindowHandle, SW_RESTORE);
                                SetForegroundWindow(p.MainWindowHandle);
                                signaled = true;
                                break;
                            }
                        }
                        catch { }
                        finally
                        {
                            try { p.Dispose(); } catch { }
                        }
                    }
                }
            }
            catch
            {
            }
            return signaled;
        }

        [STAThread]
        private static void Main(string[] args)
        {
            string appDir = AppDomain.CurrentDomain.BaseDirectory;
            logPath = Path.Combine(appDir, "tray_startup.log");
            dashboardPort = LoadDashboardPortFromConfig(appDir);
            bool isAutostart = args != null && Array.Exists(args, delegate(string a) { return a.Equals("/autostart", StringComparison.OrdinalIgnoreCase); });

            if (args != null && Array.Exists(args, delegate(string a) { return a.Equals("/calibrate", StringComparison.OrdinalIgnoreCase); }))
            {
                if (!CheckIsAdministrator())
                {
                    try
                    {
                        ProcessStartInfo psi = new ProcessStartInfo();
                        psi.FileName = Application.ExecutablePath;
                        psi.Arguments = "/calibrate";
                        psi.UseShellExecute = true;
                        psi.Verb = "runas";
                        using (Process p = Process.Start(psi))
                        {
                            if (p != null) return;
                        }
                    }
                    catch (Exception ex)
                    {
                        Log("Elevation for /calibrate failed: " + ex.Message);
                        MessageBox.Show("Для калибровки и сброса сети требуются права администратора.", "EwwoNet", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new CalibrationForm(appDir));
                return;
            }

            if (args != null && Array.Exists(args, delegate(string a) { return a.Equals("/uninstall", StringComparison.OrdinalIgnoreCase); }))
            {
                if (!CheckIsAdministrator())
                {
                    try
                    {
                        ProcessStartInfo psi = new ProcessStartInfo();
                        psi.FileName = Application.ExecutablePath;
                        psi.Arguments = QuoteCommandLineArgs(args);
                        psi.UseShellExecute = true;
                        psi.Verb = "runas";
                        using (Process p = Process.Start(psi))
                        {
                            if (p != null) return;
                        }
                    }
                    catch (Exception ex)
                    {
                        Log("Elevation for /uninstall failed: " + ex.Message);
                        MessageBox.Show("Для удаления EwwoNet требуются права администратора.", "EwwoNet", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                }
                bool silent = Array.Exists(args, delegate(string a) { return a.Equals("/silent", StringComparison.OrdinalIgnoreCase); });
                RunUninstall(silent, appDir);
                return;
            }

            if (!CheckIsAdministrator())
            {
                int currentSessionId = 0;
                try { currentSessionId = Process.GetCurrentProcess().SessionId; } catch { }
                if (!isAutostart && HasEwwoNetProcessInSession(currentSessionId, true) && SignalExistingInstanceToShow())
                {
                    return;
                }

                if (isAutostart)
                {
                    try
                    {
                        ProcessStartInfo psiTask = new ProcessStartInfo("schtasks", "/run /tn \"EwwoNet\"");
                        psiTask.CreateNoWindow = true;
                        psiTask.UseShellExecute = false;
                        psiTask.WindowStyle = ProcessWindowStyle.Hidden;
                        using (Process pTask = Process.Start(psiTask))
                        {
                            if (pTask != null)
                            {
                                pTask.WaitForExit(2000);
                                if (pTask.ExitCode == 0) return;
                            }
                        }
                    }
                    catch
                    {
                    }
                }

                try
                {
                    ProcessStartInfo psiElev = new ProcessStartInfo();
                    psiElev.FileName = Application.ExecutablePath;
                    psiElev.Arguments = QuoteCommandLineArgs(args);
                    psiElev.UseShellExecute = true;
                    psiElev.Verb = "runas";
                    using (Process pElev = Process.Start(psiElev))
                    {
                        if (pElev != null) return;
                    }
                }
                catch (System.ComponentModel.Win32Exception w32)
                {
                    if (w32.NativeErrorCode == 1223)
                    {
                        Log("Self-elevation cancelled by user (UAC 1223). Exiting cleanly.");
                        return;
                    }
                    Log("Self-elevation Win32Exception (" + w32.NativeErrorCode + "): " + w32.Message);
                }
                catch (Exception ex)
                {
                    Log("Self-elevation failed: " + ex.Message);
                }
            }

            try
            {
                Log("=== EwwoNet v" + VersionName + " starting (isAutostart=" + isAutostart + ") ===");
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try { PurgeRogueShortcuts(appDir); } catch { }
                });

                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += delegate(object s, ThreadExceptionEventArgs e)
                {
                    Log("Application.ThreadException: " + e.Exception.ToString());
                };
                AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e)
                {
                    Log("AppDomain.UnhandledException: " + e.ExceptionObject.ToString());
                };

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                uiContext = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
                uiThreadId = Thread.CurrentThread.ManagedThreadId;

                bool createdNew;
                using (Mutex trayMutex = new Mutex(false, TrayMutexName, out createdNew, CreateGlobalMutexSecurity()))
                {
                    int currentSessionId = 0;
                    try { currentSessionId = Process.GetCurrentProcess().SessionId; } catch { }
                    bool hasMutex = false;
                    TryAcquireGlobalTrayMutex(trayMutex, out hasMutex);
                    Log("Mutex createdNew=" + createdNew + " hasMutex=" + hasMutex + " sessionId=" + currentSessionId);

                    if (!hasMutex)
                    {
                        bool hasSameSession = HasEwwoNetProcessInSession(currentSessionId, true);
                        bool hasSession0Only = currentSessionId > 0 && !hasSameSession && HasEwwoNetProcessInSession(0, true);
                        if (hasSession0Only)
                        {
                            ShutdownHeadlessSession0Instance(appDir);
                            try
                            {
                                if (trayMutex.WaitOne(3500, false))
                                {
                                    hasMutex = true;
                                }
                            }
                            catch (AbandonedMutexException)
                            {
                                hasMutex = true;
                            }
                            catch { }
                            Log("After Session 0 handoverWait: hasMutex=" + hasMutex);
                        }
                    }

                    if (!hasMutex)
                    {
                        if (isAutostart)
                        {
                            return;
                        }
                        // Zero Browser Popup Mandate: restore/focus native WinForms window ONLY, NEVER launch external browser.
                        Log("Another instance active, signaling existing instance to focus MainWindow and exiting.");
                        SignalExistingInstanceToShow();
                        return;
                    }

                    ownsTrayMutex = true;
                    if (TryApplyPendingVerifiedUpdateOnStartup(appDir))
                    {
                        return;
                    }
                    AppDomain.CurrentDomain.ProcessExit += delegate
                    {
                        Log("AppDomain.ProcessExit triggered!");
                        isExiting = true;
                        Cleanup();
                    };

                    bool eventCreatedNew;
                    showWindowEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowWindowEventName, out eventCreatedNew, CreateGlobalEventSecurity());
                    try
                    {
                    showWindowWaitHandle = ThreadPool.RegisterWaitForSingleObject(
                        showWindowEvent,
                        delegate(object state, bool timedOut)
                        {
                            if (!timedOut)
                            {
                                OpenDashboard();
                            }
                        },
                        null,
                        -1,
                        false);

                    CleanupStaleAllProxyEnv();
                    string corePath = Path.Combine(appDir, "ewwonet_core.exe");

                    contextMenu = new ContextMenuStrip();
                    contextMenu.ShowImageMargin = false;
                    contextMenu.ShowItemToolTips = true;
                    contextMenu.Opening += delegate
                    {
                        RefreshAutoStartMenuItem();
                        if (!calibrationInProgress && !isExiting && !isUpdating)
                        {
                            UpdateStatusAsync();
                        }
                    };

                    ToolStripMenuItem openItem = new ToolStripMenuItem("Открыть панель EwwoNet", null, delegate { OpenDashboard(); });
                    openItem.Font = new Font(contextMenu.Font, FontStyle.Bold);
                    contextMenu.Items.Add(openItem);
                    contextMenu.Items.Add(new ToolStripSeparator());

                    itemMaster = new ToolStripMenuItem("Ускорение: Включено", null, delegate(object s, EventArgs e) { ToggleMaster(s as ToolStripMenuItem); });
                    contextMenu.Items.Add(itemMaster);

                    ToolStripMenuItem scanItem = new ToolStripMenuItem("Сканировать и обновить узлы", null, delegate { ScanNodes(); });
                    contextMenu.Items.Add(scanItem);
                    contextMenu.Items.Add(new ToolStripSeparator());

                    itemAutoStart = new ToolStripMenuItem("Запуск с Windows: Выкл", null, delegate(object s, EventArgs e) { ToggleAutoStart(s as ToolStripMenuItem); });
                    RefreshAutoStartMenuItem();
                    contextMenu.Items.Add(itemAutoStart);

                    ToolStripMenuItem folderItem = new ToolStripMenuItem("Открыть папку с программой", null, delegate { OpenFolder(); });
                    contextMenu.Items.Add(folderItem);

                    ToolStripMenuItem calItem = new ToolStripMenuItem("Калибровка и сброс сети...", null, delegate { RunCalibrationDialog(appDir); });
                    calItem.Font = new Font(contextMenu.Font, FontStyle.Bold);
                    contextMenu.Items.Add(calItem);

                    ToolStripMenuItem aboutItem = new ToolStripMenuItem("🌐 О программе", null, delegate
                    {
                        try
                        {
                            ProcessStartInfo psi = new ProcessStartInfo(SiteUrl);
                            psi.UseShellExecute = true;
                            using (Process p = Process.Start(psi)) { }
                        }
                        catch
                        {
                        }
                    });
                    contextMenu.Items.Add(aboutItem);

                    ToolStripMenuItem donateItem = new ToolStripMenuItem("💙 Поблагодарить разработчика", null, delegate
                    {
                        try
                        {
                            ProcessStartInfo psi = new ProcessStartInfo(DonateUrl);
                            psi.UseShellExecute = true;
                            using (Process p = Process.Start(psi)) { }
                        }
                        catch
                        {
                        }
                    });
                    contextMenu.Items.Add(donateItem);

                    itemUpdate = new ToolStripMenuItem("🔄 Проверить обновления", null, delegate
                    {
                        if (trayUpdateCanInstall)
                        {
                            TriggerTrayAppUpdate();
                        }
                        else
                        {
                            TriggerTrayUpdateCheck();
                        }
                    });
                    itemUpdate.Visible = true;
                    itemUpdate.Font = new Font(contextMenu.Font, FontStyle.Bold);
                    contextMenu.Items.Add(itemUpdate);

                    contextMenu.Items.Add(new ToolStripSeparator());

                    ToolStripMenuItem exitItem = new ToolStripMenuItem("Выход из EwwoNet", null, delegate { ExitApplication(); });
                    exitItem.ForeColor = Color.Red;
                    contextMenu.Items.Add(exitItem);

                    trayIcon = new NotifyIcon();
                    try
                    {
                        string icoFile = Path.Combine(appDir, "EwwoNet.ico");
                        if (File.Exists(icoFile))
                        {
                            trayIcon.Icon = new Icon(icoFile, 32, 32);
                        }
                        else
                        {
                            trayIcon.Icon = CreateCustomIcon();
                        }
                    }
                    catch
                    {
                        try
                        {
                            trayIcon.Icon = CreateCustomIcon();
                        }
                        catch
                        {
                            trayIcon.Icon = SystemIcons.Shield;
                        }
                    }

                    SafeSetTrayText("EwwoNet v" + VersionName + " — Запуск (" + PublisherName + ")");
                    trayIcon.ContextMenuStrip = contextMenu;
                    trayIcon.Visible = true;
                    Log("trayIcon initialized and Visible=true");

                    trayIcon.DoubleClick += delegate
                    {
                        OpenDashboard();
                    };
                    trayIcon.MouseClick += delegate(object s, MouseEventArgs e)
                    {
                        if (e.Button == MouseButtons.Left)
                        {
                            OpenDashboard();
                        }
                    };

                    startupWorkerActive = true;
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try
                        {
                        if (!IsCoreProcessRunning())
                        {
                            RecoverDirtyDnsStateOnStartup();
                        }
                        Log("Startup worker: launching core process and waiting for API readiness...");
                        StartCoreProcess(corePath);
                        EnsureQUICGuardAndPolicies();

                        bool coreHealthy = false;
                        for (int attempt = 1; attempt <= 40; attempt++)
                        {
                            if (calibrationInProgress)
                            {
                                Thread.Sleep(300);
                                continue;
                            }
                            try
                            {
                                HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + "/api/status");
                                req.Proxy = null;
                                req.Timeout = 500;
                                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                                {
                                    if (resp.StatusCode == HttpStatusCode.OK)
                                    {
                                        coreHealthy = true;
                                        Log("Backend is ready on attempt " + attempt + ".");
                                        UpdateStatusAsync();
                                        if (!isAutostart)
                                        {
                                            OpenDashboard();
                                        }
                                        break;
                                    }
                                }
                            }
                            catch
                            {
                            }
                            Thread.Sleep(300);
                        }

                        if (!coreHealthy)
                        {
                            Log("Startup worker: Core HTTP server did not become ready within 12s.");
                            if (!IsCoreProcessRunning())
                            {
                                ResetWinINetProxyNative();
                                RecoverDirtyDnsStateOnStartup();
                            }
                            if (!isAutostart)
                            {
                                OpenDashboard();
                            }
                        }
                        }
                        finally
                        {
                            startupWorkerActive = false;
                        }
                    });

                    int watchdogFailCount = 0;
                    watchdogTimer = new System.Windows.Forms.Timer();
                    watchdogTimer.Interval = 5000;
                    watchdogTimer.Tick += delegate
                    {
                        if (calibrationInProgress || isExiting || isUpdating || startupWorkerActive)
                        {
                            return;
                        }
                        if (Interlocked.CompareExchange(ref watchdogRecoveryRunning, 0, 0) != 0)
                        {
                            return;
                        }
                        try
                        {
                            bool trackedCoreExited = false;
                            string exitCodeStr = "n/a";
                            try
                            {
                                Process trackedProc = coreProcess;
                                if (trackedProc != null && trackedProc.HasExited)
                                {
                                    trackedCoreExited = true;
                                    try { exitCodeStr = trackedProc.ExitCode.ToString(); } catch { exitCodeStr = "unknown"; }
                                }
                            }
                            catch
                            {
                                trackedCoreExited = true;
                            }
                            bool runningNow = IsCoreProcessRunning();
                            bool unexpectedExit = trackedCoreExited || (coreStartedOnce && !runningNow);

                            if (runningNow && !trackedCoreExited)
                            {
                                watchdogFailCount = 0;
                                consecutiveRestartFailures = 0;
                                int hungCount = Interlocked.CompareExchange(ref apiFailCount, 0, 0);
                                if (hungCount >= 6)
                                {
                                    Log("Watchdog: ewwonet_core API unresponsive (apiFailCount=" + hungCount + "). Triggering recovery cleanup and restart...");
                                    Interlocked.Exchange(ref apiFailCount, 0);
                                    TriggerWatchdogRecoveryAsync(corePath, "API unresponsive", true);
                                    return;
                                }
                            }
                            else if (unexpectedExit)
                            {
                                Interlocked.Exchange(ref apiFailCount, 0);
                                watchdogFailCount = 0;
                                if (DateTime.UtcNow >= nextRecoveryAllowedUtc)
                                {
                                    Log("Watchdog: unexpected ewwonet_core exit detected (trackedExited=" + trackedCoreExited + ", exitCode=" + exitCodeStr + ", runningNow=" + runningNow + "). Running recovery cleanup...");
                                    TriggerWatchdogRecoveryAsync(corePath, "unexpected core exit", false);
                                }
                                return;
                            }
                            else
                            {
                                Interlocked.Exchange(ref apiFailCount, 0);
                                watchdogFailCount++;
                                if (Interlocked.CompareExchange(ref watchdogProxyResetRunning, 1, 0) == 0)
                                {
                                    ThreadPool.QueueUserWorkItem(delegate
                                    {
                                        try { ResetWinINetProxyNative(); }
                                        finally { Interlocked.Exchange(ref watchdogProxyResetRunning, 0); }
                                    });
                                }
                                Log("Watchdog: ewwonet_core not running (count=" + watchdogFailCount + "). Safe proxy reset.");
                                if (watchdogFailCount >= 2)
                                {
                                    watchdogFailCount = 0;
                                    TriggerWatchdogRecoveryAsync(corePath, "core not started", false);
                                    return;
                                }
                            }
                            UpdateStatusAsync();
                        }
                        catch (Exception ex)
                        {
                            Log("Watchdog exception: " + ex.Message);
                        }
                    };
                    watchdogTimer.Start();
                    Log("Watchdog timer started.");

                    sessionEndingHandler = delegate(object s, SessionEndingEventArgs e)
                    {
                        Log("SystemEvents.SessionEnding triggered (Reason=" + e.Reason + ")");
                        isExiting = true;
                        try
                        {
                            if (watchdogTimer != null) watchdogTimer.Stop();
                        }
                        catch { }
                        if (mainWindowInstance != null && !mainWindowInstance.IsDisposed)
                        {
                            try { mainWindowInstance.SaveWindowState(); } catch { }
                        }
                        Cleanup();
                    };
                    SystemEvents.SessionEnding += sessionEndingHandler;

                    Application.ApplicationExit += delegate
                    {
                        Log("Application.ApplicationExit triggered!");
                        isExiting = true;
                        Cleanup();
                    };

                    Log("Entering Application.Run with ApplicationContext...");
                    Application.Run(new ApplicationContext());
                    Log("Application.Run exited.");
                    }
                    finally
                    {
                        try { trayMutex.ReleaseMutex(); } catch { }
                    }
                }
            }
            catch (Exception ex)
            {
                Log("FATAL EXCEPTION in Main: " + ex.ToString());
            }
        }
    }
}
