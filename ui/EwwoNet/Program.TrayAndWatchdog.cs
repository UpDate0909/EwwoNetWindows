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
        private static Icon CreateCustomIcon()
        {
            using (Bitmap bitmap = new Bitmap(32, 32))
            using (Graphics graphics = Graphics.FromImage(bitmap))
            {
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                graphics.Clear(Color.Transparent);
                using (Brush bgBrush = new SolidBrush(Color.FromArgb(10, 15, 30)))
                {
                    graphics.FillEllipse(bgBrush, 2, 2, 28, 28);
                }
                using (Pen ringPen = new Pen(Color.FromArgb(0, 242, 254), 2f))
                {
                    graphics.DrawEllipse(ringPen, 2, 2, 28, 28);
                }
                using (Brush centerBrush = new SolidBrush(Color.FromArgb(0, 242, 254)))
                {
                    graphics.FillEllipse(centerBrush, 10, 10, 12, 12);
                }
                using (Pen crossPen = new Pen(Color.White, 1.5f))
                {
                    graphics.DrawLine(crossPen, 16, 7, 16, 25);
                    graphics.DrawLine(crossPen, 7, 16, 25, 16);
                }

                IntPtr hicon = IntPtr.Zero;
                try
                {
                    hicon = bitmap.GetHicon();
                    using (Icon tempIcon = Icon.FromHandle(hicon))
                    {
                        return (Icon)tempIcon.Clone();
                    }
                }
                finally
                {
                    if (hicon != IntPtr.Zero)
                    {
                        DestroyIcon(hicon);
                    }
                }
            }
        }

        private static void RunCalibrationDialog(string appDir)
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
                catch
                {
                }
                MessageBox.Show("Для калибровки и сброса сети требуются права администратора.", "EwwoNet", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                if (uiContext != null)
                {
                    uiContext.Post(delegate
                    {
                        BeginCalibration();
                        try
                        {
                            CalibrationForm form = new CalibrationForm(appDir);
                            form.FormClosed += delegate { EndCalibration(); };
                            form.Show();
                            form.BringToFront();
                        }
                        catch
                        {
                            EndCalibration();
                            throw;
                        }
                    }, null);
                }
                else
                {
                    BeginCalibration();
                    try
                    {
                        CalibrationForm form = new CalibrationForm(appDir);
                        form.FormClosed += delegate { EndCalibration(); };
                        form.Show();
                        form.BringToFront();
                    }
                    catch
                    {
                        EndCalibration();
                        throw;
                    }
                }
            }
            catch (Exception ex)
            {
                Log("RunCalibrationDialog error: " + ex.Message);
            }
        }

        private static void TriggerWatchdogRecoveryAsync(string corePath, string reason, bool stopExistingCore)
        {
            if (calibrationInProgress || isExiting) return;
            if (Interlocked.CompareExchange(ref watchdogRecoveryRunning, 1, 0) != 0) return;

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    if (calibrationInProgress || isExiting) return;
                    string baseDir = Path.GetDirectoryName(corePath);
                    if (string.IsNullOrEmpty(baseDir))
                    {
                        baseDir = AppDomain.CurrentDomain.BaseDirectory;
                    }

                    if (string.Equals(reason, "unexpected core exit", StringComparison.Ordinal))
                    {
                        string crashTail = ReadStderrCrashTail(baseDir, 10);
                        if (!string.IsNullOrEmpty(crashTail))
                        {
                            Log("Watchdog: ewwonet_core_stderr.log tail:" + Environment.NewLine + crashTail);
                        }
                    }

                    Log("Watchdog recovery (" + reason + "): resetting WinINet and running bounded --cleanup...");
                    ResetWinINetProxyNative();

                    if (stopExistingCore)
                    {
                        lock (coreLifecycleLock)
                        {
                            try
                            {
                                if (coreProcess != null && !coreProcess.HasExited)
                                {
                                    coreProcess.Kill();
                                    coreProcess.WaitForExit(2000);
                                }
                            }
                            catch { }
                            SafeKillProcessesInDir(baseDir);
                        }
                    }

                    RunCoreCleanupOneShot(baseDir);
                    if (IsDnsDirty())
                    {
                        bool restored = RestoreFromDnsBackup();
                        RemoveOrphanedEwwoNrptRules();
                        StripLeftoverEwwoDnsFromNonProtectedAdapters();
                        try { DnsFlushResolverCacheNative(); } catch { }
                        if (restored) ClearDnsDirty();
                    }
                    else
                    {
                        RemoveOrphanedEwwoNrptRules();
                        try { DnsFlushResolverCacheNative(); } catch { }
                    }

                    if (calibrationInProgress || isExiting) return;

                    StartCoreProcess(corePath);
                    EnsureQUICGuardAndPolicies();
                    Thread.Sleep(1200);

                    bool alive = false;
                    try
                    {
                        alive = !isExiting && coreProcess != null && !coreProcess.HasExited && IsCoreProcessRunning();
                    }
                    catch
                    {
                        alive = !isExiting && IsCoreProcessRunning();
                    }

                    if (alive)
                    {
                        consecutiveRestartFailures = 0;
                        nextRecoveryAllowedUtc = DateTime.MinValue;
                        Log("Watchdog recovery: ewwonet_core restarted cleanly.");
                    }
                    else if (!isExiting)
                    {
                        consecutiveRestartFailures++;
                        int backoffSec = Math.Min(60, 10 * consecutiveRestartFailures);
                        nextRecoveryAllowedUtc = DateTime.UtcNow.AddSeconds(backoffSec);
                        Log("Watchdog recovery: restart failed (attempt #" + consecutiveRestartFailures + "), restoring clean OS network state (retry in " + backoffSec + "s)...");

                        ResetWinINetProxyNative();
                        RemoveBrowserQuicPolicies();
                        CleanupProxyEnvVarsWithSafeAgCheck();
                        RunCoreCleanupOneShot(baseDir);
                        bool backupOk = RestoreFromDnsBackup();
                        RemoveOrphanedEwwoNrptRules();
                        StripLeftoverEwwoDnsFromNonProtectedAdapters();
                        if (backupOk) ClearDnsDirty();
                        try { DnsFlushResolverCacheNative(); } catch { }
                    }
                }
                catch (Exception ex)
                {
                    Log("Watchdog recovery exception: " + ex.Message);
                }
                finally
                {
                    Interlocked.Exchange(ref watchdogRecoveryRunning, 0);
                }
            });
        }

        private static void StartCoreProcess(string corePath)
        {
            lock (coreLifecycleLock)
            {
                try
                {
                    string dir = Path.GetDirectoryName(corePath);
                    if (!string.IsNullOrEmpty(dir))
                    {
                        dashboardPort = LoadDashboardPortFromConfig(dir);
                    }

                    RunHiddenProcess("route", "delete 127.65.71.0 mask 255.255.255.0", 1000);
                    RunHiddenProcess("route", "delete 127.65.71.0", 1000);
                    RunHiddenProcess("route", "delete 127.65.0.0 mask 255.255.0.0", 1000);
                    RunHiddenProcess("route", "delete 127.65.0.53", 1000);
                    RunHiddenProcess("route", "delete 127.0.0.53", 1000);

                    if (coreProcess != null)
                    {
                        try { coreProcess.Dispose(); } catch { }
                        coreProcess = null;
                    }

                    Process[] oldProcs = Process.GetProcessesByName("ewwonet_core");
                    if (oldProcs != null && oldProcs.Length > 0)
                    {
                        foreach (Process p in oldProcs)
                        {
                            try
                            {
                                Log("StartCoreProcess: terminating old ewwonet_core (PID " + p.Id + ")...");
                                p.Kill();
                                p.WaitForExit(2000);
                            }
                            catch { }
                            finally
                            {
                                try { p.Dispose(); } catch { }
                            }
                        }
                    }

                    Log("StartCoreProcess: checking " + corePath);
                    if (!File.Exists(corePath))
                    {
                        Log("StartCoreProcess: file not found: " + corePath);
                        return;
                    }

                    ProcessStartInfo psi = new ProcessStartInfo(corePath);
                    psi.WorkingDirectory = Path.GetDirectoryName(corePath);
                    psi.CreateNoWindow = true;
                    psi.WindowStyle = ProcessWindowStyle.Hidden;

                    if (!CheckIsAdministrator())
                    {
                        try
                        {
                            psi.UseShellExecute = true;
                            psi.Verb = "runas";
                            coreProcess = Process.Start(psi);
                        }
                        catch (Exception ex)
                        {
                            Log("StartCoreProcess: elevated launch declined/failed (" + ex.Message + "), falling back to current user session...");
                            psi.UseShellExecute = false;
                            psi.Verb = "";
                            coreProcess = Process.Start(psi);
                        }
                    }
                    else
                    {
                        psi.UseShellExecute = false;
                        coreProcess = Process.Start(psi);
                    }

                    if (coreProcess != null)
                    {
                        coreStartedOnce = true;
                        Log("StartCoreProcess: spawned core process PID " + coreProcess.Id);
                    }
                    else
                    {
                        Log("StartCoreProcess: Process.Start returned null!");
                    }
                }
                catch (Exception ex)
                {
                    Log("StartCoreProcess error: " + ex.ToString());
                }
            }
        }

        public static void OpenDashboard()
        {
            try
            {
                if (uiContext != null)
                {
                    uiContext.Post(delegate { ShowMainWindowInternal(); }, null);
                }
                else
                {
                    ShowMainWindowInternal();
                }
            }
            catch (Exception ex)
            {
                Log("OpenDashboard error: " + ex.ToString());
            }
        }

        private static void ShowMainWindowInternal()
        {
            try
            {
                if (mainWindowInstance == null || mainWindowInstance.IsDisposed)
                {
                    mainWindowInstance = new MainWindow(AppDomain.CurrentDomain.BaseDirectory);
                }
                if (!mainWindowInstance.Visible)
                {
                    mainWindowInstance.Show();
                }
                mainWindowInstance.WindowState = FormWindowState.Normal;
                mainWindowInstance.BringToFront();
                mainWindowInstance.Activate();
                if (mainWindowInstance.IsHandleCreated)
                {
                    SetForegroundWindow(mainWindowInstance.Handle);
                }
            }
            catch (Exception ex)
            {
                Log("ShowMainWindowInternal error: " + ex.ToString());
            }
        }

        private static void ToggleMaster(ToolStripMenuItem item)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + "/api/toggle");
                    req.Proxy = null;
                    req.Method = "POST";
                    req.ContentLength = 0L;
                    req.Timeout = 1500;
                    using (req.GetResponse())
                    {
                    }
                    Thread.Sleep(200);
                    UpdateStatusAsync();
                }
                catch (Exception ex)
                {
                    Log("ToggleMaster error: " + ex.Message);
                }
            });
        }

        private static void ScanNodes()
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + "/api/scan");
                    req.Proxy = null;
                    req.Method = "POST";
                    req.ContentLength = 0L;
                    req.Timeout = 1500;
                    using (req.GetResponse())
                    {
                    }
                }
                catch (Exception ex)
                {
                    Log("ScanNodes error: " + ex.Message);
                }
            });
        }

        public static void RefreshAutoStartMenuItem()
        {
            try
            {
                Action apply = delegate
                {
                    try
                    {
                        if (itemAutoStart != null && !itemAutoStart.IsDisposed)
                        {
                            bool enabled = IsAutoStartEnabled();
                            itemAutoStart.Checked = enabled;
                            itemAutoStart.Text = enabled ? "Запуск с Windows: Вкл" : "Запуск с Windows: Выкл";
                        }
                    }
                    catch
                    {
                    }
                };

                if (uiThreadId != 0 && Thread.CurrentThread.ManagedThreadId != uiThreadId)
                {
                    if (contextMenu != null && !contextMenu.IsDisposed && contextMenu.IsHandleCreated)
                    {
                        contextMenu.BeginInvoke(apply);
                    }
                    else if (uiContext != null)
                    {
                        uiContext.Post(delegate { apply(); }, null);
                    }
                }
                else
                {
                    apply();
                }
            }
            catch
            {
            }
        }

        private static void ToggleAutoStart(ToolStripMenuItem item)
        {
            try
            {
                bool enable = !IsAutoStartEnabled();
                SetAutoStart(enable);
                if (item != null && item != itemAutoStart)
                {
                    item.Checked = enable;
                }
                RefreshAutoStartMenuItem();

                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        JavaScriptSerializer js = new JavaScriptSerializer();
                        byte[] payload = Encoding.UTF8.GetBytes(js.Serialize(new Dictionary<string, object>
                        {
                            { "service", "autostart" },
                            { "enabled", enable }
                        }));
                        HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + "/api/toggle-service");
                        req.Proxy = null;
                        req.Method = "POST";
                        req.ContentType = "application/json";
                        req.ContentLength = payload.Length;
                        req.Timeout = 1000;
                        using (Stream s = req.GetRequestStream())
                        {
                            s.Write(payload, 0, payload.Length);
                        }
                        using (req.GetResponse())
                        {
                        }
                    }
                    catch
                    {
                    }
                });
            }
            catch (Exception ex)
            {
                Log("ToggleAutoStart error: " + ex.Message);
            }
        }

        private static void OpenFolder()
        {
            try
            {
                using (Process p = Process.Start("explorer.exe", AppDomain.CurrentDomain.BaseDirectory)) { }
            }
            catch
            {
            }
        }

        internal static bool IsAutoStartEnabled()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", false))
                {
                    if (key != null && key.GetValue("EwwoNet") != null)
                    {
                        return true;
                    }
                }
                RegistryView[] views = Environment.Is64BitOperatingSystem
                    ? new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 }
                    : new RegistryView[] { RegistryView.Default };
                foreach (RegistryView view in views)
                {
                    try
                    {
                        using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                        using (RegistryKey lmKey = hklm.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", false))
                        {
                            if (lmKey != null && lmKey.GetValue("EwwoNet") != null)
                            {
                                return true;
                            }
                        }
                    }
                    catch { }
                }
            }
            catch
            {
            }
            return false;
        }

        internal static void SetAutoStart(bool enable)
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.CreateSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run"))
                {
                    if (key != null)
                    {
                        if (enable)
                        {
                            key.SetValue("EwwoNet", "\"" + Application.ExecutablePath + "\" /autostart", RegistryValueKind.String);
                        }
                        else
                        {
                            key.DeleteValue("EwwoNet", false);
                        }
                    }
                }
            }
            catch
            {
            }

            if (!enable)
            {
                RegistryView[] views = Environment.Is64BitOperatingSystem
                    ? new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 }
                    : new RegistryView[] { RegistryView.Default };
                foreach (RegistryView view in views)
                {
                    try
                    {
                        using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                        using (RegistryKey lmKey = hklm.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                        {
                            if (lmKey != null) lmKey.DeleteValue("EwwoNet", false);
                        }
                    }
                    catch { }
                }
            }

            desiredAutoStartTaskEnabled = enable;
            ThreadPool.QueueUserWorkItem(delegate
            {
                lock (autoStartTaskLock)
                {
                    bool targetEnabled = desiredAutoStartTaskEnabled;
                    try
                    {
                        RunHiddenProcess("schtasks", targetEnabled ? "/change /tn \"EwwoNet\" /enable" : "/change /tn \"EwwoNet\" /disable", 1500);
                    }
                    catch { }
                }
            });
        }

        private static void UpdateStatusAsync()
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                PollCoreStatusNow();
            });
        }

        private static bool PollCoreStatusNow()
        {
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + "/api/status");
                req.Proxy = null;
                req.Timeout = 2500;
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (Stream stream = resp.GetResponseStream())
                using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                {
                    string raw = reader.ReadToEnd();
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> data = js.Deserialize<Dictionary<string, object>>(raw);
                    if (data == null)
                    {
                        if (!calibrationInProgress && !isUpdating && IsCoreProcessRunning())
                        {
                            Interlocked.Increment(ref apiFailCount);
                        }
                        return false;
                    }
                    Interlocked.Exchange(ref apiFailCount, 0);

                    bool masterEnabled = GetBool(data, "master_enabled");
                    bool warmupDone = GetBool(data, "warmup_done");
                    int autoDetectedCount = GetInt(data, "auto_detected_count");
                    string activeDohUrl = GetString(data, "active_doh_url");
                    string activeSmartDns = GetString(data, "active_smart_dns");
                    string version = GetString(data, "version");
                    if (string.IsNullOrEmpty(version)) version = VersionName;
                    bool updateAvailable = GetBool(data, "update_available");
                    bool updateReady = GetBool(data, "update_ready");
                    bool updateChecking = GetBool(data, "update_checking");
                    bool updateDownloading = GetBool(data, "update_downloading");
                    bool updateInstalling = GetBool(data, "update_installing");
                    string updateVersion = NormalizeUpdateVersion(GetString(data, "update_version"));
                    string updateNotes = GetString(data, "update_notes").Trim();
                    string updateError = GetString(data, "update_error").Trim();
                    if (updateInstalling)
                    {
                        BeginAppUpdateMode();
                    }

                    if (warmupDone && !warmupNotified)
                    {
                        warmupNotified = true;
                    }

                    string dnsTag = "";
                    string smartHost = ExtractHostShort(activeSmartDns);
                    string dohHost = ExtractHostShort(activeDohUrl);
                    if (!string.IsNullOrEmpty(smartHost))
                    {
                        dnsTag = "SDNS:" + smartHost;
                    }
                    else if (!string.IsNullOrEmpty(dohHost))
                    {
                        dnsTag = "DoH:" + dohHost;
                    }
                    else
                    {
                        dnsTag = "DNS:0";
                    }

                    if (uiContext != null)
                    {
                        uiContext.Post(delegate
                        {
                            try
                            {
                                string statusWord = masterEnabled ? "Активен" : "Пауза";
                                string trayText = (autoDetectedCount > 0)
                                    ? string.Format("EwwoNet v{0} {1} • А:{2} • {3} ({4})", version, statusWord, autoDetectedCount, dnsTag, PublisherName)
                                    : string.Format("EwwoNet v{0} {1} • {2} ({3})", version, statusWord, dnsTag, PublisherName);
                                if (trayText.Length > 63)
                                {
                                    trayText = (autoDetectedCount > 0)
                                        ? string.Format("EwwoNet v{0} {1} • А:{2} • {3}", version, statusWord, autoDetectedCount, dnsTag)
                                        : string.Format("EwwoNet v{0} {1} • {2}", version, statusWord, dnsTag);
                                }
                                SafeSetTrayText(trayText);
                                if (itemMaster != null)
                                {
                                    itemMaster.Text = masterEnabled ? "Ускорение: Включено" : "Ускорение: Отключено";
                                    itemMaster.Checked = masterEnabled;
                                }
                                UpdateTrayUpdateMenuItem(
                                    updateAvailable,
                                    updateReady,
                                    updateChecking,
                                    updateDownloading,
                                    updateInstalling,
                                    updateVersion,
                                    updateNotes,
                                    updateError);
                                RefreshAutoStartMenuItem();
                            }
                            catch (Exception ex)
                            {
                                Log("uiContext.Post error: " + ex.Message);
                            }
                        }, null);
                    }
                    return true;
                }
            }
            catch
            {
                if (!calibrationInProgress && !isUpdating && IsCoreProcessRunning())
                {
                    Interlocked.Increment(ref apiFailCount);
                }
                return false;
            }
        }

        public static void BeginAppUpdateMode()
        {
            isUpdating = true;
            isExiting = true;
            try
            {
                if (uiContext != null)
                {
                    uiContext.Post(delegate
                    {
                        try
                        {
                            if (watchdogTimer != null)
                            {
                                watchdogTimer.Stop();
                            }
                        }
                        catch { }
                    }, null);
                }
                else if (watchdogTimer != null)
                {
                    watchdogTimer.Stop();
                }
            }
            catch { }
        }
    }
}
