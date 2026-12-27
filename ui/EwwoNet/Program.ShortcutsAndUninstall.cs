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
        public static void SafeKillProcessesInDir(string targetDir)
        {
            string[] names = new string[] { "ewwonet", "ewwonet_core", "wireproxy-awg" };
            int currentId = Process.GetCurrentProcess().Id;
            string normDir = string.IsNullOrEmpty(targetDir)
                ? ""
                : Path.GetFullPath(targetDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;

            foreach (string name in names)
            {
                Process[] procs = null;
                try
                {
                    procs = Process.GetProcessesByName(name);
                    foreach (Process process in procs)
                    {
                        try
                        {
                            if (process.Id == currentId) continue;
                            string exePath = "";
                            bool hasModule = false;
                            try
                            {
                                exePath = (process.MainModule != null) ? process.MainModule.FileName : "";
                                hasModule = !string.IsNullOrEmpty(exePath);
                            }
                            catch
                            {
                            }
                            bool inDir = hasModule && !string.IsNullOrEmpty(normDir) &&
                                exePath.StartsWith(normDir, StringComparison.OrdinalIgnoreCase);
                            if (inDir || (!hasModule && name.Equals("ewwonet_core", StringComparison.OrdinalIgnoreCase)))
                            {
                                process.Kill();
                                process.WaitForExit(2000);
                            }
                        }
                        catch
                        {
                        }
                    }
                }
                catch
                {
                }
                finally
                {
                    if (procs != null)
                    {
                        foreach (Process process in procs)
                        {
                            try { if (process != null) process.Dispose(); } catch { }
                        }
                    }
                }
            }
        }

        private static bool IsEwwoNetShortcut(string fullPath, string fileName)
        {
            string lower = fileName.ToLowerInvariant();
            if (lower.Contains("ewwonet") || lower.Contains("калибровк") || lower.Contains("calibrat") || (lower.Contains("удалит") && lower.Contains("ewwo")))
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
                    if (File.Exists(iconPath))
                    {
                        lnk.IconLocation = iconPath + ",0";
                    }
                    lnk.Save();
                }
            }
            catch
            {
            }
        }

        public static void EnsureOfficialStartMenuShortcuts(string appDir)
        {
            try
            {
                string programsDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
                if (string.IsNullOrEmpty(programsDir) || !Directory.Exists(programsDir))
                {
                    programsDir = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
                }
                string folder = Path.Combine(programsDir, "EwwoNet");
                if (!Directory.Exists(folder))
                {
                    try { Directory.CreateDirectory(folder); } catch { }
                }
                if (!Directory.Exists(folder)) return;

                string exePath = Path.Combine(appDir, "EwwoNet.exe");
                string uninstPath = Path.Combine(appDir, "Uninstall.exe");
                string uninstTarget = File.Exists(uninstPath) ? uninstPath : exePath;
                string icoPath = Path.Combine(appDir, "EwwoNet.ico");
                string lnkMain = Path.Combine(folder, "EwwoNet.lnk");
                string lnkCal = Path.Combine(folder, "Калибровка и исправление сети.lnk");
                string lnkUninst = Path.Combine(folder, "Удалить EwwoNet.lnk");

                CreateShortcut(lnkMain, exePath, appDir, icoPath, "EwwoNet v" + VersionName + " — Сетевой ускоритель (" + PublisherName + ")");
                CreateShortcut(lnkCal, exePath, appDir, icoPath, "Калибровка и автоматическое исправление сетевых настроек EwwoNet", "/calibrate");
                CreateShortcut(lnkUninst, uninstTarget, appDir, icoPath, "Деинсталляция программы EwwoNet", "/uninstall");

                string[] files = Directory.GetFiles(folder);
                foreach (string f in files)
                {
                    if (!f.Equals(lnkMain, StringComparison.OrdinalIgnoreCase) &&
                        !f.Equals(lnkCal, StringComparison.OrdinalIgnoreCase) &&
                        !f.Equals(lnkUninst, StringComparison.OrdinalIgnoreCase))
                    {
                        try { File.Delete(f); } catch { }
                    }
                }
            }
            catch
            {
            }
        }

        public static void PurgeRogueShortcuts(string appDir)
        {
            try
            {
                try
                {
                    string commonDesk = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
                    string userDesk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                    if (!string.IsNullOrEmpty(commonDesk) && File.Exists(Path.Combine(commonDesk, "EwwoNet.lnk")) &&
                        !string.IsNullOrEmpty(userDesk) && File.Exists(Path.Combine(userDesk, "EwwoNet.lnk")))
                    {
                        try { File.Delete(Path.Combine(userDesk, "EwwoNet.lnk")); } catch { }
                    }
                }
                catch { }

                string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                List<string> dirs = new List<string>();
                dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.Programs));
                dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms));
                dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu));
                dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu));
                dirs.Add("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs");
                dirs.Add("C:\\ProgramData\\Microsoft\\Windows\\Start Menu");
                dirs.Add(Path.Combine(userProfile, "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"));
                dirs.Add(Path.Combine(userProfile, "AppData\\Roaming\\Microsoft\\Windows\\Start Menu"));

                foreach (string dir in dirs)
                {
                    if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                    try
                    {
                        string[] files = Directory.GetFiles(dir, "*.lnk");
                        foreach (string f in files)
                        {
                            if (IsEwwoNetShortcut(f, Path.GetFileName(f)))
                            {
                                try { File.Delete(f); } catch { }
                            }
                        }
                    }
                    catch { }
                }

                try
                {
                    string userProg = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "EwwoNet");
                    string commonProg = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "EwwoNet");
                    if (Directory.Exists(userProg) && !userProg.Equals(commonProg, StringComparison.OrdinalIgnoreCase))
                    {
                        try { Directory.Delete(userProg, true); } catch { }
                    }
                }
                catch { }

                EnsureOfficialStartMenuShortcuts(appDir);
                try { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_FLUSH, IntPtr.Zero, IntPtr.Zero); } catch { }
            }
            catch
            {
            }
        }

        public static void PurgeAllEwwoNetShortcuts()
        {
            try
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
                        foreach (string f in files)
                        {
                            if (IsEwwoNetShortcut(f, Path.GetFileName(f)))
                            {
                                try { File.Delete(f); } catch { }
                            }
                        }
                    }
                    catch { }
                }

                List<string> menuDirs = new List<string>();
                menuDirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.Programs));
                menuDirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms));
                menuDirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu));
                menuDirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu));
                menuDirs.Add("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs");
                menuDirs.Add("C:\\ProgramData\\Microsoft\\Windows\\Start Menu");
                menuDirs.Add(Path.Combine(userProfile, "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"));
                menuDirs.Add(Path.Combine(userProfile, "AppData\\Roaming\\Microsoft\\Windows\\Start Menu"));

                foreach (string dir in menuDirs)
                {
                    if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                    try
                    {
                        string[] files = Directory.GetFiles(dir, "*.lnk");
                        foreach (string f in files)
                        {
                            if (IsEwwoNetShortcut(f, Path.GetFileName(f)))
                            {
                                try { File.Delete(f); } catch { }
                            }
                        }
                        string sub = Path.Combine(dir, "EwwoNet");
                        if (Directory.Exists(sub))
                        {
                            try { Directory.Delete(sub, true); } catch { }
                        }
                    }
                    catch { }
                }

                try { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_FLUSH, IntPtr.Zero, IntPtr.Zero); } catch { }
            }
            catch
            {
            }
        }

        private static void RunUninstall(bool silent, string appDir)
        {
            try
            {
                Cleanup(true);
                bool uninstDnsOk = RestoreFromDnsBackup();
                StripLeftoverEwwoDnsFromNonProtectedAdapters();
                ResetSmartNameResolutionPolicy();
                if (uninstDnsOk)
                {
                    ClearDnsDirty();
                }
                foreach (string parentKey in new string[] { EwwoParentKey, LegacyParentKey })
                {
                    try
                    {
                        using (RegistryKey uk = Registry.CurrentUser.OpenSubKey(parentKey, true))
                        {
                            if (uk != null)
                            {
                                uk.DeleteSubKeyTree("EwwoNet", false);
                                if (uk.SubKeyCount == 0 && uk.ValueCount == 0)
                                {
                                    Registry.CurrentUser.DeleteSubKey(parentKey, false);
                                }
                            }
                        }
                    }
                    catch { }
                }
                CleanupEwwoNrptAndNetworkProfiles();
                try { DnsFlushResolverCacheNative(); } catch { }
                RunHiddenProcess("ipconfig.exe", "/flushdns", 1200);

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
                                using (RegistryKey key = hklm.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                                {
                                    if (key != null) key.DeleteValue("EwwoNet", false);
                                }
                            }
                            catch { }
                            try
                            {
                                using (RegistryKey key = hklm.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", true))
                                {
                                    if (key != null) key.DeleteSubKeyTree("EwwoNet", false);
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                }

                RunHiddenProcess("schtasks", "/delete /tn \"EwwoNet\" /f", 2000);
                RunHiddenProcess("schtasks", "/delete /tn \"EwwoNetCore\" /f", 2000);

                PurgeAllEwwoNetShortcuts();
                RunHiddenProcess("netsh", "advfirewall firewall delete rule name=\"EwwoNet_QUIC_Guard\"", 3000);
                RemoveBrowserQuicPolicies();

                if (!silent)
                {
                    MessageBox.Show("EwwoNet успешно удалена с вашего компьютера. Сетевые настройки полностью очищены.", "EwwoNet", MessageBoxButtons.OK, MessageBoxIcon.Asterisk);
                }

                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo("cmd.exe", "/c ping 127.0.0.1 -n 3 > nul & rd /s /q \"" + appDir.TrimEnd('\\') + "\"");
                    psi.WorkingDirectory = Path.GetTempPath();
                    psi.CreateNoWindow = true;
                    psi.UseShellExecute = false;
                    psi.WindowStyle = ProcessWindowStyle.Hidden;
                    using (Process pDel = Process.Start(psi)) { }
                }
                catch { }
            }
            catch (Exception ex)
            {
                if (!silent)
                {
                    MessageBox.Show("Ошибка при удалении: " + ex.Message, "EwwoNet");
                }
            }
        }
    }
}
