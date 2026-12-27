using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace EwwoNetSetup
{
    internal static class Program
    {
        public static bool AutoStartInstall = false;
        public static bool UninstallMode = false;
        public static bool SilentMode = false;
        public static bool LaunchGuiAfterSilent = false;

        [STAThread]
        private static void Main(string[] args)
        {
            try
            {
                bool explicitInstall = false;
                if (args != null && args.Length > 0)
                {
                    foreach (string arg in args)
                    {
                        if (string.IsNullOrEmpty(arg)) continue;
                        string norm = arg.Trim().Trim('-', '/').ToLowerInvariant();
                        if (norm == "uninstall" || norm == "u")
                        {
                            UninstallMode = true;
                        }
                        else if (norm == "install")
                        {
                            explicitInstall = true;
                            AutoStartInstall = true;
                        }
                        else if (norm == "silent" || norm == "s" || norm == "quiet" || norm == "q")
                        {
                            SilentMode = true;
                        }
                        else if (norm == "launch" || norm == "updated")
                        {
                            LaunchGuiAfterSilent = true;
                        }
                        else if (norm == "elevated")
                        {
                            AutoStartInstall = true;
                        }
                    }
                }

                if (!CheckIsAdministrator())
                {
                    try
                    {
                        ProcessStartInfo startInfo = new ProcessStartInfo();
                        startInfo.FileName = Application.ExecutablePath;
                        startInfo.Arguments = QuoteCommandLineArgs(args);
                        startInfo.UseShellExecute = true;
                        startInfo.Verb = "runas";
                        using (Process process = Process.Start(startInfo))
                        {
                            if (process != null)
                            {
                                return;
                            }
                        }
                    }
                    catch (Win32Exception w32)
                    {
                        if (!SilentMode && w32.NativeErrorCode != 1223)
                        {
                            MessageBox.Show(
                                "Для работы установщика EwwoNet требуются права администратора:\r\n" + w32.Message,
                                "EwwoNet Setup",
                                MessageBoxButtons.OK,
                                MessageBoxIcon.Warning);
                        }
                        Environment.Exit(1);
                        return;
                    }
                    catch (Exception elevEx)
                    {
                        if (!SilentMode)
                        {
                            MessageBox.Show(
                                "Не удалось запросить права администратора:\r\n" + elevEx.Message,
                                "EwwoNet Setup",
                                MessageBoxButtons.OK,
                                MessageBoxIcon.Warning);
                        }
                        Environment.Exit(1);
                        return;
                    }
                    if (!SilentMode)
                    {
                        MessageBox.Show(
                            "Для работы установщика EwwoNet требуются права администратора.",
                            "EwwoNet Setup",
                            MessageBoxButtons.OK,
                            MessageBoxIcon.Warning);
                    }
                    Environment.Exit(1);
                    return;
                }

                string exeName = Path.GetFileName(Application.ExecutablePath);
                if (!explicitInstall && !string.IsNullOrEmpty(exeName) && exeName.Equals("Uninstall.exe", StringComparison.OrdinalIgnoreCase))
                {
                    UninstallMode = true;
                }

                if (UninstallMode)
                {
                    AutoStartInstall = false;
                }
                else if (SilentMode)
                {
                    AutoStartInstall = true;
                }

                bool createdNew;
                MutexSecurity setupMutexSecurity = new MutexSecurity();
                setupMutexSecurity.AddAccessRule(new MutexAccessRule(
                    new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                    MutexRights.FullControl,
                    AccessControlType.Allow));
                using (new Mutex(true, "Global\\EwwoNet_Setup_Mutex_v1", out createdNew, setupMutexSecurity))
                {
                    if (!createdNew)
                    {
                        if (!SilentMode)
                        {
                            MessageBox.Show(
                                "Установщик или деинсталлятор EwwoNet уже запущен.",
                                "EwwoNet Setup",
                                MessageBoxButtons.OK,
                                MessageBoxIcon.Information);
                        }
                        Environment.Exit(1);
                        return;
                    }

                    if (UninstallMode && SilentMode)
                    {
                        SetupForm.RunSilentUninstall();
                        Environment.Exit(0);
                        return;
                    }

                    if (!UninstallMode && SilentMode)
                    {
                        SetupForm.RunSilentInstall();
                        Environment.Exit(0);
                        return;
                    }

                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);
                    Application.Run(new SetupForm(AutoStartInstall, UninstallMode));
                    Environment.Exit(0);
                }
            }
            catch (Exception ex)
            {
                if (!SilentMode)
                {
                    MessageBox.Show(
                        "Ошибка запуска установщика EwwoNet:\r\n" + ex.ToString(),
                        "EwwoNet Setup Error",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Hand);
                }
                Environment.Exit(1);
            }
        }

        private static string QuoteCommandLineArgs(string[] args)
        {
            if (args == null || args.Length == 0) return "";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (string.IsNullOrEmpty(a)) continue;
                if (sb.Length > 0) sb.Append(' ');
                bool needsQuotes = a.IndexOf(' ') >= 0 || a.IndexOf('\t') >= 0 || a.IndexOf('"') >= 0;
                if (!needsQuotes)
                {
                    sb.Append(a);
                }
                else
                {
                    sb.Append('"');
                    sb.Append(a.Replace("\\", "\\\\").Replace("\"", "\\\""));
                    sb.Append('"');
                }
            }
            return sb.ToString();
        }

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
    }
}
