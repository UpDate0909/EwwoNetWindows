using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace EwwoNet
{
    internal static partial class Program
    {
        private static int CompareDottedVersions(string a, string b)
        {
            string na = NormalizeUpdateVersion(a);
            string nb = NormalizeUpdateVersion(b);
            if (string.IsNullOrEmpty(na) || string.IsNullOrEmpty(nb)) return 0;
            string[] pa = na.Split('.');
            string[] pb = nb.Split('.');
            int max = Math.Max(pa.Length, pb.Length);
            for (int i = 0; i < max; i++)
            {
                int va = 0, vb = 0;
                if (i < pa.Length && !int.TryParse(pa[i], out va)) return 0;
                if (i < pb.Length && !int.TryParse(pb[i], out vb)) return 0;
                if (va > vb) return 1;
                if (va < vb) return -1;
            }
            return 0;
        }

        private static bool IsValidSha256Hex(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length != 64) return false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!ok) return false;
            }
            return true;
        }

        private static bool TryApplyPendingVerifiedUpdateOnStartup(string appDir)
        {
            try
            {
                if (string.IsNullOrEmpty(appDir)) return false;
                string updatesDir = Path.GetFullPath(Path.Combine(appDir, "updates"));
                string metaPath = Path.Combine(updatesDir, "pending_update.json");
                if (!File.Exists(metaPath)) return false;

                JavaScriptSerializer jss = new JavaScriptSerializer();
                Dictionary<string, object> meta = jss.Deserialize<Dictionary<string, object>>(File.ReadAllText(metaPath, Encoding.UTF8));
                if (meta == null) return false;

                string ver = meta.ContainsKey("version") ? Convert.ToString(meta["version"]) : "";
                string fileName = meta.ContainsKey("file_name") ? Convert.ToString(meta["file_name"]) : "";
                string expectedSha = meta.ContainsKey("sha256") ? Convert.ToString(meta["sha256"]).Trim().ToLowerInvariant() : "";
                long expectedSize = 0;
                if (meta.ContainsKey("size_bytes") && meta["size_bytes"] != null)
                {
                    long.TryParse(Convert.ToString(meta["size_bytes"]), out expectedSize);
                }
                int attempts = 0;
                if (meta.ContainsKey("attempts") && meta["attempts"] != null)
                {
                    int.TryParse(Convert.ToString(meta["attempts"]), out attempts);
                }

                if (CompareDottedVersions(ver, VersionName) <= 0)
                {
                    try { File.Delete(metaPath); } catch { }
                    return false;
                }
                if (attempts >= 2)
                {
                    Log("Pending auto-update v" + ver + " reached max attempts (" + attempts + "); skipping auto-launch.");
                    return false;
                }
                if (string.IsNullOrEmpty(fileName) || fileName.Contains("/") || fileName.Contains("\\") || fileName.Contains("..") || !fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    try { File.Delete(metaPath); } catch { }
                    return false;
                }
                if (!IsValidSha256Hex(expectedSha))
                {
                    try { File.Delete(metaPath); } catch { }
                    return false;
                }

                string installerPath = Path.GetFullPath(Path.Combine(updatesDir, fileName));
                string prefix = updatesDir.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
                if (!installerPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || !File.Exists(installerPath))
                {
                    try { File.Delete(metaPath); } catch { }
                    return false;
                }

                FileInfo fi = new FileInfo(installerPath);
                if (fi.Length < 2 || (expectedSize > 0 && fi.Length != expectedSize))
                {
                    try { File.Delete(metaPath); } catch { }
                    return false;
                }

                byte[] magic = new byte[2];
                using (FileStream fs = File.OpenRead(installerPath))
                {
                    if (fs.Read(magic, 0, 2) != 2 || magic[0] != (byte)'M' || magic[1] != (byte)'Z')
                    {
                        try { File.Delete(metaPath); } catch { }
                        return false;
                    }
                    fs.Position = 0;
                    using (SHA256 sha = SHA256.Create())
                    {
                        byte[] digest = sha.ComputeHash(fs);
                        StringBuilder sb = new StringBuilder(digest.Length * 2);
                        for (int i = 0; i < digest.Length; i++) sb.Append(digest[i].ToString("x2"));
                        if (!string.Equals(sb.ToString(), expectedSha, StringComparison.OrdinalIgnoreCase))
                        {
                            try { File.Delete(metaPath); } catch { }
                            return false;
                        }
                    }
                }

                meta["attempts"] = attempts + 1;
                File.WriteAllText(metaPath, jss.Serialize(meta), new UTF8Encoding(false));

                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = installerPath;
                psi.Arguments = "/silent /install /launch";
                psi.UseShellExecute = true;
                psi.WorkingDirectory = updatesDir;
                using (Process proc = Process.Start(psi))
                {
                    if (proc == null) return false;
                }
                isUpdating = true;
                Log("Auto-applying verified pending update v" + ver + " on startup: " + fileName);
                return true;
            }
            catch (Exception ex)
            {
                Log("TryApplyPendingVerifiedUpdateOnStartup warning: " + ex.Message);
                return false;
            }
        }

        private static string NormalizeUpdateVersion(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            string clean = raw.Trim();
            if (clean.StartsWith("v", StringComparison.OrdinalIgnoreCase))
            {
                clean = clean.Substring(1).Trim();
            }
            return clean;
        }

        private static void UpdateTrayUpdateMenuItem(
            bool updateAvailable,
            bool updateReady,
            bool updateChecking,
            bool updateDownloading,
            bool updateInstalling,
            string updateVersion,
            string updateNotes,
            string updateError)
        {
            if (itemUpdate == null || itemUpdate.IsDisposed) return;

            bool checkInFlight;
            lock (trayUpdateCheckLock)
            {
                checkInFlight = trayUpdateCheckInFlight;
            }

            itemUpdate.Visible = true;
            if (updateInstalling || isUpdating)
            {
                trayUpdateCanInstall = false;
                itemUpdate.Text = "⏳ Установка обновления...";
                itemUpdate.Enabled = false;
                itemUpdate.ToolTipText = "";
            }
            else if (updateReady && !string.IsNullOrEmpty(updateVersion))
            {
                trayUpdateCanInstall = true;
                itemUpdate.Text = "⬇ Обновить до v" + updateVersion;
                itemUpdate.Enabled = true;
                itemUpdate.ToolTipText = !string.IsNullOrEmpty(updateNotes)
                    ? ("Доступна версия v" + updateVersion + ": " + updateNotes)
                    : ("Обновление v" + updateVersion + " загружено и готово к установке");
            }
            else if (updateDownloading && !string.IsNullOrEmpty(updateVersion))
            {
                trayUpdateCanInstall = false;
                itemUpdate.Text = "⏳ Загрузка v" + updateVersion + "...";
                itemUpdate.Enabled = false;
                itemUpdate.ToolTipText = "Идёт фоновая загрузка EwwoNet v" + updateVersion + "...";
            }
            else if (updateChecking || checkInFlight)
            {
                trayUpdateCanInstall = false;
                itemUpdate.Text = "🔄 Проверка обновлений...";
                itemUpdate.Enabled = false;
                itemUpdate.ToolTipText = "";
            }
            else if (updateAvailable && !string.IsNullOrEmpty(updateError) && !string.IsNullOrEmpty(updateVersion))
            {
                trayUpdateCanInstall = false;
                itemUpdate.Text = "↻ Повторить v" + updateVersion;
                itemUpdate.Enabled = true;
                itemUpdate.ToolTipText = updateError;
            }
            else
            {
                trayUpdateCanInstall = false;
                itemUpdate.Text = "🔄 Проверить обновления";
                itemUpdate.Enabled = true;
                itemUpdate.ToolTipText = !string.IsNullOrEmpty(updateError) ? updateError : "";
            }
        }

        private static void SetTrayMenuItemState(string text, bool enabled, string toolTip)
        {
            if (uiContext == null) return;
            uiContext.Post(delegate
            {
                try
                {
                    if (itemUpdate != null && !itemUpdate.IsDisposed)
                    {
                        itemUpdate.Visible = true;
                        itemUpdate.Text = text;
                        itemUpdate.Enabled = enabled;
                        itemUpdate.ToolTipText = toolTip ?? "";
                    }
                }
                catch { }
            }, null);
        }

        private static void PostTrayPostJson(string path, int timeoutMs)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + path);
            req.Proxy = null;
            req.Method = "POST";
            req.ContentType = "application/json";
            byte[] payload = Encoding.UTF8.GetBytes("{}");
            req.ContentLength = payload.Length;
            req.Timeout = timeoutMs;
            using (Stream s = req.GetRequestStream())
            {
                s.Write(payload, 0, payload.Length);
            }
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            {
                using (Stream stream = resp.GetResponseStream())
                {
                    if (stream != null)
                    {
                        using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                        {
                            reader.ReadToEnd();
                        }
                    }
                }
            }
        }

        private static void TriggerTrayUpdateCheck()
        {
            lock (trayUpdateCheckLock)
            {
                if (trayUpdateCheckInFlight || isUpdating || isExiting) return;
                trayUpdateCheckInFlight = true;
            }
            SetTrayMenuItemState("🔄 Проверка обновлений...", false, "");
            ThreadPool.QueueUserWorkItem(delegate
            {
                string checkErr = "";
                try
                {
                    PostTrayPostJson("/api/update/check?async=1", 10000);
                }
                catch (Exception ex)
                {
                    checkErr = ex.Message;
                    Log("TriggerTrayUpdateCheck failed: " + ex.Message);
                }
                finally
                {
                    lock (trayUpdateCheckLock)
                    {
                        trayUpdateCheckInFlight = false;
                    }
                    bool refreshed = PollCoreStatusNow();
                    if (!refreshed && !isUpdating)
                    {
                        trayUpdateCanInstall = false;
                        SetTrayMenuItemState("🔄 Проверить обновления", true, checkErr);
                    }
                }
            });
        }

        private static void TriggerTrayAppUpdate()
        {
            if (isUpdating || !trayUpdateCanInstall) return;
            trayUpdateCanInstall = false;
            SetTrayMenuItemState("⏳ Установка обновления...", false, "");
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + dashboardPort + "/api/update/install");
                    req.Proxy = null;
                    req.Method = "POST";
                    req.ContentType = "application/json";
                    byte[] payload = Encoding.UTF8.GetBytes("{}");
                    req.ContentLength = payload.Length;
                    req.Timeout = 5000;
                    using (Stream s = req.GetRequestStream())
                    {
                        s.Write(payload, 0, payload.Length);
                    }
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        if (resp.StatusCode == HttpStatusCode.OK)
                        {
                            BeginAppUpdateMode();
                            return;
                        }
                    }
                }
                catch (Exception ex)
                {
                    Log("TriggerTrayAppUpdate failed: " + ex.Message);
                }
                bool refreshed = PollCoreStatusNow();
                if (!refreshed && !isUpdating)
                {
                    SetTrayMenuItemState("🔄 Проверить обновления", true, "");
                }
            });
        }
    }
}
