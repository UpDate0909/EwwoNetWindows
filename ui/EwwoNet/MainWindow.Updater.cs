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
        private void UpdateAppUpdateButtonState(
            bool available,
            bool ready,
            bool checking,
            bool downloading,
            bool installing,
            string version,
            string notes,
            string error)
        {
            string cleanVer = !string.IsNullOrEmpty(version) ? version.Trim() : "";
            if (!string.IsNullOrEmpty(cleanVer) && cleanVer.StartsWith("v", StringComparison.OrdinalIgnoreCase))
            {
                cleanVer = cleanVer.Substring(1).Trim();
            }
            if (!string.IsNullOrEmpty(cleanVer))
            {
                appUpdateVersion = cleanVer;
            }
            else if (!available && !ready && !downloading && !installing)
            {
                appUpdateVersion = "";
            }

            string effectiveVer = !string.IsNullOrEmpty(cleanVer) ? cleanVer : appUpdateVersion;
            string cleanError = !string.IsNullOrEmpty(error) ? error.Trim() : "";
            bool hasVer = !string.IsNullOrEmpty(effectiveVer);
            bool checkInFlight = Interlocked.CompareExchange(ref appUpdateCheckInFlight, 0, 0) != 0;
            bool isCheckingNow = checking || checkInFlight;

            bool isInstalling = installing;
            bool isReady = !isInstalling && ready && hasVer;
            bool isDownloading = !isInstalling && !isReady && downloading && hasVer;
            bool isRetryError = !isInstalling && !isReady && !isDownloading && !isCheckingNow && available && !string.IsNullOrEmpty(cleanError) && hasVer;

            bool showUpdate = isInstalling || isReady || isDownloading || isRetryError;
            appUpdateVisible = showUpdate;
            appUpdateReady = isReady;

            if (appToolTip != null && lblVersion != null)
            {
                string verTip;
                if (isCheckingNow)
                {
                    verTip = "Идёт проверка обновлений...";
                }
                else if (isDownloading && hasVer)
                {
                    verTip = "Загружается обновление v" + effectiveVer + "...";
                }
                else if (isReady && hasVer)
                {
                    verTip = "Доступно обновление v" + effectiveVer + ". Нажмите, чтобы проверить снова.";
                }
                else if (!string.IsNullOrEmpty(cleanError))
                {
                    verTip = "Ошибка проверки обновлений: " + cleanError + " Нажмите, чтобы повторить.";
                }
                else
                {
                    verTip = "Нажмите, чтобы проверить обновления";
                }
                if (!string.Equals(appToolTip.GetToolTip(lblVersion), verTip, StringComparison.Ordinal))
                {
                    appToolTip.SetToolTip(lblVersion, verTip);
                }
            }

            if (btnAppUpdate == null || btnDonate == null)
            {
                return;
            }
            int formW = ClientSize.Width > 0 ? ClientSize.Width : 340;
            bool settingsOpen = (pnlSettings != null && pnlSettings.Visible);
#pragma warning disable 162, 429
            bool bottomAllowed = !ShowSettingsUI && !settingsOpen;
#pragma warning restore 162, 429
            if (showUpdate)
            {
                string nextText;
                bool nextEnabled;
                string nextTip;
                Color bgColor;
                Color fgColor;
                Color borderColor;
                Color overColor;
                Color downColor;

                if (isInstalling)
                {
                    nextText = "⏳ Установка...";
                    nextEnabled = false;
                    nextTip = hasVer ? ("Установка обновления EwwoNet v" + effectiveVer + "...") : "Установка обновления EwwoNet...";
                    bgColor = Color.FromArgb(12, 54, 68);
                    fgColor = Color.FromArgb(103, 232, 249);
                    borderColor = Color.FromArgb(56, 189, 248);
                    overColor = Color.FromArgb(18, 76, 96);
                    downColor = Color.FromArgb(10, 42, 54);
                }
                else if (isReady)
                {
                    nextText = "⬇ Обновить v" + effectiveVer;
                    nextEnabled = true;
                    nextTip = string.IsNullOrEmpty(notes)
                        ? ("Доступна и уже загружена версия EwwoNet v" + effectiveVer + ". Нажмите для автоматического обновления.")
                        : ("Доступна и уже загружена версия EwwoNet v" + effectiveVer + ": " + notes);
                    bgColor = Color.FromArgb(12, 54, 68);
                    fgColor = Color.FromArgb(103, 232, 249);
                    borderColor = Color.FromArgb(56, 189, 248);
                    overColor = Color.FromArgb(18, 76, 96);
                    downColor = Color.FromArgb(10, 42, 54);
                }
                else if (isDownloading)
                {
                    nextText = "⏳ Загрузка v" + effectiveVer + "...";
                    nextEnabled = false;
                    nextTip = "Идёт фоновая загрузка EwwoNet v" + effectiveVer + "...";
                    bgColor = Color.FromArgb(12, 54, 68);
                    fgColor = Color.FromArgb(103, 232, 249);
                    borderColor = Color.FromArgb(56, 189, 248);
                    overColor = Color.FromArgb(18, 76, 96);
                    downColor = Color.FromArgb(10, 42, 54);
                }
                else
                {
                    nextText = "↻ Повтор v" + effectiveVer;
                    nextEnabled = true;
                    nextTip = "Ошибка загрузки v" + effectiveVer + ": " + cleanError + " Нажмите, чтобы повторить.";
                    bgColor = Color.FromArgb(54, 38, 14);
                    fgColor = Color.FromArgb(253, 224, 71);
                    borderColor = clrGold;
                    overColor = Color.FromArgb(74, 52, 18);
                    downColor = Color.FromArgb(44, 30, 10);
                }

                if (!string.Equals(btnAppUpdate.Text, nextText, StringComparison.Ordinal))
                {
                    btnAppUpdate.Text = nextText;
                }
                btnAppUpdate.Enabled = nextEnabled;
                if (btnAppUpdate.BackColor != bgColor) btnAppUpdate.BackColor = bgColor;
                if (btnAppUpdate.ForeColor != fgColor) btnAppUpdate.ForeColor = fgColor;
                if (btnAppUpdate.FlatAppearance.BorderColor != borderColor) btnAppUpdate.FlatAppearance.BorderColor = borderColor;
                if (btnAppUpdate.FlatAppearance.MouseOverBackColor != overColor) btnAppUpdate.FlatAppearance.MouseOverBackColor = overColor;
                if (btnAppUpdate.FlatAppearance.MouseDownBackColor != downColor) btnAppUpdate.FlatAppearance.MouseDownBackColor = downColor;

                if (appToolTip != null)
                {
                    if (!string.Equals(appToolTip.GetToolTip(btnAppUpdate), nextTip, StringComparison.Ordinal))
                    {
                        appToolTip.SetToolTip(btnAppUpdate, nextTip);
                    }
                }
                btnAppUpdate.Location = new Point(10, 126);
                btnAppUpdate.Size = new Size(formW - 20, 30);
                if (btnAbout != null)
                {
                    btnAbout.Location = new Point(10, 88);
                    btnAbout.Size = new Size(118, 32);
                    btnAbout.Visible = bottomAllowed;
                }
                btnDonate.Location = new Point(134, 88);
                btnDonate.Size = new Size(formW - 144, 32);
                if (!string.Equals(btnDonate.Text, "💙 Поблагодарить", StringComparison.Ordinal))
                {
                    btnDonate.Text = "💙 Поблагодарить";
                }
                btnAppUpdate.Visible = bottomAllowed;
                btnDonate.Visible = bottomAllowed;
                if (bottomAllowed && ClientSize.Height != 166)
                {
                    ClientSize = new Size(formW, 166);
                }
            }
            else
            {
                btnAppUpdate.Visible = false;
                if (appToolTip != null && !string.IsNullOrEmpty(appToolTip.GetToolTip(btnAppUpdate)))
                {
                    appToolTip.SetToolTip(btnAppUpdate, "");
                }
                if (btnAbout != null)
                {
                    btnAbout.Location = new Point(10, 88);
                    btnAbout.Size = new Size(118, 32);
                    btnAbout.Visible = bottomAllowed;
                }
                btnDonate.Location = new Point(134, 88);
                btnDonate.Size = new Size(formW - 144, 32);
                if (!string.Equals(btnDonate.Text, "💙 Поблагодарить", StringComparison.Ordinal))
                {
                    btnDonate.Text = "💙 Поблагодарить";
                }
                btnDonate.Visible = bottomAllowed;
                if (bottomAllowed && ClientSize.Height != 132)
                {
                    ClientSize = new Size(formW, 132);
                }
            }
        }

        private void OnAppUpdateButtonClick()
        {
            if (appUpdateReady)
            {
                TriggerAppUpdate();
            }
            else
            {
                TriggerAppUpdateCheck();
            }
        }

        private void TriggerAppUpdateCheck()
        {
            if (appUpdateInstallingLocal || Program.isUpdating) return;
            if (Interlocked.CompareExchange(ref appUpdateCheckInFlight, 1, 0) != 0) return;

            if (btnAppUpdate != null && btnAppUpdate.Visible && !appUpdateReady)
            {
                btnAppUpdate.Enabled = false;
                if (!string.Equals(btnAppUpdate.Text, "🔄 Проверка...", StringComparison.Ordinal))
                {
                    btnAppUpdate.Text = "🔄 Проверка...";
                }
            }
            if (lblVersion != null)
            {
                string baseVer = Program.VersionName;
                if (!string.IsNullOrEmpty(lblVersion.Text))
                {
                    string t = lblVersion.Text.Trim();
                    int sp = t.IndexOf(' ');
                    if (sp > 0) t = t.Substring(0, sp);
                    t = t.TrimStart('v', 'V').Trim();
                    if (!string.IsNullOrEmpty(t)) baseVer = t;
                }
                lblVersion.Text = "v" + baseVer + " • проверка...";
                if (appToolTip != null)
                {
                    appToolTip.SetToolTip(lblVersion, "Идёт проверка обновлений...");
                }
            }

            ThreadPool.QueueUserWorkItem(delegate
            {
                bool requestFailed = false;
                string errMsg = "";
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/update/check?async=1");
                    req.Proxy = null;
                    req.Method = "POST";
                    req.ContentType = "application/json";
                    byte[] payload = Encoding.UTF8.GetBytes("{}");
                    req.ContentLength = payload.Length;
                    req.Timeout = 10000;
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
                catch (Exception ex)
                {
                    requestFailed = true;
                    errMsg = ex.Message;
                }
                finally
                {
                    Interlocked.Exchange(ref appUpdateCheckInFlight, 0);
                    SafeBeginInvoke(delegate
                    {
                        if (requestFailed && !IsDisposed)
                        {
                            if (lblVersion != null)
                            {
                                lblVersion.Text = "v" + Program.VersionName;
                                if (appToolTip != null)
                                {
                                    appToolTip.SetToolTip(lblVersion, "Ошибка проверки обновлений: " + errMsg + " Нажмите, чтобы повторить.");
                                }
                            }
                            if (btnAppUpdate != null && btnAppUpdate.Visible && !appUpdateReady)
                            {
                                btnAppUpdate.Enabled = true;
                                if (!string.IsNullOrEmpty(appUpdateVersion))
                                {
                                    btnAppUpdate.Text = "↻ Повтор v" + appUpdateVersion;
                                }
                            }
                        }
                        PollTelemetryAsync();
                    });
                }
            });
        }

        private void TriggerAppUpdate()
        {
            if (appUpdateInstallingLocal) return;
            appUpdateInstallingLocal = true;
            UpdateAppUpdateButtonState(true, true, false, false, true, appUpdateVersion, null, null);

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/update/install");
                    req.Proxy = null;
                    req.Method = "POST";
                    req.ContentType = "application/json";
                    req.ContentLength = 0L;
                    req.Timeout = 5000;
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        if (resp.StatusCode == HttpStatusCode.OK)
                        {
                            Program.BeginAppUpdateMode();
                            return;
                        }
                    }
                    appUpdateInstallingLocal = false;
                    SafeBeginInvoke(delegate
                    {
                        UpdateAppUpdateButtonState(true, true, false, false, false, appUpdateVersion, null, null);
                    });
                }
                catch
                {
                    appUpdateInstallingLocal = false;
                    SafeBeginInvoke(delegate
                    {
                        UpdateAppUpdateButtonState(true, true, false, false, false, appUpdateVersion, null, null);
                    });
                }
            });
        }
    }
}
