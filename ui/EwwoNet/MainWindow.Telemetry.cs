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
        private void SetupTimer()
        {
            refreshTimer = new System.Windows.Forms.Timer();
            refreshTimer.Interval = 1500;
            refreshTimer.Tick += delegate
            {
                if (!isWindowMoving && (Control.MouseButtons & MouseButtons.Left) == 0)
                {
                    timerTickCount++;
                    PollTelemetryAsync();
                    if (timerTickCount % 2 == 0)
                    {
                        LoadTopCountriesAsync();
                        if (pnlSettings != null && pnlSettings.Visible)
                        {
                            LoadCustomProxiesAsync();
                        }
                    }
                }
            };
            refreshTimer.Start();
        }

        private void LoadInitialDataAsync()
        {
            PollTelemetryAsync();
            LoadTopCountriesAsync();
        }

        private void PollTelemetryAsync()
        {
            if (Interlocked.CompareExchange(ref telemetryPollInFlight, 1, 0) != 0)
            {
                return;
            }
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/status");
                    req.Proxy = null;
                    req.Timeout = 1500;
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (StreamReader reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    {
                        string json = reader.ReadToEnd();
                        JavaScriptSerializer js = new JavaScriptSerializer();
                        Dictionary<string, object> st = js.Deserialize<Dictionary<string, object>>(json);
                        if (st != null)
                        {
                            SafeBeginInvoke(delegate { ApplyTelemetryUI(st); });
                        }
                    }
                }
                catch
                {
                }
                finally
                {
                    Interlocked.Exchange(ref telemetryPollInFlight, 0);
                }
            });
        }

        private void ResetReadinessHysteresis()
        {
            wasReadyBrowser = false;
            wasReadyAI = false;
            wasReadyAG = false;
            unhealthyBrowserTicks = 0;
            unhealthyAITicks = 0;
            unhealthyAGTicks = 0;
        }

        private static bool IsTransientReadinessReason(string reason)
        {
            if (string.IsNullOrEmpty(reason)) return true;
            string lower = reason.Trim().ToLowerInvariant();
            if (lower.Length == 0) return true;
            return lower.Contains("ожидан") ||
                   lower.Contains("перебор") ||
                   lower.Contains("подбор") ||
                   lower.Contains("провер") ||
                   lower.Contains("калибров") ||
                   lower.Contains("кулдаун") ||
                   lower.Contains("недоступн") ||
                   lower.Contains("не выбран") ||
                   lower.Contains("нет активного зарубежного шлюза");
        }

        private static bool ApplyPillHysteresis(
            bool rawReady,
            bool isEnabled,
            bool canHoldTransient,
            string cleanReason,
            ref bool wasReady,
            ref int unhealthyTicks)
        {
            if (!isEnabled)
            {
                wasReady = false;
                unhealthyTicks = 0;
                return false;
            }
            if (rawReady)
            {
                wasReady = canHoldTransient;
                unhealthyTicks = 0;
                return true;
            }
            if (canHoldTransient && wasReady && IsTransientReadinessReason(cleanReason))
            {
                unhealthyTicks++;
                if (unhealthyTicks < 4)
                {
                    return true;
                }
            }
            wasReady = false;
            unhealthyTicks = 0;
            return false;
        }

        private void SetPillState(PillLabel pill, string text, Color textColor, Color bgColor, Color borderColor, string tip)
        {
            if (pill == null) return;
            if (!string.Equals(pill.Text, text, StringComparison.Ordinal))
            {
                pill.Text = text;
            }
            pill.SetPillColors(bgColor, borderColor, textColor);
            if (appToolTip != null)
            {
                string nextTip = tip ?? "";
                if (!string.Equals(appToolTip.GetToolTip(pill), nextTip, StringComparison.Ordinal))
                {
                    appToolTip.SetToolTip(pill, nextTip);
                }
            }
        }

        private void ApplyInitialReadinessPills(bool masterOn)
        {
            ResetReadinessHysteresis();
            Color bgGold = Color.FromArgb(45, 38, 18);
            Color bgIdle = clrCard;
            if (masterOn)
            {
                SetPillState(lblReadyBrowser, "Браузер: 0", clrGold, bgGold, clrGold, "Браузер: инициализация узлов и DPI-защиты...");
                SetPillState(lblReadyAI, "ИИ: 0", clrGold, bgGold, clrGold, "Нейросети / ИИ: поиск чистых шлюзов...");
                SetPillState(lblReadyAG, "Antigravity: 0", clrGold, bgGold, clrGold, "Antigravity: проверка зарубежных AI-шлюзов...");
            }
            else
            {
                SetPillState(lblReadyBrowser, "Браузер: 0", clrTextSecondary, bgIdle, clrBorder, "Браузер: ускорение приостановлено");
                SetPillState(lblReadyAI, "ИИ: 0", clrTextSecondary, bgIdle, clrBorder, "Нейросети / ИИ: ускорение приостановлено");
                SetPillState(lblReadyAG, "Antigravity: 0", clrTextSecondary, bgIdle, clrBorder, "Antigravity: ускорение приостановлено");
            }
        }

        private void UpdateReadinessPills(
            bool masterOn,
            bool overseasOn,
            bool warmupDone,
            bool isScanning,
            bool isBackgroundHunting,
            bool aiRouting,
            bool readyBrowser,
            bool readyAI,
            bool readyAG,
            int browserNodes,
            int aiNodes,
            int agNodes,
            int agCountries,
            int desyncPool,
            int desyncTarget,
            bool agRestartReq,
            List<string> activeConflictTools,
            bool deadTails,
            bool autoTakeover,
            string readinessReason,
            string ytBrowserSuffix)
        {
            Color bgIdle = clrCard;
            Color bgGold = Color.FromArgb(45, 38, 18);
            Color bgGreen = clrGreenBg;
            string takeoverText = autoTakeover ? "ВКЛ" : "ВЫКЛ";
            string cleanReason = (readinessReason != null) ? readinessReason.Trim() : "";
            string ytTipSuffix = ytBrowserSuffix ?? "";
            bool hasActiveConflict = activeConflictTools != null && activeConflictTools.Count > 0;

            bool effectiveReadyBrowser = ApplyPillHysteresis(
                readyBrowser,
                masterOn,
                masterOn && warmupDone,
                cleanReason,
                ref wasReadyBrowser,
                ref unhealthyBrowserTicks);

            bool effectiveReadyAI = ApplyPillHysteresis(
                readyAI,
                masterOn && overseasOn && aiRouting,
                masterOn && warmupDone && overseasOn && aiRouting,
                cleanReason,
                ref wasReadyAI,
                ref unhealthyAITicks);

            bool effectiveReadyAG = ApplyPillHysteresis(
                readyAG,
                masterOn && overseasOn && aiRouting && !agRestartReq && !hasActiveConflict,
                masterOn && warmupDone && overseasOn && aiRouting && !agRestartReq && !hasActiveConflict,
                cleanReason,
                ref wasReadyAG,
                ref unhealthyAGTicks);

            if (!masterOn)
            {
                SetPillState(lblReadyBrowser, "Браузер: 0", clrTextSecondary, bgIdle, clrBorder, "Браузер: ускорение выключено");
            }
            else if (effectiveReadyBrowser)
            {
                string bTip = (readyBrowser
                    ? string.Format("Браузер готов • Узлов: {0} • DPI-пул: {1}/{2}", browserNodes, desyncPool, desyncTarget)
                    : "Браузер: проверка переключения шлюза...") + ytTipSuffix;
                SetPillState(lblReadyBrowser, string.Format("Браузер: {0}", browserNodes), clrGreen, bgGreen, clrGreen, bTip);
            }
            else if (!warmupDone || isScanning || isBackgroundHunting)
            {
                string bTip = (!string.IsNullOrEmpty(cleanReason) ? cleanReason + " • " : "Подготовка браузера • ") +
                    string.Format("Узлов: {0} • DPI-пул: {1}/{2}{3}", browserNodes, desyncPool, desyncTarget, isBackgroundHunting ? " (фоновый поиск)" : "") + ytTipSuffix;
                SetPillState(lblReadyBrowser, string.Format("Браузер: {0}", browserNodes), clrGold, bgGold, clrGold, bTip);
            }
            else
            {
                string bTip = (!string.IsNullOrEmpty(cleanReason) ? cleanReason + " • " : "Браузер: подбор рабочего шлюза • ") +
                    string.Format("Узлов: {0} • DPI-пул: {1}/{2}", browserNodes, desyncPool, desyncTarget) + ytTipSuffix;
                SetPillState(lblReadyBrowser, string.Format("Браузер: {0}", browserNodes), clrGold, bgGold, clrGold, bTip);
            }

            if (!masterOn)
            {
                SetPillState(lblReadyAI, "ИИ: 0", clrTextSecondary, bgIdle, clrBorder, "Нейросети / ИИ: ускорение выключено");
            }
            else if (!overseasOn)
            {
                SetPillState(lblReadyAI, "ИИ: 0", clrTextSecondary, bgIdle, clrBorder, "Зарубежный туннель отключён в настройках");
            }
            else if (!aiRouting)
            {
                SetPillState(lblReadyAI, "ИИ: 0", clrTextSecondary, bgIdle, clrBorder, "AI Routing отключён в настройках");
            }
            else if (effectiveReadyAI)
            {
                string aiTip = readyAI
                    ? string.Format("Нейросети / ИИ готовы (ChatGPT, Claude, Gemini) • Узлов: {0}", aiNodes)
                    : "Нейросети / ИИ: проверка переключения шлюза...";
                SetPillState(lblReadyAI, string.Format("ИИ: {0}", aiNodes), clrGreen, bgGreen, clrGreen, aiTip);
            }
            else
            {
                string aiTip = (!string.IsNullOrEmpty(cleanReason) ? cleanReason + " • " : "Подбор шлюзов для ИИ • ") +
                    string.Format("Узлов: {0}{1}", aiNodes, isBackgroundHunting ? " (фоновый поиск)" : "");
                SetPillState(lblReadyAI, string.Format("ИИ: {0}", aiNodes), clrGold, bgGold, clrGold, aiTip);
            }

            if (!masterOn)
            {
                SetPillState(lblReadyAG, "Antigravity: 0", clrTextSecondary, bgIdle, clrBorder, "Antigravity: ускорение выключено");
            }
            else if (!overseasOn || !aiRouting)
            {
                string offTip = !overseasOn ? "Зарубежный туннель отключён в настройках" : "AI Routing отключён в настройках";
                SetPillState(lblReadyAG, "Antigravity: 0", clrTextSecondary, bgIdle, clrBorder, offTip);
            }
            else if (agRestartReq)
            {
                string agTip = (!string.IsNullOrEmpty(cleanReason) ? cleanReason : "Перезапустите Antigravity IDE для применения прокси") +
                    string.Format(" • Узлов: {0} ({1} стр.) • Авто-перехват: {2}", agNodes, agCountries, takeoverText);
                SetPillState(lblReadyAG, "⚠ Перезапуск IDE", clrGold, bgGold, clrGold, agTip);
            }
            else if (hasActiveConflict)
            {
                string agTip = string.Format("⚠ Конфликт ({0}) • Узлов: {1} • Авто-перехват: {2}", string.Join(", ", activeConflictTools.ToArray()), agNodes, takeoverText);
                SetPillState(lblReadyAG, "⚠ Конфликт", clrGold, bgGold, clrGold, agTip);
            }
            else if (effectiveReadyAG)
            {
                string agTip;
                if (!readyAG)
                {
                    agTip = string.Format("Antigravity: проверка переключения шлюза... • Авто-перехват: {0}", takeoverText);
                }
                else
                {
                    agTip = deadTails
                        ? string.Format("Antigravity готов • Узлов: {0} ({1} стр.) • Найдены неактивные хвосты • Авто-перехват: {2}", agNodes, agCountries, takeoverText)
                        : string.Format("Antigravity готов • Узлов: {0} ({1} стр.) • Авто-перехват: {2}", agNodes, agCountries, takeoverText);
                }
                SetPillState(lblReadyAG, string.Format("Antigravity: {0}", agNodes), clrGreen, bgGreen, clrGreen, agTip);
            }
            else
            {
                string agTip = (!string.IsNullOrEmpty(cleanReason) ? cleanReason + " • " : "Подбор узлов Antigravity • ") +
                    string.Format("Найдено: {0} ({1} стр.) • Авто-перехват: {2}", agNodes, agCountries, takeoverText);
                SetPillState(lblReadyAG, string.Format("Antigravity: {0}", agNodes), clrGold, bgGold, clrGold, agTip);
            }
        }

        private static void SetLabelIfChanged(Label lbl, string text, Color color)
        {
            if (lbl == null) return;
            if (!string.Equals(lbl.Text, text, StringComparison.Ordinal))
            {
                lbl.Text = text;
            }
            if (lbl.ForeColor != color)
            {
                lbl.ForeColor = color;
            }
        }

        private static void SetButtonStateIfChanged(Button btn, string text, Color bg, Color fg, Color border)
        {
            if (btn == null) return;
            if (!string.Equals(btn.Text, text, StringComparison.Ordinal))
            {
                btn.Text = text;
            }
            if (btn.BackColor != bg) btn.BackColor = bg;
            if (btn.ForeColor != fg) btn.ForeColor = fg;
            if (btn.FlatAppearance.BorderColor != border) btn.FlatAppearance.BorderColor = border;
        }

        private void ApplyMasterVisualState(bool masterOn, bool warmupDone, string activeDescOverride)
        {
            if (masterOn)
            {
                if (!warmupDone)
                {
                    SetButtonStateIfChanged(btnMasterToggle, "🟡 Идёт настройка...", Color.FromArgb(45, 38, 18), clrGold, clrGold);
                    SetLabelIfChanged(lblCardTitle, "⏳ Идёт настройка...", Color.White);
                    SetLabelIfChanged(lblCardDesc, !string.IsNullOrEmpty(activeDescOverride) ? activeDescOverride : "Проверка физического отклика узлов связи...", clrGold);
                    if (string.IsNullOrEmpty(activeDescOverride))
                    {
                        ApplyInitialReadinessPills(true);
                    }
                }
                else
                {
                    SetButtonStateIfChanged(btnMasterToggle, "🟢 ВКЛЮЧЕНО", clrGreenBg, clrGreen, clrGreen);
                    SetLabelIfChanged(lblCardTitle, "⚡ Ускорение активно", Color.White);
                    SetLabelIfChanged(lblCardDesc, !string.IsNullOrEmpty(activeDescOverride) ? activeDescOverride : "Трафик оптимизирован через автономный туннель", clrGreen);
                }
            }
            else
            {
                SetButtonStateIfChanged(btnMasterToggle, "⚪ ВЫКЛЮЧЕНО", Color.FromArgb(32, 38, 48), clrTextSecondary, clrBorder);
                SetLabelIfChanged(lblCardTitle, "⚪ Ускорение приостановлено", Color.White);
                SetLabelIfChanged(lblCardDesc, "Трафик направляется напрямую без ускорения", clrTextSecondary);
                ApplyInitialReadinessPills(false);
            }
            if (lblFooterStatus != null && lblFooterStatus.Visible) lblFooterStatus.Visible = false;
            if (pnlFooter != null && pnlFooter.Visible) pnlFooter.Visible = false;
        }
    }
}
