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
        private void UpdateTelemetryUI(string json)
        {
            if (string.IsNullOrEmpty(json)) return;
            try
            {
                JavaScriptSerializer js = new JavaScriptSerializer();
                Dictionary<string, object> st = js.Deserialize<Dictionary<string, object>>(json);
                if (st != null)
                {
                    ApplyTelemetryUI(st);
                }
            }
            catch
            {
            }
        }

        private void ApplyTelemetryUI(Dictionary<string, object> st)
        {
            if (InvokeRequired)
            {
                SafeBeginInvoke(delegate { ApplyTelemetryUI(st); });
                return;
            }
            if (st == null || IsDisposed || isWindowMoving || (Control.MouseButtons & MouseButtons.Left) != 0)
            {
                return;
            }

            try
            {
                bool updAvailable = DictBool(st, "update_available", false);
                bool updReady = DictBool(st, "update_ready", false);
                bool updChecking = DictBool(st, "update_checking", false);
                bool updDownloading = DictBool(st, "update_downloading", false);
                bool updInstalling = DictBool(st, "update_installing", false);
                string updVer = DictStr(st, "update_version");
                string updNotes = DictStr(st, "update_notes");
                string updError = DictStr(st, "update_error");
                if (updInstalling)
                {
                    appUpdateInstallingLocal = true;
                    Program.BeginAppUpdateMode();
                }

                string ver = DictStr(st, "version");
                if (string.IsNullOrEmpty(ver))
                {
                    ver = Program.VersionName;
                }
                else if (ver.StartsWith("v", StringComparison.OrdinalIgnoreCase))
                {
                    ver = ver.Substring(1).Trim();
                }
                if (lblVersion != null)
                {
                    bool checkingNow = updChecking || (Interlocked.CompareExchange(ref appUpdateCheckInFlight, 0, 0) != 0);
                    string nextVer = checkingNow ? ("v" + ver + " • проверка...") : ("v" + ver);
                    if (!string.Equals(lblVersion.Text, nextVer, StringComparison.Ordinal))
                    {
                        lblVersion.Text = nextVer;
                    }
                }

                UpdateAppUpdateButtonState(
                    updAvailable,
                    updReady,
                    updChecking,
                    updDownloading,
                    updInstalling || appUpdateInstallingLocal,
                    updVer,
                    updNotes,
                    updError);

                bool warmupDone = DictBool(st, "warmup_done");
                isWarmupDone = warmupDone;
                bool masterOn = DictBool(st, "master_enabled");
                bool overseasOn = DictBool(st, "overseas_enabled", true);
                bool isScanning = DictBool(st, "is_scanning", false);
                bool isBackgroundHunting = DictBool(st, "is_background_hunting", false);
                bool aiRouting = DictBool(st, "ai_routing", true);
                string readinessReason = DictStr(st, "readiness_reason");
                int browserNodes = DictInt(st, "browser_nodes_count");
                int aiNodes = DictInt(st, "ai_nodes_count", "ai_clean_nodes");
                int agAllowedNodes = DictInt(st, "antigravity_allowed_nodes");
                int agCountries = DictInt(st, "antigravity_countries_count");
                int udpVerified = DictInt(st, "udp_nodes_verified");
                int udpTarget = DictInt(st, "udp_nodes_target");
                if (udpTarget <= 0) udpTarget = 8;
                int aiCleanNodes = DictInt(st, "ai_clean_nodes");
                bool agPoolActive = DictBool(st, "antigravity_pool_active", false);
                int agPoolSpares = DictInt(st, "antigravity_pool_spares");
                int agPoolNodes = (agPoolActive ? 1 : 0) + Math.Max(0, agPoolSpares);
                int agVerifiedNodes = Math.Max(aiCleanNodes, agPoolNodes);
                int agNodes = agVerifiedNodes > 0 ? agVerifiedNodes : agAllowedNodes;
                int desyncPool = DictInt(st, "desync_pool_count");
                int desyncTarget = DictInt(st, "desync_target_count");
                if (desyncTarget <= 0) desyncTarget = 20;
                int dohAlive = DictInt(st, "doh_alive_count", "alive_doh_count");
                int smartDnsAlive = DictInt(st, "smartdns_alive_count", "alive_smart_dns_count");
                int fastSpeedNodes = DictInt(st, "fast_speed_nodes");
                double activeSpeed = DictDouble(st, "active_speed");
                double activeUploadSpeed = DictDouble(st, "active_upload_speed");
                int tier0PoolCount = DictInt(st, "tier0_pool_count");
                int comfortPoolCount = Math.Max(0, DictInt(st, "comfort_pool_count"));
                int emergencyPoolCount = DictInt(st, "emergency_pool_count");
                double minSpeedTarget = DictDouble(st, "min_speed_target_mbps");
                if (minSpeedTarget <= 0.0) minSpeedTarget = 15.0;
                double minUploadTarget = DictDouble(st, "min_upload_target_mbps");
                if (minUploadTarget <= 0.0) minUploadTarget = 15.0;
                string ytMediaRoute = DictStr(st, "youtube_media_route");
                double ytSpeedMbps = DictDouble(st, "youtube_speed_mbps");
                string ytStrategy = DictStr(st, "youtube_strategy");
                bool ytOverseasFast = string.Equals(ytMediaRoute, "overseas_fast", StringComparison.OrdinalIgnoreCase);
                string ytFastLabel = ytSpeedMbps > 0.0
                    ? string.Format(System.Globalization.CultureInfo.InvariantCulture, "4K Через быстрый шлюз ({0:0.0} Мбит/с)", ytSpeedMbps)
                    : "4K Через быстрый шлюз";
                string speedBrowserTip = "";
                if (activeSpeed > 0.0)
                {
                    speedBrowserTip = activeUploadSpeed > 0.0
                        ? string.Format(System.Globalization.CultureInfo.InvariantCulture, " • Скорость: ↓{0:0.0} / ↑{1:0.0} Мбит/с", activeSpeed, activeUploadSpeed)
                        : string.Format(System.Globalization.CultureInfo.InvariantCulture, " • Скорость: {0:0.0} Мбит/с", activeSpeed);
                }
                if (tier0PoolCount > 0)
                {
                    speedBrowserTip += comfortPoolCount > 0
                        ? string.Format(System.Globalization.CultureInfo.InvariantCulture, " • Пул: Tier 0 ({0} ≥{1:0}/{2:0}M, комф. {3}, рез. {4})", tier0PoolCount, minSpeedTarget, minUploadTarget, comfortPoolCount, emergencyPoolCount)
                        : string.Format(System.Globalization.CultureInfo.InvariantCulture, " • Пул: Tier 0 ({0} ≥{1:0}/{2:0}M, рез. {3})", tier0PoolCount, minSpeedTarget, minUploadTarget, emergencyPoolCount);
                }
                else if (comfortPoolCount > 0)
                {
                    speedBrowserTip += emergencyPoolCount > 0
                        ? string.Format(" • Пул: Комфорт {0} (≥8/4M, рез. {1})", comfortPoolCount, emergencyPoolCount)
                        : string.Format(" • Пул: Комфорт {0} (≥8/4M)", comfortPoolCount);
                }
                else if (emergencyPoolCount > 0)
                {
                    speedBrowserTip += string.Format(" • Пул: Резерв ({0}, Tier 0: 0)", emergencyPoolCount);
                }
                string ytBrowserSuffix = (ytOverseasFast ? (" • YT: " + ytFastLabel) : "") + speedBrowserTip;
                bool readyBrowser = st.ContainsKey("ready_browser")
                    ? DictBool(st, "ready_browser", false)
                    : (masterOn && warmupDone && (browserNodes > 0 || fastSpeedNodes > 0 || desyncPool > 0));
                bool readyAI = st.ContainsKey("ready_ai")
                    ? DictBool(st, "ready_ai", false)
                    : (masterOn && overseasOn && aiRouting && aiNodes > 0);
                bool readyAG = st.ContainsKey("ready_antigravity")
                    ? DictBool(st, "ready_antigravity", false)
                    : (masterOn && overseasOn && aiRouting && DictBool(st, "antigravity_ready", agNodes > 0));
                bool agReady = readyAG;
                bool deadTails = DictBool(st, "dead_tails_present", false);
                bool agRestartReq = DictBool(st, "antigravity_restart_required", false);
                bool autoTakeover = DictBool(st, "auto_takeover_conflicts", true);
                string lastConflictCleanup = DictStr(st, "last_conflict_cleanup");
                isAntigravityRestartRequired = agRestartReq;

                List<string> activeConflictTools = new List<string>();
                if (st.ContainsKey("active_conflict_tools") && st["active_conflict_tools"] is IEnumerable && !(st["active_conflict_tools"] is string))
                {
                    foreach (object toolObj in (IEnumerable)st["active_conflict_tools"])
                    {
                        if (toolObj == null) continue;
                        string ts = toolObj.ToString().Trim();
                        if (!string.IsNullOrEmpty(ts)) activeConflictTools.Add(ts);
                    }
                }

                string agReadinessLine = agReady
                    ? string.Format("AG/Gemini: {0} узл./{1} стр. • Clean:{2} • UDP:{3}/{4}", agNodes, agCountries, aiCleanNodes, udpVerified, udpTarget)
                    : (!string.IsNullOrEmpty(readinessReason)
                        ? string.Format("⚠ AG/Gemini: {0} • Узлов:{1} • Clean:{2}", readinessReason, agNodes, aiCleanNodes)
                        : string.Format("⚠ AG/Gemini: 0 узлов • Clean:{0} • UDP:{1}/{2}", aiCleanNodes, udpVerified, udpTarget));
                string speedPoolSummary;
                if (tier0PoolCount > 0)
                {
                    if (comfortPoolCount > 0 && emergencyPoolCount > 0)
                    {
                        speedPoolSummary = string.Format("Tier 0: {0} (+комф.{1}, +рез.{2})", tier0PoolCount, comfortPoolCount, emergencyPoolCount);
                    }
                    else if (comfortPoolCount > 0)
                    {
                        speedPoolSummary = string.Format("Tier 0: {0} (+комф.{1})", tier0PoolCount, comfortPoolCount);
                    }
                    else if (emergencyPoolCount > 0)
                    {
                        speedPoolSummary = string.Format("Tier 0: {0} (+рез.{1})", tier0PoolCount, emergencyPoolCount);
                    }
                    else
                    {
                        speedPoolSummary = string.Format("Tier 0: {0}", tier0PoolCount);
                    }
                }
                else if (comfortPoolCount > 0)
                {
                    speedPoolSummary = emergencyPoolCount > 0
                        ? string.Format("Комфорт: {0} (≥8/4M, +рез.{1})", comfortPoolCount, emergencyPoolCount)
                        : string.Format("Комфорт: {0} (≥8/4M)", comfortPoolCount);
                }
                else if (emergencyPoolCount > 0)
                {
                    speedPoolSummary = string.Format("Резерв: {0}", emergencyPoolCount);
                }
                else
                {
                    speedPoolSummary = string.Format("Tier 0: 0 • ≥{0:0}M: {1}", minSpeedTarget, fastSpeedNodes);
                }
                bool tgwsReady = DictBool(st, "tgws_ready", false);
                int tgwsPing = DictInt(st, "tgws_ping_ms");
                bool masqueReady = DictBool(st, "masque_ready", false);
                int masquePing = DictInt(st, "masque_ping_ms");
                string tgwsTag = tgwsReady
                    ? (tgwsPing > 0 ? string.Format("TGWS:{0}ms", tgwsPing) : "TGWS:OK")
                    : "TGWS:WAIT";
                string masqueTag = masqueReady
                    ? (masquePing > 0 ? string.Format("WARP:{0}ms", masquePing) : "WARP:OK")
                    : "WARP:WAIT";
                string autonomyLine = string.Format("DPI-пул: {0}/{1} • DoH: {2} • SmartDNS: {3} • {4} • {5} • {6}", desyncPool, desyncTarget, dohAlive, smartDnsAlive, speedPoolSummary, tgwsTag, masqueTag);
                if (ytOverseasFast)
                {
                    autonomyLine += " • YT: " + ytFastLabel;
                }
                string agReadinessText = agReadinessLine + "\n" + autonomyLine;

                if (lblAntigravityStatus != null)
                {
                    if (agRestartReq)
                    {
                        SetLabelIfChanged(lblAntigravityStatus, agReadinessText + "\n🔄 Перезапустите Antigravity IDE!", clrGold);
                    }
                    else if (activeConflictTools.Count > 0)
                    {
                        SetLabelIfChanged(lblAntigravityStatus, agReadinessText + "\n⚠ Конфликт: " + string.Join(", ", activeConflictTools.ToArray()), clrGold);
                    }
                    else if (deadTails)
                    {
                        SetLabelIfChanged(lblAntigravityStatus, agReadinessText + "\n⚠ Найдены хвосты AG Tool / NekoBox", clrGold);
                    }
                    else
                    {
                        SetLabelIfChanged(lblAntigravityStatus, agReadinessText, agReady ? clrGreen : clrGold);
                    }
                }

                if (DateTime.UtcNow >= lastToggleTime.AddMilliseconds(2000.0))
                {
                    isMasterActive = masterOn;

                    string activeDesc = "";
                    if (isMasterActive)
                    {
                        if (!warmupDone)
                        {
                            string warmupStatus = DictStr(st, "warmup_status");
                            activeDesc = warmupStatus;
                        }
                        else
                        {
                            string activeCountry = DictStr(st, "active_country");
                            string activeCountryName = DictStr(st, "active_country_name");
                            string activeFlag = DictStr(st, "active_flag");
                            int activePing = DictInt(st, "active_ping");
                            int activeUdp = DictInt(st, "active_udp");
                            int totalUdp = DictInt(st, "total_udp");
                            int autoDetectedCount = DictInt(st, "auto_detected_count");
                            string bytesUp = DictStr(st, "bytes_up");
                            string bytesDown = DictStr(st, "bytes_down");

                            if (!string.IsNullOrEmpty(activeCountry))
                            {
                                if (string.IsNullOrEmpty(activeCountryName) || activeCountryName.Trim().Length == 2 || string.Equals(activeCountryName, activeCountry, StringComparison.OrdinalIgnoreCase))
                                {
                                    activeCountryName = GetCountryRussianName(activeCountry);
                                }
                                if (string.IsNullOrEmpty(activeCountryName) || activeCountryName.Trim().Length == 2)
                                {
                                    activeCountryName = "Зарубежный узел";
                                }
                                string pingPart = (activePing > 0) ? (activePing + " мс") : "—";
                                string speedPart = "";
                                if (activeSpeed > 0.0)
                                {
                                    speedPart = activeUploadSpeed > 0.0
                                        ? string.Format(System.Globalization.CultureInfo.InvariantCulture, " • ↓{0:0.0}/↑{1:0.0}М", activeSpeed, activeUploadSpeed)
                                        : string.Format(System.Globalization.CultureInfo.InvariantCulture, " • {0:0.0}М", activeSpeed);
                                }
                                string trafficPart = (!string.IsNullOrEmpty(bytesUp) || !string.IsNullOrEmpty(bytesDown))
                                    ? (" • ↑" + (string.IsNullOrEmpty(bytesUp) ? "0" : bytesUp) + " ↓" + (string.IsNullOrEmpty(bytesDown) ? "0" : bytesDown))
                                    : "";
                                activeDesc = activeCountryName + " • " + pingPart + speedPart + trafficPart;
                                if (ytOverseasFast)
                                {
                                    activeDesc += " • " + ytFastLabel;
                                }
                                if (isAntigravityRestartRequired)
                                {
                                    activeDesc += " • 🔄 Перезапуск Antigravity";
                                }
                            }
                            else if (ytOverseasFast)
                            {
                                activeDesc = "Трафик оптимизирован • " + ytFastLabel;
                            }
                        }
                    }

                    ApplyMasterVisualState(isMasterActive, warmupDone, activeDesc);
                    UpdateReadinessPills(
                        isMasterActive,
                        overseasOn,
                        warmupDone,
                        isScanning,
                        isBackgroundHunting,
                        aiRouting,
                        readyBrowser,
                        readyAI,
                        readyAG,
                        browserNodes,
                        aiNodes,
                        agNodes,
                        agCountries,
                        desyncPool,
                        desyncTarget,
                        agRestartReq,
                        activeConflictTools,
                        deadTails,
                        autoTakeover,
                        readinessReason,
                        ytBrowserSuffix);
                }

                if (chkYouTubeDesync != null)
                {
                    string targetYtText = ytOverseasFast
                        ? ("YT: " + ytFastLabel)
                        : "YouTube Desync (TCP/TLS)";
                    if (!string.Equals(chkYouTubeDesync.Text, targetYtText, StringComparison.Ordinal))
                    {
                        chkYouTubeDesync.Text = targetYtText;
                    }
                }

                // Sync settings checkboxes from live status without firing events (respect 2.5s user toggle grace period)
                if (DateTime.UtcNow >= lastSettingsToggleTime.AddMilliseconds(2500.0))
                {
                    isUpdatingSettingsUI = true;
                    try
                    {
                        if (chkAutoStart != null)
                        {
                            chkAutoStart.Checked = Program.IsAutoStartEnabled();
                        }
                        if (chkYouTubeDesync != null && st.ContainsKey("youtube_desync"))
                        {
                            chkYouTubeDesync.Checked = DictBool(st, "youtube_desync", true);
                        }
                        if (chkDiscordDesync != null && st.ContainsKey("discord_desync"))
                        {
                            chkDiscordDesync.Checked = DictBool(st, "discord_desync", true);
                        }
                        if (chkAIRouting != null && st.ContainsKey("ai_routing"))
                        {
                            chkAIRouting.Checked = DictBool(st, "ai_routing", true);
                        }
                        if (chkStrictOverseas != null && st.ContainsKey("overseas_enabled"))
                        {
                            chkStrictOverseas.Checked = DictBool(st, "overseas_enabled", true);
                        }
                        if (chkTunMode != null && st.ContainsKey("tun_mode"))
                        {
                            chkTunMode.Checked = DictBool(st, "tun_mode", true);
                        }
                        if (chkProxyBrowsers != null && st.ContainsKey("proxy_browsers"))
                        {
                            chkProxyBrowsers.Checked = DictBool(st, "proxy_browsers", true);
                        }
                        if (chkProxyApps != null && st.ContainsKey("proxy_apps"))
                        {
                            chkProxyApps.Checked = DictBool(st, "proxy_apps", true);
                        }
                        if (chkSmartAutoDetect != null && st.ContainsKey("smart_auto_detect"))
                        {
                            chkSmartAutoDetect.Checked = DictBool(st, "smart_auto_detect", true);
                        }
                        if (chkAutoSmartDNS != null && st.ContainsKey("auto_smart_dns"))
                        {
                            chkAutoSmartDNS.Checked = DictBool(st, "auto_smart_dns", true);
                        }
                        if (chkAutoTakeover != null)
                        {
                            chkAutoTakeover.Checked = autoTakeover;
                        }
                    }
                    finally
                    {
                        isUpdatingSettingsUI = false;
                    }
                }

                string selectedCountry = DictStr(st, "selected_country").ToUpperInvariant();
                if (cbCountrySelect == null || cbCountrySelect.DroppedDown || DateTime.UtcNow < lastCountrySelectTime.AddMilliseconds(2500.0)) return;

                isUpdatingCountryCombo = true;
                try
                {
                    if (string.IsNullOrEmpty(selectedCountry) || selectedCountry == "AUTO")
                    {
                        cbCountrySelect.SelectedIndex = 0;
                    }
                    else
                    {
                        int idx = -1;
                        for (int i = 1; i < cbCountrySelect.Items.Count; i++)
                        {
                            CountryComboItem item = cbCountrySelect.Items[i] as CountryComboItem;
                            if (item != null && string.Equals(item.Code, selectedCountry, StringComparison.OrdinalIgnoreCase))
                            {
                                idx = i;
                                break;
                            }
                        }
                        if (idx > 0)
                        {
                            cbCountrySelect.SelectedIndex = idx;
                        }
                    }
                }
                finally
                {
                    isUpdatingCountryCombo = false;
                }
            }
            catch
            {
                isUpdatingCountryCombo = false;
                isUpdatingSettingsUI = false;
            }
        }
    }
}
