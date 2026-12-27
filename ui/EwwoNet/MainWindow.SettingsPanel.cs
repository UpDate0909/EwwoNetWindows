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
        private void SetupSettingsPanel(int formW)
        {
            pnlSettings = new Panel();
            pnlSettings.Dock = DockStyle.Fill;
            pnlSettings.BackColor = clrBg;
            pnlSettings.Visible = false;
            pnlSettings.Paint += delegate(object s, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.None;
                e.Graphics.PixelOffsetMode = PixelOffsetMode.None;
                using (Pen pen = new Pen(Color.White, 1f))
                {
                    e.Graphics.DrawRectangle(pen, 0, 0, pnlSettings.ClientSize.Width - 1, pnlSettings.ClientSize.Height - 1);
                }
            };

            pnlSettingsTop = new Panel();
            pnlSettingsTop.Dock = DockStyle.Top;
            pnlSettingsTop.Height = 44;
            pnlSettingsTop.BackColor = clrCard;
            pnlSettingsTop.Padding = new Padding(10, 6, 10, 6);
            pnlSettingsTop.Paint += delegate(object s, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.None;
                e.Graphics.PixelOffsetMode = PixelOffsetMode.None;
                using (Pen pen = new Pen(Color.White, 1f))
                {
                    e.Graphics.DrawLine(pen, 0, 0, pnlSettingsTop.Width - 1, 0);
                    e.Graphics.DrawLine(pen, 0, 0, 0, pnlSettingsTop.Height - 1);
                    e.Graphics.DrawLine(pen, pnlSettingsTop.Width - 1, 0, pnlSettingsTop.Width - 1, pnlSettingsTop.Height - 1);
                }
            };

            Button btnBack = new Button();
            btnBack.Text = "← Назад";
            btnBack.Size = new Size(80, 30);
            btnBack.Location = new Point(10, 7);
            btnBack.FlatStyle = FlatStyle.Flat;
            btnBack.FlatAppearance.BorderColor = clrBorder;
            btnBack.BackColor = Color.FromArgb(32, 38, 48);
            btnBack.ForeColor = clrTextPrimary;
            btnBack.Font = new Font("Segoe UI", 8.5f, FontStyle.Bold);
            btnBack.Cursor = Cursors.Hand;
            btnBack.Click += delegate
            {
                ToggleSettingsView();
            };

            lblSettingsTitle = new Label();
            lblSettingsTitle.Text = "⚙️ Настройки программы";
            lblSettingsTitle.Font = new Font("Segoe UI", 10f, FontStyle.Bold);
            lblSettingsTitle.ForeColor = Color.White;
            lblSettingsTitle.Location = new Point(100, 12);
            lblSettingsTitle.AutoSize = true;

            pnlSettingsTop.Controls.Add(btnBack);
            pnlSettingsTop.Controls.Add(lblSettingsTitle);

            pnlScrollTrack = new Panel();
            pnlScrollTrack.Dock = DockStyle.Right;
            pnlScrollTrack.Width = 10;
            pnlScrollTrack.BackColor = Color.FromArgb(16, 21, 32);
            pnlScrollTrack.Paint += delegate(object s, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.None;
                e.Graphics.PixelOffsetMode = PixelOffsetMode.None;
                using (Pen pen = new Pen(Color.White, 1f))
                {
                    e.Graphics.DrawLine(pen, pnlScrollTrack.Width - 1, 0, pnlScrollTrack.Width - 1, pnlScrollTrack.Height - 1);
                }
            };

            pnlScrollThumb = new Panel();
            pnlScrollThumb.Size = new Size(6, 60);
            pnlScrollThumb.Location = new Point(2, 2);
            pnlScrollThumb.BackColor = Color.FromArgb(56, 189, 248);
            pnlScrollThumb.Cursor = Cursors.Hand;
            pnlScrollThumb.MouseEnter += delegate
            {
                pnlScrollThumb.BackColor = Color.FromArgb(125, 211, 252);
            };
            pnlScrollThumb.MouseLeave += delegate
            {
                if (!isDraggingThumb) pnlScrollThumb.BackColor = Color.FromArgb(56, 189, 248);
            };
            pnlScrollThumb.MouseDown += delegate(object s, MouseEventArgs e)
            {
                if (e.Button == MouseButtons.Left)
                {
                    isDraggingThumb = true;
                    dragStartY = Cursor.Position.Y;
                    thumbStartY = pnlScrollThumb.Top;
                }
            };
            pnlScrollThumb.MouseMove += delegate
            {
                if (isDraggingThumb)
                {
                    int dy = Cursor.Position.Y - dragStartY;
                    int maxTop = pnlScrollTrack.Height - pnlScrollThumb.Height - 4;
                    if (maxTop < 2) maxTop = 2;
                    int newTop = Math.Max(2, Math.Min(maxTop, thumbStartY + dy));
                    pnlScrollThumb.Top = newTop;
                    float range = maxTop - 2;
                    if (range > 0f)
                    {
                        float ratio = (float)(newTop - 2) / range;
                        int viewH = pnlSettingsScroll.ClientSize.Height;
                        int maxScroll = Math.Max(0, totalContentHeight - viewH);
                        currentScrollY = (int)(ratio * (float)maxScroll);
                        if (pnlSettingsContent != null)
                        {
                            pnlSettingsContent.Top = -currentScrollY;
                        }
                    }
                }
            };
            pnlScrollThumb.MouseUp += delegate
            {
                isDraggingThumb = false;
                pnlScrollThumb.BackColor = Color.FromArgb(56, 189, 248);
            };
            pnlScrollTrack.MouseDown += delegate(object s, MouseEventArgs e)
            {
                if (e.Y < pnlScrollThumb.Top)
                {
                    ScrollSettingsTo(currentScrollY - 140);
                }
                else if (e.Y > pnlScrollThumb.Bottom)
                {
                    ScrollSettingsTo(currentScrollY + 140);
                }
            };
            pnlScrollTrack.Controls.Add(pnlScrollThumb);

            pnlSettingsScroll = new Panel();
            pnlSettingsScroll.Dock = DockStyle.Fill;
            pnlSettingsScroll.AutoScroll = false;
            pnlSettingsScroll.BackColor = clrBg;

            pnlSettingsContent = new Panel();
            pnlSettingsContent.Location = new Point(0, 0);
            pnlSettingsContent.Size = new Size(330, 880);
            pnlSettingsContent.BackColor = clrBg;
            pnlSettingsScroll.Controls.Add(pnlSettingsContent);

            int cardW = 308;
            int yPos = 6;

            // Card 1: Country selector
            Panel cardCountry = new Panel();
            cardCountry.Location = new Point(10, yPos);
            cardCountry.Size = new Size(cardW, 76);
            cardCountry.BackColor = clrCard;
            cardCountry.BorderStyle = BorderStyle.FixedSingle;

            Label lblCountryTitle = new Label();
            lblCountryTitle.Text = "🌍 Локация выхода (Страна шлюза)";
            lblCountryTitle.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            lblCountryTitle.ForeColor = Color.White;
            lblCountryTitle.Location = new Point(10, 8);
            lblCountryTitle.AutoSize = true;

            cbCountrySelect = new ComboBox();
            cbCountrySelect.DropDownStyle = ComboBoxStyle.DropDownList;
            cbCountrySelect.BackColor = Color.FromArgb(32, 38, 48);
            cbCountrySelect.ForeColor = clrTextPrimary;
            cbCountrySelect.Font = new Font("Segoe UI", 9f);
            cbCountrySelect.Location = new Point(10, 34);
            cbCountrySelect.Size = new Size(cardW - 20, 26);
            cbCountrySelect.Items.AddRange(new object[]
            {
                new CountryComboItem("AUTO", "Автовыбор (лучшие шлюзы)"),
                new CountryComboItem("DE", "Германия"),
                new CountryComboItem("NL", "Нидерланды"),
                new CountryComboItem("FR", "Франция"),
                new CountryComboItem("SE", "Швеция"),
                new CountryComboItem("US", "США"),
                new CountryComboItem("GB", "Великобритания"),
                new CountryComboItem("AT", "Австрия"),
                new CountryComboItem("PL", "Польша"),
                new CountryComboItem("JP", "Япония"),
                new CountryComboItem("FI", "Финляндия")
            });
            cbCountrySelect.SelectedIndex = 0;
            cbCountrySelect.SelectedIndexChanged += delegate
            {
                if (!isUpdatingCountryCombo)
                {
                    string code = GetSelectedCountryCode();
                    SelectCountry(code);
                }
            };

            cardCountry.Controls.Add(lblCountryTitle);
            cardCountry.Controls.Add(cbCountrySelect);
            pnlSettingsContent.Controls.Add(cardCountry);
            yPos += 84;

            // Card 2: Modes & Startup
            Panel cardModes = new Panel();
            cardModes.Location = new Point(10, yPos);
            cardModes.Size = new Size(cardW, 256);
            cardModes.BackColor = clrCard;
            cardModes.BorderStyle = BorderStyle.FixedSingle;

            Font fModeTitle = TrackFont(new Font("Segoe UI", 9f, FontStyle.Bold));
            Font fModeChk = TrackFont(new Font("Segoe UI", 8.25f));

            Label lblModesTitle = new Label();
            lblModesTitle.Text = "⚡ Режимы запуска и ускорения";
            lblModesTitle.Font = fModeTitle;
            lblModesTitle.ForeColor = Color.White;
            lblModesTitle.Location = new Point(10, 8);
            lblModesTitle.AutoSize = true;

            int chkY = 30;
            chkAutoStart = new CheckBox();
            chkAutoStart.Text = "Автозапуск при старте Windows";
            chkAutoStart.Location = new Point(14, chkY);
            chkAutoStart.AutoSize = true;
            chkAutoStart.Font = fModeChk;
            chkAutoStart.ForeColor = clrTextPrimary;
            chkAutoStart.Cursor = Cursors.Hand;
            chkAutoStart.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleAutoStart(chkAutoStart.Checked);
                }
            };
            chkY += 22;

            chkYouTubeDesync = new CheckBox();
            chkYouTubeDesync.Text = "YouTube Desync (TCP/TLS)";
            chkYouTubeDesync.Location = new Point(14, chkY);
            chkYouTubeDesync.AutoSize = true;
            chkYouTubeDesync.Font = fModeChk;
            chkYouTubeDesync.ForeColor = clrTextPrimary;
            chkYouTubeDesync.Cursor = Cursors.Hand;
            chkYouTubeDesync.Checked = true;
            chkYouTubeDesync.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleYouTubeDesync(chkYouTubeDesync.Checked);
                }
            };
            chkY += 22;

            chkDiscordDesync = new CheckBox();
            chkDiscordDesync.Text = "Discord Desync (TCP/TLS + Voice)";
            chkDiscordDesync.Location = new Point(14, chkY);
            chkDiscordDesync.AutoSize = true;
            chkDiscordDesync.Font = fModeChk;
            chkDiscordDesync.ForeColor = clrTextPrimary;
            chkDiscordDesync.Cursor = Cursors.Hand;
            chkDiscordDesync.Checked = true;
            chkDiscordDesync.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleDiscordDesync(chkDiscordDesync.Checked);
                }
            };
            chkY += 22;

            chkAIRouting = new CheckBox();
            chkAIRouting.Text = "AI Routing (ChatGPT / Claude / Gemini)";
            chkAIRouting.Location = new Point(14, chkY);
            chkAIRouting.AutoSize = true;
            chkAIRouting.Font = fModeChk;
            chkAIRouting.ForeColor = clrTextPrimary;
            chkAIRouting.Cursor = Cursors.Hand;
            chkAIRouting.Checked = true;
            chkAIRouting.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleAIRouting(chkAIRouting.Checked);
                }
            };
            chkY += 22;

            chkStrictOverseas = new CheckBox();
            chkStrictOverseas.Text = "Зарубежный туннель (Overseas Gateway)";
            chkStrictOverseas.Location = new Point(14, chkY);
            chkStrictOverseas.AutoSize = true;
            chkStrictOverseas.Font = fModeChk;
            chkStrictOverseas.ForeColor = clrTextPrimary;
            chkStrictOverseas.Cursor = Cursors.Hand;
            chkStrictOverseas.Checked = true;
            chkStrictOverseas.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleStrictOverseas(chkStrictOverseas.Checked);
                }
            };
            chkY += 22;

            chkTunMode = new CheckBox();
            chkTunMode.Text = "Wintun TUN-адаптер (ewwo-tun L3)";
            chkTunMode.Location = new Point(14, chkY);
            chkTunMode.AutoSize = true;
            chkTunMode.Font = fModeChk;
            chkTunMode.ForeColor = clrTextPrimary;
            chkTunMode.Cursor = Cursors.Hand;
            chkTunMode.Checked = true;
            chkTunMode.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleTunMode(chkTunMode.Checked);
                }
            };
            chkY += 22;

            chkProxyBrowsers = new CheckBox();
            chkProxyBrowsers.Text = "Системный прокси браузеров (WinINet)";
            chkProxyBrowsers.Location = new Point(14, chkY);
            chkProxyBrowsers.AutoSize = true;
            chkProxyBrowsers.Font = fModeChk;
            chkProxyBrowsers.ForeColor = clrTextPrimary;
            chkProxyBrowsers.Cursor = Cursors.Hand;
            chkProxyBrowsers.Checked = true;
            chkProxyBrowsers.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleProxyBrowsers(chkProxyBrowsers.Checked);
                }
            };
            chkY += 22;

            chkProxyApps = new CheckBox();
            chkProxyApps.Text = "Прокси приложений (HTTP_PROXY env)";
            chkProxyApps.Location = new Point(14, chkY);
            chkProxyApps.AutoSize = true;
            chkProxyApps.Font = fModeChk;
            chkProxyApps.ForeColor = clrTextPrimary;
            chkProxyApps.Cursor = Cursors.Hand;
            chkProxyApps.Checked = true;
            chkProxyApps.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleProxyApps(chkProxyApps.Checked);
                }
            };
            chkY += 22;

            chkSmartAutoDetect = new CheckBox();
            chkSmartAutoDetect.Text = "Smart Auto-Detect (Geo / Anti-Bot)";
            chkSmartAutoDetect.Location = new Point(14, chkY);
            chkSmartAutoDetect.AutoSize = true;
            chkSmartAutoDetect.Font = fModeChk;
            chkSmartAutoDetect.ForeColor = clrTextPrimary;
            chkSmartAutoDetect.Cursor = Cursors.Hand;
            chkSmartAutoDetect.Checked = true;
            chkSmartAutoDetect.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleSmartAutoDetect(chkSmartAutoDetect.Checked);
                }
            };
            chkY += 22;

            chkAutoSmartDNS = new CheckBox();
            chkAutoSmartDNS.Text = "Auto SmartDNS (Trusted Pool)";
            chkAutoSmartDNS.Location = new Point(14, chkY);
            chkAutoSmartDNS.AutoSize = true;
            chkAutoSmartDNS.Font = fModeChk;
            chkAutoSmartDNS.ForeColor = clrTextPrimary;
            chkAutoSmartDNS.Cursor = Cursors.Hand;
            chkAutoSmartDNS.Checked = true;
            chkAutoSmartDNS.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleAutoSmartDNS(chkAutoSmartDNS.Checked);
                }
            };
            chkY += 22;

            chkAutoTakeover = new CheckBox();
            chkAutoTakeover.Text = "Авто-перехват конфликтов (AG Tool / NekoBox)";
            chkAutoTakeover.Location = new Point(14, chkY);
            chkAutoTakeover.AutoSize = true;
            chkAutoTakeover.Font = fModeChk;
            chkAutoTakeover.ForeColor = clrTextPrimary;
            chkAutoTakeover.Cursor = Cursors.Hand;
            chkAutoTakeover.Checked = true;
            chkAutoTakeover.CheckedChanged += delegate
            {
                if (!isUpdatingSettingsUI)
                {
                    ToggleAutoTakeover(chkAutoTakeover.Checked);
                }
            };
            chkY += 24;

            lblAntigravityStatus = new Label();
            lblAntigravityStatus.Text = "AG/Gemini: проверка пула узлов...\nDPI-пул: 0/20 • DoH: 0 • SmartDNS: 0";
            lblAntigravityStatus.Font = TrackFont(new Font("Segoe UI", 7.5f));
            lblAntigravityStatus.ForeColor = clrTextSecondary;
            lblAntigravityStatus.Location = new Point(14, chkY);
            lblAntigravityStatus.Size = new Size(cardW - 28, 46);
            lblAntigravityStatus.AutoEllipsis = true;
            chkY += 48;

            btnCleanConflicts = new Button();
            btnCleanConflicts.Text = "🧹 Убрать AG / NekoBox";
            btnCleanConflicts.Location = new Point(14, chkY);
            btnCleanConflicts.Size = new Size(cardW - 28, 28);
            btnCleanConflicts.FlatStyle = FlatStyle.Flat;
            btnCleanConflicts.FlatAppearance.BorderColor = clrGold;
            btnCleanConflicts.BackColor = Color.FromArgb(46, 34, 18);
            btnCleanConflicts.ForeColor = Color.FromArgb(253, 224, 138);
            btnCleanConflicts.Font = TrackFont(new Font("Segoe UI", 8f, FontStyle.Bold));
            btnCleanConflicts.Cursor = Cursors.Hand;
            btnCleanConflicts.Click += delegate
            {
                CleanConflictsClicked();
            };
            chkY += 34;

            cardModes.Size = new Size(cardW, chkY + 4);

            cardModes.Controls.Add(lblModesTitle);
            cardModes.Controls.Add(chkAutoStart);
            cardModes.Controls.Add(chkYouTubeDesync);
            cardModes.Controls.Add(chkDiscordDesync);
            cardModes.Controls.Add(chkAIRouting);
            cardModes.Controls.Add(chkStrictOverseas);
            cardModes.Controls.Add(chkTunMode);
            cardModes.Controls.Add(chkProxyBrowsers);
            cardModes.Controls.Add(chkProxyApps);
            cardModes.Controls.Add(chkSmartAutoDetect);
            cardModes.Controls.Add(chkAutoSmartDNS);
            cardModes.Controls.Add(chkAutoTakeover);
            cardModes.Controls.Add(lblAntigravityStatus);
            cardModes.Controls.Add(btnCleanConflicts);
            pnlSettingsContent.Controls.Add(cardModes);
            yPos += cardModes.Height + 8;

            // Card 3: Custom proxies & .txt batch import (MainWindowProxyBatch.cs)
            SetupCustomProxiesCard(cardW, ref yPos);

            // Card 4: Direct Apps
            Panel cardApps = new Panel();
            cardApps.Location = new Point(10, yPos);
            cardApps.Size = new Size(cardW, 160);
            cardApps.BackColor = clrCard;
            cardApps.BorderStyle = BorderStyle.FixedSingle;

            Label lblAppsTitle = new Label();
            lblAppsTitle.Text = "🚀 Исключения приложений (Direct Apps)";
            lblAppsTitle.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            lblAppsTitle.ForeColor = Color.White;
            lblAppsTitle.Location = new Point(10, 8);
            lblAppsTitle.AutoSize = true;

            Label lblAppsSub = new Label();
            lblAppsSub.Text = "Трафик выбранных программ идёт напрямую без туннеля:";
            lblAppsSub.Font = new Font("Segoe UI", 7.5f);
            lblAppsSub.ForeColor = clrTextSecondary;
            lblAppsSub.Location = new Point(10, 26);
            lblAppsSub.Size = new Size(cardW - 20, 16);

            lvApps = new ListView();
            lvApps.Location = new Point(10, 44);
            lvApps.Size = new Size(cardW - 20, 80);
            lvApps.View = View.Details;
            lvApps.FullRowSelect = true;
            lvApps.BackColor = Color.FromArgb(20, 24, 33);
            lvApps.ForeColor = clrTextPrimary;
            lvApps.BorderStyle = BorderStyle.FixedSingle;
            lvApps.Font = new Font("Segoe UI", 8f);
            lvApps.Columns.Add("Приложение", cardW - 40);
            ApplyDarkListViewTheme(lvApps);

            btnAddApp = new Button();
            btnAddApp.Text = "+ Добавить .exe";
            btnAddApp.Location = new Point(10, 128);
            btnAddApp.Size = new Size(110, 24);
            btnAddApp.FlatStyle = FlatStyle.Flat;
            btnAddApp.FlatAppearance.BorderColor = clrAccent;
            btnAddApp.BackColor = Color.FromArgb(20, 35, 60);
            btnAddApp.ForeColor = Color.FromArgb(147, 197, 253);
            btnAddApp.Font = new Font("Segoe UI", 7.5f, FontStyle.Bold);
            btnAddApp.Cursor = Cursors.Hand;
            btnAddApp.Click += delegate
            {
                using (OpenFileDialog dlg = new OpenFileDialog())
                {
                    dlg.Filter = "Исполняемые файлы (*.exe)|*.exe";
                    dlg.Title = "Выберите приложение для прямого пропуска";
                    if (dlg.ShowDialog() == DialogResult.OK)
                    {
                        AddDirectApp(dlg.FileName);
                    }
                }
            };

            btnRemoveApp = new Button();
            btnRemoveApp.Text = "🗑 Удалить";
            btnRemoveApp.Location = new Point(125, 128);
            btnRemoveApp.Size = new Size(80, 24);
            btnRemoveApp.FlatStyle = FlatStyle.Flat;
            btnRemoveApp.FlatAppearance.BorderColor = clrBorder;
            btnRemoveApp.BackColor = Color.FromArgb(40, 25, 30);
            btnRemoveApp.ForeColor = Color.FromArgb(252, 165, 165);
            btnRemoveApp.Font = new Font("Segoe UI", 7.5f);
            btnRemoveApp.Cursor = Cursors.Hand;
            btnRemoveApp.Click += delegate
            {
                if (lvApps.SelectedItems.Count > 0)
                {
                    string appPath = lvApps.SelectedItems[0].Text;
                    if (!string.IsNullOrEmpty(appPath))
                    {
                        RemoveDirectApp(appPath);
                    }
                }
            };

            cardApps.Controls.Add(lblAppsTitle);
            cardApps.Controls.Add(lblAppsSub);
            cardApps.Controls.Add(lvApps);
            cardApps.Controls.Add(btnAddApp);
            cardApps.Controls.Add(btnRemoveApp);
            pnlSettingsContent.Controls.Add(cardApps);
            yPos += 168;

            // Card 5: Help
            Panel cardHelp = new Panel();
            cardHelp.Location = new Point(10, yPos);
            cardHelp.Size = new Size(cardW, 244);
            cardHelp.BackColor = clrCard;
            cardHelp.BorderStyle = BorderStyle.FixedSingle;

            Label lblHelpTitle = new Label();
            lblHelpTitle.Text = "❓ Справка и принципы работы (v" + Program.VersionName + ")";
            lblHelpTitle.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            lblHelpTitle.ForeColor = Color.White;
            lblHelpTitle.Location = new Point(10, 8);
            lblHelpTitle.AutoSize = true;

            Label lblHelpBody = new Label();
            lblHelpBody.Text =
                "• Wintun (ewwo-tun): полный TCP и UDP туннель (Discord Voice, Telegram Calls, WebRTC, proxy UDP relay).\n" +
                "• Zero-Lag Desync: локальная десинхронизация TCP/TLS для YouTube 4K (YouTube QUIC идёт через TCP TLS).\n" +
                "• Smart Auto-Detect & Auto SmartDNS: фоновое определение Geo/Anti-Bot, лесенка (Direct → Desync → SmartDNS → Зарубежный шлюз) и автоподбор быстрейшего DoH/SmartDNS.\n" +
                "• Приоритет стран: Германия, Нидерланды, Франция, Швеция, США, Великобритания, Австрия, Польша, Япония, Финляндия + глобальный резерв стран мира (кроме Россия, Беларусь, Китай, Иран, КНДР).\n" +
                "• RU сегмент: банки и госуслуги работают напрямую.";
            lblHelpBody.Font = new Font("Segoe UI", 7.5f);
            lblHelpBody.ForeColor = clrTextSecondary;
            lblHelpBody.Location = new Point(10, 28);
            lblHelpBody.Size = new Size(cardW - 20, 208);

            cardHelp.Controls.Add(lblHelpTitle);
            cardHelp.Controls.Add(lblHelpBody);
            pnlSettingsContent.Controls.Add(cardHelp);
            yPos += 252;

            // Card 6: Calibration
            Panel cardCalibrate = new Panel();
            cardCalibrate.Location = new Point(10, yPos);
            cardCalibrate.Size = new Size(cardW, 80);
            cardCalibrate.BackColor = clrCard;
            cardCalibrate.BorderStyle = BorderStyle.FixedSingle;

            Label lblCalTitle = new Label();
            lblCalTitle.Text = "⚡ Сброс DNS и калибровка сети";
            lblCalTitle.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            lblCalTitle.ForeColor = Color.White;
            lblCalTitle.Location = new Point(10, 8);
            lblCalTitle.AutoSize = true;

            btnCalibrateInSettings = new Button();
            btnCalibrateInSettings.Text = "⚡ Выполнить сброс DNS и калибровку";
            btnCalibrateInSettings.Location = new Point(10, 34);
            btnCalibrateInSettings.Size = new Size(cardW - 20, 32);
            btnCalibrateInSettings.FlatStyle = FlatStyle.Flat;
            btnCalibrateInSettings.FlatAppearance.BorderColor = clrAccent;
            btnCalibrateInSettings.BackColor = Color.FromArgb(20, 45, 75);
            btnCalibrateInSettings.ForeColor = Color.FromArgb(147, 197, 253);
            btnCalibrateInSettings.Font = new Font("Segoe UI", 8f, FontStyle.Bold);
            btnCalibrateInSettings.Cursor = Cursors.Hand;
            btnCalibrateInSettings.Click += delegate
            {
                RunCalibration();
            };

            cardCalibrate.Controls.Add(lblCalTitle);
            cardCalibrate.Controls.Add(btnCalibrateInSettings);
            pnlSettingsContent.Controls.Add(cardCalibrate);
            yPos += 88;

            totalContentHeight = yPos + 12;
            pnlSettingsContent.Size = new Size(330, totalContentHeight);

            pnlSettings.Controls.Add(pnlSettingsScroll);
            pnlSettings.Controls.Add(pnlScrollTrack);
            pnlSettings.Controls.Add(pnlSettingsTop);
            pnlSettingsTop.SendToBack();
            pnlScrollTrack.SendToBack();
            pnlSettingsScroll.BringToFront();

            AttachWheelScroll(pnlSettingsContent);
        }

        private void ScrollSettingsTo(int targetY)
        {
            if (pnlSettingsScroll != null && pnlSettingsContent != null)
            {
                int viewH = pnlSettingsScroll.ClientSize.Height;
                int maxScroll = Math.Max(0, totalContentHeight - viewH);
                currentScrollY = Math.Max(0, Math.Min(maxScroll, targetY));
                pnlSettingsContent.Top = -currentScrollY;
                UpdateCustomThumbPosition();
            }
        }

        private void AttachWheelScroll(Control parent)
        {
            if (parent == null) return;
            parent.MouseWheel += delegate(object s, MouseEventArgs e)
            {
                ScrollSettingsTo(currentScrollY - ((e.Delta > 0) ? 55 : -55));
            };
            foreach (Control ctl in parent.Controls)
            {
                if (!(ctl is TextBox) && !(ctl is ListView) && !(ctl is ComboBox))
                {
                    AttachWheelScroll(ctl);
                }
            }
        }

        private void UpdateCustomThumbPosition()
        {
            try
            {
                if (pnlScrollTrack == null || pnlScrollThumb == null || pnlSettingsScroll == null || isDraggingThumb)
                {
                    return;
                }
                int trackH = pnlScrollTrack.Height;
                int viewH = pnlSettingsScroll.ClientSize.Height;
                int maxScroll = totalContentHeight - viewH;
                if (maxScroll <= 0 || trackH <= 20)
                {
                    pnlScrollThumb.Visible = false;
                    return;
                }
                pnlScrollThumb.Visible = true;
                int thumbH = (int)((float)viewH / (float)totalContentHeight * (float)trackH);
                pnlScrollThumb.Height = Math.Max(35, Math.Min(trackH - 10, thumbH));
                int maxTop = trackH - pnlScrollThumb.Height - 4;
                if (maxTop < 2) maxTop = 2;
                float ratio = (float)currentScrollY / (float)maxScroll;
                if (ratio < 0f) ratio = 0f;
                if (ratio > 1f) ratio = 1f;
                pnlScrollThumb.Top = 2 + (int)(ratio * (float)(maxTop - 2));
            }
            catch
            {
            }
        }
    }
}
