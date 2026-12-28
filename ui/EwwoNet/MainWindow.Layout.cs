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
        private void InitializeComponent()
        {
            SuspendLayout();
            Text = "EwwoNet v" + Program.VersionName;
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            BackColor = clrBg;
            ForeColor = clrTextPrimary;
            Font = new Font("Segoe UI", 9f, FontStyle.Regular);
            DoubleBuffered = true;
            Padding = new Padding(1);
            SetStyle(ControlStyles.UserPaint | ControlStyles.ResizeRedraw | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);

            try
            {
                string icoFile = Path.Combine(appDir, "EwwoNet.ico");
                if (File.Exists(icoFile))
                {
                    Icon = new Icon(icoFile);
                }
            }
            catch
            {
            }

            int formW = 340;
#pragma warning disable 429
            int formH = ShowSettingsUI ? 140 : 132;
#pragma warning restore 429
            int screenW = Screen.PrimaryScreen.WorkingArea.Width;
            int screenH = Screen.PrimaryScreen.WorkingArea.Height;
            ClientSize = new Size(formW, formH);

            string statePath = Path.Combine(appDir, "window_state.json");
            bool restoredPos = false;
            if (File.Exists(statePath))
            {
                try
                {
                    string raw = File.ReadAllText(statePath, Encoding.UTF8);
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> state = js.Deserialize<Dictionary<string, object>>(raw);
                    if (state != null && state.ContainsKey("x") && state.ContainsKey("y"))
                    {
                        int savedX = Convert.ToInt32(state["x"]);
                        int savedY = Convert.ToInt32(state["y"]);
                        if (IsLocationVisibleOnAnyScreen(savedX, savedY, formW, formH))
                        {
                            Location = new Point(savedX, savedY);
                            restoredPos = true;
                        }
                    }
                }
                catch
                {
                }
            }
            if (!restoredPos)
            {
                int defX = screenW - formW - 20;
                int defY = (screenH - formH) / 2;
                if (defY < 10) defY = 10;
                Location = new Point(defX, defY);
            }

            pnlHeader = new Panel();
            pnlHeader.Dock = DockStyle.Top;
            pnlHeader.Height = 46;
            pnlHeader.BackColor = clrBg;
            pnlHeader.Padding = new Padding(12, 6, 8, 4);
            pnlHeader.Paint += delegate(object s, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.None;
                e.Graphics.PixelOffsetMode = PixelOffsetMode.None;
                using (Pen pen = new Pen(Color.White, 1f))
                {
                    e.Graphics.DrawLine(pen, 0, 0, pnlHeader.Width - 1, 0);
                    e.Graphics.DrawLine(pen, 0, 0, 0, pnlHeader.Height - 1);
                    e.Graphics.DrawLine(pen, pnlHeader.Width - 1, 0, pnlHeader.Width - 1, pnlHeader.Height - 1);
                }
            };

            lblLogo = new Label();
            lblLogo.Text = "EWWONET";
            lblLogo.Font = new Font("Segoe UI", 12f, FontStyle.Bold);
            lblLogo.ForeColor = Color.White;
            lblLogo.Location = new Point(12, 4);
            lblLogo.AutoSize = true;

            lblVersion = new Label();
            lblVersion.Text = "v" + Program.VersionName;
            lblVersion.Font = new Font("Segoe UI", 7.5f, FontStyle.Bold);
            lblVersion.ForeColor = Color.FromArgb(56, 189, 248);
            lblVersion.Location = new Point(13, 26);
            lblVersion.AutoSize = true;
            lblVersion.Cursor = Cursors.Hand;
            lblVersion.Click += delegate
            {
                TriggerAppUpdateCheck();
            };

            int toggleW = 120;
            int toggleX = formW - toggleW - 58;
            btnMasterToggle = new Button();
            if (isMasterActive)
            {
                btnMasterToggle.Text = "🟢 ВКЛЮЧЕНО";
                btnMasterToggle.BackColor = clrGreenBg;
                btnMasterToggle.ForeColor = clrGreen;
                btnMasterToggle.FlatAppearance.BorderColor = clrGreen;
            }
            else
            {
                btnMasterToggle.Text = "⚪ ВЫКЛЮЧЕНО";
                btnMasterToggle.BackColor = Color.FromArgb(32, 38, 48);
                btnMasterToggle.ForeColor = clrTextSecondary;
                btnMasterToggle.FlatAppearance.BorderColor = clrBorder;
            }
            btnMasterToggle.Location = new Point(toggleX, 8);
            btnMasterToggle.Size = new Size(toggleW, 30);
            btnMasterToggle.FlatStyle = FlatStyle.Flat;
            btnMasterToggle.FlatAppearance.BorderSize = 2;
            btnMasterToggle.Font = new Font("Segoe UI", 7f, FontStyle.Bold);
            btnMasterToggle.Cursor = Cursors.Hand;
            btnMasterToggle.Click += delegate
            {
                ToggleMasterSwitch();
            };

            btnMin = new Button();
            btnMin.Text = "—";
            btnMin.Size = new Size(20, 20);
            btnMin.Location = new Point(formW - 50, 13);
            btnMin.FlatStyle = FlatStyle.Flat;
            btnMin.FlatAppearance.BorderSize = 0;
            btnMin.BackColor = Color.Transparent;
            btnMin.ForeColor = clrTextSecondary;
            btnMin.Font = new Font("Segoe UI", 8.5f, FontStyle.Bold);
            btnMin.Cursor = Cursors.Hand;
            btnMin.Click += delegate
            {
                WindowState = FormWindowState.Minimized;
            };

            btnClose = new Button();
            btnClose.Text = "✕";
            btnClose.Size = new Size(20, 20);
            btnClose.Location = new Point(formW - 26, 13);
            btnClose.FlatStyle = FlatStyle.Flat;
            btnClose.FlatAppearance.BorderSize = 0;
            btnClose.BackColor = Color.Transparent;
            btnClose.ForeColor = clrTextSecondary;
            btnClose.Font = new Font("Segoe UI", 8.5f, FontStyle.Bold);
            btnClose.Cursor = Cursors.Hand;
            btnClose.Click += delegate
            {
                Hide();
                SaveWindowStateAsync();
            };

            pnlHeader.Controls.Add(lblLogo);
            pnlHeader.Controls.Add(lblVersion);
            pnlHeader.Controls.Add(btnMasterToggle);
            pnlHeader.Controls.Add(btnMin);
            pnlHeader.Controls.Add(btnClose);

            pnlTelemetry = new Panel();
            pnlTelemetry.Location = new Point(10, 50);
            pnlTelemetry.Size = new Size(formW - 20, 58);
            pnlTelemetry.BackColor = clrCard;
            pnlTelemetry.BorderStyle = BorderStyle.FixedSingle;
#pragma warning disable 162, 429
            pnlTelemetry.Cursor = ShowSettingsUI ? Cursors.Hand : Cursors.Default;

            lblCardTitle = new Label();
            lblCardTitle.Text = "⚙️ Настройка программы...";
            lblCardTitle.Font = new Font("Segoe UI", 10.5f, FontStyle.Bold);
            lblCardTitle.ForeColor = Color.White;
            lblCardTitle.Location = new Point(12, 8);
            lblCardTitle.Size = new Size(formW - 44, 22);
            lblCardTitle.AutoEllipsis = true;

            lblCardDesc = new Label();
            lblCardDesc.Text = "Инициализация узлов связи и калибровка параметров...";
            lblCardDesc.Font = new Font("Segoe UI", 8.25f);
            lblCardDesc.ForeColor = clrGreen;
            lblCardDesc.Location = new Point(12, 32);
            lblCardDesc.Size = new Size(formW - 44, 18);
            lblCardDesc.AutoEllipsis = true;

            EventHandler openSettingsHandler = delegate
            {
                ToggleSettingsView();
            };
            if (ShowSettingsUI)
            {
                pnlTelemetry.Click += openSettingsHandler;
                lblCardTitle.Click += openSettingsHandler;
                lblCardDesc.Click += openSettingsHandler;
            }
            pnlTelemetry.Controls.Add(lblCardTitle);
            pnlTelemetry.Controls.Add(lblCardDesc);

            pnlTelemetry.Visible = false;

            pnlReadinessBar = new Panel();
            pnlReadinessBar.Location = new Point(10, 54);
            pnlReadinessBar.Size = new Size(formW - 20, 26);
            pnlReadinessBar.BackColor = clrBg;

            int pillGap = 4;
            int pillBrowserW = 104;
            int pillAIW = 82;
            int pillAGW = pnlReadinessBar.Width - pillBrowserW - pillAIW - pillGap * 2;
            Font fPill = TrackFont(new Font("Segoe UI", 7.5f, FontStyle.Bold));

            lblReadyBrowser = new PillLabel();
            lblReadyBrowser.Location = new Point(0, 0);
            lblReadyBrowser.Size = new Size(pillBrowserW, 26);
            lblReadyBrowser.Font = fPill;
            lblReadyBrowser.Cursor = ShowSettingsUI ? Cursors.Hand : Cursors.Default;
            if (ShowSettingsUI) lblReadyBrowser.Click += openSettingsHandler;

            lblReadyAI = new PillLabel();
            lblReadyAI.Location = new Point(pillBrowserW + pillGap, 0);
            lblReadyAI.Size = new Size(pillAIW, 26);
            lblReadyAI.Font = fPill;
            lblReadyAI.Cursor = ShowSettingsUI ? Cursors.Hand : Cursors.Default;
            if (ShowSettingsUI) lblReadyAI.Click += openSettingsHandler;

            lblReadyAG = new PillLabel();
            lblReadyAG.Location = new Point(pillBrowserW + pillAIW + pillGap * 2, 0);
            lblReadyAG.Size = new Size(pillAGW, 26);
            lblReadyAG.Font = fPill;
            lblReadyAG.Cursor = ShowSettingsUI ? Cursors.Hand : Cursors.Default;
            if (ShowSettingsUI) lblReadyAG.Click += openSettingsHandler;

            pnlReadinessBar.Controls.Add(lblReadyBrowser);
            pnlReadinessBar.Controls.Add(lblReadyAI);
            pnlReadinessBar.Controls.Add(lblReadyAG);
            ApplyInitialReadinessPills(isMasterActive);

            btnOpenSettings = new Button();
            btnOpenSettings.Text = "⚙️ Настройки программы и локация";
            btnOpenSettings.Location = new Point(10, 88);
            btnOpenSettings.Size = new Size(formW - 20, 32);
            btnOpenSettings.FlatStyle = FlatStyle.Flat;
            btnOpenSettings.FlatAppearance.BorderColor = clrAccent;
            btnOpenSettings.BackColor = Color.FromArgb(20, 35, 60);
            btnOpenSettings.ForeColor = Color.FromArgb(147, 197, 253);
            btnOpenSettings.Font = new Font("Segoe UI", 8.5f, FontStyle.Bold);
            btnOpenSettings.Cursor = Cursors.Hand;
            btnOpenSettings.Visible = ShowSettingsUI;
            btnOpenSettings.Click += delegate
            {
                ToggleSettingsView();
            };

            btnAbout = new Button();
            btnAbout.Text = "🌐 О программе";
            btnAbout.Location = new Point(10, 88);
            btnAbout.Size = new Size(118, 32);
            btnAbout.FlatStyle = FlatStyle.Flat;
            btnAbout.FlatAppearance.BorderSize = 1;
            btnAbout.FlatAppearance.BorderColor = Color.FromArgb(56, 189, 248);
            btnAbout.FlatAppearance.MouseOverBackColor = Color.FromArgb(26, 48, 82);
            btnAbout.FlatAppearance.MouseDownBackColor = Color.FromArgb(18, 32, 56);
            btnAbout.BackColor = Color.FromArgb(18, 34, 58);
            btnAbout.ForeColor = Color.FromArgb(186, 230, 253);
            btnAbout.Font = TrackFont(new Font("Segoe UI", 8.0f, FontStyle.Bold));
            btnAbout.Cursor = Cursors.Hand;
            btnAbout.Visible = !ShowSettingsUI;
            btnAbout.Click += delegate
            {
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo(Program.SiteUrl);
                    psi.UseShellExecute = true;
                    using (Process p = Process.Start(psi)) { }
                }
                catch
                {
                }
            };

            btnDonate = new Button();
            btnDonate.Text = "💙 Поблагодарить";
            btnDonate.Location = new Point(134, 88);
            btnDonate.Size = new Size(formW - 144, 32);
            btnDonate.FlatStyle = FlatStyle.Flat;
            btnDonate.FlatAppearance.BorderSize = 1;
            btnDonate.FlatAppearance.BorderColor = Color.FromArgb(56, 189, 248);
            btnDonate.FlatAppearance.MouseOverBackColor = Color.FromArgb(26, 48, 82);
            btnDonate.FlatAppearance.MouseDownBackColor = Color.FromArgb(18, 32, 56);
            btnDonate.BackColor = Color.FromArgb(18, 34, 58);
            btnDonate.ForeColor = Color.FromArgb(186, 230, 253);
            btnDonate.Font = TrackFont(new Font("Segoe UI", 8.5f, FontStyle.Bold));
            btnDonate.Cursor = Cursors.Hand;
            btnDonate.Visible = !ShowSettingsUI;
            btnDonate.Click += delegate
            {
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo(Program.DonateUrl);
                    psi.UseShellExecute = true;
                    using (Process p = Process.Start(psi)) { }
                }
                catch
                {
                }
            };

            appToolTip = new ToolTip();
            appToolTip.InitialDelay = 250;
            appToolTip.ReshowDelay = 100;
            appToolTip.AutoPopDelay = 7000;
            appToolTip.SetToolTip(lblVersion, "Нажмите, чтобы проверить обновления");

            btnAppUpdate = new Button();
            btnAppUpdate.Text = "⬇ Обновить";
            btnAppUpdate.Location = new Point(10, 126);
            btnAppUpdate.Size = new Size(formW - 20, 30);
            btnAppUpdate.FlatStyle = FlatStyle.Flat;
            btnAppUpdate.FlatAppearance.BorderSize = 1;
            btnAppUpdate.FlatAppearance.BorderColor = Color.FromArgb(56, 189, 248);
            btnAppUpdate.FlatAppearance.MouseOverBackColor = Color.FromArgb(18, 76, 96);
            btnAppUpdate.FlatAppearance.MouseDownBackColor = Color.FromArgb(10, 42, 54);
            btnAppUpdate.BackColor = Color.FromArgb(12, 54, 68);
            btnAppUpdate.ForeColor = Color.FromArgb(103, 232, 249);
            btnAppUpdate.Font = TrackFont(new Font("Segoe UI", 8.0f, FontStyle.Bold));
            btnAppUpdate.Cursor = Cursors.Hand;
            btnAppUpdate.Visible = false;
            btnAppUpdate.Click += delegate
            {
                OnAppUpdateButtonClick();
            };
#pragma warning restore 162, 429

            pnlFooter = new Panel();
            pnlFooter.Dock = DockStyle.Bottom;
            pnlFooter.Height = 26;
            pnlFooter.BackColor = clrBg;
            pnlFooter.Visible = false;
            pnlFooter.Paint += delegate(object s, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.None;
                e.Graphics.PixelOffsetMode = PixelOffsetMode.None;
                using (Pen pen = new Pen(Color.White, 1f))
                {
                    e.Graphics.DrawLine(pen, 0, pnlFooter.Height - 1, pnlFooter.Width - 1, pnlFooter.Height - 1);
                    e.Graphics.DrawLine(pen, 0, 0, 0, pnlFooter.Height - 1);
                    e.Graphics.DrawLine(pen, pnlFooter.Width - 1, 0, pnlFooter.Width - 1, pnlFooter.Height - 1);
                }
            };

            lblFooterStatus = new Label();
            lblFooterStatus.Text = "";
            lblFooterStatus.Font = new Font("Segoe UI", 8f);
            lblFooterStatus.ForeColor = clrGold;
            lblFooterStatus.AutoSize = true;
            lblFooterStatus.Location = new Point(14, 5);
            lblFooterStatus.Visible = false;
            lblFooterStatus.VisibleChanged += delegate
            {
                if (pnlFooter != null && !pnlFooter.IsDisposed)
                {
                    pnlFooter.Visible = lblFooterStatus.Visible;
                }
            };

            pnlFooter.Controls.Add(lblFooterStatus);

            SetupSettingsPanel(formW);

            Controls.Add(pnlSettings);
            Controls.Add(btnOpenSettings);
            Controls.Add(btnAppUpdate);
            Controls.Add(btnAbout);
            Controls.Add(btnDonate);
            Controls.Add(pnlReadinessBar);
            Controls.Add(pnlHeader);
            Controls.Add(pnlFooter);
            ResumeLayout(false);

            SetupDragHandlers();

            FormClosing += delegate(object s, FormClosingEventArgs e)
            {
                if (e.CloseReason == CloseReason.UserClosing)
                {
                    e.Cancel = true;
                    Hide();
                    SaveWindowStateAsync();
                    return;
                }
                SaveWindowState();
            };
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            e.Graphics.SmoothingMode = SmoothingMode.None;
            e.Graphics.PixelOffsetMode = PixelOffsetMode.None;
            using (Pen pen = new Pen(Color.White, 1f))
            {
                e.Graphics.DrawRectangle(pen, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
            }
        }

        private void ToggleSettingsView()
        {
#pragma warning disable 162, 429
            if (!ShowSettingsUI) return;
            if (pnlSettings == null) return;
            int compactH = ShowSettingsUI ? 140 : (appUpdateVisible ? 166 : 132);
            try
            {
                if (!pnlSettings.Visible)
                {
                    int targetH = 450;
                    Rectangle wa = Screen.FromControl(this).WorkingArea;
                    if (Top + targetH > wa.Bottom)
                    {
                        Top = Math.Max(wa.Top, wa.Bottom - targetH - 10);
                    }
                    ClientSize = new Size(340, targetH);
                    if (pnlTelemetry != null) pnlTelemetry.Visible = false;
                    if (pnlReadinessBar != null) pnlReadinessBar.Visible = false;
                    if (btnOpenSettings != null) btnOpenSettings.Visible = false;
                    if (btnAppUpdate != null) btnAppUpdate.Visible = false;
                    if (btnAbout != null) btnAbout.Visible = false;
                    if (btnDonate != null) btnDonate.Visible = false;
                    pnlSettings.Visible = true;
                    pnlSettings.BringToFront();
                    pnlHeader.SendToBack();
                    pnlFooter.SendToBack();
                    ScrollSettingsTo(0);
                    Invalidate();
                    LoadSettingsAsync();
                    LoadCustomProxiesAsync();
                    LoadDirectAppsAsync();
                    LoadTopCountriesAsync();
                }
                else
                {
                    pnlSettings.Visible = false;
                    if (pnlTelemetry != null) pnlTelemetry.Visible = false;
                    if (pnlReadinessBar != null) pnlReadinessBar.Visible = true;
                    if (btnOpenSettings != null) btnOpenSettings.Visible = ShowSettingsUI;
                    if (btnAppUpdate != null) btnAppUpdate.Visible = !ShowSettingsUI && appUpdateVisible;
                    if (btnAbout != null) btnAbout.Visible = !ShowSettingsUI;
                    if (btnDonate != null) btnDonate.Visible = !ShowSettingsUI;
                    ClientSize = new Size(340, compactH);
                    Invalidate();
                }
            }
            catch
            {
                pnlSettings.Visible = !pnlSettings.Visible;
                bool open = pnlSettings.Visible;
                if (pnlTelemetry != null) pnlTelemetry.Visible = false;
                if (pnlReadinessBar != null) pnlReadinessBar.Visible = !open;
                if (btnOpenSettings != null) btnOpenSettings.Visible = !open && ShowSettingsUI;
                if (btnAppUpdate != null) btnAppUpdate.Visible = !open && !ShowSettingsUI && appUpdateVisible;
                if (btnAbout != null) btnAbout.Visible = !open && !ShowSettingsUI;
                if (btnDonate != null) btnDonate.Visible = !open && !ShowSettingsUI;
                ClientSize = new Size(340, open ? 450 : compactH);
                Invalidate();
            }
#pragma warning restore 162, 429
        }

        private void ApplyCustomStyles()
        {
            Region = null;
        }

        private void ApplyDarkListViewTheme(ListView lv)
        {
            if (lv == null) return;
            lv.OwnerDraw = true;
            Action disableHeaderUxTheme = delegate
            {
                try
                {
                    IntPtr hdr = SendMessagePtr(lv.Handle, LVM_GETHEADER, IntPtr.Zero, IntPtr.Zero);
                    if (hdr != IntPtr.Zero)
                    {
                        SetWindowTheme(hdr, "", "");
                    }
                }
                catch { }
            };
            if (lv.IsHandleCreated)
            {
                disableHeaderUxTheme();
            }
            else
            {
                lv.HandleCreated += delegate { disableHeaderUxTheme(); };
            }

            lv.DrawColumnHeader += delegate(object s, DrawListViewColumnHeaderEventArgs e)
            {
                try
                {
                    e.DrawDefault = false;
                    using (SolidBrush bg = new SolidBrush(Color.FromArgb(20, 24, 33)))
                    using (Pen borderPen = new Pen(Color.FromArgb(45, 55, 72)))
                    using (SolidBrush fg = new SolidBrush(Color.FromArgb(203, 213, 225)))
                    using (StringFormat fmt = new StringFormat { LineAlignment = StringAlignment.Center, Alignment = StringAlignment.Near })
                    {
                        e.Graphics.FillRectangle(bg, e.Bounds);
                        e.Graphics.DrawLine(borderPen, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
                        e.Graphics.DrawLine(borderPen, e.Bounds.Right - 1, e.Bounds.Top + 2, e.Bounds.Right - 1, e.Bounds.Bottom - 2);
                        if (e.Bounds.Width > 12)
                        {
                            Rectangle rect = new Rectangle(e.Bounds.Left + 8, e.Bounds.Top, e.Bounds.Width - 12, e.Bounds.Height);
                            using (Font f = new Font("Segoe UI", 8.5f, FontStyle.Bold))
                            {
                                string text = (e.Header != null && !string.IsNullOrEmpty(e.Header.Text)) ? e.Header.Text : "";
                                if (!string.IsNullOrEmpty(text))
                                {
                                    e.Graphics.DrawString(text, f, fg, rect, fmt);
                                }
                            }
                        }
                    }
                }
                catch { }
            };
            lv.DrawItem += delegate(object s, DrawListViewItemEventArgs e) { e.DrawDefault = true; };
            lv.DrawSubItem += delegate(object s, DrawListViewSubItemEventArgs e) { e.DrawDefault = true; };
        }
    }
}
