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
        private class DragTransparentHook : NativeWindow
        {
            private const int WM_NCHITTEST = 0x0084;
            private static readonly IntPtr HTTRANSPARENT = new IntPtr(-1);
            private readonly Control target;

            public DragTransparentHook(Control ctl)
            {
                target = ctl;
                if (target.IsHandleCreated)
                {
                    AssignHandle(target.Handle);
                }
                target.HandleCreated += OnHandleCreated;
                target.HandleDestroyed += OnHandleDestroyed;
            }

            private void OnHandleCreated(object sender, EventArgs e)
            {
                if (Handle == IntPtr.Zero)
                {
                    AssignHandle(target.Handle);
                }
            }

            private void OnHandleDestroyed(object sender, EventArgs e)
            {
                ReleaseHandle();
            }

            protected override void WndProc(ref Message m)
            {
                if (m.Msg == WM_NCHITTEST)
                {
                    m.Result = HTTRANSPARENT;
                    return;
                }
                base.WndProc(ref m);
            }
        }

        private const int LVM_GETHEADER = 4127;
        private const int WM_NCHITTEST = 0x0084;
        private const int HTCLIENT = 1;
        private const int HTCAPTION = 2;
        private const int WM_ENTERSIZEMOVE = 561;
        private const int WM_EXITSIZEMOVE = 562;

        private string appDir;
        private int apiPort = 9099;
        private System.Windows.Forms.Timer refreshTimer;
        private int timerTickCount = 0;

        private Color clrBg = Color.FromArgb(16, 18, 22);
        private Color clrCard = Color.FromArgb(24, 28, 36);
        private Color clrBorder = Color.FromArgb(48, 56, 70);
        private Color clrTextPrimary = Color.FromArgb(245, 248, 252);
        private Color clrTextSecondary = Color.FromArgb(145, 155, 172);
        private Color clrAccent = Color.FromArgb(37, 99, 235);
        private Color clrGreen = Color.FromArgb(16, 185, 129);
        private Color clrGreenBg = Color.FromArgb(16, 50, 35);
        private Color clrGold = Color.FromArgb(245, 158, 11);

        private Panel pnlHeader;
        private Label lblLogo;
        private Label lblVersion;
        private Button btnMasterToggle;
        private Button btnMin;
        private Button btnClose;

        private volatile bool isWindowMoving = false;
        private readonly List<DragTransparentHook> dragHooks = new List<DragTransparentHook>();

        private Panel pnlScrollTrack;
        private Panel pnlScrollThumb;
        private bool isDraggingThumb = false;
        private int dragStartY = 0;
        private int thumbStartY = 0;

        private Panel pnlTelemetry;
        private Label lblCardTitle;
        private Label lblCardDesc;
        private Panel pnlReadinessBar;
        private PillLabel lblReadyBrowser;
        private PillLabel lblReadyAI;
        private PillLabel lblReadyAG;
        private const bool ShowSettingsUI = false;
        private Button btnOpenSettings;
        private Button btnAbout;
        private Button btnDonate;
        private Button btnAppUpdate;
        private ToolTip appToolTip;
        private bool appUpdateVisible = false;
        private bool appUpdateReady = false;
        private string appUpdateVersion = "";
        private volatile bool appUpdateInstallingLocal = false;
        private int appUpdateCheckInFlight = 0;

        private sealed class PillLabel : Label
        {
            private Color pillBg = Color.FromArgb(24, 28, 36);
            private Color pillBorder = Color.FromArgb(48, 56, 70);

            public PillLabel()
            {
                SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
                BackColor = Color.Transparent;
                AutoSize = false;
                UseMnemonic = false;
                TextAlign = ContentAlignment.MiddleCenter;
                Padding = new Padding(0);
                Cursor = Cursors.Hand;
            }

            public void SetPillColors(Color bgColor, Color borderColor, Color textColor)
            {
                bool changed = (pillBg != bgColor || pillBorder != borderColor || ForeColor != textColor);
                pillBg = bgColor;
                pillBorder = borderColor;
                ForeColor = textColor;
                if (changed)
                {
                    Invalidate();
                }
            }

            protected override void OnPaintBackground(PaintEventArgs pevent)
            {
                base.OnPaintBackground(pevent);
                if (Width <= 2 || Height <= 2) return;
                try
                {
                    Graphics g = pevent.Graphics;
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    Rectangle rect = new Rectangle(0, 0, Width - 1, Height - 1);
                    using (GraphicsPath path = CreateRoundedRectPath(rect, 5))
                    using (SolidBrush bg = new SolidBrush(pillBg))
                    using (Pen border = new Pen(pillBorder, 1f))
                    {
                        g.FillPath(bg, path);
                        g.DrawPath(border, path);
                    }
                }
                catch
                {
                }
            }

            private static GraphicsPath CreateRoundedRectPath(Rectangle bounds, int radius)
            {
                int d = radius * 2;
                GraphicsPath path = new GraphicsPath();
                path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
                path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
                path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
                path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
                path.CloseFigure();
                return path;
            }
        }

        private Panel pnlSettings;
        private Panel pnlSettingsTop;
        private Label lblSettingsTitle;
        private Panel pnlSettingsScroll;
        private Panel pnlSettingsContent;
        private int currentScrollY = 0;
        private int totalContentHeight = 820;

        private ComboBox cbCountrySelect;
        private CheckBox chkAutoStart;
        private CheckBox chkYouTubeDesync;
        private CheckBox chkDiscordDesync;
        private CheckBox chkAIRouting;
        private CheckBox chkStrictOverseas;
        private CheckBox chkTunMode;
        private CheckBox chkProxyBrowsers;
        private CheckBox chkProxyApps;
        private CheckBox chkSmartAutoDetect;
        private CheckBox chkAutoSmartDNS;
        private CheckBox chkAutoTakeover;
        private Label lblAntigravityStatus;
        private Button btnCleanConflicts;
        private Button btnCalibrateInSettings;

        private TextBox txtNewProxy;
        private Button btnAddCustomProxy;
        private Button btnRemoveCustomProxy;
        private ListView lvCustomProxies;

        private Button btnAddApp;
        private Button btnRemoveApp;
        private ListView lvApps;

        private Panel pnlFooter;
        private Label lblFooterStatus;

        private bool isMasterActive = false;
        private bool isWarmupDone = false;
        private bool isAntigravityRestartRequired = false;
        private bool wasReadyBrowser = false;
        private bool wasReadyAI = false;
        private bool wasReadyAG = false;
        private int unhealthyBrowserTicks = 0;
        private int unhealthyAITicks = 0;
        private int unhealthyAGTicks = 0;
        private int telemetryPollInFlight = 0;
        private bool isUpdatingCountryCombo = false;
        private bool isUpdatingSettingsUI = false;
        private DateTime lastToggleTime = DateTime.MinValue;
        private DateTime lastCountrySelectTime = DateTime.MinValue;
        private DateTime lastSettingsToggleTime = DateTime.MinValue;
        private readonly object configFileLock = new object();
        private readonly object stateFileLock = new object();
        private readonly List<Font> ownedFonts = new List<Font>();

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.Style |= 33554432; // WS_CLIPCHILDREN
                return cp;
            }
        }

        [DllImport("dnsapi.dll")]
        public static extern int DnsFlushResolverCache();

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int SetWindowTheme(IntPtr hWnd, string pszSubAppName, string pszSubIdList);

        [DllImport("user32.dll", EntryPoint = "SendMessage")]
        private static extern IntPtr SendMessagePtr(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        public MainWindow(string directory)
        {
            appDir = directory;
            isMasterActive = true;
            apiPort = Program.LoadDashboardPortFromConfig(appDir);
            try
            {
                Dictionary<string, object> cfg = ReadLocalConfig();
                if (cfg != null)
                {
                    object val;
                    if (cfg.TryGetValue("master_enabled", out val) && val is bool)
                    {
                        isMasterActive = (bool)val;
                    }
                }
            }
            catch
            {
                isMasterActive = true;
            }

            InitializeComponent();
            ApplyCustomStyles();
            SetupTimer();
            LoadInitialDataAsync();
        }

        private Font TrackFont(Font font)
        {
            if (font != null)
            {
                ownedFonts.Add(font);
            }
            return font;
        }

        private void SafeBeginInvoke(Action action)
        {
            if (action == null || IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke(action);
            }
            catch (ObjectDisposedException)
            {
            }
            catch (InvalidOperationException)
            {
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                try
                {
                    if (refreshTimer != null)
                    {
                        refreshTimer.Stop();
                        refreshTimer.Dispose();
                        refreshTimer = null;
                    }
                }
                catch { }
                try
                {
                    if (appToolTip != null)
                    {
                        appToolTip.Dispose();
                        appToolTip = null;
                    }
                }
                catch { }
                try
                {
                    if (Icon != null)
                    {
                        Icon.Dispose();
                    }
                }
                catch { }
            }

            base.Dispose(disposing);

            if (disposing)
            {
                foreach (Font f in ownedFonts)
                {
                    try
                    {
                        if (f != null) f.Dispose();
                    }
                    catch { }
                }
                ownedFonts.Clear();
            }
        }

        private void AttachDrag(Control ctl)
        {
            if (ctl == null) return;
            dragHooks.Add(new DragTransparentHook(ctl));
        }

        private void SetupDragHandlers()
        {
            AttachDrag(pnlHeader);
            AttachDrag(lblLogo);
            AttachDrag(pnlFooter);
            AttachDrag(lblFooterStatus);
            AttachDrag(pnlSettingsTop);
            AttachDrag(lblSettingsTitle);
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_ENTERSIZEMOVE)
            {
                isWindowMoving = true;
                if (refreshTimer != null) refreshTimer.Stop();
            }
            else if (m.Msg == WM_EXITSIZEMOVE)
            {
                isWindowMoving = false;
                SaveWindowStateAsync();
                if (refreshTimer != null) refreshTimer.Start();
            }
            else if (m.Msg == WM_NCHITTEST)
            {
                base.WndProc(ref m);
                if (m.Result == (IntPtr)HTCLIENT)
                {
                    m.Result = (IntPtr)HTCAPTION;
                }
                return;
            }
            base.WndProc(ref m);
        }

        private Dictionary<string, object> ReadLocalConfig()
        {
            string path = Path.Combine(appDir, "ewwonet_config.json");
            if (!File.Exists(path)) return null;
            string raw = File.ReadAllText(path, Encoding.UTF8);
            JavaScriptSerializer js = new JavaScriptSerializer();
            return js.Deserialize<Dictionary<string, object>>(raw);
        }

        private void UpdateLocalConfigParamAtomic(string paramName, object val)
        {
            lock (configFileLock)
            {
                Mutex fileMutex = null;
                bool acquired = false;
                try
                {
                    fileMutex = new Mutex(false, "Local\\EwwoNet_Config_Write_Mutex");
                    try { acquired = fileMutex.WaitOne(1500); } catch (AbandonedMutexException) { acquired = true; }

                    string configPath = Path.Combine(appDir, "ewwonet_config.json");
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> cfg = null;

                    if (File.Exists(configPath))
                    {
                        try
                        {
                            string raw = File.ReadAllText(configPath, Encoding.UTF8);
                            cfg = js.Deserialize<Dictionary<string, object>>(raw);
                        }
                        catch
                        {
                            cfg = null;
                        }
                    }

                    if (cfg == null)
                    {
                        cfg = new Dictionary<string, object>();
                    }

                    cfg[paramName] = val;
                    string jsonOut = js.Serialize(cfg);
                    string tmpPath = configPath + ".tmp." + Process.GetCurrentProcess().Id;
                    File.WriteAllText(tmpPath, jsonOut, new UTF8Encoding(false));

                    if (File.Exists(configPath))
                    {
                        try
                        {
                            File.Replace(tmpPath, configPath, null, true);
                        }
                        catch
                        {
                            File.Copy(tmpPath, configPath, true);
                            try { File.Delete(tmpPath); } catch { }
                        }
                    }
                    else
                    {
                        File.Move(tmpPath, configPath);
                    }
                }
                catch
                {
                }
                finally
                {
                    if (fileMutex != null)
                    {
                        if (acquired)
                        {
                            try { fileMutex.ReleaseMutex(); } catch { }
                        }
                        fileMutex.Dispose();
                    }
                }
            }
        }

        private void SaveWindowStateAsync()
        {
            try
            {
                if (IsDisposed || WindowState != FormWindowState.Normal) return;
                int x = Location.X;
                int y = Location.Y;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    WriteWindowStateCoords(x, y);
                });
            }
            catch
            {
            }
        }

        public void SaveWindowState()
        {
            try
            {
                if (WindowState != FormWindowState.Normal) return;
                WriteWindowStateCoords(Location.X, Location.Y);
            }
            catch
            {
            }
        }

        private void WriteWindowStateCoords(int x, int y)
        {
            lock (stateFileLock)
            {
                try
                {
                    string statePath = Path.Combine(appDir, "window_state.json");
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> state = new Dictionary<string, object>();
                    state["x"] = x;
                    state["y"] = y;
                    string json = js.Serialize(state);
                    string tmpPath = statePath + ".tmp." + Process.GetCurrentProcess().Id + "." + Thread.CurrentThread.ManagedThreadId;
                    File.WriteAllText(tmpPath, json, new UTF8Encoding(false));
                    if (File.Exists(statePath))
                    {
                        try
                        {
                            File.Replace(tmpPath, statePath, null, true);
                        }
                        catch
                        {
                            File.Copy(tmpPath, statePath, true);
                            try { File.Delete(tmpPath); } catch { }
                        }
                    }
                    else
                    {
                        File.Move(tmpPath, statePath);
                    }
                }
                catch
                {
                }
            }
        }

        private bool IsLocationVisibleOnAnyScreen(int x, int y, int width, int height)
        {
            Rectangle winRect = new Rectangle(x, y, width, height);
            foreach (Screen scr in Screen.AllScreens)
            {
                Rectangle inter = Rectangle.Intersect(scr.WorkingArea, winRect);
                if (inter.Width >= 80 && inter.Height >= 60)
                {
                    return true;
                }
            }
            return false;
        }

        private void ToggleMasterSwitch()
        {
            lastToggleTime = DateTime.UtcNow;
            isMasterActive = !isMasterActive;
            ApplyMasterVisualState(isMasterActive, isWarmupDone, null);

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/toggle");
                    req.Proxy = null;
                    req.Method = "POST";
                    req.ContentLength = 0L;
                    req.Timeout = 2000;
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (StreamReader reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    {
                        string raw = reader.ReadToEnd();
                        JavaScriptSerializer js = new JavaScriptSerializer();
                        Dictionary<string, object> res = js.Deserialize<Dictionary<string, object>>(raw);
                        bool confirmed = DictBool(res, "master_enabled", isMasterActive);
                        SafeBeginInvoke(delegate
                        {
                            isMasterActive = confirmed;
                            ApplyMasterVisualState(isMasterActive, isWarmupDone, null);
                        });
                    }
                }
                catch
                {
                    UpdateLocalConfigParamAtomic("master_enabled", isMasterActive);
                }
            });
        }
    }
}
