using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace EwwoNet
{
    public partial class MainWindow : Form
    {
        private Button btnLoadProxyFile;
        private Label lblCustomProxyStatus;
        private string lastCustomProxySnapshot = "";

        private void SetupCustomProxiesCard(int cardW, ref int curY)
        {
            Panel cardProxies = new Panel();
            cardProxies.Location = new Point(10, curY);
            cardProxies.Size = new Size(cardW, 224);
            cardProxies.BackColor = clrCard;
            cardProxies.BorderStyle = BorderStyle.FixedSingle;

            Label lblProxiesTitle = new Label();
            lblProxiesTitle.Text = "🌐 Пользовательские прокси (Список / .txt)";
            lblProxiesTitle.Font = TrackFont(new Font("Segoe UI", 9f, FontStyle.Bold));
            lblProxiesTitle.ForeColor = Color.White;
            lblProxiesTitle.Location = new Point(10, 8);
            lblProxiesTitle.AutoSize = true;

            txtNewProxy = new TextBox();
            txtNewProxy.Location = new Point(10, 28);
            txtNewProxy.Size = new Size(cardW - 96, 42);
            txtNewProxy.Multiline = true;
            txtNewProxy.AcceptsReturn = true;
            txtNewProxy.ScrollBars = ScrollBars.Vertical;
            txtNewProxy.WordWrap = true;
            txtNewProxy.BorderStyle = BorderStyle.FixedSingle;
            txtNewProxy.BackColor = Color.FromArgb(32, 38, 48);
            txtNewProxy.ForeColor = clrTextPrimary;
            txtNewProxy.Font = TrackFont(new Font("Segoe UI", 8f));

            btnAddCustomProxy = new Button();
            btnAddCustomProxy.Text = "+ Добавить";
            btnAddCustomProxy.Location = new Point(cardW - 80, 28);
            btnAddCustomProxy.Size = new Size(70, 42);
            btnAddCustomProxy.FlatStyle = FlatStyle.Flat;
            btnAddCustomProxy.FlatAppearance.BorderColor = clrAccent;
            btnAddCustomProxy.BackColor = clrAccent;
            btnAddCustomProxy.ForeColor = Color.White;
            btnAddCustomProxy.Font = TrackFont(new Font("Segoe UI", 7.5f, FontStyle.Bold));
            btnAddCustomProxy.Cursor = Cursors.Hand;
            btnAddCustomProxy.Click += delegate
            {
                string input = txtNewProxy.Text.Trim();
                if (!string.IsNullOrEmpty(input))
                {
                    AddCustomProxyBatch(input);
                    txtNewProxy.Clear();
                }
            };

            lvCustomProxies = new ListView();
            lvCustomProxies.Location = new Point(10, 76);
            lvCustomProxies.Size = new Size(cardW - 20, 90);
            lvCustomProxies.View = View.Details;
            lvCustomProxies.FullRowSelect = true;
            lvCustomProxies.BackColor = Color.FromArgb(20, 24, 33);
            lvCustomProxies.ForeColor = clrTextPrimary;
            lvCustomProxies.BorderStyle = BorderStyle.FixedSingle;
            lvCustomProxies.Font = TrackFont(new Font("Segoe UI", 8f));
            lvCustomProxies.Columns.Add("Тип", 48);
            lvCustomProxies.Columns.Add("Хост / Адрес", cardW - 182);
            lvCustomProxies.Columns.Add("Статус", 102);
            ApplyDarkListViewTheme(lvCustomProxies);

            btnRemoveCustomProxy = new Button();
            btnRemoveCustomProxy.Text = "🗑 Удалить";
            btnRemoveCustomProxy.Location = new Point(10, 172);
            btnRemoveCustomProxy.Size = new Size(96, 24);
            btnRemoveCustomProxy.FlatStyle = FlatStyle.Flat;
            btnRemoveCustomProxy.FlatAppearance.BorderColor = clrBorder;
            btnRemoveCustomProxy.BackColor = Color.FromArgb(40, 25, 30);
            btnRemoveCustomProxy.ForeColor = Color.FromArgb(252, 165, 165);
            btnRemoveCustomProxy.Font = TrackFont(new Font("Segoe UI", 7.5f));
            btnRemoveCustomProxy.Cursor = Cursors.Hand;
            btnRemoveCustomProxy.Click += delegate
            {
                if (lvCustomProxies.SelectedItems.Count > 0)
                {
                    CustomProxyTag tag = lvCustomProxies.SelectedItems[0].Tag as CustomProxyTag;
                    if (tag != null)
                    {
                        RemoveCustomProxy(tag);
                    }
                    else
                    {
                        string key = lvCustomProxies.SelectedItems[0].Tag as string;
                        if (!string.IsNullOrEmpty(key))
                        {
                            RemoveCustomProxy(new CustomProxyTag { Key = key, Url = key });
                        }
                    }
                }
            };

            btnLoadProxyFile = new Button();
            btnLoadProxyFile.Text = "📂 Из .txt";
            btnLoadProxyFile.Location = new Point(112, 172);
            btnLoadProxyFile.Size = new Size(96, 24);
            btnLoadProxyFile.FlatStyle = FlatStyle.Flat;
            btnLoadProxyFile.FlatAppearance.BorderColor = clrBorder;
            btnLoadProxyFile.BackColor = Color.FromArgb(32, 42, 60);
            btnLoadProxyFile.ForeColor = Color.FromArgb(147, 197, 253);
            btnLoadProxyFile.Font = TrackFont(new Font("Segoe UI", 7.5f, FontStyle.Bold));
            btnLoadProxyFile.Cursor = Cursors.Hand;
            btnLoadProxyFile.Click += delegate
            {
                ImportCustomProxiesFromFile();
            };

            lblCustomProxyStatus = new Label();
            lblCustomProxyStatus.Location = new Point(10, 201);
            lblCustomProxyStatus.Size = new Size(cardW - 20, 17);
            lblCustomProxyStatus.Font = TrackFont(new Font("Segoe UI", 7.5f));
            lblCustomProxyStatus.ForeColor = clrTextSecondary;
            lblCustomProxyStatus.AutoEllipsis = true;
            lblCustomProxyStatus.Text = "Приоритет выше автопула";

            cardProxies.Controls.Add(lblProxiesTitle);
            cardProxies.Controls.Add(txtNewProxy);
            cardProxies.Controls.Add(btnAddCustomProxy);
            cardProxies.Controls.Add(lvCustomProxies);
            cardProxies.Controls.Add(btnRemoveCustomProxy);
            cardProxies.Controls.Add(btnLoadProxyFile);
            cardProxies.Controls.Add(lblCustomProxyStatus);
            pnlSettingsContent.Controls.Add(cardProxies);
            curY += cardProxies.Height + 8;
        }

        private void ImportCustomProxiesFromFile()
        {
            try
            {
                using (OpenFileDialog ofd = new OpenFileDialog())
                {
                    ofd.Filter = "Текстовые файлы (*.txt)|*.txt|Все файлы (*.*)|*.*";
                    ofd.Title = "Выберите .txt файл со списком прокси";
                    if (ofd.ShowDialog() != DialogResult.OK) return;

                    string content = File.ReadAllText(ofd.FileName, Encoding.UTF8);
                    if (string.IsNullOrEmpty(content) || string.IsNullOrEmpty(content.Trim()))
                    {
                        SetCustomProxyStatus("⚠ Файл пуст", clrGold);
                        return;
                    }

                    SetCustomProxyStatus("⏳ Импорт и проверка...", clrGold);
                    AddCustomProxyBatch(content);
                }
            }
            catch
            {
                SetCustomProxyStatus("✕ Ошибка чтения файла", Color.FromArgb(248, 113, 113));
            }
        }

        private void SetCustomProxyStatus(string text, Color color)
        {
            if (lblCustomProxyStatus == null || IsDisposed) return;
            SafeBeginInvoke(delegate
            {
                if (lblCustomProxyStatus != null && !lblCustomProxyStatus.IsDisposed)
                {
                    lblCustomProxyStatus.Text = text;
                    lblCustomProxyStatus.ForeColor = color;
                }
            });
        }

        private void LoadCustomProxiesAsync()
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/custom-proxies");
                    req.Proxy = null;
                    req.Timeout = 2000;
                    req.ReadWriteTimeout = 2000;
                    req.Headers.Add("X-EwwoNet-Client", "tray");
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (Stream stream = resp.GetResponseStream())
                    using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                    {
                        string json = reader.ReadToEnd();
                        if (!string.IsNullOrEmpty(json))
                        {
                            UpdateCustomProxiesUI(json);
                        }
                    }
                }
                catch
                {
                }
            });
        }

        private void UpdateCustomProxiesUI(string json)
        {
            if (InvokeRequired)
            {
                SafeBeginInvoke(delegate { UpdateCustomProxiesUI(json); });
                return;
            }
            if (IsDisposed || lvCustomProxies == null || isWindowMoving) return;

            bool updateStarted = false;
            try
            {
                JavaScriptSerializer js = new JavaScriptSerializer();
                js.MaxJsonLength = 8 * 1024 * 1024;
                object parsed = js.DeserializeObject(json);
                IEnumerable proxies = null;
                IDictionary rootDict = parsed as IDictionary;
                if (rootDict != null && rootDict.Contains("proxies"))
                {
                    proxies = rootDict["proxies"] as IEnumerable;
                }
                else if (parsed is IEnumerable && !(parsed is string))
                {
                    proxies = (IEnumerable)parsed;
                }

                StringBuilder sigBuilder = new StringBuilder();
                List<ListViewItem> builtItems = new List<ListViewItem>();
                int aliveCount = 0;

                if (proxies != null)
                {
                    foreach (object itemObj in proxies)
                    {
                        IDictionary obj = itemObj as IDictionary;
                        if (obj == null) continue;

                        string proto = DictStr(obj, "protocol", "proto");
                        if (string.IsNullOrEmpty(proto)) proto = "VLESS";
                        string host = DictStr(obj, "host", "address");
                        int port = DictInt(obj, "port");
                        string displayHost = (port > 0 && host.IndexOf(':') < 0) ? (host + ":" + port) : host;
                        if (string.IsNullOrEmpty(displayHost)) displayHost = DictStr(obj, "address");

                        int pingVal = DictInt(obj, "ping_ms", "ping");
                        bool parseError = DictBool(obj, "parse_error", false);
                        bool hasIsAlive = obj.Contains("is_alive") && obj["is_alive"] != null;
                        bool isAlive = hasIsAlive && DictBool(obj, "is_alive", false);
                        bool udpSupported = DictBool(obj, "udp_supported", false);
                        bool isActive = DictBool(obj, "is_active", false);

                        string statusLabel;
                        Color rowBg;
                        Color rowFg;
                        if (parseError)
                        {
                            statusLabel = "✕ Ошибка";
                            rowBg = Color.FromArgb(55, 22, 26);
                            rowFg = Color.FromArgb(248, 113, 113);
                        }
                        else if (hasIsAlive && !isAlive)
                        {
                            statusLabel = "✕ Офлайн";
                            rowBg = Color.FromArgb(55, 22, 26);
                            rowFg = Color.FromArgb(248, 113, 113);
                        }
                        else if (isAlive || (!hasIsAlive && pingVal > 0))
                        {
                            aliveCount++;
                            string prefix = isActive ? "★ " : "🟢 ";
                            string pingText = pingVal > 0 ? (pingVal + " мс") : "Онлайн";
                            string udpTag = udpSupported ? " + UDP" : "";
                            statusLabel = prefix + pingText + udpTag;
                            rowBg = Color.FromArgb(16, 48, 30);
                            rowFg = clrGreen;
                        }
                        else
                        {
                            statusLabel = "⏳ Проверка";
                            rowBg = Color.FromArgb(20, 24, 33);
                            rowFg = clrTextSecondary;
                        }

                        string rawUrl = DictStr(obj, "raw_url", "url");
                        if (string.IsNullOrEmpty(rawUrl)) rawUrl = DictStr(obj, "raw");
                        string key = DictStr(obj, "key");
                        if (string.IsNullOrEmpty(key)) key = rawUrl;
                        if (string.IsNullOrEmpty(key)) key = DictStr(obj, "address");

                        sigBuilder.Append(proto).Append('|').Append(displayHost).Append('|').Append(statusLabel).Append('|').Append(key).Append('|').Append(rawUrl).Append('\n');

                        ListViewItem lvi = new ListViewItem(proto.ToUpperInvariant());
                        lvi.SubItems.Add(displayHost);
                        lvi.SubItems.Add(statusLabel);
                        lvi.Tag = new CustomProxyTag { Key = key, Url = rawUrl };
                        lvi.UseItemStyleForSubItems = true;
                        lvi.BackColor = rowBg;
                        lvi.ForeColor = rowFg;
                        builtItems.Add(lvi);
                    }
                }

                string newSig = sigBuilder.ToString();
                if (string.Equals(newSig, lastCustomProxySnapshot, StringComparison.Ordinal))
                {
                    return;
                }
                lastCustomProxySnapshot = newSig;

                string selectedKey = null;
                if (lvCustomProxies.SelectedItems.Count > 0)
                {
                    CustomProxyTag selTag = lvCustomProxies.SelectedItems[0].Tag as CustomProxyTag;
                    if (selTag != null)
                    {
                        selectedKey = !string.IsNullOrEmpty(selTag.Url) ? selTag.Url : selTag.Key;
                    }
                    else
                    {
                        selectedKey = lvCustomProxies.SelectedItems[0].Tag as string;
                    }
                }

                lvCustomProxies.BeginUpdate();
                updateStarted = true;
                lvCustomProxies.Items.Clear();
                for (int i = 0; i < builtItems.Count; i++)
                {
                    ListViewItem it = builtItems[i];
                    lvCustomProxies.Items.Add(it);
                    if (!string.IsNullOrEmpty(selectedKey))
                    {
                        CustomProxyTag tag = it.Tag as CustomProxyTag;
                        if (tag != null &&
                            (string.Equals(tag.Url, selectedKey, StringComparison.Ordinal) ||
                             string.Equals(tag.Key, selectedKey, StringComparison.Ordinal)))
                        {
                            it.Selected = true;
                        }
                    }
                }
                lvCustomProxies.EndUpdate();
                updateStarted = false;

                if (lblCustomProxyStatus != null)
                {
                    if (builtItems.Count > 0 &&
                        (lblCustomProxyStatus.Text.StartsWith("Приоритет", StringComparison.Ordinal) ||
                         lblCustomProxyStatus.Text.StartsWith("Живых:", StringComparison.Ordinal)))
                    {
                        lblCustomProxyStatus.Text = "Живых: " + aliveCount + " из " + builtItems.Count;
                        lblCustomProxyStatus.ForeColor = aliveCount > 0 ? clrGreen : Color.FromArgb(248, 113, 113);
                    }
                    else if (builtItems.Count == 0 && lblCustomProxyStatus.Text.StartsWith("Живых:", StringComparison.Ordinal))
                    {
                        lblCustomProxyStatus.Text = "Приоритет выше автопула";
                        lblCustomProxyStatus.ForeColor = clrTextSecondary;
                    }
                }
            }
            catch
            {
                if (updateStarted)
                {
                    try { lvCustomProxies.EndUpdate(); } catch { }
                }
            }
        }

        private bool PostCustomProxyJson(string path, string jsonBody, int timeoutMs, out string respBody)
        {
            respBody = null;
            try
            {
                Uri uri = new Uri("http://127.0.0.1:" + apiPort + path);
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(uri);
                req.Method = "POST";
                req.Proxy = null;
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.ContentType = "application/json; charset=utf-8";
                req.Headers.Add("X-EwwoNet-Client", "tray");
                req.Headers.Add("Origin", uri.GetLeftPart(UriPartial.Authority));

                byte[] bytes = Encoding.UTF8.GetBytes(string.IsNullOrEmpty(jsonBody) ? "{}" : jsonBody);
                req.ContentLength = bytes.Length;
                using (Stream stream = req.GetRequestStream())
                {
                    stream.Write(bytes, 0, bytes.Length);
                }

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (Stream stream = resp.GetResponseStream())
                using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                {
                    respBody = reader.ReadToEnd();
                    int statusCode = (int)resp.StatusCode;
                    return statusCode >= 200 && statusCode < 300;
                }
            }
            catch (WebException wex)
            {
                try
                {
                    if (wex.Response != null)
                    {
                        using (WebResponse errResp = wex.Response)
                        using (Stream stream = errResp.GetResponseStream())
                        using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                        {
                            respBody = reader.ReadToEnd();
                        }
                    }
                }
                catch { }
                return false;
            }
            catch
            {
                return false;
            }
        }

        private void AddCustomProxyBatch(string rawText)
        {
            SetCustomProxyStatus("⏳ Импорт и проверка...", clrGold);
            ThreadPool.QueueUserWorkItem(delegate
            {
                JavaScriptSerializer js = new JavaScriptSerializer();
                js.MaxJsonLength = 8 * 1024 * 1024;
                Dictionary<string, object> payload = new Dictionary<string, object>();
                payload["proxies"] = rawText;

                string respBody;
                bool ok = PostCustomProxyJson("/api/custom-proxies/add", js.Serialize(payload), 10000, out respBody);

                int addedCount = 0;
                int failedCount = 0;
                if (!string.IsNullOrEmpty(respBody))
                {
                    try
                    {
                        Dictionary<string, object> parsed = js.Deserialize<Dictionary<string, object>>(respBody);
                        if (parsed != null)
                        {
                            addedCount = parsed.ContainsKey("added_count") ? DictInt(parsed, "added_count") : DictInt(parsed, "added");
                            failedCount = DictInt(parsed, "failed_count");
                        }
                    }
                    catch { }
                }

                if (ok && addedCount > 0)
                {
                    if (failedCount > 0)
                    {
                        SetCustomProxyStatus("✓ Добавлено: " + addedCount + " (ошибок: " + failedCount + ")", clrGold);
                    }
                    else
                    {
                        SetCustomProxyStatus("✓ Добавлено: " + addedCount, clrGreen);
                    }
                }
                else
                {
                    if (failedCount > 0)
                    {
                        SetCustomProxyStatus("✕ Ошибка: невалидных " + failedCount, Color.FromArgb(248, 113, 113));
                    }
                    else
                    {
                        SetCustomProxyStatus("✕ Ошибка добавления прокси", Color.FromArgb(248, 113, 113));
                    }
                }

                lastCustomProxySnapshot = "";
                LoadCustomProxiesAsync();
                LoadTopCountriesAsync();
            });
        }

        private void RemoveCustomProxy(CustomProxyTag tag)
        {
            if (tag == null) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                JavaScriptSerializer js = new JavaScriptSerializer();
                Dictionary<string, object> body = new Dictionary<string, object>();
                if (!string.IsNullOrEmpty(tag.Key)) body["key"] = tag.Key;
                if (!string.IsNullOrEmpty(tag.Url)) body["url"] = tag.Url;

                string respBody;
                PostCustomProxyJson("/api/custom-proxies/remove", js.Serialize(body), 2500, out respBody);
                lastCustomProxySnapshot = "";
                LoadCustomProxiesAsync();
            });
        }
    }
}
