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
        private string GetSelectedCountryCode()
        {
            if (cbCountrySelect == null || cbCountrySelect.SelectedIndex <= 0)
            {
                return "AUTO";
            }
            CountryComboItem item = cbCountrySelect.SelectedItem as CountryComboItem;
            if (item != null && !string.IsNullOrEmpty(item.Code))
            {
                return item.Code;
            }
            string raw = cbCountrySelect.SelectedItem as string;
            if (!string.IsNullOrEmpty(raw))
            {
                int openParen = raw.LastIndexOf('(');
                int closeParen = raw.LastIndexOf(')');
                if (openParen >= 0 && closeParen > openParen)
                {
                    string code = raw.Substring(openParen + 1, closeParen - openParen - 1).Trim().ToUpperInvariant();
                    if (code.Length == 2) return code;
                }
            }
            return "AUTO";
        }

        private void LoadTopCountriesAsync()
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/top-countries");
                    req.Proxy = null;
                    req.Timeout = 1500;
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (StreamReader reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    {
                        string json = reader.ReadToEnd();
                        UpdateTopCountriesUI(json);
                    }
                }
                catch
                {
                }
            });
        }

        private static string DictStr(IDictionary dict, string key1, string key2 = null)
        {
            if (dict == null) return "";
            if (dict.Contains(key1) && dict[key1] != null) return dict[key1].ToString().Trim();
            if (!string.IsNullOrEmpty(key2) && dict.Contains(key2) && dict[key2] != null) return dict[key2].ToString().Trim();
            return "";
        }

        private static bool DictBool(IDictionary dict, string key, bool defaultVal = false)
        {
            if (dict == null || !dict.Contains(key) || dict[key] == null) return defaultVal;
            object v = dict[key];
            if (v is bool) return (bool)v;
            bool parsed;
            if (bool.TryParse(v.ToString(), out parsed)) return parsed;
            return defaultVal;
        }

        private static int DictInt(IDictionary dict, string key1, string key2 = null)
        {
            if (dict == null) return 0;
            object v = null;
            if (dict.Contains(key1)) v = dict[key1];
            else if (!string.IsNullOrEmpty(key2) && dict.Contains(key2)) v = dict[key2];
            if (v == null) return 0;
            try { return Convert.ToInt32(v); } catch { return 0; }
        }

        private static double DictDouble(IDictionary dict, string key1, string key2 = null)
        {
            if (dict == null) return 0.0;
            object v = null;
            if (dict.Contains(key1)) v = dict[key1];
            else if (!string.IsNullOrEmpty(key2) && dict.Contains(key2)) v = dict[key2];
            if (v == null) return 0.0;
            try { return Convert.ToDouble(v, System.Globalization.CultureInfo.InvariantCulture); } catch { return 0.0; }
        }

        private void UpdateTopCountriesUI(string json)
        {
            if (InvokeRequired)
            {
                SafeBeginInvoke(delegate { UpdateTopCountriesUI(json); });
                return;
            }
            if (IsDisposed || cbCountrySelect == null || cbCountrySelect.DroppedDown) return;

            try
            {
                List<CountryComboItem> formatted = new List<CountryComboItem>();
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                if (!string.IsNullOrEmpty(json) && json.Length > 2)
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    object parsed = js.DeserializeObject(json);
                    IEnumerable items = parsed as IEnumerable;
                    IDictionary rootDict = parsed as IDictionary;
                    if (rootDict != null && rootDict.Contains("countries"))
                    {
                        items = rootDict["countries"] as IEnumerable;
                    }

                    if (items != null)
                    {
                        foreach (object entryObj in items)
                        {
                            IDictionary entry = entryObj as IDictionary;
                            if (entry == null) continue;
                            string code = DictStr(entry, "country_code", "code").ToUpperInvariant();
                            if (string.IsNullOrEmpty(code) || code.Length != 2 || seen.Contains(code)) continue;

                            string name = DictStr(entry, "country_name", "name");
                            if (string.IsNullOrEmpty(name) || name.Trim().Length == 2 || string.Equals(name, code, StringComparison.OrdinalIgnoreCase))
                            {
                                name = GetCountryRussianName(code);
                            }
                            if (string.IsNullOrEmpty(name) || name.Trim().Length == 2)
                            {
                                name = "Зарубежный узел";
                            }

                            int ping = DictInt(entry, "best_ping_ms", "ping_ms");
                            string label = name;
                            if (ping > 0)
                            {
                                label = name + " • " + ping + " мс";
                            }
                            formatted.Add(new CountryComboItem(code, label, ping));
                            seen.Add(code);
                        }
                    }
                }

                if (formatted.Count == 0) return;

                bool identical = cbCountrySelect.Items.Count == formatted.Count + 1;
                if (identical)
                {
                    for (int i = 0; i < formatted.Count; i++)
                    {
                        CountryComboItem existingItem = cbCountrySelect.Items[i + 1] as CountryComboItem;
                        if (existingItem == null || existingItem.Code != formatted[i].Code)
                        {
                            identical = false;
                            break;
                        }
                        if ((existingItem.PingMs > 0) != (formatted[i].PingMs > 0) || Math.Abs(existingItem.PingMs - formatted[i].PingMs) >= 3)
                        {
                            identical = false;
                            break;
                        }
                    }
                }
                if (identical) return;

                string currentCode = GetSelectedCountryCode();
                isUpdatingCountryCombo = true;
                try
                {
                    cbCountrySelect.BeginUpdate();
                    cbCountrySelect.Items.Clear();
                    cbCountrySelect.Items.Add(new CountryComboItem("AUTO", "Автовыбор (лучшие шлюзы)"));
                    foreach (CountryComboItem item in formatted)
                    {
                        cbCountrySelect.Items.Add(item);
                    }
                    int selIdx = 0;
                    if (!string.IsNullOrEmpty(currentCode) && currentCode != "AUTO")
                    {
                        for (int i = 1; i < cbCountrySelect.Items.Count; i++)
                        {
                            CountryComboItem item = cbCountrySelect.Items[i] as CountryComboItem;
                            if (item != null && string.Equals(item.Code, currentCode, StringComparison.OrdinalIgnoreCase))
                            {
                                selIdx = i;
                                break;
                            }
                        }
                    }
                    cbCountrySelect.SelectedIndex = selIdx;
                }
                finally
                {
                    cbCountrySelect.EndUpdate();
                    isUpdatingCountryCombo = false;
                }
            }
            catch
            {
                isUpdatingCountryCombo = false;
            }
        }

        private void SelectCountry(string code)
        {
            if (string.IsNullOrEmpty(code)) return;
            lastCountrySelectTime = DateTime.UtcNow;
            bool needEnableOverseas = !string.Equals(code, "AUTO", StringComparison.OrdinalIgnoreCase) &&
                                      chkStrictOverseas != null && !chkStrictOverseas.Checked;
            if (needEnableOverseas)
            {
                lastSettingsToggleTime = DateTime.UtcNow;
                isUpdatingSettingsUI = true;
                try
                {
                    chkStrictOverseas.Checked = true;
                }
                finally
                {
                    isUpdatingSettingsUI = false;
                }
            }

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    if (needEnableOverseas)
                    {
                        try
                        {
                            Dictionary<string, object> ovBody = new Dictionary<string, object>();
                            ovBody["service"] = "overseas";
                            ovBody["enabled"] = true;
                            byte[] ovBytes = Encoding.UTF8.GetBytes(js.Serialize(ovBody));
                            HttpWebRequest ovReq = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/toggle-service");
                            ovReq.Method = "POST";
                            ovReq.ContentType = "application/json";
                            ovReq.ContentLength = ovBytes.Length;
                            ovReq.Proxy = null;
                            ovReq.Timeout = 1500;
                            using (Stream ovStream = ovReq.GetRequestStream())
                            {
                                ovStream.Write(ovBytes, 0, ovBytes.Length);
                            }
                            using (ovReq.GetResponse()) { }
                        }
                        catch
                        {
                            UpdateLocalConfigParamAtomic("overseas_enabled", true);
                        }
                    }

                    Dictionary<string, object> body = new Dictionary<string, object>();
                    body["country"] = code;
                    byte[] bytes = Encoding.UTF8.GetBytes(js.Serialize(body));

                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/select-country");
                    req.Method = "POST";
                    req.ContentType = "application/json";
                    req.ContentLength = bytes.Length;
                    req.Proxy = null;
                    req.Timeout = 1500;
                    using (Stream stream = req.GetRequestStream())
                    {
                        stream.Write(bytes, 0, bytes.Length);
                    }
                    using (req.GetResponse())
                    {
                    }
                }
                catch
                {
                    UpdateLocalConfigParamAtomic("selected_country", code);
                }
            });
        }

        private void LoadDirectAppsAsync()
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/direct-apps");
                    req.Proxy = null;
                    req.Timeout = 1500;
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (StreamReader reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    {
                        string json = reader.ReadToEnd();
                        UpdateDirectAppsUI(json);
                    }
                }
                catch
                {
                }
            });
        }

        private void UpdateDirectAppsUI(string json)
        {
            if (InvokeRequired)
            {
                SafeBeginInvoke(delegate { UpdateDirectAppsUI(json); });
                return;
            }
            if (IsDisposed || lvApps == null) return;
            try
            {
                lvApps.BeginUpdate();
                lvApps.Items.Clear();

                if (!string.IsNullOrEmpty(json) && json.Length > 1)
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    object parsed = js.DeserializeObject(json);
                    IEnumerable apps = parsed as IEnumerable;
                    IDictionary rootDict = parsed as IDictionary;
                    if (rootDict != null)
                    {
                        if (rootDict.Contains("apps")) apps = rootDict["apps"] as IEnumerable;
                        else if (rootDict.Contains("direct_apps")) apps = rootDict["direct_apps"] as IEnumerable;
                    }

                    if (apps != null && !(apps is string))
                    {
                        foreach (object appObj in apps)
                        {
                            if (appObj == null) continue;
                            string app = appObj.ToString().Trim();
                            if (!string.IsNullOrEmpty(app))
                            {
                                lvApps.Items.Add(new ListViewItem(app));
                            }
                        }
                    }
                }
            }
            catch
            {
            }
            finally
            {
                lvApps.EndUpdate();
            }
        }

        private void AddDirectApp(string path)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> body = new Dictionary<string, object>();
                    body["app"] = path;
                    body["path"] = path;
                    byte[] bytes = Encoding.UTF8.GetBytes(js.Serialize(body));

                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/add-direct-app");
                    req.Method = "POST";
                    req.ContentType = "application/json";
                    req.ContentLength = bytes.Length;
                    req.Proxy = null;
                    req.Timeout = 2000;
                    using (Stream stream = req.GetRequestStream())
                    {
                        stream.Write(bytes, 0, bytes.Length);
                    }
                    using (req.GetResponse())
                    {
                    }
                    LoadDirectAppsAsync();
                }
                catch
                {
                }
            });
        }

        private void RemoveDirectApp(string path)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> body = new Dictionary<string, object>();
                    body["app"] = path;
                    body["path"] = path;
                    byte[] bytes = Encoding.UTF8.GetBytes(js.Serialize(body));

                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + apiPort + "/api/remove-direct-app");
                    req.Method = "POST";
                    req.ContentType = "application/json";
                    req.ContentLength = bytes.Length;
                    req.Proxy = null;
                    req.Timeout = 2000;
                    using (Stream stream = req.GetRequestStream())
                    {
                        stream.Write(bytes, 0, bytes.Length);
                    }
                    using (req.GetResponse())
                    {
                    }
                    LoadDirectAppsAsync();
                }
                catch
                {
                }
            });
        }
    }
}
