using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Kagishiro.WindowsPreview;

[assembly: AssemblyTitle("Kagishiro Windows Local Preview")]
[assembly: AssemblyVersion("0.1.0.3")]

internal static partial class Setup {
    const string Version = "0.1.0-preview.3";
    const string Protocol = "kagishiro-persistent-v1";
    static readonly string Original = MaintenanceImagePath();
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
    static readonly Encoding Utf8 = new UTF8Encoding(false);
    static string home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                      "Kagishiro", "WindowsPreview");
    static bool customHome;

    static string Hash(Stream stream) {
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
    }
    static string FileHash(string path) { using (var input = File.OpenRead(path)) return Hash(input); }

    // Extract only the embedded resource and verify cached files before launching embedded code.
    static string Runtime() {
        string release = Path.Combine(home, "releases", Version + "-" + FileHash(Original).Substring(0, 16));
        using (var data = Assembly.GetExecutingAssembly().GetManifestResourceStream("stack.zip"))
        using (var zip = new ZipArchive(data, ZipArchiveMode.Read)) {
            bool fresh = !Directory.Exists(release);
            string dest = fresh ? release + ".stage-" + Guid.NewGuid().ToString("N") : release;
            if (fresh) {
                Directory.CreateDirectory(Path.GetDirectoryName(release));
                long needed = zip.Entries.Sum(e => e.Length) + new FileInfo(Original).Length + 256L * 1024 * 1024;
                if (new DriveInfo(Path.GetPathRoot(release)).AvailableFreeSpace < needed)
                    throw new IOException("可用空間不足，請釋放磁碟空間後重試。");
                Directory.CreateDirectory(dest);
            }
            foreach (var entry in zip.Entries) {
                string path = Path.GetFullPath(Path.Combine(dest, entry.FullName));
                if (!path.StartsWith(dest + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("包內路徑不符。");
                using (var input = entry.Open()) {
                    if (fresh) {
                        Directory.CreateDirectory(Path.GetDirectoryName(path));
                        using (var output = new FileStream(path, FileMode.CreateNew)) input.CopyTo(output);
                    } else if (Hash(input) != FileHash(path)) {
                        throw new InvalidDataException("已安裝元件摘要不符，請修復安裝。");
                    }
                }
            }
            if (Directory.GetFiles(dest, "*", SearchOption.AllDirectories).Length != zip.Entries.Count)
                throw new InvalidDataException("執行目錄有未登記的檔案。");
            if (fresh) {
                // Windows realtime scanners may briefly hold a newly extracted file open.
                for (int attempt = 0; ; attempt++) {
                    try { Directory.Move(dest, release); break; }
                    catch (Exception e) {
                        if (!(e is IOException || e is UnauthorizedAccessException) || attempt >= 12) throw;
                        System.Threading.Thread.Sleep(250);
                    }
                }
            }
        }
        return release;
    }

    static string Quote(string arg) {
        var s = new StringBuilder("\"");
        int slashes = 0;
        foreach (char c in arg) {
            if (c == '\\') { slashes++; continue; }
            if (c == '"') { s.Append('\\', slashes * 2 + 1); }
            else { s.Append('\\', slashes); }
            s.Append(c); slashes = 0;
        }
        return s.Append('\\', slashes * 2).Append('"').ToString();
    }
    static string Python(string release, string script, params string[] args) {
        var argv = new List<string> { "-B", "-X", "utf8", Path.Combine(release, script) };
        argv.AddRange(args);
        var si = new ProcessStartInfo(Path.Combine(release, "runtime", "python.exe"),
                                      string.Join(" ", argv.Select(Quote))) {
            WorkingDirectory = release, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardErrorEncoding = Encoding.UTF8, StandardOutputEncoding = Encoding.UTF8
        };
        using (var proc = Process.Start(si)) {
            var err = proc.StandardError.ReadToEndAsync();
            var result = proc.StandardOutput.ReadToEndAsync();
            proc.WaitForExit();
            if (proc.ExitCode != 0) throw new InvalidOperationException(err.Result.Trim());
            return result.Result.Trim();
        }
    }

    static void InstallEntry() {
        string installed = Path.Combine(home, Path.GetFileName(Original));
        if (!String.Equals(installed, Original, StringComparison.OrdinalIgnoreCase)) {
            if (File.Exists(installed) && FileHash(Original) != FileHash(installed))
                throw new IOException("相同版本已有不同安裝檔，請核對發布版本。");
            if (!File.Exists(installed)) File.Copy(Original, installed);
        }
        string links = customHome ? home : Environment.GetFolderPath(Environment.SpecialFolder.Programs);
        var shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        var link = shell.GetType().InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell,
                    new object[] { Path.Combine(links, "Kagishiro Windows Preview.lnk") });
        var t = link.GetType();
        t.InvokeMember("TargetPath", BindingFlags.SetProperty, null, link, new object[] { installed });
        if (customHome) t.InvokeMember("Arguments", BindingFlags.SetProperty, null, link, new object[] { "--home " + Quote(home) });
        t.InvokeMember("Save", BindingFlags.InvokeMethod, null, link, new object[0]);
    }

    static string VerifyPlugin(string manifest, string zip, string pin, out string digest) {
        return ReleaseGate.VerifyAndStagePlugin(manifest, Original, zip, pin, Version, Protocol,
                                                Path.Combine(home, "verified"), out digest);
    }
    static Dictionary<string, object> Execute(string[] args) {
        Directory.CreateDirectory(home);
        string action = args[0];
        if (action == "rebuild" || action == "uninstall") return ExecuteMaintenance(action);
        if (action == "verify-plugin" || action == "prepare-plugin") {
            string digest;
            if (args.Length != 4) throw new ArgumentException("請選擇發布清單、ZIP 與獨立核對的發布者指紋。");
            string staged = VerifyPlugin(args[1], args[2], args[3], out digest);
            if (action == "verify-plugin") return new Dictionary<string, object> {{"zip", staged}, {"sha256", digest}};
            return Json.Deserialize<Dictionary<string, object>>(Python(Runtime(),
                    "clients/chrome-plugin/windows-preview/offline.py", "prepare", Path.Combine(home, "state"), staged,
                    Path.Combine(home, "Chrome", "extension"), "--sha256", digest));
        }
        if (!(new[] {"install", "start", "status", "stop", "prepare-reader", "isolate"}).Contains(action))
            throw new ArgumentException("無效的操作。");
        string result = Python(Runtime(), "core/infra/local/windows-preview/owner.py", action, home,
                               args.Length > 1 ? args[1] : "18443");
        if (action == "install") InstallEntry();
        return Json.Deserialize<Dictionary<string, object>>(result);
    }
    static int Run(string[] args, out Dictionary<string, object> view) {
        try {
            using (var lifecycle = MaintenanceLock()) view = Execute(args);
            view["ok"] = true;
        } catch (Exception e) {
            view = new Dictionary<string, object> {{"ok", false}, {"reason", e.GetBaseException().Message}};
        }
        view["action"] = args[0];
        Directory.CreateDirectory(home);
        File.WriteAllText(Path.Combine(home, "last-operation.json"), Json.Serialize(view), Utf8);
        return (bool)view["ok"] ? 0 : 1;
    }

    sealed partial class Window : Form {
        readonly TextBox status = new TextBox {Multiline=true, ReadOnly=true, ScrollBars=ScrollBars.Vertical, Dock=DockStyle.Fill};
        readonly FlowLayoutPanel controls = new FlowLayoutPanel {Dock=DockStyle.Top, AutoSize=true, WrapContents=true};
        readonly NumericUpDown port = new NumericUpDown {Minimum=1, Maximum=65535, Value=18443, Width=72};
        Button Add(string label, Action operation) {
            var b = new Button {Text=label, AutoSize=true};
            b.Click += (s,e) => operation();
            controls.Controls.Add(b); return b;
        }
        async void ActionRun(string[] args) {
            controls.Enabled = false; status.Text = "處理中，請稍候…";
            try {
                var view = await Task.Run(() => { Dictionary<string,object> v; Run(args,out v); return v; });
                if (!(bool)view["ok"]) {
                    status.Text = "無法完成：" + view["reason"];
                    if (args[0]=="prepare-plugin")
                        status.AppendText(Environment.NewLine+"保留原綁定。請核對發布者指紋、同一版本的清單與完整 ZIP，再按「準備 Chrome 插件」重選。");
                    if (args[0]=="isolate" || args[0]=="prepare-reader")
                        status.AppendText(Environment.NewLine+"按「啟動」恢復來源。請確認已啟用管理登入、至少存了一版，並在專用插件重新核對災備信任。");
                    return;
                }
                var lines = new List<string> {"完成：" + args[0]};
                if (args[0]=="prepare-reader")
                    lines.Add("請重新開啟插件的「文件與附件」，核對部署後按「從原部署核對並保留災備信任資料」。讀者有效至 " + view["readerExpires"]);
                if (args[0]=="isolate")
                    lines.Add("主庫已隔離。在原插件的「文件與附件」選取下方 portable 目錄逐版讀取。結束後按「啟動」恢復來源。");
                if (view.ContainsKey("cut")) lines.Add("備份事件數    " + view["cut"]);
                if (view.ContainsKey("portable")) lines.Add("備份目錄    " + view["portable"]);
                foreach (string k in new[] {"project","manage","sourceVolume","backupVolume","deployment","vault","directory","guide"})
                    if (view.ContainsKey(k)) lines.Add(k + "    " + view[k]);
                foreach (string name in new[]{"source","backup"}) {
                    if (!view.ContainsKey(name)) continue;
                    foreach (var role in (Dictionary<string,object>)view[name])
                        lines.Add(role.Key + "    " + ((Dictionary<string,object>)role.Value)["health"]);
                }
                if (view.ContainsKey("manage")) lines.Add(File.Exists(Path.Combine(home, "state", "management-public.json"))
                    ? "已登記首機管理綁定，可選「管理後臺」從插件確認登入。"
                    : "首次登入請先選「首機授權與本機驗證碼」。");
                if (view.ContainsKey("guide")) {
                    lines.Add("請依插件指引載入並核對此次部署。");
                    if (view.ContainsKey("profile")) OpenChrome(Convert.ToString(view["profile"]), new Uri(Convert.ToString(view["guide"])));
                }
                status.Text = string.Join(Environment.NewLine, lines);
            } catch (Exception e) { status.Text = e.Message; }
            finally { controls.Enabled = true; }
        }
        static void OpenChrome(string profile, Uri uri) {
            string[] locations = {Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)};
            string chrome = locations.Select(p => Path.Combine(p,"Google","Chrome","Application","chrome.exe")).FirstOrDefault(File.Exists);
            if (chrome == null) throw new FileNotFoundException("找不到 Chrome，請安裝 Chrome 後再開啟指引。");
            Process.Start(new ProcessStartInfo(chrome, Quote("--user-data-dir="+profile) + " --disable-sync --no-first-run " + Quote(uri.AbsoluteUri)) {UseShellExecute=false});
        }
        void OpenManagement() {
            try {
                string state=Path.Combine(home,"state"), file=Path.Combine(state,"deployment.json");
                if (!File.Exists(file)) { status.Text="請先安裝本機 stack。"; return; }
                var cfg=Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(file));
                var url=new UriBuilder("https","127.0.0.1",Convert.ToInt32(cfg["port"]),"/manage/").Uri;
                if (!File.Exists(Path.Combine(state,"management-public.json"))) {
                    status.Text="管理入口：" + url.AbsoluteUri + Environment.NewLine +
                        "此部署的首機管理綁定尚未完成；完成後可用原專用 Chrome 開啟。";
                    return;
                }
                OpenChrome(Path.Combine(home,"Chrome","profile"),url);
            } catch (Exception ex) { status.Text=ex.Message; }
        }
        void ChoosePlugin() {
            using (var dialog = new OpenFileDialog {Filter="Chrome ZIP (*.zip)|*.zip", Title="選取已核准的 Chrome 離線 ZIP"}) {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                string pin = Microsoft.VisualBasic.Interaction.InputBox("輸入由獨立可信管道核對的發布者憑證 SHA-256：", "驗證發布者");
                if (pin.Trim().Length == 0) return;
                ActionRun(new[] {"prepare-plugin", Path.Combine(Path.GetDirectoryName(dialog.FileName),"release-manifest.json"),
                             dialog.FileName, pin.Trim()});
            }
        }
        public Window() {
            Text="Kagishiro Windows Preview"; ClientSize=new Size(690,400);
            Font=new Font("Microsoft JhengHei UI",10); Controls.Add(status); Controls.Add(controls);
            controls.Controls.Add(new Label {Text="首次安裝埠", AutoSize=true, Margin=new Padding(4,8,1,0)});
            controls.Controls.Add(port);
            foreach (var item in new[] {new[]{"安裝 / 重試","install"}, new[]{"啟動","start"}, new[]{"狀態","status"}, new[]{"停止","stop"}}) {
                var a=item[1]; Add(item[0], () => ActionRun(new[]{a,port.Value.ToString()}));
            }
            Add("準備 Chrome 插件", ChoosePlugin);
            AddEnrollmentControls();
            Add("管理後臺", OpenManagement);
            Add("準備災備讀取", () => ActionRun(new[]{"prepare-reader"}));
            Add("隔離主庫並匯出備份", () => {
                if (MessageBox.Show(this,"請先在原插件保留災備信任。這會停止本部署的來源服務與備份寫入，並匯出加密備份。完成後可按「啟動」恢復。確定繼續？",
                        "隔離主庫", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2)==DialogResult.Yes)
                    ActionRun(new[]{"isolate"});
            });
            AddMaintenanceControls();
            status.Text="以本機 Rancher Desktop 的 Moby 引擎建立獨立部署。請選「安裝 / 重試」。";
        }
    }
    [STAThread] public static int Main(string[] args) {
        if (args.Length >= 2 && args[0] == "--home") {
            home=Path.GetFullPath(args[1]); args=args.Skip(2).ToArray(); customHome=true;
        }
        if (args.Length == 1 && args[0] == "--uninstall-window") return UninstallWindow();
        if (args.Length != 0) { Dictionary<string,object> view; return Run(args,out view); }
        Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new Window()); return 0;
    }
}
