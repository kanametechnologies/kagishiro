using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static partial class Setup {
    // Unlike lifecycle receipts, grants and local codes only travel over anonymous pipes.
    static Dictionary<string,object> EnrollmentOperation(string action, object input) {
        using (MaintenanceLock()) return InvokeEnrollment(action, input);
    }

    static Dictionary<string,object> InvokeEnrollment(string action, object input) {
        string release = Runtime();
        string script = Path.Combine(release, "core", "infra", "local", "windows-preview", "enrollment.py");
        var si = new ProcessStartInfo(Path.Combine(release, "runtime", "python.exe"),
            "-B -X utf8 " + Quote(script) + " " + Quote(home) + " " + Quote(action)) {
            WorkingDirectory = release, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardError = true, RedirectStandardOutput = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        };
        using (var process = Process.Start(si)) {
            var output = process.StandardOutput.ReadToEndAsync();
            var errors = process.StandardError.ReadToEndAsync();
            var bytes = Utf8.GetBytes(Json.Serialize(input));
            process.StandardInput.BaseStream.Write(bytes, 0, bytes.Length);
            process.StandardInput.Close();
            process.WaitForExit();
            if (process.ExitCode != 0) throw new InvalidOperationException(errors.Result.Trim());
            return Json.Deserialize<Dictionary<string,object>>(output.Result);
        }
    }

    sealed partial class Window {
        void AddEnrollmentControls() {
            Add("首機授權與本機驗證碼", () => {
                using (var dialog = new EnrollmentDialog()) dialog.ShowDialog(this);
            });
        }
    }

    sealed class EnrollmentDialog : Form {
        readonly FlowLayoutPanel body = new FlowLayoutPanel {Dock=DockStyle.Fill, AutoScroll=true,
            FlowDirection=FlowDirection.TopDown, WrapContents=false, Padding=new Padding(10)};
        readonly TextBox scope = Field("安裝公開資料", true, true);
        readonly TextBox key = Field("設備公開 JWK", false, false);
        readonly TextBox fingerprint = Field("設備指紋", false, false);
        readonly TextBox grant = Field("本次單次授權", true, false);
        readonly TextBox codes = Field("本機測試驗證碼", true, false);
        readonly TextBox ownerCode = Field("本機 Owner 碼", false, false);
        readonly TextBox mfaCode = Field("本機 MFA 碼", false, false);
        readonly TextBox extension = Field("專用插件 origin", false, false);
        readonly CheckBox compared = new CheckBox {Text="我已在可信插件核對部署、Vault 及設備指紋", AutoSize=true};
        readonly Label result = new Label {AutoSize=true, MaximumSize=new Size(650,0)};
        readonly Timer expire = new Timer {Interval=90000};
        bool linked;

        static TextBox Field(string name, bool readOnly, bool multiline) {
            return new TextBox {AccessibleName=name, Width=630, ReadOnly=readOnly,
                Multiline=multiline, Height=multiline ? 65 : 26, TabStop=true};
        }

        void LabelText(string value) {
            body.Controls.Add(new Label {Text=value, AutoSize=true, MaximumSize=new Size(630,0)});
        }

        void ButtonFor(string text, Action action) {
            var button = new Button {Text=text, AutoSize=true};
            button.Click += (sender,e) => action();
            body.Controls.Add(button);
        }

        async void Run(string action, object input, Action<Dictionary<string,object>> success) {
            body.Enabled=false;
            result.Text="正在核對本機部署…";
            try {
                var view=await Task.Run(() => EnrollmentOperation(action,input));
                if (IsDisposed) return;
                result.Text="";
                success(view);
            } catch (Exception error) {
                if (!IsDisposed) result.Text=error.GetBaseException().Message;
            } finally {if (!IsDisposed) body.Enabled=true;}
        }

        void RefreshScope() {
            Run("status", new {}, view => {
                linked=Convert.ToInt32(view["linked"])>0;
                scope.Text="部署  " + view["deployment"] + Environment.NewLine + "Vault  " + view["vault"]
                    + Environment.NewLine + "本機入口  " + view["origin"] + "     已連結設備  " + view["linked"];
                extension.Text=Convert.ToString(view["extension"]);
                result.Text=Convert.ToBoolean(view["active"]) ? "已安裝公開綁定，可關閉本視窗並開啟管理後臺。"
                    : linked ? "首機已連結。請使用原插件產生公開授權檔，繼續步驟 3。" : "空白部署。請從專用 Chrome 開啟插件的設備頁。";
            });
        }

        void Authorize() {
            if (linked || !compared.Checked) {result.Text="請先核對本次安裝及尚未註冊的設備。"; return;}
            try {
                var publicKey=Json.Deserialize<Dictionary<string,object>>(key.Text);
                var input=new {key=publicKey,fingerprint=fingerprint.Text.Trim(),ownerCode=ownerCode.Text,mfaCode=mfaCode.Text};
                ownerCode.Clear(); mfaCode.Clear(); codes.Clear();
                Run("authorize", input, view => {
                    grant.Text=Convert.ToString(view["grant"]);
                    expire.Stop(); expire.Start();
                    result.Text="將這次授權填入可信插件，在插件輸入 Master Password，選「設定或續辦首機」。";
                });
            } catch {result.Text="請貼上插件顯示的公開 JWK。";}
        }

        void ActivateManagement() {
            using (var dialog=new OpenFileDialog {Title="選擇可信插件匯出的公開綁定檔", Filter="公開綁定 (*.json)|*.json"}) {
                if (dialog.ShowDialog(this)!=DialogResult.OK) return;
                Run("activate",new {publicFile=dialog.FileName,extension=extension.Text.Trim()}, view => {
                    grant.Clear(); codes.Clear(); linked=true;
                    result.Text="公開簽章已驗證。關閉本視窗，選「管理後臺」並從插件確認登入。";
                });
            }
        }

        public EnrollmentDialog() {
            Text="Kagishiro 首機授權與本機驗證碼"; ClientSize=new Size(700,725);
            Font=new Font("Microsoft JhengHei UI",10); StartPosition=FormStartPosition.CenterParent; Controls.Add(body);
            LabelText("1. 在專用 Chrome 的插件設備頁核對本次安裝，展開公開金鑰並複製 JWK 及設備指紋。");
            body.Controls.Add(scope); ButtonFor("重新核對安裝",RefreshScope);
            LabelText("設備公開 JWK"); body.Controls.Add(key);
            LabelText("設備指紋"); body.Controls.Add(fingerprint); body.Controls.Add(compared);
            LabelText("2. 顯示本機測試用 Owner／MFA 碼，分別填入下方以授權首機。日後管理登入可從此重新取得。");
            ButtonFor("顯示本機測試碼",() => Run("codes",new {},v => {
                codes.Text="Owner  "+v["ownerCode"]+"     MFA  "+v["mfaCode"]; }));
            body.Controls.Add(codes);
            ownerCode.UseSystemPasswordChar=true; mfaCode.UseSystemPasswordChar=true;
            LabelText("本機 Owner 碼"); body.Controls.Add(ownerCode);
            LabelText("本機 MFA 碼"); body.Controls.Add(mfaCode);
            ButtonFor("授予這台設備一次首機註冊",Authorize); body.Controls.Add(grant);
            LabelText("3. 首機完成後，在插件設備頁選「設定本機管理登入」，輸入原密碼並下載公開授權檔。核對插件網址開頭與下方一致。");
            body.Controls.Add(extension); ButtonFor("驗證公開授權檔並啟用管理後臺",ActivateManagement);
            body.Controls.Add(result);
            expire.Tick+=(s,e)=>{grant.Clear();expire.Stop();};
            Shown+=(s,e)=>RefreshScope();
            FormClosed+=(s,e)=>{expire.Dispose();grant.Clear();codes.Clear();};
        }
    }
}
