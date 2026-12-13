using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace Kagishiro.WindowsPreview
{
    public sealed class VerifierForm : Form
    {
        private readonly TextBox pin = new TextBox { Name = "pin" };
        private readonly TextBox manifest = new TextBox { Name = "manifest", ReadOnly = true };
        private readonly TextBox result = new TextBox { Name = "result", ReadOnly = true, Multiline = true,
            ScrollBars = ScrollBars.Both, WordWrap = false };
        private const string Version = "0.1.0-preview.3";
        private const string Protocol = "kagishiro-persistent-v1";

        public VerifierForm()
        {
            Text = "Kagishiro 發布檔案離線核對";
            Font = new Font("Microsoft JhengHei UI", 10);
            AutoScaleMode = AutoScaleMode.Font;
            ClientSize = new Size(750, 415);
            MinimumSize = new Size(690, 410);
            var grid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 6, Padding = new Padding(12) };
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); grid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            Controls.Add(grid);
            AddWide(grid, new Label { Text = "輸入事先經獨立管道核對的發布者憑證 SHA-256 指紋", AutoSize = true }, 0);
            AddWide(grid, pin, 1);
            AddWide(grid, new Label { Text = "選取發布目錄的 release-manifest.json，兩個安裝檔與簽章檔須在同一目錄。", AutoSize = true }, 2);
            manifest.Dock = DockStyle.Fill;
            grid.Controls.Add(manifest, 0, 3);
            var browse = new Button { Text = "選取清單…", AutoSize = true };
            browse.Click += delegate {
                using (var dialog = new OpenFileDialog { Filter = "發布清單|release-manifest.json", CheckFileExists = true })
                {
                    if (dialog.ShowDialog(this) == DialogResult.OK) manifest.Text = dialog.FileName;
                }
            };
            grid.Controls.Add(browse, 1, 3);
            var verify = new Button { Name = "verify", Text = "核對兩個發布檔案", AutoSize = true, Anchor = AnchorStyles.Left };
            verify.Click += VerifySelection;
            grid.Controls.Add(verify, 0, 4);
            grid.RowStyles.Add(new RowStyle()); grid.RowStyles.Add(new RowStyle()); grid.RowStyles.Add(new RowStyle());
            grid.RowStyles.Add(new RowStyle()); grid.RowStyles.Add(new RowStyle()); grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            AddWide(grid, result, 5);
        }

        private static void AddWide(TableLayoutPanel grid, Control control, int row)
        {
            grid.Controls.Add(control, 0, row);
            grid.SetColumnSpan(control, 2);
            control.Dock = DockStyle.Fill;
        }

        private void VerifySelection(object sender, EventArgs args)
        {
            try
            {
                Cursor = Cursors.WaitCursor;
                string directory = Path.GetDirectoryName(Path.GetFullPath(manifest.Text));
                var m = ReleaseGate.Verify(manifest.Text,
                    Path.Combine(directory, "Kagishiro-" + Version + "-windows-x64-setup.exe"),
                    Path.Combine(directory, "Kagishiro-" + Version + "-chrome-offline.zip"),
                    pin.Text.Trim(), Version, Protocol);
                result.Text = String.Join(Environment.NewLine, new[] { "通過：兩個檔案與已簽署的清單相符。", m.platform + "   " + m.version,
                    "協議  " + m.protocol, "來源 commit  " + m.commit, "建置輸入 SHA-256  " + m.sourceTree,
                    "EXE  " + m.setup.sha256, "ZIP  " + m.plugin.sha256 });
            }
            catch (Exception e) { result.Text = "停止，請勿執行或載入檔案。" + Environment.NewLine + e.Message; }
            finally { Cursor = Cursors.Default; }
        }
    }

    internal static class Verifier
    {
        [STAThread]
        private static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new VerifierForm());
        }
    }
}
