// Lab driver. The GUI below belongs to the separate trusted verifier, not the installer.
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Windows.Forms;
using Kagishiro.WindowsPreview;

internal static class Acceptance
{
    [STAThread]
    private static int Main(string[] args)
    {
        const string version = "0.1.0-preview.3";
        const string protocol = "kagishiro-persistent-v1";
        try
        {
            string manifest = Path.Combine(args[1], "release-manifest.json");
            string pin = File.ReadAllText(args[2]).Trim();
            if (args[0] == "gui")
            {
                Application.EnableVisualStyles();
                using (var form = new VerifierForm())
                {
                    form.StartPosition = FormStartPosition.Manual;
                    form.Location = new Point(-30000, -30000);
                    form.ShowInTaskbar = false;
                    form.Show();
                    form.Controls.Find("pin", true)[0].Text = pin;
                    form.Controls.Find("manifest", true)[0].Text = manifest;
                    ((Button)form.Controls.Find("verify", true)[0]).PerformClick();
                    string result = form.Controls.Find("result", true)[0].Text;
                    using (var bitmap = new Bitmap(form.Width, form.Height))
                    {
                        form.DrawToBitmap(bitmap, new Rectangle(Point.Empty, form.Size));
                        bitmap.Save(args[3], ImageFormat.Png);
                    }
                    bool ok = result.StartsWith("通過", StringComparison.Ordinal);
                    Console.WriteLine(ok ? "GUI_ACCEPTED" : result.Split('\n')[result.Split('\n').Length - 1].Trim());
                    return ok ? 0 : 1;
                }
            }
            string prefix = Path.Combine(args[1], "Kagishiro-" + version);
            if (args[0] == "verify")
                ReleaseGate.Verify(manifest, prefix + "-windows-x64-setup.exe", prefix + "-chrome-offline.zip", pin, version, protocol);
            else if (args[0] == "stage")
            {
                string digest;
                string staged = ReleaseGate.VerifyAndStagePlugin(manifest, prefix + "-windows-x64-setup.exe",
                    prefix + "-chrome-offline.zip", pin, version, protocol, args[3], out digest);
                if (ReleaseGate.Sha256File(staged) != digest) throw new InvalidDataException("STAGED_MISMATCH");
            }
            else throw new ArgumentException("Unexpected action");
            Console.WriteLine("ACCEPTED");
            return 0;
        }
        catch (Exception e) { Console.WriteLine(e.Message); return 1; }
    }
}
