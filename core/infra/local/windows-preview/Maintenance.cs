using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;

internal static partial class Setup {
    static string MaintenanceImagePath() {
        string location = Assembly.GetExecutingAssembly().Location;
        return location.Length > 0 ? location :
            Path.GetFullPath(Environment.GetEnvironmentVariable("KG_UNINSTALL_IMAGE"));
    }

    static FileStream MaintenanceLock() {
        Directory.CreateDirectory(home);
        return new FileStream(Path.Combine(home,"installer.lock"), FileMode.OpenOrCreate,
                              FileAccess.ReadWrite, FileShare.None);
    }

    static bool SamePath(string a, string b) {
        return String.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase);
    }

    // Validate every existing component before enumerating, hashing or removing a product file.
    static void RegularPath(string path) {
        for (string p=Path.GetFullPath(path); !String.IsNullOrEmpty(p); p=Path.GetDirectoryName(p)) {
            if ((File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("維護路徑含重新解析點，請核對原安裝。");
        }
    }
    static void RegularTree(string dir) {
        RegularPath(dir);
        foreach (string child in Directory.GetFileSystemEntries(dir)) {
            RegularPath(child);
            if (Directory.Exists(child)) RegularTree(child);
        }
    }

    static string InstalledEntry() { return Path.Combine(home,Path.GetFileName(Original)); }
    static string EntryLink() {
        string dir=customHome ? home : Environment.GetFolderPath(Environment.SpecialFolder.Programs);
        return Path.Combine(dir,"Kagishiro Windows Preview.lnk");
    }
    static bool OwnShortcut(string link, string installed) {
        if (!File.Exists(link)) return false;
        RegularPath(link);
        object shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        object entry=shell.GetType().InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell,new object[]{link});
        string target=(string)entry.GetType().InvokeMember("TargetPath",BindingFlags.GetProperty,null,entry,null);
        string args=(string)entry.GetType().InvokeMember("Arguments",BindingFlags.GetProperty,null,entry,null);
        return !String.IsNullOrEmpty(target) && SamePath(target,installed) &&
               args==(customHome ? "--home "+Quote(home) : "");
    }
    static string ScopeText() {
        return "將停止並移除此部署的來源與備份服務容器、專屬網路、本版程式、安裝捷徑。\n"+
               "保留所有資料卷，包括 Vault、異構備份、簽署與進度資料。\n"+
               "保留本機私有部署材料、身分與公開指紋，根目錄為 "+home+"。\n"+
               "保留 Chrome\\extension、Chrome\\profile、CA 憑證與既有信任、已驗證的離線插件快取及 Rancher 共用映像。\n"+
               "只操作這個部署。可用原 Windows 使用者及同一版安裝包重新安裝。\n\n確定解除安裝並保留上述資料？";
    }
    static Dictionary<string,object> ExecuteMaintenance(string action) {
        string releases=Path.Combine(home,"releases");
        RegularPath(home);
        if (Directory.Exists(releases)) RegularPath(releases);
        string expected=Path.Combine(releases,Version+"-"+FileHash(Original).Substring(0,16));
        if (Directory.Exists(expected)) RegularTree(expected);
        string release=Runtime();
        if (!SamePath(release,expected)) throw new InvalidDataException("版本目錄不同。");
        string link=EntryLink(), installed=InstalledEntry();
        bool removeLink=false, removeEntry=false;
        if (action=="uninstall") {
            if (File.Exists(installed)) {
                RegularPath(installed);
                if (FileHash(installed)!=FileHash(Original)) throw new InvalidDataException("已安裝的 EXE 與本版摘要不同。");
                if (SamePath(installed,Original) && Assembly.GetExecutingAssembly().Location.Length>0)
                    throw new IOException("請從已安裝視窗的「解除安裝（保留資料）」或原始發行包執行。");
                removeEntry=true;
            }
            removeLink=OwnShortcut(link,installed);
        }
        string receipt=Python(release,"core/infra/local/windows-preview/owner.py",action,home,"18443");
        var result=Json.Deserialize<Dictionary<string,object>>(receipt);
        if (action=="uninstall") {
            if (removeLink) File.Delete(link);
            if (removeEntry) File.Delete(installed);
            RegularTree(release);
            Directory.Delete(release,true);
            result["removedRuntime"]=true; result["removedEntry"]=removeEntry; result["removedShortcut"]=removeLink;
            result["retainedHome"]=home;
        }
        return result;
    }

    // Windows locks a running PE. Load the same local assembly into memory in a stock Windows
    // PowerShell process, then release the installed PE. No file or window from another project is used.
    static void HandOff(Form window) {
        string ps=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
                              "WindowsPowerShell","v1.0","powershell.exe");
        string program="$ErrorActionPreference='Stop';"+
            "$p=Get-Process -Id ([int]$env:KG_UNINSTALL_PARENT) -ErrorAction SilentlyContinue;"+
            "if($p -and !$p.WaitForExit(30000)){throw 'Installer window is still open'};"+
            "$a=[Reflection.Assembly]::Load([IO.File]::ReadAllBytes($env:KG_UNINSTALL_IMAGE));"+
            "$v=if($env:KG_UNINSTALL_CUSTOM -eq '1'){@('--home',$env:KG_UNINSTALL_HOME,'--uninstall-window')}else{@('--uninstall-window')};"+
            "exit $a.EntryPoint.Invoke($null,(,[string[]]$v))";
        var start=new ProcessStartInfo(ps,"-NoLogo -NoProfile -NonInteractive -STA -EncodedCommand "+
            Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(program))) {
                UseShellExecute=false, CreateNoWindow=true, WindowStyle=ProcessWindowStyle.Hidden };
        start.EnvironmentVariables["KG_UNINSTALL_PARENT"]=Process.GetCurrentProcess().Id.ToString();
        start.EnvironmentVariables["KG_UNINSTALL_HOME"]=home;
        start.EnvironmentVariables["KG_UNINSTALL_IMAGE"]=Original;
        start.EnvironmentVariables["KG_UNINSTALL_CUSTOM"]=customHome?"1":"0";
        Process.Start(start).Dispose(); window.Close();
    }

    static int UninstallWindow() {
        if (MessageBox.Show(ScopeText(),"解除安裝（保留資料）",MessageBoxButtons.YesNo,MessageBoxIcon.Question,
                            MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return 0;
        Dictionary<string,object> view;
        int status=Run(new[]{"uninstall"},out view);
        MessageBox.Show(status==0 ? "已解除安裝，資料保留於 "+home : Convert.ToString(view["reason"]),
                        "Kagishiro Windows Preview");
        return status;
    }

    sealed partial class Window {
        void AddMaintenanceControls() {
            Add("保留資料重建",()=>ActionRun(new[]{"rebuild"}));
            Add("解除安裝（保留資料）",()=>{
                if (SamePath(Original,InstalledEntry())) { HandOff(this); return; }
                if (MessageBox.Show(this,ScopeText(),"解除安裝（保留資料）",MessageBoxButtons.YesNo,
                                MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)==DialogResult.Yes)
                    ActionRun(new[]{"uninstall"});
            });
        }
    }
}
