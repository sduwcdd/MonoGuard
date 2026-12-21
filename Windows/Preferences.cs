using System.Diagnostics;
using System.Runtime.InteropServices;

namespace MonoGuard;

internal sealed partial class Dashboard
{
    bool trayOnClose,exiting;
    static string TrayFile=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"MonoGuard","mini-window");
    static string StartupFile=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Startup),"MonoGuard.lnk");

    // Only edit shortcuts created by this app. No registry entries or elevated launch.
    internal static string Startup(string path,bool? enable=null)
    {
        const string marker="MonoGuard · 启动时只读";
        if(!File.Exists(path) && enable!=true) return "";
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
        dynamic link=shell.CreateShortcut(path);
        try
        {
            if(File.Exists(path) && ((string)link.Description!=marker || (string)link.Arguments!=""))
                throw new IOException("启动目录中有其他同名快捷方式");
            string target=(string)link.TargetPath;
            if(enable==false) File.Delete(path);
            if(enable==true)
            {
                link.TargetPath=Environment.ProcessPath!;
                link.WorkingDirectory=AppContext.BaseDirectory;
                link.Description=marker;
                link.Save();
            }
            return target;
        }
        finally { Marshal.FinalReleaseComObject(link);Marshal.FinalReleaseComObject(shell); }
    }

    internal static void SaveOptions(string? shortcut,string flag,bool start,bool small)
    {
        string previous=shortcut==null?"":Startup(shortcut);
        bool old=File.Exists(flag);
        void SetFlag(bool value)
        {
            if(value)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(flag)!);
                using var file=new FileStream(flag,FileMode.CreateNew,FileAccess.Write);
            }
            else File.Delete(flag);
        }
        if(old!=small) SetFlag(small);
        try
        {
            if(shortcut==null) return;
            if(start ? previous!=Environment.ProcessPath : previous!="") Startup(shortcut,start);
            if(!string.Equals(Startup(shortcut),start?Environment.ProcessPath:"",StringComparison.OrdinalIgnoreCase)) throw new IOException();
        }
        catch
        {
            if(old!=small) SetFlag(old);
            throw;
        }
    }

    void Preferences()
    {
        using var form=new Form {Text="设置",Font=Font,BackColor=Paper,FormBorderStyle=FormBorderStyle.FixedDialog,
            StartPosition=FormStartPosition.CenterParent,MaximizeBox=false,MinimizeBox=false,AutoScaleMode=AutoScaleMode.None};
        _=form.Handle;
        float d=test?previewScale:form.DeviceDpi/96f;
        int Px(int v)=>(int)Math.Round(v*d);
        form.Font=new Font(Font.FontFamily,Px(14),GraphicsUnit.Pixel);
        form.ClientSize=new Size(Px(420),Px(364));
        void Add(Control c,int x,int y,int w,int h)
        {
            c.SetBounds(Px(x),Px(y),Px(w),Px(h));
            form.Controls.Add(c);
        }
        void TextAt(string text,int y,int size,Color color,int width=378)
        {
            Add(new Label{Text=text,ForeColor=color,Font=new Font(Font.FontFamily,Px(size),size>14?FontStyle.Bold:FontStyle.Regular,
                GraphicsUnit.Pixel),TextAlign=ContentAlignment.MiddleLeft},22,y,width,30);
        }
        TextAt("启动与关闭",14,19,Ink);
        var start=new CheckBox{Text="开机自启动",ForeColor=Ink,AutoSize=false};
        Add(start,24,56,360,28);
        string target="";
        try { if(!test) target=Startup(StartupFile);start.Checked=target!=""; }
        catch { start.Enabled=false; }
        TextAt(!start.Enabled?"启动项冲突或不可读，暂不能修改。":
            target!="" && target!=Environment.ProcessPath?"应用位置已变，保存后将更新启动路径。":"登录后以只读模式打开，不会自动联网。",86,13,Muted);
        TextAt("关闭主窗口时",123,15,Ink);
        var quit=new RadioButton {Text="直接退出",Checked=!trayOnClose,ForeColor=Ink};
        var small=new RadioButton {Text="最小化到系统托盘",Checked=trayOnClose,ForeColor=Ink};
        Add(quit,24,158,136,30);Add(small,170,158,220,30);
        TextAt("后台继续检测和跟随。单击图标打开，右键退出。",190,13,Muted);
        var folder=new ActionButton("打开 ProxyBridge 配置目录"){Unit=d};
        Add(folder,22,232,224,40);
        var check=new ActionButton("检查更新"){Unit=d,Style="copy"};
        Add(check,256,232,142,40);
        using var cancellation=new CancellationTokenSource();
        form.FormClosed+=(_,_)=>cancellation.Cancel();
        check.Click+=async (_,_)=>await Update(form,check,cancellation.Token);
        folder.Click+=(_,_)=>{
            try
            {
                if(!Directory.Exists(Audit.DirectoryPath)) throw new DirectoryNotFoundException();
                Process.Start(new ProcessStartInfo(Audit.DirectoryPath){UseShellExecute=true});
            }
            catch { MessageBox.Show(form,"无法打开 ProxyBridge 配置目录。"); }
        };
        var save=new ActionButton("保存"){Style="primary",Unit=d};
        var cancel=new ActionButton("取消"){Unit=d,DialogResult=DialogResult.Cancel};
        TextAt("MonoGuard "+Release.Current,304,13,Muted,152);
        Add(cancel,186,298,100,40);Add(save,298,298,100,40);
        form.AcceptButton=save;form.CancelButton=cancel;
        save.Click+=(_,_)=>{
            if(test) throw new InvalidOperationException();
            try
            {
                if(start.Enabled && Startup(StartupFile)!=target) { MessageBox.Show(form,"启动项已变化，请重新打开设置。");return; }
                SaveOptions(start.Enabled?StartupFile:null,TrayFile,start.Checked,small.Checked);
                trayOnClose=small.Checked;
                form.Close();
            }
            catch { MessageBox.Show(form,"未能保存，请检查应用目录和登录启动项。"); }
        };
        if(test)
        {
            foreach(Control c in form.Controls)
                if(!form.ClientRectangle.Contains(c.Bounds) || form.Controls.Cast<Control>().Any(other=>other!=c && c.Bounds.IntersectsWith(other.Bounds)))
                    throw new InvalidOperationException("设置控件重叠 "+c.Text);
            CaptureDialog(form,$"windows-settings-{d*100:0}.png");
            return;
        }
        form.ShowDialog(this);
    }

    static void CaptureDialog(Form panel,string output,params Control[] hidden)
    {
        using var bitmap=new Bitmap(panel.ClientSize.Width,panel.ClientSize.Height);
        using var g=Graphics.FromImage(bitmap);
        g.Clear(Paper);
        foreach(Control c in panel.Controls)
        {
            if(hidden.Contains(c)) continue;
            _=c.Handle;
            using var piece=new Bitmap(c.Width,c.Height);
            c.DrawToBitmap(piece,c.ClientRectangle);
            g.DrawImageUnscaled(piece,c.Location);
        }
        bitmap.Save(output);
    }

    NotifyIcon? tray;

    void DisposeTray()
    {
        if(tray==null) return;
        tray.Visible=false;
        tray.ContextMenuStrip?.Dispose();
        tray.Dispose();
        tray=null;
    }

    void ShowTray(bool preview=false)
    {
        void Restore()
        {
            Show();
            WindowState=FormWindowState.Normal;
            if(!test) Activate();
            DisposeTray();
        }
        var menu=new ContextMenuStrip();
        menu.Items.Add("打开 MonoGuard",null,(_,_)=>Restore());
        menu.Items.Add("退出",null,(_,_)=>{
            Restore();
            exiting=true;
            try { Close(); } finally { exiting=false; }
        });
        tray=new NotifyIcon {Icon=Icon??SystemIcons.Application,Text="MonoGuard · "+status,ContextMenuStrip=menu};
        tray.MouseClick+=(_,e)=>{ if(e.Button==MouseButtons.Left) Restore(); };
        if(preview) return;
        tray.Visible=true;
        Hide();
    }
}
