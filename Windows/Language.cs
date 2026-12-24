using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text;
using System.Text.RegularExpressions;

namespace MonoGuard;

internal sealed record Language(string Preferences,string Backup,string ProcessName,string Title)
{
    const string US="en-US,en,zh-CN,zh";
    internal record Original(string? Accept,string? Selected);
    static bool Valid(string? value) => value==null || (value.Length<=2048 && Regex.IsMatch(value,@"\A[a-zA-Z0-9, _-]*\z"));
    static bool Linked(string path) => (File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0;

    public static IEnumerable<Language> Profiles()
    {
        string app=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        foreach(var (browser,folder,exe) in new[]{("Chrome",@"Google\Chrome","chrome"),("Edge",@"Microsoft\Edge","msedge")})
        {
            string root=Path.Combine(app,folder,"User Data");
            if(!Directory.Exists(root) || Linked(root)) continue;
            foreach(string dir in Directory.GetDirectories(root))
            {
                string name=Path.GetFileName(dir);
                if(!Regex.IsMatch(name,@"\A(Default|Profile [0-9]+)\z") || Linked(dir)) continue;
                var file=Path.Combine(dir,"Preferences");
                if(File.Exists(file) && !Linked(file)) yield return new(file,
                    Path.Combine(app,"MonoGuard","Language",browser+"-"+name+".json"),exe,browser+" · "+name);
            }
        }
    }

    internal static string CheckPage
    {
        get
        {
            using var page=new StreamReader(typeof(Language).Assembly.GetManifestResourceStream("language-check.html")!);
            return page.ReadToEnd();
        }
    }

    internal void OpenCheck()
    {
        var rel=ProcessName=="chrome"?@"Google\Chrome\Application\chrome.exe":@"Microsoft\Edge\Application\msedge.exe";
        var exe=new[]{Environment.SpecialFolder.ProgramFiles,Environment.SpecialFolder.ProgramFilesX86,Environment.SpecialFolder.LocalApplicationData}
            .Select(folder=>Path.Combine(Environment.GetFolderPath(folder),rel)).First(File.Exists);
        var dir=Path.GetDirectoryName(Backup)!;
        Directory.CreateDirectory(dir);
        string page=Path.Combine(dir,"language-check.html");
        if(!File.Exists(page)) {
            using var f=new FileStream(page,FileMode.CreateNew,FileAccess.Write,FileShare.None);
            f.Write(Encoding.UTF8.GetBytes(CheckPage));
        }
        if(Linked(page) || File.ReadAllText(page)!=CheckPage) throw new IOException();
        var info=new ProcessStartInfo(exe) { UseShellExecute=false };
        info.ArgumentList.Add("--profile-directory="+Path.GetFileName(Path.GetDirectoryName(Preferences)));
        info.ArgumentList.Add(new Uri(page).AbsoluteUri);
        Process.Start(info)?.Dispose();
    }

    public bool Running()
    {
        var all=Process.GetProcessesByName(ProcessName);
        foreach(var p in all) p.Dispose();
        return all.Length>0;
    }

    internal enum Result { Wait, Applied, Configured, Restored, Manual, Original, Consent, Failed }

    internal static Dictionary<Language,Result> UpdateAll(Dictionary<Language,Original?> selected,
        HashSet<Language> paused,bool useUS,bool restore,Func<bool> blocked)
    {
        var results=new Dictionary<Language,Result>();
        foreach(var (profile,approval) in selected)
        {
            if(!restore && paused.Contains(profile)) { results[profile]=Result.Manual;continue; }
            try { results[profile]=profile.Update(useUS,blocked,approval); }
            catch { results[profile]=Result.Failed; }
            if(results[profile] is Result.Manual or Result.Consent) paused.Add(profile);
        }
        return results;
    }
    // Accept and Selected stay at the top level so 0.4.2 backups can be upgraded.
    sealed record Saved(string? Accept,string? Selected,Original? Account=null);
    sealed record Layer(int Start,int End,JsonObject Fields)
    {
        public Original Values=>new(Fields["accept_languages"]?.GetValue<string>(),Fields["selected_languages"]?.GetValue<string>());
        public byte[] Encode(Original value)
        {
            void Set(string key,string? text)
            {
                if(text==null) Fields.Remove(key);
                else Fields[key]=text;
            }
            Set("accept_languages",value.Accept);
            Set("selected_languages",value.Selected);
            return Encoding.UTF8.GetBytes(Fields.ToJsonString());
        }
    }

    static (Layer Local,Layer? Account) Layers(byte[] data)
    {
        var reader=new Utf8JsonReader(data);
        Layer? local=null,account=null;
        bool inAccount=false,seenAccount=false;
        while(reader.Read())
        {
            if(reader.TokenType!=JsonTokenType.PropertyName) continue;
            if(reader.CurrentDepth==1)
            {
                inAccount=reader.ValueTextEquals("account_values");
                if(inAccount)
                {
                    if(seenAccount || !reader.Read() || reader.TokenType!=JsonTokenType.StartObject) throw new InvalidDataException();
                    seenAccount=true;
                    continue;
                }
            }
            if(reader.CurrentDepth!=(inAccount?2:1) || !reader.ValueTextEquals("intl")) continue;
            if((inAccount?account:local)!=null || !reader.Read() || reader.TokenType!=JsonTokenType.StartObject)
                throw new InvalidDataException();
            int start=checked((int)reader.TokenStartIndex);
            reader.Skip();
            int end=checked((int)reader.BytesConsumed);
            var layer=new Layer(start,end,JsonNode.Parse(data.AsSpan(start,end-start))!.AsObject());
            Check(layer.Values);
            if(inAccount) account=layer;
            else local=layer;
        }
        return (local??throw new InvalidDataException(),account);
    }

    static void Check(Original values)
    {
        if(!Valid(values.Accept) || !Valid(values.Selected)) throw new InvalidDataException();
    }

    static Original? AccountTarget(Original? value) => value==null?null:
        new(value.Accept==null?null:US,value.Selected==null?null:US);

    FileStream Open(bool readOnly)
    {
        if(Linked(Preferences) || Linked(Path.GetDirectoryName(Preferences)!) || new FileInfo(Preferences).Length>32*1024*1024)
            throw new InvalidDataException();
        return new FileStream(Preferences,FileMode.Open,FileAccess.Read,(readOnly?FileShare.ReadWrite:FileShare.Read)|FileShare.Delete);
    }

    internal Original? AccountChange()
    {
        using var file=Open(true);
        var data=new byte[checked((int)file.Length)];
        file.ReadExactly(data);
        var account=Layers(data).Account?.Values;
        return account==AccountTarget(account)?null:account;
    }

    public Result Update(bool useUS,Func<bool> blocked,Original? approved=null)
    {
        bool pending=File.Exists(Backup);
        if(!useUS && !pending) return Result.Original;
        bool readOnly=blocked();
        if(readOnly && !useUS) return Result.Wait;
        using var file=Open(readOnly);
        var data=new byte[checked((int)file.Length)];
        file.ReadExactly(data);
        var (local,account)=Layers(data);
        var current=local.Values;
        var remote=account?.Values;
        var us=new Original(US,US);
        var target=AccountTarget(remote);
        if(pending && (Linked(Backup) || new FileInfo(Backup).Length>65536)) throw new InvalidDataException();
        var prior=pending?File.ReadAllBytes(Backup):null;
        var saved=prior==null?new Saved(current.Accept,current.Selected):
            JsonSerializer.Deserialize<Saved>(prior)??throw new InvalidDataException();
        var original=new Original(saved.Accept,saved.Selected);
        Check(original);
        if(saved.Account!=null) Check(saved.Account);
        if(pending && current!=us && (useUS || current!=original)) return Result.Manual;
        if(saved.Account!=null && remote!=AccountTarget(saved.Account) && (useUS || remote!=saved.Account))
            return Result.Manual;
        if(useUS && current==us && remote==target) return Result.Configured;
        if(useUS && remote!=target)
        {
            if(approved!=remote) return Result.Consent;
            saved=saved with {Account=remote};
        }
        if(readOnly) return Result.Wait;
        var desired=useUS?us:original;
        var desiredAccount=useUS?target:saved.Account??remote;
        if(!useUS && current==desired && remote==desiredAccount) { File.Delete(Backup);return Result.Restored; }

        var patches=new List<(Layer Layer,Original Value)>();
        if(current!=desired) patches.Add((local,desired));
        if(remote!=desiredAccount) patches.Add((account!,desiredAccount!));
        string suffix="."+Guid.NewGuid().ToString("N")+".tmp";
        string temp=Preferences+suffix,copy=Backup+suffix;
        bool staged=false;
        try
        {
            using(var output=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            {
                int pos=0;
                foreach(var (layer,value) in patches.OrderBy(p=>p.Layer.Start))
                {
                    output.Write(data.AsSpan(pos,layer.Start-pos));
                    output.Write(layer.Encode(value));
                    pos=layer.End;
                }
                output.Write(data.AsSpan(pos));
                output.Flush(true);
            }
            if(useUS)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Backup)!);
                using var save=new FileStream(copy,FileMode.CreateNew,FileAccess.Write,FileShare.None);
                staged=true;
                JsonSerializer.Serialize(save,saved);
                save.Flush(true);
            }
            if(blocked() || !File.ReadAllBytes(Preferences).SequenceEqual(data) ||
                (prior!=null && !File.ReadAllBytes(Backup).SequenceEqual(prior))) return Result.Wait;
            if(useUS) File.Move(copy,Backup,pending);
            File.Replace(temp,Preferences,null);
            if(!useUS) File.Delete(Backup);
            return useUS?Result.Applied:Result.Restored;
        }
        finally
        {
            if(File.Exists(temp)) File.Delete(temp);
            if(staged && File.Exists(copy)) File.Delete(copy);
        }
    }
}

internal sealed partial class Dashboard
{
    Dictionary<Language,Language.Original?> selectedLanguages=new();
    readonly HashSet<Language> pausedLanguages=new();
    Language? language=>selectedLanguages.Keys.FirstOrDefault();
    bool languagePaused=>pausedLanguages.Count>0;
    bool followLanguage,waitingForBrowser;
    string languageMessage="未开启";
    void CheckLanguage(bool stopping=false)
    {
        waitingForBrowser=false;
        if(language==null || test) return;
        var current=language;
        bool off=!followLanguage || stopping || !querying || guard.OffConfirmed(Now);
        if(!off && (guard.State!=Link.Online || guard.Result==null || Now>=guard.Next)) return;
        bool useUS=!off && guard.Result?.Country=="US";
        int version=guard.Version;
        bool Blocked()
        {
            if(current.Running()) return true;
            if(!useUS) return false;
            if(version!=guard.Version || Now>=guard.Next || Local.Read().State!=Link.Online || watch.Changed())
            { Reset();nextLocal=0;return true; }
            return false;
        }
        var results=Language.UpdateAll(selectedLanguages,pausedLanguages,useUS,stopping || !followLanguage,Blocked);
        waitingForBrowser=results.ContainsValue(Language.Result.Wait);
        var problem=results.FirstOrDefault(x=>x.Value is Language.Result.Failed or Language.Result.Consent or Language.Result.Manual);
        var message=problem.Key!=null ? problem.Key.Title+" · "+(problem.Value switch {
            Language.Result.Failed=>"读写失败，稍后重试",
            Language.Result.Consent=>"账号语言需要确认",
            _=>"请核对偏好及授权"
        }) : waitingForBrowser ? (useUS?"等待退出浏览器，随后自动应用":"等待退出浏览器，随后恢复原语言")
            : results.Count+" 份配置 · "+(useUS?"英语优先已就绪":"已使用原网页语言");
        if(!followLanguage && !waitingForBrowser && !results.ContainsValue(Language.Result.Failed))
        {
            selectedLanguages.Clear();
            pausedLanguages.Clear();
        }
        if(message!=languageMessage)
        {
            languageMessage=message;
            if(languagePaused || message.Contains("失败")) Fault("网页语言 · "+message);
            else Note("网页语言 · "+message);
        }
    }

    void LanguageDialog()
    {
        using var panel=new Form { Text="网页语言",Font=Font,BackColor=Paper,
            AutoScaleMode=AutoScaleMode.None,FormBorderStyle=FormBorderStyle.FixedDialog,MaximizeBox=false,
            MinimizeBox=false,StartPosition=FormStartPosition.CenterParent };
        _=panel.Handle;
        float d=panel.DeviceDpi/96f;
        int Px(int v)=>(int)Math.Round(v*d);
        panel.ClientSize=new Size(Px(440),Px(364));
        panel.Font=new Font(Font.FontFamily,Px(14),GraphicsUnit.Pixel);
        void Add(Control c,int x,int y,int w,int h)
        {
            c.SetBounds(Px(x),Px(y),Px(w),Px(h));
            panel.Controls.Add(c);
        }
        var box=new ComboBox { DropDownStyle=ComboBoxStyle.DropDownList,AccessibleName="浏览器配置" };
        var guide=new Label {ForeColor=Ink,Text="美国出口优先使用英语，中文备选。停用时恢复原偏好。\r\n若提示等待，请用浏览器菜单退出，等写入完成再打开。\r\n若有账号语言，会先征求确认。星号表示已备份。"};
        var enable=new ActionButton("开启跟随"){Unit=d,Style="primary"};
        var restore=new ActionButton("停止并恢复原语言"){Unit=d};
        var check=new ActionButton("在所选浏览器中检测网页语言"){Unit=d,Style="copy"};
        var statusLabel=new Label {Text=languageMessage,ForeColor=Teal,TextAlign=ContentAlignment.MiddleLeft};
        Add(guide,22,20,396,80);
        Add(box,22,103,396,32);
        var all=new CheckBox {Text="跟随所选浏览器的全部现有配置",ForeColor=Ink,
            Checked=language==null || selectedLanguages.Count>1,Enabled=language==null};
        Add(all,22,142,396,30);
        Add(statusLabel,22,178,396,50);
        Add(check,22,236,396,42);
        Add(restore,22,298,192,42);
        Add(enable,226,298,192,42);
        try
        {
            var profiles=test?new[]{new Language("","","chrome","Chrome · Profile 1")}:
                language!=null?selectedLanguages.Keys.ToArray():Language.Profiles().OrderByDescending(x=>File.Exists(x.Backup))
                .ThenByDescending(x=>x.Title=="Chrome · Profile 1").ToArray();
            foreach(var p in profiles) box.Items.Add(p.Title+(File.Exists(p.Backup)?" *":""));
            if(profiles.Length==0) { MessageBox.Show(this,"没有可用的 Chrome 或 Edge 配置。");return; }
            _=box.Handle;
            box.SelectedIndex=0;
            if(test)
            {
                statusLabel.Text="偏好已匹配英语优先，请检测网页实际语言";
                _=panel.Handle;
                panel.PerformLayout();
                if(box.SelectedIndex!=0 || box.Bounds.IntersectsWith(statusLabel.Bounds) || check.Bounds.IntersectsWith(restore.Bounds)) throw new InvalidOperationException("language layout");
                CaptureDialog(panel,"windows-language.png");
                return;
            }
            check.Click+=(_,_)=>{
                try { profiles[box.SelectedIndex].OpenCheck(); }
                catch { MessageBox.Show(panel,"无法打开本地检测页，请确认浏览器安装位置和本地目录权限。"); }
            };
            using var refresh=new System.Windows.Forms.Timer { Interval=1000 };
            refresh.Tick+=(_,_)=>{ statusLabel.Text=languageMessage;box.Enabled=language==null; };
            refresh.Start();
            void Start(bool on)
            {
                var chosen=profiles[box.SelectedIndex];
                if(on && !querying && MessageBox.Show(panel,"需要开启出口检测，仅经本机代理访问 ChatGPT 并将出口地址交给 IPinfo。是否继续？",
                    "网页语言",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
                var targets=all.Checked?profiles.Where(p=>p.ProcessName==chosen.ProcessName).ToArray():new[]{chosen};
                var approvals=new Dictionary<Language,Language.Original?>();
                foreach(var p in targets)
                {
                    try { approvals[p]=on?p.AccountChange():null; }
                    catch { MessageBox.Show(panel,p.Title+" 无法读取，请退出浏览器后重试，或取消全选。");return; }
                }
                bool account=approvals.Values.Any(v=>v!=null);
                if((account || targets.Length>1) && MessageBox.Show(panel,
                    (on?"开启跟随":"停止并恢复")+" · "+string.Join("、",targets.Select(p=>p.Title))+
                    (account?"\n同时调整已有的账号网页语言，浏览器可能同步到其他设备。":"")+
                    "\n每份配置单独备份和恢复。是否继续？","确认网页语言范围",MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
                selectedLanguages=approvals;
                pausedLanguages.Clear();
                all.Enabled=false;
                if(on && !querying) {querying=true;Reset();}
                followLanguage=on;
                Tick(true);
                statusLabel.Text=languageMessage=(language!=null && on && guard.Result==null?"等待核验出口":languageMessage);
                box.Enabled=language==null;
            }
            enable.Click+=(_,_)=>Start(true);
            restore.Click+=(_,_)=>Start(false);
            panel.ShowDialog(this);
        }
        catch when(!test) { MessageBox.Show(this,"无法检查浏览器配置。"); }
    }
}
