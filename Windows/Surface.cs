using System.Drawing.Drawing2D;
using System.Drawing.Text;

namespace MonoGuard;

internal sealed partial class Dashboard
{
    static readonly Color Ink=Color.FromArgb(20,42,52), Muted=Color.FromArgb(76,98,110),
        Green=Color.FromArgb(12,122,73), Teal=Color.FromArgb(0,111,102), Mint=Color.FromArgb(224,245,240),
        Amber=Color.FromArgb(143,76,15), Sand=Color.FromArgb(255,244,222),
        Paper=Color.FromArgb(245,248,249), Border=Color.FromArgb(219,228,231);

    sealed class ActionButton : Button
    {
        public string Style="light", Glyph="";
        public void TestClick() => OnClick(EventArgs.Empty);
        public float Unit=1;
        bool hot;
        public ActionButton(string text)
        {
            Text=text;
            Cursor=Cursors.Hand;
            FlatStyle=FlatStyle.Flat;
            FlatAppearance.BorderSize=0;
            DoubleBuffered=true;
            TabStop=true;
        }
        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); hot=true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); hot=false; Invalidate(); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g=e.Graphics;
            g.Clear(Style is "toggle" or "inline" or "detect"?Color.White:Paper);
            g.ScaleTransform(Unit,Unit);
            Setup(g);
            float w=Width/Unit,h=Height/Unit;
            var fg=Enabled ? Teal : Muted;
            var bg=hot && Enabled ? Mint : Color.White;
            if(Style=="toggle")
            {
                bool on=Text=="已开启";
                Caption(g,Text,0,0,w-53,h,14,on?Teal:Muted,false,StringAlignment.Far);
                Box(g,w-43,h/2-12,42,24,12,on?Teal:Color.FromArgb(129,149,159));
                Box(g,on?w-22:w-40,h/2-9,18,18,9,Color.White);
            }
            else
            {
                if(Style=="primary")
                {
                    bg=hot ? Color.FromArgb(0,89,85) : Teal;
                    fg=Color.White;
                }
                else if(Style=="detect") bg=hot?Color.FromArgb(203,236,230):Mint;
                else if(Style=="quiet") { bg=hot?Border:Paper;fg=Muted; }
                else if(Style=="copy") bg=hot?Color.FromArgb(203,236,230):Mint;
                Box(g,0,0,w,h,10,bg,Style=="light"?Border:null);
                float off=Glyph=="" ? 0 : 24;
                if(off>0) IconAt(g,Glyph,(w-off-Text.Length*14)/2,h/2-9,18,fg);
                Caption(g,Text,off,0,w-off,h,Style=="primary"?16:14,fg,Style is "primary" or "copy",StringAlignment.Center);
            }
            if(Focused && ShowFocusCues) Box(g,3,3,w-6,h-6,7,Color.Transparent,Style=="primary"?Color.White:Teal);
        }
    }

    static void Setup(Graphics g)
    {
        g.SmoothingMode=SmoothingMode.AntiAlias;
        g.TextRenderingHint=TextRenderingHint.AntiAliasGridFit;
    }
    static void Box(Graphics g,float x,float y,float w,float h,float radius,Color fill,Color? outline=null)
    {
        using var p=new GraphicsPath();
        float d=2*radius;
        p.AddArc(x,y,d,d,180,90); p.AddArc(x+w-d,y,d,d,270,90);
        p.AddArc(x+w-d,y+h-d,d,d,0,90); p.AddArc(x,y+h-d,d,d,90,90);
        p.CloseFigure();
        using var b=new SolidBrush(fill);
        g.FillPath(b,p);
        if(outline is Color stroke) { using var pen=new Pen(stroke);g.DrawPath(pen,p); }
    }
    static void Caption(Graphics g,string text,float x,float y,float w,float h,float size,Color color,
        bool bold=false,StringAlignment align=StringAlignment.Near)
    {
        using var font=new Font("Microsoft YaHei UI",size,bold?FontStyle.Bold:FontStyle.Regular,GraphicsUnit.Pixel);
        using var brush=new SolidBrush(color);
        using var fmt=new StringFormat { Alignment=align,LineAlignment=StringAlignment.Center,
            FormatFlags=StringFormatFlags.NoWrap,Trimming=StringTrimming.EllipsisCharacter };
        g.DrawString(text,font,brush,new RectangleF(x,y,w,h),fmt);
    }

    static void IconAt(Graphics g,string symbol,float x,float y,float size,Color color)
    {
        var state=g.Save();
        g.TranslateTransform(x,y); g.ScaleTransform(size/24,size/24);
        using var p=new Pen(color,1.9f) { StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round };
        switch(symbol)
        {
            case "signal":
                g.DrawArc(p,0,4,24,22,218,104); g.DrawArc(p,4,9,16,15,220,100);
                g.DrawArc(p,8,14,8,7,220,100);g.DrawEllipse(p,11,19,2,2);break;
            case "clock":
                g.DrawEllipse(p,2,2,20,20);g.DrawLines(p,new Point[]{new(12,6),new(12,12),new(16,14)});break;
            case "globe":
                g.DrawEllipse(p,2,2,20,20);g.DrawEllipse(p,8,2,8,20);g.DrawLine(p,2,12,22,12);break;
            case "refresh":
                g.DrawArc(p,3,3,18,18,3,318);g.DrawLines(p,new Point[]{new(14,7),new(20,7),new(20,1)});break;
            case "alert":
                g.DrawEllipse(p,2,2,20,20);g.DrawLine(p,12,7,12,13);g.DrawLine(p,12,17,12,17.4f);break;
            case "copy":
                g.DrawRectangle(p,8,8,13,14);g.DrawLines(p,new Point[]{new(4,16),new(3,16),new(3,2),new(16,2),new(16,4)});break;
            case "arrow":
                g.DrawLines(p,new Point[]{new(10,5),new(3,12),new(10,19)});g.DrawLine(p,3,12,21,12);break;
            case "language":
                g.DrawLine(p,2,6,14,6);g.DrawLine(p,8,3,8,6);
                g.DrawBezier(p,12,6,11,11,7,15,3,17);g.DrawLine(p,5,9,10,15);
                g.DrawLines(p,new Point[]{new(12,21),new(17,9),new(22,21)});g.DrawLine(p,14,17,20,17);break;
            case "shield":
                g.DrawLines(p,new Point[]{new(12,2),new(21,6),new(20,14),new(17,19),new(12,22),new(7,19),new(4,14),new(3,6),new(12,2)});break;
            case "pulse":
                g.DrawLines(p,new Point[]{new(1,12),new(6,12),new(10,3),new(14,21),new(18,12),new(23,12)});break;
        }
        g.Restore(state);
    }

    readonly ActionButton online=new("检测出口"){Style="detect"}, auto=new("已关闭"){Style="toggle",AccessibleName="时区自动跟随"},
        once=new("切换一次"){Style="inline"}, refresh=new("刷新"){Glyph="refresh",Style="quiet"},
        home=new("恢复上海"){Style="inline",AccessibleName="恢复上海时区"},
        languageButton=new("设置  ›"){Style="inline",AccessibleName="网页语言跟随设置"},
        settings=new("设置"){Style="quiet"}, copy=new("复制诊断信息"){Style="copy",Glyph="copy"},
        detail=new("连接诊断"){Style="quiet",Glyph="pulse"}, technical=new("完整检查"){Style="quiet"},
        purity=new("查询"){Style="inline",AccessibleName="查询 IP纯净度"},
        recheck=new("重新检测"){Style="quiet"};
    float scale=1;
    bool details;
    string exitText="未检测", zoneText="未知", status="检查中", hint="", banner="";
    string report="";
    Snapshot? snapshot;

    void Arrange()
    {
        if(!IsHandleCreated || ClientSize.Width==0) return;
        scale=previewScale>0?previewScale:DeviceDpi/96f;
        int Px(float n)=>(int)Math.Round(n*scale);
        float w=ClientSize.Width/scale,h=ClientSize.Height/scale;
        void Put(ActionButton b,float x,float y,float width,float height,bool visible=true)
        {
            b.Unit=scale;
            b.Visible=visible;
            if(test) b.Tag=visible;
            if(visible) b.SetBounds(Px(x),Px(y),Px(width),Px(height));
        }
        float row=(h-172)/(details?4:5);
        float Y(int n)=>94+row*n+(row-36)/2;
        Put(refresh,w-105,32,85,38);
        Put(online,w-120,Y(0),86,36,!details);
        Put(home,w-120,Y(1),86,36,!details);
        Put(once,w-218,Y(2),72,36,!details && once.Enabled);
        Put(auto,w-141,Y(2),108,36,!details);
        Put(languageButton,w-120,Y(3),86,36,!details);
        Put(purity,w-120,Y(4),86,36,!details);
        float split=(w-211)/2;
        Put(settings,13,h-59,68,40,!details);
        Put(detail,85,h-59,Math.Min(w-275,120),40,!details);
        Put(technical,14,h-59,split,40,details);
        Put(recheck,15+split,h-59,split,40,details);
        Put(copy,w-185,h-59,165,40);
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        var g=e.Graphics;
        g.ScaleTransform(scale,scale);
        Setup(g);
        float w=ClientSize.Width/scale,h=ClientSize.Height/scale;
        bool ok=snapshot?.State==Link.Online;
        var accent=ok||details?Teal:Amber;
        Box(g,22,23,55,55,17,ok||details?Mint:Sand);
        IconAt(g,details?"pulse":ok?"signal":"alert",34,34,31,accent);
        Caption(g,details?"连接诊断":status,90,20,w-196,34,21,Ink,true);
        Caption(g,details?"浏览器隔离检测 · 未测公网流量":hint,90,55,w-192,24,13,Muted);
        float row=(h-172)/(details?4:5);
        Box(g,20,94,w-40,h-172,15,Color.White,Border);
        void Row(int i,string icon,string title,string value,Color color,bool hasAction=false)
        {
            float y=94+i*row;
            if(i>0) {using var pen=new Pen(Border);g.DrawLine(pen,38,y,w-38,y);}
            IconAt(g,icon,37,y+row/2-10,20,Muted);
            Caption(g,title,65,y,111,row,15,Ink);
            float left=details?166:i==1?134:164;
            Caption(g,value,left,y,w-left-(hasAction?128:38),row,15,color,true,StringAlignment.Far);
        }
        if(details)
        {
            bool port=snapshot?.Port==true;
            bool readable=!report.Contains("部分程序路径");
            bool rulesOk=readable && report.Contains("已检查的应用规则未发现缺项");
            Row(0,"signal","本机端口",port?"7078 可连接":"请启动 MonoCloud",port?Green:Amber);
            Row(1,"globe","应用规则",rulesOk?"配置未见缺项":!readable?"部分路径不可读":"请查看完整检查",rulesOk?Green:Amber);
            void Browser(int index,bool edge,BrowserCheck.Result value)
            {
                var check=BrowserCheck.Describe(value,edge,report,snapshot?.Bridge==true);
                Row(index,"shield",edge?"Edge 保护":"Chrome 保护",check.Text,check.Ok?Green:
                    value is BrowserCheck.Result.Pending or BrowserCheck.Result.Missing?Muted:Amber);
            }
            Browser(2,false,browsers.Chrome);
            Browser(3,true,browsers.Edge);
        }
        else
        {
            Row(0,"globe","ChatGPT 出口",exitText,failed?Amber:guard.Result!=null && pending==null?Green:Muted,true);
            Row(1,"clock","当前时区",zoneText,Ink,true);
            Row(2,"refresh","时区自动跟随","",Ink);
            bool waiting=language!=null && (!followLanguage || waitingForBrowser);
            Row(3,"language","网页语言跟随",languagePaused?"需确认":waiting?"待退出浏览器":followLanguage?"已开启":"已关闭",
                languagePaused || waiting?Amber:followLanguage?Green:Muted,true);
            Row(4,"pulse","IP纯净度",purityText,purityText.EndsWith("100")?Teal:Muted,true);
        }
    }
}
