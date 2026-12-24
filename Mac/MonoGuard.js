'use strict';

// The system JavaScript for Automation runtime loads this same file as the offline tests.
function classify(text, port) {
    if (!/^\s*<dictionary> \{[\s\S]*\}\s*$/.test(text)) return 'unknown';
    var p = {};
    text.split('\n').forEach(function (line) {
        var m = /^  (\w+) : (\S+)/.exec(line);
        if (m) p[m[1]] = m[2];
    });
    if (p.ProxyAutoConfigEnable === '1' || p.ProxyAutoDiscoveryEnable === '1') return 'other';
    if ((p.HTTPEnable==='1' && (!/^(127\.0\.0\.1|localhost)$/.test(p.HTTPProxy) || p.HTTPPort!=='8118')) ||
        (p.SOCKSEnable==='1' && (!/^(127\.0\.0\.1|localhost)$/.test(p.SOCKSProxy) || p.SOCKSPort!=='8119'))) return 'other';
    if (p.HTTPSEnable === '1') {
        if (!/^(127\.0\.0\.1|localhost)$/.test(p.HTTPSProxy) || p.HTTPSPort !== '8118') return 'other';
        return port ? 'online' : 'lost';
    }
    if (p.HTTPEnable === '1' || p.SOCKSEnable === '1') return 'other';
    if (/^\s*<dictionary> \{\s*\}\s*$/.test(text) || p.HTTPSEnable === '0' || p.HTTPEnable === '0' || p.SOCKSEnable === '0' ||
        (p.ExceptionsList && !/Enable : [1-9]/.test(text))) return 'off';
    return 'unknown';
}

function address(raw) {
    if (typeof raw !== 'string' || raw.length > 39) throw Error('address');
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(raw)) {
        var v = raw.split('.').map(Number), a=v[0], b=v[1], c=v[2];
        if (v.join('.') !== raw || Math.max.apply(null,v)>255 || a===0 || a===10 || a===127 || a>=224 ||
            (a===100 && b>=64 && b<=127) || (a===169 && b===254) || (a===172 && b>=16 && b<=31) ||
            (a===192 && (b===168 || (b===0 && (c===0 || c===2)) || (b===88 && c===99))) ||
            (a===198 && (b===18 || b===19 || (b===51 && c===100))) || (a===203 && b===0 && c===113))
            throw Error('reserved');
        return raw;
    }
    var halves = raw.split('::');
    var left = halves[0] ? halves[0].split(':') : [];
    var right = halves[1] ? halves[1].split(':') : [];
    var n = 8-left.length-right.length;
    if (halves.length>2 || (halves.length===1 ? n!==0 : n<1)) throw Error('length');
    while (n-->0) left.push('0');
    var words = left.concat(right).map(function (x) {
        if (!/^[a-f0-9]{1,4}$/i.test(x)) throw Error('hex');
        return parseInt(x,16);
    });
    if (words[0]<0x2000 || words[0]>=0x3ff0 || words[0]===0x2002 ||
        (words[0]===0x2001 && (words[1]<512 || words[1]===0xdb8))) throw Error('reserved');
    return words.map(function (x) { return x.toString(16); }).join(':');
}

function trace(body) {
    var ip = body.match(/^ip=(.+)$/gm), loc = body.match(/^loc=([A-Z]{2})$/gm);
    if (!ip || !loc || ip.length!==1 || loc.length!==1) throw Error('trace');
    var raw = ip[0].slice(3);
    return { ip:address(raw), country:loc[0].slice(4), url:'https://ipinfo.io/'+raw+'/json' };
}
function badgeUrl(ip) {
    if(address(ip).indexOf(':')>=0) return null;
    return 'https://iprisk.top/badge/'+ip;
}
function badgeScore(ip,svg) {
    // Read text only. Never display or execute the remote SVG.
    var m=svg.match(/^<svg(?=\s)[^>]*?\saria-label="([0-9.]+): (100|[1-9]?[0-9])\/100"[^>]*>/);
    return m && m[1]===ip?Number(m[2]):null;
}
function reportScore(ip,html) {
    var title=html.match(/<title>([^<]*)<\/title>/);
    var m=title && title[1].match(/^([0-9.]+) IP查询：质量评分 (100|[1-9]?[0-9])\/100 · [^<>]*\| IPRisk$/);
    return m && m[1]===ip?Number(m[2]):null;
}
function verify(exit,body) {
    var info = JSON.parse(body);
    if (exit.ip!==address(info.ip) || exit.country!==info.country || typeof info.timezone!=='string' ||
        !/^(?:UTC|GMT|[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+)+)$/.test(info.timezone)) throw Error('mismatch');
    return {ip:exit.ip,country:exit.country,zone:info.timezone};
}
function describe(e) { return e.country+'   ·   '+e.zone+'   ·   IPv'+(e.ip.indexOf(':')>=0?'6':'4'); }

function Guard() {
    this.version = 0;
    this.link = 'unknown';
    this.auto = this.enabled = false;
    this.notice = '';
    this.reset();
}
Guard.prototype.reset = function () {
    this.version++;
    this.off = null;
    this.next = 0;
    this.value = null;
    this.failed = false;
};
Guard.prototype.observe = function (state,t) {
    if (this.link!==state) this.reset();
    this.link = state;
    if (state==='off' && this.off===null) this.off = t;
};
Guard.prototype.finish = function (job,value,t) {
    if (job.version!==this.version || this.link!=='online' || !this.enabled) return;
    this.version++;
    if (t-job.start>22 || t<job.start) value=null;
    this.failed = !value;
    this.next = t+(value?120:30);
    this.value=value;
    if (value) {
        var last=this.previous;
        if (last && (value.ip!==last.ip || value.zone!==last.zone || value.country!==last.country))
            this.notice='出口变化    '+describe(last)+'  →  '+describe(value);
        this.previous=value;
    }
};
Guard.prototype.currentIp = function (t) {
    return this.enabled && this.link==='online' && this.value && t<this.next && t>=this.next-120?this.value.ip:null;
};
Guard.prototype.offConfirmed = function (t) {
    return this.link==='off' && this.off!==null && t-this.off>=30;
};
Guard.prototype.target = function (t) {
    if (!this.auto) return null;
    if (this.offConfirmed(t)) return 'Asia/Shanghai';
    if (this.link==='online' && this.value && t<this.next) return this.value.zone;
    return null;
};

var curlArgs=['-q','-fs','--proxy','http://127.0.0.1:8118','--noproxy','','--proto','=https',
    '--max-time','7','--max-filesize','32768','--write-out','\n%{http_code}','--config','-'];

function auditProfile(data,explain) {
    var rules=data.ProxyRules || data.proxyRules || data.rules;
    var proxies=data.ProxyConfigs || data.proxyConfigs || data.proxies;
    if (!Array.isArray(rules)) throw Error('profile');
    function check(name,proto) {
        for (var i=0;i<rules.length;i++) {
            var r=rules[i];
            if (r.IsEnabled===false || r.isEnabled===false || r.enabled===false) continue;
            var p=String(r.ProcessName || r.processNames || r.processName || r.process || '').toLowerCase().split(/\s*;\s*/);
            var type=String(r.Protocol || r.protocol).toUpperCase();
            if (type===(proto==='TCP'?'UDP':'TCP')) continue;
            var identifier={'cc-switch':'com.ccswitch.desktop',chatgpt:'com.openai.chat',codex:'com.openai.codex',gemini:'com.google.geminimacos'}[name];
            var match=p.indexOf(name)>=0 || (identifier && p.indexOf(identifier)>=0);
            if (!match && !p.some(function(x){return x==='*' || x.split('/').pop()===name ||
                (/[*?]/.test(x) && x.indexOf(name)>=0);})) continue;
            if (!match || (type!==proto && type!=='BOTH') || !(r.IsEnabled===true || r.isEnabled===true || r.enabled===true) ||
                (r.TargetHosts || r.targetHosts)!=='*' || (r.TargetPorts || r.targetPorts)!=='*' ||
                (r.TargetDomains || r.targetDomains || (r.processNames?'*':''))!=='*') return '需核对范围';
            var action=String(r.Action || r.action).toUpperCase();
            if (r.includeLocalhost===true || r.LocalhostViaProxy===true) return '含本机，需复核';
            if (action==='BLOCK') return proto==='TCP'?'阻断，需应用主动连本机代理':'阻断';
            if (proto==='UDP') return '未阻断';
            if (action==='DIRECT') return '未代理';
            var id=action==='PROXY'?(r.ProxyConfigId!==undefined?r.ProxyConfigId:r.proxyConfigId):r.action;
            var ok=Array.isArray(proxies) && proxies.some(function(x){
                var port=Number(x.Port || x.port), kind=String(x.Type || x.type).toUpperCase();
                return id!==undefined && (x.Id===id || x.id===id) &&
                    /^(localhost|127\.0\.0\.1)$/.test(x.Host || x.host) &&
                    ((port===8119 && kind==='SOCKS5') || (port===8118 && kind==='HTTP'));
            });
            return ok?'代理至本机':'代理目标待核对';
        }
        return '缺失';
    }
    var issues=[];
    var rows=['cc-switch','chatgpt','codex','codex-code-mode-host','codex-exec-server','gemini','gemini-cli','agy'].map(function (name) {
        var tcp=check(name,'TCP'),udp=check(name,'UDP');
        var ok=tcp==='代理至本机' ||
            (name==='cc-switch' && tcp.indexOf('阻断，需应用主动')===0);
        if(!ok || udp!=='阻断') issues.push(name+'  '+'TCP '+tcp+'，'+'UDP '+udp);
        return name+'    TCP '+tcp+'    UDP '+udp+((tcp==='代理至本机'||tcp.indexOf('阻断')===0)?' · 仅对应标识或名称':'');
    }).join('\n');
    if(!explain) return rows;
    return (issues.length?'以下项目未匹配预期设置，请核对程序是否在用和实际联网进程。\n'+issues.join('\n'):
        '已检查的应用规则未发现缺项，无需重复添加。')+
        '\n\n应用对外连接应经本机代理，并拦截 UDP。CC Switch 若已阻断外部连接，需主动使用本机代理。\n\n'+rows+
        '\n\n只读检查，不代表已实测。请在 ProxyBridge 备份后核对程序标识、规则顺序和端口。';
}

// Locate only the existing language strings, without re-encoding unrelated JSON numbers.
function languages(text) {
    var doc=JSON.parse(text), fields=[[],[]], path=[], key='', m;
    var tokens=/"(?:[^"\\]|\\.)*"|[{}\[\]]/g;
    while((m=tokens.exec(text))) {
        var token=m[0];
        if(token==='{' || token==='[') { path.push(key);key='';continue; }
        if(token==='}' || token===']') { path.pop();continue; }
        if(/^\s*:/.test(text.slice(tokens.lastIndex,tokens.lastIndex+16))) {key=JSON.parse(token);continue;}
        if(key==='accept_languages' || key==='selected_languages') {
            var level=path.length===2 && path[1]==='intl'?0:
                path.length===3 && path[1]==='account_values' && path[2]==='intl'?1:-1;
            if(level>=0) {
                var i=key==='accept_languages'?0:1;
                if(fields[level][i]) throw Error('duplicate');
                fields[level][i]={start:m.index,end:tokens.lastIndex};
            }
        }
        key='';
    }
    function values(intl,level) {
        return ['accept_languages','selected_languages'].map(function(k,i) {
            if(!intl || intl[k]===undefined) return null;
            if(!fields[level][i] || !validLanguage(intl[k])) throw Error('language');
            return intl[k];
        });
    }
    var local=values(doc.intl,0),account=values(doc.account_values && doc.account_values.intl,1);
    if(local[1]===null) throw Error('local');
    return {fields:fields,local:local,account:account};
}
function validLanguage(v) { return typeof v==='string' && /^[a-zA-Z0-9, _-]{0,2048}$/.test(v); }
function editLanguage(text,saved,useUS,approval) {
    var p=languages(text), patches=[], us='en-US,en,zh-CN,zh';
    function same(a,b) {return JSON.stringify(a)===JSON.stringify(b);}
    function target(a) {return a.map(function(v){return v===null?null:us;});}
    function valid(a) {
        return Array.isArray(a) && a.length===2 && a.every(function(v){return v===null || validLanguage(v);});
    }
    var old=Array.isArray(saved)?{local:saved}:saved || {local:p.local};
    if(!valid(old.local) || old.local[1]===null || (old.account && !valid(old.account))) throw Error('backup');
    // Chrome can derive accept_languages from selected_languages on its next launch.
    if(old.local[0]===null && p.local[0]===us && p.local[1]===us)
        old.local=[old.local[1],old.local[1]];
    function manual(current,original) {
        return !same(current,target(original)) && (useUS || !same(current,original));
    }
    if((saved && manual(p.local,old.local)) || (old.account && manual(p.account,old.account))) return {manual:true};
    if(useUS && !same(p.account,target(p.account))) {
        if(!same(approval,p.account)) return {consent:p.account};
        old={local:old.local,account:p.account};
    }
    [p.local,p.account].forEach(function(values,level) {
        var next=useUS?target(values):level===0?old.local:old.account || values;
        values.forEach(function(value,i) {
            if(value===next[i]) return;
            var span=p.fields[level][i];
            patches.push({start:span.start,end:span.end,value:JSON.stringify(next[i])});
        });
    });
    patches.sort(function(a,b){return b.start-a.start;}).forEach(function(span) {
        text=text.slice(0,span.start)+span.value+text.slice(span.end);
    });
    return {text:text,save:useUS && patches.length && (!saved || old.account && !saved.account)?old:null,done:!useUS};
}

function chromeFinding(state,policy) {
    if(state==='missing') return '未安装';
    if(state==='pending') return '正在检测…';
    if(state==='idle') return '尚未检测';
    if(state==='packet') return '收到 UDP，请核对限制';
    if(state==='candidate') return '有 UDP 候选，请核对限制';
    if(state!=='quiet') return '检测未完成，请重试';
    return policy?'本机检测通过':'请启用 Chrome UDP 限制';
}

function zonePolicy(uid,zones) {
    if(!/^[1-9][0-9]{2,9}$/.test(uid) || Number(uid)<501 || !Array.isArray(zones) ||
        !zones.includes('Asia/Shanghai') || !zones.includes('America/New_York')) throw Error('policy');
    var base='#'+uid+' ALL=(root) NOPASSWD:NOSETENV: /usr/sbin/systemsetup -settimezone ';
    return '# MonoGuard timezone v1 uid '+uid+'\n'+zones.map(function(z) {
        if(typeof z!=='string' || !/^(GMT|UTC|[A-Za-z0-9_+-]+(\/[A-Za-z0-9_+-]+)+)$/.test(z)) throw Error('zone');
        return base+z+'\n';
    }).join('');
}
function policyScript(uid,zones,install) {
    var data=zonePolicy(uid,zones);
    var common='set -eu\nexport LC_ALL=C\numask 077\nd=/private/etc/sudoers.d\nf=$d/monoguard_timezone_'+uid+
        '\n[ -d "$d" ] && [ ! -L "$d" ] && [ "$(/usr/bin/stat -f %u:%Lp "$d")" = 0:755 ] || exit 51\n';
    if(!install) return common+'[ ! -L "$f" ] && [ -f "$f" ] && [ "$(/usr/bin/stat -f %u:%Lp "$f")" = 0:440 ] || exit 52\n'+
        "/usr/bin/awk 'NR==1 {if ($0!=\"# MonoGuard timezone v1 uid "+uid+"\") exit 1; next} "+
        "$0 !~ /^#"+uid+" ALL=\\(root\\) NOPASSWD:NOSETENV: \\/usr\\/sbin\\/systemsetup -settimezone [A-Za-z0-9_+\\/-]+$/ {exit 1} END{if(NR<2) exit 1}' \"$f\"\n/bin/rm \"$f\"";
    // Only exact, system-supplied names. The passwordless list contains no script or wildcard.
    return common+'[ ! -e "$f" ] && [ ! -L "$f" ] || exit 52\n/usr/sbin/visudo -cq\n'+
        't=$(/usr/bin/mktemp "$d/.monoguard.XXXXXXXX")\n'+
        'trap \'/bin/rm -f "$t"\' EXIT\n'+
        "/bin/cat >\"$t\" <<'END_POLICY'\n"+data+"END_POLICY\n"+
        '/usr/sbin/chown root:wheel "$t"\n/bin/chmod 440 "$t"\n/usr/sbin/visudo -cf "$t" >/dev/null\n'+
        '/bin/ln "$t" "$f"\n'+
        'if ! result=$(/usr/sbin/visudo -c 2>&1) || ! /usr/bin/printf "%s\\n" "$result" | /usr/bin/grep -Fq "/sudoers.d/monoguard_timezone_'+uid+
        ': parsed OK"; then /bin/rm "$f"; exit 53; fi';
}

var currentVersion='0.6.6';
var latestRelease='https://api.github.com/repos/sduwcdd/MonoGuard/releases/latest';
function macRelease(json) {
    var item=JSON.parse(json), tag=item.tag_name;
    if(item.draft!==false || item.prerelease!==false || typeof tag!=='string' ||
       !/^v(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$/.test(tag)) throw Error('version');
    var version=tag.slice(1),name='MonoGuard-'+version+'-macOS.zip';
    var assets=item.assets.filter(function(x){return x.name===name;});
    var url='https://github.com/sduwcdd/MonoGuard/releases/download/'+tag+'/'+name;
    var asset=assets[0];
    if(assets.length!==1 || asset.browser_download_url!==url || !Number.isInteger(asset.size) ||
       asset.size<1 || asset.size>16000000 || !/^sha256:[0-9a-f]{64}$/.test(asset.digest)) throw Error('asset');
    var parts=version.split('.'), current=currentVersion.split('.'), newer=false;
    for(var i=0;i<3;i++) if(+parts[i]!==+current[i]) {newer=+parts[i]>+current[i];break;}
    return {version:version,newer:newer,url:url,size:asset.size,hash:asset.digest.slice(7)};
}

function accepted(value) { return Number(value)===1001; }

if (typeof module!=='undefined') module.exports={zonePolicy,policyScript,currentVersion,macRelease,accepted,badgeUrl,badgeScore,reportScore,chromeFinding,editLanguage,classify,address,trace,verify,Guard,curlArgs,auditProfile};


function run(argv) {
    ObjC.import('Cocoa');
    var fm=$.NSFileManager.defaultManager, g=new Guard(), app, window, delegate, timer;
    var job=null, write=null, syncedZone='', watcher=null, event=false, suspended=false, next=0, nextAudit=0;
    var records=['本机检查完成'], checkedAt='', healthText='', detail=false, copyUntil=0, testing=argv[0]==='--render';
    function note(text) { records.push(text); if (records.length>4) records.shift(); }
    var ui={}, report='', feedback='', chosen=null, last=null, smokeTicks=0;
    function fault(reason) {
        note(reason);
        if(argv.length) return;
        try {
            var folder=root+'Application Support/MonoGuard', path=folder+'/follow.log';
            if(!fm.createDirectoryAtPathWithIntermediateDirectoriesAttributesError(folder,true,$({}),null)) return;
            var lines=fm.fileExistsAtPath(path)?decode(fm.contentsAtPath(path)).split('\n').slice(-200,-1):[];
            lines.push(new Date().toISOString()+' '+g.link+' '+reason);
            $(lines.join('\n')+'\n').writeToFileAtomicallyEncodingError(path,true,4,null);
        } catch (_) {}
    }
    var retry=null;
    function clearRetry() {
        if(retry && feedback===retry.message) feedback='';
        retry=null;
    }
    function deferZone(zone,reason,silent) {
        if(g.auto) {
            var count=retry && retry.zone===zone?retry.count+1:1;
            var wait=silent && count<3;
            reason+=wait?'，稍后重试':'，请刷新';
            // A dismissed prompt stays blocked across proxy and target changes.
            retry={zone:zone,count:count,manual:!silent,at:wait?now()+30*count:Infinity,message:reason};
        }
        feedback=reason;fault(reason);
    }
    function now() { return Date.now()/1000; }
    function running(p) { return !!ObjC.unwrap(p.task.valueForKey('running')); }
    function decode(data) { return ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data,4)) || ''; }
    function send(h,s) { h.writeData($(s).dataUsingEncoding(4)); }
    function launch(path,args,input,keep) {
        var task=$.NSTask.alloc.init, out=$.NSPipe.pipe, pin=$.NSPipe.pipe;
        task.launchPath=path;
        task.arguments=$(args);
        task.standardOutput=out;
        task.standardError=$.NSFileHandle.fileHandleWithNullDevice;
        task.standardInput=pin;
        if (path==='/usr/bin/curl' || path==='/bin/bash') task.environment=$({PATH:'/usr/bin:/bin',LC_ALL:'C'});
        task.launch;
        var h=pin.fileHandleForWriting;
        if (input) send(h,input);
        if (!keep) h.closeFile;
        return {task:task,output:out.fileHandleForReading,input:h};
    }
    function read(p) {
        var data=p.output.readDataToEndOfFile;
        p.task.waitUntilExit;
        if (Number(p.task.terminationStatus)!==0) throw Error('system');
        return decode(data).trim();
    }
    function cmd(path,args) { return read(launch(path,args)); }
    function optional(path,args) { try { return cmd(path,args); } catch (_) { return ''; } }
    function port(n) {
        try { cmd('/usr/bin/nc',['-z','-G','1','127.0.0.1',String(n)]); return true; }
        catch (_) { return false; }
    }
    var zoneAliases={'Asia/Kolkata':'Asia/Calcutta','US/Eastern':'America/New_York','Etc/UTC':'GMT','UTC':'GMT'};
    function systemZone(zone) {
        // macOS still lists Calcutta and New_York for some IANA aliases. Match the OS spelling.
        var alias=zoneAliases[zone];
        return alias && $.NSTimeZone.knownTimeZoneNames.containsObject($(alias)) ? alias : zone;
    }
    function local() {
        var http=port(8118), proxy=optional('/usr/sbin/scutil',['--proxy']);
        var zone=optional('/usr/bin/readlink',['/etc/localtime']).split('/zoneinfo/').pop();
        return {proxy:proxy,link:classify(proxy,http),http:http,socks:port(8119),zone:systemZone(zone) || '未知'};
    }
    function health(s) {
        return '127.0.0.1     HTTP 8118 '+(s.http?'可连接':'不可连接')+'     SOCKS 8119 '+(s.socks?'可连接':'不可连接')+
            '     MonoCloud 进程 '+(optional('/usr/bin/pgrep',['-i','monocloud'])?'可见':'未见')+
            '     ProxyBridge 进程 '+(optional('/usr/bin/pgrep',['-i','proxybridge'])?'可见':'未见');
    }
    function file(path) {
        if (!fm.fileExistsAtPath($(path))) throw Error('missing');
        var attrs=fm.attributesOfItemAtPathError($(path),null);
        if (!attrs || Number(ObjC.unwrap(attrs.objectForKey('NSFileSize')))>1048576) throw Error('size');
        return JSON.parse(decode($.NSData.dataWithContentsOfFile($(path))).replace(/^\uFEFF/,''));
    }
    var pbDomain='com.interceptsuite.ProxyBridge';
    var pbFile=ObjC.unwrap($.NSHomeDirectory())+'/Library/Containers/'+pbDomain+'/Data/Library/Preferences/'+pbDomain+'.plist';
    function nativeRules(store,explain) {
        var active=ObjC.unwrap(store.objectForKey('activeProfile'));
        if(typeof active!=='string' || !active || active.length>100 || /[\\/:\x00-\x1f]/.test(active)) throw Error('profile');
        var live=store.objectForKey('proxyRules'), saved=store.objectForKey('profile.'+active+'.proxyRules');
        if(!live.isEqual(saved)) return 'ProxyBridge 活动规则和存档不一致，请在原程序确认。';
        var settings={proxyRules:ObjC.deepUnwrap(live),proxyConfigs:JSON.parse(decode(store.objectForKey('proxyConfigs')))};
        return 'ProxyBridge 当前配置 · '+settings.proxyRules.length+' 条规则，按名称或标识检查，未实测\n'+auditProfile(settings,explain);
    }
    function routes(explain) {
        if(chosen) {
            try {return '手选配置，未核实活动状态\n'+auditProfile(file(chosen),explain);}
            catch (_) {return '手选配置无法解析，请重新选择。';}
        }
        var disk=false;
        try {
            var store=$.NSDictionary.dictionaryWithContentsOfFile(pbFile);
            if(Number(store.count)>0) {disk=true;return nativeRules(store,explain);}
        } catch (_) {}
        try {
            var prefs=cmd('/usr/bin/defaults',['export',pbDomain,'-']);
            if(prefs) return nativeRules($.NSPropertyListSerialization.propertyListWithDataOptionsFormatError($(prefs).dataUsingEncoding(4),0,null,null),explain);
        } catch (_) {}
        try {
            var dir=ObjC.unwrap($.NSHomeDirectory())+'/Library/Application Support/ProxyBridge/';
            var s=file(dir+'settings.json'), name=s.ActiveProfileName || s.activeProfileName;
            if (typeof name!=='string' || !/^[^\/:\x00-\x1f]{1,100}$/.test(name)) throw Error('profile');
            var profile=file(dir+'profiles/'+name+'.pbprofile');
            if ((profile.Name || profile.name)!==name) throw Error('identity');
            return '磁盘活动配置 · 未实测\n'+auditProfile(profile,explain);
        } catch (_) {
            return disk?'活动配置格式无法解析，请更新后重试。':'未读到 ProxyBridge 活动配置。请点“允许读取”，在系统窗口选择 '+pbDomain+'.plist。权限不足不代表缺少规则。';
        }
    }
    function allowRules() {
        var panel=$.NSOpenPanel.openPanel;
        panel.allowedFileTypes=$(['plist']);panel.allowsMultipleSelection=false;
        panel.directoryURL=$.NSURL.fileURLWithPath(ObjC.unwrap($(pbFile).stringByDeletingLastPathComponent));
        panel.message='仅选择 '+pbDomain+'.plist 以核对本机活动规则。';
        if(Number(panel.runModal)!==1) return;
        if(ObjC.unwrap(panel.URL.path)!==pbFile) {alert('请选择 ProxyBridge 当前使用的偏好文件。',false);return;}
        chosen=null;refreshRules();report=diagnostics();update();
        if(ruleSnapshot.indexOf('未读到')>=0) alert('系统仍拒绝读取。可在设置中检查导出的规则快照，无需重复添加规则。',false);
    }
    var bundle=ObjC.unwrap($.NSProcessInfo.processInfo.environment.objectForKey('MONOGUARD_BUNDLE'));
    var browser=null, state='idle', expires=0, dirty=false;
    function startCheck() {
        if(testing || browser || now()<expires) return;
        state='pending';dirty=false;
        try {
            browser=launch('/usr/bin/perl',[bundle+'/Contents/Resources/BrowserCheck.pl']);
            if(argv[0]==='--browser-check') finishCheck();
        } catch (_) {state='failed';}
    }
    function finishCheck() {
        try { state=read(browser); } catch (_) { state='failed'; }
        browser=null;
        expires=now()+300;
        if(dirty) {state='idle';expires=0;dirty=false;}
    }
    function finding() { return chromeFinding(state,report.indexOf('读到限制设置')>=0); }
    if(argv[0]==='--browser-check') {
        startCheck();
        return chromeFinding(state,optional('/usr/bin/defaults',['read','com.google.Chrome','WebRtcIPHandling'])==='disable_non_proxied_udp');
    }
    var ruleSnapshot='尚未读取 ProxyBridge，打开连接诊断可检查应用规则。';
    function refreshRules() {
        ruleSnapshot='规则读取时间  '+new Date().toISOString()+'\n'+routes(true);
        nextAudit=0;
    }
    function diagnostics() {
        var chrome=optional('/usr/bin/defaults',['read','com.google.Chrome','WebRtcIPHandling']);
        var net=optional('/sbin/ifconfig',['-a']), dns=optional('/usr/sbin/scutil',['--dns']);
        return '应用接管、代理二次分流、最终出口均未验证。\n'+ruleSnapshot+'\n\n浏览器实时通信（WebRTC）  Chrome '+
            (chrome==='disable_non_proxied_udp'?'读到限制设置':'未确认限制，请核对策略页')+'。\n'+
            '如缺少限制，请管理员将 Chrome 的 WebRtcIPHandling 设为 disable_non_proxied_udp，重启后重新检测。\n'+
            '本地域名解析（DNS）'+(/nameserver\[/.test(dns)?'已配置':'未知')+'    公网 IPv6 '+
            (!net?'未知':/\binet6 [23][0-9a-f]{3}:/i.test(net)?'可能可用':'未见')+
            '。请核对代理远程解析与 IPv6 路由。\n仅检查本机，未测公网流量或泄漏。';
    }
    var states={online:'系统代理已匹配',off:'系统代理已关闭',other:'其他代理或自动配置 · 暂停跟随',
        lost:'代理仍启用，端口失联 · 保留时区',unknown:'代理状态未知 · 保留时区'};
    if (argv[0]==='--check') {
        var snap=local();
        refreshRules();
        return states[snap.link]+'   '+snap.zone+'\n'+health(snap)+'\n'+diagnostics();
    }
    function cancel() {
        clearPurity();
        g.reset();
        if (job && running(job.p)) job.p.task.terminate;
        job=null;
        // Revocation must not lose the pending authorization or permit a second prompt.
        if (write && !write.revoked) {
            write.revoked=true;
            optional('/bin/rmdir',[write.dir]);
            deferZone(write.zone,write.silent?'本次切换已撤销':'授权已撤销，请取消旧弹窗',write.silent);
        }
        next=0;
    }
    function fetch(url) {
        if(url.indexOf('https://iprisk.top/ip/')===0) {
            // Drain the large report before polling the task. Keep only its title and HTTP status.
            var args=curlArgs.slice();
            args[args.indexOf('--max-filesize')+1]='524288';
            var script="/usr/bin/curl \"$@\" | /usr/bin/perl -0777 -ne 'print $1 if /(<title>[^<]{1,1000}<\\/title>)/; print $1 if /(\\n[0-9]{3})\\z/'";
            return launch('/bin/bash',['-o','pipefail','-c',script,'report'].concat(args),'url = "'+url+'"\n');
        }
        return launch('/usr/bin/curl',curlArgs,'url = "'+url+'"\n');
    }
    var scoreJob=null,scoreIp='',scoreUntil=0,purityText='未查询',purityConsent=false,scoreAtStart=false;
    function clearPurity() {
        if(scoreJob && scoreJob.p && running(scoreJob.p)) scoreJob.p.task.terminate;
        scoreJob=null;scoreIp='';scoreUntil=0;purityText='未查询';
    }
    function startPurity() {
        if(scoreJob) return;
        if(!purityConsent && !alert('查询 ChatGPT 出口的 IPRisk 公开评分，徽章检测中时会再核对同一地址的公开报告，结果可能有缓存。若出口是 IPv6，将经同一代理获取 IPinfo 看到的 IPv4 并提交给 IPRisk，标注为 IPv4，可能走不同线路。仅手动查询，本次运行不再询问。继续？',true)) return;
        purityConsent=true;scoreAtStart=false;
        clearPurity();
        try {
            if(local().link!=='online') purityText='请连接代理';
            else {
                scoreJob={start:now(),p:g.enabled?null:fetch('https://chatgpt.com/cdn-cgi/trace')};
                purityText='查询中…';
                if(g.enabled) pollPurity(now());
            }
        } catch (_) {purityText='查询失败';}
        update();
    }
    function pollPurity(t) {
        if(!scoreJob) return;
        if(t<scoreJob.start || t-scoreJob.start>=32) {clearPurity();purityText='查询失败';return;}
        if(scoreJob.p && running(scoreJob.p)) return;
        try {
            if(event || g.link!=='online') {clearPurity();return;}
            var body='';
            if(scoreJob.p) {
                body=read(scoreJob.p);
                if(!/\n200$/.test(body)) throw Error('status');
                body=body.slice(0,-4);
            }
            if(!scoreIp) {
                // Use the same observation as the dashboard, including any refresh already in flight.
                if(g.enabled && (job || t>=g.next)) return;
                scoreIp=g.enabled?g.currentIp(t):trace(body).ip;
                if(!scoreIp) purityText='出口未核验';
                else {
                    var badge=badgeUrl(scoreIp);
                    scoreJob.target=badge?scoreIp:null;
                    scoreJob.p=fetch(badge || 'https://v4.api.ipinfo.io/ip');
                    return;
                }
            } else if(g.enabled && g.currentIp(t)!==scoreIp) purityText='请重新查询';
            else if(!scoreJob.target) {
                scoreJob.target=address(body.trim());
                var url=badgeUrl(scoreJob.target);
                if(!url) throw Error('IPv4');
                scoreJob.p=fetch(url);
                return;
            } else {
                var target=scoreJob.target;
                var n=scoreJob.report?reportScore(target,body):badgeScore(target,body);
                if(!scoreJob.report && n===null && body.indexOf('<svg ')===0 &&
                   body.indexOf('<title>'+target+' — 检测中…</title>')>=0) {
                    scoreJob.report=true;
                    scoreJob.p=fetch('https://iprisk.top/ip/'+target+'?lang=zh');
                    return;
                }
                purityText=n===null?'报告未就绪':scoreJob.target===scoreIp?n+' / 100':'IPv4 '+n+'/100';
            }
        } catch (_) {purityText='查询失败';}
        scoreJob=null;scoreUntil=t+300;
        note(/\/ ?100$/.test(purityText)?'已查询 IPRisk 公开评分':'IP纯净度 · '+purityText);
    }
    function checkUpdate() {
        var body=read(launch('/usr/bin/curl',curlArgs.concat(['--max-time','18']),'url = "'+latestRelease+'"\n'));
        if(!/\n200$/.test(body)) throw Error('update');
        return macRelease(body.slice(0,-4));
    }
    if(argv[0]==='--check-update') {
        var found=checkUpdate();
        return 'macOS '+found.version+(found.newer?' 可更新':' 已是最新版本');
    }

    function poll(t) {
        if (!job) {
            if (!g.enabled || g.link!=='online' || t<g.next) return;
            job={version:g.version,start:t,p:fetch('https://chatgpt.com/cdn-cgi/trace')};
            return;
        }
        if (running(job.p) && t>=job.start && t-job.start<20) return;
        var value=null;
        try {
            if (running(job.p)) { job.p.task.terminate; throw Error('timeout'); }
            var body=read(job.p);
            if (!/\n200$/.test(body)) throw Error('status');
            body=body.slice(0,-4);
            if (!job.exit) {
                job.exit=trace(body);
                job.p=fetch(job.exit.url);
                return;
            }
            var result=verify(job.exit,body);
            if (!fm.fileExistsAtPath('/usr/share/zoneinfo/'+result.zone)) throw Error('zone');
            result.zone=systemZone(result.zone);
            value=result;
        } catch (_) { value=null; }
        g.finish(job,value,now());
        if(scoreIp && (!g.value || g.value.ip!==scoreIp)) clearPurity();
        if(g.failed) fault('出口查询失败'); else note('出口已核验');
        job=null;
    }
    function alert(text,confirm) {
        suspended=true;
        try {
            var a=$.NSAlert.alloc.init;
            a.messageText='MonoGuard';
            a.informativeText=text;
            a.addButtonWithTitle(confirm?'取消':'关闭');
            if (confirm) a.addButtonWithTitle('确认');
            return accepted(a.runModal);
        } finally { suspended=false; }
    }

    var uid=cmd('/usr/bin/id',['-u']);
    var policyFile='/private/etc/sudoers.d/monoguard_timezone_'+uid;
    var persistent=!testing && !argv.length && fm.fileExistsAtPath(policyFile);
    function changePolicy(button) {
        if(testing || write) {alert('请先等待当前时区操作结束。',false);return;}
        var install=!fm.fileExistsAtPath(policyFile);
        if(!alert(install?'授权当前 macOS 账户以系统命令切换整机时区。此账户的其他程序也能设置白名单时区。只添加独立的 sudoers 规则，不保存密码。删除应用前请先在这里撤销。现在授权？':
            '撤销当前账户的时区授权并暂停时区跟随？不会改动当前时区。',true)) return;
        suspended=true;
        try {
            var zones=ObjC.deepUnwrap($.NSTimeZone.knownTimeZoneNames).filter(function(z){
                return /^[A-Za-z0-9_+-]+(\/[A-Za-z0-9_+-]+)+$/.test(z);
            });
            zones.push('GMT','UTC');
            var shell=policyScript(uid,zones,install);
            var command='do shell script '+JSON.stringify(shell)+' with administrator privileges';
            cmd('/usr/bin/osascript',['-e',command]);
            if(!!fm.fileExistsAtPath(policyFile)!==install) throw Error('policy');
            persistent=install;
            clearRetry();
            if(!install) g.auto=false;
            button.title=install?'撤销时区授权':'一次授权时区';
            feedback=install?'已添加时区授权，切换时核验':'已撤销时区授权';note(feedback);update();
        } catch (_) {
            alert('操作未完成。请检查管理员确认和系统授权规则。已有同名文件不会被覆盖。',false);
        } finally {suspended=false;}
    }
    // The privileged script accepts only a validated time zone and a short-lived local permit.
    function apply(zone,manualHome) {
        var s=local();
        if (s.zone===zone) { feedback='当前已是 '+zone; return; }
        if (write || (zone!=='GMT' && !/^[A-Za-z0-9_+-]+(\/[A-Za-z0-9_+-]+)+$/.test(zone)) ||
            !fm.fileExistsAtPath('/usr/share/zoneinfo/'+zone)) throw Error('zone');
        if (!manualHome && (event || !last || last.proxy!==s.proxy || s.link!==g.link ||
            (s.link==='online' && (!g.value || zone!==g.value.zone || now()>=g.next)) ||
            (s.link!=='online' && zone!==g.target(now())))) { cancel(); return; }
        var expiry=Math.floor(Math.min(now()+40,manualHome || s.link==='off'?Infinity:g.next));
        // Validate against Foundation before prompting. systemsetup's printed list is not a machine-readable API.
        if(!ObjC.unwrap($.NSTimeZone.timeZoneWithName($(zone)).name)) {
            deferZone(zone,'系统不支持该时区',false);return;
        }
        var shell='test -f /usr/share/zoneinfo/'+zone+' || exit 40\n';
        if (!manualHome) {
            var hash=read(launch('/sbin/md5',['-q'],s.proxy+'\n'));
            if (!/^[0-9a-f]{32}$/.test(hash)) throw Error('status');
            shell+='test "$(/usr/sbin/scutil --proxy | /sbin/md5 -q)" = '+hash+' || exit 41\n';
            if (s.link==='online') shell+='/usr/bin/nc -z -G 1 127.0.0.1 8118 || exit 42\n';
        }
        var dir=cmd('/usr/bin/mktemp',['-d','/tmp/MonoGuard.XXXXXXXX']);
        if (!/^\/tmp\/MonoGuard\.[A-Za-z0-9]{8}$/.test(dir)) throw Error('permit');
        shell+='test "$(/bin/date +%s)" -lt '+expiry+' || exit 43\nkill -0 '+$.NSProcessInfo.processInfo.processIdentifier+
            ' || exit 44\ntest -d '+dir+' || exit 45\n/usr/sbin/systemsetup -settimezone '+zone+' >/dev/null 2>&1 || exit 46';
        if(persistent) shell=shell.replace('/usr/sbin/systemsetup -settimezone ','/usr/bin/sudo -n -k -- /usr/sbin/systemsetup -settimezone ');
        // tzlinkd may publish /etc/localtime after systemsetup exits. Require two matching samples.
        var aliases=Object.keys(zoneAliases).map(function(name) {
            return name+') z='+systemZone(name)+';;';
        }).join(' ');
        shell+='\nwait_zone() { i=0; hits=0; while [ "$i" -lt 20 ]; do '+
            'z=$(/usr/bin/readlink /etc/localtime); z=${z##*/zoneinfo/}; case "$z" in '+aliases+' esac; '+
            'if [ "$z" = "$1" ]; then hits=$((hits+1)); else hits=0; fi; '+
            '[ "$hits" -eq 2 ] && return 0; /bin/sleep 0.25; i=$((i+1)); done; return 1; }\nwait_zone '+zone+' || exit 47';
        var script='try\ndo shell script "'+shell.replace(/"/g,'\\"')+'" with administrator privileges\n'+
            'return "OK"\non error number n\nreturn "ERR:" & (n as string)\nend try';
        try {
            var task=persistent?launch('/bin/sh',['-c','(\n'+shell+'\n) && echo OK || echo ERR:$?']):launch('/usr/bin/osascript',['-e',script]);
            write={dir:dir,zone:zone,home:manualHome,expiry:expiry,p:task,silent:persistent};
        } catch(e) { optional('/bin/rmdir',[dir]);throw e; }
        feedback=persistent?'正在切换系统时区':'请在系统弹窗中确认时区变更';
        note(feedback);
    }
    function finishWrite() {
        var w=write;
        if (!w) return;
        if (running(w.p)) {
            // The shell checks expiry before writing. Let an accepted write finish its bounded readback.
            if (!w.revoked && now()>=w.expiry+8) {
                cancel();
                feedback='授权超时，请取消旧弹窗';
            }
            return;
        }
        write=null;
        optional('/bin/rmdir',[w.dir]);
        if(w.revoked) {
            feedback=retry?retry.message:'本次切换已撤销';
            return;
        }
        var status='';
        try { status=read(w.p); } catch (_) {}
        if(status==='OK' && local().zone===w.zone) {
            clearRetry();
            if(g.auto) syncedZone=w.zone;
            feedback='系统时区已更新';
        } else {
            feedback=({'ERR:-128':'已取消系统授权','ERR:40':'系统缺少时区文件','ERR:41':'代理状态已变化',
                'ERR:42':'本机代理端口失联','ERR:43':'授权已超时','ERR:44':'原进程已退出','ERR:45':'本次授权已撤销',
                'ERR:46':w.silent?'请检查时区授权和系统自动设置':'系统未能写入时区','ERR:47':'时区未生效，请检查自动设置','OK':'系统时区未保持，请检查自动设置'})[status] || '授权未完成，请检查管理员权限';
            deferZone(w.zone,feedback,w.silent);
            return;
        }
        note(feedback);
    }



    function watch() {
        try {
            watcher=launch('/usr/sbin/scutil',[],'n.add State:/Network/Global/Proxies\nn.watch\n',true);
            $.NSNotificationCenter.defaultCenter.addObserverSelectorNameObject(delegate,'proxy:',
                $.NSFileHandleDataAvailableNotification,watcher.output);
            watcher.output.waitForDataInBackgroundAndNotify;
        } catch (_) { watcher=null; }
    }
    function changed() {
        if (!watcher) return;
        try {
            if (Number(watcher.output.availableData.length)===0) { watcher=null; return; }
            event=true;
            watcher.output.waitForDataInBackgroundAndNotify;
        } catch (_) { watcher=null; }
    }
    var lang=null,followLang=false,langPaused=false,langMessage='未开启';
    function setLanguages(path,backup,useUS,blocked,approval) {
        function contents(file) { return decode(fm.contentsAtPath(file)); }
        function plain(file) {
            var v=$(file).stringByResolvingSymlinksInPath;
            return ObjC.unwrap(v)===ObjC.unwrap($(file).stringByStandardizingPath);
        }
        var has=!!fm.fileExistsAtPath(backup);
        if(!has && !useUS) return '已使用原语言';
        if(!plain(path) || (has && !plain(backup))) throw Error('path');
        var raw=contents(path),prior=has?contents(backup):null;
        var change=editLanguage(raw,has?JSON.parse(prior):null,useUS,approval);
        if(change.manual) return '偏好已变化，保留手动设置';
        if(change.consent) return '请重新选择配置并确认账号语言';
        if(useUS && change.text===raw) return '已设为英语优先';
        if(blocked() || contents(path)!==raw) return '请完全退出浏览器后重试';
        if(has && contents(backup)!==prior) throw Error('conflict');
        if(change.save) {
            var data=$(JSON.stringify(change.save)).dataUsingEncoding(4);
            if(!data.writeToFileOptionsError(backup,has?1:2,null)) throw Error('backup');
        }
        if(change.text!==raw) {
            if(blocked() || contents(path)!==raw) {
                if(change.save && contents(backup)===JSON.stringify(change.save)) {
                    if(has) $(prior).writeToFileAtomicallyEncodingError(backup,true,4,null);
                    else fm.removeItemAtPathError(backup,null);
                }
                return '请完全退出浏览器后重试';
            }
            if(!$(change.text).writeToFileAtomicallyEncodingError(path,true,4,null)) throw Error('write');
        }
        if(change.done && (contents(path)!==change.text || contents(backup)!==prior || !fm.removeItemAtPathError(backup,null))) throw Error('restore');
        return useUS?'英语优先，重开浏览器生效':'已恢复原网页语言';
    }
    var detectionPrompt='仅经本机代理访问 ChatGPT，并将出口地址交给 IPinfo 查询时区，每 2 分钟复查。是否开启？';
    function browserOpen() {
        return Number($.NSRunningApplication.runningApplicationsWithBundleIdentifier(lang.id).count)>0;
    }
    function members(p) { return [p].concat(p.others || []); }
    function checkLang() {
        if(!lang || testing) return;
        var restore=!followLang || !g.enabled || g.offConfirmed(now());
        var verified=g.link==='online' && g.value && now()<g.next;
        var us=!restore && verified && g.value.country==='US', msg;
        if(!restore && !verified) msg='等待核验出口';
        else {
            var group=members(lang), waiting=false, failure='', paused='';
            group.forEach(function(p) {
                if(p.pause && followLang) {paused=p.pause;return;}
                try {
                    var result=setLanguages(p.path,p.backup,us,function() {
                        return browserOpen() || (us && (event || now()>=g.next || local().link!=='online'));
                    },p.approval);
                    if(result.indexOf('请完全退出')===0) waiting=true;
                    else if(result.indexOf('请重新选择')===0 || result.indexOf('偏好已变化')===0)
                        paused=p.pause=p.name+' · '+result;
                    msg=result;
                } catch (_) { failure=p.name+' · 语言未确认，稍后重试'; }
            });
            langPaused=!!paused;
            if(failure || paused) msg=failure || paused;
            else if(waiting) msg=browserOpen()?'请按 ⌘Q 退出 '+lang.browser+'，完成后再打开':'偏好或出口变化，稍后重试';
            else if(group.length>1) msg=group.length+' 份配置 · '+(us?'英语优先已就绪':'已使用原网页语言');
            if(!followLang && !waiting && !failure) {lang=null;langPaused=false;}
        }
        if(msg!==langMessage) {
            langMessage=msg;feedback=msg;
            if(langPaused || msg.indexOf('未确认')>=0) fault('网页语言 · '+msg);
            else note('网页语言 · '+msg);
        }
    }
    function chooseLanguageFolder(folder) {
        var panel=$.NSOpenPanel.openPanel;
        panel.canChooseFiles=false;panel.canChooseDirectories=true;panel.allowsMultipleSelection=false;
        panel.directoryURL=$.NSURL.fileURLWithPath(folder);
        panel.message='选择 Chrome 或 Microsoft Edge 文件夹，或其中的 Default、Profile 1 等配置文件夹。';
        panel.prompt='选择文件夹';
        return Number(panel.runModal)===1?ObjC.unwrap(panel.URL.path):null;
    }
    function languageOptions() {
        var base=ObjC.unwrap($.NSHomeDirectory())+'/Library/Application Support/';
        var profiles=[],select=$.NSPopUpButton.alloc.initWithFramePullsDown($.NSMakeRect(0,0,290,28),false);
        var locked=lang && members(lang).some(function(p){return fm.fileExistsAtPath(p.backup);}), denied=[];
        var browsers=[['Chrome','Google/Chrome','com.google.Chrome'],['Edge','Microsoft Edge','com.microsoft.edgemac']];
        function addProfile(item,name) {
            if(!/^(Default|Profile [0-9]+)$/.test(name)) return;
            var path=base+item[1]+'/'+name+'/Preferences',backup=base+'MonoGuard-'+item[0]+'-'+name+'.language.json';
            if((!locked && !fm.fileExistsAtPath(path)) || profiles.some(function(p){return p.path===path;})) return;
            profiles.push({path:path,backup:backup,id:item[2],name:name,browser:item[0]});
            select.addItemWithTitle(item[0]+' · '+name+(fm.fileExistsAtPath(backup)?' *':''));
            if(lang && path===lang.path) select.selectItemAtIndex(profiles.length-1);
        }
        function scan(item) {
            var folder=base+item[1], names;
            try { names=ObjC.deepUnwrap(fm.contentsOfDirectoryAtPathError(folder,null)); } catch (_) {}
            if(!Array.isArray(names)) {denied.push(item);return;}
            names.sort().forEach(function(name){addProfile(item,name);});
        }
        browsers.forEach(function(item) {
            if(locked && item[2]!==lang.id) return;
            if(!locked && fm.fileExistsAtPath(base+item[1])) scan(item);
            if(lang && item[2]===lang.id) members(lang).forEach(function(p){addProfile(item,p.name);});
        });
        if((denied.length && !lang) || !profiles.length) {
            var first=denied[0] || browsers[0];
            var reason=denied.length?'macOS 未允许读取 '+first[0]+' 的配置。':'未找到可用的 Chrome 或 Edge 配置。';
            if(alert(reason+'要在系统窗口选择浏览器配置文件夹吗？只调整所选配置的网页语言。',true)) {
                var folder=chooseLanguageFolder(base+first[1]);
                if(folder) {
                    var before=profiles.length;
                    browsers.forEach(function(item) {
                        var root=base+item[1];
                        if(folder===root) scan(item);
                        else if(folder.indexOf(root+'/')===0) addProfile(item,folder.slice(root.length+1));
                    });
                    if(before===profiles.length) alert('未读取到新配置。请选择正确的文件夹，若仍被拒绝，请检查系统设置中的隐私与安全性。',false);
                }
            }
            if(!profiles.length) return;
        }
        var a=$.NSAlert.alloc.init;
        a.messageText='网页语言跟随';
        a.informativeText=langMessage+'。美国出口英语优先，中文备选。关闭代理或停止后恢复。需要写入时按 ⌘Q 退出浏览器。'+
            (locked?'先停止并恢复当前配置，才能换选。':'星号表示有备份。');
        var panel=$.NSView.alloc.initWithFrame($.NSMakeRect(0,0,330,65));
        var all=$.NSButton.checkboxWithTitleTargetAction('跟随所选浏览器的全部现有配置',null,null);
        all.frame=$.NSMakeRect(0,0,330,26);all.state=!lang || members(lang).length>1?1:0;all.enabled=!locked;
        select.frame=$.NSMakeRect(0,31,330,30);panel.addSubview(select);panel.addSubview(all);
        a.accessoryView=panel;a.addButtonWithTitle('取消');a.addButtonWithTitle('开启跟随');a.addButtonWithTitle('停止并恢复');a.addButtonWithTitle('检测网页语言');
        var answer=Number(a.runModal);
        if(answer===1003) {
            var selected=profiles[Number(select.indexOfSelectedItem)];
            var exe=selected.id==='com.google.Chrome'?'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome':
                '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge';
            var page=bundle+'/Contents/Resources/language-check.html';
            try {
                if(!fm.fileExistsAtPath(page) || !fm.isExecutableFileAtPath(exe)) throw Error('missing');
                var open=$.NSTask.alloc.init;
                open.launchPath=exe;open.arguments=$(['--profile-directory='+selected.name,ObjC.unwrap($.NSURL.fileURLWithPath(page).absoluteString)]);
                open.standardOutput=open.standardError=$.NSFileHandle.fileHandleWithNullDevice;
                open.launch;
            } catch (_) {alert('无法打开本地检测页，请检查应用和浏览器安装位置。',false);}
            return;
        }
        if(answer!==1001 && answer!==1002) return;
        var profile=profiles[Number(select.indexOfSelectedItem)];
        if(Number(all.state)===1) profile.others=profiles.filter(function(p){return p!==profile && p.id===profile.id;});
        var group=members(profile);
        if(answer===1001) {
            try {
                group.forEach(function(p) {
                    var raw=decode(fm.contentsAtPath(p.path));
                    if(!raw) throw Error('profile');
                    p.approval=editLanguage(raw,null,true).consent;
                });
            } catch (e) {alert(e.message==='local'?'请先在浏览器设置中添加首选网页语言，再重试。':'无法确认语言偏好，请检查所选配置或取消全选。',false);return;}
            var consent=group.some(function(p){return !!p.approval;});
            if((consent || group.length>1) && !alert('跟随 '+profile.browser+' · '+group.map(function(p){return p.name;}).join('、')+
                '，分别备份并恢复。'+(consent?'同时调整账号网页语言，可能同步到其他设备。':'')+'确认继续？',true)) return;
            if(!g.enabled) {
                if(!alert(detectionPrompt,true)) return;
                g.enabled=true;note('已开启出口检测');next=0;
            }
        } else if(lang) profile=lang;
        else if(group.length>1 && !alert('恢复 '+profile.browser+' 的 '+group.length+' 份配置？',true)) return;
        lang=profile;langPaused=false;followLang=answer===1001;
        checkLang();feedback=langMessage;update();
    }
    function tick() {
        if (suspended) return;
        if (copyUntil && now()>=copyUntil) { title(ui.copy,'复制诊断信息',teal);copyUntil=0; }
        if (browser && !running(browser)) {
            finishCheck();
            // A startup probe can finish before the first local snapshot exists.
            if(last) update();
        }
        if (lang && langMessage.indexOf('请按 ⌘Q')===0 && !browserOpen()) next=0;
        if (watcher && !running(watcher)) watcher=null;
        if (argv[0]==='--smoke' && timer && ++smokeTicks===2) { window.close; return; }
        try {
            var t=now();
            if(scoreUntil && (t>=scoreUntil || t<scoreUntil-300)) {clearPurity();update();}
            if (!event && t<next && (!scoreJob || (scoreJob.p && running(scoreJob.p) && t>=scoreJob.start && t-scoreJob.start<32)) && (!job || (running(job.p) && t>=job.start && t-job.start<20)) &&
                (!write || (running(write.p) && (write.revoked || t<write.expiry+8))) && !(g.enabled && g.link==='online' && !job && t>=g.next)) return;
            finishWrite();
            var s=local();
            // scutil can notify without a change. Only a new snapshot invalidates a pending write.
            event=false;
            if (last && (last.proxy!==s.proxy || last.link!==s.link)) {
                if (!write || !write.home) cancel();
                clearPurity();
                expires=0;dirty=!!browser;state=browser?'pending':'idle';
            }
            last=s;
            g.observe(s.link,t);
            if (!write) poll(now());
            if(scoreAtStart && g.currentIp(now())) startPurity();
            pollPurity(now());
            checkLang();
            var target=g.target(now());
            if (!write && target && s.zone!=='未知') {
                if(retry && !retry.manual && target!==retry.zone) clearRetry();
                if(target===s.zone) {
                    syncedZone=target;
                    if(retry && !retry.manual) clearRetry();
                } else if(!retry || now()>=retry.at) {
                    if(target===syncedZone) deferZone(target,'系统时区被改回',false);
                    else {
                        try { apply(target,false); }
                        catch (_) { deferZone(target,'时区切换失败',persistent); }
                    }
                }
            }
            next=t+(s.link==='off' && g.auto && !target?5:15);
            if (t>=nextAudit) {
                nextAudit=t+60;
                try { report=diagnostics(); }
                catch (_) { report='本机诊断失败，稍后重试';fault(report); }
            }
            checkedAt=new Date().toISOString();
            healthText=health(s).replace('127.0.0.1','本机');
            update();
        } catch (_) {
            cancel();
            feedback='检查失败，稍后重试';fault(feedback);
            if(testing || argv[0]==='--smoke') throw Error('preview failed');
            ui.hint.stringValue=feedback;
            next=now()+15;
        }
    }
    function action(sender) {
        if (argv[0]==='--smoke') return;
        try {
            var id=Number(sender.tag);
            if(id===2) ui.auto.state=g.auto?1:0;
            if(write && (id===3 || id===4 || (id===2 && !g.auto))) {update();return;}
            if(id===10 || id===18) {
                if(id===10) detail=!detail;
                if(detail) {
                    if(id===18) expires=0;
                    refreshRules();
                    if(testing) report=diagnostics();
                    else {next=0;tick();}
                    startCheck();
                }
                update();return;
            }
            if(id===11) { copyInfo();return; }
            if(id===13) { showReport();return; }
            if(testing) return;
            if(id===19) {startPurity();return;}
            if(id===22) {allowRules();return;}
            if(id===23) {changePolicy(sender);return;}
            if(id===24) {if(selectAll) selectAll();return;}
            if(id===20) {updateApp(sender);return;}
            if(id===15) { preferences();return; }
            if(id===16) { restoreWindow();return; }
            if(id===21) {
                if(Number(app.currentEvent.type)===4) tray.popUpStatusItemMenu(trayMenu());
                else restoreWindow();
                return;
            }
            if(id===17) { trayOnClose=false;close();return; }
            if(id===14) {languageOptions();return;}
            if (id===1) {
                if (!g.enabled && !alert(detectionPrompt,true)) return;
                if(g.enabled && (g.auto || followLang) && !alert('停止出口检测会暂停时区跟随并恢复原网页语言。是否继续？',true)) return;
                if(g.enabled) followLang=scoreAtStart=false;
                clearRetry();g.enabled=!g.enabled; note(g.enabled?'已开启出口检测':'已停止检测与跟随'); g.auto=false; cancel(); feedback='';
            } else if (id===2) {
                if (!g.auto && !persistent && !alert('允许改变整机时区？出口地址将交给 IPinfo。系统代理持续关闭将恢复上海，端口失联保持时区。每次变更可能请求管理员授权。',true)) return;
                clearRetry();g.auto=!g.auto; syncedZone='';feedback='';
                note(g.auto?'已开启自动跟随':'已停止自动跟随');
                if(g.auto) g.enabled=true;
                else cancel();
            } else if (id===3) {
                if (g.value && alert('将整机时区切换到 '+g.value.zone+'？',true)) apply(g.value.zone,false);
            } else if (id===4) {
                if (!alert('停止跟随和检测，离线恢复整机时区为上海？',true)) return;
                clearRetry();scoreAtStart=followLang=g.enabled=g.auto=false; cancel(); apply('Asia/Shanghai',true);
            } else if (id===5) {
                if(!write) {clearRetry();syncedZone='';cancel();feedback='';}
                nextAudit=0;note('已刷新本机状态');
            } else if (id===7) {
                var dialog=$.NSOpenPanel.openPanel;
                dialog.allowedFileTypes=$(['json','pbprofile']);
                dialog.allowsMultipleSelection=false;
                if (Number(dialog.runModal)===1) { chosen=ObjC.unwrap(dialog.URL.path); refreshRules(); }
            } else if (id===8) { chosen=null; refreshRules(); }
            next=0; tick();
        } catch (_) {
            if(id===15 || id===23 || id===24) {alert('设置操作失败，请检查文件权限。',false);return;}
            if(id===22 || id===7 || id===8) {alert('读取配置失败，请核对文件访问权限。',false);return;}
            if(id===16 || id===21) {ui.hint.stringValue='请从 Dock 重新打开窗口';return;}
            if(id===14) {
                feedback='网页语言设置失败，请检查浏览器配置';
                note(feedback);ui.hint.stringValue=feedback;
                alert(feedback+'。时区跟随和出口检测保持原状。',false);
                return;
            }
            feedback='操作失败，请检查设置';fault(feedback);ui.hint.stringValue=feedback;
        }
    }
    var root=ObjC.unwrap($.NSHomeDirectory())+'/Library/', tray=null;
    var key='local.monoguard.desktop', login=root+'LaunchAgents/'+key+'.plist';
    var flag=root+'Application Support/MonoGuard/mini-window';
    var trayOnClose=!testing && argv[0]!=='--smoke' && fm.fileExistsAtPath(flag);
    function existingLogin(file) {
        if(!fm.fileExistsAtPath(file)) return '';
        var item=ObjC.deepUnwrap($.NSDictionary.dictionaryWithContentsOfFile(file));
        if(!item || item.Label!==key || !item.ProgramArguments || item.ProgramArguments.length!==2 ||
            item.ProgramArguments[0]!=='/usr/bin/open' || !item.RunAtLoad) throw Error('conflict');
        return item.ProgramArguments[1];
    }
    function loginOption(file,on) {
        var old=existingLogin(file);
        if(on) {
            if(!bundle || !bundle.endsWith('.app') || !fm.fileExistsAtPath(bundle+'/Contents/MacOS/MonoGuard') ||
                bundle.indexOf('/AppTranslocation/')>=0) throw Error('bundle');
            if(old===bundle) return;
            var folder=ObjC.unwrap($(file).stringByDeletingLastPathComponent);
            if(!fm.createDirectoryAtPathWithIntermediateDirectoriesAttributesError(folder,true,$({}),null)) throw Error('folder');
            if(!$({Label:key,ProgramArguments:['/usr/bin/open',bundle],RunAtLoad:true}).writeToFileAtomically(file,true)) throw Error('startup');
        } else if(old && !fm.removeItemAtPathError(file,null)) throw Error('remove');
        if(existingLogin(file)!==(on?bundle:'')) throw Error('verify');
    }
    function smallOption(file,on) {
        if(on) {
            var folder=ObjC.unwrap($(file).stringByDeletingLastPathComponent);
            if(!fm.createDirectoryAtPathWithIntermediateDirectoriesAttributesError(folder,true,$({}),null) ||
                !$('1').writeToFileAtomicallyEncodingError(file,true,4,null)) throw Error('mini');
        } else if(fm.fileExistsAtPath(file) && !fm.removeItemAtPathError(file,null)) throw Error('remove');
    }
    function installRelease(release) {
        if(!bundle || !bundle.endsWith('.app') || bundle.indexOf('/AppTranslocation/')>=0 ||
           !fm.fileExistsAtPath(bundle+'/Contents/MacOS/MonoGuard')) throw Error('location');
        var parent=ObjC.unwrap($(bundle).stringByDeletingLastPathComponent);
        var dir=cmd('/usr/bin/mktemp',['-d',parent+'/MonoGuard-backup.XXXXXXXX']);
        var zip=dir+'/update.zip', staged=dir+'/MonoGuard.app', backup=dir+'/previous.app';
        var saved=false;
        try {
            var args=curlArgs.concat(['--location','--max-redirs','3','--proto-redir','=https',
                '--max-time','90','--max-filesize',String(release.size),'--output',zip]);
            var result=read(launch('/usr/bin/curl',args,'url = "'+release.url+'"\n'));
            if(result!=='200' || Number(ObjC.unwrap(fm.attributesOfItemAtPathError(zip,null).objectForKey('NSFileSize')))!==release.size ||
               cmd('/usr/bin/shasum',['-a','256',zip]).split(' ')[0]!==release.hash) throw Error('digest');
            cmd('/usr/bin/ditto',['-xk',zip,dir]);
            var plist=$.NSDictionary.dictionaryWithContentsOfFile(staged+'/Contents/Info.plist');
            if(ObjC.unwrap(plist.objectForKey('CFBundleIdentifier'))!=='local.monoguard.desktop' ||
               ObjC.unwrap(plist.objectForKey('CFBundleShortVersionString'))!==release.version ||
               !fm.isExecutableFileAtPath(staged+'/Contents/MacOS/MonoGuard') ||
               !fm.fileExistsAtPath(staged+'/Contents/Resources/MonoGuard.js')) throw Error('bundle');
            if(!fm.moveItemAtPathToPathError(bundle,backup,null)) throw Error('backup');
            saved=true;
            if(!fm.moveItemAtPathToPathError(staged,bundle,null)) {
                if(fm.moveItemAtPathToPathError(backup,bundle,null)) saved=false;
                throw Error('install');
            }
        } finally {
            if(!saved) fm.removeItemAtPathError(dir,null);
            else fm.removeItemAtPathError(zip,null);
        }
    }
    var installed=false;
    function updateApp(button) {
        button.enabled=false;
        try {
            if(installed) {alert('已更新，请完整退出后从原位置重新打开。',false);return;}
            button.title='正在检查…';button.displayIfNeeded;
            var release=checkUpdate();
            if(!release.newer) {alert('已是最新版本 '+currentVersion+'。',false);return;}
            if(!alert('发现 MonoGuard '+release.version+'。下载并校验后会在同目录备份旧版并替换应用。退出并重新打开后生效。继续？',true)) return;
            button.title='正在更新…';button.displayIfNeeded;
            installRelease(release);
            installed=true;
            alert('更新完成，请完整退出并从原位置重新打开。旧版保存在同目录的 MonoGuard-backup 文件夹中。',false);
        } catch (_) {
            alert('更新未完成。请检查本机代理、GitHub 连接和应用目录权限。若原位置缺少应用，请从同目录 MonoGuard-backup 中恢复 previous.app。',false);
        } finally {button.title='检查更新';button.enabled=true;}
    }
    var defaultsFile=root+'Application Support/MonoGuard/startup.json';
    function startupProfile(p) {
        if(!p || !['Chrome','Edge'].includes(p.browser) || typeof p.name!=='string' ||
            !/^(Default|Profile [0-9]+)$/.test(p.name)) throw Error('profile');
        var chrome=p.browser==='Chrome',base=root+'Application Support/';
        var result={name:p.name,browser:p.browser,id:chrome?'com.google.Chrome':'com.microsoft.edgemac',
            path:base+(chrome?'Google/Chrome':'Microsoft Edge')+'/'+p.name+'/Preferences',
            backup:base+'MonoGuard-'+p.browser+'-'+p.name+'.language.json',approval:p.approval};
        if(p.others) {
            var names=[p.name];
            result.others=p.others.map(function(item) {
                if(names.indexOf(item.name)>=0) throw Error('duplicate profile');
                names.push(item.name);
                return startupProfile({name:item.name,browser:p.browser,approval:item.approval});
            });
        }
        return result;
    }
    function startupOptions() {
        if(!fm.fileExistsAtPath(defaultsFile)) return {};
        var value=file(defaultsFile);
        if(value.version!==1) throw Error('options');
        if(value.profile) startupProfile(value.profile);
        return value;
    }
    function saveStartup(value) {
        if(!fm.createDirectoryAtPathWithIntermediateDirectoriesAttributesError(root+'Application Support/MonoGuard',true,$({}),null) ||
            !$(JSON.stringify(value)).writeToFileAtomicallyEncodingError(defaultsFile,true,4,null)) throw Error('options');
    }
    function beginStartup(options) {
        if(options.follow===true || options.profile || options.checks===true) g.enabled=true;
        if(options.checks===true) {
            scoreAtStart=purityConsent=true;
            refreshRules();startCheck();
        }
        if(options.follow===true) {
            g.auto=persistent;
            if(!g.auto) feedback='时区自动启动需要先在设置中授权';
        }
        if(options.profile) {
            lang=startupProfile(options.profile);followLang=true;langMessage='等待核验出口';
        }
        if(g.enabled) note('已按启动设置开启检测');
    }
    var selectAll=null;
    function preferences() {
        var a=$.NSAlert.alloc.init, panel=$.NSView.alloc.initWithFrame($.NSMakeRect(0,0,354,310));
        var old='',saved=testing?{}:startupOptions();
        function box(label,y,on) {
            var b=$.NSButton.checkboxWithTitleTargetAction(label,null,null);
            b.frame=$.NSMakeRect(0,y,348,26);b.state=on?1:0;panel.addSubview(b);return b;
        }
        var start=box('开机自启动',280,false);
        start.frame=$.NSMakeRect(0,280,186,26);
        var all=$.NSButton.buttonWithTitleTargetAction('全部开启',delegate,'action:');
        all.tag=24;all.frame=$.NSMakeRect(222,278,118,30);panel.addSubview(all);
        try { if(!testing) old=existingLogin(login); }
        catch (_) { start.enabled=false; }
        start.state=old?1:0;
        var mode=$.NSPopUpButton.alloc.initWithFramePullsDown($.NSMakeRect(130,240,210,30),false);
        var text=$.NSTextField.labelWithString('关闭主窗口时');
        text.frame=$.NSMakeRect(0,244,120,22);
        mode.addItemWithTitle('直接退出');mode.addItemWithTitle('保留在菜单栏');
        mode.selectItemAtIndex(trayOnClose?1:0);
        panel.addSubview(text);panel.addSubview(mode);
        var follow=box('启动时检测出口并自动跟随时区',207,saved.follow);
        var profile=followLang && lang?lang:saved.profile;
        function labelProfile(p) {return p.browser+' '+(members(p).length>1?members(p).length+' 份配置':p.name);}
        var language=box('启动时跟随网页语言'+(profile?' · '+labelProfile(profile):'（请先在首页开启）'),176,saved.profile);
        language.enabled=!!profile;
        var checks=box('启动时另查一次 IP 纯净度和 Chrome 保护',144,saved.checks);
        var grant=$.NSButton.buttonWithTitleTargetAction(persistent?'撤销时区授权':'一次授权时区',delegate,'action:');
        grant.tag=23;grant.enabled=!write;grant.frame=$.NSMakeRect(0,96,340,32);panel.addSubview(grant);
        [[7,'选择配置文件'],[8,'返回活动配置']].forEach(function(row,i) {
            var b=$.NSButton.buttonWithTitleTargetAction(row[1],delegate,'action:');
            b.tag=row[0];b.frame=$.NSMakeRect(170*i,50,170,32);panel.addSubview(b);
        });
        var updateButton=$.NSButton.buttonWithTitleTargetAction('检查更新',delegate,'action:');
        updateButton.tag=20;updateButton.frame=$.NSMakeRect(0,4,340,32);panel.addSubview(updateButton);
        a.accessoryView=panel;a.messageText='设置 · MonoGuard '+currentVersion;
        a.informativeText=!start.enabled?'已有同名启动项，无法修改。':old && old!==bundle?
            '保存后将更新登录启动路径。':'全部开启后请保存。时区授权与语言选择单独生效。左键点 MG 恢复窗口，右键退出。';
        a.addButtonWithTitle('取消');a.addButtonWithTitle('保存');
        if(testing) {
            if(Number(updateButton.tag)!==20 || updateButton.frame.origin.y+updateButton.frame.size.height>=44) throw Error('update layout');
            return;
        }
        selectAll=function() {
            if(!persistent) changePolicy(grant);
            if(!persistent) return;
            if(!profile) {
                languageOptions();
                if(!lang || !followLang) return;
                profile=lang;language.enabled=true;
                language.title='启动时跟随网页语言 · '+labelProfile(profile);
            }
            if(start.enabled) start.state=1;
            mode.selectItemAtIndex(1);
            follow.state=language.state=checks.state=1;
        };
        try { if(!accepted(a.runModal)) return; }
        finally {selectAll=null;}
        var nextMini=Number(mode.indexOfSelectedItem)===1;
        var opts={version:1,follow:Number(follow.state)===1,checks:Number(checks.state)===1};
        if(Number(language.state)===1 && profile) {
            opts.profile={browser:profile.browser,name:profile.name,approval:profile.approval};
            if(profile.others && profile.others.length) opts.profile.others=profile.others.map(function(p){return {name:p.name,approval:p.approval};});
        }
        if(opts.follow && !persistent) {
            if(saved.follow && !persistent) opts.follow=false;
            else {alert('请先点“一次授权时区”，再启用启动时跟随。',false);return;}
        }
        var changed=JSON.stringify(opts)!==JSON.stringify(saved) && (saved.version || opts.follow || opts.checks || !!opts.profile);
        if(changed && (opts.follow || opts.checks || opts.profile) && !alert('每次启动都将经本机代理检测 ChatGPT 出口并交给 IPinfo 查询地区。'+
            (opts.checks?'每次启动会打开临时 Chrome 检查本机连接，并提交出口地址给 IPRisk 查询评分，徽章检测中时核对同一地址的公开报告。IPv6 出口会另查 IPv4。':'')+
            (opts.follow?'将自动调整整机时区，关闭代理会恢复上海。':'')+(opts.profile?'将跟随所选网页语言，账号偏好可能同步到其他设备。':'')+'确认保存？',true)) return;
        var wrote=false;
        try {
            if(start.enabled && existingLogin(login)!==old) throw Error('conflict');
            if(nextMini!==trayOnClose) smallOption(flag,nextMini);
            if(changed) {saveStartup(opts);wrote=true;}
            if(start.enabled) loginOption(login,Number(start.state)===1);
            trayOnClose=nextMini;
        } catch (_) {
            if(wrote) saveStartup(saved.version?saved:{version:1,follow:false});
            if(nextMini!==trayOnClose) smallOption(flag,trayOnClose);
            alert('设置未能保存。请核对登录项和应用位置，重新打开设置确认。',false);
        }
    }
    function removeTray() {
        if(tray) $.NSStatusBar.systemStatusBar.removeStatusItem(tray);
        tray=null;
    }
    function trayMenu() {
        var menu=$.NSMenu.alloc.initWithTitle('MonoGuard');
        [[16,'打开 MonoGuard'],[17,'退出']].forEach(function(row) {
            var item=$.NSMenuItem.alloc.initWithTitleActionKeyEquivalent(row[1],'action:','');
            item.target=delegate;item.tag=row[0];menu.addItem(item);
        });
        return menu;
    }
    function showTray() {
        if(tray) return;
        tray=$.NSStatusBar.systemStatusBar.statusItemWithLength($.NSVariableStatusItemLength);
        tray.button.title='MG';
        tray.button.toolTip='MonoGuard · '+states[last.link];
        tray.button.target=delegate;tray.button.action='action:';tray.button.tag=21;
        tray.button.sendActionOn((1<<2)|(1<<4));
    }
    function restoreWindow() {
        app.unhide(null);
        if(window.miniaturized) window.deminiaturize(null);
        app.activateIgnoringOtherApps(true);
        window.makeKeyAndOrderFront(null);
        if(window.visible) removeTray();
    }
    function shouldClose() {
        if(!trayOnClose) return true;
        showTray();
        window.orderOut(null);
        return false;
    }
    function close() {
        removeTray();
        if(lang) {
            followLang=false;checkLang();
            if(lang) alert('浏览器仍运行。请完全退出后再打开 MonoGuard，选择网页语言跟随 → 停止并恢复。',false);
        }
        if(browser && running(browser)) browser.task.terminate;
        timer.invalidate;
        cancel();
        if (watcher && running(watcher)) watcher.task.terminate;
        app.stop(null);
        // stop() only takes effect after the current AppKit event wait returns.
        app.postEventAtStart($.NSEvent.otherEventWithTypeLocationModifierFlagsTimestampWindowNumberContextSubtypeData1Data2(
            15,$.NSMakePoint(0,0),0,0,0,null,0,0,0),true);
    }
    ObjC.registerSubclass({
        name:'MonoGuardActions',superclass:'NSObject',
        methods:{
            'tick:':{types:['void',['id']],implementation:tick},
            'proxy:':{types:['void',['id']],implementation:changed},
            'action:':{types:['void',['id']],implementation:action},
            'windowDidResize:':{types:['void',['id']],implementation:function(){if(ui.copy && last) update();}},
            'applicationShouldHandleReopen:hasVisibleWindows:':{types:['bool',['id','bool']],implementation:function(){restoreWindow();return false;}},
            'windowShouldClose:':{types:['bool',['id']],implementation:shouldClose},
            'windowWillClose:':{types:['void',['id']],implementation:close}
        }
    });
    app=$.NSApplication.sharedApplication;
    app.setActivationPolicy(0);
    if(bundle) app.applicationIconImage=$.NSImage.alloc.initWithContentsOfFile(bundle+'/Contents/Resources/MonoGuard.icns');
    delegate=$.MonoGuardActions.alloc.init;

    function color(r,g,b) { return $.NSColor.colorWithSRGBRedGreenBlueAlpha(r/255,g/255,b/255,1); }
    var paper=color(245,248,249), teal=color(0,111,102), ink=color(20,42,52), muted=color(76,98,110);
    var white=$.NSColor.whiteColor, mint=color(224,245,240), amber=color(143,76,15), sand=color(255,244,222);
    var border=color(219,228,231), width=452,height=490;
    window=$.NSWindow.alloc.initWithContentRectStyleMaskBackingDefer($.NSMakeRect(0,0,width,height),15,2,false);
    window.title='MonoGuard';
    window.appearance=$.NSAppearance.appearanceNamed($.NSAppearanceNameAqua);
    window.releasedWhenClosed=false;
    window.contentMinSize=$.NSMakeSize(390,440);
    window.contentMaxSize=$.NSMakeSize(580,570);
    window.backgroundColor=paper;
    var view=window.contentView;
    function add(key,x) { ui[key]=x;view.addSubview(x);return x; }
    function place(key,x,y,w,h,visible) {
        var v=ui[key];
        v.hidden=visible===false;
        v.frame=$.NSMakeRect(Math.round(x),Math.round(height-y-h),Math.round(w),Math.round(h));
    }
    function tile(key,bg,r) {
        var panel=add(key,$.NSBox.alloc.initWithFrame($.NSZeroRect));
        panel.boxType=4;panel.titlePosition=0;panel.borderWidth=0;
        panel.fillColor=bg;
        panel.cornerRadius=r;
        return panel;
    }
    function label(key,size,c,bold,right) {
        var field=add(key,$.NSTextField.labelWithString(''));
        field.font=bold?$.NSFont.boldSystemFontOfSize(size):$.NSFont.systemFontOfSize(size);
        field.textColor=c;
        field.alignment=right?2:0;
        field.lineBreakMode=4;
        field.maximumNumberOfLines=1;
    }
    function symbol(key,name,c) {
        var image=ui[key] || add(key,$.NSImageView.alloc.initWithFrame($.NSZeroRect));
        image.image=$.NSImage.imageWithSystemSymbolNameAccessibilityDescription(name,'');
        image.contentTintColor=c;
        image.imageScaling=3;
    }
    function title(b,text,c,size) {
        b.title=text;b.font=$.NSFont.boldSystemFontOfSize(size || 14);b.contentTintColor=c;
    }
    function button(key,id,text,c) {
        var b=add(key,$.NSButton.alloc.initWithFrame($.NSZeroRect));
        b.bordered=false;b.target=delegate;b.action='action:';b.tag=id;
        title(b,text,c);
    }
    function diagnosticText() {
        var version=ObjC.unwrap($.NSProcessInfo.processInfo.operatingSystemVersionString);
        return 'MonoGuard '+currentVersion+' · macOS '+version+'\n本机检测  '+checkedAt+'\n'+
            (last?states[last.link]:'状态未知')+'    '+healthText+'\n出口检测  '+
            (g.failed?'查询失败':!g.enabled?'未开启':g.value?'已核验地区':'等待核验')+
            '    自动跟随  '+(write?(write.revoked?'已撤销':write.silent?'正在切换':'等待系统授权'):g.auto?'开':'关')+'\n网页语言  '+langMessage+'\nChrome 隔离检测  '+finding()+
            (state==='quiet'?' · 收集完成，无 UDP 候选，本机未收到探测包':'')+'\n代理变化监视  '+(watcher?'事件与轮询':'仅轮询')+
            '\n近期记录  '+records.join(' / ')+'\n\n'+report;
    }
    var isolated='';
    function copyInfo() {
        var pb,ok=false;
        try {
            var data=diagnosticText();
            pb=testing?$.NSPasteboard.pasteboardWithUniqueName:$.NSPasteboard.generalPasteboard;
            pb.clearContents;
            ok=!!pb.setStringForType(data,$.NSPasteboardTypeString);
            if (testing && ok) isolated=ObjC.unwrap(pb.stringForType($.NSPasteboardTypeString));
        } catch (_) { ok=false; }
        finally { if(testing && pb) pb.releaseGlobally; }
        title(ui.copy,ok?'已复制':'复制失败，请重试',ok?teal:amber);
        copyUntil=now()+2.5;
    }
    function showReport() {
        var a=$.NSAlert.alloc.init, box=$.NSScrollView.alloc.initWithFrame($.NSMakeRect(0,0,540,370));
        var text=$.NSTextView.alloc.initWithFrame($.NSMakeRect(0,0,520,370));
        text.verticallyResizable=true;text.editable=false;text.font=$.NSFont.systemFontOfSize(14);
        text.string=diagnosticText();
        box.hasVerticalScroller=true;box.documentView=text;
        a.messageText='完整检查 · 已脱敏';a.accessoryView=box;
        a.addButtonWithTitle('关闭');a.runModal;
    }
    var shortcuts=[[4,'恢复上海'],[14,'设置  ›']];
    function update() {
        var s=last;
        if(tray) tray.button.toolTip='MonoGuard · '+states[s.link];
        width=view.bounds.size.width;height=view.bounds.size.height;
        place('paper',0,0,width,height);
        var online=s.link==='online', enableOnce=!!(!write && !job && !g.auto && g.value && now()<g.next);
        var region='未检测';
        if(g.enabled) {
            if(!online) region='已暂停';
            else if(job) region='检测中…';
            else if(g.failed) region='暂不可用';
            else if(g.value) {
                var city=g.value.zone.split('/').pop().replace(/_/g,' ');
                region=({'Asia/Tokyo':'日本 · 东京','America/New_York':'美国 · 纽约','America/Los_Angeles':'美国 · 洛杉矶',
                    'Asia/Singapore':'新加坡','Asia/Hong_Kong':'中国香港'})[g.value.zone] || g.value.country+' · '+city;
            } else region='等待检测';
        }
        ui.badge.fillColor=online||detail?mint:sand;
        symbol('logo',detail?'waveform.path.ecg':online?'wifi':'exclamationmark.circle',online||detail?teal:amber);
        place('badge',22,23,55,55);place('logo',33,34,33,32);
        ui.status.stringValue=detail?'连接诊断':({online:'本机代理可用',off:'代理已关闭',lost:'代理连接中断',other:'代理设置不同',unknown:'无法读取代理'})[s.link];
        ui.hint.stringValue=detail?'浏览器隔离检测 · 未测公网流量':write?(write.revoked?'已撤销本次操作':write.silent?'正在切换系统时区':'请在系统弹窗中确认时区变更'):(retry && g.auto?retry.message:feedback) || (g.failed?'查询失败，稍后重试':g.enabled && g.notice && online?'出口已变化，请核对地区':g.auto?'跟随出口调整系统时区':'时区跟随已关闭');
        place('status',90,22,width-187,30);place('hint',90,54,width-185,20);
        title(ui.refresh,detail?'返回':'刷新',muted);ui.refresh.tag=detail?10:5;
        symbol('refreshIcon',detail?'arrow.left':'arrow.clockwise',muted);
        place('refreshIcon',width-89,41,16,17);place('refresh',width-73,30,54,40);
        var row=(height-172)/(detail?4:5), green=color(12,122,73);
        place('card',20,94,width-40,height-172);
        var ok=!chosen && ruleSnapshot.indexOf('已检查的应用规则未发现缺项')>=0;
        var needRead=detail && ruleSnapshot.indexOf('未读到')>=0;
        var wait=lang && langMessage.indexOf('请按 ⌘Q')===0;
        var language=langPaused?'需确认':wait?'请 ⌘Q 退出':langMessage==='等待核验出口'?'等待出口':
            langMessage.indexOf('稍后重试')>=0?'稍后重试':followLang?
            (langMessage.indexOf('英语优先')>=0?'英语优先':'保留原语言'):
            /未确认|偏好已变化|请重新选择/.test(langMessage)?'检查设置':'已关闭';
        var zone=({'Asia/Shanghai':'上海 · UTC+8','America/New_York':'美国东部','America/Los_Angeles':'美国太平洋',
            'Asia/Tokyo':'东京','Asia/Singapore':'新加坡'})[s.zone] || s.zone.split('/').pop().replace(/_/g,' ');
        var fields=detail?[
            ['wifi','HTTP 代理',s.http?'8118 可连接':'请启动 MonoCloud',s.http?green:amber],
            ['network','SOCKS 代理',s.socks?'8119 可连接':'检查 8119 端口',s.socks?green:amber],
            ['globe','应用规则',needRead?'':ok?'配置未见缺项':chosen?'手选快照': '请查看完整检查',ok?green:chosen?muted:amber],
            ['shield','Chrome 保护',finding(),finding()==='本机检测通过'?green:state==='pending'||state==='missing'?muted:amber]
        ]:[['globe','ChatGPT 出口',region,g.failed?amber:g.value&&!job?green:muted],
            ['clock','当前时区',zone,ink],
            ['arrow.triangle.2.circlepath','时区自动跟随',g.auto?'已开启':'已关闭',g.auto?teal:muted],
            ['character.bubble','网页语言跟随',language,wait||language==='检查设置'?amber:language==='英语优先'?green:muted],
            ['waveform.path.ecg','IP纯净度',purityText,/\/ ?100$/.test(purityText)?teal:muted]];
        ['divider4','icon4','key4','value4'].forEach(function(k){if(ui[k]) ui[k].hidden=detail;});
        for(var i=0;i<fields.length;i++){
            var f=fields[i], y=94+i*row;
            if(i) place('divider'+i,40,y,width-80,1);
            symbol('icon'+i,f[0],muted);place('icon'+i,37,y+row/2-10,20,20);
            ui['key'+i].stringValue=f[1];ui['value'+i].stringValue=f[2];
            ui['value'+i].textColor=f[3];
            place('key'+i,65,y+row/2-11,106,22);
            var start=detail?167:i===1?135:i===2?width-157:164;
            place('value'+i,start,y+row/2-11,width-start-(detail?38:i===2?93:127),22);
        }
        ui.auto.state=g.auto?1:0;
        ui.auto.enabled=!write || g.auto;
        ui.shortcut4.enabled=!write;
        var center=94+row*2.5;
        ui.track.fillColor=g.auto?color(0,122,255):color(139,155,164);
        place('track',width-80,center-12,42,24,!detail);
        place('thumb',width-(g.auto?60:78),center-10,20,20,!detail);
        place('auto',width-86,center-15,54,30,!detail);
        title(ui.online,g.enabled?'停止检测':'检测出口',teal,14);
        place('cta',width-120,94+row*0.5-18,86,36,!detail&&!g.enabled);
        place('online',width-120,94+row*0.5-18,86,36,!detail);
        place('once',width-226,94+row*2.5-18,76,36,!detail && enableOnce);
        place('shortcut4',width-120,94+row*1.5-18,86,36,!detail);
        place('shortcut14',width-120,94+row*3.5-18,86,36,!detail);
        place('purity',width-120,94+row*4.5-18,86,36,!detail);
        ui.purity.enabled=!scoreJob;
        place('detail',85,height-59,110,40,!detail);
        place('allowRules',width-151,center-18,118,36,needRead);
        place('technical',14,height-59,90,40,detail);
        place('recheck',105,height-59,90,40,detail);
        ui.recheck.enabled=!browser;
        place('settings',13,height-59,68,40,!detail);
        place('copyBG',width-185,height-59,165,40);place('copy',width-185,height-59,165,40);
    }
    function snapshot(name,ratio) {
        view.displayIfNeeded;
        var bitmap=$.NSBitmapImageRep.alloc.initWithBitmapDataPlanesPixelsWidePixelsHighBitsPerSampleSamplesPerPixelHasAlphaIsPlanarColorSpaceNameBytesPerRowBitsPerPixel(
            null,Math.round(width*ratio),Math.round(height*ratio),8,4,true,false,$.NSDeviceRGBColorSpace,0,0);
        bitmap.size=view.bounds.size;
        view.cacheDisplayInRectToBitmapImageRep(view.bounds,bitmap);
        var png=bitmap.representationUsingTypeProperties(4,$({}));
        if (!png.writeToFileAtomically(name+'.png',true)) throw Error('render');
    }
    tile('paper',paper,0);
    tile('badge',mint,17);
    label('status',21,ink,true);label('hint',13,muted,false);
    button('refresh',5,'刷新',muted);
    var card=tile('card',white,15);card.borderWidth=1;card.borderColor=border;
    for(var i=0;i<5;i++) {
        if(i) tile('divider'+i,border,0);
        label('key'+i,15,ink,false);label('value'+i,15,ink,true,true);
    }
    // NSSwitch loses its accent when the window resigns key. Keep the hit target native.
    tile('track',muted,12);tile('thumb',white,10);
    button('auto',2,'',teal);
    ui.auto.setButtonType($.NSButtonTypeToggle);
    ui.auto.bordered=false;ui.auto.cell.showsStateBy=0;ui.auto.cell.highlightsBy=0;
    ui.auto.setAccessibilityLabel('时区自动跟随');
    tile('cta',mint,10);button('online',1,'检测出口',teal);
    button('purity',19,'查询',teal);ui.purity.setAccessibilityLabel('查询 IP纯净度');
    button('once',3,'切换一次',teal);
    button('detail',10,'连接诊断',muted);
    button('allowRules',22,'允许读取  ›',teal);
    button('technical',13,'完整检查',muted);button('recheck',18,'重新检测',muted);
    shortcuts.forEach(function(pair){ button('shortcut'+pair[0],pair[0],pair[1],teal); });
    ui.shortcut14.setAccessibilityLabel('网页语言跟随设置');
    button('settings',15,'设置',teal);
    tile('copyBG',mint,10);button('copy',11,'复制诊断信息',teal);
    ui.copy.image=$.NSImage.imageWithSystemSymbolNameAccessibilityDescription('doc.on.doc','');
    ui.copy.imagePosition=2;ui.copy.imageHugsTitle=true;
    window.delegate=delegate;app.delegate=delegate;
    window.center;
    if(!testing) {
        window.makeKeyAndOrderFront(null);
        if(argv[0]!=='--smoke') app.activateIgnoringOtherApps(true);
    }
    if(!argv.length) {
        try {beginStartup(startupOptions());}
        catch (_) {feedback='启动偏好无法读取，请检查设置';}
    }
    watch();
    tick();
    if(testing) {
        if(ruleSnapshot.indexOf('尚未读取')!==0 || !accepted('1001') || accepted('1000') || !accepted($.NSAlertSecondButtonReturn) || Number($.NSModalResponseOK)!==1) throw Error('startup');
        preferences();
        var menu=trayMenu();
        if(Number(menu.numberOfItems)!==2 || Number(menu.itemAtIndex(0).tag)!==16 || Number(menu.itemAtIndex(1).tag)!==17) throw Error('tray');
        var lab=cmd('/usr/bin/mktemp',['-d','./MonoGuard-test.XXXXXXXX']);
        try {
            loginOption(lab+'/login.plist',true);smallOption(lab+'/mini',true);
            if(!fm.fileExistsAtPath(lab+'/mini')) throw Error('flag');
            loginOption(lab+'/login.plist',false);smallOption(lab+'/mini',false);
        } finally { optional('/bin/rmdir',[lab]); }
        [1,1.25,1.5].forEach(function(d){
            window.setContentSize(d===1.25?$.NSMakeSize(390,440):$.NSMakeSize(452,490));
            update();
            shortcuts.forEach(function(pair){
                var b=ui['shortcut'+pair[0]], rect=b.frame;
                if(b.hidden || Number(b.tag)!==pair[0] || rect.origin.x<0 || rect.origin.y<0 ||
                    rect.origin.x+rect.size.width>width || rect.origin.y+rect.size.height>height) throw Error('shortcut');
            });
            if(ui.purity.hidden || Number(ui.purity.tag)!==19 || scoreJob || purityText!=='未查询') throw Error('purity');
            snapshot('mac-home-'+(100*d),d);
            ui.detail.performClick(null);
            if(!detail || !ui.track.hidden || !ui.thumb.hidden || !ui.auto.hidden || !ui.purity.hidden || !ui.key4.hidden || !ui.shortcut14.hidden || ui.recheck.hidden || state!=='idle' || browser) throw Error('navigation');
            snapshot('mac-diagnostics-'+(100*d),d);
            ui.refresh.performClick(null);
            if(detail) throw Error('return');
        });
        g.enabled=true;last.link='online';g.observe('online',now());
        g.value={country:'US',zone:'America/New_York'};g.next=now()+30;last.zone='America/New_York';
        window.setContentSize($.NSMakeSize(390,440));update();snapshot('mac-once-125',1.25);
        if(ui.once.hidden) throw Error('once');
        g.auto=followLang=true;langMessage='已设为英语优先';purityText='45 / 100';update();snapshot('mac-active-125',1.25);
        purityText='IPv4 45/100';update();snapshot('mac-ipv4-125',1.25);clearPurity();
        g.auto=followLang=false;langMessage='未开启';g.value=null;window.setContentSize($.NSMakeSize(452,490));
        g.finish({version:g.version,start:now()},null,now());note('出口查询失败');update();
        snapshot('mac-failed-150',1.5);
        if(ObjC.unwrap(ui.value0.stringValue)!=='暂不可用' || !ui.once.hidden) throw Error('failure state');
        ui.copy.performClick(null);
        if(!isolated || isolated!==diagnosticText() || /127\.0\.0\.1|\/Users\/|::1/.test(isolated)) throw Error('private pasteboard');
        if(watcher && running(watcher)) watcher.task.terminate;
        var checkedRules=ruleSnapshot;
        if(checkedRules.indexOf('/Users/')>=0) throw Error('rule privacy');
        return 'Chrome '+finding()+' / Verified isolated preferences, menu bar, copy, shortcuts, navigation, failure and 100/125/150% rendering\n'+checkedRules.split('\n\n')[0];
    }
    timer=$.NSTimer.scheduledTimerWithTimeIntervalTargetSelectorUserInfoRepeats(1,delegate,'tick:',null,true);
    app.run;
    if (argv[0]==='--smoke') {
        if (!report || g.enabled || g.auto || job || write || smokeTicks!==2) throw Error('preview failed');
        return ObjC.unwrap(ui.hint.stringValue)+' / '+ObjC.unwrap(ui.status.stringValue)+' / 两次界面定时回调后退出';
    }
}
