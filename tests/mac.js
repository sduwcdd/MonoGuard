'use strict';
const assert=require('node:assert/strict');
const {zonePolicy,policyScript,accepted,macRelease,currentVersion,badgeScore,badgeUrl,reportScore,chromeFinding,editLanguage,classify,address,trace,verify,Guard,curlArgs,auditProfile}=require('../Mac/MonoGuard.js');
for(const x of ['1001',1001]) assert(accepted(x));
for(const x of ['1000',1000,null,undefined,'1']) assert(!accepted(x));
const zones=['America/New_York','Asia/Shanghai','GMT'];
const policy=zonePolicy('501',zones);
assert.equal(policy.trim().split('\n').length,4);
for(const z of zones) assert(policy.includes('#501 ALL=(root) NOPASSWD:NOSETENV: /usr/sbin/systemsetup -settimezone '+z+'\n'));
for(const z of ['Asia/*','../tmp','Asia/NY\nALL','Asia/B;true','$(foo)','-other','Asia/../B']) assert.throws(()=>zonePolicy('501',zones.concat(z)));
for(const uid of ['0','1','501 ALL','501\n','500']) assert.throws(()=>zonePolicy(uid,zones));
assert(policyScript('501',zones,true).includes('/usr/sbin/visudo -cf'));
assert(!policyScript('501',zones,false).includes('/bin/ln'));
function release(v) {
    const name='MonoGuard-'+v+'-macOS.zip';
    return {draft:false,prerelease:false,tag_name:'v'+v,assets:[{name,size:17,digest:'sha256:'+'a'.repeat(64),
        browser_download_url:'https://github.com/sduwcdd/MonoGuard/releases/download/v'+v+'/'+name}]};
}
assert.equal(macRelease(JSON.stringify(release(currentVersion))).newer,false);
assert.equal(macRelease(JSON.stringify(release('0.10.0'))).newer,true);
assert.equal(macRelease(JSON.stringify(release('0.5.99'))).newer,false);
for(const invalid of [release('1.0.0-beta'),{...release(currentVersion),draft:true},{...release(currentVersion),prerelease:true}])
    assert.throws(()=>macRelease(JSON.stringify(invalid)));
for(const invalid of [{digest:''},{size:0},{browser_download_url:'https://example.com/'}]) {
    const r=release(currentVersion);
    Object.assign(r.assets[0],invalid);
    assert.throws(()=>macRelease(JSON.stringify(r)));
}
assert.equal(badgeUrl('1.1.1.1'),'https://iprisk.top/badge/1.1.1.1');
assert.equal(badgeUrl('2606:4700::1111'),null);
assert.throws(()=>badgeUrl('127.0.0.1'));
assert.throws(()=>badgeUrl('1.1.1.1/another'));
for (const n of [-1,0,45,100,101]) {
    const svg='<svg role="img" aria-label="1.1.1.1: '+n+'/100"></svg>';
    assert.equal(badgeScore('1.1.1.1',svg), n>=0 && n<=100?n:null);
    assert.equal(badgeScore('8.8.8.8',svg),null);
}
assert.equal(badgeScore('1.1.1.1','<html>45/100</html>'),null);
const scorePage='<title>9.9.9.9 IP查询：质量评分 65/100 · 测试 | IPRisk</title>';
assert.equal(reportScore('9.9.9.9',scorePage),65);
assert.equal(reportScore('1.1.1.1',scorePage),null);
assert.equal(reportScore('9.9.9.9',scorePage.replace('65','101')),null);
assert.equal(reportScore('9.9.9.9','<title>检测中</title>'),null);
const prefs='{"intl":{"accept_languages":"zh-CN","selected_languages":"zh-CN","app_locale":"zh"},"number":12345678901234567890}';
const us=editLanguage(prefs,null,true);
assert(us.text.includes('en-US,en,zh-CN,zh') && us.text.includes('12345678901234567890'));
assert.equal(editLanguage(us.text,us.save,false).text,prefs);
assert(editLanguage(prefs.replace('zh-CN','fr-FR'),us.save,false).manual);
assert.throws(()=>editLanguage('{}',null,true));
const selectedOnly='{"intl":{"selected_languages":"zh-CN"}}';
const simple=editLanguage(selectedOnly,null,true);
assert.deepEqual(simple.save.local,[null,'zh-CN']);
assert.equal(simple.text,'{"intl":{"selected_languages":"en-US,en,zh-CN,zh"}}');
assert.equal(editLanguage(simple.text,simple.save,false).text,selectedOnly);
assert(editLanguage(simple.text.replace('en-US,en,zh-CN,zh','de'),simple.save,false).manual);
assert.throws(()=>editLanguage(simple.text,{local:[null,null]},false));
const generated=JSON.stringify({intl:{accept_languages:'en-US,en,zh-CN,zh',selected_languages:'en-US,en,zh-CN,zh'}});
assert.equal(editLanguage(generated,simple.save,false).text,'{"intl":{"accept_languages":"zh-CN","selected_languages":"zh-CN"}}');
assert(editLanguage(generated.replace('en-US,en,zh-CN,zh','fr'),{local:[null,'zh-CN']},false).manual);
const dual=prefs.replace('{"intl"', '{"nested":{"intl":{"accept_languages":"de"}},"account_values":{"intl":{"selected_languages":"zh-CN"}},"intl"');
const approval=editLanguage(dual,null,true).consent;
assert.deepEqual(approval,[null,'zh-CN']);
assert(editLanguage(dual,null,true,[null,'fr']).consent);
const both=editLanguage(dual,null,true,approval);
assert.equal(both.text.split('en-US,en,zh-CN,zh').length,4);
assert.equal(editLanguage(both.text,both.save,false).text,dual);
assert(editLanguage(both.text.replace('en-US,en,zh-CN,zh','fr'),both.save,false).manual);
const upgraded=editLanguage(dual.replace(prefs.slice(1),us.text.slice(1)),['zh-CN','zh-CN'],true,approval);
assert.equal(editLanguage(upgraded.text,upgraded.save,false).text,dual);
for(const state of ['packet','candidate','pending','failed','missing','idle','unexpected','quiet']) {
    assert.equal(chromeFinding(state,true)==='本机检测通过',state==='quiet');
    assert.notEqual(chromeFinding(state,false),'本机检测通过');
}
const system='<dictionary> {\n  HTTPSEnable : 1\n  HTTPSProxy : localhost\n  HTTPSPort : 8118\n}';
assert.equal(classify(system,true),'online');
assert.equal(classify(system,false),'lost');
assert.equal(classify(system.replace('8118','8119'),true),'other');
assert.equal(classify(system.replace('}','  SOCKSEnable : 1\n  SOCKSProxy : localhost\n  SOCKSPort : 9090\n}'),true),'other');
assert.equal(classify(system.replace('localhost','localhost.evil'),true),'other');
assert.equal(classify(system.replace('1\n','0\n'),true),'off');
assert.equal(classify(system.replace('}','  ProxyAutoConfigEnable : 1\n}'),true),'other');
assert.equal(classify('<dictionary> {\n  SOCKSEnable : 1\n}',true),'other');
assert.equal(classify('<dictionary> {\n}',false),'off');
assert.equal(classify('',false),'unknown');
assert.equal(classify('unknown',false),'unknown');
assert.deepEqual(curlArgs.slice(0,8),['-q','-fs','--proxy','http://127.0.0.1:8118','--noproxy','','--proto','=https']);
assert(!curlArgs.includes('-L'));
for(const ip of ['127.0.0.1','1.2.3','010.0.0.1','100.64.1.2','192.0.2.1','224.0.0.1','fe80::1','::1','::ffff:1.1.1.1','2001:db8::1','2a01:::1','2400:1::2::3','1.2.3.4/abc','2600::1%en0'])
    assert.throws(()=>address(ip));
let e=trace('ip=8.8.8.8\nloc=US\ncolo=LAX');
assert.equal(e.url,'https://ipinfo.io/8.8.8.8/json');
const info={ip:'8.8.8.8',country:'US',timezone:'America/Los_Angeles'};
for(const change of [{country:'CN'},{ip:'1.1.1.1'},{timezone:'../../tmp'},{timezone:'A/B$(x)'}])
    assert.throws(()=>verify(e,JSON.stringify({...info,...change})));
assert.throws(()=>trace('ip=8.8.8.8\nloc=US\nip=1.1.1.1'));
const v6=trace('ip=2606:4700::1111\nloc=US');
assert.equal(verify(v6,JSON.stringify({...info,ip:'2606:4700:0:0:0:0:0:1111'})).ip,v6.ip);
for (const timezone of ['UTC','GMT','Etc/UTC']) assert.equal(verify(e,JSON.stringify({...info,timezone})).zone,timezone);
assert.throws(()=>verify(e,JSON.stringify({...info,timezone:'invalid'})));
const good=verify(e,JSON.stringify(info));
let g=new Guard();
g.enabled=true;
g.observe('online',0);
const start=t=>({version:g.version,start:t});
g.finish(start(1),good,3);
assert.equal(g.currentIp(4),good.ip);
assert.equal(g.currentIp(123),null);
assert.equal(g.currentIp(2),null);
assert.equal(g.target(3),null);
g.auto=true;
assert.equal(g.target(3),info.timezone);
assert.equal(g.target(123),null);
const old=start(4);
g.observe('lost',5);
assert.equal(g.target(100),null);
g.observe('online',6);
g.finish(old,good,7);
assert.equal(g.target(7),null);
g.finish(start(8),good,31);
assert(g.failed && !g.value && g.next===61);
g.finish(start(62),{...good,ip:'1.1.1.1'},64);
assert(g.notice.includes('出口变化') && !g.notice.includes('1.1.1.1'));
g.observe('off',65);
assert.equal(g.target(69),null);
g.observe('off',70);
assert.equal(g.target(70),null);
assert(!g.offConfirmed(94));
g.observe('off',95);
assert.equal(g.target(95),'Asia/Shanghai');
g.observe('lost',96);
assert(!g.offConfirmed(200));
g.observe('unknown',71);
assert.equal(g.target(80),null);
const profile={proxyConfigs:[{id:1,type:'SOCKS5',host:'127.0.0.1',port:8119}],
    proxyRules:[{isEnabled:true,processName:'cc-switch',protocol:'TCP',action:'PROXY',proxyConfigId:1,targetHosts:'*',targetDomains:'*',targetPorts:'*'}]};
assert.match(auditProfile(profile),/cc-switch    TCP 代理至本机    UDP 缺失/);
profile.proxyRules[0].isEnabled=false;
assert.match(auditProfile(profile),/cc-switch    TCP 缺失/);
assert.throws(()=>auditProfile({}));
const nativeRule={enabled:true,processNames:'com.ccswitch.desktop;cc-switch;/Applications/CC Switch.app/*',
    protocol:'BOTH',includeLocalhost:false,action:'BLOCK',targetHosts:'*',targetPorts:'*'};
const report=auditProfile({proxyRules:[nativeRule]});
assert.match(report,/cc-switch    TCP 阻断，需应用主动连本机代理    UDP 阻断/);
assert.match(report,/agy    TCP 缺失    UDP 缺失/);
const issues=auditProfile({proxyRules:[nativeRule]},true).split('\n\n')[0];
assert(issues.includes('agy') && !issues.includes('cc-switch'));
assert.match(auditProfile({proxyRules:[{...nativeRule,includeLocalhost:true}]}),/含本机/);
const nativeRoutes={proxyConfigs:[{host:'127.0.0.1',port:8118,type:'http',id:'private-test-config'}],
    proxyRules:['TCP','UDP'].map(protocol=>({...nativeRule,protocol,action:protocol==='UDP'?'BLOCK':'private-test-config',
        processNames:'com.openai.chat;com.openai.codex;com.google.GeminiMacOS;gemini-cli;/Users/PrivateUser/hidden/*'}))};
const realFormat=auditProfile(nativeRoutes);
for (const app of ['chatgpt','codex','gemini','gemini-cli']) assert(realFormat.includes(app+'    TCP 代理至本机    UDP 阻断'));
assert(realFormat.includes('agy    TCP 缺失') && !/private|127\.|\/Users/i.test(realFormat));
nativeRoutes.proxyConfigs[0].port=9000;
assert.match(auditProfile(nativeRoutes),/代理目标待核对/);
const agyRules={proxyConfigs:[{id:'local',type:'http',host:'127.0.0.1',port:8118}],
    proxyRules:['TCP','UDP'].map(protocol=>({...nativeRule,processNames:'agy',protocol,action:protocol==='TCP'?'local':'BLOCK'}))};
assert.match(auditProfile(agyRules),/agy    TCP 代理至本机    UDP 阻断/);
assert(!auditProfile(agyRules,true).includes('microsoft edge'));
console.log('macOS offline logic passed (Node.js, no Cocoa or OS calls)');
