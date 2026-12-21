# Diagnostic child, only IPC with an isolated, short-lived Chrome profile.
use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;
use File::Temp qw(tempdir);

my $chrome = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
if (!-x $chrome) { print "missing\n"; exit }
die if $> == 0;
my $dir = tempdir('MonoGuard-WebRTC-XXXXXXXX', TMPDIR => 1, CLEANUP => 1);
my $pid;
$SIG{ALRM} = $SIG{TERM} = sub { kill 'KILL', $pid if $pid; die "cancelled" };
alarm 16;
my $local = '127.0.0.1';
my $udp = IO::Socket::INET->new(LocalAddr=>$local,LocalPort=>0,Proto=>'udp') or die;
my $port = $udp->sockport;
my $watch = IO::Select->new($udp);
my $sender = IO::Socket::INET->new(PeerAddr=>$local,PeerPort=>$port,Proto=>'udp') or die;
$sender->send('check');
die unless $watch->can_read(1);
$udp->recv(my $sample,16);
die unless $sample eq 'check';
my $tcp = IO::Socket::INET->new(LocalAddr=>$local,LocalPort=>0,Listen=>2,Proto=>'tcp') or die;
my $path = '/'.substr($dir,-8);
my $url = "http://$local:".$tcp->sockport.$path;
$pid = open(my $out, '-|');
die unless defined $pid;
if (!$pid) {
    # This disposable diagnostic profile must not use the login keychain.
    exec $chrome, qw(--headless=new --use-mock-keychain --no-first-run --no-default-browser-check
        --disable-background-networking --disable-component-update --disable-sync --disable-default-apps
        --disable-extensions --disable-quic --disable-domain-reliability --disable-breakpad --disable-gpu),
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
        '--proxy-server=http://127.0.0.1:1','--proxy-bypass-list=127.0.0.1',
        "--user-data-dir=$dir",'--dump-dom',$url;
    exit 1;
}
my $client = $tcp->accept or die;
die unless <$client> eq "GET $path HTTP/1.1\r\n";
while (<$client>) { last if /^\r?$/ }
print $client "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
print $client <<HTML;
<!doctype html><body>waiting<script>
(async()=>{
 const p=new RTCPeerConnection({iceServers:[{urls:'stun:127.0.0.1:$port'}]});
 let started=false,udp=false;
 p.createDataChannel('test');
 p.onicecandidate=e=>{if(e.candidate?.protocol==='udp'){udp=true;document.body.textContent='candidate'}};
 p.onicegatheringstatechange=()=>{
   if(p.iceGatheringState==='gathering') started=true;
   if(started && p.iceGatheringState==='complete' && !udp) document.body.textContent='quiet';
 };
 await p.setLocalDescription(await p.createOffer());
})();
</script>
HTML
print $client ' ' x 4096;
select undef,undef,undef,2.3;
close $client;
my $dom = do {local $/; <$out>};
my $ok = close $out;
$pid = undef;
alarm 0;
print (($watch->can_read(0) ? 'packet' : !$ok ? 'failed' :
        $dom =~ m{<body>candidate</body>} ? 'candidate' :
        $dom =~ m{<body>quiet</body>} ? 'quiet' : 'failed')."\n");
