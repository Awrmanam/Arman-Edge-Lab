package site.arman.edgelab;

import android.app.Activity;
import android.os.Bundle;
import android.content.*;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.view.*;
import android.widget.*;
import android.text.InputType;
import org.json.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.HttpsURLConnection;

public final class MainActivity extends Activity {
    private EditText host,path,domains,vcn,uuid,manualIps,samples,budget,referenceLink;
    private Spinner cipher,alpn,fp;
    private CheckBox real,rangeSample;
    private Button start,stop,share,copyConfig,referenceButton;
    private TextView status,results,network;
    private ProgressBar progress;
    private final AtomicBoolean cancelled=new AtomicBoolean();
    private volatile boolean running=false;
    private volatile File lastReport, lastFolder;
    private LinearLayout layout;
    private static final int TEXT=0xffe6edf7, MUTED=0xff9aaac0, BG=0xff101722, ACCENT=0xff77c7fa;
    private int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
    private TextView label(String t,int size,int color){TextView v=new TextView(this);v.setText(t);v.setTextSize(size);v.setTextColor(color);return v;}
    private void heading(String t){TextView v=label(t,15,ACCENT);v.setPadding(0,dp(15),0,dp(4));layout.addView(v);}
    private EditText field(String title,String value,int lines){layout.addView(label(title,13,MUTED));EditText e=new EditText(this);e.setText(value);e.setTextColor(TEXT);e.setTextSize(14);e.setSingleLine(lines==1);if(lines>1){e.setMinLines(lines);e.setMaxLines(lines+1);e.setGravity(Gravity.TOP);}layout.addView(e,new LinearLayout.LayoutParams(-1,-2));return e;}
    private Spinner select(String title,String[] values){layout.addView(label(title,13,MUTED));Spinner s=new Spinner(this);ArrayAdapter<String> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,values);a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);s.setAdapter(a);layout.addView(s);return s;}
    private CheckBox check(String t,boolean checked){CheckBox b=new CheckBox(this);b.setText(t);b.setTextColor(TEXT);b.setChecked(checked);layout.addView(b);return b;}
    private Button button(String t){Button b=new Button(this);b.setText(t);layout.addView(b);return b;}
    private String asset(String name)throws IOException{try(InputStream in=getAssets().open(name)){return read(in);}}
    static String read(InputStream in)throws IOException{ByteArrayOutputStream o=new ByteArrayOutputStream();byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1){o.write(b,0,n);if(o.size()>5_000_000)throw new IOException("Input too large");}return o.toString(StandardCharsets.UTF_8.name());}
    private android.content.SharedPreferences prefs(){return getSharedPreferences("edge",MODE_PRIVATE);}
    @Override public void onCreate(Bundle b){super.onCreate(b);getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);getWindow().setStatusBarColor(BG);getWindow().setNavigationBarColor(BG);
        ScrollView scroll=new ScrollView(this);layout=new LinearLayout(this);layout.setOrientation(LinearLayout.VERTICAL);layout.setPadding(dp(18),dp(16),dp(18),dp(24));layout.setBackgroundColor(BG);scroll.addView(layout);setContentView(scroll);
        if(android.os.Build.VERSION.SDK_INT>=30)scroll.setOnApplyWindowInsetsListener((view,insets)->{android.graphics.Insets bars=insets.getInsets(WindowInsets.Type.systemBars());view.setPadding(bars.left,bars.top,bars.right,bars.bottom);return insets;});
        layout.addView(label("Arman Edge Lab",27,TEXT));layout.addView(label("On-device network diagnostics • 0.2",13,MUTED));network=label(networkText(),13,ACCENT);layout.addView(network);
        heading("00  /  Quick reference test");
        layout.addView(label("Paste your own original VLESS + XHTTP + TLS link. Tests the original endpoint directly, without the scan or TLS pre-filter. Unsupported link options are reported; TLS validation remains enabled.",13,MUTED));
        referenceLink=field("Original VLESS link (not saved)","",3);referenceLink.setSaveEnabled(false);referenceLink.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD|InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        referenceButton=button("Test original VLESS link");referenceButton.setOnClickListener(v->beginReference());
        heading("01  /  Service and domain bank");
        String defaults="office.net\nwww.mozilla.org\nwww.python.org";try{defaults=asset("domains.txt");}catch(IOException ignored){}
        host=field("Your service host",prefs().getString("host",""),1);
        path=field("Service path",prefs().getString("path","/"),1);
        domains=field("Domain list • one per line (editable)",prefs().getString("domains",defaults),6);
        Button save=button("Save domain list and settings");save.setOnClickListener(v->{saveSettings();toast("Saved locally");});
        Button restore=button("Restore bundled domain bank");restore.setOnClickListener(v->{try{domains.setText(asset("domains.txt"));}catch(IOException e){toast(e.toString());}});
        vcn=field("Verification name override (blank = each SNI)",prefs().getString("vcn",""),1);
        manualIps=field("Extra IPv4 / IPv6 (optional, Fastly only)",prefs().getString("ips",""),2);
        heading("02  /  Scan controls");
        rangeSample=check("Sample every listed IPv4 and IPv6 range",false);
        samples=field("Samples per CIDR (1–8)","2",1);samples.setInputType(InputType.TYPE_CLASS_NUMBER);
        budget=field("Max TLS pair tests per run (1–5000)","1000",1);budget.setInputType(InputType.TYPE_CLASS_NUMBER);
        cipher=select("TLS profile",Probe.PROFILES);alpn=select("ALPN",new String[]{"http/1.1","h2"});
        heading("03  /  Optional real proxy test");
        real=check("Run up to 20 actual Xray checks after TLS",false);
        uuid=field("VLESS UUID (kept in memory only)","",1);uuid.setSaveEnabled(false);uuid.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
        fp=select("Xray TLS fingerprint",new String[]{"unsafe","chrome","firefox","safari","ios","android"});
        layout.addView(label("Exact cipher control applies to TLS 1.2 with native TLS. Browser fingerprints may override it. No unverified certificate is automatically trusted.",13,MUTED));
        start=button("Start scan");stop=button("Stop scan");stop.setEnabled(false);progress=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);layout.addView(progress,new LinearLayout.LayoutParams(-1,dp(12)));status=label("Ready",14,ACCENT);layout.addView(status);
        share=button("Save last report (no UUID)");share.setEnabled(false);copyConfig=button("Copy first working Xray JSON");copyConfig.setEnabled(false);
        results=label("",12,TEXT);results.setTextIsSelectable(true);layout.addView(results);
        start.setOnClickListener(v->begin());stop.setOnClickListener(v->{cancelled.set(true);status.setText("Stopping after current requests…");});
        share.setOnClickListener(v->{Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain").putExtra(Intent.EXTRA_TITLE,"Arman-Edge-Lab-report.txt");startActivityForResult(i,41);});
        copyConfig.setOnClickListener(v->{try{File[] files=lastFolder.listFiles((dir,n)->n.startsWith("working-")&&n.endsWith(".json"));if(files==null||files.length==0){toast("No working config");return;}String json;try(InputStream in=new FileInputStream(files[0])){json=read(in);}((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("Working Xray config",json));toast("Copied. Contains your UUID.");}catch(Exception e){toast(e.toString());}});
    }
    private void toast(String s){Toast.makeText(this,s,Toast.LENGTH_SHORT).show();}
    private String networkText(){try{ConnectivityManager m=(ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);NetworkCapabilities n=m.getNetworkCapabilities(m.getActiveNetwork());if(n==null)return "No active network";if(n.hasTransport(NetworkCapabilities.TRANSPORT_VPN))return "VPN active — disable for direct ISP measurement";if(n.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))return "Active network: Wi-Fi";if(n.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))return "Active network: Mobile data";return "Active network: Other";}catch(Exception e){return "Network unknown";}}
    private void saveSettings(){prefs().edit().putString("host",host.getText().toString()).putString("path",path.getText().toString()).putString("domains",domains.getText().toString()).putString("vcn",vcn.getText().toString()).putString("ips",manualIps.getText().toString()).apply();}
    static final class Settings{String host,path,vcn,uuid,cipher,alpn,fp,ips,network;List<String> domains;int samples,budget;boolean real,ranges;}
    private Settings settings(){Settings s=new Settings();s.host=Probe.domain(host.getText().toString());s.path=path.getText().toString().trim();if(!s.path.startsWith("/")||!s.path.matches("/[!-~]*"))throw new IllegalArgumentException("Path must start with / and contain no spaces");s.vcn=vcn.getText().toString().trim();if(!s.vcn.isEmpty())s.vcn=Probe.domain(s.vcn);s.uuid=uuid.getText().toString().trim();s.real=real.isChecked();if(s.real){if(s.uuid.length()!=36||!UUID.fromString(s.uuid).toString().equalsIgnoreCase(s.uuid))throw new IllegalArgumentException("Enter a valid UUID for real tests");}s.cipher=cipher.getSelectedItem().toString();s.alpn=alpn.getSelectedItem().toString();s.fp=fp.getSelectedItem().toString();s.ips=manualIps.getText().toString();s.ranges=rangeSample.isChecked();s.samples=Integer.parseInt(samples.getText().toString());s.budget=Integer.parseInt(budget.getText().toString());if(s.samples<1||s.samples>8||s.budget<1||s.budget>5000)throw new IllegalArgumentException("Sample or budget outside allowed range");Set<String> list=new LinkedHashSet<>();list.add(s.host);for(String d:domains.getText().toString().split("[\\s,;]+"))if(!d.isEmpty())list.add(Probe.domain(d));if(list.size()>500)throw new IllegalArgumentException("Max 500 domains per run");s.domains=new ArrayList<>(list);s.network=networkText();return s;}
    private void begin(){if(running)return;final Settings s;try{s=settings();saveSettings();}catch(Exception e){toast(e.getMessage());return;}network.setText(s.network);if(s.network.contains("VPN active")){toast("Turn off VPN for a direct network scan");return;}cancelled.set(false);running=true;start.setEnabled(false);referenceButton.setEnabled(false);stop.setEnabled(true);share.setEnabled(false);copyConfig.setEnabled(false);results.setText("");new Thread(()->scan(s),"edge-scan").start();}
    private void beginReference(){
        if(running)return;final RealCheck.Reference ref;
        try{ref=RealCheck.parseReference(referenceLink.getText().toString());}catch(Exception e){toast("Invalid or unsupported VLESS reference link");line("Reference input: "+(e instanceof IllegalArgumentException && e.getMessage()!=null && e.getMessage().startsWith("Link has")?e.getMessage():"Only supported TLS/XHTTP VLESS links are accepted."));return;}
        String net=networkText();network.setText(net);if(net.contains("VPN active")){toast("Turn off VPN for direct measurement");return;}
        cancelled.set(false);running=true;start.setEnabled(false);referenceButton.setEnabled(false);stop.setEnabled(true);share.setEnabled(false);copyConfig.setEnabled(false);results.setText("");lastReport=null;
        new Thread(()->{
            File dir=new File(getFilesDir(),"reference-"+System.currentTimeMillis());dir.mkdirs();lastFolder=dir;String report;boolean ok=false;
            update("Reference / Xray",0,1);
            try{report=net+"\n"+new RealCheck(this).reference(ref,dir,cancelled);ok=!cancelled.get()&&new File(dir,"working-reference.json").isFile()&&report.contains("\nResult: REAL_OK\n");}catch(Exception e){report="Reference error: "+RealCheck.clean(e.toString(),ref.uuid);}
            try{File file=new File(dir,"report.txt");try(FileOutputStream out=new FileOutputStream(file)){out.write(report.getBytes(StandardCharsets.UTF_8));}lastReport=file;}catch(Exception e){line("Could not save report");}
            line(report);final boolean success=ok;runOnUiThread(()->{running=false;start.setEnabled(true);referenceButton.setEnabled(true);stop.setEnabled(false);share.setEnabled(lastReport!=null);copyConfig.setEnabled(success);progress.setProgress(1);status.setText(cancelled.get()?"Cancelled":success?"Reference: REAL_OK":"Reference failed — save report");});
        },"edge-reference").start();
    }
    private void update(String stage,int done,int total){runOnUiThread(()->{progress.setMax(Math.max(1,total));progress.setProgress(done);status.setText(stage+"   "+done+" / "+total);});}
    private void line(String s){runOnUiThread(()->{String old=results.getText().toString();if(old.length()>22000)old=old.substring(old.length()-14000);results.setText(old+s+"\n");});}
    private List<Probe.Range> ranges(List<String> notes)throws Exception{JSONObject data;try{HttpsURLConnection c=(HttpsURLConnection)new URL("https://api.fastly.com/public-ip-list").openConnection(java.net.Proxy.NO_PROXY);try{c.setConnectTimeout(5000);c.setReadTimeout(5000);try(InputStream in=c.getInputStream()){data=new JSONObject(read(in));}if(data.getJSONArray("addresses").length()==0)throw new IOException("Empty IP list");}finally{c.disconnect();}notes.add("Range source: live Fastly API");}catch(Exception e){data=new JSONObject(asset("ranges.json"));notes.add("Range source: bundled cached Fastly API snapshot, live API unavailable");}List<Probe.Range> list=new ArrayList<>();for(String key:new String[]{"addresses","ipv6_addresses"}){JSONArray a=data.optJSONArray(key);if(a!=null)for(int i=0;i<a.length();i++)list.add(new Probe.Range(a.getString(i)));}return list;}
    private <T,R> List<R> stage(String title,List<T> items,java.util.function.Function<T,R> fn) throws InterruptedException {ExecutorService pool=Executors.newFixedThreadPool(6);CompletionService<R> c=new ExecutorCompletionService<>(pool);List<R> out=new ArrayList<>();int sent=0,done=0;update(title,0,items.size());try{while(sent<items.size()&&sent<6&&!cancelled.get()){T x=items.get(sent++);c.submit(()->fn.apply(x));}while(done<sent&&!cancelled.get()){Future<R> f=c.poll(250,TimeUnit.MILLISECONDS);if(f==null)continue;done++;try{R r=f.get();if(r!=null)out.add(r);}catch(ExecutionException ignored){}if(sent<items.size()&&!cancelled.get()){T x=items.get(sent++);c.submit(()->fn.apply(x));}if(done%5==0||done==items.size())update(title,done,items.size());}}finally{pool.shutdownNow();}return out;}
    static final class Pair {final String ip,domain;Pair(String i,String d){ip=i;domain=d;}}
    static final class DNS {final String domain;final List<String> ips;DNS(String d,List<String> i){domain=d;ips=i;}}
    static final class Tcp {final String ip;final long delay;Tcp(String i,long d){ip=i;delay=d;}}
    private void scan(Settings s){List<String> notes=new ArrayList<>();List<Probe.Result> records=new ArrayList<>();File dir=new File(getFilesDir(),"scan-"+System.currentTimeMillis());dir.mkdirs();lastFolder=dir;int successes=0;try{
        notes.add(s.network);notes.add("Service: "+s.host+s.path);notes.add("Profile: "+s.cipher+" / "+s.alpn+" | Xray fingerprint: "+s.fp);notes.add("Domain count: "+s.domains.size());List<Probe.Range> ranges=ranges(notes);notes.add("CIDRs: "+ranges.size());
        List<DNS> resolved=stage("DNS",s.domains,d->{List<String> ips=new ArrayList<>();try{for(InetAddress a:InetAddress.getAllByName(d))if(Probe.inRanges(a,ranges))ips.add(a.getHostAddress());}catch(Exception ignored){}return new DNS(d,ips);});
        LinkedHashSet<String> all=new LinkedHashSet<>();for(DNS d:resolved)all.addAll(d.ips);
        if(s.ranges)for(Probe.Range r:ranges)for(int i=0;i<s.samples;i++)all.add(r.sample(i,s.samples));
        for(String i:s.ips.split("[\\s,;]+"))if(!i.isEmpty()){if(!i.matches("[0-9a-fA-F:.]+"))throw new IllegalArgumentException("Invalid IP: "+i);InetAddress a=InetAddress.getByName(i);if(!Probe.inRanges(a,ranges))throw new IllegalArgumentException("IP outside listed Fastly ranges: "+i);all.add(a.getHostAddress());}
        List<Tcp> live=stage("TCP 443",new ArrayList<>(all),i->{try{return new Tcp(i,Probe.tcp(i,3500));}catch(Exception e){return null;}});live.sort(Comparator.comparingLong(t->t.delay));Set<String> reachable=new HashSet<>();for(Tcp t:live)reachable.add(t.ip);notes.add("TCP: "+live.size()+" / "+all.size());
        LinkedHashMap<String,Pair> pairMap=new LinkedHashMap<>();
        for(DNS d:resolved)for(String i:d.ips)if(reachable.contains(i)&&pairMap.size()<s.budget)pairMap.put(i+"|"+d.domain,new Pair(i,d.domain));
        outer:for(Tcp t:live)for(String d:s.domains){if(pairMap.size()>=s.budget)break outer;pairMap.putIfAbsent(t.ip+"|"+d,new Pair(t.ip,d));}
        long possible=(long)live.size()*s.domains.size();notes.add("TLS pairs selected: "+pairMap.size()+" / "+possible+" (budget "+s.budget+")");
        for(String n:notes)line(n);
        records=stage("TLS / HTTP",new ArrayList<>(pairMap.values()),p->{Probe.Result r=Probe.tls(p.ip,p.domain,s.vcn.isEmpty()?p.domain:s.vcn,s.host,s.path,s.cipher,s.alpn,4500);if(r.tlsOk)line(r.line());return r;});
        List<Probe.Result> ok=new ArrayList<>();for(Probe.Result r:records)if(r.tlsOk)ok.add(r);ok.sort(Comparator.comparingLong(r->r.tls));notes.add("TLS verified: "+ok.size()+" / "+records.size());
        if(s.real&&!cancelled.get()){
            RealCheck core=new RealCheck(this);int total=Math.min(20,ok.size()),done=0;
            for(Probe.Result r:ok.subList(0,total)){if(cancelled.get())break;update("Real Xray",done,total);r.real=core.run(r,s.host,s.path,s.uuid,s.fp,dir,cancelled);if(r.real.equals("REAL_OK"))successes++;line(r.line());if(!r.realLog.isEmpty())line(r.realLog.substring(Math.max(0,r.realLog.length()-1800)));done++;}
            notes.add("Actual Xray tests: "+done+" / "+ok.size()+"; successful: "+successes);
        }else notes.add("Real Xray: not requested or cancelled");
    }catch(Exception e){notes.add("Scan error: "+e);line(e.toString());}
    finally{notes.add(cancelled.get()?"Cancelled — partial results":"Run ended");try{File file=new File(dir,"report.txt");try(PrintWriter w=new PrintWriter(new OutputStreamWriter(new FileOutputStream(file),StandardCharsets.UTF_8))){for(String n:notes)w.println(n);for(Probe.Result r:records){w.println("---");w.println(r.line());w.println("VCN="+r.vcn+" | TCP="+r.tcp+"ms | "+r.version+" | "+r.cipher+" | ALPN="+r.alpn);w.println("SHA256="+r.sha);w.println("Subject="+r.subject+" | SAN="+r.san);if(!r.realLog.isEmpty()){w.println("Real test elapsed: "+r.realMs+"ms");w.println(r.realLog);}}}lastReport=file;}catch(Exception e){line("Report error: "+e);}final int count=successes;final String summary=String.join("\n",notes);line(summary);runOnUiThread(()->{running=false;start.setEnabled(true);referenceButton.setEnabled(true);stop.setEnabled(false);share.setEnabled(lastReport!=null);copyConfig.setEnabled(count>0);status.setText(cancelled.get()?"Cancelled":"Finished • REAL_OK: "+count);});}}
    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data){super.onActivityResult(requestCode,resultCode,data);if(requestCode!=41||resultCode!=RESULT_OK||data==null||data.getData()==null||lastReport==null)return;try(InputStream in=new FileInputStream(lastReport);OutputStream out=getContentResolver().openOutputStream(data.getData())){if(out==null)throw new IOException("Cannot open destination");byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1)out.write(b,0,n);toast("Report saved");}catch(Exception e){toast(e.toString());}}
    @Override protected void onDestroy(){cancelled.set(true);super.onDestroy();}
}
