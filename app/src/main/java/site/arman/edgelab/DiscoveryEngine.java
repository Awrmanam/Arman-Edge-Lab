package site.arman.edgelab;

import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.content.ContentValues;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.telephony.TelephonyManager;
import org.json.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipInputStream;
import javax.net.ssl.HttpsURLConnection;

/** Bounded, on-device discovery. Only the imported profile is used for application traffic. */
final class DiscoveryEngine {
    interface Listener {
        void progress(String stage,int done,int total);
        void note(String text);
        void row(Row row);
    }
    static final class Options {
        String link,expected="",roots="",ips="";
        boolean online=true,pools=true,resume=true,referenceOnly=false;
        int maxIps=12,maxSnis=48,maxTests=24,rounds=3,bytes=262144;
    }
    static final class Row {
        String address,sni,source,state,error="",exits="",network="";
        int ok,rounds; long delay,time;
        double down,up;
        boolean cached=false;
        boolean passed(){return state.equals("PASS")||state.equals("TRANSFER_OK");}
    }
    static final class Result {String scope="",network="";int tested,success,cached;boolean cancelled;String error="";}
    private static final String[] FALLBACK={
        "mozilla.org","python.org","pypi.org","jsdelivr.net","github.com","wikipedia.org",
        "wikimedia.org","reddit.com","microsoft.com","apple.com","adobe.com","steamstatic.com",
        "cloudflare.com","fastly.com","spotify.com","twitch.tv","nytimes.com","bbc.com",
        "theguardian.com","cnn.com","medium.com","stackoverflow.com","npmjs.com","rubygems.org",
        "docker.com","ubuntu.com","debian.org","khanacademy.org","openstreetmap.org","w3.org",
        "archive.org","duckduckgo.com","vimeo.com","dropbox.com","zoom.us","soundcloud.com"
    };
    private final Context context;
    private final Listener listener;
    private final AtomicBoolean cancelled;
    private final SharedPreferences prefs;
    private final Store db;
    private final ExecutorService resolver=Executors.newFixedThreadPool(3);
    private final ConnectivityManager connectivity;
    private Network network;
    private String networkText;
    private List<Probe.Range> ranges;
    private final Map<String,List<String>> dnsCache=new HashMap<>();
    private final LinkedHashMap<String,String> ipBank=new LinkedHashMap<>(), sniBank=new LinkedHashMap<>();
    private final Set<String> visited=new HashSet<>();
    private final List<Row> rows=new ArrayList<>();
    private long started;
    private int freshTests;
    private boolean exhausted(Options o){return freshTests>=o.maxTests||rows.size()>=o.maxTests*3+1;}
    DiscoveryEngine(Context c,AtomicBoolean stop,Listener l){
        context=c.getApplicationContext();cancelled=stop;listener=l;
        prefs=context.getSharedPreferences("discovery_sources",Context.MODE_PRIVATE);db=new Store(context);
        connectivity=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
    }
    static String networkLabel(Context c){
        try{
            ConnectivityManager m=(ConnectivityManager)c.getSystemService(Context.CONNECTIVITY_SERVICE);
            Network n=m.getActiveNetwork();NetworkCapabilities cap=m.getNetworkCapabilities(n);
            if(cap==null)return "Offline";
            if(cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN))return "VPN active";
            if(cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)){
                String op="";try{op=((TelephonyManager)c.getSystemService(Context.TELEPHONY_SERVICE)).getNetworkOperatorName();}catch(Exception ignored){}
                return "Mobile data"+(op.isEmpty()?"":" / "+op);
            }
            return cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)?"Wi-Fi":"Other network";
        }catch(Exception e){return "Network unknown";}
    }
    private void guard()throws InterruptedIOException{
        if(cancelled.get()||Thread.currentThread().isInterrupted())throw new InterruptedIOException("Cancelled");
        Network n=connectivity.getActiveNetwork();
        NetworkCapabilities cap=connectivity.getNetworkCapabilities(n);
        if(n==null||!n.equals(network)||cap==null||cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)){
            cancelled.set(true);throw new InterruptedIOException("Network changed or VPN enabled — results not reused");
        }
        // The user can restart with the same settings; avoid unbounded foreground runs.
        if(System.nanoTime()-started>TimeUnit.MINUTES.toNanos(45)){cancelled.set(true);throw new InterruptedIOException("Session time budget reached");}
    }
    static String scope(String link,String network,String expected,int rounds,int bytes)throws Exception{
        return Probe.hex(MessageDigest.getInstance("SHA-256").digest(("v8.1|"+link.trim()+"|"+network+"|"+expected+"|"+rounds+"|"+bytes).getBytes(StandardCharsets.UTF_8)));
    }
    static String variant(String raw,String ip,String sni)throws Exception{return ProfileLinks.variant(raw,ip,sni);}
    private String asset(String name)throws IOException{try(InputStream in=context.getAssets().open(name)){return MainActivity.read(in);}}
    private HttpsURLConnection publicGet(String url,int timeout)throws IOException{
        HttpsURLConnection c=(HttpsURLConnection)new URL(url).openConnection(Proxy.NO_PROXY);
        c.setConnectTimeout(timeout);c.setReadTimeout(timeout);c.setUseCaches(false);
        c.setRequestProperty("User-Agent","ArmanEdgeLab/0.8");
        return c;
    }
    private String fetch(String url,int timeout,int max)throws Exception{
        guard();HttpsURLConnection c=publicGet(url,timeout);
        try{
            int code=c.getResponseCode();if(code!=200)throw new IOException("HTTP "+code);
            try(InputStream in=c.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] b=new byte[8192];int n;long until=System.nanoTime()+TimeUnit.SECONDS.toNanos(15);
                while((n=in.read(b))!=-1){guard();if(System.nanoTime()>until||out.size()+n>max)throw new IOException("Source size/time limit");out.write(b,0,n);}return out.toString("UTF-8");
            }
        }finally{c.disconnect();}
    }
    private List<String> resolve(String host){
        if(dnsCache.containsKey(host))return dnsCache.get(host);
        List<String> out=new ArrayList<>();
        Future<InetAddress[]> task=resolver.submit(()->network.getAllByName(host));
        try{for(InetAddress a:task.get(3500,TimeUnit.MILLISECONDS))if(!a.isAnyLocalAddress()&&!a.isLoopbackAddress()&&!a.isLinkLocalAddress()&&!a.isSiteLocalAddress())out.add(a.getHostAddress());}catch(Exception ignored){task.cancel(true);}
        out=new ArrayList<>(new LinkedHashSet<>(out));dnsCache.put(host,out);return out;
    }
    private boolean fastly(String ip){
        try{if(!ip.matches("[0-9a-fA-F:.]+"))return false;return Probe.inRanges(InetAddress.getByName(ip),ranges);}catch(Exception e){return false;}
    }
    private void ranges()throws Exception{
        JSONObject data=null;
        try{data=new JSONObject(fetch("https://api.fastly.com/public-ip-list",4500,100000));if(data.getJSONArray("addresses").length()==0)throw new IOException("Empty ranges");prefs.edit().putString("ranges",data.toString()).putLong("ranges_at",System.currentTimeMillis()).apply();listener.note("Fastly ranges: live API");}
        catch(Exception e){guard();String cached=prefs.getString("ranges","");try{data=cached.isEmpty()?new JSONObject(asset("ranges.json")):new JSONObject(cached);}catch(Exception ignored){data=new JSONObject(asset("ranges.json"));}listener.note("Fastly ranges: offline snapshot");}
        ranges=new ArrayList<>();for(String k:new String[]{"addresses","ipv6_addresses"}){JSONArray a=data.optJSONArray(k);if(a!=null)for(int i=0;i<a.length();i++)ranges.add(new Probe.Range(a.getString(i)));}
        if(ranges.isEmpty())throw new IOException("No Fastly ranges");
    }
    private void addIp(String ip,String source,int limit){if(ipBank.size()<limit&&fastly(ip))ipBank.putIfAbsent(ip,source);}
    private void addSni(String raw,String source,int limit){try{if(sniBank.size()<limit)sniBank.putIfAbsent(Probe.domain(raw),source);}catch(Exception ignored){}}
    private List<String> popular(boolean online)throws Exception{
        String cached=prefs.getString("popular","");
        if(online&&(cached.isEmpty()||System.currentTimeMillis()-prefs.getLong("popular_at",0)>86400000L)){
            HttpsURLConnection c=null;
            try{
                guard();c=publicGet("https://tranco-list.eu/top-1m.csv.zip",4500);
                if(c.getResponseCode()!=200)throw new IOException("Ranking HTTP "+c.getResponseCode());
                LinkedHashSet<String> list=new LinkedHashSet<>();
                try(ZipInputStream zip=new ZipInputStream(c.getInputStream())){
                    if(zip.getNextEntry()==null)throw new IOException("Empty archive");
                    BufferedReader reader=new BufferedReader(new InputStreamReader(zip,StandardCharsets.UTF_8));
                    long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(15);String line;int lines=0;
                    while(list.size()<256&&lines++<500&&(line=reader.readLine())!=null){guard();if(System.nanoTime()>deadline)throw new IOException("Ranking deadline");String[] p=line.split(",",2);if(p.length==2)try{list.add(Probe.domain(p[1]));}catch(Exception ignored){}}
                }
                if(list.size()<20)throw new IOException("Ranking too short");
                cached=String.join("\n",list);prefs.edit().putString("popular",cached).putLong("popular_at",System.currentTimeMillis()).apply();listener.note("Root source: live Tranco ranking");
            }catch(Exception e){guard();listener.note("Ranking unavailable; using cached/bundled roots");}finally{if(c!=null)c.disconnect();}
        }
        List<String> out=new ArrayList<>(Arrays.asList(FALLBACK));
        if(!cached.isEmpty())for(String s:cached.split("\n"))if(!out.contains(s))out.add(s);
        return out;
    }
    private List<String> ct(String root,boolean online)throws Exception{
        String key="ct_"+root,cached=prefs.getString(key,"");
        LinkedHashSet<String> names=new LinkedHashSet<>();if(!cached.isEmpty())names.addAll(Arrays.asList(cached.split("\n")));
        if(!online||System.currentTimeMillis()-prefs.getLong(key+"_at",0)<86400000L)return new ArrayList<>(names);
        String after=prefs.getString(key+"_after","");
        try{
            for(int page=0;page<2&&names.size()<120;page++){
                guard();
                String url="https://api.certspotter.com/v1/issuances?domain="+URLEncoder.encode(root,"UTF-8")+"&include_subdomains=true&expand=dns_names"+(after.isEmpty()?"":"&after="+URLEncoder.encode(after,"UTF-8"));
                JSONArray data=new JSONArray(fetch(url,4500,1500000));if(data.length()==0)break;
                for(int i=0;i<data.length();i++){
                    JSONObject o=data.getJSONObject(i);JSONArray a=o.optJSONArray("dns_names");if(a!=null)for(int j=0;j<a.length();j++)try{String n=Probe.domain(a.getString(j));if((n.equals(root)||n.endsWith("."+root))&&names.size()<120)names.add(n);}catch(Exception ignored){}
                }
                String last=data.getJSONObject(data.length()-1).optString("id","");if(last.isEmpty()||last.equals(after))break;after=last;
            }
            prefs.edit().putString(key,String.join("\n",names)).putString(key+"_after",after).putLong(key+"_at",System.currentTimeMillis()).apply();
        }catch(Exception e){guard();listener.note("CT "+root+": "+(String.valueOf(e.getMessage()).contains("429")?"rate limit":"unavailable"));if(String.valueOf(e.getMessage()).contains("429"))throw new RateLimit();}
        return new ArrayList<>(names);
    }
    private static final class RateLimit extends IOException{}
    private void discover(Options o,RealCheck.Reference ref)throws Exception{
        ranges();
        for(String ip:resolve(ref.address))addIp(ip,"Reference DNS",o.maxIps);
        if(ref.address.matches("[0-9a-fA-F:.]+"))addIp(ref.address,"Reference",o.maxIps);
        addSni(ref.sni,"Reference",o.maxSnis);addSni(ref.host,"Service host",o.maxSnis);
        for(String ip:o.ips.split("[\\s,;]+"))if(!ip.isEmpty()){if(!fastly(ip))throw new IllegalArgumentException("Manual IP outside Fastly ranges: "+ip);addIp(ip,"Manual",o.maxIps);}
        if(o.pools){
            listener.progress("Fastly DNS pools",0,26);int cursor=prefs.getInt("pool_cursor",0);
            for(int i=0;i<26&&ipBank.size()<o.maxIps;i++){guard();int k=Math.floorMod(cursor+i,26);String pool=(char)('a'+k)+".sni.global.fastly.net";for(String ip:resolve(pool))addIp(ip,pool,o.maxIps);listener.progress("Fastly DNS pools",i+1,26);}
            prefs.edit().putInt("pool_cursor",Math.floorMod(cursor+7,26)).apply();
        }
        // Seeds from previous successful measurements are always independently revalidated.
        for(Row r:db.recent(100))if(r.passed()){addIp(r.address,"Previous result",o.maxIps);addSni(r.sni,"Previous result",Math.max(2,o.maxSnis/4));}
        List<String> rootList=new ArrayList<>();
        for(String t:o.roots.split("[\\s,;]+"))if(!t.isEmpty()&&!rootList.contains(Probe.domain(t)))rootList.add(Probe.domain(t));
        if(rootList.size()>12)throw new IllegalArgumentException("Maximum 12 manual roots per run");
        List<String> pop=popular(o.online);int cursor=prefs.getInt("root_cursor",0);
        int automatic=Math.max(0,8-rootList.size());
        for(int i=0;i<pop.size()&&automatic>0;i++){String root=pop.get(Math.floorMod(cursor+i,pop.size()));if(!rootList.contains(root)){rootList.add(root);automatic--;}}
        prefs.edit().putInt("root_cursor",Math.floorMod(cursor+8,pop.size())).apply();
        List<List<String>> banks=new ArrayList<>();boolean ctOnline=o.online;
        for(int i=0;i<rootList.size();i++){
            guard();String root=rootList.get(i);listener.progress("Domain discovery",i+1,rootList.size());
            LinkedHashSet<String> names=new LinkedHashSet<>();names.add(root);
            try{List<String> extra=ct(root,ctOnline);Collections.sort(extra);int off=Math.floorMod(prefs.getInt("ct_offset_"+root,0),Math.max(1,extra.size()));for(int j=0;j<Math.min(16,extra.size());j++)names.add(extra.get((off+j)%extra.size()));prefs.edit().putInt("ct_offset_"+root,off+16).apply();}
            catch(RateLimit e){ctOnline=false;listener.note("CT requests paused for this run");}
            names.add("www."+root);banks.add(new ArrayList<>(names));
        }
        outer:for(int depth=0;depth<18;depth++)for(int k=0;k<banks.size();k++){guard();if(sniBank.size()>=o.maxSnis)break outer;List<String> a=banks.get(k);if(depth<a.size())addSni(a.get(depth),"CT/root: "+rootList.get(k),o.maxSnis);}
        // DNS classification is evidence, not proof of CDN ownership of a hostname.
        int classified=0;for(Map.Entry<String,String> e:sniBank.entrySet()){guard();if(classified++>=24)break;List<String> resolved=resolve(e.getKey());boolean onFastly=false;for(String ip:resolved)if(fastly(ip)){onFastly=true;addIp(ip,"Domain DNS",o.maxIps);}
            e.setValue(e.getValue()+(onFastly?" / Fastly DNS":resolved.isEmpty()?" / DNS unknown":" / other DNS"));}
        listener.note("Inventory: "+ipBank.size()+" Fastly IPs • "+sniBank.size()+" names • "+rootList.size()+" root families");
    }
    private Row measure(Options o,String scope,String addr,String sni,String source,boolean baseline)throws Exception{
        guard();String key=addr+"|"+sni;if(!visited.add(key))return null;
        if(!baseline&&o.resume){Row old=db.find(scope,addr,sni);if(old!=null){
            long age=System.currentTimeMillis()-old.time;
            if(age>=0&&age<(old.passed()?21600000L:1800000L)){old.cached=true;rows.add(old);listener.row(old);return old;}
        }}
        if(!baseline&&exhausted(o))return null;
        if(!baseline)freshTests++;
        listener.progress(baseline?"Testing reference":"Xray traffic test",baseline?0:freshTests+1,o.referenceOnly?1:o.maxTests+1);
        String link=baseline?o.link:variant(o.link,addr,sni);
        RealCheck.Reference r=RealCheck.parseReference(link);
        RealCheck.Measurement m=new RealCheck(context).measure(r,o.rounds,o.bytes,o.expected,cancelled);
        guard();Row x=new Row();x.address=addr;x.sni=sni;x.source=source;x.state=m.state;x.ok=m.ok;x.rounds=m.rounds;x.delay=m.delay;x.down=m.down;x.up=m.up;x.exits=m.exits;x.error=m.error;x.network=networkText;x.time=System.currentTimeMillis();
        db.put(scope,x);rows.add(x);listener.row(x);return x;
    }
    Result run(Options o){
        Result result=new Result();started=System.nanoTime();
        try{
            network=connectivity.getActiveNetwork();networkText=networkLabel(context);result.network=networkText;guard();
            if(o.maxIps<1||o.maxIps>64||o.maxSnis<1||o.maxSnis>256||o.maxTests<1||o.maxTests>120||(o.rounds!=1&&o.rounds!=3)||(o.bytes!=262144&&o.bytes!=1048576))throw new IllegalArgumentException("Invalid scan budget");
            if(!o.expected.isEmpty()&&(!o.expected.matches("[0-9a-fA-F:.]{3,64}")||(!o.expected.contains(".")&&!o.expected.contains(":"))))throw new IllegalArgumentException("Expected exit must be an IP literal");
            RealCheck.Reference ref=RealCheck.parseReference(o.link);
            if(!o.referenceOnly&&ref.port!=443)throw new IllegalArgumentException("Discovery supports Fastly port 443");
            result.scope=scope(o.link,networkText+"|"+network.toString(),o.expected,o.rounds,o.bytes);
            listener.note("Network: "+networkText+" • no system VPN");
            listener.note("Original configuration is tested first; its pin, Host, path, encryption and TLS options are preserved.");
            if(!ref.outbound.getJSONObject("streamSettings").getJSONObject("tlsSettings").has("pinnedPeerCertSha256"))listener.note("No explicit PCS in reference. Normal certificate verification remains active; alternate names may fail.");
            Row baseline=measure(o,result.scope,ref.address,ref.sni,"Original",true);
            if(o.referenceOnly)return result;
            if(baseline!=null&&!baseline.passed()){listener.note("Reference did not pass; bounded discovery continues. Failure may be the probe site or the route.");if(baseline.error.startsWith("CONFIG_")||baseline.error.contains("CORE_MISSING"))throw new IOException("Reference core/configuration is not usable");}
            discover(o,ref);
            if(ipBank.isEmpty()||sniBank.isEmpty())throw new IOException("No eligible discovery candidates; import a working Fastly link or add authorized IPs.");
            List<String> ips=new ArrayList<>(ipBank.keySet()),names=new ArrayList<>(sniBank.keySet());
            String seedIp=ips.get(0),seedName=names.get(0);
            // Alternate the two independent axes; do not exhaust the budget on a single family.
            List<String> goodIps=new ArrayList<>(),goodNames=new ArrayList<>();
            if(baseline!=null&&baseline.passed()&&ref.address.equals(seedIp)&&ref.sni.equals(seedName)){goodIps.add(seedIp);goodNames.add(seedName);}
            int axisBudget=o.maxIps==1?o.maxTests:Math.max(1,o.maxTests*4/5);
            for(int i=0;i<Math.max(ips.size(),names.size())&&!exhausted(o)&&freshTests<axisBudget;i++){
                guard();
                if(i<ips.size()&&!exhausted(o)&&freshTests<axisBudget){
                    String ip=ips.get(i);Row x=measure(o,result.scope,ip,seedName,ipBank.get(ip)+" / IP axis",false);
                    if(x!=null&&x.passed()&&!goodIps.contains(ip))goodIps.add(ip);
                }
                if(i<names.size()&&!exhausted(o)&&freshTests<axisBudget){
                    String name=names.get(i);Row x=measure(o,result.scope,seedIp,name,sniBank.get(name)+" / SNI axis",false);
                    if(x!=null&&x.passed()&&!goodNames.contains(name))goodNames.add(name);
                }
            }
            outer:for(String ip:goodIps)for(String name:goodNames){if(exhausted(o))break outer;guard();measure(o,result.scope,ip,name,"Validated axes / matrix",false);}
            // Spend any unused matrix quota on the remaining independent candidates.
            for(int i=0;i<Math.max(ips.size(),names.size())&&!exhausted(o);i++){
                guard();if(i<ips.size()&&!exhausted(o))measure(o,result.scope,ips.get(i),seedName,ipBank.get(ips.get(i))+" / IP axis",false);
                if(i<names.size()&&!exhausted(o))measure(o,result.scope,seedIp,names.get(i),sniBank.get(names.get(i))+" / SNI axis",false);
            }
        }catch(Exception e){result.error=RealCheck.clean(String.valueOf(e.getMessage()),null);listener.note("Stopped: "+result.error);}
        finally{
            result.cancelled=cancelled.get();for(Row r:rows){if(r.cached)result.cached++;else result.tested++;if(r.passed())result.success++;}
            resolver.shutdownNow();db.close();
        }
        return result;
    }
    static final class Store extends SQLiteOpenHelper {
        Store(Context c){super(c,"edge-discovery.db",null,1);}
        @Override public void onCreate(SQLiteDatabase d){
            d.execSQL("CREATE TABLE results(scope TEXT NOT NULL,address TEXT NOT NULL,sni TEXT NOT NULL,source TEXT,network TEXT,state TEXT,ok INTEGER,rounds INTEGER,delay INTEGER,down REAL,up REAL,exits TEXT,error TEXT,at INTEGER,PRIMARY KEY(scope,address,sni))");
        }
        @Override public void onUpgrade(SQLiteDatabase d,int old,int now){}
        void put(String scope,Row r){ContentValues v=new ContentValues();v.put("scope",scope);v.put("address",r.address);v.put("sni",r.sni);v.put("source",r.source);v.put("network",r.network);v.put("state",r.state);v.put("ok",r.ok);v.put("rounds",r.rounds);v.put("delay",r.delay);v.put("down",r.down);v.put("up",r.up);v.put("exits",r.exits);v.put("error",r.error);v.put("at",r.time);SQLiteDatabase d=getWritableDatabase();d.insertWithOnConflict("results",null,v,SQLiteDatabase.CONFLICT_REPLACE);
            d.delete("results","at < ?",new String[]{Long.toString(System.currentTimeMillis()-30L*86400000L)});}
        Row find(String scope,String ip,String sni){try(Cursor c=getReadableDatabase().query("results",null,"scope=? AND address=? AND sni=?",new String[]{scope,ip,sni},null,null,null)){return c.moveToFirst()?read(c):null;}}
        List<Row> recent(int limit){List<Row> out=new ArrayList<>();try(Cursor c=getReadableDatabase().query("results",null,null,null,null,null,"at DESC",Integer.toString(limit))){while(c.moveToNext())out.add(read(c));}return out;}
        private static Row read(Cursor c){Row r=new Row();r.address=c.getString(c.getColumnIndexOrThrow("address"));r.sni=c.getString(c.getColumnIndexOrThrow("sni"));r.source=c.getString(c.getColumnIndexOrThrow("source"));r.network=c.getString(c.getColumnIndexOrThrow("network"));r.state=c.getString(c.getColumnIndexOrThrow("state"));r.ok=c.getInt(c.getColumnIndexOrThrow("ok"));r.rounds=c.getInt(c.getColumnIndexOrThrow("rounds"));r.delay=c.getLong(c.getColumnIndexOrThrow("delay"));r.down=c.getDouble(c.getColumnIndexOrThrow("down"));r.up=c.getDouble(c.getColumnIndexOrThrow("up"));r.exits=c.getString(c.getColumnIndexOrThrow("exits"));r.error=c.getString(c.getColumnIndexOrThrow("error"));r.time=c.getLong(c.getColumnIndexOrThrow("at"));return r;}
        void clear(){getWritableDatabase().delete("results",null,null);}
    }
}
