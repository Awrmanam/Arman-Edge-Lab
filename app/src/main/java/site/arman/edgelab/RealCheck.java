package site.arman.edgelab;

import android.content.Context;
import org.json.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.HttpsURLConnection;

final class RealCheck {
    private final Context context;
    RealCheck(Context c){context=c;}
    private static JSONObject obj(Object... a) throws JSONException {JSONObject j=new JSONObject();for(int i=0;i<a.length;i+=2)j.put((String)a[i],a[i+1]);return j;}
    private static JSONArray arr(Object... a){JSONArray j=new JSONArray();for(Object o:a)j.put(o);return j;}
    private static JSONObject wrap(JSONObject outbound,int port,String level)throws JSONException{
        return obj("log",obj("loglevel",level),"inbounds",arr(obj("listen","127.0.0.1","port",port,"protocol","http","settings",obj())),"outbounds",arr(outbound));
    }
    JSONObject config(Probe.Result r,String host,String path,String uuid,int port,String fingerprint) throws JSONException {
        JSONObject tls=obj("serverName",r.sni,"alpn",arr(r.alpn),"fingerprint",fingerprint);
        if(!r.vcn.equals(r.sni)) tls.put("verifyPeerCertByName",r.vcn);
        if(fingerprint.equals("unsafe")){
            String v=r.version.replace("TLSv","");tls.put("minVersion",v);tls.put("maxVersion",v);
            if(v.equals("1.2"))tls.put("cipherSuites",r.cipher);
        }
        JSONObject settings=obj("vnext",arr(obj("address",r.ip,"port",443,"users",arr(obj("id",uuid,"encryption","none")))));
        JSONObject stream=obj("network","xhttp","security","tls","tlsSettings",tls,"xhttpSettings",obj("host",host,"path",path,"mode","auto","extra",obj("xPaddingBytes","100-1000")));
        return wrap(obj("protocol","vless","settings",settings,"streamSettings",stream),port,"info");
    }
    static final class Reference {
        JSONObject outbound; String uuid, address, sni, host, path, mode;
        int port;
    }
    static Reference parseReference(String raw)throws Exception{
        if(raw.length()>16384)throw new IllegalArgumentException("Link too long");
        URI uri=new URI(raw.trim());
        if(!"vless".equalsIgnoreCase(uri.getScheme())||uri.getHost()==null||uri.getUserInfo()==null)throw new IllegalArgumentException("Paste one VLESS link, not a subscription URL");
        Reference r=new Reference();r.uuid=uri.getUserInfo();
        if(r.uuid.length()!=36||!UUID.fromString(r.uuid).toString().equalsIgnoreCase(r.uuid))throw new IllegalArgumentException("Invalid UUID");
        r.address=uri.getHost();r.port=uri.getPort()==-1?443:uri.getPort();if(r.port<1||r.port>65535)throw new IllegalArgumentException("Invalid port");
        Map<String,String> q=new LinkedHashMap<>();
        if(uri.getRawQuery()!=null)for(String pair:uri.getRawQuery().split("&")){int sep=pair.indexOf('=');if(sep<0)continue;String k=URLDecoder.decode(pair.substring(0,sep),"UTF-8");String v=URLDecoder.decode(pair.substring(sep+1),"UTF-8");if(q.put(k,v)!=null)throw new IllegalArgumentException("Duplicate link option");}
        Set<String> supported=new HashSet<>(Arrays.asList("type","security","encryption","host","path","sni","fp","alpn","mode","flow","extra","allowInsecure","insecure","pcs","vcn"));
        for(String k:q.keySet())if(!supported.contains(k))throw new IllegalArgumentException("Link has an unsupported option; reference test was not started");
        if(!"xhttp".equals(q.get("type"))||!"tls".equals(q.get("security")))throw new IllegalArgumentException("Reference supports VLESS + XHTTP + TLS");
        if(!Arrays.asList("0","false","").contains(q.getOrDefault("allowInsecure","0"))||!Arrays.asList("0","false","").contains(q.getOrDefault("insecure","0")))throw new IllegalArgumentException("Insecure TLS is not supported");
        r.sni=q.getOrDefault("sni",r.address);r.host=q.getOrDefault("host","");r.path=q.getOrDefault("path","/");r.mode=q.getOrDefault("mode","auto");
        if(r.sni.chars().anyMatch(c->c<=32||c==127)||r.host.chars().anyMatch(c->c<=32||c==127))throw new IllegalArgumentException("Invalid TLS or HTTP hostname");
        if(!Arrays.asList("auto","packet-up","stream-up","stream-one").contains(r.mode))throw new IllegalArgumentException("Unsupported XHTTP mode");
        if(!r.path.startsWith("/")||r.path.indexOf('\r')>=0||r.path.indexOf('\n')>=0)throw new IllegalArgumentException("Invalid XHTTP path");
        JSONObject tls=obj("serverName",r.sni);
        if(q.containsKey("pcs")&&!q.get("pcs").isEmpty()){
            String pin=q.get("pcs");
            for(String part:pin.split(",",-1))if(!part.replace(":","").matches("(?i)[0-9a-f]{64}"))throw new IllegalArgumentException("Invalid certificate SHA-256 pin");
            tls.put("pinnedPeerCertSha256",pin);
        }
        if(q.containsKey("vcn")&&!q.get("vcn").isEmpty())tls.put("verifyPeerCertByName",q.get("vcn"));
        if(q.containsKey("fp")&&!q.get("fp").isEmpty())tls.put("fingerprint",q.get("fp"));
        if(q.containsKey("alpn")&&!q.get("alpn").isEmpty()){JSONArray a=new JSONArray();for(String p:q.get("alpn").split(",")){if(!p.equals("h2")&&!p.equals("http/1.1"))throw new IllegalArgumentException("Unsupported ALPN");a.put(p);}tls.put("alpn",a);}
        JSONObject xhttp=obj("host",r.host,"path",r.path,"mode",r.mode);
        // Keep the supported padding parameter without importing arbitrary nested endpoints or headers.
        if(q.containsKey("extra")&&!q.get("extra").isEmpty()){JSONObject e=new JSONObject(q.get("extra"));if(e.has("mode")){if(!e.getString("mode").equals(r.mode))throw new IllegalArgumentException("Conflicting XHTTP mode");e.remove("mode");}Iterator<String> keys=e.keys();while(keys.hasNext())if(!keys.next().equals("xPaddingBytes"))throw new IllegalArgumentException("Unsupported XHTTP extra option");xhttp.put("extra",e);}
        String encryption=q.getOrDefault("encryption","none");
        if(!encryption.equals("none")&&(!encryption.startsWith("mlkem768x25519plus.")||!encryption.matches("[A-Za-z0-9._+/=-]{1,4096}")))throw new IllegalArgumentException("Unsupported VLESS encryption");
        JSONObject user=obj("id",r.uuid,"encryption",encryption);if(q.containsKey("flow")&&!q.get("flow").isEmpty())user.put("flow",q.get("flow"));
        JSONObject settings=obj("vnext",arr(obj("address",r.address,"port",r.port,"users",arr(user))));
        r.outbound=obj("protocol","vless","settings",settings,"streamSettings",obj("network","xhttp","security","tls","tlsSettings",tls,"xhttpSettings",xhttp));
        return r;
    }
    private static void stop(Process p){if(p==null)return;try{p.destroy();if(!p.waitFor(1,TimeUnit.SECONDS))p.destroyForcibly();}catch(Exception e){p.destroyForcibly();}}
    static String clean(String s,String uuid){
        if(uuid!=null&&!uuid.isEmpty())s=s.replace(uuid,"[redacted]");
        s=s.replaceAll("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}","[redacted]");
        s=s.replaceAll("(?i)vless://\\S+","[redacted-link]");
        s=s.replaceAll("(?i)(authorization|password|token|secret|api[_-]?key)(\\s*[:=]\\s*)[^\\s,;]+","$1$2[redacted]");
        return s;
    }
    private static String detail(File log,String uuid){if(log==null)return "";try(RandomAccessFile in=new RandomAccessFile(log,"r")){int n=(int)Math.min(in.length(),16384);in.seek(in.length()-n);byte[] b=new byte[n];in.readFully(b);return clean(new String(b,StandardCharsets.UTF_8),uuid);}catch(Exception e){return "";}}
    private static final class Outcome {String state="NOT_RUN",detail="";long elapsed;}
    // Classify only observed core evidence; never infer which HTTP hop generated a 500.
    static String diagnose(String state,String log){
        if("REAL_OK".equals(state))return "PROXY_PAYLOAD_VERIFIED";
        if("CANCELLED".equals(state))return "CANCELLED";
        if(state.startsWith("CORE_")||state.startsWith("CONFIG_"))return state;
        for(String line:log.split("\n")){
            String l=line.toLowerCase(Locale.ROOT);
            if(l.contains("500")&&(l.contains("failed to send upload")||l.contains("packet-up")||l.contains("stream-up")||l.contains("splithttp")))
                return "XHTTP_HTTP_500_HOP_UNKNOWN";
        }
        String l=log.toLowerCase(Locale.ROOT);
        if(l.contains("certificate")&&(l.contains("expired")||l.contains("unknown authority")||l.contains("not valid")||l.contains("mismatch")||l.contains("verify")||l.contains("failed")))
            return "CERTIFICATE_VALIDATION_ERROR";
        if(l.contains("handshake")||l.contains("tls:"))return "TLS_OR_HANDSHAKE_ERROR";
        if(state.startsWith("PROBE_"))return state;
        if(l.contains("timeout")||l.contains("deadline exceeded"))return "TIMEOUT_HOP_UNKNOWN";
        return "PROXY_FAILURE_HOP_UNKNOWN";
    }
    private static HttpsURLConnection probe(String url,Proxy proxy)throws IOException{
        HttpsURLConnection c=(HttpsURLConnection)new URL(url).openConnection(proxy);
        c.setInstanceFollowRedirects(false);c.setConnectTimeout(10000);c.setReadTimeout(10000);
        c.setUseCaches(false);c.setRequestProperty("Cache-Control","no-cache, no-store");
        c.setRequestProperty("Connection","close");
        return c;
    }
    private static String settingsEvidence(JSONObject outbound)throws JSONException{
        JSONObject stream=outbound.getJSONObject("streamSettings");
        JSONObject tls=stream.getJSONObject("tlsSettings"),x=stream.getJSONObject("xhttpSettings");
        JSONObject extra=x.optJSONObject("extra");
        return "TLS verification: "+(tls.has("pinnedPeerCertSha256")?"explicit certificate pin (Xray may replace normal PKI verification)":"normal core verification (no explicit pin)")
            +"\nConfigured ALPN: "+tls.optString("alpn","core default")
            +"\nConfigured cipher suites: "+tls.optString("cipherSuites","core default")
            +"\nFingerprint: "+tls.optString("fingerprint","core default")
            +"\nXHTTP mode: "+x.optString("mode","auto")+" | Path has query: "+x.optString("path").contains("?")
            +" | Padding: "+(extra==null?"core default":extra.optString("xPaddingBytes","core default"))+"\n";
    }
    private Outcome execute(JSONObject outbound,String uuid,AtomicBoolean cancelled){return execute(outbound,uuid,cancelled,null,0,"");}
    private Outcome execute(JSONObject outbound,String uuid,AtomicBoolean cancelled,RoundStats stats,int size,String expected){
        Outcome o=new Outcome();File executable=new File(context.getApplicationInfo().nativeLibraryDir,"libxray.so");Process p=null;File cfg=null,log=null;String phase="CORE";long t=System.nanoTime();
        try{
            if(!executable.isFile()){o.state="CORE_MISSING";return o;}
            int port;try(ServerSocket s=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){port=s.getLocalPort();}
            cfg=File.createTempFile("core-",".json",context.getCacheDir());log=File.createTempFile("core-",".log",context.getCacheDir());
            try(FileOutputStream out=new FileOutputStream(cfg)){out.write(wrap(outbound,port,"debug").toString().getBytes(StandardCharsets.UTF_8));}
            o.detail+=settingsEvidence(outbound);
            phase="CONFIG";
            p=new ProcessBuilder(executable.getAbsolutePath(),"run","-test","-config",cfg.getAbsolutePath()).redirectErrorStream(true).redirectOutput(log).start();
            if(!p.waitFor(8,TimeUnit.SECONDS)){o.state="CONFIG_TIMEOUT";return o;}
            if(p.exitValue()!=0){o.state="CONFIG_FAIL";return o;}
            phase="CORE_START";p=new ProcessBuilder(executable.getAbsolutePath(),"run","-config",cfg.getAbsolutePath()).redirectErrorStream(true).redirectOutput(log).start();
            boolean ready=false;
            for(int i=0;i<50&&!cancelled.get();i++){
                if(!p.isAlive()){o.state="CORE_START_FAIL";return o;}
                try(Socket s=new Socket()){s.connect(new InetSocketAddress("127.0.0.1",port),150);ready=true;break;}catch(IOException e){Thread.sleep(100);}
            }
            if(!ready){o.state=cancelled.get()?"CANCELLED":"CORE_START_TIMEOUT";return o;}
            phase="PROXY_HTTPS";Proxy proxy=new Proxy(Proxy.Type.HTTP,new InetSocketAddress("127.0.0.1",port));
            if(cancelled.get()){o.state="CANCELLED";return o;}
            HttpsURLConnection c=probe("https://www.gstatic.com/generate_204?edge="+UUID.randomUUID(),proxy);
            try{
                int code=c.getResponseCode();o.detail+="HTTPS reachability status: "+code+"\n";
                if(code!=204){o.state="PROBE_REACHABILITY_HTTP_"+code;return o;}
            }finally{c.disconnect();}
            if(cancelled.get()){o.state="CANCELLED";return o;}
            // The second independent HTTPS request must carry a real response body through Xray.
            phase="PROBE_PAYLOAD";
            c=probe("https://example.com/?edge="+UUID.randomUUID(),proxy);
            try{
                int code=c.getResponseCode();o.detail+="HTTPS payload status: "+code+"\n";
                if(code!=200){o.state="PROBE_PAYLOAD_HTTP_"+code;return o;}
                ByteArrayOutputStream body=new ByteArrayOutputStream();
                long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(20);
                try(InputStream in=c.getInputStream()){
                    byte[] buf=new byte[4096];int n;
                    while((n=in.read(buf))!=-1){
                        if(cancelled.get()){o.state="CANCELLED";return o;}
                        if(System.nanoTime()>deadline){o.state="PROBE_PAYLOAD_TIMEOUT";return o;}
                        if(body.size()+n>65536){o.state="PROBE_PAYLOAD_LIMIT";return o;}
                        body.write(buf,0,n);
                    }
                }
                o.detail+="HTTPS payload bytes: "+body.size()+"\n";
                if(!new String(body.toByteArray(),StandardCharsets.UTF_8).contains("Example Domain")){
                    o.state="PROBE_PAYLOAD_UNVERIFIED";return o;
                }
            }finally{c.disconnect();}
            if(cancelled.get()){o.state="CANCELLED";return o;}
            if(!p.isAlive()){o.state="CORE_EXITED";return o;}
            if(stats!=null){
                phase="PROBE_TRANSFER";
                String nonce=UUID.randomUUID().toString();
                long traceStart=System.nanoTime();
                String trace=smallGet("https://www.cloudflare.com/cdn-cgi/trace?edge="+nonce,proxy,16384,cancelled);
                stats.delay=Probe.ms(traceStart);
                for(String l:trace.split("\\n"))if(l.startsWith("ip=")){stats.exit=l.substring(3).trim();break;}
                if(!stats.exit.matches("[0-9a-fA-F:.]{3,64}")||(!stats.exit.contains(".")&&!stats.exit.contains(":"))){o.state="EXIT_UNVERIFIED";return o;}
                if(!expected.isEmpty()&&!InetAddress.getByName(expected).equals(InetAddress.getByName(stats.exit))){o.state="EXIT_MISMATCH";return o;}
                long downStart=System.nanoTime();
                c=probe("https://speed.cloudflare.com/__down?bytes="+size+"&edge="+nonce,proxy);
                try{c.setRequestProperty("Accept-Encoding","identity");if(c.getResponseCode()!=200){o.state="DOWNLOAD_HTTP_"+c.getResponseCode();return o;}
                    int n=consume(c.getInputStream(),size,cancelled);
                    if(n!=size){o.state="DOWNLOAD_SHORT";return o;}
                }finally{c.disconnect();}
                stats.down=8.0*size/Math.max(1,Probe.ms(downStart))/1000.0;
                long upStart=System.nanoTime();
                c=probe("https://speed.cloudflare.com/__up?edge="+nonce,proxy);
                try{c.setRequestMethod("POST");c.setDoOutput(true);c.setFixedLengthStreamingMode(size);c.setRequestProperty("Content-Type","application/octet-stream");
                    byte[] data=new byte[8192];java.security.SecureRandom rng=new java.security.SecureRandom();
                    try(OutputStream out=c.getOutputStream()){for(int left=size;left>0;){if(cancelled.get())throw new InterruptedIOException("Cancelled");rng.nextBytes(data);int count=Math.min(data.length,left);out.write(data,0,count);left-=count;}}
                    int code=c.getResponseCode();if(code<200||code>=300){o.state="UPLOAD_HTTP_"+code;return o;}
                    consume(c.getInputStream(),65536,cancelled);
                }finally{c.disconnect();}
                stats.up=8.0*size/Math.max(1,Probe.ms(upStart))/1000.0;
            }
            if(cancelled.get()){o.state="CANCELLED";return o;}
            o.state="REAL_OK";return o;
        }catch(Exception e){o.state=phase+"_FAIL";o.detail+=clean(e.toString(),uuid)+"\n";return o;}
        finally{stop(p);String d=detail(log,uuid);o.detail+="Diagnosis: "+diagnose(o.state,o.detail+"\n"+d)+"\nXray log (tail, redacted):\n"+(d.isEmpty()?"[no core output]":d);o.elapsed=Probe.ms(t);if(cfg!=null)cfg.delete();if(log!=null)log.delete();}
    }
    String run(Probe.Result r,String host,String path,String uuid,String fingerprint,File output,AtomicBoolean cancelled){
        try{
            JSONObject outbound=config(r,host,path,uuid,10808,fingerprint).getJSONArray("outbounds").getJSONObject(0);
            Outcome o=execute(outbound,uuid,cancelled);r.realLog=o.detail;r.realMs=o.elapsed;
            if(o.state.equals("REAL_OK")){
                String name="working-"+Integer.toUnsignedString((r.ip+r.sni+r.cipher+fingerprint).hashCode())+".json";
                try(FileOutputStream out=new FileOutputStream(new File(output,name))){out.write(wrap(outbound,10808,"warning").toString(2).getBytes(StandardCharsets.UTF_8));}
            }
            return o.state;
        }catch(Exception e){r.realLog=clean(e.toString(),uuid);return "REAL_SETUP_FAIL";}
    }
    String reference(Reference r,File output,AtomicBoolean cancelled)throws Exception{
        Outcome o=execute(r.outbound,r.uuid,cancelled);
        if(o.state.equals("REAL_OK"))try(FileOutputStream out=new FileOutputStream(new File(output,"working-reference.json"))){out.write(wrap(r.outbound,10808,"warning").toString(2).getBytes(StandardCharsets.UTF_8));}
        return clean("Reference endpoint: "+r.address+":"+r.port+"\nSNI: "+r.sni+"\nHost: "+r.host+"\nMode: "+r.mode+"\nResult: "+o.state+"\nElapsed: "+o.elapsed+"ms\n"+o.detail,r.uuid);
    }

    private static byte[] bounded(InputStream in,int max,AtomicBoolean cancelled)throws IOException{
        try(InputStream src=in;ByteArrayOutputStream out=new ByteArrayOutputStream()){
            byte[] buf=new byte[8192];int n;long until=System.nanoTime()+TimeUnit.SECONDS.toNanos(25);
            while((n=src.read(buf))!=-1){if(cancelled.get()||System.nanoTime()>until)throw new InterruptedIOException("Cancelled or deadline");if(out.size()+n>max)throw new IOException("Response exceeded bound");out.write(buf,0,n);}return out.toByteArray();
        }
    }
    private static int consume(InputStream in,int max,AtomicBoolean cancelled)throws IOException{
        try(InputStream src=in){int total=0,n;byte[] b=new byte[8192];long until=System.nanoTime()+TimeUnit.SECONDS.toNanos(25);
            while((n=src.read(b))!=-1){if(cancelled.get()||System.nanoTime()>until)throw new InterruptedIOException("Cancelled or deadline");total+=n;if(total>max)throw new IOException("Response exceeded bound");}return total;}
    }
    private static String smallGet(String url,Proxy proxy,int max,AtomicBoolean cancelled)throws IOException{
        HttpsURLConnection c=probe(url,proxy);try{int code=c.getResponseCode();if(code!=200)throw new IOException("Trace HTTP "+code);return new String(bounded(c.getInputStream(),max,cancelled),StandardCharsets.UTF_8);}finally{c.disconnect();}
    }
    private static final class RoundStats {String exit="";long delay;double down,up;}
    static final class Measurement {
        String state="FAIL",error="",exits="";int ok,rounds;long delay;double down,up;
        boolean passed(){return state.equals("PASS")||state.equals("TRANSFER_OK");}
    }
    Measurement measure(Reference ref,int rounds,int size,String expected,AtomicBoolean cancelled){
        Measurement m=new Measurement();m.rounds=rounds;Set<String> ips=new LinkedHashSet<>();
        long ms=0;double down=0,up=0;String last="";
        for(int i=0;i<rounds&&!cancelled.get();i++){
            RoundStats s=new RoundStats();Outcome o=execute(ref.outbound,ref.uuid,cancelled,s,size,expected);
            if(!s.exit.isEmpty())ips.add(s.exit);
            if(o.state.equals("REAL_OK")){m.ok++;ms+=s.delay;down+=s.down;up+=s.up;}
            else{last=o.state;m.error=o.state+" / "+diagnose(o.state,o.detail);if(o.state.startsWith("CONFIG_")||o.state.startsWith("CORE_MISSING"))break;}
        }
        m.exits=String.join(",",ips);if(m.ok>0){m.delay=ms/m.ok;m.down=down/m.ok;m.up=up/m.ok;}
        m.state=cancelled.get()?"CANCELLED":m.ok==rounds?(expected.isEmpty()?"TRANSFER_OK":"PASS"):m.ok>0?"PARTIAL":last.equals("EXIT_MISMATCH")?"EXIT_MISMATCH":"FAIL";
        return m;
    }
}
