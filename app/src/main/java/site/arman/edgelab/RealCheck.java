package site.arman.edgelab;

import android.content.Context;
import org.json.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HttpsURLConnection;

final class RealCheck {
    private final Context context;
    RealCheck(Context c){context=c;}
    private static JSONObject obj(Object... a) throws JSONException {JSONObject j=new JSONObject();for(int i=0;i<a.length;i+=2)j.put((String)a[i],a[i+1]);return j;}
    private static JSONArray arr(Object... a){JSONArray j=new JSONArray();for(Object o:a)j.put(o);return j;}
    JSONObject config(Probe.Result r,String host,String path,String uuid,int port,String fingerprint) throws JSONException {
        JSONObject tls=obj("serverName",r.sni,"alpn",arr(r.alpn),"fingerprint",fingerprint);
        if(!r.vcn.equals(r.sni)) tls.put("verifyPeerCertByName",r.vcn);
        if(fingerprint.equals("unsafe")){
            String v=r.version.replace("TLSv","");tls.put("minVersion",v);tls.put("maxVersion",v);
            if(v.equals("1.2"))tls.put("cipherSuites",r.cipher);
        }
        JSONObject settings=obj("vnext",arr(obj("address",r.ip,"port",443,"users",arr(obj("id",uuid,"encryption","none")))));
        JSONObject stream=obj("network","xhttp","security","tls","tlsSettings",tls,"xhttpSettings",obj("host",host,"path",path,"mode","auto","extra",obj("xPaddingBytes","100-1000")));
        return obj("log",obj("loglevel","warning"),"inbounds",arr(obj("listen","127.0.0.1","port",port,"protocol","http","settings",obj())),"outbounds",arr(obj("protocol","vless","settings",settings,"streamSettings",stream)));
    }
    private static void stop(Process p){if(p==null)return;try{p.destroy();if(!p.waitFor(1,TimeUnit.SECONDS))p.destroyForcibly();}catch(Exception e){p.destroyForcibly();}}
    private static String detail(File log){try(FileInputStream in=new FileInputStream(log)){byte[] b=new byte[4096];int n=in.read(b);return n<1?"":new String(b,0,n,StandardCharsets.UTF_8).replace('\n',' ');}catch(Exception e){return "";}}
    String run(Probe.Result r,String host,String path,String uuid,String fingerprint,File output,java.util.concurrent.atomic.AtomicBoolean cancelled) {
        File executable=new File(context.getApplicationInfo().nativeLibraryDir,"libxray.so");
        if(!executable.isFile())return "CORE_MISSING";
        Process p=null;File cfg=null,log=null;
        try{
            int port;try(ServerSocket s=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){port=s.getLocalPort();}
            cfg=File.createTempFile("core-",".json",context.getCacheDir()); log=File.createTempFile("core-",".log",context.getCacheDir());
            JSONObject json=config(r,host,path,uuid,port,fingerprint);
            try(FileOutputStream out=new FileOutputStream(cfg)){out.write(json.toString().getBytes(StandardCharsets.UTF_8));}
            ProcessBuilder pb=new ProcessBuilder(executable.getAbsolutePath(),"run","-test","-config",cfg.getAbsolutePath());pb.redirectErrorStream(true).redirectOutput(log);p=pb.start();
            if(!p.waitFor(8,TimeUnit.SECONDS))return "CONFIG_TIMEOUT";
            if(p.exitValue()!=0){r.error=detail(log).replace(uuid,"[redacted]");return "CONFIG_FAIL";}
            p=new ProcessBuilder(executable.getAbsolutePath(),"run","-config",cfg.getAbsolutePath()).redirectErrorStream(true).redirectOutput(log).start();
            boolean ready=false;
            for(int i=0;i<30 && !cancelled.get();i++){
                if(!p.isAlive()){r.error=detail(log).replace(uuid,"[redacted]");return "CORE_START_FAIL";}
                try(Socket s=new Socket()){s.connect(new InetSocketAddress("127.0.0.1",port),150);ready=true;break;}catch(IOException e){Thread.sleep(100);}
            }
            if(!ready)return cancelled.get()?"CANCELLED":"CORE_START_TIMEOUT";
            Proxy proxy=new Proxy(Proxy.Type.HTTP,new InetSocketAddress("127.0.0.1",port));
            for(int i=0;i<2;i++){
                if(cancelled.get())return "CANCELLED";
                HttpsURLConnection c=(HttpsURLConnection)new URL("https://www.gstatic.com/generate_204").openConnection(proxy);
                try{c.setInstanceFollowRedirects(false);c.setConnectTimeout(7000);c.setReadTimeout(7000);c.setRequestProperty("Connection","close");if(c.getResponseCode()!=204)return "REAL_HTTP_"+c.getResponseCode();}finally{c.disconnect();}
            }
            String name="working-"+Integer.toUnsignedString((r.ip+r.sni+r.cipher+fingerprint).hashCode())+".json";
            JSONObject export=config(r,host,path,uuid,10808,fingerprint);
            try(FileOutputStream out=new FileOutputStream(new File(output,name))){out.write(export.toString(2).getBytes(StandardCharsets.UTF_8));}
            return "REAL_OK";
        }catch(Exception e){r.error=e.toString().replace(uuid,"[redacted]");return "REAL_FAIL";}
        finally{stop(p);if(cfg!=null)cfg.delete();if(log!=null)log.delete();}
    }
}
