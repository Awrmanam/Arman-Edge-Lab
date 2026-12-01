package site.arman.edgelab;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.math.BigInteger;
import javax.net.ssl.*;

/** Network diagnostics only. TLS chain and hostname validation stay enabled. */
public final class Probe {
    private Probe() {}
    public static String domain(String s) {
        s=IDN.toASCII(s.trim().toLowerCase(Locale.ROOT).replaceFirst("\\.$", ""));
        if (s.length()>253 || !s.contains(".")) throw new IllegalArgumentException("Invalid domain: "+s);
        for (String p:s.split("\\.")) if (!p.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) throw new IllegalArgumentException("Invalid domain: "+s);
        return s;
    }
    public static final class Range {
        final BigInteger base; final int bits,prefix;
        public Range(String cidr) throws Exception {
            String[] p=cidr.split("/",-1); if(p.length!=2 || !p[0].matches("[0-9a-fA-F:.]+")) throw new IllegalArgumentException(cidr);
            byte[] b=InetAddress.getByName(p[0]).getAddress(); bits=b.length*8; prefix=Integer.parseInt(p[1]);
            if(prefix<0 || prefix>bits) throw new IllegalArgumentException(cidr);
            base=new BigInteger(1,b).shiftRight(bits-prefix).shiftLeft(bits-prefix);
        }
        public boolean contains(InetAddress addr){byte[] b=addr.getAddress();return b.length*8==bits && new BigInteger(1,b).shiftRight(bits-prefix).equals(base.shiftRight(bits-prefix));}
        public String sample(int i,int n) throws Exception {
            if(n<1||i<0||i>=n) throw new IllegalArgumentException();
            BigInteger size=BigInteger.ONE.shiftLeft(bits-prefix);
            BigInteger value=base.add(size.multiply(BigInteger.valueOf(2L*i+1)).divide(BigInteger.valueOf(2L*n)));
            byte[] a=value.toByteArray(), b=new byte[bits/8]; int copy=Math.min(a.length,b.length); System.arraycopy(a,a.length-copy,b,b.length-copy,copy);
            return InetAddress.getByAddress(b).getHostAddress();
        }
    }
    public static boolean inRanges(InetAddress a,List<Range> ranges){for(Range r:ranges)if(r.contains(a))return true;return false;}
    public static long tcp(String ip,int timeout) throws IOException {
        long t=System.nanoTime(); try(Socket s=new Socket()){s.connect(new InetSocketAddress(ip,443),timeout);return ms(t);}
    }
    static long ms(long t){return TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-t);}
    static String hex(byte[] b){StringBuilder s=new StringBuilder();for(byte v:b)s.append(String.format(Locale.ROOT,"%02x",v&255));return s.toString();}
    public static final String[] PROFILES={"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384","TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256","TLS_AES_128_GCM_SHA256","TLS_AES_256_GCM_SHA384","TLS_CHACHA20_POLY1305_SHA256"};
    public static String version(String cipher){return cipher.startsWith("TLS_ECDHE")?"TLSv1.2":"TLSv1.3";}
    public static final class Result {
        public String ip,sni,vcn,cipher,alpn,version,sha="",subject="",san="",error="",state="TCP_FAIL",real="NOT_RUN";
        public String realLog=""; public long realMs=-1;
        public long tcp=-1,tls=-1; public int http=0; public boolean tlsOk=false;
        public Result(String ip,String sni,String vcn,String cipher,String alpn){this.ip=ip;this.sni=sni;this.vcn=vcn;this.cipher=cipher;this.alpn=alpn;this.version=version(cipher);}
        public String line(){return ip+" | "+sni+" | "+state+" | TLS "+tls+"ms | "+real+(error.isEmpty()?"":" | "+error);}
    }
    static String readLine(InputStream in) throws IOException { ByteArrayOutputStream b=new ByteArrayOutputStream();while(b.size()<4096){int x=in.read();if(x==-1||x=='\n')break;if(x!='\r')b.write(x);}return b.toString(StandardCharsets.US_ASCII.name()); }
    public static Result tls(String ip,String sni,String vcn,String host,String path,String cipher,String alpn,int timeout) {
        Result r=new Result(ip,sni,vcn,cipher,alpn); String phase="TCP"; long t=System.nanoTime();
        try(Socket raw=new Socket()){
            raw.connect(new InetSocketAddress(ip,443),timeout);raw.setSoTimeout(timeout);r.tcp=ms(t);phase="TLS";
            SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
            try(SSLSocket s=(SSLSocket)factory.createSocket(raw,vcn,443,true)){
                s.setSoTimeout(timeout); SSLParameters p=s.getSSLParameters();p.setEndpointIdentificationAlgorithm("HTTPS");p.setServerNames(Collections.singletonList(new SNIHostName(sni)));p.setApplicationProtocols(new String[]{alpn});p.setProtocols(new String[]{r.version});
                if(!Arrays.asList(s.getSupportedCipherSuites()).contains(cipher)){r.state="CIPHER_UNSUPPORTED";return r;}p.setCipherSuites(new String[]{cipher});s.setSSLParameters(p);
                t=System.nanoTime();s.startHandshake();r.tls=ms(t);SSLSession session=s.getSession();
                X509Certificate leaf=(X509Certificate)session.getPeerCertificates()[0];r.sha=hex(MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded()));r.subject=leaf.getSubjectX500Principal().getName();r.san=String.valueOf(leaf.getSubjectAlternativeNames());
                if(!session.getCipherSuite().equals(cipher)){r.state="CIPHER_MISMATCH";return r;}
                if(!alpn.equals(s.getApplicationProtocol())){r.state="ALPN_MISMATCH";return r;}
                r.tlsOk=true;r.state="TLS_OK";
                if(!alpn.equals("http/1.1"))return r;
                phase="HTTP";String req="GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\nUser-Agent: ArmanEdgeLab/0.1\r\n\r\n";
                s.getOutputStream().write(req.getBytes(StandardCharsets.US_ASCII));s.getOutputStream().flush();String line=readLine(s.getInputStream());
                if(line.matches("HTTP/1\\.[01] [0-9]{3}( .*)?")){r.http=Integer.parseInt(line.substring(9,12));r.state="HTTP_"+r.http;}else{r.state="HTTP_NO_STATUS";}
            }
        }catch(Exception e){r.state=phase+(e instanceof SocketTimeoutException?"_TIMEOUT":"_FAIL");r.error=e.getClass().getSimpleName()+": "+String.valueOf(e.getMessage());}
        return r;
    }
}
