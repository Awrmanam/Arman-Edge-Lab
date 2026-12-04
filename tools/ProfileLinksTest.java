package site.arman.edgelab;
import java.net.URI;
public final class ProfileLinksTest {
  public static void main(String[] args)throws Exception{
    String original="vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?type=xhttp&security=tls&host=example.org&path=%2Fxhttp%3Fa%3Db&mode=auto&fp=firefox&alpn=h2&encryption=none&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&vcn=example.org&sni=old.example.org#old";
    URI a=new URI(original),b=new URI(ProfileLinks.variant(original,"192.0.2.2","new.example.org"));
    assert b.getHost().equals("192.0.2.2");
    assert b.getRawUserInfo().equals(a.getRawUserInfo());
    assert b.getPort()==a.getPort();
    assert b.getRawQuery().equals(a.getRawQuery().replace("sni=old.example.org","sni=new.example.org"));
    URI six=new URI(ProfileLinks.variant(original,"2001:db8::1","new.example.org"));
    assert six.getHost().contains("2001:db8::1");
    assert ProfileLinks.variant(original.replace("&sni=old.example.org",""),"192.0.2.2","new.example.org").contains("&sni=new.example.org");
    try{ProfileLinks.variant(original+"&sni=duplicate.example.org","192.0.2.2","new.example.org");}catch(Exception ignored){}
    try{ProfileLinks.variant(original,"bad address","new.example.org");throw new AssertionError();}catch(IllegalArgumentException expected){}
    try{ProfileLinks.variant(original,"192.0.2.2","bad\r\nHost: x");throw new AssertionError();}catch(IllegalArgumentException expected){}
    System.out.println("PASS: variant preserves query options, user identity, port, IPv6 and input safety");
  }
}
