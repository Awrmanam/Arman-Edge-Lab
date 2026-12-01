package site.arman.edgelab;
import java.net.*;
public class ProbeTest {
 public static void main(String[] args) throws Exception {
  Probe.Range r=new Probe.Range("151.101.0.0/16");
  assert r.contains(InetAddress.getByName("151.101.255.255"));
  assert !r.contains(InetAddress.getByName("151.102.0.0"));
  for(int i=0;i<32;i++) assert r.contains(InetAddress.getByName(r.sample(i,32)));
  Probe.Range v=new Probe.Range("2a04:4e40::/32");
  for(int i=0;i<32;i++) assert v.contains(InetAddress.getByName(v.sample(i,32)));
  assert Probe.domain("WWW.Example.org.").equals("www.example.org");
  try {Probe.domain("bad\r\nHost: example.org");throw new AssertionError();}catch(IllegalArgumentException expected){}
  assert Probe.version(Probe.PROFILES[0]).equals("TLSv1.2");
  assert Probe.version(Probe.PROFILES[3]).equals("TLSv1.3");
  System.out.println("PASS: IPv4/IPv6 CIDR, input validation, TLS profile selection");
 }
}
