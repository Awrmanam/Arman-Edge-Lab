package site.arman.edgelab;

import java.net.*;
import java.util.*;

final class ProfileLinks {
    private ProfileLinks(){}
    static String variant(String raw,String ip,String sni)throws Exception{
        URI u=new URI(raw.trim());
        if(!ip.matches("[0-9a-fA-F:.]+")||(!ip.contains(".")&&!ip.contains(":")))throw new IllegalArgumentException("Invalid address");
        String name=Probe.domain(sni);
        List<String> q=new ArrayList<>();boolean replaced=false;
        if(u.getRawQuery()!=null)for(String part:u.getRawQuery().split("&")){
            String k=part.split("=",2)[0];
            if(URLDecoder.decode(k,"UTF-8").equals("sni")){if(replaced)throw new IllegalArgumentException("Duplicate SNI");q.add("sni="+URLEncoder.encode(name,"UTF-8"));replaced=true;}
            else q.add(part);
        }
        if(!replaced)q.add("sni="+URLEncoder.encode(name,"UTF-8"));
        return "vless://"+u.getRawUserInfo()+"@"+(ip.contains(":")?"["+ip+"]":ip)+":"+(u.getPort()<0?443:u.getPort())+"?"+String.join("&",q)+"#EdgeLab-"+URLEncoder.encode(name,"UTF-8");
    }
}
