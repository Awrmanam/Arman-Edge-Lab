package site.arman.edgelab;

import android.app.Activity;
import android.content.*;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.InputType;
import android.text.method.PasswordTransformationMethod;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Native foreground discovery workspace. No credentials in preferences or history. */
public final class DiscoveryActivity extends Activity {
    private static final int BG=0xff101217,CARD=0xff1a1e26,FIELD=0xff13171e,INK=0xfff1f3f8,MUTED=0xffa4adbd,BLUE=0xffa8c7fa,GREEN=0xff83dbb2,AMBER=0xffefbd78,LINE=0xff303641;
    private LinearLayout content,resultList,advanced,notesBox,scanPage,resultsPage,settingsPage;
    private ScrollView scroll;
    private Button[] tabs;
    private Button reference,copyAll;
    private TextView linkStatus;
    private int page=0;
    private boolean resultsDirty=true;
    private EditText link,expected,roots,ips;
    private CheckBox online,pools,resume,onlyWorking;
    private Spinner profile;
    private TextView network,stage,summary,estimate,notes,historyLabel,statTests,statPass,statBest;
    private Button start,stop,copyBest,report,history,advancedToggle;
    private ProgressBar progress;
    private final AtomicBoolean cancelled=new AtomicBoolean();
    private final List<DiscoveryEngine.Row> rows=new ArrayList<>();
    private boolean running=false,historyMode=false;
    private String currentLink="",networkDescription="",lastSummary="";
    private static final int REPORT=71;
    int dp(float v){return Math.round(v*getResources().getDisplayMetrics().density);}
    private GradientDrawable shape(int color,int radius,boolean stroke){
        GradientDrawable d=new GradientDrawable();d.setColor(color);d.setCornerRadius(dp(radius));if(stroke)d.setStroke(dp(1),LINE);return d;
    }
    private LinearLayout column(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);return l;}
    private LinearLayout row(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.HORIZONTAL);l.setGravity(Gravity.CENTER_VERTICAL);return l;}
    private TextView text(String s,int size,int color,boolean bold){
        TextView t=new TextView(this);t.setText(s);t.setTextColor(color);t.setTextSize(size);t.setGravity(Gravity.START);if(bold)t.setTypeface(Typeface.DEFAULT,Typeface.BOLD);return t;
    }
    private void add(LinearLayout p,View v,int gap){LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.topMargin=dp(gap);p.addView(v,lp);}
    private LinearLayout card(LinearLayout p,String title,String desc){
        LinearLayout c=column();c.setPadding(dp(16),dp(15),dp(16),dp(15));c.setBackground(shape(CARD,19,true));
        add(p,c,12);
        if(!title.isEmpty())add(c,text(title,17,INK,true),0);
        if(!desc.isEmpty())add(c,text(desc,12,MUTED,false),5);
        return c;
    }
    private Button button(String s,boolean main){
        Button b=new Button(this);b.setText(s);b.setAllCaps(false);b.setTextSize(13);b.setTypeface(Typeface.DEFAULT,Typeface.BOLD);b.setTextColor(main?0xff072432:INK);
        b.setBackground(new android.graphics.drawable.RippleDrawable(ColorStateList.valueOf(0x33ffffff),shape(main?BLUE:0xff292f3b,14,false),null));b.setMinHeight(dp(43));b.setPadding(dp(12),dp(8),dp(12),dp(8));return b;
    }
    private void buttons(LinearLayout parent,Button... items){
        LinearLayout r=row();for(int i=0;i<items.length;i++){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(0,dp(46),1);if(i>0)p.leftMargin=dp(8);r.addView(items[i],p);}add(parent,r,9);
    }
    private EditText field(LinearLayout parent,String title,String hint,int lines,boolean secret){
        add(parent,text(title,12,MUTED,true),11);
        EditText e=new EditText(this);e.setTextColor(INK);e.setHintTextColor(0xff6d8297);e.setTextSize(14);e.setHint(hint);e.setGravity(Gravity.TOP|Gravity.START);
        e.setSingleLine(lines==1);e.setMinLines(lines);e.setMaxLines(lines+1);e.setPadding(dp(12),dp(12),dp(12),dp(12));e.setBackground(shape(FIELD,12,true));
        e.setTextDirection(View.TEXT_DIRECTION_LTR);e.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS|(lines>1?InputType.TYPE_TEXT_FLAG_MULTI_LINE:0));
        if(secret){e.setSaveEnabled(false);e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);e.setTypeface(Typeface.MONOSPACE);e.setTextSize(13);e.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);e.setTransformationMethod(null);}
        add(parent,e,6);return e;
    }
    private CheckBox checkbox(LinearLayout parent,String name,boolean checked){
        CheckBox c=new CheckBox(this);c.setText(name);c.setTextColor(INK);c.setTextSize(13);c.setButtonTintList(ColorStateList.valueOf(BLUE));c.setChecked(checked);add(parent,c,3);return c;
    }
    private void metric(LinearLayout p,String title,TextView value,int margin){
        LinearLayout v=column();v.setPadding(dp(10),dp(10),dp(10),dp(10));v.setBackground(shape(FIELD,12,false));add(v,text(title,11,MUTED,false),0);add(v,value,4);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,-2,1);lp.leftMargin=dp(margin);p.addView(v,lp);
    }
    private SharedPreferences prefs(){return getSharedPreferences("discovery_ui",MODE_PRIVATE);}
    @Override public void onCreate(Bundle b){
        super.onCreate(b);getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);getWindow().setStatusBarColor(BG);getWindow().setNavigationBarColor(BG);
        LinearLayout root=column();root.setBackgroundColor(BG);setContentView(root);
        if(android.os.Build.VERSION.SDK_INT>=30)root.setOnApplyWindowInsetsListener((v,insets)->{android.graphics.Insets a=insets.getInsets(WindowInsets.Type.systemBars());v.setPadding(a.left,a.top,a.right,a.bottom);return insets;});
        LinearLayout head=column();head.setPadding(dp(20),dp(14),dp(20),dp(10));
        LinearLayout header=row();TextView name=text("Arman Edge Lab",25,INK,true);header.addView(name,new LinearLayout.LayoutParams(0,-2,1));TextView tag=text("V9",12,BLUE,true);header.addView(tag);add(head,header,0);
        
        network=text(DiscoveryEngine.networkLabel(this),13,GREEN,true);add(head,network,8);add(root,head,0);
        scroll=new ScrollView(this);scroll.setFillViewport(true);content=column();content.setPadding(dp(16),0,dp(16),dp(22));scroll.addView(content);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        scanPage=column();resultsPage=column();settingsPage=column();add(content,scanPage,0);add(content,resultsPage,0);add(content,settingsPage,0);
        LinearLayout input=card(scanPage,"Configuration","");
        link=field(input,"VLESS link","vless://…",2,true);
        linkStatus=text("No configuration",12,MUTED,false);add(input,linkStatus,7);
        link.addTextChangedListener(new android.text.TextWatcher(){public void beforeTextChanged(CharSequence s,int start,int count,int after){}public void onTextChanged(CharSequence s,int start,int before,int count){validateLink();}public void afterTextChanged(android.text.Editable e){}});
        Button paste=button("Paste",false),show=button("Hide",false),clearLink=button("Clear",false);
        buttons(input,paste,show,clearLink);clearLink.setOnClickListener(v->{if(!running)link.setText("");});
        paste.setOnClickListener(v->{ClipboardManager c=(ClipboardManager)getSystemService(CLIPBOARD_SERVICE);if(c.hasPrimaryClip()&&c.getPrimaryClip()!=null&&c.getPrimaryClip().getItemCount()>0){CharSequence s=c.getPrimaryClip().getItemAt(0).coerceToText(this);if(s!=null)link.setText(s.toString().trim());}});
        show.setOnClickListener(v->{boolean hide=link.getTransformationMethod()==null;link.setTransformationMethod(hide?PasswordTransformationMethod.getInstance():null);show.setText(hide?"Show":"Hide");link.setSelection(link.length());});
        reference=button("Test this link",false);add(input,reference,10);reference.setOnClickListener(v->begin(true));
        LinearLayout setup=card(scanPage,"Scan mode","");
        
        profile=new Spinner(this);ArrayAdapter<String> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,new String[]{"Quick · 12","Balanced · 24","Deep · 60","Domain focus · 40"});a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);profile.setAdapter(a);profile.setSelection(Math.max(0,Math.min(3,prefs().getInt("profile",1))));profile.setBackground(shape(FIELD,12,true));profile.setPadding(dp(10),dp(8),dp(10),dp(8));add(setup,profile,5);
        estimate=text("",12,AMBER,false);add(setup,estimate,8);
        profile.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){public void onItemSelected(AdapterView<?> p,View v,int pos,long id){updateEstimate();}public void onNothingSelected(AdapterView<?> p){}});updateEstimate();
        advancedToggle=button("Scan settings",false);add(setup,advancedToggle,10);
        advanced=card(settingsPage,"Discovery settings","");
        expected=field(advanced,"Expected exit IP (optional)","e.g. 203.0.113.1",1,false);expected.setText(prefs().getString("expected",""));
        online=checkbox(advanced,"Live Tranco + Certificate Transparency",prefs().getBoolean("online",true));
        pools=checkbox(advanced,"Fastly DNS IP pools",prefs().getBoolean("pools",true));
        resume=checkbox(advanced,"Reuse recent results on same network",prefs().getBoolean("resume_v9",false));
        roots=field(advanced,"Extra root domains · optional","example.com",2,false);roots.setText(prefs().getString("roots",""));
        ips=field(advanced,"Extra Fastly IPs · optional","IPv4 / IPv6, one per line",2,false);ips.setText(prefs().getString("ips",""));
        advancedToggle.setOnClickListener(v->showPage(2));
        add(advanced,text("Use only authorized services. Certificate pins are never changed automatically.",12,MUTED,false),10);
        LinearLayout live=card(scanPage,"Live scan","");
        stage=text("Ready to scan",14,BLUE,true);add(live,stage,4);
        progress=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);progress.setProgressTintList(ColorStateList.valueOf(BLUE));progress.setProgressBackgroundTintList(ColorStateList.valueOf(LINE));add(live,progress,9);
        LinearLayout metrics=row();statTests=text("0",24,INK,true);statPass=text("0",24,GREEN,true);statBest=text("—",20,INK,true);metric(metrics,"Tested",statTests,0);metric(metrics,"Passed",statPass,8);metric(metrics,"Best response",statBest,8);add(live,metrics,12);
        summary=text("",12,MUTED,false);add(live,summary,9);
        notesBox=column();notes=text("",12,MUTED,false);notes.setTextIsSelectable(true);add(notesBox,notes,0);notesBox.setVisibility(View.GONE);add(live,notesBox,6);
        Button detail=button("Show run log",false);add(live,detail,8);detail.setOnClickListener(v->{boolean on=notesBox.getVisibility()!=View.VISIBLE;notesBox.setVisibility(on?View.VISIBLE:View.GONE);detail.setText(on?"Hide run log":"Show run log");});
        LinearLayout result=card(resultsPage,"Results","");
        historyLabel=text("Current scan",12,MUTED,false);add(result,historyLabel,6);onlyWorking=checkbox(result,"Working only",false);
        copyBest=button("Copy best",true);report=button("CSV",false);copyAll=button("Copy all",false);copyBest.setEnabled(false);report.setEnabled(false);copyAll.setEnabled(false);buttons(result,copyBest,copyAll,report);copyAll.setOnClickListener(v->copyAll());
        history=button("History",false);Button clear=button("Clear history",false);buttons(result,history,clear);
        history.setOnClickListener(v->showHistory());clear.setOnClickListener(v->{if(running)return;new android.app.AlertDialog.Builder(this).setTitle("Clear measurements?").setMessage("Deletes locally saved results, not your configuration or domain cache.").setNegativeButton("Cancel",null).setPositiveButton("Delete",(d,w)->{try(DiscoveryEngine.Store store=new DiscoveryEngine.Store(this)){store.clear();}rows.clear();currentLink="";render();}).show();});
        resultList=column();add(result,resultList,7);
        onlyWorking.setOnCheckedChangeListener((v,checked)->render());
        copyBest.setOnClickListener(v->{for(DiscoveryEngine.Row r:sorted())if(r.passed()){copy(r);return;}});
        report.setOnClickListener(v->{Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/csv").putExtra(Intent.EXTRA_TITLE,"Arman-Edge-Lab-results.csv");startActivityForResult(i,REPORT);});
        LinearLayout misc=card(settingsPage,"Tools","");
        Button legacy=button("Advanced diagnostics",false);add(misc,legacy,8);legacy.setOnClickListener(v->{if(!running)startActivity(new Intent(this,MainActivity.class));});
        LinearLayout foot=column();foot.setPadding(dp(16),dp(8),dp(16),dp(12));foot.setBackgroundColor(BG);
        start=button("Start scan",true);stop=button("Stop",false);stop.setEnabled(false);buttons(foot,start,stop);
        tabs=new Button[]{button("Scan",true),button("Results",false),button("Settings",false)};buttons(foot,tabs);for(int i=0;i<tabs.length;i++){final int index=i;tabs[i].setOnClickListener(v->showPage(index));}add(root,foot,0);
        start.setOnClickListener(v->begin(false));stop.setOnClickListener(v->{cancelled.set(true);stage.setText("Stopping after current operation…");});
        showPage(0);validateLink();render();
    }
    private void showPage(int n){page=n;scanPage.setVisibility(n==0?View.VISIBLE:View.GONE);resultsPage.setVisibility(n==1?View.VISIBLE:View.GONE);settingsPage.setVisibility(n==2?View.VISIBLE:View.GONE);for(int i=0;i<tabs.length;i++){tabs[i].setTextColor(i==n?0xff15243b:INK);tabs[i].setBackground(shape(i==n?BLUE:0xff292f3b,14,false));}scroll.scrollTo(0,0);if(n==1)render();}
    private void validateLink(){if(linkStatus==null)return;String raw=link.getText().toString().trim();if(raw.isEmpty()){linkStatus.setText("No configuration");linkStatus.setTextColor(MUTED);return;}try{RealCheck.Reference ref=RealCheck.parseReference(raw);linkStatus.setText("Ready · "+ref.address+":"+ref.port);linkStatus.setTextColor(GREEN);}catch(Exception ex){linkStatus.setText("Unsupported or invalid link");linkStatus.setTextColor(AMBER);}}
    private void updateEstimate(){if(estimate==null)return;int n=profile.getSelectedItemPosition();estimate.setText(n==0?"~7 MiB + overhead":n==2?"~366 MiB + overhead":n==3?"~62 MiB + overhead":"~38 MiB + overhead");}
    @Override protected void onResume(){super.onResume();if(network!=null)network.setText(DiscoveryEngine.networkLabel(this));}
    @Override protected void onStop(){super.onStop();if(running)cancelled.set(true);}
    @Override protected void onDestroy(){cancelled.set(true);super.onDestroy();}
    private void begin(boolean referenceOnly){
        if(running)return;DiscoveryEngine.Options o=new DiscoveryEngine.Options();o.link=link.getText().toString().trim();o.expected=expected.getText().toString().trim();o.roots=roots.getText().toString();o.ips=ips.getText().toString();
        try{RealCheck.parseReference(o.link);}catch(Exception e){toast("Invalid or unsupported VLESS/XHTTP link. Use a known reference link.");return;}
        networkDescription=DiscoveryEngine.networkLabel(this);network.setText(networkDescription);
        if(networkDescription.equals("Offline")||networkDescription.equals("VPN active")){toast("Disable other VPNs and connect to the target network.");return;}
        int p=profile.getSelectedItemPosition();if(p==0){o.maxIps=8;o.maxSnis=24;o.maxTests=12;o.rounds=1;}else if(p==2){o.maxIps=24;o.maxSnis=96;o.maxTests=60;o.bytes=1048576;}else if(p==3){o.maxIps=1;o.maxSnis=96;o.maxTests=40;}
        o.online=online.isChecked();o.pools=pools.isChecked();o.resume=resume.isChecked();o.referenceOnly=referenceOnly;if(referenceOnly){o.rounds=3;o.bytes=262144;}
        prefs().edit().putString("expected",o.expected).putString("roots",o.roots).putString("ips",o.ips).putInt("profile",p).putBoolean("online",o.online).putBoolean("pools",o.pools).putBoolean("resume_v9",o.resume).apply();
        ((android.view.inputmethod.InputMethodManager)getSystemService(INPUT_METHOD_SERVICE)).hideSoftInputFromWindow(link.getWindowToken(),0);link.clearFocus();showPage(0);rows.clear();historyMode=false;historyLabel.setText("Current scan · "+networkDescription);currentLink=o.link;lastSummary="";notes.setText("");cancelled.set(false);running=true;link.setEnabled(false);reference.setEnabled(false);start.setEnabled(false);stop.setEnabled(true);history.setEnabled(false);copyBest.setEnabled(false);report.setEnabled(false);progress.setProgress(0);stage.setText("Starting Xray…");render();
        new Thread(()->{
            DiscoveryEngine e=new DiscoveryEngine(this,cancelled,new DiscoveryEngine.Listener(){
                public void progress(String s,int d,int n){runOnUiThread(()->{if(isDestroyed())return;stage.setText(s+"  •  "+d+"/"+n);progress.setMax(Math.max(1,n));progress.setProgress(d);});}
                public void note(String s){runOnUiThread(()->{if(isDestroyed())return;String old=notes.getText().toString();if(old.length()>9000)old=old.substring(old.length()-6000);notes.setText(old+s+"\n");});}
                public void row(DiscoveryEngine.Row r){runOnUiThread(()->{if(isDestroyed())return;rows.add(r);render();});}
            });
            DiscoveryEngine.Result result=e.run(o);
            runOnUiThread(()->{if(isDestroyed())return;running=false;link.setEnabled(true);reference.setEnabled(true);start.setEnabled(true);stop.setEnabled(false);history.setEnabled(true);lastSummary=result.tested+" fresh • "+result.cached+" cached • "+result.success+" passed";
                stage.setText(result.cancelled?"Stopped":!result.error.isEmpty()?"Check log":"Complete");summary.setText(lastSummary+(result.error.isEmpty()?"":"\n"+result.error));render();if(!rows.isEmpty()&&page==0)showPage(1);});
        },"edge-discovery").start();
    }
    private List<DiscoveryEngine.Row> sorted(){
        List<DiscoveryEngine.Row> out=new ArrayList<>(rows);out.sort(Comparator.comparing((DiscoveryEngine.Row r)->!r.passed()).thenComparingLong(r->r.delay>0?r.delay:Long.MAX_VALUE).thenComparing((DiscoveryEngine.Row r)->-r.down));return out;
    }
    private void render(){
        if(resultList==null)return;List<DiscoveryEngine.Row> out=sorted();int good=0;long best=Long.MAX_VALUE;int fresh=0;for(DiscoveryEngine.Row r:out){if(r.passed()){good++;if(r.delay>0)best=Math.min(best,r.delay);}if(!r.cached)fresh++;}
        statTests.setText(Integer.toString(fresh));statPass.setText(Integer.toString(good));statBest.setText(best==Long.MAX_VALUE?"—":best+" ms");
        copyBest.setEnabled(!running&&!historyMode&&!currentLink.isEmpty()&&good>0);copyAll.setEnabled(copyBest.isEnabled());report.setEnabled(!running&&!rows.isEmpty());tabs[1].setText("Results"+(good>0?" ("+good+")":""));if(page!=1){resultsDirty=true;return;}resultsDirty=false;resultList.removeAllViews();
        int shown=0;for(DiscoveryEngine.Row r:out){if(onlyWorking.isChecked()&&!r.passed())continue;if(shown++>=120)break;
            LinearLayout c=column();c.setPadding(dp(13),dp(12),dp(13),dp(12));c.setBackground(shape(FIELD,13,true));
            LinearLayout top=row();TextView n=text(r.sni,14,INK,true);n.setTextDirection(View.TEXT_DIRECTION_LTR);top.addView(n,new LinearLayout.LayoutParams(0,-2,1));TextView st=text(r.state,11,r.passed()?GREEN:AMBER,true);top.addView(st);add(c,top,0);
            add(c,text(r.address+"  ·  "+r.ok+"/"+r.rounds+" rounds"+(r.cached?"  ·  cached":""),12,MUTED,false),5);
            if(r.ok>0)add(c,text(String.format(Locale.US,"%d ms    ↓ %.1f    ↑ %.1f Mbps",r.delay,r.down,r.up),14,INK,true),7);
            if(!r.exits.isEmpty())add(c,text("Exit: "+r.exits,11,MUTED,false),4);
            if(historyMode)add(c,text(r.network,11,MUTED,false),4);
            if(!r.error.isEmpty()){TextView issue=text(r.error,11,AMBER,false);issue.setMaxLines(2);issue.setOnClickListener(v->new android.app.AlertDialog.Builder(this).setTitle("Test details").setMessage(r.error).setPositiveButton("OK",null).show());add(c,issue,4);}
            if(r.passed()&&!historyMode&&!currentLink.isEmpty()){Button cp=button("Copy VLESS",false);cp.setOnClickListener(v->copy(r));add(c,cp,8);}
            add(resultList,c,8);
        }
        if(shown==0)add(resultList,text(rows.isEmpty()?"No measurements yet":"No working results yet. Turn off the filter to see failures.",13,MUTED,false),10);
    }
    private void showHistory(){
        if(running)return;try(DiscoveryEngine.Store s=new DiscoveryEngine.Store(this)){rows.clear();rows.addAll(s.recent(100));historyMode=true;currentLink="";historyLabel.setText("Previous measurements · different networks may be mixed");summary.setText("Saved evidence, not a live connectivity guarantee.");render();}catch(Exception e){toast("Could not read history");}
    }
    private void copyAll(){if(running||historyMode||currentLink.isEmpty())return;try{Set<String> values=new LinkedHashSet<>();for(DiscoveryEngine.Row r:sorted())if(r.passed())values.add(r.source.equals("Original")?currentLink:DiscoveryEngine.variant(currentLink,r.address,r.sni));if(!values.isEmpty())putClipboard(String.join("\n",values),values.size()+" links copied");}catch(Exception e){toast("Could not copy links");}}
    private void putClipboard(String value,String message){ClipboardManager c=(ClipboardManager)getSystemService(CLIPBOARD_SERVICE);ClipData clip=ClipData.newPlainText("VLESS configuration",value);if(android.os.Build.VERSION.SDK_INT>=33){android.os.PersistableBundle b=new android.os.PersistableBundle();b.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE,true);clip.getDescription().setExtras(b);}c.setPrimaryClip(clip);toast(message);}
    private void copy(DiscoveryEngine.Row r){
        if(!r.passed()||currentLink.isEmpty()||historyMode)return;
        try{String value=r.source.equals("Original")?currentLink:DiscoveryEngine.variant(currentLink,r.address,r.sni);
            putClipboard(value,"Link copied");
        }catch(Exception e){toast("Could not build link");}
    }
    private void toast(String msg){Toast.makeText(this,msg,Toast.LENGTH_SHORT).show();}
    private static String csv(String s){return "\""+(s==null?"":s.replace("\"","\"\""))+"\"";}
    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data){
        super.onActivityResult(requestCode,resultCode,data);if(requestCode!=REPORT||resultCode!=RESULT_OK||data==null||data.getData()==null)return;
        try(OutputStream out=getContentResolver().openOutputStream(data.getData());PrintWriter w=new PrintWriter(new OutputStreamWriter(out,StandardCharsets.UTF_8))){
            w.println("address,sni,source,network,state,rounds_ok,rounds,avg_ms,down_mbps,up_mbps,exit_ips,cached,timestamp_ms,error");
            for(DiscoveryEngine.Row r:sorted())w.println(csv(r.address)+","+csv(r.sni)+","+csv(r.source)+","+csv(r.network)+","+csv(r.state)+","+r.ok+","+r.rounds+","+r.delay+","+String.format(Locale.US,"%.3f,%.3f",r.down,r.up)+","+csv(r.exits)+","+r.cached+","+r.time+","+csv(r.error));toast("Report exported · no UUID or VLESS link");
        }catch(Exception e){toast("Export failed");}
    }
}
