package org.strongswan.android.rookstride;
import java.io.*;import org.json.*;
/** Lifecycle sidecar. Existing pair recipes and user/profile material are immutable. */
public final class LifecycleController {
 private LifecycleController(){}
 private static JSONObject call(Ssh ssh,PairController.Bundle bundle,JSONObject request)throws Exception{try(InputStream in=bundle.open()){return ssh.lifecycle(in,request);}}

 interface ReplacementCommand { JSONObject run() throws Exception; }
 interface IndependentBootCheck { boolean check() throws Exception; }
 static JSONObject replacementCommand(String context,ReplacementCommand command)throws Exception{
  try{return command.run();}catch(Ssh.CommandRejected failure){throw failure.at(context);}
 }

 static JSONObject retainedInventory(Ssh ssh,Gateway pair,String role,PairController.Bundle bundle)throws Exception{
  JSONObject info=replacementCommand("Checking Double VPN ownership on the retained "+role+" server failed",
    ()->call(ssh,bundle,new JSONObject().put("action","inspect")));
  JSONObject plan=info.optJSONObject("plan");
  if(!info.optBoolean("recognized")||info.optBoolean("read_only")||!info.optString("role").equals(role)
     ||!info.optString("deployment").equals(pair.get("pairId"))||info.optInt("revision")<1||plan==null
     ||!plan.optString("entry_protocol").equals(pair.get("pairEntryProtocol"))
     ||!plan.optString("exit_protocol").equals(pair.get("pairExitProtocol")))
   throw new IOException("The surviving server did not verify as an owned "+role+" of this Double VPN");
  return info;
 }
 public static JSONObject checkReplacement(Gateway pair,Gateway candidate,boolean replacingEntry,
        PairController.Bundle bundle,PairController.Progress progress)throws Exception{
  String role=replacingEntry?"exit":"entry";
  Gateway retained=replacingEntry?pair.exit:pair,retired=replacingEntry?pair:pair.exit;
  progress.update("Checking the surviving "+role+" server");
  try(Ssh survivor=PairSsh.connectNode(retained,null,progress)){
   retainedInventory(survivor,pair,role,bundle);
   try(Ssh incoming=PairSsh.connectNode(candidate,retained,progress)){
    return replacementProbe(survivor,retired,incoming,replacingEntry);
   }
  }
 }
 public static JSONObject checkNewServer(Ssh incoming,boolean replacingEntry)throws Exception{
  String role=replacingEntry?"entry":"exit";
  JSONObject next=replacementCommand("Checking the new "+role+" server failed",incoming::replacementProbe);
  if(!next.optString("machine").matches("[a-f0-9]{64}"))
   throw new IOException("The new "+role+" server identity could not be verified");
  return next;
 }
 static JSONObject replacementProbe(Ssh retained,Gateway retired,Ssh incoming,boolean replacingEntry)throws Exception{
  String role=replacingEntry?"exit":"entry";
  String survivor=replacementCommand("Checking the retained "+role+" server identity failed",retained::replacementProbe).optString("machine");
  JSONObject next=checkNewServer(incoming,replacingEntry);
  requireSeparateReplacement(survivor,retired.get("machine"),next.getString("machine"),replacingEntry,
    ()->retained.separatelyBootedFrom(incoming));
  UbuntuCompatibility.require(next,true);
  return next;
 }
 static void requireSeparateReplacement(String survivor,String previous,String replacement,boolean replacingEntry,
     IndependentBootCheck independentlyBooted)throws Exception{
  String retainedRole=replacingEntry?"exit":"entry";
  String retiringRole=replacingEntry?"entry":"exit";
  if(!survivor.matches("[a-f0-9]{64}"))
   throw new IOException("The "+retainedRole+" server that will stay in use did not report a valid machine identity.");
  if(replacement.equals(previous))
   throw new IOException("The replacement reports the same machine identity as the previous "+retiringRole+" server. Check whether it is the same VPS or was provisioned from a copy of it.");
  if(replacement.equals(survivor)&&(replacingEntry||!independentlyBooted.check()))
   throw new IOException("The replacement reports the same machine identity as the "+retainedRole+" server that will stay in use. Rookstride could not verify two separate VPSs.");
 }
 public static JSONObject inspect(Gateway pair,PairController.Bundle bundle,PairController.Progress progress)throws Exception{
  try(PairSsh sessions=PairSsh.connect(pair,progress)){
   JSONObject a=call(sessions.entry,bundle,new JSONObject().put("action","inspect")),b=call(sessions.exit,bundle,new JSONObject().put("action","inspect"));
   if(!a.optBoolean("recognized")||!b.optBoolean("recognized")||!a.optString("deployment").equals(b.optString("deployment"))||!a.optString("role").equals("entry")||!b.optString("role").equals("exit"))throw new IOException("The pinned servers do not describe the same owned Double VPN");
   JSONObject ap=a.getJSONObject("plan"),bp=b.getJSONObject("plan");
   if(!ap.optString("server").equals(bp.optString("server"))||!a.optString("exit_host").equals(bp.optString("exit_host")))throw new IOException("The pair members disagree about their current topology; inspect the recorded migration");
   JSONObject probes=new JSONObject().put("entry",sessions.entry.probe()).put("exit",sessions.exit.probe());
   String entryMachine=probes.getJSONObject("entry").optString("machine"),exitMachine=probes.getJSONObject("exit").optString("machine");
   if(!entryMachine.matches("[a-f0-9]{64}")||!exitMachine.matches("[a-f0-9]{64}")||
      entryMachine.equals(exitMachine)&&!sessions.entry.separatelyBootedFrom(sessions.exit))
    throw new IOException("The pair must contain two independently identified servers");
   return new JSONObject().put("deployment",a.getString("deployment")).put("revision",a.getInt("revision")).put("entry",a).put("exit",b).put("probes",probes).put("read_only",a.optBoolean("read_only")||b.optBoolean("read_only"));
  }
 }
 public static JSONObject adopt(Gateway entry,Gateway exit,PairController.Bundle bundle,PairController.Progress progress,OsReinstall.Saved saved)throws Exception{
  Gateway checked=new Gateway(new JSONObject(entry.persisted().toString()));checked.sshPassword=entry.sshPassword;checked.privateKey=entry.privateKey;checked.exit=exit;
  JSONObject inventory=inspect(checked,bundle,progress),plan=inventory.getJSONObject("entry").getJSONObject("plan");
  entry.exit=exit;entry.set("pairId",inventory.getString("deployment"));entry.set("pairEngine",plan.optString("engine"));entry.set("pairEntryProtocol",plan.optString("entry_protocol","ikev2"));entry.set("pairExitProtocol",plan.optString("exit_protocol","awg"));entry.set("vpnServer",plan.getString("server"));entry.set("exitEndpoint",inventory.getJSONObject("entry").getString("exit_host"));entry.data.put("vpnPort",plan.getInt("vpn_port")).put("tunnelPort",plan.getInt("tunnel_port")).put("deploymentInventory",inventory).put("deploymentRevision",inventory.getInt("revision")).put("pairReady",inventory.getJSONObject("entry").optBoolean("active"));entry.set("protocol",entry.get("pairEntryProtocol"));entry.set("mode","pair");saved.save();return inventory;
 }
 public static JSONObject replaceExit(Gateway pair,Gateway candidate,PairController.Bundle bundle,PairController.Progress progress,OsReinstall.Saved saved)throws Exception{
  if(!pair.isPair()||!PairController.modern(pair))throw new IOException("Use an owned native Double VPN for exit replacement");
  if(candidate.get("fingerprint").isEmpty())throw new IOException("Verify and pin the replacement server before reviewing migration");
  if(pair.data.has("entryMigration"))throw new IOException("Finish the recorded entry replacement first");
  JSONObject operation=pair.data.optJSONObject("lifecycleOperation");
  if(PairNodes.same(pair,candidate)||operation==null&&PairNodes.same(pair.exit,candidate))throw new IOException("The replacement must be a distinct server");
  if(operation!=null){
   requireRecordedCandidate(operation,candidate);
   if(operation.optJSONObject("request")!=null)return resumeReplacement(pair,candidate,operation,bundle,progress,saved);
  }
  Gateway draft=new Gateway(new JSONObject(pair.persisted().toString()));draft.sshPassword=pair.sshPassword;draft.privateKey=pair.privateKey;draft.exit=candidate;draft.set("exitEndpoint",candidate.get("host"));draft.set("sshRoute","auto");
  progress.stage(0,"Checking the surviving entry and the new exit");
  try(PairSsh replacement=PairSsh.replacement(pair,candidate,false,progress)){
   Ssh fresh=replacement.exit;
   JSONObject inventory=retainedInventory(replacement.entry,pair,"entry",bundle);
   JSONObject probe=replacementProbe(replacement.entry,operation==null?pair.exit:new Gateway(operation.getJSONObject("previous")),fresh,false);
   candidate.set("machine",probe.getString("machine"));
   if(operation==null){
    operation=new JSONObject().put("operation",PairController.newId()).put("deployment",pair.get("pairId")).put("expected_revision",inventory.getInt("revision")).put("candidate",LifecycleSnapshots.copy(candidate)).put("previous",LifecycleSnapshots.copy(pair.exit)).put("previous_endpoint",pair.get("exitEndpoint")).put("state","preparing");
    pair.data.put("lifecycleOperation",operation);saved.save();
   }else if(operation.getInt("expected_revision")!=inventory.getInt("revision"))throw new IOException("The surviving entry changed since replacement was reviewed");
   JSONObject preflight=PairController.request(draft,"exit").put("command","preflight");
   replacementCommand("Checking installer requirements on the new exit server failed",()->{
    try(InputStream in=bundle.open()){return fresh.pairStart(in,preflight);}
   });
   progress.stage(1,"Preparing the replacement exit without changing entry users");
   replacementCommand("Preparing the VPN on the new exit server failed",()->{
    PairController.step(fresh,candidate,PairController.bootstrapRequest(draft,"exit"),probe.optBoolean("pair_helper"),bundle,progress,true);
    return PairController.step(fresh,candidate,PairController.request(draft,"exit").put("action","configure"),true,bundle,progress,true);
   });
   JSONObject policy=new JSONObject().put("level","standard").put("enabled",true);
   replacementCommand("Setting up DNS filtering on the new exit server failed",()->{
    try(InputStream in=bundle.open()){return fresh.recovery(in,new JSONObject().put("action","apply-filter-policy").put("policy",policy).put("confirmation","PRESERVE REVIEWED FILTERING"));}
   });
   // Each retained migration needs its own client identity. Reusing the exit's
   // initial AWG peer makes independent bridges overwrite each other's endpoint.
   JSONObject bridge=new JSONObject().put("action","entry-bridge").put("deployment",pair.get("pairId")).put("operation",operation.getString("operation"));
   JSONObject material=replacementCommand("Preparing the connection on the new exit server failed",()->{
    try(InputStream in=bundle.open()){return fresh.recovery(in,bridge);}
   });
   JSONObject overview=replacementCommand("Checking the new exit server's public address failed",
     ()->fresh.pair(new JSONObject().put("command","overview").put("pair",pair.get("pairId"))));
   JSONObject request=new JSONObject().put("action","prepare-exit").put("operation",operation.getString("operation")).put("deployment",pair.get("pairId")).put("expected_revision",operation.getInt("expected_revision")).put("exit_host",candidate.get("host")).put("tunnel_port",PairController.request(draft,"exit").getInt("tunnel_port")).put("transport",material).put("filter_policy",policy).put("expected_exit_ip",overview.getString("exit_ip")).put("confirmation","REPLACE EXIT AND KEEP ENTRY USERS");
   operation.put("request",request);saved.save();
  }
  return resumeReplacement(pair,candidate,operation,bundle,progress,saved);
 }
 static void requireRecordedCandidate(JSONObject operation,Gateway candidate)throws Exception{
  Gateway recorded=new Gateway(operation.getJSONObject("candidate"));
  if(!recorded.get("host").equalsIgnoreCase(candidate.get("host"))||recorded.port()!=candidate.port()
     ||!recorded.get("admin").equals(candidate.get("admin"))||!recorded.get("fingerprint").equals(candidate.get("fingerprint")))
   throw new IOException("Resume the recorded replacement before choosing another server");
 }
 private static JSONObject resumeReplacement(Gateway pair,Gateway candidate,JSONObject operation,PairController.Bundle bundle,PairController.Progress progress,OsReinstall.Saved saved)throws Exception{
  try(Ssh entry=PairSsh.connectNode(pair,candidate,progress)){
   replacementCommand("Preparing the route on the retained entry server failed",
     ()->call(entry,bundle,operation.getJSONObject("request")));
   JSONObject result=null;
   for(String action:new String[]{"stage","cutover"}){
    boolean staging=action.equals("stage");
    progress.stage(staging?2:3,staging?"Testing isolated replacement routing and DNS":"Switching the guarded route; entry profiles remain unchanged");
    String context=staging?"Testing routing and DNS on the retained entry server failed":"Switching the route on the retained entry server failed";
    result=replacementCommand(context,()->call(entry,bundle,new JSONObject().put("action",action)
      .put("deployment",pair.get("pairId")).put("operation",operation.getString("operation"))));
    operation.put("state",result.getString("state"));saved.save();
   }
   pair.exit=candidate;pair.set("exitEndpoint",candidate.get("host"));pair.set("sshRoute","auto");pair.set("resolvedSshRoute","");pair.configureRelay();pair.data.put("deploymentRevision",operation.getInt("expected_revision")+1);saved.save();return result;
  }
 }
 public static JSONObject finishExit(Gateway pair,boolean rollback,PairController.Bundle bundle,PairController.Progress progress,OsReinstall.Saved saved)throws Exception{
  return finishExit(pair,rollback,null,bundle,progress,saved);
 }
 public static JSONObject finishExit(Gateway pair,boolean rollback,Gateway previousAccess,PairController.Bundle bundle,PairController.Progress progress,OsReinstall.Saved saved)throws Exception{
  JSONObject operation=pair.data.optJSONObject("lifecycleOperation");if(operation==null)throw new IOException("No recorded replacement");
  Gateway previous=rollback?new Gateway(operation.getJSONObject("previous")):null;
  String previousIp=operation.optString("previous_exit_ip");
  if(rollback&&previousIp.isEmpty()){
   if(previousAccess!=null){previous.sshPassword=previousAccess.sshPassword;previous.privateKey=previousAccess.privateKey;}
   try(Ssh retired=PairSsh.connectNode(previous,pair,progress)){
    retainedInventory(retired,pair,"exit",bundle);
    previousIp=retired.pair(new JSONObject().put("command","overview").put("pair",pair.get("pairId"))).getString("exit_ip");
   }
  }
  try(Ssh ssh=PairSsh.connectNode(pair,rollback?previous:pair.exit,progress)){
   JSONObject req=new JSONObject().put("action",rollback?"rollback":"accept").put("deployment",pair.get("pairId")).put("operation",operation.getString("operation"));
   if(rollback)req.put("previous_exit_ip",previousIp);else req.put("confirmation","CLIENT TRAFFIC VERIFIED");
   JSONObject result=call(ssh,bundle,req);operation.put("state",result.getString("state"));
   if(rollback){pair.exit=previous;pair.set("exitEndpoint",operation.optString("previous_endpoint"));pair.data.put("deploymentRevision",operation.getInt("expected_revision"));pair.set("resolvedSshRoute","");pair.configureRelay();}
   pair.data.put("lastLifecycleOperation",operation);pair.data.remove("lifecycleOperation");saved.save();return result;
  }
 }
}
