package org.strongswan.android.rookstride;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject;
import org.junit.Test;
import static org.junit.Assert.*;
public class ServerActionExceptionTest {
 @Test public void expiredSshPasswordExplainsHowToFinishTheFirstLogin(){
  Ssh.CommandRejected expired=Ssh.CommandRejected.fromStderr("WARNING: Your password has expired.\r\nPassword change required but no TTY available.");
  assertTrue(expired instanceof Ssh.PasswordExpired);
  assertEquals("Checking the new exit server failed. The SSH password has expired. Change it before continuing.",
   expired.at("Checking the new exit server failed").getMessage());
 }
 @Test public void forcedPasswordDialogueSendsOnlyTheExpectedPasswordLines()throws Exception{
  ByteArrayOutputStream sent=new ByteArrayOutputStream();
  assertTrue(Ssh.passwordDialogue(passwordPrompts("You are required to change your password immediately (administrator enforced).\r\n"
    +"Documentation: https://example.test/\r\nChanging password for root.\r\nCurrent password: \r\nNew password: \r\nRetype new password: "),
    sent,()->true,"old-fixture","new-fixture-12"));
  assertEquals("old-fixture\nnew-fixture-12\nnew-fixture-12\n",sent.toString("UTF-8"));
 }
 @Test public void unrelatedOrUnexpectedPromptsReceiveNoPassword()throws Exception{
  for(String prompts:new String[]{"New password: ","WARNING: Your password has expired.\nLogin token: "}){
   ByteArrayOutputStream sent=new ByteArrayOutputStream();
   assertFalse(Ssh.passwordDialogue(passwordPrompts(prompts),sent,()->true,"old-fixture","new-fixture-12"));
   assertEquals(0,sent.size());
  }
 }
 @Test public void interruptedPasswordChangeDoesNotResendPassword()throws Exception{
  ByteArrayOutputStream sent=new ByteArrayOutputStream();
  assertTrue(Ssh.passwordDialogue(passwordPrompts("WARNING: Your password has expired.\nNew password: \nNew password: "),
    sent,()->true,"old-fixture","new-fixture-12"));
  assertEquals("new-fixture-12\n",sent.toString("UTF-8"));
 }
 private static ByteArrayInputStream passwordPrompts(String text){return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));}
 @Test public void replacementReportsSudoDenialWithTheStageAndNoRemoteText()throws Exception{
  String stderr="sudo: User fixture-user is not allowed to execute fixture-command as root on fixture-host.";
  Ssh.CommandRejected denial=Ssh.CommandRejected.fromStderr(stderr);
  try{
   LifecycleController.replacementCommand("Checking the new exit server failed",()->{throw denial;});
   fail("The rejected server command must stop replacement");
  }catch(Ssh.CommandRejected failure){
   assertEquals("Checking the new exit server failed. The SSH account needs root or passwordless sudo for this action.",failure.getMessage());
  }
 }
 @Test public void missingPythonAndBrokenHelperAreDistinctFromSudoDenial(){
  assertEquals("Python 3 could not be found on this server.",Ssh.CommandRejected.fromStderr("sh: 1: python3: not found").getMessage());
  assertEquals("The server could not load a component needed by the Rookstride helper.",
   Ssh.CommandRejected.fromStderr("Traceback (most recent call last):\nModuleNotFoundError: No module named 'fixture-module'").getMessage());
 }
 @Test public void unknownStderrDoesNotGuessSudoDenialOrExposeServerText(){
  assertEquals("The server command failed before returning a result.",
   Ssh.CommandRejected.fromStderr("fixture-password and log ending with sudo access").getMessage());
 }
 @Test public void replacementDoesNotRewriteTrustFailures()throws Exception{
  Ssh.HostTrust changed=new Ssh.HostTrust("SHA256:"+"A".repeat(43),true);
  try{
   LifecycleController.replacementCommand("Checking the new exit server failed",()->{throw changed;});
   fail("A changed host key must prevent replacement");
  }catch(Ssh.HostTrust failure){assertSame(changed,failure);}
 }
 @Test public void exactHelperPreflightHasSafeActionableCategory()throws Exception{
  String error="This Double VPN uses another installer version. Review its update before changing users or services.";
  try{Ssh.response(new JSONObject().put("ok",false).put("error",error).toString());fail();}catch(Ssh.ServerActionException value){assertEquals("pair_helper_update_required",value.code);assertTrue(value.rejectedBeforeMutation);assertTrue(value.safeDetail.contains("No account was created"));}
 }
 @Test public void otherRemoteFailuresDoNotPromiseNoMutationOrDisclosePayload(){
  Ssh.ServerActionException value=new Ssh.ServerActionException("worker failed after password=secret-fixture");assertFalse(value.rejectedBeforeMutation);assertEquals("server_action_failed",value.code);assertFalse(value.safeDetail.contains("secret-fixture"));assertTrue(value.safeDetail.contains("Check its current users"));
 }
}
