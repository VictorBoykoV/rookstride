package org.strongswan.android.rookstride;

import com.jcraft.jsch.SocketFactory;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.Test;
import static org.junit.Assert.*;

public class PairOfflineReplacementTest {
    @Test public void exitRecoveryChecksEntryEvenWhenItsSavedRelayWasTheRetiredExit() throws Exception {
        assertOnlySurvivorReached(false);
    }

    @Test public void entryRecoveryChecksExitEvenWhenItsSavedRelayWasTheRetiredEntry() throws Exception {
        assertOnlySurvivorReached(true);
    }

    @Test public void replacementIdentifiesWhetherItMatchesTheRetainedOrPreviousServer() throws Exception {
        String entry="a".repeat(64),exit="b".repeat(64),replacement="c".repeat(64);
        for(boolean replacingEntry:new boolean[]{false,true}){
            String survivor=replacingEntry?exit:entry,previous=replacingEntry?entry:exit;
            String retainedRole=replacingEntry?"exit":"entry",retiringRole=replacingEntry?"entry":"exit";
            assertTrue(assertThrows(IOException.class,()->LifecycleController.requireSeparateReplacement(
                "",previous,replacement,replacingEntry,()->false)).getMessage().contains(retainedRole+" server that will stay in use"));
            assertTrue(assertThrows(IOException.class,()->LifecycleController.requireSeparateReplacement(
                survivor,previous,survivor,replacingEntry,()->false)).getMessage().contains("same machine identity as the "+retainedRole+" server that will stay in use"));
            assertTrue(assertThrows(IOException.class,()->LifecycleController.requireSeparateReplacement(
                survivor,previous,previous,replacingEntry,()->true)).getMessage().contains("same machine identity as the previous "+retiringRole+" server"));
            LifecycleController.requireSeparateReplacement(survivor,previous,replacement,replacingEntry,
                ()->{throw new AssertionError("A distinct machine ID needs no boot check");});
            LifecycleController.requireSeparateReplacement(survivor,"",replacement,replacingEntry,()->false);
        }
    }

    @Test public void copiedLinuxIdentityRequiresIndependentLiveProofForExitReplacement()throws Exception{
        String shared="a".repeat(64),previous="b".repeat(64);
        LifecycleController.requireSeparateReplacement(shared,previous,shared,false,()->true);
        assertThrows(IOException.class,()->LifecycleController.requireSeparateReplacement(shared,previous,shared,false,()->false));
        assertThrows(IOException.class,()->LifecycleController.requireSeparateReplacement(shared,shared,shared,false,
            ()->{throw new AssertionError("The previous server's machine identity still blocks replacement");}));
        assertThrows(IOException.class,()->LifecycleController.requireSeparateReplacement(shared,previous,shared,true,
            ()->{throw new AssertionError("Entry replacement retains its current check");}));
    }

    private void assertOnlySurvivorReached(boolean replacingEntry) throws Exception {
        Gateway entry=node("entry.example.test"), exit=node("exit.example.test"), candidate=node("new.example.test");
        entry.exit=exit;
        entry.set("pairId","a".repeat(32));
        entry.set("pairEngine","native-v2");
        entry.set("pairEntryProtocol","awg");
        entry.set("pairExitProtocol","awg");
        entry.set("sshRoute",replacingEntry?"exit-via-entry":"entry-via-exit");
        entry.configureRelay();
        Gateway survivor=replacingEntry?exit:entry;
        assertNotNull(survivor.sshRelay);

        List<String> connections=Collections.synchronizedList(new ArrayList<>());
        SocketFactory previous=Ssh.socketFactory;
        Ssh.socketFactory=new SocketFactory(){
            @Override public Socket createSocket(String host,int port)throws IOException{
                connections.add(host);
                throw new ConnectException("Offline replacement fixture");
            }
            @Override public InputStream getInputStream(Socket socket)throws IOException{return socket.getInputStream();}
            @Override public OutputStream getOutputStream(Socket socket)throws IOException{return socket.getOutputStream();}
        };
        try {
            PairController.Bundle unopened=()->{throw new AssertionError("A failed survivor check cannot open an installer");};
            OsReinstall.Saved unsaved=()->{throw new AssertionError("A failed survivor check cannot create a receipt");};
            try{
                if(replacingEntry)EntryMigrationController.stageRecovery(entry,candidate,unopened,phase->{},unsaved);
                else LifecycleController.replaceExit(entry,candidate,unopened,phase->{},unsaved);
                fail("An unavailable survivor cannot start a replacement");
            }catch(Ssh.Unreachable expected){
                assertEquals(Collections.singletonList(survivor.get("host")),connections);
            }
            assertFalse(entry.data.has("entryMigration"));
            assertFalse(entry.data.has("lifecycleOperation"));
        }finally{
            Ssh.socketFactory=previous;
        }
    }

    private Gateway node(String host)throws Exception {
        Gateway node=new Gateway();
        node.set("host",host);
        node.set("admin","root");
        node.set("fingerprint","SHA256:"+"A".repeat(43));
        return node;
    }
}
