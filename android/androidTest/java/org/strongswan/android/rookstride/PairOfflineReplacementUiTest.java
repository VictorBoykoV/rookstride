package org.strongswan.android.rookstride;

import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import com.jcraft.jsch.SocketFactory;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.ConnectException;
import java.net.Socket;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.strongswan.android.ui.RookstrideActivity;
import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.*;
import static androidx.test.espresso.matcher.ViewMatchers.*;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class PairOfflineReplacementUiTest {
    @Test public void replaceExitDoesNotAskForRetiredExitPassword() throws Exception {
        submitWithoutRetiredAccess(false);
    }

    @Test public void replaceEntryDoesNotAskForRetiredEntryPassword() throws Exception {
        submitWithoutRetiredAccess(true);
    }

    @Test public void expiredExitPasswordOffersAProtectedRevealAndCancel() throws Exception {
        Gateway exit=node("new.example.test");
        exit.sshPassword="fixture-expired";
        Exception expired=Ssh.CommandRejected.fromStderr("WARNING: Your password has expired.",exit);
        try(ActivityScenario<RookstrideActivity> scenario=ActivityScenario.launch(RookstrideActivity.class)){
            scenario.onActivity(activity->{
                try{
                    Method show=RookstrideActivity.class.getDeclaredMethod("error",Exception.class);
                    show.setAccessible(true);
                    show.invoke(activity,expired);
                }catch(ReflectiveOperationException e){throw new AssertionError(e);}
            });
            onView(withText("Change expired SSH password")).check(androidx.test.espresso.assertion.ViewAssertions.matches(isDisplayed()));
            onView(withText("Generate password")).perform(scrollTo(),click());
            String[] generated={null};
            onView(withTagValue(is((Object)"New SSH password"))).check((view,missing)->{
                android.widget.EditText field=(android.widget.EditText)view;
                assertNotNull(field.getTransformationMethod());
                generated[0]=field.getText().toString();
                assertTrue(Ssh.validRenewalPassword(generated[0]));
            });
            onView(withContentDescription("Show new ssh password")).perform(scrollTo(),click());
            onView(withTagValue(is((Object)"New SSH password"))).check((view,missing)->{
                android.widget.EditText field=(android.widget.EditText)view;
                assertNull(field.getTransformationMethod());
                assertEquals(generated[0],field.getText().toString());
            });
            onView(withText("Cancel")).perform(click());
            assertEquals("fixture-expired",exit.sshPassword);
        }
    }

    private void submitWithoutRetiredAccess(boolean replaceEntry) throws Exception {
        Gateway entry=node("entry.example.test"), exit=node("exit.example.test");
        entry.exit=exit;
        entry.set("pairId","a".repeat(32));
        entry.set("pairEngine","native-v2");
        entry.set("pairEntryProtocol","awg");
        entry.set("pairExitProtocol","awg");
        Gateway survivor=replaceEntry?exit:entry;
        survivor.sshPassword="survivor-fixture";
        CountDownLatch attempted=new CountDownLatch(1);
        AtomicReference<String> first=new AtomicReference<>();
        try(ActivityScenario<RookstrideActivity> scenario=ActivityScenario.launch(RookstrideActivity.class)){
            SocketFactory previous=Ssh.socketFactory;
            Ssh.socketFactory=new SocketFactory(){
                @Override public Socket createSocket(String host,int port)throws IOException{
                    first.compareAndSet(null,host);
                    attempted.countDown();
                    throw new ConnectException("Offline replacement UI fixture");
                }
                @Override public InputStream getInputStream(Socket socket)throws IOException{return socket.getInputStream();}
                @Override public OutputStream getOutputStream(Socket socket)throws IOException{return socket.getOutputStream();}
            };
            try{
                scenario.onActivity(activity->{
                    try{
                        Method form=RookstrideActivity.class.getDeclaredMethod("replacementServerForm",Gateway.class,boolean.class);
                        form.setAccessible(true);
                        form.invoke(activity,entry,replaceEntry);
                    }catch(ReflectiveOperationException e){throw new AssertionError(e);}
                });
                onView(withTagValue(is((Object)"Replacement server address"))).perform(scrollTo(),replaceText("new.example.test"));
                onView(withTagValue(is((Object)"Server password (SSH)"))).perform(scrollTo(),replaceText("candidate-fixture"),closeSoftKeyboard());
                onView(withText("Check server")).perform(click());
                assertTrue("The form should try the surviving server without retired credentials",attempted.await(5,TimeUnit.SECONDS));
                assertEquals(survivor.get("host"),first.get());
            }finally{
                Ssh.socketFactory=previous;
            }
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
