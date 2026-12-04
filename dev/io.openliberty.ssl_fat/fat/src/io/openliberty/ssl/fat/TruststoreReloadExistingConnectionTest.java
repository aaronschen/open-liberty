/*******************************************************************************
 * Copyright (c) 2026 IBM Corporation and others.
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Eclipse Public License 2.0
 * which accompanies this distribution, and is available at
 * http://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *
 * Contributors:
 *     IBM Corporation - initial API and implementation
 *******************************************************************************/
package io.openliberty.ssl.fat;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;

import javax.net.ssl.SSLContext;

import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.conn.socket.ConnectionSocketFactory;
import org.apache.http.config.RegistryBuilder;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.impl.conn.PoolingHttpClientConnectionManager;
import org.apache.http.ssl.SSLContextBuilder;
import org.apache.http.ssl.SSLContexts;
import org.apache.http.util.EntityUtils;
import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;

import com.ibm.websphere.simplicity.ShrinkHelper;
import com.ibm.websphere.simplicity.log.Log;

import componenttest.annotation.AllowedFFDC;
import componenttest.annotation.Server;
import componenttest.custom.junit.runner.FATRunner;
import componenttest.topology.impl.LibertyServer;

/**
 * Scenario under test:
 * <ol>
 * <li>A client makes a successful, persistent TLS connection to the Liberty target server
 * (client certificate authentication is required).</li>
 * <li>The target server's truststore is replaced with one that no longer trusts the client.</li>
 * <li>The client reuses the SAME connection to make another request.</li>
 * </ol>
 *
 * Run once against code from before the dynamic truststore reload work and once against code
 * with it, to compare. The expected outcome is selected with the {@value #EXPECT_CLOSED_PROP}
 * system property (or environment variable):
 * <ul>
 * <li>{@code true} (default; new code): request 2 must fail because the server closed the
 * connection when the truststore was reloaded.</li>
 * <li>{@code false} (old code): request 2 must succeed on the original connection.</li>
 * </ul>
 * Whatever the outcome, it is always logged with the prefix {@value #RESULT_PREFIX} so the four
 * combinations (old/new x HttpClient/JSSEHelper) can be compared from the log.
 */
@RunWith(FATRunner.class)
public class TruststoreReloadExistingConnectionTest {

    private static final Class<?> c = TruststoreReloadExistingConnectionTest.class;

    private static final String EXPECT_CLOSED_PROP = "truststore.reload.expectClosed";
    private static final String RESULT_PREFIX = "TRUSTSTORE_RELOAD_RESULT";

    private static final String TARGET_APP = "truststorereload";
    private static final String CLIENT_APP = "truststorereloadclient";

    private static final String KEYSTORE_PASSWORD = "passw0rd";
    private static final String TRUSTED_TRUSTSTORE = "lib/LibertyFATTestFiles/trust-trusted.p12";
    private static final String REVOKED_TRUSTSTORE = "lib/LibertyFATTestFiles/trust-revoked.p12";
    /** Differs from the trusted truststore (an unrelated entry is removed) but still trusts the client certificate. */
    private static final String CHANGED_TRUSTSTORE = "lib/LibertyFATTestFiles/trust-changed-still-trusted.p12";
    private static final String CLIENT_KEYSTORE = "publish/servers/TruststoreReloadClientServer/resources/security/key.p12";

    @Server("TruststoreReloadTargetServer")
    public static LibertyServer targetServer;

    @Server("TruststoreReloadClientServer")
    public static LibertyServer clientServer;

    @BeforeClass
    public static void setUp() throws Exception {
        ShrinkHelper.defaultDropinApp(targetServer, TARGET_APP, "io.openliberty.ssl.fat.truststorereload.target");
        ShrinkHelper.defaultDropinApp(clientServer, CLIENT_APP, "io.openliberty.ssl.fat.truststorereload.client");

        // Both servers run in the same FAT, so the second one must use the secondary ports.
        clientServer.useSecondaryHTTPPort();

        targetServer.startServer();
        clientServer.startServer();
    }

    @AfterClass
    public static void tearDown() throws Exception {
        try {
            if (clientServer != null && clientServer.isStarted()) {
                clientServer.stopServer("CWWKE1102W", "CWWKO0801E", "CWPKI0022E");
            }
        } finally {
            if (targetServer != null && targetServer.isStarted()) {
                targetServer.stopServer("CWWKE1102W", "CWWKO0801E", "CWPKI0022E");
            }
        }
    }

    /** Every test starts with the client trusted, and waits for the server to finish reloading. */
    @Before
    public void trustClient() throws Exception {
        replaceTargetTruststore(TRUSTED_TRUSTSTORE);
        resetTargetListenerStatus();
    }

    @After
    public void restoreTrust() throws Exception {
        replaceTargetTruststore(TRUSTED_TRUSTSTORE);
        resetTargetListenerStatus();
    }

    /** Scenario with an Apache HttpClient that pools (reuses) its connection. */
    @Test
    @AllowedFFDC({ "javax.net.ssl.SSLHandshakeException", "javax.net.ssl.SSLException", "java.io.IOException", "sun.security.validator.ValidatorException" })
    public void testExistingConnectionAfterTruststoreChange_HttpClient() throws Exception {
        try (CloseableHttpClient client = buildReusingHttpClient()) {
            String url = "https://localhost:" + targetServer.getHttpDefaultSecurePort() + "/" + TARGET_APP + "/ping";

            // 1. Successful connection and request.
            String first = get(client, url);
            assertTrue("request 1 should succeed: " + first, first.startsWith("pong"));

            // 2. The client certificate is removed from the server's truststore.
            replaceTargetTruststore(REVOKED_TRUSTSTORE);

            // 3. Reuse the same connection.
            String second;
            try {
                second = get(client, url);
            } catch (IOException e) {
                second = "FAIL:" + e.getClass().getName();
            }
            verify("HttpClient", first, second);
        }
    }

    /** Scenario with a raw SSLSocket obtained from Liberty's JSSEHelper. */
    @Test
    @AllowedFFDC({ "javax.net.ssl.SSLHandshakeException", "javax.net.ssl.SSLException", "java.io.IOException", "sun.security.validator.ValidatorException" })
    public void testExistingConnectionAfterTruststoreChange_JSSEHelper() throws Exception {
        // 1. Successful connection and request (made from inside the client Liberty server).
        String first = callClientServlet("open&port=" + targetServer.getHttpDefaultSecurePort());
        assertTrue("request 1 should succeed: " + first, first.startsWith("OK:pong"));

        // 2. The client certificate is removed from the server's truststore.
        replaceTargetTruststore(REVOKED_TRUSTSTORE);

        // 3. Reuse the same socket.
        String second = callClientServlet("request");
        verify("JSSEHelper", first, second);
    }

    /**
     * Scenario with an Apache HttpClient that pools (reuses) its connection, where the truststore changes
     * but the client certificate is still trusted. The connection must stay open with both old and new code.
     */
    @Test
    public void testExistingConnectionAfterTruststoreChangeClientStillTrusted_HttpClient() throws Exception {
        try (CloseableHttpClient client = buildReusingHttpClient()) {
            String url = "https://localhost:" + targetServer.getHttpDefaultSecurePort() + "/" + TARGET_APP + "/ping";

            // 1. Successful connection and request.
            String first = get(client, url);
            assertTrue("request 1 should succeed: " + first, first.startsWith("pong"));

            // 2. The truststore changes, but it still trusts the client certificate.
            replaceTargetTruststore(CHANGED_TRUSTSTORE);

            // 3. Reuse the same connection.
            String second;
            try {
                second = get(client, url);
            } catch (IOException e) {
                second = "FAIL:" + e.getClass().getName();
            }
            verifyStillTrusted("HttpClient", first, second);
        }
    }

    /**
     * Scenario with a raw SSLSocket obtained from Liberty's JSSEHelper, where the truststore changes
     * but the client certificate is still trusted. The socket must stay usable with both old and new code.
     */
    @Test
    public void testExistingConnectionAfterTruststoreChangeClientStillTrusted_JSSEHelper() throws Exception {
        // 1. Successful connection and request (made from inside the client Liberty server).
        String first = callClientServlet("open&port=" + targetServer.getHttpDefaultSecurePort());
        assertTrue("request 1 should succeed: " + first, first.startsWith("OK:pong"));

        // 2. The truststore changes, but it still trusts the client certificate.
        replaceTargetTruststore(CHANGED_TRUSTSTORE);

        // 3. Reuse the same socket.
        String second = callClientServlet("request");
        verifyStillTrusted("JSSEHelper", first, second);
    }

    /**
     * Apache HttpClient, where the truststore changes so the client is no longer trusted. Connection 1 is
     * deliberately left open so the server's sweep can close it. A second client then opens a NEW connection,
     * which must be rejected with both old and new code. Connection 1 is probed afterwards to show whether the
     * sweep closed it.
     */
    @Test
    @AllowedFFDC({ "javax.net.ssl.SSLHandshakeException", "javax.net.ssl.SSLException", "java.io.IOException", "sun.security.validator.ValidatorException" })
    public void testNewConnectionAfterTruststoreChangeClientNoLongerTrusted_HttpClient() throws Exception {
        String url = "https://localhost:" + targetServer.getHttpDefaultSecurePort() + "/" + TARGET_APP + "/ping";
        try (CloseableHttpClient existing = buildReusingHttpClient();
                        CloseableHttpClient fresh = buildReusingHttpClient()) {

            // 1. Successful connection and request. The connection is left open.
            String first = get(existing, url);
            assertTrue("request 1 should succeed: " + first, first.startsWith("pong"));

            // 2. The truststore changes so that the client certificate is no longer trusted.
            replaceTargetTruststore(REVOKED_TRUSTSTORE);

            // 3. A different client opens a new connection.
            String newConnection = tryGet(fresh, url);

            // Probe connection 1 to see whether the server closed it.
            String firstAfter = tryGet(existing, url);

            verifyNewConnection("HttpClient", first, newConnection, firstAfter);
        }
    }

    /**
     * JSSEHelper socket, where the truststore changes so the client is no longer trusted. Socket 1 is
     * deliberately left open so the server's sweep can close it. A separate socket then opens a NEW connection,
     * which must be rejected with both old and new code. Socket 1 is probed afterwards.
     */
    @Test
    @AllowedFFDC({ "javax.net.ssl.SSLHandshakeException", "javax.net.ssl.SSLException", "java.io.IOException", "sun.security.validator.ValidatorException" })
    public void testNewConnectionAfterTruststoreChangeClientNoLongerTrusted_JSSEHelper() throws Exception {
        // 1. Successful connection and request. The socket is left open inside the client server.
        String first = callClientServlet("open&port=" + targetServer.getHttpDefaultSecurePort());
        assertTrue("request 1 should succeed: " + first, first.startsWith("OK:pong"));

        // 2. The truststore changes so that the client certificate is no longer trusted.
        replaceTargetTruststore(REVOKED_TRUSTSTORE);

        // 3. A separate socket opens a new connection (socket 1 is not touched).
        String newConnection = callClientServlet("opennew&port=" + targetServer.getHttpDefaultSecurePort());

        // Probe socket 1 to see whether the server closed it.
        String firstAfter = callClientServlet("request");

        verifyNewConnection("JSSEHelper", first, newConnection, firstAfter);
    }

    /**
     * Scenario with 3 persistent connections in a connection pool with distinct client certificates
     * (user0, user1, admin0). The truststore is modified to revoke user1 while keeping user0 and admin0.
     * The revoked connection (user1) must be terminated by the server sweep, while the two still-trusted
     * connections (user0, admin0) remain alive and reused.
     */
    @Test
    @AllowedFFDC({ "javax.net.ssl.SSLHandshakeException", "javax.net.ssl.SSLException", "java.io.IOException", "sun.security.validator.ValidatorException" })
    public void testConnectionPoolPartialRevocation_HttpClient() throws Exception {
        String url = "https://localhost:" + targetServer.getHttpDefaultSecurePort() + "/" + TARGET_APP + "/ping";
        try (CloseableHttpClient clientUser0 = buildReusingHttpClient("user0");
             CloseableHttpClient clientUser1 = buildReusingHttpClient("user1");
             CloseableHttpClient clientAdmin0 = buildReusingHttpClient("admin0")) {

            // 1. Establish 3 successful persistent connections across the pool.
            String first0 = get(clientUser0, url);
            String first1 = get(clientUser1, url);
            String firstAdmin = get(clientAdmin0, url);

            assertTrue("conn 1 (user0) request 1 should succeed: " + first0, first0.startsWith("pong"));
            assertTrue("conn 2 (user1) request 1 should succeed: " + first1, first1.startsWith("pong"));
            assertTrue("conn 3 (admin0) request 1 should succeed: " + firstAdmin, firstAdmin.startsWith("pong"));

            String port0 = remotePort(first0);
            String port1 = remotePort(first1);
            String portAdmin = remotePort(firstAdmin);

            assertTrue("Connections should have distinct remote ports on the server: " + port0 + ", " + port1 + ", " + portAdmin,
                       !port0.equals(port1) && !port1.equals(portAdmin) && !port0.equals(portAdmin));

            // 2. Modify target truststore so that user1 is removed (revoked), but user0 and admin0 remain trusted.
            replaceTargetTruststore(CHANGED_TRUSTSTORE);

            // 3. Send a second request across each connection in the pool.
            String second0 = tryGet(clientUser0, url);
            String second1 = tryGet(clientUser1, url);
            String secondAdmin = tryGet(clientAdmin0, url);

            boolean second0Succeeded = second0.startsWith("pong");
            boolean second1Succeeded = second1.startsWith("pong");
            boolean secondAdminSucceeded = secondAdmin.startsWith("pong");
            boolean expectClosed = expectClosed();

            Log.info(c, "testConnectionPoolPartialRevocation_HttpClient",
                     RESULT_PREFIX + " scenario=poolPartialRevocation client=HttpClient expectClosed=" + expectClosed
                     + " user0_req2=[" + second0 + "] user1_req2=[" + second1 + "] admin0_req2=[" + secondAdmin + "]");

            // Connection 1 (user0 - still trusted): must succeed on the same connection.
            assertTrue("conn 1 (user0) should succeed after reload because it remains trusted: " + second0, second0Succeeded);
            assertEquals("conn 1 (user0) should reuse original connection", port0, remotePort(second0));

            // Connection 3 (admin0 - still trusted): must succeed on the same connection.
            assertTrue("conn 3 (admin0) should succeed after reload because it remains trusted: " + secondAdmin, secondAdminSucceeded);
            assertEquals("conn 3 (admin0) should reuse original connection", portAdmin, remotePort(secondAdmin));

            // Connection 2 (user1 - revoked): must be closed with new code.
            if (expectClosed) {
                assertTrue("conn 2 (user1) should fail after being revoked, but got: " + second1, !second1Succeeded);
            } else {
                assertTrue("conn 2 (user1) should succeed with old behavior: " + second1, second1Succeeded);
                assertEquals("conn 2 (user1) should reuse connection with old behavior", port1, remotePort(second1));
            }
        }
    }

    /**
     * Scenario with 3 persistent sockets via JSSEHelper inside Liberty with distinct client certificates
     * (user0, user1, admin0). The truststore is modified to revoke user1 while keeping user0 and admin0.
     * The revoked connection (user1) must be terminated by the server sweep, while the two still-trusted
     * connections (user0, admin0) remain alive and usable.
     */
    @Test
    @AllowedFFDC({ "javax.net.ssl.SSLHandshakeException", "javax.net.ssl.SSLException", "java.io.IOException", "sun.security.validator.ValidatorException" })
    public void testConnectionPoolPartialRevocation_JSSEHelper() throws Exception {
        int targetPort = targetServer.getHttpDefaultSecurePort();
        try {
            // 1. Establish 3 persistent sockets using distinct SSL configurations.
            String first0 = callClientServlet("open&id=1&sslConfig=user0SSLConfig&port=" + targetPort);
            String first1 = callClientServlet("open&id=2&sslConfig=user1SSLConfig&port=" + targetPort);
            String firstAdmin = callClientServlet("open&id=3&sslConfig=admin0SSLConfig&port=" + targetPort);

            assertTrue("socket 1 (user0) request 1 should succeed: " + first0, first0.startsWith("OK:pong"));
            assertTrue("socket 2 (user1) request 1 should succeed: " + first1, first1.startsWith("OK:pong"));
            assertTrue("socket 3 (admin0) request 1 should succeed: " + firstAdmin, firstAdmin.startsWith("OK:pong"));

            String port0 = remotePort(first0);
            String port1 = remotePort(first1);
            String portAdmin = remotePort(firstAdmin);

            assertTrue("Sockets should have distinct remote ports on the server: " + port0 + ", " + port1 + ", " + portAdmin,
                       !port0.equals(port1) && !port1.equals(portAdmin) && !port0.equals(portAdmin));

            // 2. Modify target truststore so that user1 is removed (revoked), but user0 and admin0 remain trusted.
            replaceTargetTruststore(CHANGED_TRUSTSTORE);

            // 3. Send a second request on each socket.
            String second0 = callClientServlet("request&id=1");
            String second1 = callClientServlet("request&id=2");
            String secondAdmin = callClientServlet("request&id=3");

            boolean second0Succeeded = second0.startsWith("OK:pong");
            boolean second1Succeeded = second1.startsWith("OK:pong");
            boolean secondAdminSucceeded = secondAdmin.startsWith("OK:pong");
            boolean expectClosed = expectClosed();

            Log.info(c, "testConnectionPoolPartialRevocation_JSSEHelper",
                     RESULT_PREFIX + " scenario=poolPartialRevocation client=JSSEHelper expectClosed=" + expectClosed
                     + " user0_req2=[" + second0 + "] user1_req2=[" + second1 + "] admin0_req2=[" + secondAdmin + "]");

            // Socket 1 (user0 - still trusted): must succeed on the same socket.
            assertTrue("socket 1 (user0) should succeed because it remains trusted: " + second0, second0Succeeded);
            assertEquals("socket 1 (user0) should reuse original connection", port0, remotePort(second0));

            // Socket 3 (admin0 - still trusted): must succeed on the same socket.
            assertTrue("socket 3 (admin0) should succeed because it remains trusted: " + secondAdmin, secondAdminSucceeded);
            assertEquals("socket 3 (admin0) should reuse original connection", portAdmin, remotePort(secondAdmin));

            // Socket 2 (user1 - revoked): must be closed with new code.
            if (expectClosed) {
                assertTrue("socket 2 (user1) should fail after being revoked, but got: " + second1, !second1Succeeded);
            } else {
                assertTrue("socket 2 (user1) should succeed with old behavior: " + second1, second1Succeeded);
                assertEquals("socket 2 (user1) should reuse connection with old behavior", port1, remotePort(second1));
            }
        } finally {
            callClientServlet("closeall");
        }
    }

    // ------------------------------------------------------------------------------------

    private static void verify(String clientType, String first, String second) {
        boolean secondSucceeded = second.startsWith("pong") || second.startsWith("OK:pong");
        boolean expectClosed = expectClosed();

        Log.info(c, "verify", RESULT_PREFIX + " client=" + clientType + " expectClosed=" + expectClosed
                              + " request1=[" + first + "] request2=[" + second + "] request2Succeeded=" + secondSucceeded);

        if (expectClosed) {
            assertTrue(clientType + ": request 2 on the existing connection should fail after the truststore change, but got: " + second,
                       !secondSucceeded);
        } else {
            assertTrue(clientType + ": request 2 on the existing connection should still succeed (old behavior), but got: " + second,
                       secondSucceeded);
            assertEquals(clientType + ": request 2 should use the same connection as request 1",
                         remotePort(first), remotePort(second));
        }
    }

    /** The client is still trusted, so request 2 must succeed on the same connection regardless of the code version. */
    private static void verifyStillTrusted(String clientType, String first, String second) {
        boolean secondSucceeded = second.startsWith("pong") || second.startsWith("OK:pong");

        Log.info(c, "verifyStillTrusted", RESULT_PREFIX + " scenario=clientStillTrusted client=" + clientType
                                          + " request1=[" + first + "] request2=[" + second + "] request2Succeeded=" + secondSucceeded);

        assertTrue(clientType + ": request 2 should succeed because the client is still trusted, but got: " + second, secondSucceeded);
        assertEquals(clientType + ": request 2 should use the same connection as request 1",
                     remotePort(first), remotePort(second));
    }

    /**
     * The client is no longer trusted. A NEW connection must be rejected with both old and new code, because the
     * SSLContext is rebuilt from the reloaded truststore. The original connection is closed by the sweep only with
     * the new code ({@code expectClosed}); with the old code it keeps working.
     */
    private static void verifyNewConnection(String clientType, String first, String newConnection, String firstAfter) {
        boolean newSucceeded = newConnection.startsWith("pong") || newConnection.startsWith("OK:pong");
        boolean firstSucceeded = firstAfter.startsWith("pong") || firstAfter.startsWith("OK:pong");
        boolean expectClosed = expectClosed();

        Log.info(c, "verifyNewConnection", RESULT_PREFIX + " scenario=newConnection client=" + clientType + " expectClosed=" + expectClosed
                                           + " request1=[" + first + "] newConnection=[" + newConnection + "] newConnectionSucceeded=" + newSucceeded
                                           + " connection1AfterChange=[" + firstAfter + "] connection1Succeeded=" + firstSucceeded);

        assertTrue(clientType + ": a NEW connection should be rejected after the truststore change, but got: " + newConnection, !newSucceeded);

        if (expectClosed) {
            assertTrue(clientType + ": connection 1 should have been closed by the truststore reload, but got: " + firstAfter, !firstSucceeded);
        } else {
            assertTrue(clientType + ": connection 1 should still work (old behavior), but got: " + firstAfter, firstSucceeded);
            assertEquals(clientType + ": connection 1 should still be the original connection",
                         remotePort(first), remotePort(firstAfter));
        }
    }

    private static boolean expectClosed() {
        String v = System.getProperty(EXPECT_CLOSED_PROP, System.getenv(EXPECT_CLOSED_PROP));
        return v == null || Boolean.parseBoolean(v);
    }

    private static String remotePort(String body) {
        int i = body.indexOf("remotePort=");
        return i < 0 ? body : body.substring(i);
    }

    /**
     * Swaps the target server's truststore atomically and waits until the server has reloaded it.
     * The audit message CWPKI0811I is issued after the trust managers are refreshed and any
     * untrusted connections have been closed.
     */
    private static void replaceTargetTruststore(String sourcePath) throws Exception {
        File source = new File(sourcePath);
        assertTrue("missing " + source.getAbsolutePath(), source.exists());
        File target = new File(targetServer.getServerRoot() + "/resources/security/trust.p12");
        File temp = new File(target.getParentFile(), "trust.p12.tmp");

        targetServer.setMarkToEndOfLog();
        Files.copy(source.toPath(), temp.toPath(), StandardCopyOption.REPLACE_EXISTING);
        Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);

        assertNotNull("The target server never reloaded its truststore (CWPKI0811I not found)",
                      targetServer.waitForStringInLogUsingMark("CWPKI0811I", 30000));

        // Verify that SSLConfigChangeListener on target server was notified of the reload
        String status = getTargetListenerStatus();
        assertTrue("Target server listener should be notified of reload: " + status, status.contains("changed=true"));
        assertTrue("Target server listener alias should match: " + status, status.contains("alias=defaultSSLConfig"));
        assertTrue("Target server listener state should be 'changed': " + status, status.contains("state=changed"));
    }

    /** HttpClient that keeps connections pooled and never hides a closed connection by retrying. */
    private static CloseableHttpClient buildReusingHttpClient() throws Exception {
        return buildReusingHttpClient("default");
    }

    /** HttpClient that presents a specific client certificate alias, pools its connection, and disables automatic retries. */
    private static CloseableHttpClient buildReusingHttpClient(String clientAlias) throws Exception {
        KeyStore keyStore = load(CLIENT_KEYSTORE);
        KeyStore trustStore = load(TRUSTED_TRUSTSTORE);
        SSLContextBuilder builder = SSLContexts.custom();
        if (clientAlias != null) {
            builder.loadKeyMaterial(keyStore, KEYSTORE_PASSWORD.toCharArray(), (aliases, socket) -> clientAlias);
        } else {
            builder.loadKeyMaterial(keyStore, KEYSTORE_PASSWORD.toCharArray());
        }
        SSLContext sslContext = builder.loadTrustMaterial(trustStore, null).build();

        PoolingHttpClientConnectionManager cm = new PoolingHttpClientConnectionManager(
                        RegistryBuilder.<ConnectionSocketFactory> create()
                                        .register("https", new SSLConnectionSocketFactory(sslContext))
                                        .build());
        // Do not validate (and silently replace) a pooled connection before reusing it.
        cm.setValidateAfterInactivity(-1);

        return HttpClients.custom()
                        .setConnectionManager(cm)
                        // With client certificates HttpClient ties a pooled connection to the certificate principal
                        // and will not reuse it for a request that has no user token. Disable that matching.
                        .setUserTokenHandler(context -> null)
                        .disableAutomaticRetries()
                        .build();
    }

    private static String get(CloseableHttpClient client, String url) throws IOException {
        try (CloseableHttpResponse response = client.execute(new HttpGet(url))) {
            int status = response.getStatusLine().getStatusCode();
            String body = EntityUtils.toString(response.getEntity());
            return status == 200 ? body : "HTTP " + status;
        }
    }

    /** Like {@link #get}, but reports an I/O failure as {@code FAIL:<exception class>} instead of throwing. */
    private static String tryGet(CloseableHttpClient client, String url) {
        try {
            return get(client, url);
        } catch (IOException e) {
            return "FAIL:" + e.getClass().getName();
        }
    }

    private static KeyStore load(String path) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(path)) {
            ks.load(in, KEYSTORE_PASSWORD.toCharArray());
        }
        return ks;
    }

    private static String callClientServlet(String query) throws IOException {
        URL url = new URL("http://localhost:" + clientServer.getHttpDefaultPort() + "/" + CLIENT_APP + "/jssehelperclient?op=" + query);
        HttpURLConnection con = (HttpURLConnection) url.openConnection();
        con.setReadTimeout(30000);
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(con.getInputStream(), "UTF-8"))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line);
            }
            return sb.toString();
        } finally {
            con.disconnect();
        }
    }

    private static String getTargetListenerStatus() throws IOException {
        URL url = new URL("http://localhost:" + targetServer.getHttpDefaultPort() + "/" + TARGET_APP + "/ping?op=listenerstatus");
        HttpURLConnection con = (HttpURLConnection) url.openConnection();
        con.setReadTimeout(30000);
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(con.getInputStream(), "UTF-8"))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line);
            }
            return sb.toString();
        } finally {
            con.disconnect();
        }
    }

    private static void resetTargetListenerStatus() throws IOException {
        URL url = new URL("http://localhost:" + targetServer.getHttpDefaultPort() + "/" + TARGET_APP + "/ping?op=resetlistener");
        HttpURLConnection con = (HttpURLConnection) url.openConnection();
        con.setReadTimeout(30000);
        try {
            con.getResponseCode();
        } finally {
            con.disconnect();
        }
    }
}
