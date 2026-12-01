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
package io.openliberty.ssl.fat.truststorereload.client;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import com.ibm.websphere.ssl.JSSEHelper;

/**
 * Holds SSLSockets (obtained from Liberty's JSSEHelper) open across separate calls, so the
 * test can change the target server's truststore between two requests on the same connection.
 * Supports multiple connection IDs for pool testing.
 *
 * <ul>
 * <li>{@code ?op=open&port=N[&id=X][&sslConfig=Y]} - opens the socket and sends request 1</li>
 * <li>{@code ?op=request[&id=X]} - sends another request on the socket with id X</li>
 * <li>{@code ?op=opennew&port=N[&sslConfig=Y]} - opens a separate, short-lived socket and sends one request on it,
 * leaving held sockets untouched</li>
 * <li>{@code ?op=closeall} - closes all held sockets</li>
 * </ul>
 *
 * The response body is {@code OK:<body>} on success or {@code FAIL:<exception class>} on failure.
 */
@WebServlet(urlPatterns = "/jssehelperclient")
public class JSSEHelperKeepAliveServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    private static final String REQUEST = "GET /truststorereload/ping HTTP/1.1\r\n"
                                          + "Host: localhost\r\n"
                                          + "Connection: keep-alive\r\n"
                                          + "\r\n";

    private static class SocketHolder {
        SSLSocket socket;
        InputStream in;
        OutputStream out;

        synchronized void close() {
            try {
                if (socket != null) {
                    socket.close();
                }
            } catch (IOException ignore) {
            }
            socket = null;
            in = null;
            out = null;
        }
    }

    private static final Map<String, SocketHolder> sockets = new ConcurrentHashMap<>();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String result;
        try {
            String op = req.getParameter("op");
            String id = req.getParameter("id");
            if (id == null || id.isEmpty()) {
                id = "default";
            }
            String sslConfig = req.getParameter("sslConfig");

            if ("open".equals(op)) {
                int port = Integer.parseInt(req.getParameter("port"));
                result = open(id, sslConfig, port);
            } else if ("request".equals(op)) {
                result = sendRequest(id);
            } else if ("opennew".equals(op)) {
                int port = Integer.parseInt(req.getParameter("port"));
                result = openNew(sslConfig, port);
            } else if ("closeall".equals(op)) {
                closeAll();
                result = "OK:closed";
            } else {
                result = "FAIL:unknown op";
            }
        } catch (Throwable t) {
            result = "FAIL:" + t.getClass().getName();
        }
        resp.setContentType("text/plain");
        resp.getWriter().write(result);
    }

    private static String open(String id, String sslConfig, int port) throws Exception {
        SocketHolder holder = sockets.computeIfAbsent(id, k -> new SocketHolder());
        synchronized (holder) {
            holder.close();
            // The same call a real application would use to get Liberty's outbound SSL config.
            SSLSocketFactory factory = sslConfig != null
                            ? JSSEHelper.getInstance().getSSLSocketFactory(sslConfig, null, null)
                            : JSSEHelper.getInstance().getSSLSocketFactory(null, null);
            holder.socket = (SSLSocket) factory.createSocket("localhost", port);
            holder.socket.setSoTimeout(15000);
            holder.socket.startHandshake();
            holder.in = holder.socket.getInputStream();
            holder.out = holder.socket.getOutputStream();
            return sendRequest(holder);
        }
    }

    /** Opens a separate socket without touching the held ones, sends one request on it, and closes it. */
    private static String openNew(String sslConfig, int port) throws Exception {
        SSLSocketFactory factory = sslConfig != null
                        ? JSSEHelper.getInstance().getSSLSocketFactory(sslConfig, null, null)
                        : JSSEHelper.getInstance().getSSLSocketFactory(null, null);
        try (SSLSocket newSocket = (SSLSocket) factory.createSocket("localhost", port)) {
            newSocket.setSoTimeout(15000);
            newSocket.startHandshake();
            OutputStream newOut = newSocket.getOutputStream();
            newOut.write(REQUEST.getBytes(StandardCharsets.US_ASCII));
            newOut.flush();
            return "OK:" + readResponseBody(newSocket.getInputStream());
        }
    }

    private static String sendRequest(String id) throws IOException {
        SocketHolder holder = sockets.get(id);
        if (holder == null) {
            return "FAIL:not open";
        }
        return sendRequest(holder);
    }

    private static String sendRequest(SocketHolder holder) throws IOException {
        synchronized (holder) {
            if (holder.socket == null || holder.out == null || holder.in == null) {
                return "FAIL:not open";
            }
            try {
                holder.out.write(REQUEST.getBytes(StandardCharsets.US_ASCII));
                holder.out.flush();
                return "OK:" + readResponseBody(holder.in);
            } catch (IOException e) {
                // Any failure here means request 2 did not get a response on the original connection.
                return "FAIL:" + e.getClass().getName();
            }
        }
    }

    /** Reads one HTTP/1.1 response that carries an explicit Content-Length. */
    private static String readResponseBody(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        String headers = "";
        while (!headers.endsWith("\r\n\r\n")) {
            int b = in.read();
            if (b < 0) {
                throw new IOException("connection closed before response headers were complete");
            }
            head.write(b);
            headers = head.toString("US-ASCII");
        }
        if (!headers.startsWith("HTTP/1.1 200")) {
            return headers.substring(0, Math.min(headers.length(), 40)).trim();
        }
        int length = 0;
        for (String line : headers.split("\r\n")) {
            if (line.toLowerCase().startsWith("content-length:")) {
                length = Integer.parseInt(line.substring(15).trim());
            }
        }
        byte[] body = new byte[length];
        int read = 0;
        while (read < length) {
            int n = in.read(body, read, length - read);
            if (n < 0) {
                throw new IOException("connection closed before response body was complete");
            }
            read += n;
        }
        return new String(body, StandardCharsets.UTF_8);
    }

    private static void closeAll() {
        for (SocketHolder holder : sockets.values()) {
            holder.close();
        }
        sockets.clear();
    }
}
